#!/usr/bin/env python3
"""Package Harbor Terminal-Bench 2.0 tasks into 2-layer contiguous EROFS datasets.

Downloads ``harborframework/terminal-bench-2.0`` (89 tasks), parses each task's
``task.toml`` and ``instruction.md``, and publishes two composable EROFS layers
per task via ``stratabox layer publish-dir`` in the 5-file contiguous layout:

1. ``tbench/env:<task_name>`` (``--kind base``): full task container rootfs
   preserving all system toolchains, compilers, and runtime libraries, with
   ``/.stratabox/bin/stratabox-agent``, ``/sbin/stratabox-agent``, and
   ``/.stratabox/bin/sh`` installed and empty ``/tests`` and ``/logs/verifier``
   mountpoints prepared so evaluation scripts are never baked into the agent's
   base environment.
2. ``tbench/ws:<task_name>`` (``--kind workspace``): per-task ``/tests/``
   verifier suite (including ``/tests/test.sh``), ``/instruction.md``,
   ``/task.toml``, and ``/logs/verifier/``.

Emits root ``index.json``, ``.gitattributes``, and ``README.md`` under
``--out-remote-dir`` ready for ``hf://datasets/stratabox/terminal-bench-erofs``.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any

DEFAULT_DATASET = "harborframework/terminal-bench-2.0"
DEFAULT_TEST_CMD = "bash /tests/test.sh"

HF_GITATTRIBUTES_RULES = (
    "*.blob filter=lfs diff=lfs merge=lfs -text",
    "*.erofs filter=lfs diff=lfs merge=lfs -text",
)

_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([kmgt]i?b?)?\s*$", re.IGNORECASE)
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
STANDARD_PATH_DIRS = frozenset(
    {"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
)


# ------------------------------------------------------------------------------
# Data Models & Sizing Parsers
# ------------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class TerminalBenchTaskSpec:
    task_name: str
    task_dir: pathlib.Path
    docker_image: str
    category: str
    difficulty: str
    tags: tuple[str, ...]
    cpus: int
    memory_mb: int
    storage_mb: int
    agent_timeout_sec: float
    verifier_timeout_sec: float
    network_mode: str


@dataclasses.dataclass
class PublishedLayerMeta:
    layer_id: str
    kind: str
    slug: str
    blob_slug: str
    logical_bytes: int
    meta_size_bytes: int
    blob_size_bytes: int
    chunk_count: int
    sha256: str
    content_digest: str = ""

    @property
    def erofs_total_bytes(self) -> int:
        return self.meta_size_bytes + self.blob_size_bytes


def parse_size_to_mb(raw: Any, default_mb: int) -> int:
    """Convert Harbor size fields such as ``'2G'``, ``'512M'``, or ``2048`` to MiB."""
    if raw is None:
        return default_mb
    if isinstance(raw, (int, float)):
        val = int(raw)
        return val if val > 0 else default_mb
    s = str(raw).strip()
    if not s:
        return default_mb
    m = _SIZE_RE.match(s)
    if not m:
        return default_mb
    num = float(m.group(1))
    unit = (m.group(2) or "m").lower()
    if unit.startswith("k"):
        return max(1, int(round(num / 1024.0)))
    if unit.startswith("g"):
        return max(1, int(round(num * 1024.0)))
    if unit.startswith("t"):
        return max(1, int(round(num * 1024.0 * 1024.0)))
    return max(1, int(round(num)))


def safe_layer_slug(layer_id: str) -> str:
    """Match ``stratabox_storage::fs_util::safe_layer_slug`` deterministic slugging."""
    chars = [
        ch if (ch.isascii() and (ch.isalnum() or ch in "-_.")) else "_"
        for ch in layer_id
    ]
    prefix = "".join(chars)[:48]
    digest = hashlib.sha256(layer_id.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def dir_logical_size_bytes(root: pathlib.Path) -> int:
    """Sum logical byte lengths of regular files and symlinks without following links."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = pathlib.Path(dirpath)
        for name in filenames:
            try:
                st = (base / name).lstat()
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                total += st.st_size
        for dname in dirnames:
            try:
                st = (base / dname).lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                total += st.st_size
    return total


def ensure_writable_tree(root: pathlib.Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, _ in os.walk(root, followlinks=False):
        p = pathlib.Path(dirpath)
        try:
            mode = p.lstat().st_mode
            if stat.S_ISDIR(mode) and (mode & 0o200) == 0:
                os.chmod(p, (mode | 0o700) & 0o7777)
        except OSError:
            pass
        for d in dirnames:
            dp = p / d
            try:
                mode = dp.lstat().st_mode
                if stat.S_ISDIR(mode) and (mode & 0o200) == 0:
                    os.chmod(dp, (mode | 0o700) & 0o7777)
            except OSError:
                pass


def remove_tree_clean(root: pathlib.Path) -> None:
    if root.exists():
        ensure_writable_tree(root)
        shutil.rmtree(root, ignore_errors=True)


class PathTempGuard:
    def __init__(self, parent: pathlib.Path, prefix: str) -> None:
        parent.mkdir(parents=True, exist_ok=True)
        self.path = pathlib.Path(tempfile.mkdtemp(prefix=f".{prefix}-", dir=str(parent)))

    def cleanup(self) -> None:
        remove_tree_clean(self.path)


def run_cmd(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


# ------------------------------------------------------------------------------
# Task Discovery & TOML Parsing
# ------------------------------------------------------------------------------

def parse_task_directory(task_dir: pathlib.Path) -> TerminalBenchTaskSpec:
    toml_path = task_dir / "task.toml"
    doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    task_name = task_dir.name

    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    env = doc.get("environment") if isinstance(doc.get("environment"), dict) else {}
    agent = doc.get("agent") if isinstance(doc.get("agent"), dict) else {}
    verifier = doc.get("verifier") if isinstance(doc.get("verifier"), dict) else {}

    docker_image = str(env.get("docker_image") or "").strip()
    if not docker_image:
        docker_image = f"alexgshaw/{task_name}:20251031"

    raw_mem = env.get("memory_mb") if env.get("memory_mb") is not None else env.get("memory")
    raw_storage = env.get("storage_mb") if env.get("storage_mb") is not None else env.get("storage")
    cpus_raw = env.get("cpus")
    cpus = max(1, int(round(float(cpus_raw)))) if cpus_raw is not None else 1

    raw_tags = meta.get("tags")
    tags = tuple(str(t) for t in raw_tags) if isinstance(raw_tags, list) else ()

    return TerminalBenchTaskSpec(
        task_name=task_name,
        task_dir=task_dir,
        docker_image=docker_image,
        category=str(meta.get("category") or "general").strip().lower(),
        difficulty=str(meta.get("difficulty") or "medium").strip().lower(),
        tags=tags,
        cpus=cpus,
        memory_mb=parse_size_to_mb(raw_mem, default_mb=2048),
        storage_mb=parse_size_to_mb(raw_storage, default_mb=10240),
        agent_timeout_sec=float(agent.get("timeout_sec") or 900.0),
        verifier_timeout_sec=float(verifier.get("timeout_sec") or 600.0),
        network_mode=str(env.get("network_mode") or "public").strip().lower(),
    )


def discover_terminal_bench_tasks(
    dataset: str,
    work_dir: pathlib.Path,
    local_tasks_dir: str | None,
    max_instances: int,
) -> list[TerminalBenchTaskSpec]:
    """Download ``harborframework/terminal-bench-2.0`` and discover all task directories."""
    if local_tasks_dir:
        repo_root = pathlib.Path(local_tasks_dir).resolve()
    else:
        from huggingface_hub import snapshot_download

        dl_dir = work_dir / "hf_tbench_repo"
        dl_dir.mkdir(parents=True, exist_ok=True)
        snapshot_download(
            repo_id=dataset,
            repo_type="dataset",
            local_dir=str(dl_dir),
        )
        repo_root = dl_dir

    task_dirs: list[pathlib.Path] = []
    for toml_file in sorted(repo_root.rglob("task.toml")):
        tdir = toml_file.parent
        if any(part.startswith(".") for part in tdir.relative_to(repo_root).parts):
            continue
        if (tdir / "tests" / "test.sh").is_file():
            task_dirs.append(tdir)

    specs = [parse_task_directory(d) for d in sorted(task_dirs, key=lambda p: p.name)]
    if max_instances > 0:
        specs = specs[:max_instances]
    return specs


# ------------------------------------------------------------------------------
# Contiguous 5-File EROFS Verification & Publishing
# ------------------------------------------------------------------------------

def verify_five_file_layout(out_remote_dir: pathlib.Path, layer_id: str) -> PublishedLayerMeta | None:
    slug = safe_layer_slug(layer_id)
    layer_dir = out_remote_dir / "layers" / slug
    manifest_path = layer_dir / "layer_manifest.json"
    meta_path = layer_dir / "meta.erofs"
    id_path = layer_dir / "layer_id.txt"
    if not (manifest_path.is_file() and meta_path.is_file() and id_path.is_file()):
        return None

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    blob_id = str(manifest["blob_id"])
    blob_slug = safe_layer_slug(blob_id)
    blob_dir = out_remote_dir / "blobs" / blob_slug
    data_blob = blob_dir / "data.blob"
    blob_manifest_path = blob_dir / "blob_manifest.json"
    if not (data_blob.is_file() and blob_manifest_path.is_file()):
        return None

    leftover_chunks = list(blob_dir.glob("chunk_*.bin"))
    if leftover_chunks:
        raise RuntimeError(f"unexpected chunk files in contiguous export {blob_dir}: {leftover_chunks[:3]}")

    blob_manifest = json.loads(blob_manifest_path.read_text(encoding="utf-8"))
    meta_sha = hashlib.sha256(meta_path.read_bytes()).hexdigest()
    logical_est = sum(
        int(v.get("size_bytes", 0))
        for v in (manifest.get("entries") or {}).values()
        if v.get("is_file") or v.get("is_symlink")
    )
    return PublishedLayerMeta(
        layer_id=layer_id,
        kind=str(manifest.get("kind", "workspace")).lower(),
        slug=slug,
        blob_slug=blob_slug,
        logical_bytes=logical_est,
        meta_size_bytes=meta_path.stat().st_size,
        blob_size_bytes=data_blob.stat().st_size,
        chunk_count=len(blob_manifest.get("chunks", [])),
        sha256=meta_sha,
    )


def publish_directory_layer(
    stratabox_bin: pathlib.Path,
    source_dir: pathlib.Path,
    layer_id: str,
    kind: str,
    out_remote_dir: pathlib.Path,
    logical_bytes: int,
    content_digest: str = "",
) -> PublishedLayerMeta:
    cmd = [
        str(stratabox_bin),
        "layer",
        "publish-dir",
        "--source",
        str(source_dir),
        "--layer-id",
        layer_id,
        "--kind",
        kind,
        "--out-remote-dir",
        str(out_remote_dir),
    ]
    res = run_cmd(cmd)
    summary = json.loads(res.stdout)
    slug = str(summary.get("slug") or safe_layer_slug(layer_id))
    blob_slug = str(summary.get("blob_slug") or safe_layer_slug(f"blob:{layer_id}"))

    layer_dir = out_remote_dir / "layers" / slug
    blob_dir = out_remote_dir / "blobs" / blob_slug
    required_files = (
        blob_dir / "data.blob",
        blob_dir / "blob_manifest.json",
        layer_dir / "meta.erofs",
        layer_dir / "layer_id.txt",
        layer_dir / "layer_manifest.json",
    )
    missing = [str(p) for p in required_files if not p.is_file()]
    if missing:
        raise RuntimeError(f"missing expected publish-dir artifact(s) for {layer_id}: {missing}")
    leftover_chunks = list(blob_dir.glob("chunk_*.bin"))
    if leftover_chunks:
        raise RuntimeError(f"unexpected chunk files in {blob_dir}: {leftover_chunks[:3]}")

    return PublishedLayerMeta(
        layer_id=layer_id,
        kind=kind,
        slug=slug,
        blob_slug=blob_slug,
        logical_bytes=logical_bytes,
        meta_size_bytes=int(summary["meta_size_bytes"]),
        blob_size_bytes=int(summary["blob_size_bytes"]),
        chunk_count=int(summary["chunk_count"]),
        sha256=str(summary["sha256"]),
        content_digest=content_digest,
    )


# ------------------------------------------------------------------------------
# Docker Pull / Build & Per-Task Env + Workspace Layer Export
# ------------------------------------------------------------------------------

def pull_or_build_task_image(spec: TerminalBenchTaskSpec) -> str:
    """Pull ``spec.docker_image`` with retry backoff, falling back to ``environment/Dockerfile``."""
    ref = spec.docker_image
    insp = run_cmd(["docker", "image", "inspect", ref], check=False)
    if insp.returncode == 0:
        return ref

    last_err = ""
    for attempt in range(4):
        res = run_cmd(["docker", "pull", "-q", ref], check=False)
        if res.returncode == 0:
            return ref
        last_err = res.stderr.strip() or res.stdout.strip()
        delay = (4.0 * (2 ** attempt)) if "429" in last_err or "toomanyrequests" in last_err.lower() else (2.0 * (attempt + 1))
        time.sleep(delay)

    dockerfile = spec.task_dir / "environment" / "Dockerfile"
    if dockerfile.is_file():
        local_tag = f"local/tbench-{spec.task_name}:build"
        bld = run_cmd(
            ["docker", "build", "-q", "-t", local_tag, str(spec.task_dir / "environment")],
            check=False,
        )
        if bld.returncode == 0:
            return local_tag
        last_err = f"{last_err}; docker build fallback: {bld.stderr.strip()}"

    raise RuntimeError(f"failed pulling or building image for {spec.task_name} ({ref}): {last_err}")


def inspect_oci_runtime_metadata(image_ref: str) -> tuple[str, dict[str, str], str]:
    """Extract ``(workdir, oci_env_dict, rootfs_digest)`` from ``docker image inspect``."""
    res = run_cmd(["docker", "image", "inspect", image_ref])
    info = json.loads(res.stdout)[0]
    cfg = info.get("Config") or {}
    workdir = str(cfg.get("WorkingDir") or "").strip() or "/app"
    env_list = cfg.get("Env") or []
    env_map: dict[str, str] = {}
    for item in env_list:
        if isinstance(item, str) and "=" in item:
            k, v = item.split("=", 1)
            env_map[k] = v
    layers = list((info.get("RootFS") or {}).get("Layers") or [])
    digest = hashlib.sha256("\n".join(layers).encode("utf-8")).hexdigest()
    return workdir, env_map, digest


def _resolve_inside_rootfs(rootfs_dir: pathlib.Path, rel_path: str) -> pathlib.Path:
    """Resolve ``rel_path`` under ``rootfs_dir`` without escaping via absolute symlinks."""
    cand = rootfs_dir / rel_path.lstrip("/")
    if cand.is_symlink():
        target = os.readlink(cand)
        if target.startswith("/"):
            cand = rootfs_dir / target.lstrip("/")
    return cand


def link_toolchain_binaries_into_usr_local_bin(
    rootfs_dir: pathlib.Path,
    oci_env: dict[str, str],
) -> None:
    """Expose non-standard OCI ``PATH`` executables in ``/usr/local/bin`` and ``/etc/profile.d``."""
    usr_local_bin = _resolve_inside_rootfs(rootfs_dir, "usr/local/bin")
    usr_bin = _resolve_inside_rootfs(rootfs_dir, "usr/bin")
    if not usr_local_bin.is_symlink():
        usr_local_bin.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(usr_local_bin, 0o755)
        except OSError:
            pass

    extra_dirs: list[str] = []
    for entry in (oci_env.get("PATH") or "").split(":"):
        clean = entry.strip().rstrip("/")
        if clean and clean.startswith("/") and clean not in STANDARD_PATH_DIRS and clean not in extra_dirs:
            extra_dirs.append(clean)

    for fallback_bin in (
        "/opt/conda/bin",
        "/opt/miniconda3/bin",
        "/usr/local/go/bin",
        "/usr/local/cargo/bin",
        "/root/.cargo/bin",
        "/root/.local/bin",
    ):
        if fallback_bin not in extra_dirs:
            extra_dirs.append(fallback_bin)

    for container_dir in extra_dirs:
        host_dir = _resolve_inside_rootfs(rootfs_dir, container_dir)
        if not host_dir.is_dir():
            continue
        try:
            entries = sorted(host_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for item in entries:
            name = item.name
            if not name or name.startswith("."):
                continue
            dst_local = usr_local_bin / name
            dst_usr = usr_bin / name
            if dst_local.exists() or dst_local.is_symlink() or dst_usr.exists() or dst_usr.is_symlink():
                continue
            try:
                st = item.lstat()
                if stat.S_ISLNK(st.st_mode) or (stat.S_ISREG(st.st_mode) and (st.st_mode & 0o111)):
                    os.symlink(f"{container_dir}/{name}", dst_local)
            except OSError:
                continue

    if oci_env:
        prof_dir = _resolve_inside_rootfs(rootfs_dir, "etc/profile.d")
        if not prof_dir.is_symlink():
            prof_dir.mkdir(parents=True, exist_ok=True)
            lines = ["#!/bin/sh"]
            for k, v in sorted(oci_env.items()):
                if _ENV_KEY_RE.match(k):
                    lines.append(f"export {k}={shlex.quote(v)}")
            prof_script = prof_dir / "90-tbench-oci-env.sh"
            prof_script.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.chmod(prof_script, 0o644)


def build_tbench_env_layer(
    image_ref: str,
    spec: TerminalBenchTaskSpec,
    oci_env: dict[str, str],
    rootfs_digest: str,
    stratabox_bin: pathlib.Path,
    agent_bin: pathlib.Path,
    static_sh: pathlib.Path | None,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    resume: bool,
) -> PublishedLayerMeta:
    """Export task container rootfs and publish ``tbench/env:<task_name>``."""
    env_layer_id = f"tbench/env:{spec.task_name}"
    if resume:
        existing = verify_five_file_layout(out_remote_dir, env_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            return existing

    stage_dir = PathTempGuard(work_dir, f"stage-tb-env-{spec.task_name[:28]}")
    cid = run_cmd(["docker", "create", image_ref]).stdout.strip()
    try:
        proc_exp = subprocess.Popen(
            ["docker", "export", cid],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        proc_tar = subprocess.Popen(
            ["tar", "-xf", "-", "-C", str(stage_dir.path)],
            stdin=proc_exp.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc_exp.stdout is not None:
            proc_exp.stdout.close()
        _, tar_err = proc_tar.communicate()
        exp_rc = proc_exp.wait()
        if exp_rc != 0 or proc_tar.returncode != 0:
            raise RuntimeError(
                f"docker export failed for {spec.task_name}: {tar_err.decode('utf-8', 'replace')}"
            )

        # Keep /tests empty in the base environment so test scripts live solely in the workspace layer
        remove_tree_clean(stage_dir.path / "tests")

        for rel, mode in (
            ("tests", 0o755),
            ("logs/verifier", 0o755),
            ("proc", 0o755),
            ("sys", 0o755),
            ("dev", 0o755),
            ("tmp", 0o1777),
            ("var/tmp", 0o1777),
            ("root", 0o700),
            ("workspace", 0o755),
            (".stratabox/bin", 0o755),
            ("sbin", 0o755),
        ):
            d = _resolve_inside_rootfs(stage_dir.path, rel)
            if not d.is_symlink():
                d.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(d, mode)
                except OSError:
                    pass

        link_toolchain_binaries_into_usr_local_bin(stage_dir.path, oci_env)

        dst_agent = stage_dir.path / ".stratabox/bin/stratabox-agent"
        shutil.copy2(agent_bin, dst_agent)
        os.chmod(dst_agent, 0o555)

        sbin_dir = _resolve_inside_rootfs(stage_dir.path, "sbin")
        sbin_dir.mkdir(parents=True, exist_ok=True)
        sbin_agent = sbin_dir / "stratabox-agent"
        if sbin_agent.exists() or sbin_agent.is_symlink():
            sbin_agent.unlink()
        shutil.copy2(agent_bin, sbin_agent)
        os.chmod(sbin_agent, 0o755)

        dst_sh = stage_dir.path / ".stratabox/bin/sh"
        sh_src = static_sh if (static_sh and static_sh.is_file()) else agent_bin
        shutil.copy2(sh_src, dst_sh)
        os.chmod(dst_sh, 0o555)

        logical_bytes = dir_logical_size_bytes(stage_dir.path)
        return publish_directory_layer(
            stratabox_bin=stratabox_bin,
            source_dir=stage_dir.path,
            layer_id=env_layer_id,
            kind="base",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
            content_digest=rootfs_digest,
        )
    finally:
        run_cmd(["docker", "rm", "-f", cid], check=False)
        stage_dir.cleanup()


def build_tbench_workspace_layer(
    spec: TerminalBenchTaskSpec,
    stratabox_bin: pathlib.Path,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    resume: bool,
) -> PublishedLayerMeta:
    """Stage ``/tests/``, ``/instruction.md``, ``/task.toml``, and ``/logs/verifier/`` into ``tbench/ws:<task>``."""
    ws_layer_id = f"tbench/ws:{spec.task_name}"
    if resume:
        existing = verify_five_file_layout(out_remote_dir, ws_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            return existing

    stage_dir = PathTempGuard(work_dir, f"stage-tb-ws-{spec.task_name[:28]}")
    try:
        src_tests = spec.task_dir / "tests"
        dst_tests = stage_dir.path / "tests"
        shutil.copytree(src_tests, dst_tests, symlinks=True)
        for sh_file in dst_tests.rglob("*.sh"):
            if sh_file.is_file() and not sh_file.is_symlink():
                os.chmod(sh_file, 0o755)

        instr_src = spec.task_dir / "instruction.md"
        if instr_src.is_file():
            shutil.copy2(instr_src, stage_dir.path / "instruction.md")
        else:
            (stage_dir.path / "instruction.md").write_text("", encoding="utf-8")

        toml_src = spec.task_dir / "task.toml"
        if toml_src.is_file():
            shutil.copy2(toml_src, stage_dir.path / "task.toml")

        logs_verif = stage_dir.path / "logs" / "verifier"
        logs_verif.mkdir(parents=True, exist_ok=True)
        os.chmod(stage_dir.path / "logs", 0o755)
        os.chmod(logs_verif, 0o755)

        logical_bytes = dir_logical_size_bytes(stage_dir.path)
        return publish_directory_layer(
            stratabox_bin=stratabox_bin,
            source_dir=stage_dir.path,
            layer_id=ws_layer_id,
            kind="workspace",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
        )
    finally:
        stage_dir.cleanup()


# ------------------------------------------------------------------------------
# Binary Discovery, Export Metadata, and Dataset Card Rendering
# ------------------------------------------------------------------------------

def _candidate_target_dirs() -> list[pathlib.Path]:
    dirs: list[pathlib.Path] = []
    env_td = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if env_td:
        dirs.append(pathlib.Path(env_td))
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    dirs.append(repo_root / "target")
    cwd_target = pathlib.Path.cwd() / "target"
    if cwd_target not in dirs:
        dirs.append(cwd_target)
    return dirs


def resolve_stratabox_binary(explicit: str | None) -> pathlib.Path:
    if explicit:
        found = shutil.which(explicit)
        cand = pathlib.Path(found) if found else pathlib.Path(explicit)
        if cand.is_file():
            return cand.resolve()
        raise FileNotFoundError(f"stratabox binary not found: {explicit}")

    for name in ("stratabox", "stratabox-daemon"):
        found = shutil.which(name)
        if found and pathlib.Path(found).is_file():
            return pathlib.Path(found).resolve()

    for tdir in _candidate_target_dirs():
        for profile in ("release", "debug"):
            for name in ("stratabox", "stratabox-daemon"):
                cand = tdir / profile / name
                if cand.is_file():
                    return cand.resolve()

    for sys_path in ("/usr/local/bin/stratabox", "/usr/bin/stratabox"):
        cand = pathlib.Path(sys_path)
        if cand.is_file():
            return cand.resolve()

    raise FileNotFoundError("unable to locate 'stratabox' binary; pass --stratabox-bin or add it to PATH")


def resolve_agent_binary(explicit: str | None) -> pathlib.Path:
    if explicit:
        found = shutil.which(explicit)
        cand = pathlib.Path(found) if found else pathlib.Path(explicit)
        if cand.is_file():
            return cand.resolve()
        raise FileNotFoundError(f"stratabox-agent binary not found: {explicit}")

    env_bin = os.environ.get("STRATABOX_AGENT_BIN", "").strip()
    if env_bin and pathlib.Path(env_bin).is_file():
        return pathlib.Path(env_bin).resolve()

    found_path = shutil.which("stratabox-agent")
    if found_path and pathlib.Path(found_path).is_file():
        return pathlib.Path(found_path).resolve()

    arch = os.uname().machine.lower()
    triples = (
        ("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl")
        if arch in ("aarch64", "arm64")
        else ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
    )
    tdirs = _candidate_target_dirs()
    for tdir in tdirs:
        for triple in triples:
            for profile in ("release", "debug"):
                cand = tdir / triple / profile / "stratabox-agent"
                if cand.is_file():
                    return cand.resolve()
    for tdir in tdirs:
        for profile in ("release", "debug"):
            cand = tdir / profile / "stratabox-agent"
            if cand.is_file():
                return cand.resolve()
    for sys_path in ("/usr/local/bin/stratabox-agent", "/usr/bin/stratabox-agent"):
        cand = pathlib.Path(sys_path)
        if cand.is_file():
            return cand.resolve()

    raise FileNotFoundError("unable to locate 'stratabox-agent' binary; pass --agent-bin or set STRATABOX_AGENT_BIN")


def cleanup_extraneous_export_dirs(out_remote_dir: pathlib.Path) -> None:
    for name in ("archives", "block_snapshots"):
        cand = out_remote_dir / name
        if cand.is_dir():
            try:
                if not any(cand.iterdir()):
                    cand.rmdir()
            except OSError:
                pass


def write_hf_gitattributes(out_remote_dir: pathlib.Path) -> pathlib.Path:
    attr_path = out_remote_dir / ".gitattributes"
    existing_lines: list[str] = []
    if attr_path.is_file():
        existing_lines = [ln.rstrip() for ln in attr_path.read_text(encoding="utf-8").splitlines()]
    for rule in HF_GITATTRIBUTES_RULES:
        if rule not in existing_lines:
            existing_lines.append(rule)
    content = "\n".join(existing_lines).strip() + "\n"
    tmp_path = out_remote_dir / ".gitattributes.tmp"
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, attr_path)
    return attr_path


def write_json_atomic(target_path: pathlib.Path, payload: dict[str, Any]) -> pathlib.Path:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.parent / f".{target_path.name}.tmp"
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, target_path)
    return target_path


def render_dataset_readme(index_payload: dict[str, Any]) -> str:
    dedup = index_payload["deduplication"]
    instances = index_payload["instances"]
    total_n = int(index_payload["instance_count"])
    agg_gib = int(dedup["aggregate_logical_image_bytes"]) / (1024 ** 3)
    erofs_gib = int(dedup["deduplicated_erofs_bytes"]) / (1024 ** 3)
    ratio = float(dedup["deduplication_ratio"])
    saved = float(dedup["bytes_saved_pct"])

    by_cat = collections.Counter(str(x["category"]) for x in instances)
    by_diff = collections.Counter(str(x["difficulty"]) for x in instances)
    cat_rows = "\n".join(f"| `{cat}` | `{cnt}` |" for cat, cnt in sorted(by_cat.items()))
    diff_rows = "\n".join(f"| `{diff}` | `{cnt}` |" for diff, cnt in sorted(by_diff.items()))

    return f"""---
license: apache-2.0
task_categories:
  - reinforcement-learning
  - text-generation
language:
  - en
tags:
  - stratabox
  - terminal-bench
  - harbor
  - erofs
  - agentic-rl
  - microvm
pretty_name: StrataBox Terminal-Bench 2.0 Contiguous EROFS Sandboxes
---

# StrataBox Terminal-Bench 2.0 EROFS Dataset (`harborframework/terminal-bench-2.0`)

Pre-built, 256 KiB-chunked 2-layer **EROFS** sandbox environments for all `{total_n}` tasks in [`harborframework/terminal-bench-2.0`](https://huggingface.co/datasets/harborframework/terminal-bench-2.0), supporting zero-conversion `hf://` HTTP Range on-demand paging across **StrataBox** `Container`, `MicroVm` (Firecracker), and `FullVm` (QEMU) backends.

## Two-Layer Anti-Contamination Design

Each Terminal-Bench 2.0 task is split into two composable EROFS layers so evaluation harnesses remain separated from the agent's base environment:

1. **Environment Base Layer (`tbench/env:<task_name>`)**: Full task container rootfs with all compilers, system packages, and static `stratabox-agent`, with `/tests` left empty as a clean mountpoint.
2. **Verifier Workspace Layer (`tbench/ws:<task_name>`)**: Task `/tests/test.sh` verifier suite, `/instruction.md`, `/task.toml`, and `/logs/verifier/`.

| Metric | Value |
| :--- | ---: |
| **Total Tasks** | `{total_n}` |
| **Unique Layers (`env` + `workspace`)** | `{dedup['unique_base_layers']} + {dedup['unique_workspace_layers']} = {dedup['total_unique_layers']}` |
| **Aggregate Logical Rootfs Footprint** | `{agg_gib:.2f} GiB` |
| **Compressed Contiguous EROFS Size** | `{erofs_gib:.2f} GiB` |
| **Compression Ratio / Space Saved** | `{ratio:.2f}x` (`{saved:.2f}%` saved) |

## Task Breakdown

### By Category
| Category | Tasks |
| :--- | ---: |
{cat_rows}

### By Difficulty
| Difficulty | Tasks |
| :--- | ---: |
{diff_rows}

## Quickstart (`hf://` On-Demand Streaming)

```bash
STRATABOX_REMOTE_URI="hf://datasets/stratabox/terminal-bench-erofs" \\
  ./target/release/stratabox cluster --listen 127.0.0.1:18080 --edges 1

STRATABOX_REMOTE_URI="hf://datasets/stratabox/terminal-bench-erofs" \\
  python3 examples/terminal_bench_boot_demo.py
```
"""


# ------------------------------------------------------------------------------
# CLI Entrypoint
# ------------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Package Harbor Terminal-Bench 2.0 tasks into 2-layer contiguous EROFS datasets."
    )
    parser.add_argument(
        "--out-remote-dir",
        required=True,
        help="Destination directory for contiguous EROFS blobs/, layers/, index.json, and README.md",
    )
    parser.add_argument(
        "--index-relpath",
        default="index.json",
        help="Relative path for output index JSON inside out-remote-dir (default: index.json)",
    )
    parser.add_argument(
        "--existing-index",
        default=None,
        help="Optional existing index.json path for zero-pull resume across scratch cleanups",
    )
    parser.add_argument(
        "--work-dir",
        default="/var/tmp/stratabox-tbench-work",
        help="Scratch directory on local disk for repository checkout and layer staging",
    )
    parser.add_argument("--stratabox-bin", default=None, help="Optional path to stratabox CLI binary")
    parser.add_argument("--agent-bin", default=None, help="Optional path to static musl stratabox-agent binary")
    parser.add_argument("--static-sh", default="/bin/busybox", help="Static shell binary staged at /.stratabox/bin/sh")
    parser.add_argument("--dataset", default=DEFAULT_DATASET)
    parser.add_argument(
        "--local-tasks-dir",
        default=None,
        help="Optional pre-downloaded terminal-bench-2.0 directory",
    )
    parser.add_argument(
        "--max-instances",
        type=int,
        default=0,
        help="Maximum tasks to package (0 packages all 89 tasks)",
    )
    parser.add_argument("--batch-size", type=int, default=12)
    parser.add_argument("--pull-jobs", type=int, default=4)
    parser.add_argument("--publish-jobs", type=int, default=8)
    parser.add_argument(
        "--readme-out",
        default=None,
        help="Output path for generated Hugging Face README.md (defaults to <out-remote-dir>/README.md)",
    )
    parser.add_argument(
        "--stats-out",
        default=None,
        help="Optional JSON path for build and compression summary statistics",
    )
    parser.add_argument(
        "--no-resume",
        action="store_true",
        help="Rebuild layers even when valid 5-file outputs already exist in out-remote-dir",
    )
    parser.add_argument(
        "--skip-pull-failures",
        action="store_true",
        help="Continue packaging remaining tasks if a task image fails both pull and local Dockerfile build",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    t_start = time.monotonic()

    out_remote_dir = pathlib.Path(args.out_remote_dir).resolve()
    work_dir = pathlib.Path(args.work_dir).resolve()
    out_remote_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    index_rel = args.index_relpath.lstrip("/")

    stratabox_bin = resolve_stratabox_binary(args.stratabox_bin)
    agent_bin = resolve_agent_binary(args.agent_bin)
    static_sh = pathlib.Path(args.static_sh) if args.static_sh else None
    resume = not args.no_resume

    existing_records_by_name: dict[str, dict[str, Any]] = {}
    if resume:
        cand_idx = pathlib.Path(args.existing_index) if args.existing_index else (out_remote_dir / index_rel)
        if cand_idx.is_file():
            try:
                prev_doc = json.loads(cand_idx.read_text(encoding="utf-8"))
                for rec in prev_doc.get("instances") or []:
                    if isinstance(rec, dict) and rec.get("task_name"):
                        existing_records_by_name[str(rec["task_name"])] = rec
            except (OSError, ValueError):
                pass

    print(f"[1/4] Discovering tasks in {args.dataset}...", flush=True)
    specs = discover_terminal_bench_tasks(
        dataset=args.dataset,
        work_dir=work_dir,
        local_tasks_dir=args.local_tasks_dir,
        max_instances=args.max_instances,
    )
    if not specs:
        raise RuntimeError(f"zero Terminal-Bench tasks found in {args.dataset}")

    cat_counts = collections.Counter(s.category for s in specs)
    print(f"      Discovered {len(specs)} tasks across categories {dict(sorted(cat_counts.items()))}", flush=True)

    meta_cache_dir = work_dir / "task_meta_cache"
    meta_cache_dir.mkdir(parents=True, exist_ok=True)

    env_catalog: dict[str, PublishedLayerMeta] = {}
    ws_catalog: dict[str, PublishedLayerMeta] = {}
    records_by_name: dict[str, dict[str, Any]] = {}
    skipped_tasks: list[dict[str, str]] = []

    batch_size = max(1, args.batch_size)
    total_batches = (len(specs) + batch_size - 1) // batch_size

    for batch_idx in range(total_batches):
        batch = specs[batch_idx * batch_size : (batch_idx + 1) * batch_size]

        # Fast-path resume: skip docker pull completely for tasks whose env + ws layers & cached OCI metadata exist
        need_pull: list[TerminalBenchTaskSpec] = []
        for sp in batch:
            env_lid = f"tbench/env:{sp.task_name}"
            ws_lid = f"tbench/ws:{sp.task_name}"
            cache_f = meta_cache_dir / f"{sp.task_name}.json"
            cached_rec: dict[str, Any] | None = None
            if resume:
                if cache_f.is_file():
                    cached_rec = json.loads(cache_f.read_text(encoding="utf-8"))
                elif sp.task_name in existing_records_by_name:
                    cached_rec = dict(existing_records_by_name[sp.task_name])
            if resume and cached_rec is not None:
                ex_env = verify_five_file_layout(out_remote_dir, env_lid)
                ex_ws = verify_five_file_layout(out_remote_dir, ws_lid)
                if ex_env is not None and ex_env.logical_bytes > 0 and ex_ws is not None:
                    cached_rec["logical_image_bytes"] = ex_env.logical_bytes + ex_ws.logical_bytes
                    env_catalog[env_lid] = ex_env
                    ws_catalog[ws_lid] = ex_ws
                    records_by_name[sp.task_name] = cached_rec
                    continue
            need_pull.append(sp)

        if not need_pull:
            print(
                f"[2/4] Batch {batch_idx + 1}/{total_batches}: all {len(batch)} tasks resumed from existing EROFS layers.",
                flush=True,
            )
            continue

        print(
            f"[2/4] Batch {batch_idx + 1}/{total_batches}: pulling {len(need_pull)} task images (workers={args.pull_jobs})...",
            flush=True,
        )
        pulled_refs: dict[str, str] = {}
        oci_infos: dict[str, tuple[str, dict[str, str], str]] = {}
        ready_specs: list[TerminalBenchTaskSpec] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.pull_jobs)) as pool:
            fut_map = {pool.submit(pull_or_build_task_image, sp): sp for sp in need_pull}
            for fut in concurrent.futures.as_completed(fut_map):
                sp = fut_map[fut]
                try:
                    ref = fut.result()
                    pulled_refs[sp.task_name] = ref
                    oci_infos[sp.task_name] = inspect_oci_runtime_metadata(ref)
                    ready_specs.append(sp)
                except Exception as exc:
                    if not args.skip_pull_failures:
                        raise
                    print(f"      [warn] skipping {sp.task_name}: {exc}", file=sys.stderr, flush=True)
                    skipped_tasks.append({"task_name": sp.task_name, "error": str(exc)})

        if not ready_specs:
            continue

        def _export_pair(sp: TerminalBenchTaskSpec) -> tuple[PublishedLayerMeta, PublishedLayerMeta, dict[str, Any]]:
            ref = pulled_refs[sp.task_name]
            workdir, oci_env, r_digest = oci_infos[sp.task_name]
            env_m = build_tbench_env_layer(
                image_ref=ref,
                spec=sp,
                oci_env=oci_env,
                rootfs_digest=r_digest,
                stratabox_bin=stratabox_bin,
                agent_bin=agent_bin,
                static_sh=static_sh,
                work_dir=work_dir,
                out_remote_dir=out_remote_dir,
                resume=resume,
            )
            ws_m = build_tbench_workspace_layer(
                spec=sp,
                stratabox_bin=stratabox_bin,
                work_dir=work_dir,
                out_remote_dir=out_remote_dir,
                resume=resume,
            )
            rec: dict[str, Any] = {
                "instance_id": sp.task_name,
                "task_name": sp.task_name,
                "category": sp.category,
                "difficulty": sp.difficulty,
                "tags": list(sp.tags),
                "docker_image": sp.docker_image,
                "base_layer": env_m.layer_id,
                "toolkit_layers": [],
                "workspace_layer": ws_m.layer_id,
                "target_file": "/tests/test.sh",
                "test_cmd": DEFAULT_TEST_CMD,
                "workdir": workdir,
                "cpus": sp.cpus,
                "memory_mb": sp.memory_mb,
                "storage_mb": sp.storage_mb,
                "agent_timeout_sec": sp.agent_timeout_sec,
                "verifier_timeout_sec": sp.verifier_timeout_sec,
                "network_mode": sp.network_mode,
                "oci_env": oci_env,
                "logical_image_bytes": env_m.logical_bytes + ws_m.logical_bytes,
            }
            cache_f = meta_cache_dir / f"{sp.task_name}.json"
            write_json_atomic(cache_f, rec)
            return env_m, ws_m, rec

        print(
            f"[3/4] Batch {batch_idx + 1}/{total_batches}: publishing {len(ready_specs)} env + workspace layer pairs (workers={args.publish_jobs})...",
            flush=True,
        )
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.publish_jobs)) as pool:
                exp_futs = {pool.submit(_export_pair, sp): sp for sp in ready_specs}
                for fut in concurrent.futures.as_completed(exp_futs):
                    sp = exp_futs[fut]
                    env_m, ws_m, rec = fut.result()
                    env_catalog[env_m.layer_id] = env_m
                    ws_catalog[ws_m.layer_id] = ws_m
                    records_by_name[sp.task_name] = rec
        finally:
            unique_refs = sorted(set(pulled_refs.values()))
            if unique_refs:
                run_cmd(["docker", "image", "rm", "-f", *unique_refs], check=False)
            run_cmd(["docker", "image", "prune", "-f"], check=False)

    cleanup_extraneous_export_dirs(out_remote_dir)

    instance_records = [records_by_name[sp.task_name] for sp in specs if sp.task_name in records_by_name]
    all_layers: dict[str, PublishedLayerMeta] = {}
    all_layers.update(env_catalog)
    all_layers.update(ws_catalog)

    aggregate_logical_bytes = sum(int(r["logical_image_bytes"]) for r in instance_records)
    dedup_erofs_bytes = sum(m.erofs_total_bytes for m in all_layers.values())
    dedup_ratio = (
        round(aggregate_logical_bytes / dedup_erofs_bytes, 4) if dedup_erofs_bytes > 0 else 0.0
    )
    saved_pct = (
        round((1.0 - (dedup_erofs_bytes / aggregate_logical_bytes)) * 100.0, 2)
        if aggregate_logical_bytes > 0
        else 0.0
    )

    layers_json = {
        lid: {
            "layer_id": m.layer_id,
            "kind": m.kind,
            "slug": m.slug,
            "blob_slug": m.blob_slug,
            "logical_bytes": m.logical_bytes,
            "meta_size_bytes": m.meta_size_bytes,
            "blob_size_bytes": m.blob_size_bytes,
            "chunk_count": m.chunk_count,
            "sha256": m.sha256,
            **({"content_digest": m.content_digest} if m.content_digest else {}),
        }
        for lid, m in sorted(all_layers.items())
    }

    index_payload: dict[str, Any] = {
        "schema_version": 1,
        "dataset": args.dataset,
        "instance_count": len(instance_records),
        "categories": sorted({str(r["category"]) for r in instance_records}),
        "deduplication": {
            "total_instances": len(instance_records),
            "unique_base_layers": len(env_catalog),
            "unique_toolkit_layers": 0,
            "unique_workspace_layers": len(ws_catalog),
            "total_unique_layers": len(all_layers),
            "aggregate_logical_image_bytes": aggregate_logical_bytes,
            "deduplicated_erofs_bytes": dedup_erofs_bytes,
            "deduplication_ratio": dedup_ratio,
            "bytes_saved_pct": saved_pct,
        },
        "layers": layers_json,
        "instances": instance_records,
    }

    write_hf_gitattributes(out_remote_dir)
    index_path = write_json_atomic(out_remote_dir / index_rel, index_payload)

    readme_path = pathlib.Path(args.readme_out) if args.readme_out else (out_remote_dir / "README.md")
    readme_tmp = readme_path.parent / f".{readme_path.name}.tmp"
    readme_path.parent.mkdir(parents=True, exist_ok=True)
    readme_tmp.write_text(render_dataset_readme(index_payload), encoding="utf-8")
    os.replace(readme_tmp, readme_path)

    elapsed = round(time.monotonic() - t_start, 2)
    if args.stats_out:
        write_json_atomic(
            pathlib.Path(args.stats_out),
            {
                "dataset": args.dataset,
                "instance_count": len(instance_records),
                "skipped_count": len(skipped_tasks),
                "skipped_tasks": skipped_tasks,
                "categories": dict(sorted(collections.Counter(r["category"] for r in instance_records).items())),
                "difficulties": dict(sorted(collections.Counter(r["difficulty"] for r in instance_records).items())),
                "index_size_bytes": index_path.stat().st_size,
                "deduplication": index_payload["deduplication"],
                "elapsed_s": elapsed,
            },
        )

    print(
        f"[4/4] Completed {len(instance_records)} Terminal-Bench tasks in {elapsed:.1f}s -> {index_path}\n"
        f"      Unique layers: {len(env_catalog)} env bases + {len(ws_catalog)} workspaces = {len(all_layers)}\n"
        f"      Logical rootfs sum: {aggregate_logical_bytes / (1024 ** 3):.2f} GiB | "
        f"Contiguous EROFS: {dedup_erofs_bytes / (1024 ** 3):.2f} GiB ({dedup_ratio:.2f}x, {saved_pct:.2f}% saved)",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
