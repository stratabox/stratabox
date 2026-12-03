#!/usr/bin/env python3
"""Convert SWE-bench Verified evaluation images into 3-layer EROFS datasets.

Decomposes all 500 ``princeton-nlp/SWE-bench_Verified`` container images across
all 12 repositories into three composable OverlayFS tiers published with
``stratabox layer publish-dir``:

1. ``swebench/base:ubuntu22`` (``--kind base``): shared Ubuntu 22.04 rootfs with
   ``/opt/miniconda3`` and ``/testbed`` stripped to empty mountpoints and the
   static ``stratabox-agent`` installed under ``/.stratabox/bin``.
2. ``swebench/tk:<repo>-<env_key>`` (``--kind toolkit``): deduplicated Conda
   toolchains rooted at ``/opt/miniconda3``, published once per unique
   environment key across all selected instances.
3. ``swebench/ws:<instance_id>`` (``--kind workspace``): per-instance repository
   checkouts rooted at ``/testbed``.

Emits ``<out_remote_dir>/index.json`` mapping each ``instance_id`` to its layer
triplet, target source path, evaluation test command, logical image size, and
dataset-wide deduplication statistics.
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
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_DATASET = "princeton-nlp/SWE-bench_Verified"
DEFAULT_SPLIT = "test"
DEFAULT_REPOS = (
    "astropy/astropy",
    "django/django",
    "matplotlib/matplotlib",
    "mwaskom/seaborn",
    "pallets/flask",
    "psf/requests",
    "pydata/xarray",
    "pylint-dev/pylint",
    "pytest-dev/pytest",
    "scikit-learn/scikit-learn",
    "sphinx-doc/sphinx",
    "sympy/sympy",
)
DEFAULT_MAX_INSTANCES = 500
DEFAULT_BASE_LAYER = "swebench/base:ubuntu22"
HF_ROWS_ENDPOINT = "https://datasets-server.huggingface.co/rows"

PRIMARY_IMAGE_TEMPLATE = "ghcr.io/epoch-research/swe-bench.eval.x86_64.{instance_id}:latest"
FALLBACK_IMAGE_TEMPLATE = "swebench/sweb.eval.x86_64.{instance_id_1776}:latest"

_DIFF_GIT_RE = re.compile(r"^diff --git a/(\S+) b/(\S+)$", re.MULTILINE)
_DIFF_OLD_RE = re.compile(r"^--- a/(\S+)$", re.MULTILINE)
_DIFF_NEW_RE = re.compile(r"^\+\+\+ b/(\S+)$", re.MULTILINE)


@dataclasses.dataclass(frozen=True)
class SweBenchTask:
    instance_id: str
    repo: str
    version: str
    base_commit: str
    env_commit: str
    patch: str
    test_patch: str
    fail_to_pass: str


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
            p = base / dname
            try:
                st = p.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                total += st.st_size
    return total


def compute_conda_content_digest(miniconda_dir: pathlib.Path) -> str:
    """Compute a deterministic SHA-256 digest over Conda package manifests."""
    hasher = hashlib.sha256()
    meta_dirs = [
        miniconda_dir / "conda-meta",
        miniconda_dir / "envs" / "testbed" / "conda-meta",
    ]
    found_any = False
    for mdir in meta_dirs:
        if not mdir.is_dir():
            continue
        for entry in sorted(mdir.iterdir(), key=lambda p: p.name):
            if entry.is_file() and entry.suffix == ".json":
                found_any = True
                hasher.update(entry.name.encode("utf-8"))
                hasher.update(b"\0")
                try:
                    doc = json.loads(entry.read_text(encoding="utf-8", errors="replace"))
                    spec = f"{doc.get('name', '')}=={doc.get('version', '')}:{doc.get('build', '')}"
                    hasher.update(spec.encode("utf-8"))
                except ValueError:
                    hasher.update(entry.read_bytes())
                hasher.update(b"\n")
    if not found_any:
        for dirpath, _, filenames in os.walk(miniconda_dir, followlinks=False):
            rel_dir = os.path.relpath(dirpath, miniconda_dir)
            for fname in sorted(filenames):
                hasher.update(f"{rel_dir}/{fname}\n".encode("utf-8"))
    return hasher.hexdigest()


def parse_patch_candidates(patch_text: str) -> list[str]:
    """Extract candidate repository-relative paths modified by a unified diff."""
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        cleaned = raw.strip().lstrip("/")
        if not cleaned or cleaned == "dev/null" or cleaned.startswith(("a/", "b/")):
            return
        if cleaned not in seen:
            seen.add(cleaned)
            candidates.append(cleaned)

    for match in _DIFF_OLD_RE.finditer(patch_text):
        _add(match.group(1))
    for match in _DIFF_GIT_RE.finditer(patch_text):
        _add(match.group(1))
        _add(match.group(2))
    for match in _DIFF_NEW_RE.finditer(patch_text):
        _add(match.group(1))
    return candidates


def resolve_target_file(task: SweBenchTask, testbed_dir: pathlib.Path) -> str:
    """Select a verified source file inside ``testbed_dir`` for ``task``."""
    for cand in parse_patch_candidates(task.patch):
        if (testbed_dir / cand).is_file():
            return cand
    for cand in parse_patch_candidates(task.test_patch):
        if (testbed_dir / cand).is_file():
            return cand
    for dirpath, dirnames, filenames in os.walk(testbed_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for fname in sorted(filenames):
            if fname.endswith(".py"):
                full = pathlib.Path(dirpath) / fname
                if full.is_file():
                    return full.relative_to(testbed_dir).as_posix()
    raise RuntimeError(f"no source file located in /testbed for {task.instance_id}")


def _extract_test_directives(task: SweBenchTask) -> list[str]:
    """Extract repository-relative test file paths from ``test_patch`` or ``FAIL_TO_PASS``."""
    patch_files = parse_patch_candidates(task.test_patch)
    test_files = [
        p
        for p in patch_files
        if p.endswith(".py")
        and (
            p.startswith("tests/")
            or "/tests/" in p
            or pathlib.PurePosixPath(p).name.startswith("test_")
            or pathlib.PurePosixPath(p).name.endswith("_test.py")
        )
    ]
    if not test_files:
        test_files = [p for p in patch_files if p.endswith(".py")]
    if test_files:
        return test_files

    raw_f2p = task.fail_to_pass.strip()
    if raw_f2p:
        try:
            parsed = json.loads(raw_f2p)
            if isinstance(parsed, list):
                out = [str(x).split("::")[0].strip() for x in parsed if str(x).strip()]
                return [x for x in dict.fromkeys(out) if x]
        except ValueError:
            return [raw_f2p.split("::")[0].strip()]
    return []


def build_test_command(task: SweBenchTask) -> str:
    """Construct the canonical evaluation command for any of the 12 SWE-bench Verified repos."""
    directives = _extract_test_directives(task)
    env_bin = "/opt/miniconda3/envs/testbed/bin"

    if task.repo == "django/django":
        modules: list[str] = []
        for p in directives:
            mod = p
            if mod.startswith("tests/"):
                mod = mod[len("tests/") :]
            if mod.endswith(".py"):
                mod = mod[:-3]
            mod = mod.replace("/", ".")
            if mod and mod not in modules:
                modules.append(mod)
        joined = " ".join(modules[:8]) if modules else "auth_tests"
        return (
            f"{env_bin}/python ./tests/runtests.py --verbosity 2 "
            f"--settings=test_sqlite --parallel 1 {joined}"
        )

    if task.repo == "sympy/sympy":
        joined = " ".join(directives[:8]) if directives else "sympy/core/tests"
        return (
            "PYTHONWARNINGS=ignore::UserWarning,ignore::SyntaxWarning "
            f"{env_bin}/python bin/test -C --verbose {joined}"
        )

    if task.repo == "sphinx-doc/sphinx":
        joined = " ".join(directives[:8]) if directives else "tests"
        return (
            f"PATH={env_bin}:/opt/miniconda3/bin:$PATH "
            f"{env_bin}/tox --current-env -epy39 -v -- {joined}"
        )

    if task.repo == "astropy/astropy":
        joined = " ".join(directives[:8]) if directives else "astropy"
        return f"{env_bin}/pytest -rA -vv -o console_output_style=classic --tb=no {joined}"

    if task.repo == "mwaskom/seaborn":
        joined = " ".join(directives[:8]) if directives else "tests"
        return f"{env_bin}/pytest --no-header -rA {joined}"

    if task.repo in (
        "matplotlib/matplotlib",
        "scikit-learn/scikit-learn",
        "pylint-dev/pylint",
    ):
        joined = " ".join(directives[:8])
        return f"{env_bin}/pytest --no-header -rA --tb=no -p no:cacheprovider {joined}".strip()

    joined = " ".join(directives[:8])
    return f"{env_bin}/pytest -rA {joined}".strip()


def load_swebench_rows(
    dataset: str,
    split: str,
    metadata_file: str | None,
) -> list[dict[str, Any]]:
    """Load SWE-bench metadata from a local file, HF Parquet hub, or HF Datasets Server."""
    if metadata_file:
        path = pathlib.Path(metadata_file)
        if path.suffix == ".parquet":
            import pyarrow.parquet as pq  # type: ignore[import-not-found]

            return list(pq.read_table(path).to_pylist())
        if path.suffix == ".jsonl":
            return [
                json.loads(line)
                for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        doc = json.loads(path.read_text(encoding="utf-8"))
        return list(doc["rows"] if isinstance(doc, dict) and "rows" in doc else doc)

    try:
        from huggingface_hub import HfApi, hf_hub_download  # type: ignore[import-not-found]
        import pyarrow.parquet as pq  # type: ignore[import-not-found]

        api = HfApi()
        repo_files = api.list_repo_files(repo_id=dataset, repo_type="dataset")
        split_parquets = sorted(
            f
            for f in repo_files
            if f.endswith(".parquet")
            and (f"/{split}-" in f"/{f}" or f.startswith(f"{split}/") or f"/{split}/" in f)
        )
        if not split_parquets:
            split_parquets = sorted(f for f in repo_files if f.endswith(".parquet"))
        if split_parquets:
            loaded: list[dict[str, Any]] = []
            for rel_file in split_parquets:
                local_pq = hf_hub_download(
                    repo_id=dataset,
                    filename=rel_file,
                    repo_type="dataset",
                )
                loaded.extend(pq.read_table(local_pq).to_pylist())
            if loaded:
                return loaded
    except Exception:
        pass

    rows: list[dict[str, Any]] = []
    offset = 0
    page_size = 100
    base_url = os.environ.get("HF_DATASETS_SERVER", HF_ROWS_ENDPOINT)
    headers = {"User-Agent": "stratabox-swebench-pack/1.0"}
    hf_tok = os.environ.get("HF_TOKEN", "").strip()
    if hf_tok:
        headers["Authorization"] = f"Bearer {hf_tok}"

    while True:
        query = urllib.parse.urlencode(
            {
                "dataset": dataset,
                "config": "default",
                "split": split,
                "offset": offset,
                "length": page_size,
            }
        )
        payload: dict[str, Any] = {}
        for attempt in range(4):
            req = urllib.request.Request(f"{base_url}?{query}", headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                break
            except Exception:
                if attempt == 3:
                    raise
                time.sleep(2.0 * (attempt + 1))
        batch = [item["row"] for item in payload.get("rows", [])]
        if not batch:
            break
        rows.extend(batch)
        offset += len(batch)
        total = int(payload.get("num_rows_total", 0))
        if total and offset >= total:
            break
    return rows


def select_balanced_tasks(
    rows: list[dict[str, Any]],
    repos: tuple[str, ...],
    max_instances: int,
) -> list[SweBenchTask]:
    """Select up to ``max_instances`` tasks interleaved across ``repos``.

    Within each repository, instances from higher-frequency Conda environment
    versions are prioritized first to reflect realistic multi-task environment
    sharing while preserving representation across every target repository.
    """
    repo_set = set(repos)
    grouped: dict[str, list[SweBenchTask]] = collections.defaultdict(list)
    env_freq: collections.Counter[tuple[str, str, str]] = collections.Counter()

    parsed_tasks: list[SweBenchTask] = []
    for r in rows:
        repo = str(r.get("repo", ""))
        if repo not in repo_set:
            continue
        task = SweBenchTask(
            instance_id=str(r["instance_id"]),
            repo=repo,
            version=str(r.get("version", "")),
            base_commit=str(r.get("base_commit", "")),
            env_commit=str(r.get("environment_setup_commit", "")),
            patch=str(r.get("patch", "")),
            test_patch=str(r.get("test_patch", "")),
            fail_to_pass=str(r.get("FAIL_TO_PASS", "")),
        )
        parsed_tasks.append(task)
        env_freq[(task.repo, task.version, task.env_commit)] += 1

    for task in parsed_tasks:
        grouped[task.repo].append(task)

    ordered_queues: list[collections.deque[SweBenchTask]] = []
    for repo in repos:
        items = grouped.get(repo, [])
        items.sort(
            key=lambda t: (
                -env_freq[(t.repo, t.version, t.env_commit)],
                t.version,
                t.instance_id,
            )
        )
        if items:
            ordered_queues.append(collections.deque(items))

    selected: list[SweBenchTask] = []
    while ordered_queues and len(selected) < max_instances:
        next_queues: list[collections.deque[SweBenchTask]] = []
        for q in ordered_queues:
            if q and len(selected) < max_instances:
                selected.append(q.popleft())
            if q:
                next_queues.append(q)
        ordered_queues = next_queues
    return selected


def run_cmd(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def pull_instance_image(
    instance_id: str,
    primary_template: str,
    fallback_template: str,
) -> str:
    """Pull a SWE-bench evaluation image, trying GHCR first then Docker Hub."""
    id_1776 = instance_id.replace("__", "_1776_")
    candidates = [
        primary_template.format(instance_id=instance_id, instance_id_1776=id_1776),
        fallback_template.format(instance_id=instance_id, instance_id_1776=id_1776),
    ]
    last_err = ""
    for ref in candidates:
        if not ref:
            continue
        insp = run_cmd(["docker", "image", "inspect", ref], check=False)
        if insp.returncode == 0:
            return ref
        for attempt in range(3):
            res = run_cmd(["docker", "pull", "-q", ref], check=False)
            if res.returncode == 0:
                return ref
            last_err = res.stderr.strip() or res.stdout.strip()
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"failed pulling image for {instance_id}: {last_err}")


def inspect_toolkit_key(image_ref: str, task: SweBenchTask) -> tuple[str, str]:
    """Derive ``(toolkit_layer_id, env_fingerprint)`` from OCI labels and DiffIDs."""
    res = run_cmd(["docker", "image", "inspect", image_ref])
    info = json.loads(res.stdout)[0]
    labels = (info.get("Config") or {}).get("Labels") or {}
    env_img = str(labels.get("swe-bench.env_image", "")).strip()
    layers = list((info.get("RootFS") or {}).get("Layers") or [])

    if env_img and "." in env_img:
        env_hash = env_img.rsplit(".", 1)[-1].split(":")[0][:10]
    elif len(layers) > 2:
        joined = "\n".join(layers[:-2]).encode("utf-8")
        env_hash = hashlib.sha256(joined).hexdigest()[:10]
    else:
        raw = f"{task.repo}:{task.version}:{task.env_commit}".encode("utf-8")
        env_hash = hashlib.sha256(raw).hexdigest()[:10]

    repo_short = task.repo.split("/")[-1].lower()
    ver_slug = re.sub(r"[^a-zA-Z0-9._-]", "_", task.version or "default")
    layer_id = f"swebench/tk:{repo_short}-{ver_slug}-{env_hash}"
    return layer_id, env_img or env_hash


def verify_five_file_layout(out_remote_dir: pathlib.Path, layer_id: str) -> PublishedLayerMeta | None:
    """Validate the 5-file contiguous blob layout for ``layer_id`` if already present."""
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
        raise RuntimeError(
            f"unexpected chunk files in contiguous export {blob_dir}: {leftover_chunks[:3]}"
        )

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
    """Invoke ``stratabox layer publish-dir`` and verify its 5-file contiguous output."""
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


def prepare_pytest_wheelhouse(image_ref: str, wheel_dir: pathlib.Path) -> None:
    """Cache pure-Python pytest wheels once for Miniconda root environments."""
    if wheel_dir.is_dir() and list(wheel_dir.glob("pytest-*.whl")):
        return
    wheel_dir.mkdir(parents=True, exist_ok=True)
    run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{wheel_dir}:/wheels",
            image_ref,
            "/opt/miniconda3/bin/pip",
            "download",
            "-q",
            "--only-binary=:all:",
            "-d",
            "/wheels",
            "pytest",
        ]
    )


def build_base_layer(
    image_ref: str,
    stratabox_bin: pathlib.Path,
    agent_bin: pathlib.Path,
    static_sh: pathlib.Path | None,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    base_layer_id: str,
    resume: bool,
) -> PublishedLayerMeta:
    """Extract Ubuntu base rootfs minus ``/opt/miniconda3`` and ``/testbed``."""
    if resume:
        existing = verify_five_file_layout(out_remote_dir, base_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            return existing

    stage_dir = PathTempGuard(work_dir, "stage-base")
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
            raise RuntimeError(f"docker export base failed: {tar_err.decode('utf-8', 'replace')}")

        for stripped in ("opt/miniconda3", "testbed"):
            target = stage_dir.path / stripped
            remove_tree_clean(target)
            target.mkdir(parents=True, exist_ok=True)
            os.chmod(target, 0o755)

        for rel, mode in (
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
            d = stage_dir.path / rel
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, mode)

        dst_agent = stage_dir.path / ".stratabox/bin/stratabox-agent"
        shutil.copy2(agent_bin, dst_agent)
        os.chmod(dst_agent, 0o555)

        sbin_agent = stage_dir.path / "sbin/stratabox-agent"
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
            layer_id=base_layer_id,
            kind="base",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
        )
    finally:
        run_cmd(["docker", "rm", "-f", cid], check=False)
        stage_dir.cleanup()


def build_toolkit_layer(
    image_ref: str,
    toolkit_layer_id: str,
    stratabox_bin: pathlib.Path,
    wheel_dir: pathlib.Path,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    ensure_pytest: bool,
    resume: bool,
) -> PublishedLayerMeta:
    """Extract ``/opt/miniconda3`` for a unique Conda environment and publish it."""
    if resume:
        existing = verify_five_file_layout(out_remote_dir, toolkit_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            return existing

    stage_dir = PathTempGuard(work_dir, "stage-tk")
    (stage_dir.path / "opt").mkdir(parents=True, exist_ok=True)

    cname = f"sbx-tk-{os.getpid()}-{hashlib.sha256(toolkit_layer_id.encode()).hexdigest()[:10]}"
    run_cmd(["docker", "rm", "-f", cname], check=False)
    try:
        if ensure_pytest:
            prepare_pytest_wheelhouse(image_ref, wheel_dir)
            run_cmd(
                [
                    "docker",
                    "run",
                    "--entrypoint",
                    "",
                    "--name",
                    cname,
                    "-v",
                    f"{wheel_dir}:/wheels:ro",
                    image_ref,
                    "/bin/bash",
                    "-lc",
                    "if [ ! -x /opt/miniconda3/bin/pytest ]; then "
                    "/opt/miniconda3/bin/pip install -q --no-index --find-links=/wheels --no-cache-dir pytest; "
                    "fi",
                ]
            )
        else:
            run_cmd(["docker", "create", "--name", cname, image_ref])

        proc_cp = subprocess.Popen(
            ["docker", "cp", f"{cname}:/opt/miniconda3", "-"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        proc_tar = subprocess.Popen(
            ["tar", "-xf", "-", "-C", str(stage_dir.path / "opt")],
            stdin=proc_cp.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc_cp.stdout is not None:
            proc_cp.stdout.close()
        _, tar_err = proc_tar.communicate()
        cp_rc = proc_cp.wait()
        if cp_rc != 0 or proc_tar.returncode != 0:
            raise RuntimeError(f"docker cp miniconda3 failed: {tar_err.decode('utf-8', 'replace')}")

        miniconda_dir = stage_dir.path / "opt" / "miniconda3"
        content_digest = compute_conda_content_digest(miniconda_dir)
        logical_bytes = dir_logical_size_bytes(stage_dir.path)
        return publish_directory_layer(
            stratabox_bin=stratabox_bin,
            source_dir=stage_dir.path,
            layer_id=toolkit_layer_id,
            kind="toolkit",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
            content_digest=content_digest,
        )
    finally:
        run_cmd(["docker", "rm", "-f", cname], check=False)
        stage_dir.cleanup()


def build_workspace_layer(
    image_ref: str,
    task: SweBenchTask,
    stratabox_bin: pathlib.Path,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    keep_git: bool,
    resume: bool,
) -> tuple[PublishedLayerMeta, str]:
    """Extract ``/testbed`` for ``task``, resolve ``target_file``, and publish."""
    ws_layer_id = f"swebench/ws:{task.instance_id}"
    stage_dir = PathTempGuard(work_dir, f"stage-ws-{task.instance_id[:24]}")
    cid = run_cmd(["docker", "create", image_ref]).stdout.strip()
    try:
        proc_cp = subprocess.Popen(
            ["docker", "cp", f"{cid}:/testbed", "-"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        proc_tar = subprocess.Popen(
            ["tar", "-xf", "-", "-C", str(stage_dir.path)],
            stdin=proc_cp.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc_cp.stdout is not None:
            proc_cp.stdout.close()
        _, tar_err = proc_tar.communicate()
        cp_rc = proc_cp.wait()
        if cp_rc != 0 or proc_tar.returncode != 0:
            raise RuntimeError(
                f"docker cp /testbed failed for {task.instance_id}: {tar_err.decode('utf-8', 'replace')}"
            )

        testbed_dir = stage_dir.path / "testbed"
        if not keep_git:
            remove_tree_clean(testbed_dir / ".git")

        target_file = resolve_target_file(task, testbed_dir)
        if resume:
            existing = verify_five_file_layout(out_remote_dir, ws_layer_id)
            if existing is not None and existing.logical_bytes > 0:
                return existing, target_file

        logical_bytes = dir_logical_size_bytes(stage_dir.path)
        published = publish_directory_layer(
            stratabox_bin=stratabox_bin,
            source_dir=stage_dir.path,
            layer_id=ws_layer_id,
            kind="workspace",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
        )
        return published, target_file
    finally:
        run_cmd(["docker", "rm", "-f", cid], check=False)
        stage_dir.cleanup()


class PathTempGuard:
    def __init__(self, parent: pathlib.Path, prefix: str) -> None:
        parent.mkdir(parents=True, exist_ok=True)
        self.path = pathlib.Path(tempfile.mkdtemp(prefix=f".{prefix}-", dir=str(parent)))

    def cleanup(self) -> None:
        remove_tree_clean(self.path)


def cleanup_extraneous_export_dirs(out_remote_dir: pathlib.Path) -> None:
    """Remove empty auxiliary directories so export root has only blobs, layers, index.json."""
    for name in ("archives", "block_snapshots"):
        cand = out_remote_dir / name
        if cand.is_dir():
            try:
                if not any(cand.iterdir()):
                    cand.rmdir()
            except OSError:
                pass


HF_GITATTRIBUTES_RULES = (
    "*.blob filter=lfs diff=lfs merge=lfs -text",
    "*.erofs filter=lfs diff=lfs merge=lfs -text",
)


def write_hf_gitattributes(out_remote_dir: pathlib.Path) -> pathlib.Path:
    """Write Hugging Face LFS/Xet tracking rules for .blob and .erofs files."""
    attr_path = out_remote_dir / ".gitattributes"
    existing_lines: list[str] = []
    if attr_path.is_file():
        existing_lines = [
            ln.rstrip() for ln in attr_path.read_text(encoding="utf-8").splitlines()
        ]
    for rule in HF_GITATTRIBUTES_RULES:
        if rule not in existing_lines:
            existing_lines.append(rule)
    content = "\n".join(existing_lines).strip() + "\n"
    tmp_path = out_remote_dir / ".gitattributes.tmp"
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, attr_path)
    return attr_path


def write_index_atomic(out_remote_dir: pathlib.Path, payload: dict[str, Any]) -> pathlib.Path:
    index_path = out_remote_dir / "index.json"
    tmp_path = out_remote_dir / ".index.json.tmp"
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, index_path)
    return index_path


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
    """Resolve the ``stratabox`` CLI binary across explicit args, PATH, and target dirs."""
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

    raise FileNotFoundError(
        "unable to locate 'stratabox' binary; pass --stratabox-bin or add it to PATH"
    )


def resolve_agent_binary(explicit: str | None) -> pathlib.Path:
    """Resolve ``stratabox-agent`` preferring static musl builds over dynamic binaries."""
    if explicit:
        found = shutil.which(explicit)
        cand = pathlib.Path(found) if found else pathlib.Path(explicit)
        if cand.is_file():
            return cand.resolve()
        raise FileNotFoundError(f"stratabox-agent binary not found: {explicit}")

    env_bin = os.environ.get("STRATABOX_AGENT_BIN", "").strip()
    if env_bin:
        cand = pathlib.Path(env_bin)
        if cand.is_file():
            return cand.resolve()

    found_path = shutil.which("stratabox-agent")
    if found_path and pathlib.Path(found_path).is_file():
        return pathlib.Path(found_path).resolve()

    arch = os.uname().machine.lower()
    if arch in ("aarch64", "arm64"):
        triples = ("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl")
    else:
        triples = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")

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

    raise FileNotFoundError(
        "unable to locate 'stratabox-agent' binary; pass --agent-bin or set STRATABOX_AGENT_BIN"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Package SWE-bench Verified Docker images into 3-layer EROFS datasets."
    )
    parser.add_argument(
        "--out-remote-dir",
        required=True,
        help="Destination directory for contiguous EROFS blobs, layers, and index.json",
    )
    parser.add_argument(
        "--work-dir",
        default="/var/tmp/stratabox-swebench-work",
        help="Scratch directory on ext4 for staging unpacked container trees",
    )
    parser.add_argument(
        "--stratabox-bin",
        default=None,
        help="Optional path to the stratabox CLI binary (auto-detected from PATH or target/release)",
    )
    parser.add_argument(
        "--agent-bin",
        default=None,
        help="Optional path to the static musl stratabox-agent binary (auto-detected if omitted)",
    )
    parser.add_argument(
        "--static-sh",
        default="/bin/busybox",
        help="Optional static shell binary path staged at /.stratabox/bin/sh",
    )
    parser.add_argument("--dataset", default=DEFAULT_DATASET)
    parser.add_argument("--split", default=DEFAULT_SPLIT)
    parser.add_argument(
        "--metadata-file",
        default=None,
        help="Optional local .parquet, .jsonl, or .json SWE-bench metadata file",
    )
    parser.add_argument(
        "--repos",
        default=",".join(DEFAULT_REPOS),
        help="Comma-separated repository filter",
    )
    parser.add_argument(
        "--max-instances",
        type=int,
        default=DEFAULT_MAX_INSTANCES,
        help="Maximum SWE-bench Verified instances to convert across selected repos",
    )
    parser.add_argument(
        "--existing-index",
        default=None,
        help="Optional existing index.json path to reuse validated 5-file layers without re-pulling",
    )
    parser.add_argument(
        "--stats-out",
        default=None,
        help="Optional path to write deduplication and repository summary JSON",
    )
    parser.add_argument(
        "--base-layer-id",
        default=DEFAULT_BASE_LAYER,
        help="Canonical layer identifier for the shared Ubuntu base layer",
    )
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--pull-jobs", type=int, default=8)
    parser.add_argument("--publish-jobs", type=int, default=8)
    parser.add_argument("--primary-image-template", default=PRIMARY_IMAGE_TEMPLATE)
    parser.add_argument("--fallback-image-template", default=FALLBACK_IMAGE_TEMPLATE)
    parser.add_argument(
        "--keep-git",
        action="store_true",
        help="Retain /testbed/.git history inside per-instance workspace layers",
    )
    parser.add_argument(
        "--no-ensure-pytest",
        action="store_true",
        help="Skip installing pytest into /opt/miniconda3/bin when absent from base conda",
    )
    parser.add_argument(
        "--no-resume",
        action="store_true",
        help="Rebuild layers even when valid 5-file outputs already exist in out-remote-dir",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    t_start = time.monotonic()

    out_remote_dir = pathlib.Path(args.out_remote_dir).resolve()
    work_dir = pathlib.Path(args.work_dir).resolve()
    out_remote_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    stratabox_bin = resolve_stratabox_binary(args.stratabox_bin)
    agent_bin = resolve_agent_binary(args.agent_bin)

    static_sh = pathlib.Path(args.static_sh) if args.static_sh else None
    repos = tuple(r.strip() for r in args.repos.split(",") if r.strip())
    resume = not args.no_resume
    ensure_pytest = not args.no_ensure_pytest

    print(f"[1/4] Loading {args.dataset} ({args.split}) metadata...", flush=True)
    rows = load_swebench_rows(args.dataset, args.split, args.metadata_file)
    tasks = select_balanced_tasks(rows, repos, args.max_instances)
    if not tasks:
        raise RuntimeError(f"zero tasks matched repos={repos}")

    repo_counts = collections.Counter(t.repo for t in tasks)
    print(
        f"      Selected {len(tasks)} tasks across {dict(sorted(repo_counts.items()))}",
        flush=True,
    )

    wheel_dir = work_dir / "pytest_wheels"
    base_meta: PublishedLayerMeta | None = None
    toolkit_catalog: dict[str, PublishedLayerMeta] = {}
    workspace_catalog: dict[str, PublishedLayerMeta] = {}
    records_by_id: dict[str, dict[str, Any]] = {}

    if resume:
        existing_index_path = (
            pathlib.Path(args.existing_index).resolve()
            if args.existing_index
            else (out_remote_dir / "index.json")
        )
        existing_layers: dict[str, dict[str, Any]] = {}
        existing_instances: dict[str, dict[str, Any]] = {}
        if existing_index_path.is_file():
            try:
                existing_doc = json.loads(existing_index_path.read_text(encoding="utf-8"))
                raw_layers = existing_doc.get("layers") or {}
                if isinstance(raw_layers, dict):
                    existing_layers = {str(k): dict(v) for k, v in raw_layers.items() if isinstance(v, dict)}
                for inst in existing_doc.get("instances") or []:
                    if isinstance(inst, dict) and inst.get("instance_id"):
                        existing_instances[str(inst["instance_id"])] = inst
            except Exception as exc:
                print(f"      Warning: ignoring unreadable existing index {existing_index_path}: {exc}", flush=True)

        cand_base = verify_five_file_layout(out_remote_dir, args.base_layer_id)
        if cand_base is not None and cand_base.logical_bytes > 0:
            saved_base = existing_layers.get(args.base_layer_id) or {}
            if int(saved_base.get("logical_bytes", 0)) > 0:
                cand_base.logical_bytes = int(saved_base["logical_bytes"])
            base_meta = cand_base

        for lid, ldoc in existing_layers.items():
            if str(ldoc.get("kind", "")).lower() == "toolkit":
                verified_tk = verify_five_file_layout(out_remote_dir, lid)
                if verified_tk is not None and verified_tk.logical_bytes > 0:
                    if int(ldoc.get("logical_bytes", 0)) > 0:
                        verified_tk.logical_bytes = int(ldoc["logical_bytes"])
                    if ldoc.get("content_digest"):
                        verified_tk.content_digest = str(ldoc["content_digest"])
                    toolkit_catalog[lid] = verified_tk

        reused_count = 0
        for task in tasks:
            prev = existing_instances.get(task.instance_id)
            if prev is None or base_meta is None:
                continue
            prev_base = str(prev.get("base_layer") or "")
            prev_tk = str(prev.get("toolkit_layer") or "")
            prev_ws = str(prev.get("workspace_layer") or f"swebench/ws:{task.instance_id}")
            prev_target = str(prev.get("target_file") or "").strip()
            if prev_base != base_meta.layer_id or not prev_tk or not prev_target:
                continue
            if prev_tk not in toolkit_catalog:
                verified_tk = verify_five_file_layout(out_remote_dir, prev_tk)
                if verified_tk is None or verified_tk.logical_bytes <= 0:
                    continue
                toolkit_catalog[prev_tk] = verified_tk
            verified_ws = verify_five_file_layout(out_remote_dir, prev_ws)
            if verified_ws is None or verified_ws.logical_bytes <= 0:
                continue
            saved_ws = existing_layers.get(prev_ws) or {}
            if int(saved_ws.get("logical_bytes", 0)) > 0:
                verified_ws.logical_bytes = int(saved_ws["logical_bytes"])
            workspace_catalog[prev_ws] = verified_ws

            tk_meta = toolkit_catalog[prev_tk]
            logical_total = int(prev.get("logical_image_bytes") or 0) or (
                base_meta.logical_bytes + tk_meta.logical_bytes + verified_ws.logical_bytes
            )
            records_by_id[task.instance_id] = {
                "instance_id": task.instance_id,
                "repo": task.repo,
                "version": task.version,
                "base_commit": task.base_commit,
                "base_layer": base_meta.layer_id,
                "toolkit_layer": tk_meta.layer_id,
                "workspace_layer": verified_ws.layer_id,
                "target_file": prev_target,
                "test_cmd": build_test_command(task),
                "logical_image_bytes": logical_total,
            }
            reused_count += 1

        if reused_count > 0:
            print(
                f"      Reused {reused_count}/{len(tasks)} pre-built instances from {existing_index_path} "
                f"({len(toolkit_catalog)} cached toolkits validated, 0 Docker pulls needed for cached tasks)",
                flush=True,
            )

    pending_tasks = [t for t in tasks if t.instance_id not in records_by_id]

    # Process uncached tasks grouped by (repo, version, env_commit) so shared OCI base/env
    # layers stay warm across consecutive pulls while keeping bounded disk usage,
    # then emit index.json in the original repo-interleaved `tasks` order.
    execution_order = sorted(
        pending_tasks,
        key=lambda t: (t.repo, t.version, t.env_commit, t.instance_id),
    )

    batch_size = max(1, args.batch_size)
    total_batches = (len(execution_order) + batch_size - 1) // batch_size
    pinned_base_tag = f"stratabox-swebench-base-pin:{os.getpid()}"
    pinned_base_created = False

    try:
        for batch_idx in range(total_batches):
            batch = execution_order[batch_idx * batch_size : (batch_idx + 1) * batch_size]
            print(
                f"[2/4] Batch {batch_idx + 1}/{total_batches}: pulling {len(batch)} evaluation images...",
                flush=True,
            )

            pulled_refs: dict[str, str] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.pull_jobs)) as pool:
                fut_map = {
                    pool.submit(
                        pull_instance_image,
                        t.instance_id,
                        args.primary_image_template,
                        args.fallback_image_template,
                    ): t
                    for t in batch
                }
                for fut in concurrent.futures.as_completed(fut_map):
                    task = fut_map[fut]
                    pulled_refs[task.instance_id] = fut.result()

            first_ref = pulled_refs[batch[0].instance_id]
            if not pinned_base_created:
                run_cmd(["docker", "tag", first_ref, pinned_base_tag], check=False)
                pinned_base_created = True
                if ensure_pytest:
                    prepare_pytest_wheelhouse(first_ref, wheel_dir)

            if base_meta is None:
                print(f"      Publishing shared base layer {args.base_layer_id}...", flush=True)
                base_meta = build_base_layer(
                    image_ref=first_ref,
                    stratabox_bin=stratabox_bin,
                    agent_bin=agent_bin,
                    static_sh=static_sh,
                    work_dir=work_dir,
                    out_remote_dir=out_remote_dir,
                    base_layer_id=args.base_layer_id,
                    resume=resume,
                )

            batch_tk_ids: dict[str, str] = {}
            pending_toolkits: dict[str, str] = {}
            for task in batch:
                ref = pulled_refs[task.instance_id]
                tk_id, _ = inspect_toolkit_key(ref, task)
                batch_tk_ids[task.instance_id] = tk_id
                if tk_id not in toolkit_catalog and tk_id not in pending_toolkits:
                    pending_toolkits[tk_id] = ref

            if pending_toolkits:
                tk_workers = max(1, min(4, args.publish_jobs, len(pending_toolkits)))
                print(
                    f"      Publishing {len(pending_toolkits)} deduplicated toolkit layer(s) (workers={tk_workers})...",
                    flush=True,
                )
                with concurrent.futures.ThreadPoolExecutor(max_workers=tk_workers) as pool:
                    tk_futs = {
                        pool.submit(
                            build_toolkit_layer,
                            ref,
                            tk_id,
                            stratabox_bin,
                            wheel_dir,
                            work_dir,
                            out_remote_dir,
                            ensure_pytest,
                            resume,
                        ): tk_id
                        for tk_id, ref in pending_toolkits.items()
                    }
                    for fut in concurrent.futures.as_completed(tk_futs):
                        tk_id = tk_futs[fut]
                        toolkit_catalog[tk_id] = fut.result()

            print(
                f"      Publishing {len(batch)} workspace layers (workers={args.publish_jobs})...",
                flush=True,
            )
            ws_results: dict[str, tuple[PublishedLayerMeta, str]] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.publish_jobs)) as pool:
                ws_futs = {
                    pool.submit(
                        build_workspace_layer,
                        pulled_refs[t.instance_id],
                        t,
                        stratabox_bin,
                        work_dir,
                        out_remote_dir,
                        args.keep_git,
                        resume,
                    ): t
                    for t in batch
                }
                for fut in concurrent.futures.as_completed(ws_futs):
                    task = ws_futs[fut]
                    ws_results[task.instance_id] = fut.result()

            assert base_meta is not None
            for task in batch:
                tk_id = batch_tk_ids[task.instance_id]
                tk_meta = toolkit_catalog[tk_id]
                ws_meta, target_file = ws_results[task.instance_id]
                workspace_catalog[ws_meta.layer_id] = ws_meta
                logical_total = (
                    base_meta.logical_bytes + tk_meta.logical_bytes + ws_meta.logical_bytes
                )
                records_by_id[task.instance_id] = {
                    "instance_id": task.instance_id,
                    "repo": task.repo,
                    "version": task.version,
                    "base_commit": task.base_commit,
                    "base_layer": base_meta.layer_id,
                    "toolkit_layer": tk_meta.layer_id,
                    "workspace_layer": ws_meta.layer_id,
                    "target_file": target_file,
                    "test_cmd": build_test_command(task),
                    "logical_image_bytes": logical_total,
                }

            unique_refs = sorted(set(pulled_refs.values()))
            run_cmd(["docker", "image", "rm", "-f", *unique_refs], check=False)
            if (batch_idx + 1) % 3 == 0 or (batch_idx + 1) == total_batches:
                run_cmd(["docker", "image", "prune", "-f"], check=False)
    finally:
        if pinned_base_created:
            run_cmd(["docker", "image", "rm", "-f", pinned_base_tag], check=False)
            run_cmd(["docker", "image", "prune", "-f"], check=False)

    instance_records = [records_by_id[t.instance_id] for t in tasks]

    assert base_meta is not None
    cleanup_extraneous_export_dirs(out_remote_dir)

    used_tk_ids = {str(r["toolkit_layer"]) for r in instance_records}
    used_ws_ids = {str(r["workspace_layer"]) for r in instance_records}
    active_toolkits = {k: v for k, v in toolkit_catalog.items() if k in used_tk_ids}
    active_workspaces = {k: v for k, v in workspace_catalog.items() if k in used_ws_ids}

    all_layers: dict[str, PublishedLayerMeta] = {base_meta.layer_id: base_meta}
    all_layers.update(active_toolkits)
    all_layers.update(active_workspaces)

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
        "split": args.split,
        "base_layer": base_meta.layer_id,
        "instance_count": len(instance_records),
        "repos": list(repos),
        "deduplication": {
            "total_instances": len(instance_records),
            "unique_base_layers": 1,
            "unique_toolkit_layers": len(active_toolkits),
            "unique_workspace_layers": len(active_workspaces),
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
    index_path = write_index_atomic(out_remote_dir, index_payload)
    if args.stats_out:
        stats_path = pathlib.Path(args.stats_out).resolve()
        stats_path.parent.mkdir(parents=True, exist_ok=True)
        stats_doc = {
            "dataset": args.dataset,
            "split": args.split,
            "instance_count": len(instance_records),
            "repo_counts": dict(sorted(repo_counts.items())),
            "deduplication": index_payload["deduplication"],
        }
        stats_path.write_text(json.dumps(stats_doc, indent=2) + "\n", encoding="utf-8")

    elapsed = time.monotonic() - t_start
    print(
        f"[4/4] Completed {len(instance_records)} instances in {elapsed:.1f}s -> {index_path}\n"
        f"      Unique layers: 1 base + {len(active_toolkits)} toolkits + {len(active_workspaces)} workspaces = {len(all_layers)}\n"
        f"      Logical rootfs sum: {aggregate_logical_bytes / (1024 ** 3):.2f} GiB | "
        f"Deduplicated EROFS: {dedup_erofs_bytes / (1024 ** 3):.2f} GiB ({dedup_ratio:.2f}x, {saved_pct:.2f}% saved)",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
