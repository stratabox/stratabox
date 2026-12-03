#!/usr/bin/env python3
"""Convert ScaleAI/SWE-bench_Pro container images into deduplicated EROFS datasets.

Decomposes ``ScaleAI/SWE-bench_Pro`` container images (731 tasks in ``v1`` or
642 tasks in ``default``) into two composable OverlayFS tiers published with
``stratabox layer publish-dir``:

1. ``swebench-pro/env:<repo_slug>-<env_hash>`` (``--kind base``): deduplicated
   OS and language toolchain rootfs grouped by ``(repo, repo_language,
   RootFS.Layers[:-1])``, with the detected repository ``workdir`` (``/app``
   or ``/testbed``) stripped to an empty mountpoint, custom ``PATH`` binaries
   linked into ``/usr/local/bin``, and static ``stratabox-agent`` staged under
   ``/.stratabox/bin`` and ``/sbin``.
2. ``swebench-pro/ws:<instance_id>`` (``--kind workspace``): per-instance
   checkout extracted from the container's ``workdir`` retaining ``.git``
   history by default so ``git diff`` and ``git checkout`` work offline.

Emits ``<out_remote_dir>/<index_relpath>`` (default ``index.json``), LFS
``.gitattributes``, generated Hugging Face dataset card ``README.md``, and
optional ``--stats-out`` summary for ``hf://datasets/stratabox/swebench-pro-erofs``.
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
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_DATASET = "ScaleAI/SWE-bench_Pro"
DEFAULT_CONFIG = "v1"
DEFAULT_SPLIT = "test"
DEFAULT_MAX_INSTANCES = 0
DEFAULT_INDEX_RELPATH = "index.json"
HF_ROWS_ENDPOINT = "https://datasets-server.huggingface.co/rows"

STANDARD_PATH_DIRS = {
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
}

PRESERVED_ENV_KEYS = {
    "PATH",
    "JAVA_HOME",
    "MAVEN_HOME",
    "M2_HOME",
    "GRADLE_HOME",
    "GOPATH",
    "GOROOT",
    "GOCACHE",
    "GOMODCACHE",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "NVM_DIR",
    "NODE_PATH",
    "COMPOSER_HOME",
    "GEM_HOME",
    "GEM_PATH",
    "BUNDLE_PATH",
    "BUNDLE_APP_CONFIG",
    "RBENV_ROOT",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "CONDA_DEFAULT_ENV",
    "PYTHONPATH",
    "PYENV_ROOT",
    "PIPENV_VENV_IN_PROJECT",
    "PKG_CONFIG_PATH",
    "LD_LIBRARY_PATH",
    "LANG",
    "LC_ALL",
}

SOURCE_EXT_TO_LANG = {
    ".py": "python",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "java",
    ".groovy": "java",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".php": "php",
    ".rb": "ruby",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".c": "c",
    ".h": "c",
}

LANG_ALIASES = {
    "py": "python",
    "python": "python",
    "golang": "go",
    "go": "go",
    "js": "javascript",
    "javascript": "javascript",
    "ts": "typescript",
    "typescript": "typescript",
    "rs": "rust",
    "rust": "rust",
    "java": "java",
    "php": "php",
    "rb": "ruby",
    "ruby": "ruby",
    "c++": "cpp",
    "cpp": "cpp",
    "c": "c",
}

SKIP_WALK_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "target",
    "build",
    "dist",
    ".gradle",
    ".mvn",
    "__pycache__",
    ".venv",
    "venv",
}

CANDIDATE_WORKDIRS = ("/app", "/testbed")

_DIFF_GIT_RE = re.compile(r"^diff --git a/(\S+) b/(\S+)$", re.MULTILINE)
_DIFF_OLD_RE = re.compile(r"^--- a/(\S+)$", re.MULTILINE)
_DIFF_NEW_RE = re.compile(r"^\+\+\+ b/(\S+)$", re.MULTILINE)


@dataclasses.dataclass(frozen=True)
class ProTask:
    instance_id: str
    repo: str
    repo_language: str
    base_commit: str
    patch: str
    test_patch: str
    problem_statement: str
    requirements: str
    interface: str
    fail_to_pass: list[str]
    pass_to_pass: list[str]
    before_repo_set_cmd: str
    selected_test_files_to_run: list[str]
    dockerhub_tag: str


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
    oci_env: dict[str, str] = dataclasses.field(default_factory=dict)

    @property
    def erofs_total_bytes(self) -> int:
        return self.meta_size_bytes + self.blob_size_bytes


class PathTempGuard:
    def __init__(self, parent: pathlib.Path, prefix: str) -> None:
        parent.mkdir(parents=True, exist_ok=True)
        self.path = pathlib.Path(tempfile.mkdtemp(prefix=f".{prefix}-", dir=str(parent)))

    def cleanup(self) -> None:
        remove_tree_clean(self.path)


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
    if root.is_symlink():
        try:
            root.unlink()
        except OSError:
            pass
        return
    if root.exists():
        ensure_writable_tree(root)
        shutil.rmtree(root, ignore_errors=True)


def run_cmd(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def parse_patch_candidates(patch_text: str) -> list[str]:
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


def resolve_target_file(task: ProTask, repo_dir: pathlib.Path) -> str:
    """Locate a verified source file inside ``repo_dir`` for ``task``."""
    for cand in parse_patch_candidates(task.patch):
        if (repo_dir / cand).is_file():
            return cand
    for cand in parse_patch_candidates(task.test_patch):
        if (repo_dir / cand).is_file():
            return cand
    for cand in task.selected_test_files_to_run:
        clean = cand.strip().lstrip("/")
        if clean and (repo_dir / clean).is_file():
            return clean

    for dirpath, dirnames, filenames in os.walk(repo_dir, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if not d.startswith(".") and d not in SKIP_WALK_DIRS
        )
        for fname in sorted(filenames):
            ext = pathlib.PurePosixPath(fname).suffix.lower()
            if ext in SOURCE_EXT_TO_LANG:
                full = pathlib.Path(dirpath) / fname
                if full.is_file():
                    return full.relative_to(repo_dir).as_posix()

    for dirpath, dirnames, filenames in os.walk(repo_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for fname in sorted(filenames):
            full = pathlib.Path(dirpath) / fname
            if full.is_file():
                return full.relative_to(repo_dir).as_posix()
    raise RuntimeError(f"no regular file located in workdir for {task.instance_id}")


def normalize_language(raw_lang: str, task: ProTask, target_file: str) -> str:
    """Normalize ``repo_language`` with extension-based fallback."""
    cleaned = raw_lang.strip().lower()
    if cleaned in LANG_ALIASES:
        return LANG_ALIASES[cleaned]
    if cleaned:
        return cleaned

    ext_votes: collections.Counter[str] = collections.Counter()
    for path_str in [*parse_patch_candidates(task.patch), target_file]:
        ext = pathlib.PurePosixPath(path_str).suffix.lower()
        if ext in SOURCE_EXT_TO_LANG:
            lang = SOURCE_EXT_TO_LANG[ext]
            weight = 1 if ext == ".h" else 3
            ext_votes[lang] += weight
    if ext_votes:
        if ext_votes["cpp"] > 0 and ext_votes["c"] > 0:
            return "cpp"
        return ext_votes.most_common(1)[0][0]
    return "unknown"


def normalize_list_field(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw if str(x).strip()]
    if isinstance(raw, str) and raw.strip():
        s = raw.strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x) for x in parsed if str(x).strip()]
            except ValueError:
                pass
        return [s]
    return []


def load_pro_rows(
    dataset: str,
    config: str,
    split: str,
    metadata_file: str | None,
) -> list[dict[str, Any]]:
    """Load SWE-bench Pro metadata from local file, HF Parquet, datasets, or HF Datasets Server."""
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
        all_parquets = sorted(f for f in repo_files if f.endswith(".parquet"))
        cfg_parquets = [
            f
            for f in all_parquets
            if f.startswith(f"{config}/")
            or f"/{config}/" in f
            or f"/{config}-" in f"/{f}"
        ]
        if cfg_parquets:
            split_parquets = [
                f
                for f in cfg_parquets
                if f"/{split}-" in f"/{f}"
                or f.startswith(f"{split}/")
                or f"/{split}/" in f
                or f"/{split}." in f"/{f}"
            ] or cfg_parquets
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

    try:
        from datasets import load_dataset  # type: ignore[import-not-found]

        ds = load_dataset(dataset, name=config, split=split)
        return [dict(row) for row in ds]
    except Exception:
        pass

    rows: list[dict[str, Any]] = []
    offset = 0
    page_size = 100
    base_url = os.environ.get("HF_DATASETS_SERVER", HF_ROWS_ENDPOINT)
    headers = {"User-Agent": "stratabox-swebench-pro-pack/1.0"}
    hf_tok = os.environ.get("HF_TOKEN", "").strip()
    if hf_tok:
        headers["Authorization"] = f"Bearer {hf_tok}"

    while True:
        query = urllib.parse.urlencode(
            {
                "dataset": dataset,
                "config": config,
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


def select_tasks(
    rows: list[dict[str, Any]],
    repos_filter: tuple[str, ...],
    max_instances: int,
) -> list[ProTask]:
    allow_repos = set(repos_filter) if repos_filter else None
    grouped: dict[str, list[ProTask]] = collections.defaultdict(list)
    repo_order: list[str] = []

    for r in rows:
        repo = str(r.get("repo") or "").strip()
        if not repo or (allow_repos is not None and repo not in allow_repos):
            continue
        if repo not in grouped:
            repo_order.append(repo)
        raw_f2p = r.get("fail_to_pass")
        if raw_f2p is None:
            raw_f2p = r.get("FAIL_TO_PASS")
        raw_p2p = r.get("pass_to_pass")
        if raw_p2p is None:
            raw_p2p = r.get("PASS_TO_PASS")
        grouped[repo].append(
            ProTask(
                instance_id=str(r["instance_id"]).strip(),
                repo=repo,
                repo_language=str(r.get("repo_language") or "").strip(),
                base_commit=str(r.get("base_commit") or "").strip(),
                patch=str(r.get("patch") or ""),
                test_patch=str(r.get("test_patch") or ""),
                problem_statement=str(r.get("problem_statement") or ""),
                requirements=str(r.get("requirements") or ""),
                interface=str(r.get("interface") or ""),
                fail_to_pass=normalize_list_field(raw_f2p),
                pass_to_pass=normalize_list_field(raw_p2p),
                before_repo_set_cmd=str(r.get("before_repo_set_cmd") or ""),
                selected_test_files_to_run=normalize_list_field(
                    r.get("selected_test_files_to_run")
                ),
                dockerhub_tag=str(r.get("dockerhub_tag") or "").strip(),
            )
        )

    queues = [
        collections.deque(sorted(grouped[r], key=lambda t: t.instance_id))
        for r in sorted(repo_order)
    ]
    selected: list[ProTask] = []
    limit = max_instances if max_instances > 0 else float("inf")
    while queues and len(selected) < limit:
        next_q: list[collections.deque[ProTask]] = []
        for q in queues:
            if q and len(selected) < limit:
                selected.append(q.popleft())
            if q:
                next_q.append(q)
        queues = next_q
    return selected


def candidate_pro_images(task: ProTask) -> list[str]:
    """Generate ordered Docker image references: GHCR first, Docker Hub fallback."""
    cands: list[str] = []

    def _push(ref: str) -> None:
        r = ref.strip()
        if r and r not in cands:
            cands.append(r)

    iid = task.instance_id
    _push(f"ghcr.io/scaleapi/swe-bench_pro-v2:{iid}")
    if iid.lower() != iid:
        _push(f"ghcr.io/scaleapi/swe-bench_pro-v2:{iid.lower()}")

    if task.dockerhub_tag:
        tag = task.dockerhub_tag
        if "/" in tag:
            _push(tag)
        else:
            _push(f"jefzda/sweap-images:{tag}")
    return cands


def pull_pro_image(task: ProTask) -> str:
    """Pull evaluation image trying GHCR first then Docker Hub fallback."""
    cands = candidate_pro_images(task)
    last_err = ""
    for ref in cands:
        insp = run_cmd(["docker", "image", "inspect", ref], check=False)
        if insp.returncode == 0:
            return ref
        for attempt in range(3):
            res = run_cmd(["docker", "pull", "-q", ref], check=False)
            if res.returncode == 0:
                return ref
            err = (res.stderr or res.stdout or "").strip()
            last_err = err
            low = err.lower()
            if (
                "not found" in low
                or "manifest unknown" in low
                or "does not exist" in low
                or "requested access to the resource is denied" in low
            ):
                break
            time.sleep(2.5 * (attempt + 1))
    raise RuntimeError(
        f"failed pulling image for {task.instance_id} (tried {cands}): {last_err}"
    )


def parse_oci_env_map(env_list: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for entry in env_list:
        if "=" not in entry:
            continue
        k, v = entry.split("=", 1)
        k = k.strip()
        if k in PRESERVED_ENV_KEYS and v:
            out[k] = v
    return out


def inspect_env_layer_key(
    image_ref: str,
    task: ProTask,
) -> tuple[str, dict[str, str], str]:
    """Derive ``(env_base_layer_id, oci_env, oci_workdir)`` from ``(repo, repo_language, RootFS.Layers[:-1])``."""
    res = run_cmd(["docker", "image", "inspect", image_ref])
    info = json.loads(res.stdout)[0]
    cfg = info.get("Config") or {}
    labels = cfg.get("Labels") or {}
    env_img = str(labels.get("swe-bench.env_image") or "").strip()
    layers = list((info.get("RootFS") or {}).get("Layers") or [])
    oci_env = parse_oci_env_map(list(cfg.get("Env") or []))
    raw_wd = str(cfg.get("WorkingDir") or "").strip().rstrip("/")
    oci_workdir = raw_wd if raw_wd in CANDIDATE_WORKDIRS else ""

    lang_key = task.repo_language.strip().lower() or "unknown"
    if len(layers) > 1:
        joined = "\n".join([task.repo, lang_key, *layers[:-1]]).encode("utf-8")
        env_hash = hashlib.sha256(joined).hexdigest()[:10]
    elif env_img:
        joined = "\n".join([task.repo, lang_key, env_img]).encode("utf-8")
        env_hash = hashlib.sha256(joined).hexdigest()[:10]
    elif layers:
        joined = "\n".join([task.repo, lang_key, layers[0]]).encode("utf-8")
        env_hash = hashlib.sha256(joined).hexdigest()[:10]
    else:
        raw = f"{task.repo}:{lang_key}:{task.base_commit}".encode("utf-8")
        env_hash = hashlib.sha256(raw).hexdigest()[:10]

    repo_slug = re.sub(r"[^a-z0-9._-]+", "-", task.repo.lower().replace("/", "-")).strip("-")[:36]
    layer_id = f"swebench-pro/env:{repo_slug}-{env_hash}"
    return layer_id, oci_env, oci_workdir


def ordered_workdir_candidates(oci_workdir: str) -> list[str]:
    if oci_workdir in CANDIDATE_WORKDIRS:
        return [oci_workdir, *[w for w in CANDIDATE_WORKDIRS if w != oci_workdir]]
    return list(CANDIDATE_WORKDIRS)


def detect_workdir_in_rootfs(
    rootfs_dir: pathlib.Path,
    oci_workdir: str,
    task: ProTask,
) -> str:
    """Detect ``/app`` vs ``/testbed`` dynamically from an unpacked rootfs tree."""
    cands = ordered_workdir_candidates(oci_workdir)
    for cand in cands:
        cand_dir = rootfs_dir / cand.lstrip("/")
        if (cand_dir / ".git").exists():
            return cand
    patch_cands = parse_patch_candidates(task.patch)[:5] + parse_patch_candidates(task.test_patch)[:3]
    for cand in cands:
        cand_dir = rootfs_dir / cand.lstrip("/")
        if any((cand_dir / rel).is_file() for rel in patch_cands):
            return cand
    for cand in cands:
        cand_dir = rootfs_dir / cand.lstrip("/")
        try:
            if cand_dir.is_dir() and any(cand_dir.iterdir()):
                return cand
        except OSError:
            continue
    return cands[0]


def _docker_cp_exists(cid: str, container_path: str) -> bool:
    res = subprocess.run(
        ["docker", "cp", f"{cid}:{container_path}", "-"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0


def detect_workdir_in_container(
    cid: str,
    oci_workdir: str,
    task: ProTask,
) -> str | None:
    """Probe ``/app`` vs ``/testbed`` inside a created container via ``docker cp``."""
    cands = ordered_workdir_candidates(oci_workdir)
    for cand in cands:
        if _docker_cp_exists(cid, f"{cand}/.git/HEAD"):
            return cand
    patch_cands = (
        parse_patch_candidates(task.patch)[:3]
        + parse_patch_candidates(task.test_patch)[:2]
    )
    for cand in cands:
        for rel in patch_cands:
            if _docker_cp_exists(cid, f"{cand}/{rel}"):
                return cand
    return None


def verify_five_file_layout(
    out_remote_dir: pathlib.Path,
    layer_id: str,
) -> PublishedLayerMeta | None:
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
    oci_env: dict[str, str] | None = None,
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
        oci_env=dict(oci_env or {}),
    )


def link_toolchain_binaries_into_usr_local_bin(
    rootfs_dir: pathlib.Path,
    oci_env: dict[str, str],
) -> None:
    """Expose non-standard OCI ``PATH`` toolchain binaries in ``/usr/local/bin``."""
    usr_local_bin = rootfs_dir / "usr/local/bin"
    usr_bin = rootfs_dir / "usr/bin"
    usr_local_bin.mkdir(parents=True, exist_ok=True)
    os.chmod(usr_local_bin, 0o755)

    extra_dirs: list[str] = []
    for entry in (oci_env.get("PATH") or "").split(":"):
        clean = entry.strip().rstrip("/")
        if clean and clean.startswith("/") and clean not in STANDARD_PATH_DIRS and clean not in extra_dirs:
            extra_dirs.append(clean)

    for fallback_bin in (
        "/usr/local/go/bin",
        "/usr/local/cargo/bin",
        "/root/.cargo/bin",
        "/opt/java/openjdk/bin",
        "/opt/maven/bin",
        "/opt/gradle/bin",
        "/usr/local/bundle/bin",
        "/root/.composer/vendor/bin",
        "/opt/conda/bin",
        "/opt/venv/bin",
        "/root/.local/bin",
    ):
        if fallback_bin not in extra_dirs:
            extra_dirs.append(fallback_bin)

    for container_dir in extra_dirs:
        host_dir = rootfs_dir / container_dir.lstrip("/")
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
        prof_dir = rootfs_dir / "etc/profile.d"
        prof_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(prof_dir, 0o755)
        lines = ["#!/bin/sh"]
        for k, v in sorted(oci_env.items()):
            lines.append(f"export {k}={shlex.quote(v)}")
        prof_script = prof_dir / "swebench_oci_env.sh"
        prof_script.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(prof_script, 0o644)


def build_env_base_layer(
    image_ref: str,
    task: ProTask,
    env_layer_id: str,
    oci_env: dict[str, str],
    oci_workdir: str,
    stratabox_bin: pathlib.Path,
    agent_bin: pathlib.Path,
    static_sh: pathlib.Path | None,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    resume: bool,
) -> PublishedLayerMeta:
    """Export deduplicated base rootfs with the detected repository workdir emptied."""
    if resume:
        existing = verify_five_file_layout(out_remote_dir, env_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            existing.oci_env = dict(oci_env)
            return existing

    stage_dir = PathTempGuard(work_dir, "stage-pro-env")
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
                f"docker export env failed for {env_layer_id}: {tar_err.decode('utf-8', 'replace')}"
            )

        detected_wd = detect_workdir_in_rootfs(stage_dir.path, oci_workdir, task)
        repo_mountpoint = stage_dir.path / detected_wd.lstrip("/")
        remove_tree_clean(repo_mountpoint)
        repo_mountpoint.mkdir(parents=True, exist_ok=True)
        os.chmod(repo_mountpoint, 0o755)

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
            layer_id=env_layer_id,
            kind="base",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
            oci_env=oci_env,
        )
    finally:
        run_cmd(["docker", "rm", "-f", cid], check=False)
        stage_dir.cleanup()


def _copy_container_dir(cid: str, container_dir: str, dst_dir: pathlib.Path) -> bool:
    dst_dir.mkdir(parents=True, exist_ok=True)
    proc_cp = subprocess.Popen(
        ["docker", "cp", f"{cid}:{container_dir}/.", "-"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    proc_tar = subprocess.Popen(
        ["tar", "-xf", "-", "-C", str(dst_dir)],
        stdin=proc_cp.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc_cp.stdout is not None:
        proc_cp.stdout.close()
    _, tar_err = proc_tar.communicate()
    _, cp_err = proc_cp.communicate()
    if proc_cp.returncode != 0 or proc_tar.returncode != 0:
        remove_tree_clean(dst_dir)
        return False
    return any(dst_dir.iterdir())


def build_workspace_layer(
    image_ref: str,
    task: ProTask,
    oci_workdir: str,
    stratabox_bin: pathlib.Path,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    strip_git: bool,
    resume: bool,
) -> tuple[PublishedLayerMeta, str, str]:
    """Detect ``/app`` vs ``/testbed``, extract checkout (with ``.git``), and publish layer."""
    ws_layer_id = f"swebench-pro/ws:{task.instance_id}"
    stage_dir = PathTempGuard(work_dir, f"stage-pro-ws-{task.instance_id[:24]}")
    cid = run_cmd(["docker", "create", image_ref]).stdout.strip()
    try:
        workdir = detect_workdir_in_container(cid, oci_workdir, task)
        repo_dir: pathlib.Path | None = None
        if workdir is not None:
            cand_dir = stage_dir.path / workdir.lstrip("/")
            if _copy_container_dir(cid, workdir, cand_dir):
                repo_dir = cand_dir

        if repo_dir is None:
            for cand in ordered_workdir_candidates(oci_workdir):
                if cand == workdir:
                    continue
                cand_dir = stage_dir.path / cand.lstrip("/")
                if _copy_container_dir(cid, cand, cand_dir):
                    workdir = cand
                    repo_dir = cand_dir
                    break

        if workdir is None or repo_dir is None:
            raise RuntimeError(
                f"neither /app nor /testbed contained repository files for {task.instance_id}"
            )

        if strip_git:
            remove_tree_clean(repo_dir / ".git")

        target_file = resolve_target_file(task, repo_dir)
        if resume:
            existing = verify_five_file_layout(out_remote_dir, ws_layer_id)
            if existing is not None and existing.logical_bytes > 0:
                return existing, target_file, workdir

        logical_bytes = dir_logical_size_bytes(stage_dir.path)
        published = publish_directory_layer(
            stratabox_bin=stratabox_bin,
            source_dir=stage_dir.path,
            layer_id=ws_layer_id,
            kind="workspace",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
        )
        return published, target_file, workdir
    finally:
        run_cmd(["docker", "rm", "-f", cid], check=False)
        stage_dir.cleanup()


def cleanup_extraneous_export_dirs(out_remote_dir: pathlib.Path) -> None:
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


def write_json_atomic(dst_path: pathlib.Path, payload: dict[str, Any]) -> pathlib.Path:
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dst_path.parent / f".{dst_path.name}.tmp"
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, dst_path)
    return dst_path


def render_hf_dataset_card(index_payload: dict[str, Any]) -> str:
    dedup = index_payload["deduplication"]
    lang_counts = index_payload.get("language_counts") or {}
    workdir_counts = index_payload.get("workdir_counts") or {}
    logical_gib = dedup["aggregate_logical_image_bytes"] / (1024**3)
    erofs_gib = dedup["deduplicated_erofs_bytes"] / (1024**3)
    lang_rows = "\n".join(
        f"| `{lang}` | {cnt} |"
        for lang, cnt in sorted(lang_counts.items(), key=lambda x: (-x[1], x[0]))
    )
    workdir_rows = "\n".join(
        f"| `{wd}` | {cnt} |"
        for wd, cnt in sorted(workdir_counts.items(), key=lambda x: (-x[1], x[0]))
    )
    return f"""---
license: apache-2.0
task_categories:
  - text-generation
tags:
  - swe-bench
  - swe-bench-pro
  - erofs
  - stratabox
  - reinforcement-learning
  - code-execution
pretty_name: SWE-bench Pro Contiguous 256 KiB EROFS Layers for StrataBox
---

# `stratabox/swebench-pro-erofs`

Pre-converted contiguous 256 KiB-chunked **EROFS** container layers for **`{index_payload['dataset']}`** (`config={index_payload['config']}`, `split={index_payload['split']}`, {dedup['total_instances']} evaluation instances across {len(index_payload.get('repos') or [])} repositories and {len(lang_counts)} languages), formatted for zero-config HTTP Range on-demand mounting via **`hf://datasets/stratabox/swebench-pro-erofs`**.

## Deduplication Summary

| Metric | Value |
| :--- | :--- |
| **Total Instances** | `{dedup['total_instances']}` |
| **Repositories** | `{len(index_payload.get('repos') or [])}` |
| **Unique Environment Base Layers (`swebench-pro/env:*`)** | `{dedup['unique_base_layers']}` |
| **Unique Workspace Layers (`swebench-pro/ws:*`, `.git` retained)** | `{dedup['unique_workspace_layers']}` |
| **Total Unique EROFS Layers** | `{dedup['total_unique_layers']}` |
| **Aggregate Logical Image Size** | `{logical_gib:.2f} GiB` |
| **Deduplicated Contiguous EROFS Size** | `{erofs_gib:.2f} GiB` |
| **Deduplication Ratio / Storage Saved** | `{dedup['deduplication_ratio']:.2f}x` (`{dedup['bytes_saved_pct']:.2f}%` saved) |

## Language Distribution

| Language | Instances |
| :--- | ---: |
{lang_rows}

## Container Workdir Distribution

| Workdir | Instances |
| :--- | ---: |
{workdir_rows}

## Quick Start with StrataBox

```bash
STRATABOX_REMOTE_URI="hf://datasets/stratabox/swebench-pro-erofs" \\
  stratabox cluster --edges 1

STRATABOX_REMOTE_URI="hf://datasets/stratabox/swebench-pro-erofs" \\
  python3 examples/swebench_pro_boot_demo.py
```
"""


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

    raise FileNotFoundError(
        "unable to locate 'stratabox' binary; pass --stratabox-bin or add it to PATH"
    )


def resolve_agent_binary(explicit: str | None) -> pathlib.Path:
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
        description="Package ScaleAI/SWE-bench_Pro Docker images into deduplicated EROFS layers."
    )
    parser.add_argument(
        "--out-remote-dir",
        required=True,
        help="Destination directory for contiguous EROFS blobs, layers, and index.json",
    )
    parser.add_argument(
        "--index-relpath",
        default=DEFAULT_INDEX_RELPATH,
        help="Relative path inside out-remote-dir for the output index JSON (default: index.json)",
    )
    parser.add_argument(
        "--stats-out",
        default=None,
        help="Optional path to write standalone deduplication and language summary JSON",
    )
    parser.add_argument(
        "--readme-out",
        default=None,
        help="Output path for generated Hugging Face README.md (defaults to <out-remote-dir>/README.md)",
    )
    parser.add_argument(
        "--work-dir",
        default="/var/tmp/stratabox-swebench-pro-work",
        help="Scratch directory on disk for staging unpacked container trees",
    )
    parser.add_argument("--stratabox-bin", default=None)
    parser.add_argument("--agent-bin", default=None)
    parser.add_argument(
        "--static-sh",
        default="/bin/busybox",
        help="Optional static shell binary path staged at /.stratabox/bin/sh",
    )
    parser.add_argument("--dataset", default=DEFAULT_DATASET)
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG,
        help="Dataset config name: 'v1' (731 tasks, default) or 'default' (642 tasks)",
    )
    parser.add_argument("--split", default=DEFAULT_SPLIT)
    parser.add_argument(
        "--metadata-file",
        default=None,
        help="Optional local .parquet, .jsonl, or .json SWE-bench Pro metadata file",
    )
    parser.add_argument(
        "--repos",
        default="",
        help="Optional comma-separated repository filter (empty selects all repositories)",
    )
    parser.add_argument(
        "--max-instances",
        type=int,
        default=DEFAULT_MAX_INSTANCES,
        help="Maximum SWE-bench Pro instances to convert (0 selects all tasks in config/split)",
    )
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--pull-jobs", type=int, default=8)
    parser.add_argument("--publish-jobs", type=int, default=12)
    parser.add_argument(
        "--strip-git",
        action="store_true",
        help="Remove .git inside container workdir (disabled by default so git diff/checkout works)",
    )
    parser.add_argument(
        "--existing-index",
        default=None,
        help="Optional existing index.json path to reuse validated 5-file layers without re-pulling",
    )
    parser.add_argument(
        "--no-resume",
        action="store_true",
        help="Rebuild layers even when valid 5-file outputs already exist in out-remote-dir",
    )
    parser.add_argument(
        "--skip-pull-failures",
        action="store_true",
        help="Record and skip instances whose upstream container image cannot be pulled",
    )
    return parser.parse_args(argv)


def _build_instance_record(
    task: ProTask,
    env_meta: PublishedLayerMeta,
    ws_meta: PublishedLayerMeta,
    workdir: str,
    target_file: str,
    oci_env: dict[str, str],
) -> dict[str, Any]:
    lang = normalize_language(task.repo_language, task, target_file)
    logical_total = env_meta.logical_bytes + ws_meta.logical_bytes
    return {
        "instance_id": task.instance_id,
        "repo": task.repo,
        "language": lang,
        "repo_language": task.repo_language or lang,
        "base_commit": task.base_commit,
        "workdir": workdir,
        "base_layer": env_meta.layer_id,
        "toolkit_layers": [],
        "workspace_layer": ws_meta.layer_id,
        "target_file": target_file,
        "dockerhub_tag": task.dockerhub_tag,
        "before_repo_set_cmd": task.before_repo_set_cmd,
        "selected_test_files_to_run": task.selected_test_files_to_run,
        "fail_to_pass": task.fail_to_pass,
        "pass_to_pass": task.pass_to_pass,
        "oci_env": oci_env or env_meta.oci_env,
        "logical_image_bytes": logical_total,
    }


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
    repos_filter = tuple(r.strip() for r in args.repos.split(",") if r.strip())
    resume = not args.no_resume
    index_rel = args.index_relpath.lstrip("/")
    index_out_path = out_remote_dir / index_rel

    print(
        f"[1/4] Loading {args.dataset} (config={args.config}, split={args.split}) metadata...",
        flush=True,
    )
    rows = load_pro_rows(args.dataset, args.config, args.split, args.metadata_file)
    tasks = select_tasks(rows, repos_filter, args.max_instances)
    if not tasks:
        raise RuntimeError(
            f"zero tasks matched dataset={args.dataset} config={args.config} repos={repos_filter}"
        )

    repo_counts = collections.Counter(t.repo for t in tasks)
    print(
        f"      Selected {len(tasks)} tasks across {len(repo_counts)} repositories",
        flush=True,
    )

    env_catalog: dict[str, PublishedLayerMeta] = {}
    workspace_catalog: dict[str, PublishedLayerMeta] = {}
    records_by_id: dict[str, dict[str, Any]] = {}
    skipped_instances: list[dict[str, str]] = []

    if resume:
        existing_index_path = (
            pathlib.Path(args.existing_index).resolve()
            if args.existing_index
            else index_out_path
        )
        existing_layers: dict[str, dict[str, Any]] = {}
        existing_instances: dict[str, dict[str, Any]] = {}
        if existing_index_path.is_file():
            try:
                existing_doc = json.loads(existing_index_path.read_text(encoding="utf-8"))
                raw_layers = existing_doc.get("layers") or {}
                if isinstance(raw_layers, dict):
                    existing_layers = {
                        str(k): dict(v) for k, v in raw_layers.items() if isinstance(v, dict)
                    }
                for inst in existing_doc.get("instances") or []:
                    if isinstance(inst, dict) and inst.get("instance_id"):
                        existing_instances[str(inst["instance_id"])] = inst
            except Exception as exc:
                print(
                    f"      Warning: ignoring unreadable existing index {existing_index_path}: {exc}",
                    flush=True,
                )

        for lid, ldoc in existing_layers.items():
            if str(ldoc.get("kind", "")).lower() == "base":
                verified_env = verify_five_file_layout(out_remote_dir, lid)
                if verified_env is not None and verified_env.logical_bytes > 0:
                    if int(ldoc.get("logical_bytes", 0)) > 0:
                        verified_env.logical_bytes = int(ldoc["logical_bytes"])
                    if isinstance(ldoc.get("oci_env"), dict):
                        verified_env.oci_env = {
                            str(k): str(v) for k, v in ldoc["oci_env"].items()
                        }
                    env_catalog[lid] = verified_env

        reused_count = 0
        for task in tasks:
            prev = existing_instances.get(task.instance_id)
            if prev is None:
                continue
            prev_base = str(prev.get("base_layer") or "")
            prev_ws = str(prev.get("workspace_layer") or f"swebench-pro/ws:{task.instance_id}")
            prev_target = str(prev.get("target_file") or "").strip()
            prev_workdir = str(prev.get("workdir") or "").strip()
            if not prev_base or not prev_target or prev_workdir not in CANDIDATE_WORKDIRS:
                continue
            if prev_base not in env_catalog:
                verified_env = verify_five_file_layout(out_remote_dir, prev_base)
                if verified_env is None or verified_env.logical_bytes <= 0:
                    continue
                env_catalog[prev_base] = verified_env
            verified_ws = verify_five_file_layout(out_remote_dir, prev_ws)
            if verified_ws is None or verified_ws.logical_bytes <= 0:
                continue
            saved_ws = existing_layers.get(prev_ws) or {}
            if int(saved_ws.get("logical_bytes", 0)) > 0:
                verified_ws.logical_bytes = int(saved_ws["logical_bytes"])
            workspace_catalog[prev_ws] = verified_ws

            env_meta = env_catalog[prev_base]
            oci_env = dict(prev.get("oci_env") or env_meta.oci_env)
            rec = _build_instance_record(
                task,
                env_meta,
                verified_ws,
                prev_workdir,
                prev_target,
                oci_env,
            )
            if int(prev.get("logical_image_bytes") or 0) > 0:
                rec["logical_image_bytes"] = int(prev["logical_image_bytes"])
            records_by_id[task.instance_id] = rec
            reused_count += 1

        if reused_count > 0:
            print(
                f"      Reused {reused_count}/{len(tasks)} pre-built instances from {existing_index_path}",
                flush=True,
            )

    pending_tasks = [t for t in tasks if t.instance_id not in records_by_id]
    execution_order = sorted(
        pending_tasks,
        key=lambda t: (t.repo, t.repo_language, t.instance_id),
    )

    batch_size = max(1, args.batch_size)
    total_batches = (len(execution_order) + batch_size - 1) // batch_size

    for batch_idx in range(total_batches):
        batch = execution_order[batch_idx * batch_size : (batch_idx + 1) * batch_size]
        print(
            f"[2/4] Batch {batch_idx + 1}/{total_batches}: pulling {len(batch)} SWE-bench Pro images...",
            flush=True,
        )

        pulled_refs: dict[str, str] = {}
        active_batch: list[ProTask] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.pull_jobs)) as pool:
            fut_map = {pool.submit(pull_pro_image, t): t for t in batch}
            for fut in concurrent.futures.as_completed(fut_map):
                task = fut_map[fut]
                try:
                    pulled_refs[task.instance_id] = fut.result()
                    active_batch.append(task)
                except Exception as exc:
                    if not args.skip_pull_failures:
                        raise
                    print(f"      Skipping {task.instance_id}: {exc}", flush=True)
                    skipped_instances.append(
                        {"instance_id": task.instance_id, "repo": task.repo, "error": str(exc)}
                    )

        if not active_batch:
            continue

        batch_env_meta: dict[str, tuple[str, dict[str, str], str]] = {}
        pending_envs: dict[str, tuple[str, ProTask, dict[str, str], str]] = {}
        for task in active_batch:
            ref = pulled_refs[task.instance_id]
            env_id, oci_env, oci_workdir = inspect_env_layer_key(ref, task)
            batch_env_meta[task.instance_id] = (env_id, oci_env, oci_workdir)
            if env_id not in env_catalog and env_id not in pending_envs:
                pending_envs[env_id] = (ref, task, oci_env, oci_workdir)

        if pending_envs:
            env_workers = max(1, min(6, args.publish_jobs, len(pending_envs)))
            print(
                f"      Publishing {len(pending_envs)} deduplicated env base layer(s) (workers={env_workers})...",
                flush=True,
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=env_workers) as pool:
                env_futs = {
                    pool.submit(
                        build_env_base_layer,
                        ref,
                        rep_task,
                        env_id,
                        oci_env,
                        oci_workdir,
                        stratabox_bin,
                        agent_bin,
                        static_sh,
                        work_dir,
                        out_remote_dir,
                        resume,
                    ): env_id
                    for env_id, (ref, rep_task, oci_env, oci_workdir) in pending_envs.items()
                }
                for fut in concurrent.futures.as_completed(env_futs):
                    env_id = env_futs[fut]
                    env_catalog[env_id] = fut.result()

        print(
            f"      Publishing {len(active_batch)} workspace layer(s) (workers={args.publish_jobs})...",
            flush=True,
        )
        ws_results: dict[str, tuple[PublishedLayerMeta, str, str]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.publish_jobs)) as pool:
            ws_futs = {
                pool.submit(
                    build_workspace_layer,
                    pulled_refs[t.instance_id],
                    t,
                    batch_env_meta[t.instance_id][2],
                    stratabox_bin,
                    work_dir,
                    out_remote_dir,
                    args.strip_git,
                    resume,
                ): t
                for t in active_batch
            }
            for fut in concurrent.futures.as_completed(ws_futs):
                task = ws_futs[fut]
                ws_results[task.instance_id] = fut.result()

        for task in active_batch:
            env_id, oci_env, _ = batch_env_meta[task.instance_id]
            env_meta = env_catalog[env_id]
            ws_meta, target_file, workdir = ws_results[task.instance_id]
            workspace_catalog[ws_meta.layer_id] = ws_meta
            records_by_id[task.instance_id] = _build_instance_record(
                task,
                env_meta,
                ws_meta,
                workdir,
                target_file,
                oci_env,
            )

        unique_refs = sorted(set(pulled_refs.values()))
        run_cmd(["docker", "image", "rm", "-f", *unique_refs], check=False)
        if (batch_idx + 1) % 3 == 0 or (batch_idx + 1) == total_batches:
            run_cmd(["docker", "image", "prune", "-f"], check=False)

    instance_records = [records_by_id[t.instance_id] for t in tasks if t.instance_id in records_by_id]
    if not instance_records:
        raise RuntimeError("zero SWE-bench Pro instances were packaged")

    cleanup_extraneous_export_dirs(out_remote_dir)

    used_env_ids = {str(r["base_layer"]) for r in instance_records}
    used_ws_ids = {str(r["workspace_layer"]) for r in instance_records}
    active_envs = {k: v for k, v in env_catalog.items() if k in used_env_ids}
    active_workspaces = {k: v for k, v in workspace_catalog.items() if k in used_ws_ids}

    all_layers: dict[str, PublishedLayerMeta] = {}
    all_layers.update(active_envs)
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

    present_repos = sorted({str(r["repo"]) for r in instance_records})
    lang_counts = dict(sorted(collections.Counter(str(r["language"]) for r in instance_records).items()))
    workdir_counts = dict(sorted(collections.Counter(str(r["workdir"]) for r in instance_records).items()))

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
            **({"oci_env": m.oci_env} if m.oci_env else {}),
        }
        for lid, m in sorted(all_layers.items())
    }

    index_payload: dict[str, Any] = {
        "schema_version": 1,
        "dataset": args.dataset,
        "config": args.config,
        "split": args.split,
        "instance_count": len(instance_records),
        "repos": present_repos,
        "language_counts": lang_counts,
        "workdir_counts": workdir_counts,
        "deduplication": {
            "total_instances": len(instance_records),
            "unique_base_layers": len(active_envs),
            "unique_toolkit_layers": 0,
            "unique_workspace_layers": len(active_workspaces),
            "total_unique_layers": len(all_layers),
            "aggregate_logical_image_bytes": aggregate_logical_bytes,
            "deduplicated_erofs_bytes": dedup_erofs_bytes,
            "deduplication_ratio": dedup_ratio,
            "bytes_saved_pct": saved_pct,
        },
        "layers": layers_json,
        "instances": instance_records,
        **({"skipped_instances": skipped_instances} if skipped_instances else {}),
    }

    write_hf_gitattributes(out_remote_dir)
    written_index = write_json_atomic(index_out_path, index_payload)

    if args.stats_out:
        stats_doc = {
            "dataset": args.dataset,
            "config": args.config,
            "split": args.split,
            "instance_count": len(instance_records),
            "repository_count": len(present_repos),
            "language_counts": lang_counts,
            "workdir_counts": workdir_counts,
            "repo_counts": dict(
                sorted(collections.Counter(str(r["repo"]) for r in instance_records).items())
            ),
            "deduplication": index_payload["deduplication"],
            "skipped_count": len(skipped_instances),
        }
        write_json_atomic(pathlib.Path(args.stats_out).resolve(), stats_doc)

    readme_path = (
        pathlib.Path(args.readme_out).resolve()
        if args.readme_out
        else (out_remote_dir / "README.md")
    )
    readme_path.parent.mkdir(parents=True, exist_ok=True)
    readme_tmp = readme_path.parent / f".{readme_path.name}.tmp"
    readme_tmp.write_text(render_hf_dataset_card(index_payload), encoding="utf-8")
    os.replace(readme_tmp, readme_path)

    elapsed = time.monotonic() - t_start
    print(
        f"[4/4] Completed {len(instance_records)} SWE-bench Pro instances in {elapsed:.1f}s -> {written_index}\n"
        f"      Unique layers: {len(active_envs)} env base + {len(active_workspaces)} workspaces = {len(all_layers)}\n"
        f"      Languages: {lang_counts} | Workdirs: {workdir_counts}\n"
        f"      Logical rootfs sum: {aggregate_logical_bytes / (1024 ** 3):.2f} GiB | "
        f"Deduplicated EROFS: {dedup_erofs_bytes / (1024 ** 3):.2f} GiB ({dedup_ratio:.2f}x, {saved_pct:.2f}% saved)",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
