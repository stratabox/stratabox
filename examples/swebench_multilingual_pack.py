#!/usr/bin/env python3
"""Convert SWE-bench Multilingual evaluation images into deduplicated EROFS datasets.

Decomposes ``SWE-bench/SWE-bench_Multilingual`` container images (300 tasks across
41+ repositories and 9 programming languages: C, C++, Go, Java, JavaScript,
TypeScript, PHP, Ruby, and Rust) into two composable OverlayFS tiers published
with ``stratabox layer publish-dir``:

1. ``swebench-ml/env:<repo_slug>-<env_hash>`` (``--kind base``): deduplicated OS
   and language toolchain rootfs grouped by shared lower OCI layer digests
   (preserving ``/usr/local/go``, ``/usr/local/cargo``, ``/usr/local/rustup``,
   ``/opt``, ``/root/.m2``, ``/root/.gradle``, Node/NPM, PHP/Composer, and
   Ruby/Bundler), with ``/testbed`` stripped to an empty mountpoint, custom
   ``PATH`` executables linked into ``/usr/local/bin``, and the static
   ``stratabox-agent`` installed under ``/.stratabox/bin`` and ``/sbin``.
2. ``swebench-ml/ws:<instance_id>`` (``--kind workspace``): per-instance
   ``/testbed`` checkouts retaining ``/testbed/.git`` history by default so
   ``eval_script`` git commands execute identically offline.

Emits ``<out_remote_dir>/<index_relpath>`` (default ``index.json``), LFS
``.gitattributes``, and optional ``--stats-out`` / ``--readme-out`` artifacts for
``hf://datasets/stratabox/swebench-multilingual-erofs``.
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

DEFAULT_DATASET = "SWE-bench/SWE-bench_Multilingual"
DEFAULT_SPLIT = "test"
DEFAULT_MAX_INSTANCES = 300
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
    "PKG_CONFIG_PATH",
    "LD_LIBRARY_PATH",
    "LANG",
    "LC_ALL",
}

SOURCE_EXT_TO_LANG = {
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
    ".py": "python",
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
}

_DIFF_GIT_RE = re.compile(r"^diff --git a/(\S+) b/(\S+)$", re.MULTILINE)
_DIFF_OLD_RE = re.compile(r"^--- a/(\S+)$", re.MULTILINE)
_DIFF_NEW_RE = re.compile(r"^\+\+\+ b/(\S+)$", re.MULTILINE)
_START_MARKER_RE = re.compile(r">>>>>\s*Start Test Output", re.IGNORECASE)
_END_MARKER_RE = re.compile(r">>>>>\s*End Test Output", re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class MultilingualTask:
    instance_id: str
    repo: str
    version: str
    base_commit: str
    patch: str
    test_patch: str
    fail_to_pass: list[str]
    pass_to_pass: list[str]
    eval_script: str
    log_parser: str
    eval_type: str
    image: str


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


def resolve_target_file(task: MultilingualTask, testbed_dir: pathlib.Path) -> str:
    """Locate a verified source file inside ``testbed_dir`` for ``task``."""
    for cand in parse_patch_candidates(task.patch):
        if (testbed_dir / cand).is_file():
            return cand
    for cand in parse_patch_candidates(task.test_patch):
        if (testbed_dir / cand).is_file():
            return cand

    for dirpath, dirnames, filenames in os.walk(testbed_dir, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if not d.startswith(".") and d not in SKIP_WALK_DIRS
        )
        for fname in sorted(filenames):
            ext = pathlib.PurePosixPath(fname).suffix.lower()
            if ext in SOURCE_EXT_TO_LANG:
                full = pathlib.Path(dirpath) / fname
                if full.is_file():
                    return full.relative_to(testbed_dir).as_posix()

    for dirpath, dirnames, filenames in os.walk(testbed_dir, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for fname in sorted(filenames):
            full = pathlib.Path(dirpath) / fname
            if full.is_file():
                return full.relative_to(testbed_dir).as_posix()
    raise RuntimeError(f"no regular file located in /testbed for {task.instance_id}")


def infer_task_language(task: MultilingualTask, target_file: str) -> str:
    """Infer canonical programming language from patch paths, target file, and log parser."""
    ext_votes: collections.Counter[str] = collections.Counter()
    for path_str in [*parse_patch_candidates(task.patch), target_file]:
        ext = pathlib.PurePosixPath(path_str).suffix.lower()
        if ext in SOURCE_EXT_TO_LANG:
            lang = SOURCE_EXT_TO_LANG[ext]
            # Prefer implementation extensions over ambiguous `.h` headers when both appear
            weight = 1 if ext == ".h" else 3
            ext_votes[lang] += weight
    if ext_votes:
        if ext_votes["cpp"] > 0 and ext_votes["c"] > 0:
            return "cpp"
        return ext_votes.most_common(1)[0][0]

    lp = task.log_parser.lower()
    es = task.eval_script.lower()
    combined = f"{lp} {es}"
    if "cargo" in combined or "rustc" in combined:
        return "rust"
    if "go test" in combined or "gotest" in combined:
        return "go"
    if "mvn" in combined or "maven" in combined or "gradle" in combined or "junit" in combined:
        return "java"
    if "phpunit" in combined or "composer" in combined:
        return "php"
    if "rspec" in combined or "bundle exec" in combined or "minitest" in combined:
        return "ruby"
    if "jest" in combined or "vitest" in combined or "mocha" in combined or "pnpm" in combined or "yarn" in combined or "npm" in combined:
        return "javascript"
    if "cmake" in combined or "ctest" in combined or "g++" in combined:
        return "cpp"
    if "gcc" in combined or "make" in combined:
        return "c"
    return "unknown"


def extract_concise_test_cmd(eval_script: str) -> str:
    """Extract the core test invocation bounded by SWE-bench output markers."""
    if not eval_script.strip():
        return "git status"

    lines = eval_script.splitlines()
    start_idx = 0
    end_idx = len(lines)
    for idx, line in enumerate(lines):
        if _START_MARKER_RE.search(line):
            start_idx = idx + 1
            break
    for idx in range(start_idx, len(lines)):
        if _END_MARKER_RE.search(lines[idx]):
            end_idx = idx
            break

    body = [
        ln.strip()
        for ln in lines[start_idx:end_idx]
        if ln.strip()
        and not ln.strip().startswith("#")
        and not ln.strip().startswith("set -")
    ]
    if body:
        return " && ".join(body[:6])

    fallback = [
        ln.strip()
        for ln in lines
        if ln.strip()
        and not ln.strip().startswith(("#", "set -", "git checkout", "git apply", "cd /testbed", "source "))
    ]
    return fallback[-1] if fallback else "git status"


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


def load_multilingual_rows(
    dataset: str,
    split: str,
    metadata_file: str | None,
) -> list[dict[str, Any]]:
    """Load SWE-bench Multilingual metadata via local file, HF Parquet, or HF Datasets Server."""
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
    headers = {"User-Agent": "stratabox-swebench-multilingual-pack/1.0"}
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


def select_tasks(
    rows: list[dict[str, Any]],
    repos_filter: tuple[str, ...],
    max_instances: int,
) -> list[MultilingualTask]:
    allow_repos = set(repos_filter) if repos_filter else None
    grouped: dict[str, list[MultilingualTask]] = collections.defaultdict(list)
    repo_order: list[str] = []

    for r in rows:
        repo = str(r.get("repo") or "").strip()
        if not repo or (allow_repos is not None and repo not in allow_repos):
            continue
        if repo not in grouped:
            repo_order.append(repo)
        grouped[repo].append(
            MultilingualTask(
                instance_id=str(r["instance_id"]).strip(),
                repo=repo,
                version=str(r.get("version") or ""),
                base_commit=str(r.get("base_commit") or ""),
                patch=str(r.get("patch") or ""),
                test_patch=str(r.get("test_patch") or ""),
                fail_to_pass=normalize_list_field(r.get("FAIL_TO_PASS")),
                pass_to_pass=normalize_list_field(r.get("PASS_TO_PASS")),
                eval_script=str(r.get("eval_script") or ""),
                log_parser=str(r.get("log_parser") or ""),
                eval_type=str(r.get("eval_type") or ""),
                image=str(r.get("image") or "").strip(),
            )
        )

    queues = [
        collections.deque(sorted(grouped[r], key=lambda t: (t.version, t.instance_id)))
        for r in sorted(repo_order)
    ]
    selected: list[MultilingualTask] = []
    while queues and len(selected) < max_instances:
        next_q: list[collections.deque[MultilingualTask]] = []
        for q in queues:
            if q and len(selected) < max_instances:
                selected.append(q.popleft())
            if q:
                next_q.append(q)
        queues = next_q
    return selected


def candidate_multilingual_images(task: MultilingualTask) -> list[str]:
    """Generate ordered Docker image tag candidates for ``task``."""
    cands: list[str] = []

    def _push(ref: str) -> None:
        r = ref.strip()
        if not r:
            return
        last_slash = r.rfind("/")
        last_colon = r.rfind(":")
        if last_colon > last_slash:
            repo_part, tag_part = r[:last_colon], r[last_colon + 1 :]
        else:
            repo_part, tag_part = r, "latest"
        if "/" not in repo_part:
            repo_part = f"swebench/{repo_part}"
        norm = f"{repo_part.lower()}:{tag_part}"
        if norm not in cands:
            cands.append(norm)
        raw_norm = f"{repo_part}:{tag_part}"
        if raw_norm not in cands:
            cands.append(raw_norm)

    if task.image:
        _push(task.image)
        if "__" in task.image:
            _push(task.image.replace("__", "_1776_"))

    iid = task.instance_id
    id_1776_lower = iid.lower().replace("__", "_1776_")
    id_1776_raw = iid.replace("__", "_1776_")
    _push(f"swebench/sweb.eval.x86_64.{id_1776_lower}:latest")
    _push(f"swebench/sweb.eval.x86_64.{id_1776_raw}:latest")
    _push(f"ghcr.io/epoch-research/swe-bench.eval.x86_64.{iid}:latest")
    _push(f"ghcr.io/epoch-research/swe-bench.eval.x86_64.{iid.lower()}:latest")
    _push(f"mswebench/sweb.eval.x86_64.{id_1776_lower}:latest")
    return cands


def pull_multilingual_image(task: MultilingualTask) -> str:
    """Pull evaluation image for ``task`` across candidate registries with retry backoff."""
    cands = candidate_multilingual_images(task)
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
            if "not found" in low or "manifest unknown" in low or "does not exist" in low:
                break
            time.sleep(2.5 * (attempt + 1))
    raise RuntimeError(
        f"failed pulling image for {task.instance_id} (tried {cands[:3]}): {last_err}"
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


def inspect_env_layer_key(image_ref: str, task: MultilingualTask) -> tuple[str, dict[str, str]]:
    """Derive ``(env_base_layer_id, oci_env)`` from lower OCI layer digests and config."""
    res = run_cmd(["docker", "image", "inspect", image_ref])
    info = json.loads(res.stdout)[0]
    cfg = info.get("Config") or {}
    labels = cfg.get("Labels") or {}
    env_img = str(labels.get("swe-bench.env_image") or "").strip()
    layers = list((info.get("RootFS") or {}).get("Layers") or [])
    oci_env = parse_oci_env_map(list(cfg.get("Env") or []))

    # Group by lower OCI layer stack `layers[:-1]` so instances that share identical
    # base + toolchain + dependency layers deduplicate losslessly, while instances
    # with distinct lower build layers receive distinct environment IDs.
    if len(layers) > 1:
        joined = "\n".join(layers[:-1]).encode("utf-8")
        env_hash = hashlib.sha256(joined).hexdigest()[:10]
    elif env_img:
        env_hash = hashlib.sha256(env_img.encode("utf-8")).hexdigest()[:10]
    elif layers:
        env_hash = hashlib.sha256(layers[0].encode("utf-8")).hexdigest()[:10]
    else:
        raw = f"{task.repo}:{task.version}:{task.base_commit}".encode("utf-8")
        env_hash = hashlib.sha256(raw).hexdigest()[:10]

    repo_slug = re.sub(r"[^a-z0-9._-]+", "-", task.repo.lower().replace("/", "-")).strip("-")[:36]
    layer_id = f"swebench-ml/env:{repo_slug}-{env_hash}"
    return layer_id, oci_env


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
    env_layer_id: str,
    oci_env: dict[str, str],
    stratabox_bin: pathlib.Path,
    agent_bin: pathlib.Path,
    static_sh: pathlib.Path | None,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    resume: bool,
) -> PublishedLayerMeta:
    """Export deduplicated multilingual toolchain base rootfs minus ``/testbed``."""
    if resume:
        existing = verify_five_file_layout(out_remote_dir, env_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            existing.oci_env = dict(oci_env)
            return existing

    stage_dir = PathTempGuard(work_dir, "stage-ml-env")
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

        testbed_target = stage_dir.path / "testbed"
        remove_tree_clean(testbed_target)
        testbed_target.mkdir(parents=True, exist_ok=True)
        os.chmod(testbed_target, 0o755)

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


def build_workspace_layer(
    image_ref: str,
    task: MultilingualTask,
    stratabox_bin: pathlib.Path,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    strip_git: bool,
    resume: bool,
) -> tuple[PublishedLayerMeta, str]:
    """Extract ``/testbed`` (retaining ``.git`` by default) and publish workspace layer."""
    ws_layer_id = f"swebench-ml/ws:{task.instance_id}"
    stage_dir = PathTempGuard(work_dir, f"stage-ml-ws-{task.instance_id[:24]}")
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
        if strip_git:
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
    logical_gib = dedup["aggregate_logical_image_bytes"] / (1024**3)
    erofs_gib = dedup["deduplicated_erofs_bytes"] / (1024**3)
    lang_rows = "\n".join(
        f"| `{lang}` | {cnt} |" for lang, cnt in sorted(lang_counts.items(), key=lambda x: (-x[1], x[0]))
    )
    return f"""---
license: mit
task_categories:
  - text-generation
tags:
  - swe-bench
  - multilingual
  - erofs
  - stratabox
  - reinforcement-learning
  - code-execution
pretty_name: SWE-bench Multilingual Contiguous 256 KiB EROFS Layers for StrataBox
---

# `stratabox/swebench-multilingual-erofs`

Pre-converted contiguous 256 KiB-chunked **EROFS** container layers for **`SWE-bench/SWE-bench_Multilingual`** ({dedup['total_instances']} evaluation instances across {len(index_payload.get('repos') or [])} repositories and {len(lang_counts)} languages), formatted for zero-config HTTP Range on-demand mounting via **`hf://datasets/stratabox/swebench-multilingual-erofs`**.

## Deduplication Summary

| Metric | Value |
| :--- | :--- |
| **Total Instances** | `{dedup['total_instances']}` |
| **Repositories** | `{len(index_payload.get('repos') or [])}` |
| **Unique Environment Base Layers (`swebench-ml/env:*`)** | `{dedup['unique_base_layers']}` |
| **Unique Workspace Layers (`swebench-ml/ws:*`, `.git` retained)** | `{dedup['unique_workspace_layers']}` |
| **Total Unique EROFS Layers** | `{dedup['total_unique_layers']}` |
| **Aggregate Logical Image Size** | `{logical_gib:.2f} GiB` |
| **Deduplicated Contiguous EROFS Size** | `{erofs_gib:.2f} GiB` |
| **Deduplication Ratio / Storage Saved** | `{dedup['deduplication_ratio']:.2f}x` (`{dedup['bytes_saved_pct']:.2f}%` saved) |

## Language Distribution

| Language | Instances |
| :--- | ---: |
{lang_rows}

## Quick Start with StrataBox

```bash
STRATABOX_REMOTE_URI="hf://datasets/stratabox/swebench-multilingual-erofs" \\
  stratabox cluster --edges 1

STRATABOX_REMOTE_URI="hf://datasets/stratabox/swebench-multilingual-erofs" \\
  python3 examples/swebench_multilingual_boot_demo.py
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
        description="Package SWE-bench Multilingual Docker images into deduplicated EROFS layers."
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
        help="Optional path to write a generated Hugging Face Dataset Card README.md",
    )
    parser.add_argument(
        "--work-dir",
        default="/var/tmp/stratabox-swebench-ml-work",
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
    parser.add_argument("--split", default=DEFAULT_SPLIT)
    parser.add_argument(
        "--metadata-file",
        default=None,
        help="Optional local .parquet, .jsonl, or .json SWE-bench Multilingual metadata file",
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
        help="Maximum SWE-bench Multilingual instances to convert (default: 300)",
    )
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--pull-jobs", type=int, default=8)
    parser.add_argument("--publish-jobs", type=int, default=12)
    parser.add_argument(
        "--strip-git",
        action="store_true",
        help="Remove /testbed/.git (disabled by default because eval_script uses git)",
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

    print(f"[1/4] Loading {args.dataset} ({args.split}) metadata...", flush=True)
    rows = load_multilingual_rows(args.dataset, args.split, args.metadata_file)
    tasks = select_tasks(rows, repos_filter, args.max_instances)
    if not tasks:
        raise RuntimeError(f"zero tasks matched dataset={args.dataset} repos={repos_filter}")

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
                    existing_layers = {str(k): dict(v) for k, v in raw_layers.items() if isinstance(v, dict)}
                for inst in existing_doc.get("instances") or []:
                    if isinstance(inst, dict) and inst.get("instance_id"):
                        existing_instances[str(inst["instance_id"])] = inst
            except Exception as exc:
                print(f"      Warning: ignoring unreadable existing index {existing_index_path}: {exc}", flush=True)

        for lid, ldoc in existing_layers.items():
            if str(ldoc.get("kind", "")).lower() == "base":
                verified_env = verify_five_file_layout(out_remote_dir, lid)
                if verified_env is not None and verified_env.logical_bytes > 0:
                    if int(ldoc.get("logical_bytes", 0)) > 0:
                        verified_env.logical_bytes = int(ldoc["logical_bytes"])
                    if isinstance(ldoc.get("oci_env"), dict):
                        verified_env.oci_env = {str(k): str(v) for k, v in ldoc["oci_env"].items()}
                    env_catalog[lid] = verified_env

        reused_count = 0
        for task in tasks:
            prev = existing_instances.get(task.instance_id)
            if prev is None:
                continue
            prev_base = str(prev.get("base_layer") or "")
            prev_ws = str(prev.get("workspace_layer") or f"swebench-ml/ws:{task.instance_id}")
            prev_target = str(prev.get("target_file") or "").strip()
            if not prev_base or not prev_target:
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
            logical_total = int(prev.get("logical_image_bytes") or 0) or (
                env_meta.logical_bytes + verified_ws.logical_bytes
            )
            lang = str(prev.get("language") or "") or infer_task_language(task, prev_target)
            oci_env = dict(prev.get("oci_env") or env_meta.oci_env)
            records_by_id[task.instance_id] = {
                "instance_id": task.instance_id,
                "repo": task.repo,
                "language": lang,
                "version": task.version,
                "base_commit": task.base_commit,
                "base_layer": env_meta.layer_id,
                "toolkit_layers": [],
                "workspace_layer": verified_ws.layer_id,
                "target_file": prev_target,
                "test_cmd": extract_concise_test_cmd(task.eval_script),
                "eval_script": task.eval_script,
                "log_parser": task.log_parser,
                "eval_type": task.eval_type,
                "oci_env": oci_env,
                "logical_image_bytes": logical_total,
            }
            reused_count += 1

        if reused_count > 0:
            print(
                f"      Reused {reused_count}/{len(tasks)} pre-built instances from {existing_index_path}",
                flush=True,
            )

    pending_tasks = [t for t in tasks if t.instance_id not in records_by_id]
    execution_order = sorted(
        pending_tasks,
        key=lambda t: (t.repo, t.version, t.instance_id),
    )

    batch_size = max(1, args.batch_size)
    total_batches = (len(execution_order) + batch_size - 1) // batch_size

    for batch_idx in range(total_batches):
        batch = execution_order[batch_idx * batch_size : (batch_idx + 1) * batch_size]
        print(
            f"[2/4] Batch {batch_idx + 1}/{total_batches}: pulling {len(batch)} multilingual images...",
            flush=True,
        )

        pulled_refs: dict[str, str] = {}
        active_batch: list[MultilingualTask] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.pull_jobs)) as pool:
            fut_map = {pool.submit(pull_multilingual_image, t): t for t in batch}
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

        batch_env_ids: dict[str, tuple[str, dict[str, str]]] = {}
        pending_envs: dict[str, tuple[str, dict[str, str]]] = {}
        for task in active_batch:
            ref = pulled_refs[task.instance_id]
            env_id, oci_env = inspect_env_layer_key(ref, task)
            batch_env_ids[task.instance_id] = (env_id, oci_env)
            if env_id not in env_catalog and env_id not in pending_envs:
                pending_envs[env_id] = (ref, oci_env)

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
                        env_id,
                        oci_env,
                        stratabox_bin,
                        agent_bin,
                        static_sh,
                        work_dir,
                        out_remote_dir,
                        resume,
                    ): env_id
                    for env_id, (ref, oci_env) in pending_envs.items()
                }
                for fut in concurrent.futures.as_completed(env_futs):
                    env_id = env_futs[fut]
                    env_catalog[env_id] = fut.result()

        print(
            f"      Publishing {len(active_batch)} workspace layer(s) (workers={args.publish_jobs})...",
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
                    args.strip_git,
                    resume,
                ): t
                for t in active_batch
            }
            for fut in concurrent.futures.as_completed(ws_futs):
                task = ws_futs[fut]
                ws_results[task.instance_id] = fut.result()

        for task in active_batch:
            env_id, oci_env = batch_env_ids[task.instance_id]
            env_meta = env_catalog[env_id]
            ws_meta, target_file = ws_results[task.instance_id]
            workspace_catalog[ws_meta.layer_id] = ws_meta
            lang = infer_task_language(task, target_file)
            logical_total = env_meta.logical_bytes + ws_meta.logical_bytes
            records_by_id[task.instance_id] = {
                "instance_id": task.instance_id,
                "repo": task.repo,
                "language": lang,
                "version": task.version,
                "base_commit": task.base_commit,
                "base_layer": env_meta.layer_id,
                "toolkit_layers": [],
                "workspace_layer": ws_meta.layer_id,
                "target_file": target_file,
                "test_cmd": extract_concise_test_cmd(task.eval_script),
                "eval_script": task.eval_script,
                "log_parser": task.log_parser,
                "eval_type": task.eval_type,
                "oci_env": oci_env or env_meta.oci_env,
                "logical_image_bytes": logical_total,
            }

        unique_refs = sorted(set(pulled_refs.values()))
        run_cmd(["docker", "image", "rm", "-f", *unique_refs], check=False)
        if (batch_idx + 1) % 3 == 0 or (batch_idx + 1) == total_batches:
            run_cmd(["docker", "image", "prune", "-f"], check=False)

    instance_records = [records_by_id[t.instance_id] for t in tasks if t.instance_id in records_by_id]
    if not instance_records:
        raise RuntimeError("zero multilingual instances were packaged")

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
        "split": args.split,
        "instance_count": len(instance_records),
        "repos": present_repos,
        "language_counts": lang_counts,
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
            "split": args.split,
            "instance_count": len(instance_records),
            "repository_count": len(present_repos),
            "language_counts": lang_counts,
            "repo_counts": dict(sorted(collections.Counter(str(r["repo"]) for r in instance_records).items())),
            "deduplication": index_payload["deduplication"],
            "skipped_count": len(skipped_instances),
        }
        write_json_atomic(pathlib.Path(args.stats_out).resolve(), stats_doc)

    if args.readme_out:
        readme_path = pathlib.Path(args.readme_out).resolve()
        readme_path.parent.mkdir(parents=True, exist_ok=True)
        readme_path.write_text(render_hf_dataset_card(index_payload), encoding="utf-8")

    elapsed = time.monotonic() - t_start
    print(
        f"[4/4] Completed {len(instance_records)} multilingual instances in {elapsed:.1f}s -> {written_index}\n"
        f"      Unique layers: {len(active_envs)} env base + {len(active_workspaces)} workspaces = {len(all_layers)}\n"
        f"      Languages: {lang_counts}\n"
        f"      Logical rootfs sum: {aggregate_logical_bytes / (1024 ** 3):.2f} GiB | "
        f"Deduplicated EROFS: {dedup_erofs_bytes / (1024 ** 3):.2f} GiB ({dedup_ratio:.2f}x, {saved_pct:.2f}% saved)",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
