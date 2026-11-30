"""Payload marshaling, virtual path rewriting, and state-sync helpers for `FnCall`."""

from __future__ import annotations

import base64
import posixpath
import re
import shlex
import stat
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

_VIRTUAL_FS_PREFIX = "_harbor_fs"
_MANAGED_ROOTS = ("logs", "tests", "solution", "runtime")
_SHELL_METACHARS = frozenset("|&;<>()$`\n")
_INLINE_PYTHON_BINS = frozenset({"python", "python3", "/usr/bin/python3", "/usr/bin/python"})
_MAX_FNCALL_OUTPUT_FILES_BYTES = 16 * 1024 * 1024
_MODES_MANIFEST_REL = ".stratabox_harbor_modes"
_MODE_LINE_RE = re.compile(r"^([0-7]{3,4}) (.+)$")
_BINARY_EXTENSIONS = frozenset(
    {
        ".pyc",
        ".pyo",
        ".so",
        ".o",
        ".a",
        ".bin",
        ".exe",
        ".dll",
        ".dylib",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".tgz",
        ".tar",
        ".bz2",
        ".xz",
        ".zst",
        ".7z",
        ".whl",
        ".egg",
        ".sqlite",
        ".db",
        ".wasm",
        ".class",
        ".jar",
    }
)

OutputCallback = Callable[[str, str], Awaitable[None]]
B64CacheEntry = tuple[int, int, tuple[str, ...], str, int, bytes | None]


def _is_rewritable_script_path(rel: str) -> bool:
    """Return True if *rel* is a non-binary script/config candidate under `/tests` or `/solution`."""
    if not (
        rel.startswith(f"{_VIRTUAL_FS_PREFIX}/tests/")
        or rel.startswith(f"{_VIRTUAL_FS_PREFIX}/solution/")
    ):
        return False
    suffix = posixpath.splitext(rel)[1].lower()
    return suffix not in _BINARY_EXTENSIONS


def _safe_session_prefix(session_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", session_id).strip("-")
    return (cleaned or "trial")[:32]


def _extract_inline_python(command: str) -> str | None:
    """Return inline Python code if *command* is a pure `python3 -c '<code>'` invocation."""
    stripped = command.strip()
    if not stripped:
        return None
    try:
        tokens = shlex.split(stripped)
    except ValueError:
        return None
    if len(tokens) != 3 or tokens[0] not in _INLINE_PYTHON_BINS or tokens[1] != "-c":
        return None
    prefix = stripped.split("-c", 1)[0]
    if any(ch in _SHELL_METACHARS for ch in prefix):
        return None
    return tokens[2]


def virtual_root_pattern(roots: tuple[str, ...]) -> re.Pattern[str]:
    """Build regex matching managed Harbor root paths and `/tmp` transfer prefixes."""
    alternatives = "|".join(re.escape(r) for r in roots)
    return re.compile(
        rf"(?<![A-Za-z0-9_./-])(/(?:(?:{alternatives})(?=/|\b)|tmp/(?:\.hb-transfer|harbor)-[A-Za-z0-9_.-]+))"
    )


def rewrite_virtual_paths(text: str, roots: tuple[str, ...]) -> str:
    """Rewrite Harbor virtual paths into `/workspace/_harbor_fs/...`."""
    pattern = virtual_root_pattern(roots)
    return pattern.sub(lambda m: f"/workspace/{_VIRTUAL_FS_PREFIX}{m.group(1)}", text)


def parse_modes_manifest(raw: bytes) -> dict[str, int]:
    """Parse octal executable mode lines emitted by the FnCall command epilogue."""
    modes: dict[str, int] = {}
    for raw_line in raw.decode("utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _MODE_LINE_RE.match(line)
        if match is not None:
            mode = int(match.group(1), 8) & 0o7777
            raw_rel = match.group(2)
        else:
            mode = 0o755
            raw_rel = line
        rel = raw_rel[2:] if raw_rel.startswith("./") else raw_rel.lstrip("/")
        clean_rel = posixpath.normpath(rel)
        if (
            not clean_rel
            or clean_rel in (".", _MODES_MANIFEST_REL)
            or clean_rel.startswith("..")
        ):
            continue
        if mode & 0o111:
            modes[clean_rel] = mode
    return modes


def prune_empty_parents(path: Path, root_resolved: Path, pinned_dirs: set[str]) -> None:
    """Remove empty non-pinned parent directories up to `root_resolved`."""
    parent = path.parent
    while parent != root_resolved and root_resolved in parent.parents:
        rel_parent = parent.relative_to(root_resolved).as_posix()
        if rel_parent in pinned_dirs or rel_parent == _VIRTUAL_FS_PREFIX:
            break
        try:
            parent.rmdir()
        except OSError:
            break
        parent = parent.parent


def collect_staged_payload(
    *,
    staging_root: Path,
    virtual_roots: tuple[str, ...],
    b64_cache: dict[str, B64CacheEntry],
    exec_modes: dict[str, int],
) -> tuple[dict[str, str], list[str], dict[str, int], dict[str, int], dict[str, bytes]]:
    """Collect staged files, dirs, exec modes, sent sizes, and rewritten-script snapshots."""
    files_b64: dict[str, str] = {}
    staged_dirs: list[str] = []
    exec_modes_to_apply: dict[str, int] = {}
    sent_sizes: dict[str, int] = {}
    rewritten_sent: dict[str, bytes] = {}
    root_resolved = staging_root.resolve()
    seen_rels: set[str] = set()

    for entry in sorted(staging_root.rglob("*")):
        rel = entry.relative_to(staging_root).as_posix()
        if rel == _MODES_MANIFEST_REL:
            continue
        if entry.is_dir() and not entry.is_symlink():
            staged_dirs.append(f"/workspace/{rel}")
            continue
        if entry.is_symlink() or not entry.is_file():
            continue
        try:
            resolved = entry.resolve()
            if resolved != root_resolved and root_resolved not in resolved.parents:
                continue
            st = entry.stat()
        except OSError:
            continue

        seen_rels.add(rel)
        is_rewritable = _is_rewritable_script_path(rel)
        roots_key = virtual_roots if is_rewritable else ()
        cached = b64_cache.get(rel)
        if (
            cached is not None
            and cached[0] == st.st_mtime_ns
            and cached[1] == st.st_size
            and cached[2] == roots_key
        ):
            b64_val = cached[3]
            raw_len = cached[4]
            rewritten_bytes = cached[5]
        else:
            raw = entry.read_bytes()
            rewritten_bytes = None
            if is_rewritable and b"\x00" not in raw:
                try:
                    decoded_text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    decoded_text = None
                if decoded_text is not None:
                    rewritten_text = rewrite_virtual_paths(decoded_text, virtual_roots)
                    if rewritten_text != decoded_text:
                        raw = rewritten_text.encode("utf-8")
                        rewritten_bytes = raw

            raw_len = len(raw)
            b64_val = base64.b64encode(raw).decode("ascii")
            b64_cache[rel] = (
                st.st_mtime_ns,
                st.st_size,
                roots_key,
                b64_val,
                raw_len,
                rewritten_bytes,
            )

        files_b64[rel] = b64_val
        sent_sizes[rel] = raw_len
        if rewritten_bytes is not None:
            rewritten_sent[rel] = rewritten_bytes

        mode = exec_modes.get(rel) or stat.S_IMODE(st.st_mode)
        if mode & 0o111:
            exec_modes_to_apply[f"/workspace/{rel}"] = mode

    for stale in list(b64_cache):
        if stale not in seen_rels:
            b64_cache.pop(stale, None)

    return files_b64, staged_dirs, exec_modes_to_apply, sent_sizes, rewritten_sent


def sync_output_files(
    result: Any,
    *,
    staging_root: Path,
    pinned_dirs: set[str],
    b64_cache: dict[str, B64CacheEntry],
    exec_modes: dict[str, int],
    sent_sizes: dict[str, int] | None = None,
    rewritten_sent: dict[str, bytes] | None = None,
) -> None:
    """Persist returned workspace files, deletions, and executable modes into host staging."""
    output_files: dict[str, bytes] = {}
    has_manifest = False
    raw_decoded = getattr(result, "output_files", None)
    raw_b64 = getattr(result, "output_files_b64", None)

    if isinstance(raw_decoded, dict) and (raw_decoded or not isinstance(raw_b64, dict)):
        has_manifest = True
        for rel, data in raw_decoded.items():
            if isinstance(data, (bytes, bytearray)):
                output_files[str(rel)] = bytes(data)
            elif isinstance(data, str):
                output_files[str(rel)] = data.encode("utf-8")
    elif isinstance(raw_b64, dict):
        has_manifest = True
        for rel, b64_val in raw_b64.items():
            if isinstance(b64_val, str):
                output_files[str(rel)] = base64.b64decode(b64_val)

    if not has_manifest:
        return

    total_returned_bytes = sum(len(content) for content in output_files.values())
    modes_raw = output_files.pop(_MODES_MANIFEST_REL, None)
    reported_exec_modes = parse_modes_manifest(modes_raw) if modes_raw is not None else None

    root_resolved = staging_root.resolve()
    rewritten_map = rewritten_sent or {}
    returned_paths: set[str] = set()

    for rel_path, content in output_files.items():
        clean_rel = posixpath.normpath(rel_path.lstrip("/"))
        if (
            not clean_rel
            or clean_rel in (".", _MODES_MANIFEST_REL)
            or clean_rel.startswith("..")
        ):
            continue
        dest = (staging_root / clean_rel).resolve()
        if dest != root_resolved and root_resolved not in dest.parents:
            continue
        returned_paths.add(clean_rel)

        if (
            clean_rel in rewritten_map
            and content == rewritten_map[clean_rel]
            and dest.is_file()
        ):
            continue

        if dest.is_file() and not dest.is_symlink():
            try:
                if dest.stat().st_size == len(content) and dest.read_bytes() == content:
                    continue
            except OSError:
                pass

        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        b64_cache.pop(clean_rel, None)

    for rel_path, sent_size in (sent_sizes or {}).items():
        if rel_path in returned_paths:
            continue
        if total_returned_bytes + sent_size > _MAX_FNCALL_OUTPUT_FILES_BYTES:
            continue
        target = (staging_root / rel_path).resolve()
        if target == root_resolved or root_resolved not in target.parents:
            continue
        if target.is_file() and not target.is_symlink():
            target.unlink(missing_ok=True)
            exec_modes.pop(rel_path, None)
            b64_cache.pop(rel_path, None)
            prune_empty_parents(target, root_resolved, pinned_dirs)

    if reported_exec_modes is not None:
        for prev_rel in list(exec_modes):
            if prev_rel in returned_paths and prev_rel not in reported_exec_modes:
                exec_modes.pop(prev_rel, None)
                dest = (staging_root / prev_rel).resolve()
                if dest.is_file() and not dest.is_symlink() and root_resolved in dest.parents:
                    cur_mode = stat.S_IMODE(dest.stat().st_mode)
                    if cur_mode & 0o111:
                        dest.chmod(cur_mode & ~0o111)
        for rel_path, mode in reported_exec_modes.items():
            dest = (staging_root / rel_path).resolve()
            if dest.is_file() and not dest.is_symlink() and root_resolved in dest.parents:
                exec_modes[rel_path] = mode
                if stat.S_IMODE(dest.stat().st_mode) != mode:
                    dest.chmod(mode)
    else:
        for rel_path, mode in list(exec_modes.items()):
            if rel_path in returned_paths:
                dest = (staging_root / rel_path).resolve()
                if dest.is_file() and not dest.is_symlink() and root_resolved in dest.parents:
                    if stat.S_IMODE(dest.stat().st_mode) != mode:
                        dest.chmod(mode)


def build_wrapped_shell_cmd(
    *,
    rewritten_cmd: str,
    staged_dirs: list[str],
    exec_modes_to_apply: dict[str, int],
    target_cwd: str,
    env: dict[str, str] | None,
    supports_native_env: bool,
) -> str:
    """Wrap *rewritten_cmd* with directory/chmod prelude and executable-mode epilogue."""
    prelude_parts: list[str] = []
    if staged_dirs:
        dir_args = " ".join(shlex.quote(d) for d in staged_dirs)
        prelude_parts.append(f"mkdir -p {dir_args}")
    if exec_modes_to_apply:
        by_mode: dict[int, list[str]] = {}
        for remote_f, mode in exec_modes_to_apply.items():
            by_mode.setdefault(mode & 0o7777, []).append(remote_f)
        for mode, paths in sorted(by_mode.items()):
            chmod_args = " ".join(shlex.quote(p) for p in paths)
            prelude_parts.append(f"chmod {mode:o} {chmod_args}")
    if target_cwd != "/workspace":
        prelude_parts.append(f"mkdir -p {shlex.quote(target_cwd)}")
        prelude_parts.append(f"cd {shlex.quote(target_cwd)}")
    if env and not supports_native_env:
        for key, value in env.items():
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                prelude_parts.append(f"export {key}={shlex.quote(value)}")

    bash_cmd = f"bash -c {shlex.quote(rewritten_cmd)}"
    run_body = " && ".join([*prelude_parts, bash_cmd]) if prelude_parts else bash_cmd
    modes_remote = shlex.quote(f"/workspace/{_MODES_MANIFEST_REL}")
    epilogue = (
        "__sbx_rc=$?; "
        "(cd /workspace && { "
        "find . -type f \\( -perm -100 -o -perm -010 -o -perm -001 \\) "
        "-exec stat -c '%a %n' {} + 2>/dev/null || "
        "find . -type f \\( -perm -100 -o -perm -010 -o -perm -001 \\) 2>/dev/null; "
        f"}} > {modes_remote}) 2>/dev/null || true; "
        "exit $__sbx_rc"
    )
    return f"{run_body}; {epilogue}"
