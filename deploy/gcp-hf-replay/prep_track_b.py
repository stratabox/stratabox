#!/usr/bin/env python3
"""Prepare real Hugging Face SWE trajectory slices and EROFS layers for StrataBox Track B.

Ingests real public Hugging Face Parquet shards (single-shard / selective column streaming)
and converts real public Docker Hub SWE images into StrataBox 256 KiB-chunked EROFS layers
published into `--shared-3fs-dir` (plus `--multi-device` `meta.erofs` + `data.blob` manifests
for 256 KiB sparse chunk accounting):

  * Track B1 (High-Fanout Page-Cache Sharing & Frozen Diff Read):
      - `Kwai-Klear/SWE-smith-mini_swe_agent_plus-trajectories-66k`
        joined on `instance_id` with `SWE-bench/SWE-smith`
      - Selects 4-6 real `jyangballin/swesmith.x86_64.*` Docker Hub images covering
        300-500+ real multi-turn SWE trajectories (`bash` + stateless `str_replace`,
        applying initial bug `patch` / branch checkout in `/testbed` on container init).

  * Track B2 (Low-Fanout 256 KiB Sparse Paging & 64-Turn Long Horizon):
      - `SWE-Gym/OpenHands-Sampled-Trajectories` joined with `SWE-Gym/SWE-Gym`
        (8-12 distinct `xingyaoww/sweb.eval.x86_64.*` images, ~2-3 trajectories/image)
      - `nebius/SWE-rebench-openhands-trajectories` joined with `nebius/SWE-rebench`
        filtered to `docker_image != null` (6-10 distinct `swerebench/sweb.eval.x86_64.*`
        images with 50-95 turn OpenHands `execute_bash` + `str_replace_editor` traces).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ON_DEMAND_CHUNK_BYTES = 262_144  # 256 KiB

WORKSPACE_ALIAS_RE = re.compile(r"/workspace/([A-Za-z0-9_.-]+)(?:/|\b)")
FENCED_BASH_RE = re.compile(r"```(?:bash|sh)\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
OH_FN_BLOCK_RE = re.compile(
    r"<function=([A-Za-z0-9_.-]+)>(.*?)</function>", re.DOTALL | re.IGNORECASE
)
OH_PARAM_RE = re.compile(
    r"<parameter=([A-Za-z0-9_.-]+)>(.*?)</parameter>", re.DOTALL | re.IGNORECASE
)
XML_EXEC_BASH_RE = re.compile(
    r"<execute_bash>\s*(.*?)\s*</execute_bash>", re.DOTALL | re.IGNORECASE
)


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[prep-track-b {ts}] {msg}", flush=True)


def percentile(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    if len(s) == 1:
        return float(s[0])
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(s[int(k)])
    return float(s[f] * (c - k) + s[c] * (k - f))


def summarize_counts(vals: list[int]) -> dict[str, float | int]:
    if not vals:
        return {"count": 0, "min": 0, "p50": 0.0, "avg": 0.0, "p95": 0.0, "max": 0}
    fvals = [float(v) for v in vals]
    return {
        "count": len(vals),
        "min": min(vals),
        "p50": round(percentile(fvals, 50), 1),
        "avg": round(statistics.fmean(fvals), 1),
        "p95": round(percentile(fvals, 95), 1),
        "max": max(vals),
    }


def safe_slug(text: str, max_len: int = 84) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", text.strip()).strip("-")
    if len(cleaned) <= max_len:
        return cleaned
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:10]
    return f"{cleaned[: max_len - 11]}-{digest}"


def make_layer_id(prefix: str, image_ref: str) -> str:
    repo_part = image_ref.split("/")[-1].split(":")[0]
    slug = safe_slug(repo_part.lower(), max_len=64)
    digest = hashlib.sha256(image_ref.encode("utf-8")).hexdigest()[:8]
    return f"base/{prefix}-{slug}:{digest}"


def locate_stratabox_bin(explicit: str | None) -> str:
    candidates = [
        explicit,
        shutil.which("stratabox"),
        shutil.which("stratabox-daemon"),
        "/usr/local/bin/stratabox",
        "/usr/local/bin/stratabox-daemon",
        "/opt/stratabox-deploy/bin/stratabox",
        "/opt/stratabox/stratabox/target/release/stratabox",
        "/opt/stratabox/stratabox/target/release/stratabox-daemon",
    ]
    for cand in candidates:
        if cand and Path(cand).is_file() and os.access(cand, os.X_OK):
            return str(Path(cand).resolve())
    raise FileNotFoundError(
        "Could not locate executable `stratabox` or `stratabox-daemon` binary; pass --stratabox-bin"
    )


# ---------------------------------------------------------------------------
# Docker Hub Registry v2 Lightweight Manifest Probe (Zero-Pull Size & 200 Check)
# ---------------------------------------------------------------------------
_DOCKER_TOKEN_CACHE: dict[str, tuple[str, float]] = {}


def split_docker_ref(image_ref: str) -> tuple[str, str]:
    ref = image_ref.strip()
    if ref.startswith("docker.io/"):
        ref = ref[len("docker.io/") :]
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    if last_colon > last_slash:
        repo, tag = ref[:last_colon], ref[last_colon + 1 :]
    else:
        repo, tag = ref, "latest"
    if "/" not in repo:
        repo = f"library/{repo}"
    return repo, tag


def probe_dockerhub_manifest(image_ref: str, timeout_s: float = 12.0) -> dict[str, Any] | None:
    """Verify public pullability on Docker Hub and compute exact compressed layer bytes."""
    repo, tag = split_docker_ref(image_ref)
    now = time.time()
    cached = _DOCKER_TOKEN_CACHE.get(repo)
    token = cached[0] if (cached and cached[1] > now) else None

    if not token:
        auth_url = (
            "https://auth.docker.io/token?service=registry.docker.io&"
            + urllib.parse.urlencode({"scope": f"repository:{repo}:pull"})
        )
        try:
            with urllib.request.urlopen(auth_url, timeout=timeout_s) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                token = payload.get("token") or payload.get("access_token")
                if token:
                    _DOCKER_TOKEN_CACHE[repo] = (token, now + 240.0)
        except Exception:
            return None

    if not token:
        return None

    accept = ", ".join(
        [
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        ]
    )

    def _head_exists(ref_or_digest: str) -> bool:
        # Docker Hub `HEAD /v2/.../manifests/...` does not consume pull rate-limit tokens.
        url = f"https://registry-1.docker.io/v2/{repo}/manifests/{ref_or_digest}"
        req = urllib.request.Request(
            url,
            method="HEAD",
            headers={"Authorization": f"Bearer {token}", "Accept": accept},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return resp.status == 200
        except urllib.error.HTTPError as he:
            return he.code == 429
        except Exception:
            return False

    def _fetch_manifest(ref_or_digest: str) -> dict[str, Any] | None:
        url = f"https://registry-1.docker.io/v2/{repo}/manifests/{ref_or_digest}"
        for attempt in range(3):
            req = urllib.request.Request(
                url,
                headers={"Authorization": f"Bearer {token}", "Accept": accept},
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as he:
                if he.code == 429 and attempt < 2:
                    time.sleep(2.0 * (attempt + 1))
                    continue
                return None
            except Exception:
                return None
        return None

    if not _head_exists(tag):
        return None

    manifest = _fetch_manifest(tag)
    if not manifest:
        return None

    # Resolve multi-arch index -> linux/amd64 manifest if needed
    if isinstance(manifest.get("manifests"), list):
        chosen_digest = None
        for entry in manifest["manifests"]:
            plat = entry.get("platform") or {}
            if plat.get("os") == "linux" and plat.get("architecture") in ("amd64", "x86_64"):
                chosen_digest = entry.get("digest")
                break
        if not chosen_digest and manifest["manifests"]:
            chosen_digest = manifest["manifests"][0].get("digest")
        if not chosen_digest:
            return None
        manifest = _fetch_manifest(chosen_digest)
        if not manifest:
            return None

    layers = manifest.get("layers") or []
    if not layers:
        return None

    comp_bytes = sum(int(layer.get("size") or 0) for layer in layers)
    return {
        "image_ref": f"{repo}:{tag}" if not repo.startswith("library/") else f"{repo[8:]}:{tag}",
        "repo": repo,
        "tag": tag,
        "layer_count": len(layers),
        "compressed_bytes": comp_bytes,
    }


def resolve_swesmith_docker_image(raw_image_name: str) -> str:
    img = (raw_image_name or "").strip()
    if not img:
        return ""
    if "/" not in img:
        img = "jyangballin/" + img.replace("__", "_1776_")
    return img


def candidate_swegym_docker_images(instance_id: str) -> list[str]:
    iid = instance_id.strip()
    lower_s = iid.lower().replace("__", "_s_")
    exact_s = iid.replace("__", "_s_")
    lower_1776 = iid.lower().replace("__", "_1776_")
    cands = [
        f"xingyaoww/sweb.eval.x86_64.{lower_s}:latest",
        f"xingyaoww/sweb.eval.x86_64.{exact_s}:latest",
        f"xingyaoww/sweb.eval.x86_64.{lower_1776}:latest",
    ]
    dedup: list[str] = []
    for c in cands:
        if c not in dedup:
            dedup.append(c)
    return dedup


# ---------------------------------------------------------------------------
# Multi-Format Trajectory Step Extraction
# ---------------------------------------------------------------------------
def _maybe_json_loads(val: Any) -> Any:
    if isinstance(val, str):
        s = val.strip()
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                return json.loads(s)
            except Exception:
                return val
    return val


def _normalize_editor_tool(name: str, args: dict[str, Any]) -> dict[str, Any] | None:
    cmd_type = str(args.get("command") or "").strip().lower()
    path = str(args.get("path") or args.get("file_path") or "").strip()

    # Stateless `mini-swe-agent-plus` `str_replace` tool often omits `command="str_replace"`
    if not cmd_type:
        if "old_str" in args and "new_str" in args and path:
            cmd_type = "str_replace"
        elif ("file_text" in args or "content" in args) and path:
            cmd_type = "create"
        elif path:
            cmd_type = "view"

    if not path:
        return None

    if cmd_type == "view":
        vr = args.get("view_range")
        if isinstance(vr, (list, tuple)) and len(vr) == 2:
            try:
                start_l = max(1, int(vr[0]))
                end_l = int(vr[1])
                sed_range = f"{start_l},{end_l}p" if end_l > 0 else f"{start_l},$p"
                return {
                    "kind": "bash",
                    "tool": name,
                    "cmd": f"nl -ba -- {sh_quote(path)} | sed -n '{sed_range}'",
                }
            except Exception:
                pass
        return {
            "kind": "bash",
            "tool": name,
            "cmd": f"if [ -d {sh_quote(path)} ]; then find {sh_quote(path)} -maxdepth 2 -not -path '*/.*' | head -n 120; else head -n 200 -- {sh_quote(path)}; fi",
        }

    if cmd_type in ("create", "write"):
        content = args.get("file_text")
        if content is None:
            content = args.get("content", "")
        return {
            "kind": "write_file",
            "tool": name,
            "path": path,
            "content": str(content),
        }

    if cmd_type == "str_replace":
        return {
            "kind": "str_replace",
            "tool": name,
            "path": path,
            "old_str": str(args.get("old_str") or ""),
            "new_str": str(args.get("new_str") or ""),
        }

    if cmd_type == "insert":
        try:
            insert_line = int(args.get("insert_line") or 0)
        except Exception:
            insert_line = 0
        return {
            "kind": "insert",
            "tool": name,
            "path": path,
            "insert_line": insert_line,
            "new_str": str(args.get("new_str") or args.get("file_text") or ""),
        }

    return None


def sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def _extract_step_from_tool_call(fn_name: str, raw_args: Any) -> dict[str, Any] | None:
    lname = (fn_name or "").strip().lower()
    if lname in ("finish", "submit", "agentfinishaction", "task_tracker", "think"):
        return None

    args = _maybe_json_loads(raw_args)
    if not isinstance(args, dict):
        if isinstance(args, str) and lname in ("bash", "execute_bash", "shell", "cmd"):
            args = {"command": args}
        else:
            return None

    if lname in ("bash", "execute_bash", "shell", "run", "terminal", "cmd"):
        cmd = str(args.get("command") or args.get("cmd") or "").strip()
        if not cmd or cmd in ("C-c", "^C", "EOF"):
            return None
        return {"kind": "bash", "tool": fn_name, "cmd": cmd}

    if lname in (
        "str_replace",
        "str_replace_editor",
        "str_replace_based_edit_tool",
        "file_editor",
        "edit_file",
    ):
        return _normalize_editor_tool(fn_name, args)

    if lname in ("execute_ipython_cell", "ipython"):
        code = str(args.get("code") or "").strip()
        if code:
            return {
                "kind": "bash",
                "tool": fn_name,
                "cmd": f"python3 -c {sh_quote(code)}",
            }

    return None


def _parse_text_fallback_actions(content: str) -> list[dict[str, Any]]:
    if not content:
        return []
    steps: list[dict[str, Any]] = []

    # 1. OpenHands `<function=name><parameter=k>v</parameter></function>` blocks
    for fn_match in OH_FN_BLOCK_RE.finditer(content):
        fn_name = fn_match.group(1).strip()
        body = fn_match.group(2)
        params: dict[str, Any] = {}
        for pm in OH_PARAM_RE.finditer(body):
            pk = pm.group(1).strip()
            pv = pm.group(2)
            if pv.startswith("\n"):
                pv = pv[1:]
            if pv.endswith("\n"):
                pv = pv[:-1]
            params[pk] = pv
        step = _extract_step_from_tool_call(fn_name, params)
        if step is not None:
            steps.append(step)
    if steps:
        return steps

    # 2. `<execute_bash>...</execute_bash>` XML blocks
    for xm in XML_EXEC_BASH_RE.finditer(content):
        cmd = xm.group(1).strip()
        if cmd:
            steps.append({"kind": "bash", "tool": "execute_bash_xml", "cmd": cmd})
    if steps:
        return steps

    # 3. Fenced ```bash ... ``` blocks (mini-swe-agent style)
    for bm in FENCED_BASH_RE.finditer(content):
        cmd = bm.group(1).strip()
        if cmd and "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT" not in cmd:
            steps.append({"kind": "bash", "tool": "fenced_bash", "cmd": cmd})
    return steps


def parse_messages_trajectory(raw_messages: Any) -> list[dict[str, Any]]:
    """Extract executable bash / file-edit steps from OpenAI/OpenHands/mini-swe-agent message lists."""
    msgs = _maybe_json_loads(raw_messages)
    if hasattr(msgs, "tolist"):
        msgs = msgs.tolist()
    if not isinstance(msgs, list):
        return []

    steps: list[dict[str, Any]] = []
    for turn in msgs:
        turn = _maybe_json_loads(turn)
        if not isinstance(turn, dict):
            continue
        role = str(turn.get("role") or turn.get("from") or turn.get("source") or "").lower()
        if role in ("system", "user", "human", "tool", "observation", "environment"):
            continue

        tcalls = _maybe_json_loads(turn.get("tool_calls"))
        if hasattr(tcalls, "tolist"):
            tcalls = tcalls.tolist()

        extracted_this_turn = 0
        if isinstance(tcalls, list) and tcalls:
            for tc in tcalls:
                tc = _maybe_json_loads(tc)
                if not isinstance(tc, dict):
                    continue
                fn_obj = _maybe_json_loads(tc.get("function"))
                if isinstance(fn_obj, dict):
                    fn_name = str(fn_obj.get("name") or tc.get("name") or "")
                    fn_args = fn_obj.get("arguments")
                else:
                    fn_name = str(tc.get("name") or "")
                    fn_args = tc.get("arguments")
                step = _extract_step_from_tool_call(fn_name, fn_args)
                if step is not None:
                    steps.append(step)
                    extracted_this_turn += 1

        if extracted_this_turn == 0:
            content = turn.get("content") or turn.get("value") or turn.get("message") or ""
            if isinstance(content, list):
                content = "\n".join(
                    str(part.get("text") or "")
                    for part in content
                    if isinstance(part, dict)
                )
            if isinstance(content, str) and content.strip():
                steps.extend(_parse_text_fallback_actions(content))

    return steps


def parse_openhands_history(raw_history: Any) -> list[dict[str, Any]]:
    """Extract executable steps from OpenHands `history` event streams (`SWE-Gym/OpenHands-Sampled-Trajectories`)."""
    hist = _maybe_json_loads(raw_history)
    if hasattr(hist, "tolist"):
        hist = hist.tolist()
    if not isinstance(hist, list):
        return []

    # Check if `history` is actually a `messages` array (`role` + `content`)
    if hist and isinstance(hist[0], dict) and ("role" in hist[0] or "from" in hist[0]):
        parsed = parse_messages_trajectory(hist)
        if parsed:
            return parsed

    steps: list[dict[str, Any]] = []
    for ev in hist:
        ev = _maybe_json_loads(ev)
        if not isinstance(ev, dict):
            continue
        src = str(ev.get("source") or "").lower()
        if src and src not in ("agent", "assistant", "llm"):
            # Skip environment observations or initial user prompt events
            if "observation" in ev and "action" not in ev:
                continue
            if src == "user":
                continue

        action = str(ev.get("action") or "").lower()
        args = _maybe_json_loads(ev.get("args")) or {}
        if not isinstance(args, dict):
            args = {}

        if action in ("run", "cmdrunaction", "execute_bash", "bash"):
            cmd = str(args.get("command") or ev.get("command") or "").strip()
            if cmd and cmd not in ("C-c", "^C", "EOF"):
                steps.append({"kind": "bash", "tool": "CmdRunAction", "cmd": cmd})
        elif action in ("run_ipython", "ipythonruncellaction"):
            code = str(args.get("code") or ev.get("code") or "").strip()
            if code:
                # OpenHands IPython often invokes ` edit_file_by_replace(...)` or python helpers;
                # run pure python snippets safely via python3 -c when standard syntax
                if "open_file(" not in code and "edit_file" not in code and "append_file" not in code:
                    steps.append(
                        {"kind": "bash", "tool": "IPythonRunCellAction", "cmd": f"python3 -c {sh_quote(code)}"}
                    )
        elif action in ("write", "filewriteaction"):
            path = str(args.get("path") or "").strip()
            content = str(args.get("content") or "")
            if path:
                steps.append({"kind": "write_file", "tool": "FileWriteAction", "path": path, "content": content})
        elif action in ("read", "filereadaction"):
            path = str(args.get("path") or "").strip()
            if path:
                steps.append({"kind": "bash", "tool": "FileReadAction", "cmd": f"head -n 200 -- {sh_quote(path)}"})
        elif action in ("edit", "fileeditaction"):
            step = _normalize_editor_tool("FileEditAction", args)
            if step is not None:
                steps.append(step)
        else:
            # Fallback if message/content holds `<execute_bash>` or `<function=...>`
            msg = str(ev.get("message") or args.get("thought") or "")
            if msg:
                steps.extend(_parse_text_fallback_actions(msg))

    return steps


def extract_workspace_aliases(steps: list[dict[str, Any]]) -> list[str]:
    aliases: list[str] = []
    for st in steps:
        for field in ("cmd", "path"):
            val = st.get(field)
            if isinstance(val, str):
                for m in WORKSPACE_ALIAS_RE.finditer(val):
                    name = m.group(1)
                    if name and name not in ("patch.diff", "tmp") and name not in aliases:
                        aliases.append(name)
    return aliases


# ---------------------------------------------------------------------------
# Hugging Face Single-Shard / Selective-Column Parquet Helpers
# ---------------------------------------------------------------------------
def list_parquet_files_in_hf_repo(repo_id: str, subdir_filter: str | None = None) -> list[str]:
    from huggingface_hub import HfApi

    api = HfApi()
    files = api.list_repo_files(repo_id=repo_id, repo_type="dataset")
    parquets = [f for f in files if f.endswith(".parquet")]
    if subdir_filter:
        filtered = [f for f in parquets if subdir_filter in f]
        if filtered:
            parquets = filtered
    return sorted(parquets)


def iter_hf_parquet_rows(
    repo_id: str,
    *,
    max_shards: int | None = None,
    subdir_filter: str | None = None,
    columns: list[str] | None = None,
    batch_size: int = 256,
    cache_dir: Path | None = None,
):
    from huggingface_hub import hf_hub_download
    import pyarrow.parquet as pq

    shards = list_parquet_files_in_hf_repo(repo_id, subdir_filter=subdir_filter)
    if not shards:
        raise RuntimeError(f"No .parquet files found in Hugging Face dataset {repo_id}")
    if max_shards is not None and max_shards > 0:
        shards = shards[:max_shards]

    for idx, shard_rel in enumerate(shards):
        log(f"  Downloading HF shard [{idx + 1}/{len(shards)}] {repo_id} :: {shard_rel}")
        local_path = hf_hub_download(
            repo_id=repo_id,
            filename=shard_rel,
            repo_type="dataset",
            cache_dir=str(cache_dir) if cache_dir else None,
        )
        pf = pq.ParquetFile(local_path)
        avail_cols = set(pf.schema_arrow.names)
        read_cols = [c for c in columns if c in avail_cols] if columns else None
        for batch in pf.iter_batches(batch_size=batch_size, columns=read_cols):
            for row in batch.to_pylist():
                row["_hf_shard"] = shard_rel
                yield row


# ---------------------------------------------------------------------------
# Dataset Slice Builders (Track B1 & Track B2)
# ---------------------------------------------------------------------------
def prepare_track_b1_swesmith(
    args: argparse.Namespace,
    hf_cache: Path,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Select 4-6 real `jyangballin/swesmith.x86_64.*` images covering 300-500+ multi-turn traces."""
    log("=== Track B1: Loading `SWE-bench/SWE-smith` environment index ===")
    env_by_id: dict[str, dict[str, Any]] = {}
    for row in iter_hf_parquet_rows(
        "SWE-bench/SWE-smith",
        columns=["instance_id", "repo", "image_name", "patch"],
        batch_size=1024,
        cache_dir=hf_cache,
    ):
        iid = str(row.get("instance_id") or "").strip()
        img = resolve_swesmith_docker_image(str(row.get("image_name") or ""))
        if iid and img:
            env_by_id[iid] = {
                "instance_id": iid,
                "repo": str(row.get("repo") or ""),
                "docker_image": img,
                "init_patch": str(row.get("patch") or ""),
            }
    log(f"Loaded {len(env_by_id)} `SWE-bench/SWE-smith` task environments.")

    traj_repo = "Kwai-Klear/SWE-smith-mini_swe_agent_plus-trajectories-66k"
    log(
        f"=== Track B1: Scanning up to {args.b1_max_trajectories_shards} shard(s) of `{traj_repo}` ==="
    )
    by_image: dict[str, list[dict[str, Any]]] = defaultdict(list)
    scanned = 0
    matched = 0

    for row in iter_hf_parquet_rows(
        traj_repo,
        max_shards=args.b1_max_trajectories_shards,
        batch_size=128,
        cache_dir=hf_cache,
    ):
        scanned += 1
        iid = str(row.get("instance_id") or "").strip()
        env = env_by_id.get(iid)
        if not env:
            continue

        raw_msgs = row.get("messages") or row.get("trajectory") or row.get("conversations")
        steps = parse_messages_trajectory(raw_msgs)
        if len(steps) < args.b1_min_turns:
            continue

        matched += 1
        img = env["docker_image"]
        if len(by_image[img]) < 160:
            by_image[img].append(
                {
                    "track": "B1",
                    "dataset": traj_repo,
                    "env_dataset": "SWE-bench/SWE-smith",
                    "instance_id": iid,
                    "repo": env["repo"] or str(row.get("repo") or ""),
                    "docker_image": img,
                    "workdir": "/testbed",
                    "init_patch": env["init_patch"],
                    "workspace_aliases": extract_workspace_aliases(steps),
                    "turn_count": len(steps),
                    "steps": steps,
                    "hf_shard": row.get("_hf_shard", ""),
                }
            )

    log(
        f"Scanned {scanned} B1 rows -> {matched} trajectories (>={args.b1_min_turns} turns) across {len(by_image)} SWE-smith images."
    )

    # Rank candidate images by trajectory coverage first, then verify Docker Hub manifest & size
    ranked_imgs = sorted(by_image.keys(), key=lambda k: len(by_image[k]), reverse=True)
    selected_images: dict[str, dict[str, Any]] = {}
    max_comp_bytes = int(args.max_compressed_gb * (1024**3))

    for img in ranked_imgs:
        if len(selected_images) >= args.b1_image_count:
            break
        if len(by_image[img]) < 15:
            continue
        probe = probe_dockerhub_manifest(img)
        if not probe:
            log(f"  [skip] Docker Hub probe failed for {img}")
            continue
        if probe["compressed_bytes"] > max_comp_bytes and len( ranked_imgs ) > args.b1_image_count * 2:
            log(
                f"  [skip] {img} compressed size {probe['compressed_bytes'] / (1024**3):.2f} GiB > {args.max_compressed_gb} GiB cap"
            )
            continue
        layer_id = make_layer_id("b1-swesmith", probe["image_ref"])
        selected_images[img] = {
            "track": "B1",
            "source_family": "SWE-smith",
            "docker_image": probe["image_ref"],
            "raw_docker_image": img,
            "layer_id": layer_id,
            "compressed_bytes": probe["compressed_bytes"],
            "oci_layer_count": probe["layer_count"],
        }
        log(
            f"  [B1 select {len(selected_images)}/{args.b1_image_count}] {probe['image_ref']} "
            f"(comp={probe['compressed_bytes'] / (1024**3):.2f} GiB, traces_avail={len(by_image[img])}) -> {layer_id}"
        )

    if not selected_images:
        raise RuntimeError("No pullable SWE-smith Docker Hub images matched Track B1 criteria.")

    # Round-robin draw across the selected 4-6 images up to b1_target_trajectories (300-500+)
    selected_trajs: list[dict[str, Any]] = []
    per_img_queues = {img: list(by_image[img]) for img in selected_images}
    while len(selected_trajs) < args.b1_target_trajectories:
        progressed = False
        for img, meta in selected_images.items():
            q = per_img_queues[img]
            if q and len(selected_trajs) < args.b1_target_trajectories:
                rec = dict(q.pop(0))
                rec["docker_image"] = meta["docker_image"]
                rec["layer_id"] = meta["layer_id"]
                selected_trajs.append(rec)
                progressed = True
        if not progressed:
            break

    log(
        f"Track B1 prepared: {len(selected_trajs)} real trajectories across {len(selected_images)} SWE-smith images "
        f"(turns={summarize_counts([t['turn_count'] for t in selected_trajs])})."
    )
    return selected_trajs, selected_images


def prepare_track_b2_swegym_and_rebench(
    args: argparse.Namespace,
    hf_cache: Path,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Select 8-12 SWE-Gym images (~2-3 traces/img) + 6-10 SWE-rebench images (50-95 turn traces)."""
    selected_images: dict[str, dict[str, Any]] = {}
    selected_trajs: list[dict[str, Any]] = []
    max_comp_bytes = int(args.max_compressed_gb * (1024**3))

    # --- Part A: SWE-Gym (`SWE-Gym/OpenHands-Sampled-Trajectories` + `SWE-Gym/SWE-Gym`) ---
    log("=== Track B2a: Loading `SWE-Gym/SWE-Gym` environment metadata ===")
    swegym_env: dict[str, dict[str, Any]] = {}
    for row in iter_hf_parquet_rows(
        "SWE-Gym/SWE-Gym",
        columns=["instance_id", "repo", "base_commit"],
        batch_size=512,
        cache_dir=hf_cache,
    ):
        iid = str(row.get("instance_id") or "").strip()
        if iid:
            swegym_env[iid] = {
                "instance_id": iid,
                "repo": str(row.get("repo") or ""),
                "base_commit": str(row.get("base_commit") or ""),
            }
    log(f"Loaded {len(swegym_env)} `SWE-Gym/SWE-Gym` instances.")

    swegym_traj_repo = "SWE-Gym/OpenHands-Sampled-Trajectories"
    log(f"=== Track B2a: Scanning `{swegym_traj_repo}` ===")
    swegym_by_iid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in iter_hf_parquet_rows(
        swegym_traj_repo,
        max_shards=2,
        batch_size=64,
        cache_dir=hf_cache,
    ):
        iid = str(row.get("instance_id") or "").strip()
        if not iid:
            inst_obj = _maybe_json_loads(row.get("instance"))
            if isinstance(inst_obj, dict):
                iid = str(inst_obj.get("instance_id") or "").strip()
        if not iid or (swegym_env and iid not in swegym_env):
            continue

        raw_hist = row.get("history")
        steps = parse_openhands_history(raw_hist) if raw_hist is not None else []
        if not steps and row.get("messages") is not None:
            steps = parse_messages_trajectory(row.get("messages"))
        if len(steps) < 8:
            continue

        if len(swegym_by_iid[iid]) < max(args.b2_swegym_traces_per_image, 4):
            env_info = swegym_env.get(iid, {"repo": "", "base_commit": ""})
            swegym_by_iid[iid].append(
                {
                    "track": "B2",
                    "subtrack": "swegym",
                    "dataset": swegym_traj_repo,
                    "env_dataset": "SWE-Gym/SWE-Gym",
                    "instance_id": iid,
                    "repo": env_info["repo"],
                    "base_commit": env_info["base_commit"],
                    "workdir": "/testbed",
                    "init_patch": "",
                    "workspace_aliases": extract_workspace_aliases(steps),
                    "turn_count": len(steps),
                    "steps": steps,
                    "hf_shard": row.get("_hf_shard", ""),
                }
            )
        if len(swegym_by_iid) >= args.b2_swegym_images * 6:
            break

    # Spread across distinct repos first for genuine low-fanout diversity
    swegym_iids = sorted(
        swegym_by_iid.keys(),
        key=lambda k: (len(swegym_by_iid[k]), max(t["turn_count"] for t in swegym_by_iid[k])),
        reverse=True,
    )
    seen_swegym_repos: Counter[str] = Counter()
    swegym_picked = 0
    for Pass in (0, 1):
        for iid in swegym_iids:
            if swegym_picked >= args.b2_swegym_images:
                break
            if any(m.get("instance_id") == iid for m in selected_images.values()):
                continue
            repo_name = swegym_by_iid[iid][0]["repo"]
            if Pass == 0 and seen_swegym_repos[repo_name] >= 2:
                continue

            probe = None
            for cand_img in candidate_swegym_docker_images(iid):
                probe = probe_dockerhub_manifest(cand_img)
                if probe:
                    break
            if not probe or probe["compressed_bytes"] > max_comp_bytes:
                continue

            img_ref = probe["image_ref"]
            layer_id = make_layer_id("b2-swegym", img_ref)
            selected_images[img_ref] = {
                "track": "B2",
                "source_family": "SWE-Gym",
                "instance_id": iid,
                "docker_image": img_ref,
                "raw_docker_image": img_ref,
                "layer_id": layer_id,
                "compressed_bytes": probe["compressed_bytes"],
                "oci_layer_count": probe["layer_count"],
            }
            for rec in swegym_by_iid[iid][: args.b2_swegym_traces_per_image]:
                item = dict(rec)
                item["docker_image"] = img_ref
                item["layer_id"] = layer_id
                selected_trajs.append(item)

            seen_swegym_repos[repo_name] += 1
            swegym_picked += 1
            log(
                f"  [B2 SWE-Gym {swegym_picked}/{args.b2_swegym_images}] {img_ref} "
                f"(comp={probe['compressed_bytes'] / (1024**3):.2f} GiB, traces={min(len(swegym_by_iid[iid]), args.b2_swegym_traces_per_image)}) -> {layer_id}"
            )

    # --- Part B: SWE-rebench (`nebius/SWE-rebench-openhands-trajectories` + `nebius/SWE-rebench`) ---
    log("=== Track B2b: Loading `nebius/SWE-rebench` pre-built `docker_image != null` index ===")
    rebench_env: dict[str, dict[str, Any]] = {}
    for row in iter_hf_parquet_rows(
        "nebius/SWE-rebench",
        columns=["instance_id", "repo", "docker_image", "base_commit"],
        batch_size=1024,
        cache_dir=hf_cache,
    ):
        iid = str(row.get("instance_id") or "").strip()
        dimg = str(row.get("docker_image") or "").strip()
        if iid and dimg and dimg.lower() not in ("none", "null"):
            rebench_env[iid] = {
                "instance_id": iid,
                "repo": str(row.get("repo") or ""),
                "docker_image": dimg,
                "base_commit": str(row.get("base_commit") or ""),
            }
    log(f"Loaded {len(rebench_env)} `nebius/SWE-rebench` instances with pre-built `docker_image`.")

    rebench_traj_repo = "nebius/SWE-rebench-openhands-trajectories"
    log(
        f"=== Track B2b: Scanning up to {args.b2_max_rebench_shards} shard(s) of `{rebench_traj_repo}` ==="
    )
    rebench_by_img: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in iter_hf_parquet_rows(
        rebench_traj_repo,
        max_shards=args.b2_max_rebench_shards,
        batch_size=64,
        cache_dir=hf_cache,
    ):
        iid = str(row.get("instance_id") or "").strip()
        env = rebench_env.get(iid)
        if not env:
            continue

        steps = parse_messages_trajectory(row.get("trajectory") or row.get("messages"))
        if len(steps) < args.b2_swerebench_min_turns:
            continue

        dimg = env["docker_image"]
        if len(rebench_by_img[dimg]) < max(args.b2_swerebench_traces_per_image, 4):
            rebench_by_img[dimg].append(
                {
                    "track": "B2",
                    "subtrack": "swerebench",
                    "dataset": rebench_traj_repo,
                    "env_dataset": "nebius/SWE-rebench",
                    "trajectory_id": str(row.get("trajectory_id") or ""),
                    "instance_id": iid,
                    "repo": env["repo"] or str(row.get("repo") or ""),
                    "base_commit": env["base_commit"],
                    "workdir": "/testbed",
                    "init_patch": "",
                    "workspace_aliases": extract_workspace_aliases(steps),
                    "turn_count": len(steps),
                    "steps": steps,
                    "hf_shard": row.get("_hf_shard", ""),
                }
            )
        if len(rebench_by_img) >= args.b2_swerebench_images * 6:
            break

    # Prioritize long-horizon (50-95 turn) trajectories across distinct repos
    rebench_imgs = sorted(
        rebench_by_img.keys(),
        key=lambda k: (
            max(t["turn_count"] for t in rebench_by_img[k]),
            len(rebench_by_img[k]),
        ),
        reverse=True,
    )
    rebench_picked = 0
    seen_rebench_repos: Counter[str] = Counter()
    for Pass in (0, 1):
        for dimg in rebench_imgs:
            if rebench_picked >= args.b2_swerebench_images:
                break
            repo_name = rebench_by_img[dimg][0]["repo"]
            if Pass == 0 and seen_rebench_repos[repo_name] >= 1:
                continue

            probe = probe_dockerhub_manifest(dimg)
            if not probe or probe["compressed_bytes"] > max_comp_bytes:
                continue

            img_ref = probe["image_ref"]
            if img_ref in selected_images:
                continue
            layer_id = make_layer_id("b2-swerebench", img_ref)
            selected_images[img_ref] = {
                "track": "B2",
                "source_family": "SWE-rebench",
                "instance_id": rebench_by_img[dimg][0]["instance_id"],
                "docker_image": img_ref,
                "raw_docker_image": dimg,
                "layer_id": layer_id,
                "compressed_bytes": probe["compressed_bytes"],
                "oci_layer_count": probe["layer_count"],
            }
            for rec in rebench_by_img[dimg][: args.b2_swerebench_traces_per_image]:
                item = dict(rec)
                item["docker_image"] = img_ref
                item["layer_id"] = layer_id
                selected_trajs.append(item)

            seen_rebench_repos[repo_name] += 1
            rebench_picked += 1
            max_t = max(t["turn_count"] for t in rebench_by_img[dimg])
            log(
                f"  [B2 SWE-rebench {rebench_picked}/{args.b2_swerebench_images}] {img_ref} "
                f"(comp={probe['compressed_bytes'] / (1024**3):.2f} GiB, max_turns={max_t}) -> {layer_id}"
            )

    log(
        f"Track B2 prepared: {len(selected_trajs)} real trajectories across {len(selected_images)} images "
        f"(SWE-Gym={swegym_picked}, SWE-rebench={rebench_picked}; turns={summarize_counts([t['turn_count'] for t in selected_trajs])})."
    )
    return selected_trajs, selected_images


# ---------------------------------------------------------------------------
# Docker Pull -> EROFS (`--shared-3fs-dir` + `--multi-device` 256 KiB Manifest)
# ---------------------------------------------------------------------------
def _safe_layer_slug_rust_compat(layer_id: str) -> str:
    # Matches `stratabox_storage::fs_util::safe_layer_slug`
    out = []
    for ch in layer_id.strip():
        if ch.isalnum() or ch in ("-", "_", "."):
            out.append(ch)
        else:
            out.append("_")
    slug = "".join(out).strip("_")
    return slug or "layer"


def import_one_docker_image_to_erofs(
    worker_idx: int,
    meta: dict[str, Any],
    *,
    stratabox_bin: str,
    shared_3fs_dir: Path,
    work_dir: Path,
    data_dir: Path,
    build_multidev: bool,
    prune_docker: bool,
) -> dict[str, Any]:
    layer_id = meta["layer_id"]
    docker_image = meta["docker_image"]
    slug = _safe_layer_slug_rust_compat(layer_id)
    record_cache_path = data_dir / "layer_records" / f"{slug}.json"
    shared_meta_path = shared_3fs_dir / f"{slug}.meta.json"

    if record_cache_path.is_file() and shared_meta_path.is_file():
        try:
            cached = json.loads(record_cache_path.read_text(encoding="utf-8"))
            if cached.get("erofs_total_bytes", 0) > 0:
                log(f"  [cache-hit] {layer_id} ({docker_image}) already published in {shared_3fs_dir}")
                return cached
        except Exception:
            pass

    t0 = time.perf_counter()
    worker_root = work_dir / f"worker_{worker_idx}_{os.getpid()}"
    stage_dir = worker_root / f"stage_{slug}"
    local_store = worker_root / f"store_{slug}"
    shutil.rmtree(stage_dir, ignore_errors=True)
    shutil.rmtree(local_store, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)
    local_store.mkdir(parents=True, exist_ok=True)

    tar_path = worker_root / f"{slug}.oci.tar"
    try:
        log(f"  [pull -> erofs] Pulling {docker_image} ...")
        for pull_attempt in range(4):
            pull_proc = subprocess.run(
                ["docker", "pull", "-q", docker_image],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if pull_proc.returncode == 0:
                break
            err_txt = (pull_proc.stderr or "").lower()
            if pull_attempt < 3 and ("toomanyrequests" in err_txt or "429" in err_txt or "timeout" in err_txt or "eof" in err_txt):
                backoff = 5.0 * (2**pull_attempt)
                log(f"  [retry {pull_attempt + 1}/3] transient docker pull error on {docker_image}, sleeping {backoff:.0f}s...")
                time.sleep(backoff)
                continue
            raise RuntimeError(
                f"docker pull failed for {docker_image} (rc={pull_proc.returncode}): {pull_proc.stderr.strip()}"
            )

        inspect_proc = subprocess.run(
            ["docker", "image", "inspect", docker_image],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        inspect_data = json.loads(inspect_proc.stdout)[0]
        oci_uncompressed_bytes = int(inspect_data.get("Size") or 0)
        oci_cfg = inspect_data.get("Config") or {}
        oci_workdir = str(oci_cfg.get("WorkingDir") or "/testbed")
        oci_env = list(oci_cfg.get("Env") or [])

        # Save once to disk-backed tar so optional `--multi-device` reuses the exact archive
        subprocess.run(
            ["docker", "save", "-o", str(tar_path), docker_image],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        manifest_out = stage_dir / f"{slug}.oci-manifest.json"
        cmd_single = [
            stratabox_bin,
            "layer",
            "import-oci",
            "--source",
            str(tar_path),
            "--output-dir",
            str(stage_dir),
            "--layer-id",
            layer_id,
            "--chunk-size",
            str(ON_DEMAND_CHUNK_BYTES),
            "--manifest-out",
            str(manifest_out),
            "--storage-root",
            str(local_store),
            "--shared-3fs-dir",
            str(shared_3fs_dir),
        ]
        proc_single = subprocess.run(
            cmd_single,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        single_manifest = json.loads(proc_single.stdout)
        compacted = single_manifest.get("compacted_layers") or []
        erofs_total_bytes = sum(int(c.get("erofs_size_bytes") or 0) for c in compacted)
        input_logical_sum = sum(int(c.get("input_bytes_sum") or 0) for c in compacted)

        # Collect exact published `.erofs` file names in `--shared-3fs-dir` for kernel `mincore(2)`
        shared_erofs_files: list[str] = []
        if shared_meta_path.is_file():
            smeta = json.loads(shared_meta_path.read_text(encoding="utf-8"))
            if smeta.get("erofs_file"):
                shared_erofs_files.append(smeta["erofs_file"])
            for comp in smeta.get("composite_components") or []:
                if comp.get("erofs_file"):
                    shared_erofs_files.append(comp["erofs_file"])

        multidev_info: dict[str, Any] | None = None
        if build_multidev:
            mdev_dir = shared_3fs_dir / "multidev"
            mdev_dir.mkdir(parents=True, exist_ok=True)
            mdev_manifest_out = mdev_dir / f"{slug}.multidev.oci-manifest.json"
            cmd_mdev = [
                stratabox_bin,
                "layer",
                "import-oci",
                "--source",
                str(tar_path),
                "--output-dir",
                str(mdev_dir),
                "--layer-id",
                f"{layer_id}-mdev",
                "--multi-device",
                "--chunk-size",
                str(ON_DEMAND_CHUNK_BYTES),
                "--manifest-out",
                str(mdev_manifest_out),
            ]
            proc_mdev = subprocess.run(
                cmd_mdev,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            mdev_manifest = json.loads(proc_mdev.stdout)
            mdev_comp = mdev_manifest.get("compacted_layers") or []
            meta_erofs_bytes = sum(int(c.get("erofs_size_bytes") or 0) for c in mdev_comp)
            data_blob_bytes = sum(int(c.get("blob_size_bytes") or 0) for c in mdev_comp)
            multidev_info = {
                "manifest_path": str(mdev_manifest_out),
                "meta_erofs_bytes": meta_erofs_bytes,
                "data_blob_bytes": data_blob_bytes,
                "chunk_size_bytes": ON_DEMAND_CHUNK_BYTES,
                "total_256k_chunks": math.ceil(data_blob_bytes / ON_DEMAND_CHUNK_BYTES),
                "meta_overhead_pct": round(
                    100.0 * meta_erofs_bytes / max(1, meta_erofs_bytes + data_blob_bytes), 3
                ),
                "files": [
                    {
                        "meta_erofs": str(c.get("erofs_path") or ""),
                        "data_blob": str(c.get("blob_path") or ""),
                        "meta_bytes": int(c.get("erofs_size_bytes") or 0),
                        "blob_bytes": int(c.get("blob_size_bytes") or 0),
                    }
                    for c in mdev_comp
                ],
            }

        elapsed_s = round(time.perf_counter() - t0, 2)
        result = {
            **meta,
            "slug": slug,
            "oci_uncompressed_bytes": oci_uncompressed_bytes or input_logical_sum,
            "oci_input_logical_bytes": input_logical_sum,
            "oci_workdir": oci_workdir,
            "oci_env": oci_env,
            "erofs_total_bytes": erofs_total_bytes,
            "erofs_total_256k_chunks": math.ceil(erofs_total_bytes / ON_DEMAND_CHUNK_BYTES),
            "compacted_part_count": len(compacted),
            "shared_erofs_files": shared_erofs_files,
            "multidev_256k": multidev_info,
            "import_wall_s": elapsed_s,
        }
        record_cache_path.parent.mkdir(parents=True, exist_ok=True)
        record_cache_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        log(
            f"  [done {elapsed_s:.1f}s] {layer_id} <- {docker_image}: "
            f"uncomp={result['oci_uncompressed_bytes'] / (1024**3):.2f} GiB, "
            f"erofs={erofs_total_bytes / (1024**3):.2f} GiB ({len(compacted)} part(s))"
            + (
                f", mdev_chunks={multidev_info['total_256k_chunks']}"
                if multidev_info
                else ""
            )
        )
        return result
    finally:
        with_suppress_rm(tar_path)
        shutil.rmtree(stage_dir, ignore_errors=True)
        shutil.rmtree(local_store, ignore_errors=True)
        if prune_docker:
            subprocess.run(
                ["docker", "image", "rm", "-f", docker_image],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )


def with_suppress_rm(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except Exception:
        pass


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fp:
        for r in rows:
            fp.write(json.dumps(r, ensure_ascii=False) + "\n")


def verify_control_layers(control_url: str, token: str, expected_layer_ids: list[str]) -> dict[str, Any]:
    url = f"{control_url.rstrip('/')}/v1/layers"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            visible = {item.get("layer_id") for item in (body.get("layers") or [])}
            matched = [lid for lid in expected_layer_ids if lid in visible]
            return {
                "reachable": True,
                "total_cluster_layers": len(visible),
                "expected_count": len(expected_layer_ids),
                "visible_expected_count": len(matched),
            }
    except Exception as exc:
        return {"reachable": False, "error": str(exc)}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Prepare Hugging Face SWE Parquet slices & StrataBox EROFS layers for Track B."
    )
    p.add_argument(
        "--data-dir",
        type=Path,
        default=Path("/opt/stratabox-loadgen/hf-track-b"),
        help="Output directory for normalized Track B JSONL trajectories & track_b_manifest.json.",
    )
    p.add_argument(
        "--shared-3fs-dir",
        type=Path,
        default=Path("/mnt/shared-3fs"),
        help="Shared NFSv4 / 3FS directory mounted across control and all Edge nodes.",
    )
    p.add_argument(
        "--work-dir",
        type=Path,
        default=Path("/var/tmp/stratabox-prep-track-b"),
        help="Disk-backed scratch directory for OCI unpacking & mkfs.erofs staging.",
    )
    p.add_argument(
        "--control-url",
        type=str,
        default=os.environ.get("STRATABOX_ENDPOINT", ""),
        help="Optional StrataBox control URL (`http://<ctrl>:18080`) for post-import catalog check.",
    )
    p.add_argument(
        "--token",
        type=str,
        default=os.environ.get("STRATABOX_TOKEN", "stratabox-root-token"),
        help="StrataBox IAM bearer token.",
    )
    p.add_argument(
        "--stratabox-bin",
        type=str,
        default=None,
        help="Explicit path to `stratabox` or `stratabox-daemon` binary.",
    )
    p.add_argument(
        "--tracks",
        type=str,
        choices=["all", "b1", "b2"],
        default="all",
        help="Which Track B sub-suites to prepare (`all`, `b1`, or `b2`).",
    )

    # Track B1 (`SWE-smith` High-Fanout)
    p.add_argument(
        "--b1-image-count",
        type=int,
        default=5,
        help="Number of real `jyangballin/swesmith.x86_64.*` Docker Hub images to import (target 4-6).",
    )
    p.add_argument(
        "--b1-target-trajectories",
        type=int,
        default=400,
        help="Number of real multi-turn SWE-smith trajectories to export (target 300-500+).",
    )
    p.add_argument(
        "--b1-min-turns",
        type=int,
        default=28,
        help="Minimum executable turns per SWE-smith trajectory.",
    )
    p.add_argument(
        "--b1-max-trajectories-shards",
        type=int,
        default=3,
        help="Max Parquet shards of `Kwai-Klear/SWE-smith-mini_swe_agent_plus-trajectories-66k` to scan.",
    )

    # Track B2 (`SWE-Gym` + `SWE-rebench` Sparse Paging & Long Horizon)
    p.add_argument(
        "--b2-swegym-images",
        type=int,
        default=8,
        help="Number of distinct `xingyaoww/sweb.eval.x86_64.*` SWE-Gym images (target 8-12).",
    )
    p.add_argument(
        "--b2-swegym-traces-per-image",
        type=int,
        default=3,
        help="Trajectories per SWE-Gym image (low fanout ~2-3).",
    )
    p.add_argument(
        "--b2-swerebench-images",
        type=int,
        default=6,
        help="Number of distinct `swerebench/sweb.eval.x86_64.*` SWE-rebench images (target 6-10).",
    )
    p.add_argument(
        "--b2-swerebench-traces-per-image",
        type=int,
        default=3,
        help="Trajectories per SWE-rebench image.",
    )
    p.add_argument(
        "--b2-swerebench-min-turns",
        type=int,
        default=48,
        help="Minimum executable turns per SWE-rebench trajectory (targets 50-95 turn traces).",
    )
    p.add_argument(
        "--b2-max-rebench-shards",
        type=int,
        default=3,
        help="Max Parquet shards of `nebius/SWE-rebench-openhands-trajectories` to scan.",
    )

    # OCI -> EROFS Import Controls
    p.add_argument(
        "--multidev-count",
        type=int,
        default=6,
        help="Number of Track B2 images to also emit as `--multi-device` (`meta.erofs` + `data.blob`).",
    )
    p.add_argument(
        "--import-jobs",
        type=int,
        default=4,
        help="Parallel `docker pull` + `stratabox layer import-oci` workers.",
    )
    p.add_argument(
        "--max-compressed-gb",
        type=float,
        default=3.8,
        help="Max compressed Docker Hub image size (GiB) when selecting candidate task images.",
    )
    p.add_argument(
        "--keep-docker-images",
        action="store_true",
        help="Keep pulled Docker images in `/var/lib/docker` after EROFS conversion.",
    )
    p.add_argument(
        "--skip-oci-import",
        action="store_true",
        help="Only download/parse Hugging Face Parquet slices without running `docker pull` / `import-oci`.",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    t_start = time.perf_counter()

    args.data_dir.mkdir(parents=True, exist_ok=True)
    args.work_dir.mkdir(parents=True, exist_ok=True)
    hf_cache = args.work_dir / "hf_cache"
    hf_cache.mkdir(parents=True, exist_ok=True)

    stratabox_bin = ""
    if not args.skip_oci_import:
        stratabox_bin = locate_stratabox_bin(args.stratabox_bin)
        args.shared_3fs_dir.mkdir(parents=True, exist_ok=True)
        log(f"Using StrataBox binary: {stratabox_bin}")
        log(f"Publishing EROFS layers to shared store: {args.shared_3fs_dir}")

    b1_trajs: list[dict[str, Any]] = []
    b1_images: dict[str, dict[str, Any]] = {}
    b2_trajs: list[dict[str, Any]] = []
    b2_images: dict[str, dict[str, Any]] = {}

    if args.tracks in ("all", "b1"):
        b1_trajs, b1_images = prepare_track_b1_swesmith(args, hf_cache)
    if args.tracks in ("all", "b2"):
        b2_trajs, b2_images = prepare_track_b2_swegym_and_rebench(args, hf_cache)

    all_images_ordered: list[dict[str, Any]] = list(b1_images.values()) + list(b2_images.values())
    imported_layers: dict[str, dict[str, Any]] = {}

    if not args.skip_oci_import and all_images_ordered:
        log(
            f"=== Converting {len(all_images_ordered)} real Docker Hub SWE images into 256 KiB-chunked EROFS "
            f"(jobs={args.import_jobs}, multidev_count={args.multidev_count}) ==="
        )
        # Prioritize SWE-Gym + SWE-rebench images for `--multi-device` 256 KiB chunked artifacts
        mdev_targets: set[str] = set()
        for meta in list(b2_images.values()) + list(b1_images.values()):
            if len(mdev_targets) >= args.multidev_count:
                break
            mdev_targets.add(meta["layer_id"])

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.import_jobs)) as pool:
            futs = {
                pool.submit(
                    import_one_docker_image_to_erofs,
                    idx % max(1, args.import_jobs),
                    meta,
                    stratabox_bin=stratabox_bin,
                    shared_3fs_dir=args.shared_3fs_dir,
                    work_dir=args.work_dir,
                    data_dir=args.data_dir,
                    build_multidev=(meta["layer_id"] in mdev_targets),
                    prune_docker=(not args.keep_docker_images),
                ): meta["layer_id"]
                for idx, meta in enumerate(all_images_ordered)
            }
            for fut in concurrent.futures.as_completed(futs):
                lid = futs[fut]
                res = fut.result()
                imported_layers[lid] = res
    else:
        for meta in all_images_ordered:
            imported_layers[meta["layer_id"]] = {
                **meta,
                "slug": _safe_layer_slug_rust_compat(meta["layer_id"]),
                "oci_uncompressed_bytes": int(meta.get("compressed_bytes", 0) * 2.3),
                "oci_workdir": "/testbed",
                "oci_env": [],
                "erofs_total_bytes": 0,
                "erofs_total_256k_chunks": 0,
                "shared_erofs_files": [],
                "multidev_256k": None,
            }

    # Enrich trajectories with imported image `oci_workdir` if different from `/testbed`
    for coll in (b1_trajs, b2_trajs):
        for rec in coll:
            lmeta = imported_layers.get(rec["layer_id"])
            if lmeta and lmeta.get("oci_workdir"):
                rec["workdir"] = lmeta["oci_workdir"]

    b1_jsonl = args.data_dir / "track_b1_swesmith.jsonl"
    b2_jsonl = args.data_dir / "track_b2_sparse_long.jsonl"
    if b1_trajs:
        write_jsonl(b1_jsonl, b1_trajs)
    if b2_trajs:
        write_jsonl(b2_jsonl, b2_trajs)

    b1_layer_list = [imported_layers[m["layer_id"]] for m in b1_images.values()]
    b2_layer_list = [imported_layers[m["layer_id"]] for m in b2_images.values()]

    control_check = None
    if args.control_url and not args.skip_oci_import:
        control_check = verify_control_layers(
            args.control_url,
            args.token,
            [m["layer_id"] for m in all_images_ordered],
        )

    manifest = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "prep_wall_s": round(time.perf_counter() - t_start, 2),
        "shared_3fs_dir": str(args.shared_3fs_dir),
        "chunk_size_bytes": ON_DEMAND_CHUNK_BYTES,
        "track_b1": {
            "jsonl_path": str(b1_jsonl),
            "dataset": "Kwai-Klear/SWE-smith-mini_swe_agent_plus-trajectories-66k",
            "env_dataset": "SWE-bench/SWE-smith",
            "trajectory_count": len(b1_trajs),
            "unique_image_count": len(b1_layer_list),
            "turns_summary": summarize_counts([t["turn_count"] for t in b1_trajs]),
            "total_compressed_bytes": sum(int(x.get("compressed_bytes", 0)) for x in b1_layer_list),
            "total_uncompressed_bytes": sum(
                int(x.get("oci_uncompressed_bytes", 0)) for x in b1_layer_list
            ),
            "total_erofs_bytes": sum(int(x.get("erofs_total_bytes", 0)) for x in b1_layer_list),
            "layers": b1_layer_list,
        },
        "track_b2": {
            "jsonl_path": str(b2_jsonl),
            "datasets": [
                "SWE-Gym/OpenHands-Sampled-Trajectories",
                "nebius/SWE-rebench-openhands-trajectories",
            ],
            "env_datasets": ["SWE-Gym/SWE-Gym", "nebius/SWE-rebench"],
            "trajectory_count": len(b2_trajs),
            "swegym_trajectory_count": sum(1 for t in b2_trajs if t.get("subtrack") == "swegym"),
            "swerebench_trajectory_count": sum(
                1 for t in b2_trajs if t.get("subtrack") == "swerebench"
            ),
            "unique_image_count": len(b2_layer_list),
            "swegym_image_count": sum(
                1 for x in b2_layer_list if x.get("source_family") == "SWE-Gym"
            ),
            "swerebench_image_count": sum(
                1 for x in b2_layer_list if x.get("source_family") == "SWE-rebench"
            ),
            "turns_summary": summarize_counts([t["turn_count"] for t in b2_trajs]),
            "swerebench_turns_summary": summarize_counts(
                [t["turn_count"] for t in b2_trajs if t.get("subtrack") == "swerebench"]
            ),
            "total_compressed_bytes": sum(int(x.get("compressed_bytes", 0)) for x in b2_layer_list),
            "total_uncompressed_bytes": sum(
                int(x.get("oci_uncompressed_bytes", 0)) for x in b2_layer_list
            ),
            "total_erofs_bytes": sum(int(x.get("erofs_total_bytes", 0)) for x in b2_layer_list),
            "layers": b2_layer_list,
        },
        "control_catalog_check": control_check,
    }

    manifest_path = args.data_dir / "track_b_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    log(f"Wrote Track B manifest -> {manifest_path} (total prep wall={manifest['prep_wall_s']}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
