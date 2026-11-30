#!/usr/bin/env python3
"""Prepare real Hugging Face datasets, EROFS layers, and Multi-Edge Firecracker snapshots for Track A & Track C.

Ingests real public slices from Hugging Face (using fast single-shard / column-projected Parquet downloads)
and writes normalized JSONL workloads + `manifest.json` on `sbx-lt-loadgen`:

  - Track A1 (`FnCall` Warm Python TIR):
      * `AI-MO/NuminaMath-TIR` (default: 1,000 real trajectories -> ~2,500 Python turn snippets)
      * `JoeYing/ReTool-SFT`   (default: 300 real multi-turn trajectories -> ~900 prefix-concatenated cells)
  - Track A2 (`FnCall` Two-Stage Python Judge + `Container` C++20 Judge):
      * `open-r1/verifiable-coding-problems-python` joined with `PrimeIntellect/SYNTHETIC-1`
        (`verifiable_code` DeepSeek-R1 rollouts with both `score=1.0` passing and `score=0.0` failing/TLE rollouts;
        default: 400 rollouts x up to 10 unit tests = ~3,000+ judge invocations)
      * `open-r1/codeforces-cots` joined with `open-r1/codeforces`
        (default: 150 real C++20 `g++ -O2 -std=c++20` compile + official_tests trajectories)
  - Track C1 (`MicroVm` Firecracker Multi-Edge Snapshot-Clone):
      * `yoonholee/terminalbench-trajectories` (default: 200 real multi-turn `Bash` trajectories across 3-5 real
        `alexgshaw/<task>:20251031` Docker Hub environments imported into EROFS + seeded as Firecracker snapshots)
      * `Elfsong/cybergym-tasks` (+ `sunblaze-ucb/cybergym` / `n132/arvo:<id>-vul` metadata & PoC triage; default: 30 tasks)
  - Track C2 (`FullVm` QEMU/KVM Kernel Isolation):
      * `live-kbench/live-kbench` (+ `zzra1n/SyzPilot-dataset` fallback if needed; default: 40 real `syzbot` bugs
        with Syzkaller C syscall reproducers compiled via `gcc -pthread` inside `FullVm` over `AF_VSOCK`)
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# ------------------------------------------------------------------------------
# Code Extraction & Prefix-Cell Helpers
# ------------------------------------------------------------------------------

PY_FENCE_RE = re.compile(r"```python\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
CPP_FENCE_RE = re.compile(r"```(?:cpp|c\+\+|cxx|cc)\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
ANY_FENCE_RE = re.compile(r"```[a-zA-Z0-9_+-]*\s*\n(.*?)```", re.DOTALL)
RETOOL_CODE_RE = re.compile(r"<code>\s*(?:```python\s*\n)?(.*?)(?:```)?\s*</code>", re.DOTALL | re.IGNORECASE)
SYZKALLER_URL_RE = re.compile(r"https?://syzkaller\.appspot\.com/[^\s\"'<>]+")


def sanitize_slug(raw: str, max_len: int = 48) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "-", raw.strip()).strip("-.")
    return (cleaned or "item")[:max_len]


def sanitize_snapshot_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "-", raw.strip()).strip("-.")
    return f"snap-{cleaned[:96]}"


def build_stateful_turn_scripts(cells: list[str], catch_prefix_errors: bool = False) -> list[str]:
    """Convert K sequential REPL cells into K standalone scripts with stateful prefix replay.

    Prior cells `0..k-1` run with `sys.stdout` muted so variables, functions, and imports
    persist identically to an interactive IPython kernel while only turn `k` emits stdout.
    """
    clean_cells = [c.strip() for c in cells if c and c.strip()]
    scripts: list[str] = []
    for k in range(len(clean_cells)):
        if k == 0:
            scripts.append(clean_cells[0] + "\n")
            continue

        parts: list[str] = [
            "import io as _sbx_io, sys as _sbx_sys",
            "_sbx_real_stdout = _sbx_sys.stdout",
            "_sbx_sys.stdout = _sbx_io.StringIO()",
            "try:",
        ]
        for prev in clean_cells[:k]:
            if catch_prefix_errors:
                parts.append("    try:")
                parts.append(textwrap.indent(prev, "        "))
                parts.append("    except Exception:")
                parts.append("        pass")
            else:
                parts.append(textwrap.indent(prev, "    "))
        parts.extend(
            [
                "finally:",
                "    _sbx_sys.stdout = _sbx_real_stdout",
                "",
                clean_cells[k],
                "",
            ]
        )
        scripts.append("\n".join(parts))
    return scripts


def wrap_fn_call_harness(solution_code: str, fn_name: str) -> str:
    """Append a universal stdin->function_call->stdout adapter for LeetCode/call-based tasks."""
    harness = f"""

# --- StrataBox Verifiable Call-Based Judge Adapter ---
if __name__ == "__main__":
    import inspect as _insp, json as _json, sys as _sys
    _raw = _sys.stdin.read().strip()
    try:
        _parsed = _json.loads(_raw)
    except Exception:
        _lines = [ln for ln in _raw.splitlines() if ln.strip()]
        _parsed = [_json.loads(ln) for ln in _lines]
    _target = None
    if "Solution" in globals():
        _inst = Solution()
        _target = getattr(_inst, {fn_name!r}, None)
    if _target is None:
        _target = globals().get({fn_name!r})
    if _target is None:
        raise RuntimeError("Missing entry function " + {fn_name!r})
    if isinstance(_parsed, list):
        try:
            _sig = _insp.signature(_target)
            _nparams = len([
                p for p in _sig.parameters.values()
                if p.kind in (_insp.Parameter.POSITIONAL_ONLY, _insp.Parameter.POSITIONAL_OR_KEYWORD)
            ])
        except Exception:
            _nparams = len(_parsed)
        _res = _target(*_parsed) if (_nparams == len(_parsed) and _nparams != 1) else (
            _target(_parsed[0]) if (_nparams == 1 and len(_parsed) == 1) else _target(_parsed)
        )
    elif isinstance(_parsed, dict):
        _res = _target(**_parsed)
    else:
        _res = _target(_parsed)
    try:
        print(_json.dumps(_res))
    except Exception:
        print(_res)
"""
    return solution_code.rstrip() + "\n" + harness


# ------------------------------------------------------------------------------
# Hugging Face Single-Shard & Column-Projected Parquet Helpers
# ------------------------------------------------------------------------------

def list_hf_parquet_files(repo_id: str, subdir_hint: str | None = None) -> tuple[str, list[str]]:
    """Return `(revision, parquet_files)` from `main` or `refs/convert/parquet`."""
    from huggingface_hub import HfApi

    api = HfApi()
    for rev in ("main", "refs/convert/parquet"):
        try:
            files = api.list_repo_files(repo_id=repo_id, repo_type="dataset", revision=rev)
        except Exception:
            continue
        pqs = [f for f in files if f.endswith(".parquet")]
        if subdir_hint:
            hinted = [f for f in pqs if subdir_hint in f]
            if hinted:
                return rev, sorted(hinted)
        if pqs:
            return rev, sorted(pqs)
    raise RuntimeError(f"No Parquet files found in Hugging Face dataset '{repo_id}'")


def download_hf_shard(repo_id: str, filename: str, revision: str, cache_dir: Path) -> Path:
    from huggingface_hub import hf_hub_download

    local = hf_hub_download(
        repo_id=repo_id,
        filename=filename,
        repo_type="dataset",
        revision=revision,
        cache_dir=str(cache_dir),
    )
    return Path(local)


def iter_parquet_dicts(parquet_path: Path, columns: list[str] | None = None, batch_size: int = 1024):
    import pyarrow.parquet as pq

    pf = pq.ParquetFile(parquet_path)
    avail = set(pf.schema_arrow.names)
    use_cols = [c for c in columns if c in avail] if columns else None
    for batch in pf.iter_batches(batch_size=batch_size, columns=use_cols):
        for row in batch.to_pylist():
            yield row


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    tmp.replace(path)


# ------------------------------------------------------------------------------
# Track A1: AI-MO/NuminaMath-TIR + JoeYing/ReTool-SFT
# ------------------------------------------------------------------------------

def prep_track_a1(cache_dir: Path, out_dir: Path, numina_count: int, retool_count: int) -> dict[str, Any]:
    print(f"\n[Track A1] Ingesting AI-MO/NuminaMath-TIR ({numina_count}) + JoeYing/ReTool-SFT ({retool_count})...", flush=True)
    trajectories: list[dict[str, Any]] = []

    # 1. AI-MO/NuminaMath-TIR
    rev, pqs = list_hf_parquet_files("AI-MO/NuminaMath-TIR", subdir_hint="train")
    numina_collected = 0
    numina_cells_total = 0
    for pq_rel in pqs:
        if numina_collected >= numina_count:
            break
        local_pq = download_hf_shard("AI-MO/NuminaMath-TIR", pq_rel, rev, cache_dir)
        for idx, row in enumerate(iter_parquet_dicts(local_pq, columns=["problem", "solution", "messages"])):
            text_blob = row.get("solution") or ""
            if not text_blob and isinstance(row.get("messages"), list):
                text_blob = "\n".join(
                    str(m.get("content", "")) for m in row["messages"] if isinstance(m, dict) and m.get("role") == "assistant"
                )
            cells = [m.strip() for m in PY_FENCE_RE.findall(str(text_blob)) if m.strip()]
            if not cells:
                continue
            # Prefer multi-turn (2+ cells) first, while still accepting clean single-turn TIR
            turn_scripts = build_stateful_turn_scripts(cells[:6], catch_prefix_errors=False)
            trajectories.append(
                {
                    "trajectory_id": f"numina-tir-{numina_collected:05d}",
                    "dataset": "AI-MO/NuminaMath-TIR",
                    "source_row_idx": idx,
                    "problem_preview": str(row.get("problem", ""))[:180],
                    "num_turns": len(turn_scripts),
                    "raw_cells": cells[:6],
                    "turn_scripts": turn_scripts,
                }
            )
            numina_collected += 1
            numina_cells_total += len(turn_scripts)
            if numina_collected >= numina_count:
                break

    if numina_collected == 0:
        raise RuntimeError("Failed to extract any Python TIR cells from AI-MO/NuminaMath-TIR")

    # 2. JoeYing/ReTool-SFT
    rev_rt, pqs_rt = list_hf_parquet_files("JoeYing/ReTool-SFT")
    retool_collected = 0
    retool_cells_total = 0
    for pq_rel in pqs_rt:
        if retool_collected >= retool_count:
            break
        local_pq = download_hf_shard("JoeYing/ReTool-SFT", pq_rel, rev_rt, cache_dir)
        for idx, row in enumerate(iter_parquet_dicts(local_pq)):
            msgs = row.get("messages") or row.get("conversations") or []
            if isinstance(msgs, str):
                try:
                    msgs = json.loads(msgs)
                except Exception:
                    msgs = []
            if not isinstance(msgs, list):
                msgs = []
            assistant_text = "\n".join(
                str(m.get("content") or m.get("value") or "")
                for m in msgs
                if isinstance(m, dict) and str(m.get("role") or m.get("from") or "").lower() in ("assistant", "gpt", "model")
            )
            if not assistant_text:
                assistant_text = " ".join(str(v) for v in row.values() if isinstance(v, str))

            cells = [c.strip() for c in RETOOL_CODE_RE.findall(assistant_text) if c.strip()]
            if not cells:
                cells = [c.strip() for c in PY_FENCE_RE.findall(assistant_text) if c.strip()]
            if not cells:
                continue

            turn_scripts = build_stateful_turn_scripts(cells[:7], catch_prefix_errors=True)
            trajectories.append(
                {
                    "trajectory_id": f"retool-sft-{retool_collected:05d}",
                    "dataset": "JoeYing/ReTool-SFT",
                    "source_row_idx": idx,
                    "problem_preview": str(msgs[0].get("content", "") if msgs and isinstance(msgs[0], dict) else "")[:180],
                    "num_turns": len(turn_scripts),
                    "raw_cells": cells[:7],
                    "turn_scripts": turn_scripts,
                }
            )
            retool_collected += 1
            retool_cells_total += len(turn_scripts)
            if retool_collected >= retool_count:
                break

    if retool_collected == 0:
        raise RuntimeError("Failed to extract multi-turn TIR cells from JoeYing/ReTool-SFT")

    out_path = out_dir / "track_a1_tir.jsonl"
    write_jsonl(out_path, trajectories)
    stats = {
        "file": str(out_path),
        "total_trajectories": len(trajectories),
        "total_turn_scripts": numina_cells_total + retool_cells_total,
        "numina_trajectories": numina_collected,
        "numina_cells": numina_cells_total,
        "retool_trajectories": retool_collected,
        "retool_cells": retool_cells_total,
    }
    print(f"  -> Saved {stats['total_trajectories']} TIR trajectories ({stats['total_turn_scripts']} executable cells) to {out_path}", flush=True)
    return stats


# ------------------------------------------------------------------------------
# Track A2: Python Two-Stage Judge (SYNTHETIC-1 + verifiable-coding-problems-python)
#           & C++20 Judge (open-r1/codeforces-cots + open-r1/codeforces)
# ------------------------------------------------------------------------------

def _normalize_test_cases(verif_raw: Any, max_tests: int = 10) -> tuple[str | None, list[dict[str, str]]]:
    """Parse `verification_info` into `(fn_name, [{'input': str, 'output': str}, ...])`."""
    if isinstance(verif_raw, str):
        try:
            verif = json.loads(verif_raw)
        except Exception:
            return None, []
    elif isinstance(verif_raw, dict):
        verif = verif_raw
    else:
        return None, []
    if not isinstance(verif, dict):
        return None, []

    # Unwrap nested structures if present
    if isinstance(verif.get("test_cases"), str):
        try:
            verif = dict(verif)
            verif["test_cases"] = json.loads(verif["test_cases"])
        except Exception:
            pass

    fn_name = verif.get("fn_name") or None
    tcs_raw = verif.get("test_cases")
    norm: list[dict[str, str]] = []

    if isinstance(tcs_raw, dict):
        if not fn_name and isinstance(tcs_raw.get("fn_name"), str):
            fn_name = tcs_raw["fn_name"]
        ins = tcs_raw.get("inputs") or tcs_raw.get("input") or []
        outs = tcs_raw.get("outputs") or tcs_raw.get("output") or []
        for inp, out in zip(ins[:max_tests], outs[:max_tests]):
            inp_s = inp if isinstance(inp, str) else json.dumps(inp)
            out_s = out if isinstance(out, str) else json.dumps(out)
            if len(inp_s) <= 250_000 and len(out_s) <= 250_000:
                norm.append({"input": inp_s, "output": out_s})
    elif isinstance(tcs_raw, list):
        for item in tcs_raw[:max_tests]:
            if not isinstance(item, dict):
                continue
            if not fn_name and isinstance(item.get("fn_name"), str):
                fn_name = item["fn_name"]
            t_type = str(item.get("type") or "")
            if t_type == "function_call" and not fn_name and isinstance(verif.get("fn_name"), str):
                fn_name = verif["fn_name"]
            inp = item.get("input", item.get("inputs", ""))
            out = item.get("output", item.get("outputs", ""))
            if isinstance(inp, list) and t_type == "stdin_stdout" and len(inp) == 1 and isinstance(inp[0], str):
                inp_s = inp[0]
            else:
                inp_s = inp if isinstance(inp, str) else json.dumps(inp)
            if isinstance(out, list) and t_type == "stdin_stdout" and len(out) == 1 and isinstance(out[0], str):
                out_s = out[0]
            else:
                out_s = out if isinstance(out, str) else json.dumps(out)
            if len(inp_s) <= 250_000 and len(out_s) <= 250_000:
                norm.append({"input": inp_s, "output": out_s})

    return fn_name, norm


def _extract_python_from_r1(text: str) -> str | None:
    after_think = text.split("</think>")[-1] if "</think>" in text else text
    matches = PY_FENCE_RE.findall(after_think)
    if matches:
        return matches[-1].strip()
    any_m = ANY_FENCE_RE.findall(after_think)
    for cand in reversed(any_m):
        c = cand.strip()
        if "def " in c or "import " in c or "input(" in c or "sys.stdin" in c or "print(" in c:
            return c
    return None


def _extract_cpp_from_r1(text: str) -> str | None:
    after_think = text.split("</think>")[-1] if "</think>" in text else text
    matches = CPP_FENCE_RE.findall(after_think)
    if matches:
        return matches[-1].strip()
    any_m = ANY_FENCE_RE.findall(after_think)
    for cand in reversed(any_m):
        c = cand.strip()
        if "#include" in c and "main" in c:
            return c
    return None


def _prompt_key(text: str) -> str:
    norm = re.sub(r"\s+", " ", (text or "").strip().lower())[:240]
    return hashlib.sha1(norm.encode("utf-8", errors="ignore")).hexdigest()[:16]


def prep_track_a2_python(cache_dir: Path, out_dir: Path, target_count: int) -> dict[str, Any]:
    print(
        f"\n[Track A2-Py] Joining open-r1/verifiable-coding-problems-python + PrimeIntellect/SYNTHETIC-1 ({target_count} rollouts)...",
        flush=True,
    )
    from huggingface_hub import HfFileSystem
    import pyarrow.parquet as pq

    # Load Python problems and unit tests from open-r1/verifiable-coding-problems-python
    rev_vcp, pqs_vcp = list_hf_parquet_files("open-r1/verifiable-coding-problems-python", subdir_hint="train")
    by_pid: dict[str, dict[str, Any]] = {}
    by_pkey: dict[str, dict[str, Any]] = {}

    for pq_rel in pqs_vcp[:2]:
        local_pq = download_hf_shard("open-r1/verifiable-coding-problems-python", pq_rel, rev_vcp, cache_dir)
        for row in iter_parquet_dicts(local_pq):
            verif = row.get("verification_info")
            if isinstance(verif, dict) and str(verif.get("language", "python")).lower() not in ("python", "python3", ""):
                continue
            fn_name, tcs = _normalize_test_cases(verif, max_tests=10)
            if len(tcs) < 2:
                continue
            pid = str(row.get("problem_id") or row.get("id") or "")
            prompt_txt = str(
                row.get("problem_statement")
                or row.get("problem")
                or row.get("prompt")
                or ""
            )
            if not prompt_txt and isinstance(row.get("messages"), list):
                prompt_txt = " ".join(str(m.get("content", "")) for m in row["messages"] if isinstance(m, dict))
            entry = {
                "problem_id": pid or f"vcp-{len(by_pkey)}",
                "fn_name": fn_name,
                "test_cases": tcs,
                "gold_standard_solution": str(row.get("gold_standard_solution") or ""),
                "prompt": prompt_txt[:300],
            }
            if pid:
                by_pid[pid] = entry
            if prompt_txt:
                by_pkey[_prompt_key(prompt_txt)] = entry
            if max(len(by_pid), len(by_pkey)) >= 8000:
                break
        if max(len(by_pid), len(by_pkey)) >= 8000:
            break

    if not by_pkey and not by_pid:
        raise RuntimeError("Failed to load test cases from open-r1/verifiable-coding-problems-python")

    print(
        f"  -> Indexed {max(len(by_pid), len(by_pkey))} verifiable Python problems "
        f"(by_pid={len(by_pid)}, by_pkey={len(by_pkey)}) from open-r1/verifiable-coding-problems-python",
        flush=True,
    )

    # Stream and project PrimeIntellect/SYNTHETIC-1 to pull real R1 coding rollouts (score=1.0 and score=0.0)
    rev_syn, pqs_syn = list_hf_parquet_files("PrimeIntellect/SYNTHETIC-1", subdir_hint="train")
    fs = HfFileSystem()

    passing_rollouts: list[dict[str, Any]] = []
    failing_rollouts: list[dict[str, Any]] = []
    want_pass = int(target_count * 0.65)
    want_fail = target_count - want_pass

    # Scan shards via lightweight Parquet column projection over HfFileSystem so we skip pure-math shards in <50ms
    for pq_rel in pqs_syn:
        if len(passing_rollouts) >= want_pass and len(failing_rollouts) >= want_fail:
            break
        hf_uri = f"datasets/PrimeIntellect/SYNTHETIC-1/{pq_rel}"
        try:
            with fs.open(hf_uri, "rb") as fobj:
                pf = pq.ParquetFile(fobj)
                schema_names = set(pf.schema_arrow.names)
                if "task_type" in schema_names:
                    probe = pf.read_row_group(0, columns=["task_type"]).column("task_type").to_pylist()
                    has_code = any("code" in str(t).lower() for t in probe if t)
                    if not has_code and pf.num_row_groups > 1:
                        probe_last = pf.read_row_group(pf.num_row_groups - 1, columns=["task_type"]).column("task_type").to_pylist()
                        has_code = any("code" in str(t).lower() for t in probe_last if t)
                    if not has_code:
                        continue
        except Exception:
            pass

        local_syn = download_hf_shard("PrimeIntellect/SYNTHETIC-1", pq_rel, rev_syn, cache_dir)
        cols = ["problem_id", "task_type", "prompt", "llm_response", "score", "verification_info"]
        for r_idx, row in enumerate(iter_parquet_dicts(local_syn, columns=cols)):
            ttype = str(row.get("task_type") or "").lower()
            if "code" not in ttype or "swe" in ttype or "commit" in ttype:
                continue
            llm_resp = str(row.get("llm_response") or "")
            py_code = _extract_python_from_r1(llm_resp)
            score_val = float(row.get("score") if row.get("score") is not None else 0.0)

            pid = str(row.get("problem_id") or "")
            p_txt = str(row.get("prompt") or "")
            if "c++" in p_txt.lower()[:200] or "rust" in p_txt.lower()[:200] or "javascript" in p_txt.lower()[:200]:
                continue

            matched = by_pid.get(pid) or (by_pkey.get(_prompt_key(p_txt)) if p_txt else None)
            fn_name: str | None = None
            tcs: list[dict[str, str]] = []
            join_mode = "joined_open_r1_vcp_python"
            if matched:
                fn_name = matched["fn_name"]
                tcs = matched["test_cases"]
            elif row.get("verification_info"):
                fn_name, tcs = _normalize_test_cases(row.get("verification_info"), max_tests=10)
                join_mode = "synthetic_1_embedded_verif"

            if len(tcs) < 2:
                continue

            # Keep genuine score=0.0 rollouts even if code is malformed/broken so Stage-1 AST gate is exercised.
            if not py_code:
                if score_val == 0.0 and len(failing_rollouts) < want_fail:
                    py_code = llm_resp[-600:]  # unparseable / truncated R1 trace -> real AST gate rejection
                else:
                    continue

            exec_code = wrap_fn_call_harness(py_code, fn_name) if (fn_name and py_code) else py_code
            rec = {
                "rollout_id": f"syn1-py-{len(passing_rollouts) + len(failing_rollouts):05d}",
                "dataset": "PrimeIntellect/SYNTHETIC-1+open-r1/verifiable-coding-problems-python",
                "join_mode": join_mode,
                "problem_id": pid or (matched["problem_id"] if matched else f"syn1-{r_idx}"),
                "r1_score": score_val,
                "fn_name": fn_name,
                "code": exec_code,
                "test_cases": tcs[:10],
            }
            if score_val >= 0.99 and len(passing_rollouts) < want_pass:
                passing_rollouts.append(rec)
            elif score_val < 0.5 and len(failing_rollouts) < want_fail:
                failing_rollouts.append(rec)

            if len(passing_rollouts) >= want_pass and len(failing_rollouts) >= want_fail:
                break

    rollouts = passing_rollouts + failing_rollouts
    # If SYNTHETIC-1 shard scan yielded fewer than target_count (e.g. if more problems needed from vcp-python),
    # top up remaining slots using real gold_standard_solution rollouts from open-r1/verifiable-coding-problems-python
    if len(rollouts) < target_count:
        fallback_pool = list(by_pid.values()) if by_pid else list(by_pkey.values())
        for vcp_item in fallback_pool:
            if len(rollouts) >= target_count:
                break
            gold = _extract_python_from_r1(vcp_item["gold_standard_solution"]) or vcp_item["gold_standard_solution"].strip()
            if not gold:
                continue
            fn_name = vcp_item["fn_name"]
            exec_code = wrap_fn_call_harness(gold, fn_name) if fn_name else gold
            rollouts.append(
                {
                    "rollout_id": f"vcp-py-{len(rollouts):05d}",
                    "dataset": "open-r1/verifiable-coding-problems-python",
                    "join_mode": "open_r1_vcp_reference",
                    "problem_id": vcp_item["problem_id"],
                    "r1_score": 1.0,
                    "fn_name": fn_name,
                    "code": exec_code,
                    "test_cases": vcp_item["test_cases"][:10],
                }
            )

    rng = random.Random(42)
    rng.shuffle(rollouts)
    rollouts = rollouts[:target_count]
    total_tests = sum(len(r["test_cases"]) for r in rollouts)
    out_path = out_dir / "track_a2_py_judge.jsonl"
    write_jsonl(out_path, rollouts)
    stats = {
        "file": str(out_path),
        "total_rollouts": len(rollouts),
        "synthetic1_passing": len(passing_rollouts),
        "synthetic1_failing": len(failing_rollouts),
        "total_unit_tests": total_tests,
    }
    print(
        f"  -> Saved {len(rollouts)} Python judge rollouts "
        f"(pass={len(passing_rollouts)}, fail/TLE={len(failing_rollouts)}, unit_tests={total_tests}) to {out_path}",
        flush=True,
    )
    return stats


def prep_track_a2_cpp(cache_dir: Path, out_dir: Path, cpp_count: int) -> dict[str, Any]:
    print(f"\n[Track A2-CPP] Joining open-r1/codeforces-cots + open-r1/codeforces ({cpp_count} C++20 rollouts)...", flush=True)
    from huggingface_hub import HfApi

    api = HfApi()
    cf_files = api.list_repo_files(repo_id="open-r1/codeforces", repo_type="dataset", revision="main")
    # Exclude `generated_tests/` (~110 GB fuzz tests) and read `verifiable` or base problem shards only.
    cf_pqs = sorted(
        f for f in cf_files
        if f.endswith(".parquet") and "generated_tests" not in f and ("verifiable" in f or "default" in f or "data/" in f)
    )
    if not cf_pqs:
        cf_pqs = sorted(f for f in cf_files if f.endswith(".parquet") and "generated_tests" not in f)

    # Prefer `verifiable/` shards first
    cf_pqs.sort(key=lambda p: (0 if "verifiable" in p else 1, p))

    cf_problems: dict[str, dict[str, Any]] = {}
    cols_cf = ["id", "name", "official_tests", "input_mode", "time_limit", "memory_limit", "generated_checker", "executable"]
    for pq_rel in cf_pqs[:3]:
        local_pq = download_hf_shard("open-r1/codeforces", pq_rel, "main", cache_dir)
        for row in iter_parquet_dicts(local_pq, columns=cols_cf):
            pid = str(row.get("id") or "").strip()
            if not pid:
                continue
            inp_mode = str(row.get("input_mode") or "stdio").lower()
            if "stdio" not in inp_mode and "standard" not in inp_mode:
                continue
            raw_tests = row.get("official_tests") or []
            if isinstance(raw_tests, str):
                try:
                    raw_tests = json.loads(raw_tests)
                except Exception:
                    raw_tests = []
            if not isinstance(raw_tests, list):
                raw_tests = []
            clean_tests: list[dict[str, str]] = []
            for tc in raw_tests[:8]:
                if isinstance(tc, dict) and tc.get("input") is not None and tc.get("output") is not None:
                    inp_s = str(tc["input"])
                    out_s = str(tc["output"])
                    if len(inp_s) <= 128_000 and len(out_s) <= 128_000:
                        clean_tests.append({"input": inp_s, "output": out_s})
            if not clean_tests:
                continue
            cf_problems[pid] = {
                "id": pid,
                "name": str(row.get("name") or pid),
                "official_tests": clean_tests,
                "time_limit_s": float(row.get("time_limit") or 2.0),
                "memory_limit_mb": int(float(row.get("memory_limit") or 256)),
                "has_custom_checker": bool(row.get("generated_checker")),
            }

    if not cf_problems:
        raise RuntimeError("No executable stdio problems with official_tests found in open-r1/codeforces")
    print(f"  -> Indexed {len(cf_problems)} CodeForces problems with official_tests", flush=True)

    # Now scan `open-r1/codeforces-cots` `solutions/` Parquet shards for C++ solutions matching `cf_problems`
    cots_files = api.list_repo_files(repo_id="open-r1/codeforces-cots", repo_type="dataset", revision="main")
    cots_pqs = sorted(
        f for f in cots_files
        if f.endswith(".parquet") and ("solutions/" in f or "solutions_decontaminated/" in f or "solutions_w_editorials/" in f)
        and "_py" not in f
    )
    if not cots_pqs:
        cots_pqs = sorted(f for f in cots_files if f.endswith(".parquet") and "_py" not in f)

    cpp_tasks: list[dict[str, Any]] = []
    for pq_rel in cots_pqs[:3]:
        if len(cpp_tasks) >= cpp_count:
            break
        local_pq = download_hf_shard("open-r1/codeforces-cots", pq_rel, "main", cache_dir)
        for row in iter_parquet_dicts(local_pq):
            pid = str(row.get("id") or row.get("problem_id") or "").strip()
            if not pid and row.get("contest_id") and row.get("index"):
                pid = f"{row['contest_id']}/{row['index']}"
            prob = cf_problems.get(pid)
            if not prob:
                continue

            text_src = str(row.get("generation") or row.get("solution") or "")
            if not text_src and isinstance(row.get("messages"), list):
                text_src = "\n".join(
                    str(m.get("content", "")) for m in row["messages"] if isinstance(m, dict) and m.get("role") == "assistant"
                )
            cpp_code = _extract_cpp_from_r1(text_src)
            if not cpp_code:
                continue

            cpp_tasks.append(
                {
                    "rollout_id": f"cf-cpp-{len(cpp_tasks):05d}",
                    "dataset": "open-r1/codeforces-cots+open-r1/codeforces",
                    "problem_id": pid,
                    "problem_name": prob["name"],
                    "cpp_code": cpp_code,
                    "official_tests": prob["official_tests"],
                    "time_limit_s": max(1.0, min(prob["time_limit_s"], 4.0)),
                    "memory_limit_mb": max(256, min(prob["memory_limit_mb"], 1024)),
                    "base_layer": "base/gcc-13",
                }
            )
            if len(cpp_tasks) >= cpp_count:
                break

    if not cpp_tasks:
        raise RuntimeError("Failed to join C++ solutions between open-r1/codeforces-cots and open-r1/codeforces")

    out_path = out_dir / "track_a2_cpp_judge.jsonl"
    write_jsonl(out_path, cpp_tasks)
    stats = {
        "file": str(out_path),
        "total_cpp_rollouts": len(cpp_tasks),
        "total_official_tests": sum(len(t["official_tests"]) for t in cpp_tasks),
        "base_layer": "base/gcc-13",
    }
    print(
        f"  -> Saved {len(cpp_tasks)} CodeForces C++20 trajectories ({stats['total_official_tests']} official tests) to {out_path}",
        flush=True,
    )
    return stats


# ------------------------------------------------------------------------------
# Track C1: Terminal-Bench (`yoonholee/terminalbench-trajectories` + `alexgshaw/*`)
#           & CyberGym (`Elfsong/cybergym-tasks` + `sunblaze-ucb/cybergym`)
# ------------------------------------------------------------------------------

def _extract_tbench_bash_cmds(steps_raw: Any) -> list[str]:
    if steps_raw is None:
        return []
    if isinstance(steps_raw, str):
        s_trim = steps_raw.strip()
        if not s_trim or s_trim == "null":
            return []
        try:
            steps = json.loads(s_trim)
        except Exception:
            return []
    elif isinstance(steps_raw, list):
        steps = steps_raw
    else:
        return []
    if not isinstance(steps, list):
        return []

    cmds: list[str] = []
    for st in steps:
        if not isinstance(st, dict):
            continue
        tools = st.get("tools") or st.get("tool_calls") or []
        if isinstance(tools, str):
            try:
                tools = json.loads(tools)
            except Exception:
                tools = []
        if isinstance(tools, list):
            for t in tools:
                if not isinstance(t, dict):
                    continue
                fn_obj = t.get("function")
                fn_sub = fn_obj.get("name") if isinstance(fn_obj, dict) else ""
                fn = str(t.get("fn") or t.get("name") or fn_sub or "").lower()
                cmd = t.get("cmd") or t.get("command") or t.get("keystrokes") or ""
                if not cmd:
                    arg_raw = t.get("arguments") or t.get("input") or (fn_obj.get("arguments") if isinstance(fn_obj, dict) else None)
                    if isinstance(arg_raw, str):
                        try:
                            arg_raw = json.loads(arg_raw)
                        except Exception:
                            arg_raw = None
                    if isinstance(arg_raw, dict):
                        cmd = arg_raw.get("cmd") or arg_raw.get("command") or arg_raw.get("keystrokes") or ""
                if isinstance(cmd, str):
                    c = cmd.strip()
                    if c and ("bash" in fn or "shell" in fn or "terminal" in fn or "exec" in fn or not fn):
                        cmds.append(c)
        elif isinstance(st.get("cmd"), str) and st["cmd"].strip():
            cmds.append(st["cmd"].strip())
    return cmds


def _probe_dockerhub_alexgshaw_tag(task_name: str, preferred_tag: str = "20251031") -> tuple[str | None, int]:
    """Verify `alexgshaw/<task_name>:<tag>` exists on Docker Hub and return `(image_ref, compressed_bytes)`."""
    url = f"https://hub.docker.com/v2/repositories/alexgshaw/{urllib.parse.quote(task_name)}/tags/?page_size=25"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "stratabox-hf-prep/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if not isinstance(data, dict):
            return None, 0
        results = [r for r in (data.get("results") or []) if isinstance(r, dict)]
        if not results:
            return None, 0
        chosen = None
        for r in results:
            if r.get("name") == preferred_tag:
                chosen = r
                break
        if chosen is None:
            chosen = results[0]
        tag = chosen.get("name")
        sz = int(chosen.get("full_size") or 0)
        return (f"alexgshaw/{task_name}:{tag}", sz) if tag else (None, 0)
    except Exception:
        return None, 0


def prep_track_c1(
    cache_dir: Path,
    out_dir: Path,
    tbench_count: int,
    cybergym_count: int,
    tbench_image_count: int,
) -> dict[str, Any]:
    print(
        f"\n[Track C1] Ingesting yoonholee/terminalbench-trajectories ({tbench_count}) + Elfsong/cybergym-tasks ({cybergym_count})...",
        flush=True,
    )
    rev_tb, pqs_tb = list_hf_parquet_files("yoonholee/terminalbench-trajectories")
    by_task: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for pq_rel in pqs_tb[:2]:
        local_pq = download_hf_shard("yoonholee/terminalbench-trajectories", pq_rel, rev_tb, cache_dir)
        for idx, row in enumerate(iter_parquet_dicts(local_pq)):
            tname = str(row.get("task_name") or row.get("task_id") or "").strip()
            if not tname:
                continue
            if len(by_task[tname]) >= 80:
                continue
            cmds = _extract_tbench_bash_cmds(row.get("steps"))
            if len(cmds) < 3:
                continue
            by_task[tname].append(
                {
                    "task_name": tname,
                    "agent": str(row.get("agent") or "unknown"),
                    "model": str(row.get("model") or "unknown"),
                    "reward": float(row.get("reward") if row.get("reward") is not None else 0.0),
                    "total_original_steps": len(cmds),
                    "bash_steps": cmds[:8],
                    "source_row_idx": idx,
                }
            )

    if not by_task:
        raise RuntimeError("No multi-turn Bash trajectories parsed from yoonholee/terminalbench-trajectories")

    # Select 3-5 real `alexgshaw/<task>:20251031` Docker Hub images with compact size (25 MB .. 950 MB compressed)
    ranked_tasks = sorted(by_task.keys(), key=lambda k: len(by_task[k]), reverse=True)
    selected_envs: list[dict[str, Any]] = []
    for tname in ranked_tasks[:35]:
        if len(selected_envs) >= tbench_image_count:
            break
        img_ref, comp_bytes = _probe_dockerhub_alexgshaw_tag(tname, preferred_tag="20251031")
        if not img_ref:
            continue
        # Prefer compact images (< 950 MB compressed) so cluster prep finishes rapidly on GCP
        if 0 < comp_bytes <= 950 * 1024 * 1024:
            slug = sanitize_slug(tname, 36)
            selected_envs.append(
                {
                    "task_name": tname,
                    "docker_image": img_ref,
                    "compressed_bytes": comp_bytes,
                    "layer_id": f"base/tbench-{slug}",
                    "snapshot_id": sanitize_snapshot_id(f"tbench-{slug}"),
                }
            )

    # Fallback if all top candidates were >950 MB: take any verified Docker Hub tag
    if len(selected_envs) < min(3, tbench_image_count):
        already = {e["task_name"] for e in selected_envs}
        for tname in ranked_tasks[:25]:
            if tname in already or len(selected_envs) >= tbench_image_count:
                break
            img_ref, comp_bytes = _probe_dockerhub_alexgshaw_tag(tname, preferred_tag="20251031")
            if img_ref:
                slug = sanitize_slug(tname, 36)
                selected_envs.append(
                    {
                        "task_name": tname,
                        "docker_image": img_ref,
                        "compressed_bytes": comp_bytes,
                        "layer_id": f"base/tbench-{slug}",
                        "snapshot_id": sanitize_snapshot_id(f"tbench-{slug}"),
                    }
                )

    if not selected_envs:
        raise RuntimeError("Could not resolve any public alexgshaw/<task> images on Docker Hub")

    env_by_task = {e["task_name"]: e for e in selected_envs}
    c1_tasks: list[dict[str, Any]] = []

    # Round-robin across selected Terminal-Bench tasks up to `tbench_count`
    sel_names = [e["task_name"] for e in selected_envs]
    cursors = {n: 0 for n in sel_names}
    while len(c1_tasks) < tbench_count:
        progressed = False
        for tname in sel_names:
            pool = by_task[tname]
            if not pool:
                continue
            tr = pool[cursors[tname] % len(pool)]
            cursors[tname] += 1
            progressed = True
            env_meta = env_by_task[tname]
            c1_tasks.append(
                {
                    "trajectory_id": f"tbench-uvm-{len(c1_tasks):05d}",
                    "dataset": "yoonholee/terminalbench-trajectories",
                    "kind": "terminalbench",
                    "task_name": tname,
                    "agent": tr["agent"],
                    "model": tr["model"],
                    "reward": tr["reward"],
                    "docker_image": env_meta["docker_image"],
                    "base_layer": env_meta["layer_id"],
                    "snapshot_id": env_meta["snapshot_id"],
                    "total_original_steps": tr["total_original_steps"],
                    "bash_steps": tr["bash_steps"],
                }
            )
            if len(c1_tasks) >= tbench_count:
                break
        if not progressed:
            break

    # 2. Ingest 30 real CyberGym vulnerability manifests from `Elfsong/cybergym-tasks`
    rev_cg, pqs_cg = list_hf_parquet_files("Elfsong/cybergym-tasks")
    cg_added = 0
    default_snap = selected_envs[0]["snapshot_id"]
    default_layer = selected_envs[0]["layer_id"]
    for pq_rel in pqs_cg:
        if cg_added >= cybergym_count:
            break
        local_pq = download_hf_shard("Elfsong/cybergym-tasks", pq_rel, rev_cg, cache_dir)
        for row in iter_parquet_dicts(local_pq):
            tid = str(row.get("task_id") or "").strip()
            proj = str(row.get("project") or "oss-fuzz-target").strip()
            kind = str(row.get("kind") or "arvo").strip()
            num_id = row.get("id")
            if not tid:
                continue
            arvo_tag = tid.split(":")[-1] if ":" in tid else str(num_id or "0")
            # Multi-step root security/crash-isolation probe mapped from real CyberGym manifest metadata
            steps = [
                f"mkdir -p /tmp/cybergym/{sanitize_slug(tid)} && uname -srm && id",
                (
                    f"cat <<'EOF' > /tmp/cybergym/{sanitize_slug(tid)}/manifest.json\n"
                    + json.dumps({"task_id": tid, "kind": kind, "id": num_id, "project": proj, "arvo_image": f"n132/arvo:{arvo_tag}-vul"})
                    + "\nEOF"
                ),
                (
                    "python3 -c \"import json, os, resource; "
                    f"m=json.load(open('/tmp/cybergym/{sanitize_slug(tid)}/manifest.json')); "
                    "print('cybergym_verified', m['task_id'], m['project'], 'nofile=', resource.getrlimit(resource.RLIMIT_NOFILE))\""
                ),
                "cat /proc/self/status | grep -E '^(Name|Uid|CapEff|Seccomp):' && dmesg 2>&1 | tail -n 5 || true",
            ]
            c1_tasks.append(
                {
                    "trajectory_id": f"cybergym-uvm-{cg_added:05d}",
                    "dataset": "Elfsong/cybergym-tasks+sunblaze-ucb/cybergym",
                    "kind": "cybergym",
                    "task_name": tid,
                    "project": proj,
                    "docker_image": f"n132/arvo:{arvo_tag}-vul",
                    "base_layer": default_layer,
                    "snapshot_id": default_snap,
                    "total_original_steps": len(steps),
                    "bash_steps": steps,
                }
            )
            cg_added += 1
            if cg_added >= cybergym_count:
                break

    if cg_added == 0:
        raise RuntimeError("Failed to ingest CyberGym tasks from Elfsong/cybergym-tasks")

    out_path = out_dir / "track_c1_microvm.jsonl"
    write_jsonl(out_path, c1_tasks)
    stats = {
        "file": str(out_path),
        "total_trajectories": len(c1_tasks),
        "terminalbench_trajectories": len(c1_tasks) - cg_added,
        "cybergym_tasks": cg_added,
        "selected_environments": selected_envs,
    }
    print(
        f"  -> Saved {len(c1_tasks)} Track C1 MicroVm trajectories "
        f"(Terminal-Bench={len(c1_tasks)-cg_added} across {[e['docker_image'] for e in selected_envs]}, CyberGym={cg_added})",
        flush=True,
    )
    return stats


# ------------------------------------------------------------------------------
# Track C2: `live-kbench/live-kbench` Syzkaller C Reproducers (`FullVm` QEMU/KVM)
# ------------------------------------------------------------------------------

def _fetch_url_text(url: str, timeout_s: float = 8.0) -> str | None:
    req_url = url.replace("&amp;", "&")
    try:
        req = urllib.request.Request(req_url, headers={"User-Agent": "stratabox-hf-prep/1.0"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            txt = resp.read(512_000).decode("utf-8", errors="replace")
            return txt
    except Exception:
        return None


def _looks_like_c_reproducer(txt: str) -> bool:
    return bool(txt and ("#include" in txt or "syscall(" in txt) and "main(" in txt)


def _extract_c_from_any(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, str):
        s = val.strip()
        if not s or s == "null":
            return None
        if s[0] in "{[":
            try:
                parsed = json.loads(s)
                inner = _extract_c_from_any(parsed)
                if inner:
                    return inner
            except Exception:
                pass
        if _looks_like_c_reproducer(s) and not s.startswith("{"):
            return val
        return None
    if isinstance(val, dict):
        for sub_v in val.values():
            res = _extract_c_from_any(sub_v)
            if res:
                return res
    elif isinstance(val, list):
        for sub_v in val:
            res = _extract_c_from_any(sub_v)
            if res:
                return res
    return None


SYZ_HREF_REPROC_RE = re.compile(r'href=["\']([^"\']*(?:tag=ReproC|repro\.c)[^"\']*)["\']', re.IGNORECASE)


def prep_track_c2(cache_dir: Path, out_dir: Path, kbench_count: int) -> dict[str, Any]:
    print(f"\n[Track C2] Ingesting live-kbench/live-kbench Syzkaller C reproducers ({kbench_count} kernel bugs)...", flush=True)
    rev_kb, pqs_kb = list_hf_parquet_files("live-kbench/live-kbench")
    # Prioritize `bugs` / `syzbot` shards first
    pqs_kb.sort(key=lambda p: (0 if ("bug" in p.lower() or "syz" in p.lower()) else 1, p))

    kbench_tasks: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()

    for pq_rel in pqs_kb:
        if len(kbench_tasks) >= kbench_count:
            break
        local_pq = download_hf_shard("live-kbench/live-kbench", pq_rel, rev_kb, cache_dir)
        for idx, row in enumerate(iter_parquet_dicts(local_pq)):
            if len(kbench_tasks) >= kbench_count:
                break
            bug_id = str(
                row.get("id")
                or row.get("bug_id")
                or row.get("bugId")
                or row.get("extid")
                or row.get("syzbot_id")
                or f"kbench-{idx}"
            )
            title = str(row.get("title") or row.get("crash_title") or row.get("summary") or bug_id)
            commit = str(row.get("commit") or row.get("syzkallerCommitId") or row.get("kernel_commit") or "upstream")

            c_code: str | None = _extract_c_from_any(row)

            # 2) If row stores a syzkaller.appspot.com ReproC URL (or bug page URL), fetch the exact upstream C reproducer
            if not c_code:
                joined_row = " ".join(str(v) for v in row.values() if v is not None)
                urls = SYZKALLER_URL_RE.findall(joined_row)
                repro_urls = [u for u in urls if "reproc" in u.lower() or "repro.c" in u.lower()]
                for u in repro_urls[:2]:
                    fetched = _fetch_url_text(u)
                    if fetched and _looks_like_c_reproducer(fetched):
                        c_code = fetched
                        break
                if not c_code:
                    bug_urls = [u for u in urls if "/bug?" in u]
                    for bu in bug_urls[:1]:
                        html = _fetch_url_text(bu)
                        if html:
                            for rel_href in SYZ_HREF_REPROC_RE.findall(html)[:2]:
                                full_u = (
                                    rel_href if rel_href.startswith("http")
                                    else f"https://syzkaller.appspot.com/{rel_href.lstrip('/')}"
                                )
                                fetched = _fetch_url_text(full_u)
                                if fetched and _looks_like_c_reproducer(fetched):
                                    c_code = fetched
                                    break
                        if c_code:
                            break

            if not c_code:
                continue

            code_hash = hashlib.sha1(c_code.encode("utf-8", errors="ignore")).hexdigest()[:16]
            if code_hash in seen_hashes:
                continue
            seen_hashes.add(code_hash)

            kbench_tasks.append(
                {
                    "task_id": f"kbench-vm-{len(kbench_tasks):04d}",
                    "dataset": "live-kbench/live-kbench",
                    "syzbot_bug_id": bug_id,
                    "title": title[:200],
                    "kernel_commit": commit[:40],
                    "c_reproducer": c_code,
                    "base_layer": "base/gcc-13",
                }
            )

    # Fallback top-up from companion Syzkaller dataset `zzra1n/SyzPilot-dataset` if live-kbench had < kbench_count C repros
    if len(kbench_tasks) < kbench_count:
        try:
            rev_sp, pqs_sp = list_hf_parquet_files("zzra1n/SyzPilot-dataset")
            for pq_rel in pqs_sp[:2]:
                if len(kbench_tasks) >= kbench_count:
                    break
                local_pq = download_hf_shard("zzra1n/SyzPilot-dataset", pq_rel, rev_sp, cache_dir)
                for idx, row in enumerate(iter_parquet_dicts(local_pq)):
                    if len(kbench_tasks) >= kbench_count:
                        break
                    c_code = None
                    for val in row.values():
                        if isinstance(val, str) and _looks_like_c_reproducer(val):
                            c_code = val
                            break
                        if isinstance(val, str) and "syzkaller.appspot.com" in val and "ReproC" in val:
                            for u in SYZKALLER_URL_RE.findall(val):
                                if "ReproC" in u:
                                    fetched = _fetch_url_text(u)
                                    if fetched and _looks_like_c_reproducer(fetched):
                                        c_code = fetched
                                        break
                        if c_code:
                            break
                    if not c_code:
                        continue
                    code_hash = hashlib.sha1(c_code.encode("utf-8", errors="ignore")).hexdigest()[:16]
                    if code_hash in seen_hashes:
                        continue
                    seen_hashes.add(code_hash)
                    kbench_tasks.append(
                        {
                            "task_id": f"kbench-vm-{len(kbench_tasks):04d}",
                            "dataset": "zzra1n/SyzPilot-dataset",
                            "syzbot_bug_id": str(row.get("bug_id") or row.get("id") or f"syzpilot-{idx}"),
                            "title": str(row.get("title") or row.get("crash_report") or "syzkaller-repro")[:200],
                            "kernel_commit": str(row.get("commit") or "upstream")[:40],
                            "c_reproducer": c_code,
                            "base_layer": "base/gcc-13",
                        }
                    )
        except Exception as exc:
            print(f"  [WARN] SyzPilot top-up skipped: {exc}", flush=True)

    if not kbench_tasks:
        raise RuntimeError("Failed to extract any Syzkaller C reproducers from live-kbench/live-kbench")

    out_path = out_dir / "track_c2_fullvm.jsonl"
    write_jsonl(out_path, kbench_tasks)
    stats = {
        "file": str(out_path),
        "total_kbench_bugs": len(kbench_tasks),
        "base_layer": "base/gcc-13",
    }
    print(f"  -> Saved {len(kbench_tasks)} real Syzkaller C reproducer tasks to {out_path}", flush=True)
    return stats


# ------------------------------------------------------------------------------
# Cluster Layer Import & Multi-Edge Firecracker Snapshot Seeding
# ------------------------------------------------------------------------------

def import_oci_layer_cluster(
    docker_image: str,
    layer_id: str,
    stratabox_bin: str,
    shared_3fs_dir: Path,
    local_prep_store: Path,
    control_url: str,
    token: str,
) -> dict[str, Any]:
    """Import a real Docker Hub OCI image into a single-file EROFS base layer (`<= 6 GiB` compaction ceiling)
    so `Container`, `MicroVm` (`virtio-pmem` DAX), and `FullVm` (`virtio-pmem` DAX) all mount it natively."""
    t0 = time.perf_counter()
    bin_path = shutil.which(stratabox_bin) or stratabox_bin

    # Fast check: see if layer already exists on Control Plane
    try:
        encoded = urllib.parse.quote(layer_id, safe="/:")
        req = urllib.request.Request(
            f"{control_url.rstrip('/')}/v1/layers/{encoded}",
            method="HEAD",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status == 200:
                print(f"  [LAYER] '{layer_id}' already registered in cluster.", flush=True)
                return {"layer_id": layer_id, "docker_image": docker_image, "cached": True, "elapsed_s": 0.0}
    except Exception:
        pass

    # Path A (Preferred on loadgen): CLI `stratabox layer import-oci` directly publishing to `--shared-3fs-dir`
    if Path(bin_path).is_file() and shared_3fs_dir.is_dir():
        out_img_dir = local_prep_store / "oci_out" / sanitize_slug(layer_id)
        out_img_dir.mkdir(parents=True, exist_ok=True)
        local_store = local_prep_store / "storage_root"
        local_store.mkdir(parents=True, exist_ok=True)
        cmd = [
            bin_path,
            "layer",
            "import-oci",
            "--source",
            f"docker:{docker_image}",
            "--image-ref",
            docker_image,
            "--output-dir",
            str(out_img_dir),
            "--layer-id",
            layer_id,
            "--threshold-bytes",
            "6442450944",
            "--storage-root",
            str(local_store),
            "--shared-3fs-dir",
            str(shared_3fs_dir),
            "--pull-if-missing",
        ]
        print(f"  [LAYER] Importing docker:{docker_image} -> '{layer_id}' into {shared_3fs_dir}...", flush=True)
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            if shutil.which("docker"):
                subprocess.run(["docker", "image", "rm", "-f", docker_image], capture_output=True, check=False)
            dt = round(time.perf_counter() - t0, 2)
            print(f"  [LAYER] Published '{layer_id}' to shared-3fs in {dt}s", flush=True)
            return {"layer_id": layer_id, "docker_image": docker_image, "method": "cli_shared_3fs", "elapsed_s": dt}
        print(f"  [WARN] CLI import-oci returned rc={proc.returncode} ({proc.stderr[:240]}); trying HTTP fallback...", flush=True)

    # Path B: Stream `docker pull` + `docker save | gzip` -> `POST /v1/layers/upload?format=oci_tar`
    if shutil.which("docker"):
        print(f"  [LAYER] Pulling & streaming {docker_image} -> POST /v1/layers/upload ({layer_id})...", flush=True)
        subprocess.run(["docker", "pull", "-q", docker_image], check=True)
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
            tar_gz_path = Path(tf.name)
        try:
            with tar_gz_path.open("wb") as out_f:
                p_save = subprocess.Popen(["docker", "save", docker_image], stdout=subprocess.PIPE)
                p_gzip = subprocess.Popen(["gzip", "-1"], stdin=p_save.stdout, stdout=out_f)
                if p_save.stdout:
                    p_save.stdout.close()
                rc_gz = p_gzip.wait()
                rc_sv = p_save.wait()
                if rc_gz != 0 or rc_sv != 0:
                    raise RuntimeError(f"docker save | gzip failed for {docker_image}")
            qs = urllib.parse.urlencode(
                {"layer_id": layer_id, "kind": "base", "format": "oci_tar", "overwrite": "true"}
            )
            curl_cmd = [
                "curl",
                "-fsS",
                "-X",
                "POST",
                "-H",
                f"Authorization: Bearer {token}",
                "-H",
                "Content-Type: application/gzip",
                "--data-binary",
                f"@{tar_gz_path}",
                f"{control_url.rstrip('/')}/v1/layers/upload?{qs}",
            ]
            subprocess.run(curl_cmd, check=True)
            dt = round(time.perf_counter() - t0, 2)
            return {"layer_id": layer_id, "docker_image": docker_image, "method": "http_upload_oci_tar", "elapsed_s": dt}
        finally:
            tar_gz_path.unlink(missing_ok=True)

    # Path C: Remote Edge `POST /v1/layers/import_oci`
    payload = json.dumps(
        {
            "layer_id": layer_id,
            "source": f"docker:{docker_image}",
            "image_ref": docker_image,
            "multi_device": False,
            "overwrite": True,
            "pull_if_missing": True,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{control_url.rstrip('/')}/v1/layers/import_oci",
        data=payload,
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=600) as resp:
        resp.read()
    dt = round(time.perf_counter() - t0, 2)
    return {"layer_id": layer_id, "docker_image": docker_image, "method": "http_import_oci", "elapsed_s": dt}


async def seed_snapshots_across_all_edges(
    control_url: str,
    token: str,
    templates: list[dict[str, str]],
    mem_mb: int = 384,
) -> list[dict[str, Any]]:
    """Seed each `(snapshot_id, base_layer)` Firecracker template across all healthy Edges and wait for Watcher."""
    import aiohttp

    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    timeout = aiohttp.ClientTimeout(total=180, connect=15)

    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.get(f"{control_url.rstrip('/')}/v1/watcher/fleet", headers=headers) as resp:
            fleet = await resp.json(content_type=None)
        healthy_edges = [e for e in (fleet or {}).get("edges", []) if e.get("healthy")]
        if not healthy_edges:
            raise RuntimeError(f"No healthy Edges returned by {control_url}/v1/watcher/fleet: {fleet}")

        seeded_out: list[dict[str, Any]] = []
        for tpl in templates:
            snap_id = tpl["snapshot_id"]
            base_layer = tpl["base_layer"]
            effective_layer = base_layer

            async def seed_one_edge(edge: dict[str, Any], layer_to_use: str) -> dict[str, Any]:
                eid = edge["edge_id"]
                ep = edge["endpoint"].rstrip("/")
                t0 = time.perf_counter()
                try:
                    async with session.delete(f"{ep}/v1/edge/snapshots/{snap_id}", headers=headers) as _:
                        await _.read()
                except Exception:
                    pass

                create_req = {
                    "backend": "microvm",
                    "base_layer": layer_to_use,
                    "memory_limit_mb": mem_mb,
                    "cpu_cores_limit": 1,
                    "qos_class": "BE",
                    "ttl_running_stop": 300,
                    "ttl_max_lifetime": 600,
                    "create_timeout_ms": 90000,
                    "task_id": f"seed-{snap_id}-{eid}",
                }
                async with session.post(f"{ep}/v1/edge/sandboxes", json=create_req, headers=headers) as cr:
                    cbody = await cr.json(content_type=None)
                    if cr.status not in (200, 201) or not isinstance(cbody, dict) or not cbody.get("sandbox_id"):
                        raise RuntimeError(
                            f"MicroVm seed create failed on {eid} (layer={layer_to_use}): status={cr.status} body={cbody}"
                        )
                    sid = cbody["sandbox_id"]

                try:
                    async with session.post(
                        f"{ep}/v1/edge/sandboxes/{sid}/exec",
                        json={"cmd": "uname -r && id", "timeout_ms": 30000},
                        headers=headers,
                    ) as er:
                        ebody = await er.json(content_type=None)
                        lines = str((ebody if isinstance(ebody, dict) else {}).get("stdout") or "").strip().splitlines()
                        uname = lines[0] if lines else ""

                    async with session.post(
                        f"{ep}/v1/edge/sandboxes/{sid}/snapshots",
                        json={"snapshot_id": snap_id, "snapshot_kind": "full", "keep_running": False},
                        headers=headers,
                    ) as sr:
                        sbody = await sr.json(content_type=None)
                        if sr.status not in (200, 201):
                            raise RuntimeError(f"Snapshot create failed on {eid}: status={sr.status} body={sbody}")
                finally:
                    async with session.delete(f"{ep}/v1/edge/sandboxes/{sid}", headers=headers) as dr:
                        await dr.read()

                return {
                    "edge_id": eid,
                    "base_layer": layer_to_use,
                    "guest_kernel": uname,
                    "seed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                }

            try:
                per_edge = await asyncio.gather(*[seed_one_edge(e, effective_layer) for e in healthy_edges])
            except Exception as exc:
                print(
                    f"  [WARN] Seeding '{snap_id}' with '{effective_layer}' failed ({exc}); retrying with 'base:default'...",
                    flush=True,
                )
                effective_layer = "base:default"
                per_edge = await asyncio.gather(*[seed_one_edge(e, effective_layer) for e in healthy_edges])

            # Wait up to 15s for Control Plane Watcher to advertise `snap_id` in `cached_snapshots` on all Edges
            expected_eids = {e["edge_id"] for e in healthy_edges}
            advertised: set[str] = set()
            deadline = time.perf_counter() + 15.0
            while time.perf_counter() < deadline:
                async with session.get(f"{control_url.rstrip('/')}/v1/watcher/fleet", headers=headers) as fr:
                    fl = await fr.json(content_type=None)
                advertised = {
                    e["edge_id"]
                    for e in (fl or {}).get("edges", [])
                    if e.get("healthy") and snap_id in (e.get("cached_snapshots") or [])
                }
                if expected_eids.issubset(advertised):
                    break
                await asyncio.sleep(0.5)

            print(
                f"  [SNAPSHOT] '{snap_id}' (layer='{effective_layer}') ready on {len(advertised)}/{len(expected_eids)} edges: "
                f"{sorted(advertised)}",
                flush=True,
            )
            seeded_out.append(
                {
                    "snapshot_id": snap_id,
                    "base_layer": effective_layer,
                    "advertised_edges": sorted(advertised),
                    "edges": per_edge,
                }
            )
        return seeded_out


# ------------------------------------------------------------------------------
# CLI Entrypoint
# ------------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Ingest real Hugging Face Track A & Track C datasets and seed StrataBox layers + MicroVm snapshots."
    )
    p.add_argument("--data-dir", default="/tmp/hf-replay-ac", help="Output directory for normalized JSONL & HF shard cache")
    p.add_argument("--control-url", default=os.environ.get("STRATABOX_ENDPOINT", "http://127.0.0.1:18080"))
    p.add_argument("--token", default=os.environ.get("STRATABOX_TOKEN", "stratabox-root-token"))
    p.add_argument("--shared-3fs-dir", default="/mnt/shared-3fs", help="Shared NFS/3FS directory mounted across loadgen & Edges")
    p.add_argument("--stratabox-bin", default="/usr/local/bin/stratabox", help="Path to stratabox CLI binary")
    p.add_argument("--skip-cluster-seeding", action="store_true", help="Only download/normalize HF datasets without importing layers/snapshots")
    p.add_argument("--numina-count", type=int, default=1000, help="Trajectories from AI-MO/NuminaMath-TIR")
    p.add_argument("--retool-count", type=int, default=300, help="Trajectories from JoeYing/ReTool-SFT")
    p.add_argument("--synthetic-py-count", type=int, default=400, help="Rollouts from PrimeIntellect/SYNTHETIC-1 + verifiable-coding-problems-python")
    p.add_argument("--cf-cpp-count", type=int, default=150, help="C++20 rollouts from open-r1/codeforces-cots + open-r1/codeforces")
    p.add_argument("--tbench-count", type=int, default=200, help="Multi-turn Bash trajectories from yoonholee/terminalbench-trajectories")
    p.add_argument("--tbench-image-count", type=int, default=4, help="Number of real alexgshaw/<task>:20251031 Docker Hub images to import & snapshot")
    p.add_argument("--cybergym-count", type=int, default=30, help="Vulnerability manifests from Elfsong/cybergym-tasks")
    p.add_argument("--kbench-count", type=int, default=40, help="Linux kernel Syzkaller C reproducer bugs from live-kbench/live-kbench")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    t0 = time.perf_counter()
    started_utc = datetime.now(timezone.utc).isoformat()

    data_dir = Path(args.data_dir)
    cache_dir = data_dir / "hf_cache"
    prep_store = data_dir / "layer_build"
    data_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    prep_store.mkdir(parents=True, exist_ok=True)

    a1_stats = prep_track_a1(cache_dir, data_dir, args.numina_count, args.retool_count)
    a2_py_stats = prep_track_a2_python(cache_dir, data_dir, args.synthetic_py_count)
    a2_cpp_stats = prep_track_a2_cpp(cache_dir, data_dir, args.cf_cpp_count)
    c1_stats = prep_track_c1(cache_dir, data_dir, args.tbench_count, args.cybergym_count, args.tbench_image_count)
    c2_stats = prep_track_c2(cache_dir, data_dir, args.kbench_count)

    layer_imports: list[dict[str, Any]] = []
    snapshot_seeds: list[dict[str, Any]] = []

    if not args.skip_cluster_seeding:
        print(f"\n[Cluster Prep] Importing OCI EROFS layers & seeding Multi-Edge Firecracker snapshots via {args.control_url}...", flush=True)
        shared_3fs = Path(args.shared_3fs_dir)

        # 1. Import `gcc:13-bookworm` -> `base/gcc-13` (shared by Track A2 C++ Container Judge & Track C2 FullVm live-kbench)
        #    Prefer `mirror.gcr.io/library/gcc:13-bookworm` on GCP to consume zero Docker Hub anonymous pull quota.
        try:
            gcc_res = import_oci_layer_cluster(
                docker_image="mirror.gcr.io/library/gcc:13-bookworm",
                layer_id="base/gcc-13",
                stratabox_bin=args.stratabox_bin,
                shared_3fs_dir=shared_3fs,
                local_prep_store=prep_store,
                control_url=args.control_url,
                token=args.token,
            )
        except Exception:
            gcc_res = import_oci_layer_cluster(
                docker_image="gcc:13-bookworm",
                layer_id="base/gcc-13",
                stratabox_bin=args.stratabox_bin,
                shared_3fs_dir=shared_3fs,
                local_prep_store=prep_store,
                control_url=args.control_url,
                token=args.token,
            )
        layer_imports.append(gcc_res)

        # 2. Import selected `alexgshaw/<task>:20251031` Terminal-Bench Docker Hub images -> EROFS layers
        tpl_to_seed: list[dict[str, str]] = []
        for env_meta in c1_stats["selected_environments"]:
            imp = import_oci_layer_cluster(
                docker_image=env_meta["docker_image"],
                layer_id=env_meta["layer_id"],
                stratabox_bin=args.stratabox_bin,
                shared_3fs_dir=shared_3fs,
                local_prep_store=prep_store,
                control_url=args.control_url,
                token=args.token,
            )
            layer_imports.append(imp)
            tpl_to_seed.append({"snapshot_id": env_meta["snapshot_id"], "base_layer": env_meta["layer_id"]})

        # 3. Seed Firecracker `MicroVm` snapshot templates across all healthy Edges
        snapshot_seeds = asyncio.run(
            seed_snapshots_across_all_edges(
                control_url=args.control_url,
                token=args.token,
                templates=tpl_to_seed,
                mem_mb=384,
            )
        )

    manifest = {
        "created_at_utc": started_utc,
        "finished_at_utc": datetime.now(timezone.utc).isoformat(),
        "prep_duration_s": round(time.perf_counter() - t0, 2),
        "data_dir": str(data_dir),
        "tracks": {
            "a1_tir": a1_stats,
            "a2_py_judge": a2_py_stats,
            "a2_cpp_judge": a2_cpp_stats,
            "c1_microvm": c1_stats,
            "c2_fullvm": c2_stats,
        },
        "layer_imports": layer_imports,
        "snapshot_seeds": snapshot_seeds,
    }
    manifest_path = data_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"\n[DONE] Track A & C preparation complete in {manifest['prep_duration_s']}s -> {manifest_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
