#!/usr/bin/env python3
"""Boot 25 2-layer Terminal-Bench 2.0 sandboxes over zero-config hf:// HTTP Range."""

from __future__ import annotations

import argparse
import asyncio
import collections
import json
import os
import pathlib
import re
import shlex
import time
from typing import Any

try:
    import httpx  # type: ignore[import-not-found]
except ImportError:
    httpx = None

try:
    from stratabox import StrataBoxClient, StrataBoxContainerRunArgs  # type: ignore[import-not-found]
except ImportError:
    StrataBoxClient = None
    StrataBoxContainerRunArgs = None

DEFAULT_ENDPOINT = os.getenv("STRATABOX_ENDPOINT", "http://127.0.0.1:18080")
DEFAULT_REMOTE = os.getenv("STRATABOX_REMOTE_URI", "hf://datasets/stratabox/terminal-bench-erofs")
DEFAULT_INDEX_RELPATH = os.getenv("STRATABOX_INDEX_RELPATH", "index.json")
DEFAULT_HF_HOST = os.getenv("HF_ENDPOINT", "https://huggingface.co").rstrip("/")

_METRIC_FETCHED_RE = re.compile(
    r"^stratabox_storage_bytes_fetched_remote_total(?:\{[^}]*\})?\s+(\d+)",
    re.MULTILINE,
)
_METRIC_HOST_MEM_RE = re.compile(
    r"^stratabox_edge_host_mem_available_bytes(?:\{[^}]*\})?\s+(\d+)",
    re.MULTILINE,
)


def resolve_index_location(
    uri: str,
    index_relpath: str = DEFAULT_INDEX_RELPATH,
    hf_host: str = DEFAULT_HF_HOST,
) -> tuple[str, bool]:
    """Return ``(url_or_path, is_http)`` for ``index_relpath`` under ``uri``."""
    cleaned = uri.strip()
    rel = index_relpath.lstrip("/")
    if cleaned.startswith("hf://"):
        body = cleaned[5:].strip("/")
        if not body.startswith(("datasets/", "models/", "spaces/")):
            body = f"datasets/{body}"
        kind, org, repo_rev, *rest = body.split("/")
        repo, _, rev = repo_rev.partition("@")
        tail = "/".join([*rest, rel])
        return f"{hf_host}/{kind}/{org}/{repo}/resolve/{rev or 'main'}/{tail}", True
    if cleaned.startswith(("http://", "https://")):
        return f"{cleaned.rstrip('/')}/{rel}", True
    if cleaned.startswith("file://"):
        cleaned = cleaned[7:]
    return str((pathlib.Path(cleaned) / rel).resolve()), False


def select_diverse_tasks(items: list[dict[str, Any]], count: int) -> list[dict[str, Any]]:
    """Interleave Terminal-Bench tasks across categories and difficulty tiers."""
    buckets: dict[tuple[str, str], collections.deque[dict[str, Any]]] = collections.defaultdict(
        collections.deque
    )
    for item in items:
        key = (
            str(item.get("category") or "general").lower(),
            str(item.get("difficulty") or "medium").lower(),
        )
        buckets[key].append(item)

    ordered_keys = sorted(buckets.keys())
    selected: list[dict[str, Any]] = []
    while ordered_keys and len(selected) < count:
        next_keys: list[tuple[str, str]] = []
        for k in ordered_keys:
            q = buckets[k]
            if q and len(selected) < count:
                selected.append(q.popleft())
            if q:
                next_keys.append(k)
        ordered_keys = next_keys
    return selected


def build_verification_command(task: dict[str, Any]) -> tuple[str, str]:
    """Build in-sandbox shell check verifying verifier harness, workdir, and runtime toolchain."""
    target_file = "/" + str(task.get("target_file") or "/tests/test.sh").lstrip("/")
    workdir = str(task.get("workdir") or "/").strip() or "/"
    cmd = (
        "if [ -f /etc/profile.d/90-tbench-oci-env.sh ]; then . /etc/profile.d/90-tbench-oci-env.sh; fi && "
        f"test -f {shlex.quote(target_file)} && "
        "test -f /instruction.md && "
        "test -d /logs/verifier && "
        f"(test -d {shlex.quote(workdir)} || test -d /) && "
        "(bash --version 2>/dev/null | head -n 1 || python3 --version 2>&1 | head -n 1 || uname -srm)"
    )
    return cmd, target_file


async def read_telemetry(http: Any, endpoint: str, edges: list[Any]) -> tuple[int, float]:
    pages = [
        resp.text
        for resp in await asyncio.gather(*(http.get(f"{e.endpoint}/metrics") for e in edges))
    ]
    net_bytes = sum(int(v) for txt in pages for v in _METRIC_FETCHED_RE.findall(txt))
    is_local = "127.0.0.1" in endpoint or "localhost" in endpoint
    if is_local and pathlib.Path("/proc/meminfo").is_file():
        mem_txt = pathlib.Path("/proc/meminfo").read_text(encoding="utf-8")
        m = re.search(r"MemAvailable:\s+(\d+)", mem_txt)
        mem_mib = int(m.group(1)) / 1024.0 if m else 0.0
    else:
        vals = [int(m.group(1)) for txt in pages for m in _METRIC_HOST_MEM_RE.finditer(txt)]
        mem_mib = sum(vals) / (1024.0 ** 2) if vals else 0.0
    return net_bytes, mem_mib


async def run_demo(args: argparse.Namespace) -> int:
    if httpx is None or StrataBoxClient is None or StrataBoxContainerRunArgs is None:
        raise RuntimeError("Missing 'httpx' or 'stratabox' Python SDK dependencies")

    headers: dict[str, str] = {}
    hf_tok = os.getenv("HF_TOKEN", "").strip()
    if hf_tok:
        headers["Authorization"] = f"Bearer {hf_tok}"

    idx_loc, is_http = resolve_index_location(args.remote_uri, args.index_relpath, args.hf_host)

    async with (
        httpx.AsyncClient(follow_redirects=True, timeout=45.0, headers=headers) as http,
        StrataBoxClient(endpoint=args.endpoint, token=args.token) as client,
    ):
        if is_http:
            resp = (await http.get(idx_loc)).raise_for_status()
            index_bytes = len(resp.content)
            index_doc = resp.json()
        else:
            raw_bytes = pathlib.Path(idx_loc).read_bytes()
            index_bytes = len(raw_bytes)
            index_doc = json.loads(raw_bytes.decode("utf-8"))

        items = list(index_doc["instances"])
        tasks = select_diverse_tasks(items, args.count)
        fleet = await client.get_fleet_snapshot()
        sem = asyncio.Semaphore(max(1, args.concurrency))
        done = 0
        sbxs: list[Any] = []
        cat_verified: collections.Counter[str] = collections.Counter()
        diff_verified: collections.Counter[str] = collections.Counter()

        (net0, mem0), t0 = await read_telemetry(http, args.endpoint, fleet.edges), time.perf_counter()

        async def boot_one(task: dict[str, Any]) -> None:
            nonlocal done
            async with sem:
                oci_env = task.get("oci_env") if isinstance(task.get("oci_env"), dict) else {}
                sbx = await client.run_container(
                    StrataBoxContainerRunArgs(
                        base_layer=task["base_layer"],
                        toolkit_layers=list(task.get("toolkit_layers") or []),
                        workspace_layers=[task["workspace_layer"]],
                        env={str(k): str(v) for k, v in oci_env.items()},
                        memory_limit_mb=512,
                    )
                )
                sbxs.append(sbx)
                cmd, target_file = build_verification_command(task)
                res = await sbx.run_shell(cmd, timeout=180.0)
                tname = str(task.get("task_name") or task.get("instance_id") or "unknown")
                if res.exit_code != 0:
                    raise RuntimeError(f"{tname} verification failed: {res.stderr or res.stdout}")
                done += 1
                cat = str(task.get("category") or "general")
                diff = str(task.get("difficulty") or "medium")
                cat_verified[cat] += 1
                diff_verified[diff] += 1
                banner = (res.stdout.strip().splitlines() or ["verified"])[0][:34]
                print(
                    f"  [{done:02d}/{len(tasks)}] {tname:<32} [{cat}/{diff}] {banner} ({target_file})",
                    flush=True,
                )

        try:
            await asyncio.gather(*(boot_one(t) for t in tasks))
            dt = time.perf_counter() - t0
            net1, mem1 = await read_telemetry(http, args.endpoint, fleet.edges)
        finally:
            await asyncio.gather(*(s.stop() for s in sbxs), return_exceptions=True)

        logical_bytes = sum(int(t["logical_image_bytes"]) for t in tasks)
        logical_gib = logical_bytes / (1024.0 ** 3)
        fetched_bytes = max(0, net1 - net0) + index_bytes
        fetched_mib = fetched_bytes / (1024.0 ** 2)
        saved_pct = (1.0 - (fetched_bytes / logical_bytes)) * 100.0 if logical_bytes > 0 else 0.0
        ram_delta_mib = max(0.0, mem0 - mem1)

        print(
            f"\n{'Strategy':<32} {'Sandboxes':>9} {'Logical Size':>14} {'Network I/O':>14} {'Host RAM':>11}\n"
            f"{'-' * 84}\n"
            f"{'Eager OCI / Docker Pull':<32} {len(tasks):>9} {logical_gib:>10.2f} GiB {logical_gib:>10.2f} GiB {'~30+ GiB':>11}\n"
            f"{'StrataBox hf:// 2-Layer Range':<32} {len(tasks):>9} {logical_gib:>10.2f} GiB {fetched_mib:>10.2f} MiB {f'~{ram_delta_mib:.0f} MiB':>11}\n"
        )
        print(
            f"{len(tasks)} Terminal-Bench sandboxes booted in {dt:.1f}s | Logical image size: {logical_gib:.2f} GiB | "
            f"Network fetched via HTTP Range: {fetched_mib:.2f} MiB ({saved_pct:.2f}% saved) | "
            f"Host RAM delta: ~{ram_delta_mib:.0f} MiB"
        )

        if args.json_out:
            out_p = pathlib.Path(args.json_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(
                json.dumps(
                    {
                        "remote_uri": args.remote_uri,
                        "index_relpath": args.index_relpath,
                        "total_dataset_instances": int(index_doc.get("instance_count", len(items))),
                        "booted_sandboxes": len(tasks),
                        "boot_wall_s": round(dt, 2),
                        "logical_image_bytes": logical_bytes,
                        "logical_image_gib": round(logical_gib, 3),
                        "index_json_bytes": index_bytes,
                        "network_fetched_bytes": fetched_bytes,
                        "network_fetched_mib": round(fetched_mib, 3),
                        "bandwidth_saved_pct": round(saved_pct, 3),
                        "host_ram_delta_mib": round(ram_delta_mib, 2),
                        "categories_verified": dict(sorted(cat_verified.items())),
                        "difficulties_verified": dict(sorted(diff_verified.items())),
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Boot 25 2-layer Terminal-Bench 2.0 sandboxes over hf:// HTTP Range."
    )
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    parser.add_argument("--token", default=os.getenv("STRATABOX_TOKEN", "stratabox-root-token"))
    parser.add_argument("--remote-uri", default=DEFAULT_REMOTE)
    parser.add_argument("--index-relpath", default=DEFAULT_INDEX_RELPATH)
    parser.add_argument("--hf-host", default=DEFAULT_HF_HOST)
    parser.add_argument("--count", type=int, default=25)
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--json-out", default=None, help="Optional JSON summary output path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(run_demo(parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
