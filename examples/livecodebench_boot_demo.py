#!/usr/bin/env python3
"""Boot 50 3-layer LiveCodeBench sandboxes over zero-config hf:// HTTP Range."""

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
DEFAULT_REMOTE = os.getenv("STRATABOX_REMOTE_URI", "hf://datasets/stratabox/livecodebench-erofs")
DEFAULT_HF_HOST = os.getenv("HF_ENDPOINT", "https://huggingface.co").rstrip("/")

_METRIC_FETCHED_RE = re.compile(
    r"^stratabox_storage_bytes_fetched_remote_total(?:\{[^}]*\})?\s+(\d+)",
    re.MULTILINE,
)
_METRIC_HOST_MEM_RE = re.compile(
    r"^stratabox_edge_host_mem_available_bytes(?:\{[^}]*\})?\s+(\d+)",
    re.MULTILINE,
)


def resolve_index_location(uri: str, hf_host: str = DEFAULT_HF_HOST) -> tuple[str, bool]:
    """Return ``(url_or_path, is_http)`` for ``index.json`` under ``uri``."""
    cleaned = uri.strip()
    if cleaned.startswith("hf://"):
        body = cleaned[5:].strip("/")
        if not body.startswith(("datasets/", "models/", "spaces/")):
            body = f"datasets/{body}"
        kind, org, repo_rev, *rest = body.split("/")
        repo, _, rev = repo_rev.partition("@")
        tail = "/".join([*rest, "index.json"])
        return f"{hf_host}/{kind}/{org}/{repo}/resolve/{rev or 'main'}/{tail}", True
    if cleaned.startswith(("http://", "https://")):
        return f"{cleaned.rstrip('/')}/index.json", True
    if cleaned.startswith("file://"):
        cleaned = cleaned[7:]
    return str(pathlib.Path(cleaned) / "index.json"), False


def select_diverse_tasks(items: list[dict[str, Any]], count: int) -> list[dict[str, Any]]:
    """Interleave problems across competitive platforms and releases."""
    buckets: dict[tuple[str, str], collections.deque[dict[str, Any]]] = collections.defaultdict(
        collections.deque
    )
    for item in items:
        key = (str(item.get("platform", "unknown")), str(item.get("release", "v1")))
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


ORACLE_SELF_TEST_SNIPPET = (
    "/opt/lcb/bin/python3 -c \""
    "import json, pathlib, shutil, subprocess; "
    "tb = pathlib.Path('/tmp/oracle_tb'); tb.mkdir(exist_ok=True); "
    "meta = json.loads(pathlib.Path('/testbed/meta.json').read_text()); "
    "pub = json.loads(pathlib.Path('/testbed/tests_public.json').read_text())[:1]; "
    "(tb / 'meta.json').write_text(json.dumps(meta)); "
    "(tb / 'tests_public.json').write_text(json.dumps(pub)); "
    "(tb / 'tests_private.json').write_text('[]'); "
    "fn = meta.get('fn_name'); "
    "sol = tb / 'solution.py'; "
    "sol.write_text("
    "('import json\\n_OUT=' + repr(pub[0]['output']) + '\\nclass Solution:\\n def ' + fn + '(self,*a,**k):\\n  return json.loads(_OUT)\\n') "
    "if fn else "
    "('import sys\\nsys.stdout.write(' + repr(pub[0]['output']) + ')\\n')"
    "); "
    "r = subprocess.run(['/opt/lcb/bin/python3', '-I', '/opt/lcb/runner.py', '--testbed', str(tb), '--suite', 'public', '--solution', str(sol)], capture_output=True, text=True, check=True); "
    "assert json.loads(r.stdout)['status'] == 'accepted', r.stdout"
    "\""
)


async def run_demo(args: argparse.Namespace) -> int:
    if httpx is None or StrataBoxClient is None or StrataBoxContainerRunArgs is None:
        raise RuntimeError("Missing 'httpx' or 'stratabox' Python SDK dependencies")

    headers: dict[str, str] = {}
    hf_tok = os.getenv("HF_TOKEN", "").strip()
    if hf_tok:
        headers["Authorization"] = f"Bearer {hf_tok}"

    idx_loc, is_http = resolve_index_location(args.remote_uri, args.hf_host)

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
        done = 0
        sbxs: list[Any] = []
        oracle_verified = False

        (net0, mem0), t0 = await read_telemetry(http, args.endpoint, fleet.edges), time.perf_counter()

        async def boot_one(idx: int, task: dict[str, Any]) -> None:
            nonlocal done, oracle_verified
            sbx = await client.run_container(
                StrataBoxContainerRunArgs(
                    base_layer=task["base_layer"],
                    toolkit_layers=[task["toolkit_layer"]],
                    workspace_layers=[task["workspace_layer"]],
                    memory_limit_mb=512,
                )
            )
            sbxs.append(sbx)
            src = f"/testbed/{task['target_file'].lstrip('/')}"
            cmd = f"/opt/lcb/bin/python3 -I /opt/lcb/runner.py --verify-workspace && test -f {shlex.quote(src)}"
            if idx == 0:
                cmd = f"{cmd} && {ORACLE_SELF_TEST_SNIPPET}"
            res = await sbx.run_shell(cmd, timeout=180.0)
            if res.exit_code != 0:
                raise RuntimeError(f"{task['question_id']} verification failed: {res.stderr or res.stdout}")
            if idx == 0:
                oracle_verified = True
            done += 1
            summary_line = res.stdout.strip().splitlines()[0] if res.stdout.strip() else "verified"
            print(f"  [{done:02d}/{len(tasks)}] {task['question_id']:<28} {summary_line}", flush=True)

        try:
            await asyncio.gather(*(boot_one(i, t) for i, t in enumerate(tasks)))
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
            f"\n{'Strategy':<30} {'Sandboxes':>9} {'Logical Size':>14} {'Network I/O':>14} {'Host RAM':>11}\n"
            f"{'-' * 82}\n"
            f"{'Eager OCI / Docker Pull':<30} {len(tasks):>9} {logical_gib:>10.2f} GiB {logical_gib:>10.2f} GiB {'~40+ GiB':>11}\n"
            f"{'StrataBox hf:// 3-Layer Range':<30} {len(tasks):>9} {logical_gib:>10.2f} GiB {fetched_mib:>10.2f} MiB {f'~{ram_delta_mib:.0f} MiB':>11}\n"
        )
        print(
            f"{len(tasks)} sandboxes booted in {dt:.1f}s | Logical image size: {logical_gib:.2f} GiB | "
            f"Network fetched via HTTP Range: {fetched_mib:.2f} MiB ({saved_pct:.2f}% saved) | "
            f"Host RAM delta: ~{ram_delta_mib:.0f} MiB | Judge self-test: {oracle_verified}"
        )

        if args.json_out:
            out_p = pathlib.Path(args.json_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(
                json.dumps(
                    {
                        "remote_uri": args.remote_uri,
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
                        "oracle_judge_verified": oracle_verified,
                        "platforms": dict(sorted(collections.Counter(t["platform"] for t in tasks).items())),
                        "releases": dict(sorted(collections.Counter(t["release"] for t in tasks).items())),
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Boot 50 3-layer LiveCodeBench sandboxes over hf:// HTTP Range."
    )
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    parser.add_argument("--token", default=os.getenv("STRATABOX_TOKEN", "stratabox-root-token"))
    parser.add_argument("--remote-uri", default=DEFAULT_REMOTE)
    parser.add_argument("--hf-host", default=DEFAULT_HF_HOST)
    parser.add_argument("--count", type=int, default=50)
    parser.add_argument("--json-out", default=None, help="Optional JSON summary output path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(run_demo(parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
