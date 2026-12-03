#!/usr/bin/env python3
"""Boot stratified SWE-bench Pro sandboxes over zero-config hf:// HTTP Range."""

from __future__ import annotations

import argparse
import asyncio
import collections
import json
import os
import re
import shlex
import time
from pathlib import Path
from typing import Any

DEFAULT_ENDPOINT = os.getenv("STRATABOX_ENDPOINT", "http://127.0.0.1:18080")
DEFAULT_REMOTE = os.getenv(
    "STRATABOX_REMOTE_URI", "hf://datasets/stratabox/swebench-pro-erofs"
)
DEFAULT_INDEX_RELPATH = os.getenv("STRATABOX_INDEX_RELPATH", "index.json")
HF_HOST = os.getenv("HF_ENDPOINT", "https://huggingface.co").rstrip("/")

LANG_RUNTIME_PROBES: dict[str, str] = {
    "python": "python3 --version || python --version",
    "go": "go version",
    "rust": "rustc --version",
    "java": "java -version 2>&1 | head -n 1",
    "javascript": "node -v",
    "typescript": "node -v",
    "php": "php -v | head -n 1",
    "ruby": "ruby -v",
    "cpp": "g++ --version | head -n 1 || clang++ --version | head -n 1",
    "c": "gcc --version | head -n 1 || clang --version | head -n 1",
}


def resolve_index_url(uri: str, index_relpath: str = "index.json") -> str:
    rel = index_relpath.lstrip("/")
    if not uri.startswith("hf://"):
        local_cand = Path(uri)
        if local_cand.exists():
            return str((local_cand / rel).resolve())
        return f"{uri.rstrip('/')}/{rel}"

    body = uri[5:].strip("/")
    if not body.startswith(("datasets/", "models/", "spaces/")):
        body = f"datasets/{body}"
    kind, org, repo_rev, *rest = body.split("/")
    repo, _, rev = repo_rev.partition("@")
    tail = "/".join([*rest, rel])
    return f"{HF_HOST}/{kind}/{org}/{repo}/resolve/{rev or 'main'}/{tail}"


def select_diverse_pro_tasks(
    instances: list[dict[str, Any]],
    count: int,
) -> list[dict[str, Any]]:
    """Select up to ``count`` tasks stratified across programming languages and repos."""
    by_repo: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for item in instances:
        by_repo[str(item.get("repo") or "")].append(item)

    top_env_by_repo = {
        repo: collections.Counter(str(x.get("base_layer") or "") for x in group).most_common(1)[0][0]
        for repo, group in by_repo.items()
    }

    preferred = [
        x
        for x in instances
        if str(x.get("base_layer") or "") == top_env_by_repo.get(str(x.get("repo") or ""))
    ]
    remainder = [
        x
        for x in instances
        if str(x.get("base_layer") or "") != top_env_by_repo.get(str(x.get("repo") or ""))
    ]

    by_lang_repo: dict[str, dict[str, collections.deque[dict[str, Any]]]] = collections.defaultdict(
        lambda: collections.defaultdict(collections.deque)
    )
    for item in [*preferred, *remainder]:
        lang = str(item.get("language") or "unknown").lower()
        repo = str(item.get("repo") or "unknown")
        by_lang_repo[lang][repo].append(item)

    by_lang: dict[str, collections.deque[dict[str, Any]]] = {}
    for lang, repo_map in by_lang_repo.items():
        repo_queues = [repo_map[r] for r in sorted(repo_map.keys())]
        interleaved: collections.deque[dict[str, Any]] = collections.deque()
        while repo_queues:
            next_rqs: list[collections.deque[dict[str, Any]]] = []
            for rq in repo_queues:
                if rq:
                    interleaved.append(rq.popleft())
                if rq:
                    next_rqs.append(rq)
            repo_queues = next_rqs
        by_lang[lang] = interleaved

    lang_keys = sorted(by_lang.keys())
    selected: list[dict[str, Any]] = []
    while lang_keys and len(selected) < count:
        next_langs: list[str] = []
        for lk in lang_keys:
            q = by_lang[lk]
            if q and len(selected) < count:
                selected.append(q.popleft())
            if q:
                next_langs.append(lk)
        lang_keys = next_langs
    return selected


def build_verification_cmd(task: dict[str, Any]) -> tuple[str, str, str]:
    lang = str(task.get("language") or "unknown").lower()
    probe = LANG_RUNTIME_PROBES.get(lang, "uname -srm")
    workdir = str(task.get("workdir") or "/app").rstrip("/") or "/app"
    src = f"{workdir}/{str(task['target_file']).lstrip('/')}"
    git_entry = f"{workdir}/.git"
    cmd = (
        "if [ -f /etc/profile.d/swebench_oci_env.sh ]; then . /etc/profile.d/swebench_oci_env.sh; fi && "
        f"({probe}) && "
        f"test -d {shlex.quote(workdir)} && "
        f"test -e {shlex.quote(git_entry)} && "
        f"test -f {shlex.quote(src)}"
    )
    return cmd, workdir, src


async def sample_telemetry(
    http: Any,
    edges: list[Any],
    endpoint: str,
) -> tuple[int, float]:
    pages = [
        p.text
        for p in await asyncio.gather(*(http.get(f"{e.endpoint}/metrics") for e in edges))
    ]
    net = sum(
        int(v)
        for t in pages
        for v in re.findall(r"stratabox_storage_bytes_fetched_remote_total\{[^}]*\}\s+(\d+)", t)
    )
    local = "127.0.0.1" in endpoint or "localhost" in endpoint
    if local:
        m = re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text(encoding="utf-8"))
        mem = int(m[1]) / 1024.0 if m else 0.0
    else:
        m = re.search(r"stratabox_edge_host_mem_available_bytes\{[^}]*\}\s+(\d+)", pages[0])
        mem = int(m[1]) / (1024**2) if m else 0.0
    return net, mem


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Boot stratified SWE-bench Pro sandboxes over hf:// HTTP Range."
    )
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    parser.add_argument("--remote-uri", default=DEFAULT_REMOTE)
    parser.add_argument("--index-relpath", default=DEFAULT_INDEX_RELPATH)
    parser.add_argument(
        "--count",
        type=int,
        default=30,
        help="Number of SWE-bench Pro sandboxes to boot concurrently across languages and repos",
    )
    parser.add_argument("--concurrency", type=int, default=6)
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write structured verification telemetry JSON",
    )
    return parser.parse_args(argv)


async def async_main(args: argparse.Namespace) -> int:
    import httpx
    from stratabox import StrataBoxClient, StrataBoxContainerRunArgs

    headers: dict[str, str] = {}
    hf_tok = os.getenv("HF_TOKEN", "").strip()
    if hf_tok:
        headers["Authorization"] = f"Bearer {hf_tok}"

    index_target = resolve_index_url(args.remote_uri, args.index_relpath)
    async with (
        httpx.AsyncClient(follow_redirects=True, timeout=45.0, headers=headers) as http,
        StrataBoxClient(args.endpoint) as client,
    ):
        if index_target.startswith(("http://", "https://")):
            resp = (await http.get(index_target)).raise_for_status()
            index_bytes_len = len(resp.content)
            index_doc = resp.json()
        else:
            raw_bytes = Path(index_target).read_bytes()
            index_bytes_len = len(raw_bytes)
            index_doc = json.loads(raw_bytes.decode("utf-8"))

        items = list(index_doc["instances"])
        tasks = select_diverse_pro_tasks(items, args.count)
        fleet = await client.get_fleet_snapshot()
        (net0, mem0), t0 = await sample_telemetry(http, fleet.edges, args.endpoint), time.perf_counter()

        sem = asyncio.Semaphore(max(1, args.concurrency))
        done = 0
        sbxs: list[Any] = []
        lang_verified: collections.Counter[str] = collections.Counter()
        repo_verified: collections.Counter[str] = collections.Counter()
        workdir_verified: collections.Counter[str] = collections.Counter()

        async def boot_one(t: dict[str, Any]) -> None:
            nonlocal done
            async with sem:
                sbx = await client.run_container(
                    StrataBoxContainerRunArgs(
                        base_layer=t["base_layer"],
                        toolkit_layers=list(t.get("toolkit_layers") or []),
                        workspace_layers=[t["workspace_layer"]],
                        env=dict(t.get("oci_env") or {}),
                        memory_limit_mb=512,
                    )
                )
                sbxs.append(sbx)
                cmd, workdir, src = build_verification_cmd(t)
                r = await sbx.run_shell(cmd, timeout=180.0)
                assert r.exit_code == 0, f"{t['instance_id']}: {r.stderr or r.stdout}"
                done += 1
                lang = str(t.get("language") or "unknown")
                repo = str(t.get("repo") or "unknown")
                lang_verified[lang] += 1
                repo_verified[repo] += 1
                workdir_verified[workdir] += 1
                banner = (r.stdout.strip().splitlines() or ["ok"])[0][:34]
                print(
                    f"  [{done:02d}/{len(tasks)}] {t['instance_id']:<36} [{lang:<10}] {banner:<34} {src}",
                    flush=True,
                )

        try:
            await asyncio.gather(*(boot_one(t) for t in tasks))
            dt = time.perf_counter() - t0
            net1, mem1 = await sample_telemetry(http, fleet.edges, args.endpoint)
        finally:
            await asyncio.gather(*(s.stop() for s in sbxs), return_exceptions=True)

        logical_bytes = sum(int(t["logical_image_bytes"]) for t in tasks)
        fetched_bytes = max(0, net1 - net0) + index_bytes_len
        gib = logical_bytes / (1024**3)
        mib = fetched_bytes / (1024**2)
        ram = max(0.0, mem0 - mem1)
        saved_pct = (1.0 - (fetched_bytes / max(1, logical_bytes))) * 100.0

        print(
            f"\n{'Strategy':<34} {'Sandboxes':>9} {'Logical Size':>14} {'Network I/O':>14} {'Host RAM':>11}\n"
            f"{'-' * 86}\n"
            f"{'Eager OCI / Docker Pull':<34} {len(tasks):>9} {gib:>10.1f} GiB {gib:>10.1f} GiB {'~40+ GiB':>11}\n"
            f"{'StrataBox hf:// SWE-bench Pro':<34} {len(tasks):>9} {gib:>10.1f} GiB {mib:>10.1f} MiB {f'~{ram:.0f} MiB':>11}\n"
        )
        print(
            f"{len(tasks)} SWE-bench Pro sandboxes ({dict(sorted(lang_verified.items()))}, "
            f"{len(repo_verified)} repos, workdirs={dict(sorted(workdir_verified.items()))}) booted in {dt:.1f}s | "
            f"Logical image size: {gib:.1f} GiB | Network fetched via HTTP Range: {mib:.1f} MiB "
            f"({saved_pct:.2f}% saved) | Host RAM delta: ~{ram:.0f} MiB"
        )

        if args.json_out:
            out_path = Path(args.json_out).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            summary = {
                "remote_uri": args.remote_uri,
                "index_relpath": args.index_relpath,
                "sandboxes_booted": len(tasks),
                "repos_verified": len(repo_verified),
                "languages_verified": dict(sorted(lang_verified.items())),
                "workdirs_verified": dict(sorted(workdir_verified.items())),
                "boot_wall_seconds": round(dt, 2),
                "aggregate_logical_bytes": logical_bytes,
                "http_range_fetched_bytes": fetched_bytes,
                "bytes_saved_pct": round(saved_pct, 2),
                "host_ram_delta_mib": round(ram, 1),
            }
            out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return asyncio.run(async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
