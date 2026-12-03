#!/usr/bin/env python3
"""Boot 50 3-layer SWE-bench sandboxes over zero-config hf:// HTTP Range."""
import asyncio, collections, os, re, shlex, time
from pathlib import Path
import httpx
from stratabox import StrataBoxClient, StrataBoxContainerRunArgs

ENDPOINT = os.getenv("STRATABOX_ENDPOINT", "http://127.0.0.1:18080")
REMOTE = os.getenv("STRATABOX_REMOTE_URI", "hf://datasets/stratabox/swebench-verified-erofs")
HF_HOST = os.getenv("HF_ENDPOINT", "https://huggingface.co").rstrip("/")

def resolve_index(uri: str) -> str:
    if not uri.startswith("hf://"):
        return f"{uri.rstrip('/')}/index.json"
    kind, org, repo_rev, *rest = (uri[5:] if uri[5:].startswith(("datasets/", "models/", "spaces/")) else f"datasets/{uri[5:]}").strip("/").split("/")
    repo, _, rev = repo_rev.partition("@")
    return f"{HF_HOST}/{kind}/{org}/{repo}/resolve/{rev or 'main'}/{'/'.join([*rest, 'index.json'])}"

async def telemetry(http: httpx.AsyncClient, edges: list) -> tuple[int, float]:
    pages = [p.text for p in await asyncio.gather(*(http.get(f"{e.endpoint}/metrics") for e in edges))]
    net = sum(int(v) for t in pages for v in re.findall(r"stratabox_storage_bytes_fetched_remote_total\{[^}]*\}\s+(\d+)", t))
    local = "127.0.0.1" in ENDPOINT or "localhost" in ENDPOINT
    mem = (int(re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())[1]) / 1024.0 if local
           else int(re.search(r"stratabox_edge_host_mem_available_bytes\{[^}]*\}\s+(\d+)", pages[0])[1]) / 1024**2)
    return net, mem

async def main() -> None:
    async with httpx.AsyncClient(follow_redirects=True, timeout=30.0) as http, StrataBoxClient(ENDPOINT) as client:
        resp = (await http.get(resolve_index(REMOTE))).raise_for_status()
        items = resp.json()["instances"]
        top_tk = {collections.Counter(x["toolkit_layer"] for x in items if x["repo"] == r).most_common(1)[0][0] for r in {x["repo"] for x in items}}
        tasks, fleet, done, sbxs = [x for x in items if x["toolkit_layer"] in top_tk][:50], await client.get_fleet_snapshot(), 0, []
        (net0, mem0), t0 = await telemetry(http, fleet.edges), time.perf_counter()
        async def boot(t: dict) -> None:
            nonlocal done
            sbxs.append(sbx := await client.run_container(StrataBoxContainerRunArgs(base_layer=t["base_layer"],
                toolkit_layers=[t["toolkit_layer"]], workspace_layers=[t["workspace_layer"]], memory_limit_mb=512)))
            src = f"/testbed/{t['target_file'].lstrip('/')}"
            r = await sbx.run_shell(f"/opt/miniconda3/bin/pytest --version && test -f {shlex.quote(src)}", timeout=180.0)
            assert r.exit_code == 0, f"{t['instance_id']}: {r.stderr}"
            done += 1
            print(f"  [{done:02d}/{len(tasks)}] {t['instance_id']:<32} {r.stdout.splitlines()[0]:<17} {src}", flush=True)
        try:
            await asyncio.gather(*(boot(t) for t in tasks))
            dt, (net1, mem1) = time.perf_counter() - t0, await telemetry(http, fleet.edges)
        finally:
            await asyncio.gather(*(s.stop() for s in sbxs), return_exceptions=True)
        gib, mib, ram = sum(int(t["logical_image_bytes"]) for t in tasks) / 1024**3, (net1 - net0 + len(resp.content)) / 1024**2, max(0.0, mem0 - mem1)
        print(f"\n{'Strategy':<30} {'Sandboxes':>9} {'Logical Size':>14} {'Network I/O':>14} {'Host RAM':>11}\n{'-'*82}\n{'Eager OCI / Docker Pull':<30} {len(tasks):>9} {gib:>10.1f} GiB {gib:>10.1f} GiB {'~50+ GiB':>11}\n{'StrataBox hf:// 3-Layer Range':<30} {len(tasks):>9} {gib:>10.1f} GiB {mib:>10.1f} MiB {f'~{ram:.0f} MiB':>11}\n")
        print(f"{len(tasks)} sandboxes booted in {dt:.1f}s | Logical image size: {gib:.1f} GiB | Network fetched via HTTP Range: {mib:.1f} MiB ({(1 - mib / (gib * 1024)) * 100:.2f}% saved!) | Host RAM delta: ~{ram:.0f} MiB")

if __name__ == "__main__":
    asyncio.run(main())
