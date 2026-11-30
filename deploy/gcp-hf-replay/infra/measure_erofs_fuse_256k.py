#!/usr/bin/env python3
"""
measure_erofs_fuse_256k.py
Measures exact 256 KiB chunked EROFS + FUSE (`--multi-device`, `max_readahead=0`,
`FOPEN_DIRECT_IO`) sparse-read ratios on real Docker Hub `SWE-Gym` / `SWE-rebench`
images (supporting single-segment and multi-segment compacted `*.multidev.oci-manifest.json`
stacks) and real Hugging Face multi-turn trajectory commands on Linux 6.14+/7.0.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List


SWE_PATH = (
    "/opt/miniconda3/envs/testbed/bin:"
    "/opt/conda/envs/testbed/bin:"
    "/opt/miniconda3/bin:"
    "/opt/conda/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)


_LIBC = ctypes.CDLL("libc.so.6", use_errno=True)
_LIBC.mount.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_ulong,
    ctypes.c_char_p,
]
_LIBC.mount.restype = ctypes.c_int
MS_RDONLY = 1
MS_NODEV = 4


def mount_erofs_file_backed(meta_path: Path, blob_path: Path, target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    opts = f"device={blob_path}".encode("utf-8")
    rc = _LIBC.mount(
        str(meta_path).encode("utf-8"),
        str(target_dir).encode("utf-8"),
        b"erofs",
        MS_RDONLY | MS_NODEV,
        opts,
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise RuntimeError(
            f"mount(2) erofs failed (meta={meta_path}, blob={blob_path}, target={target_dir}): errno={err} ({os.strerror(err)})"
        )


def run_cmd(cmd: List[str], check: bool = True, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, check=check, timeout=timeout)


def ensure_fuse_helper_binary(c_source: Path, bin_out: Path) -> None:
    if bin_out.exists() and (not c_source.exists() or bin_out.stat().st_mtime >= c_source.stat().st_mtime):
        return
    bin_out.parent.mkdir(parents=True, exist_ok=True)
    run_cmd(["gcc", "-O2", "-Wall", "-pthread", str(c_source), "-o", str(bin_out)])


def flush_and_sum_stats(procs_and_paths: List[tuple[subprocess.Popen, Path]]) -> Dict[str, int]:
    for proc, _ in procs_and_paths:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGUSR1)
    time.sleep(0.15)
    agg = {
        "blob_size_bytes": 0,
        "total_chunks": 0,
        "unique_chunks_touched": 0,
        "chunks_fetched_remote": 0,
        "bytes_fetched_remote": 0,
        "l2_cache_hits": 0,
        "fuse_read_ops": 0,
        "fuse_bytes_requested": 0,
    }
    for _, sp in procs_and_paths:
        d = json.loads(sp.read_text())
        for k in agg:
            agg[k] += int(d.get(k, 0))
    return agg


def walk_all_metadata(root: Path) -> Dict[str, int]:
    files = 0
    dirs = 0
    symlinks = 0
    logical_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirs += len(dirnames)
        dp = Path(dirpath)
        for fn in filenames:
            p = dp / fn
            try:
                st = p.lstat()
                if os.path.islink(p):
                    symlinks += 1
                else:
                    files += 1
                    logical_bytes += st.st_size
            except OSError:
                pass
    return {
        "regular_files": files,
        "directories": dirs,
        "symlinks": symlinks,
        "logical_file_bytes": logical_bytes,
    }


def discover_multidev_stacks(mdev_dir: Path) -> List[Dict[str, Any]]:
    stacks: List[Dict[str, Any]] = []
    for mf in sorted(mdev_dir.glob("*.multidev.oci-manifest.json")):
        slug = mf.name[: -len(".multidev.oci-manifest.json")]
        doc = json.loads(mf.read_text())
        segs = []
        for c in doc.get("compacted_layers") or []:
            ep = Path(c.get("erofs_path") or "")
            bp = Path(c.get("blob_path") or "")
            if not ep.is_absolute():
                ep = mdev_dir / ep.name
            if not bp.is_absolute():
                bp = mdev_dir / bp.name
            if not ep.exists():
                ep = mdev_dir / Path(c.get("erofs_path") or "").name
            if not bp.exists():
                bp = mdev_dir / Path(c.get("blob_path") or "").name
            if ep.exists() and bp.exists() and bp.stat().st_size > 0:
                segs.append({"meta": ep, "blob": bp})
        if segs:
            stacks.append(
                {
                    "slug": slug,
                    "base_layer_id": doc.get("base_layer_id", slug),
                    "source_image": doc.get("image_ref") or doc.get("source") or slug,
                    "segments_bottom_to_top": segs,
                }
            )
    if not stacks:
        for meta in sorted(mdev_dir.glob("*.meta.erofs")):
            prefix = meta.name[: -len(".meta.erofs")]
            blob = mdev_dir / f"{prefix}.data.blob"
            if blob.exists() and blob.stat().st_size > 0:
                stacks.append(
                    {
                        "slug": prefix,
                        "base_layer_id": prefix,
                        "source_image": prefix,
                        "segments_bottom_to_top": [{"meta": meta, "blob": blob}],
                    }
                )
    return stacks


def run_commands_in_overlay(
    merged: Path, workdir: str, aliases: List[str], commands: List[str]
) -> List[Dict[str, Any]]:
    ws_dir = merged / "workspace"
    ws_dir.mkdir(parents=True, exist_ok=True)
    discovered_aliases = set(aliases)
    for c in commands:
        for m in re.findall(r"/workspace/([A-Za-z0-9_.-]+)", c):
            if m not in ("patch.diff", "main.cpp", "repro.c", "tests.json"):
                discovered_aliases.add(m)
    for alias in discovered_aliases:
        clean_a = alias.strip("/").split("/")[0]
        if clean_a:
            link_p = ws_dir / clean_a
            if not link_p.exists() and not link_p.is_symlink():
                try:
                    link_p.symlink_to(workdir)
                except OSError:
                    pass
    full_cmds = list(commands)
    if not any("pytest" in c for c in full_cmds):
        full_cmds.append(
            "pytest --version && f=$(find tests test -maxdepth 3 -name 'test_*.py' 2>/dev/null | head -n 1); if [ -n \"$f\" ]; then pytest -q --maxfail=1 \"$f\" || true; fi"
        )
    out = []
    for cmd_str in full_cmds:
        inner = f"export PATH='{SWE_PATH}'; cd {workdir} 2>/dev/null || cd /; {cmd_str}"
        wrapped = (
            f"mount -t proc proc {merged}/proc 2>/dev/null || true; "
            f"timeout -k 2 15s chroot {merged} /bin/sh -c {json.dumps(inner)}; "
            f"rc=$?; umount -l {merged}/proc 2>/dev/null || true; exit $rc"
        )
        cp = subprocess.run(
            ["unshare", "-m", "-p", "-f", "/bin/sh", "-c", wrapped],
            text=True,
            capture_output=True,
            timeout=25,
        )
        out.append(
            {
                "cmd": cmd_str[:140],
                "exit_code": cp.returncode,
                "stdout_bytes": len(cp.stdout or ""),
            }
        )
    return out


def measure_stack(
    fuse_bin: Path,
    stack: Dict[str, Any],
    workdir: str,
    aliases: List[str],
    commands: List[str],
    work_base: Path,
) -> Dict[str, Any]:
    slug = stack["slug"]
    segs = stack["segments_bottom_to_top"]
    work = Path(tempfile.mkdtemp(prefix=f"fuse256k-{slug[:20]}-", dir=str(work_base)))

    ovl_upper1, ovl_work1, ovl_merged1 = work / "upper1", work / "work1", work / "merged1"
    ovl_upper2, ovl_work2, ovl_merged2 = work / "upper2", work / "work2", work / "merged2"
    stat_merged, stat_upper, stat_work = work / "stat_merged", work / "stat_upper", work / "stat_work"
    for d in [ovl_upper1, ovl_work1, ovl_merged1, ovl_upper2, ovl_work2, ovl_merged2, stat_merged, stat_upper, stat_work]:
        d.mkdir(parents=True, exist_ok=True)

    try:
        Path("/proc/sys/vm/drop_caches").write_text("3\n")
    except OSError:
        pass

    procs_and_stats: List[tuple[subprocess.Popen, Path]] = []
    erofs_lowers_bot_to_top: List[Path] = []
    local_metas: List[Path] = []
    fuse_blobs: List[Path] = []
    meta_bytes_total = 0
    blob_bytes_total = 0

    try:
        t0 = time.monotonic()
        for idx, seg in enumerate(segs):
            lmeta = work / f"seg_{idx}.meta.erofs"
            shutil.copyfile(seg["meta"], lmeta)
            meta_bytes_total += lmeta.stat().st_size
            blob_bytes_total += seg["blob"].stat().st_size
            local_metas.append(lmeta)
        meta_prefetch_ms = (time.monotonic() - t0) * 1000.0

        for idx, seg in enumerate(segs):
            l2_d = work / f"l2_{idx}"
            fmnt = work / f"fuse_{idx}"
            elower = work / f"erofs_{idx}"
            sjson = work / f"stats_{idx}.json"
            for d in [l2_d, fmnt, elower]:
                d.mkdir(parents=True, exist_ok=True)

            proc = subprocess.Popen(
                [str(fuse_bin), str(seg["blob"]), str(l2_d), str(fmnt), str(sjson)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            procs_and_stats.append((proc, sjson))
            fblob = fmnt / "data.blob"
            for _ in range(60):
                if fblob.exists():
                    break
                time.sleep(0.05)
            if not fblob.exists():
                raise RuntimeError(f"FUSE data.blob did not appear at {fblob}")
            fuse_blobs.append(fblob)
            erofs_lowers_bot_to_top.append(elower)

        t_mnt = time.monotonic()
        for lmeta, fblob, elower in zip(local_metas, fuse_blobs, erofs_lowers_bot_to_top):
            mount_erofs_file_backed(lmeta, fblob, elower)
        erofs_mount_ms = (time.monotonic() - t_mnt) * 1000.0

        lowerdir_opt = ":".join(str(p) for p in reversed(erofs_lowers_bot_to_top))

        # 1. Full metadata walk over read-only composite stack (verifies 0 data chunks fetched).
        run_cmd(
            [
                "mount",
                "-t",
                "overlay",
                "overlay",
                "-o",
                f"lowerdir={lowerdir_opt},upperdir={stat_upper},workdir={stat_work}",
                str(stat_merged),
            ]
        )
        t_walk = time.monotonic()
        tree_summary = walk_all_metadata(stat_merged)
        walk_ms = (time.monotonic() - t_walk) * 1000.0
        run_cmd(["umount", "-l", str(stat_merged)], check=False)
        after_stat = flush_and_sum_stats(procs_and_stats)

        # 2. Cold trajectory replay in Sandbox #1
        run_cmd(
            [
                "mount",
                "-t",
                "overlay",
                "overlay",
                "-o",
                f"lowerdir={lowerdir_opt},upperdir={ovl_upper1},workdir={ovl_work1}",
                str(ovl_merged1),
            ]
        )
        t_cold = time.monotonic()
        cmd_samples = run_commands_in_overlay(ovl_merged1, workdir, aliases, commands)
        cold_replay_ms = (time.monotonic() - t_cold) * 1000.0
        after_cold = flush_and_sum_stats(procs_and_stats)

        # 3. Drop host page cache while keeping NVMe L2 chunk cache intact -> Warm Replay in Sandbox #2
        run_cmd(["umount", "-l", str(ovl_merged1)], check=False)
        for elower in erofs_lowers_bot_to_top:
            run_cmd(["umount", "-l", str(elower)], check=False)
        try:
            Path("/proc/sys/vm/drop_caches").write_text("3\n")
        except OSError:
            pass

        for lmeta, fblob, elower in zip(local_metas, fuse_blobs, erofs_lowers_bot_to_top):
            mount_erofs_file_backed(lmeta, fblob, elower)
        run_cmd(
            [
                "mount",
                "-t",
                "overlay",
                "overlay",
                "-o",
                f"lowerdir={lowerdir_opt},upperdir={ovl_upper2},workdir={ovl_work2}",
                str(ovl_merged2),
            ]
        )
        t_warm = time.monotonic()
        run_commands_in_overlay(ovl_merged2, workdir, aliases, commands)
        warm_replay_ms = (time.monotonic() - t_warm) * 1000.0
        after_warm = flush_and_sum_stats(procs_and_stats)

        total_erofs_bytes = meta_bytes_total + blob_bytes_total
        logical_bytes = max(tree_summary["logical_file_bytes"], 1)
        cold_remote_bytes = after_cold["bytes_fetched_remote"]
        warm_delta_remote = after_warm["chunks_fetched_remote"] - after_cold["chunks_fetched_remote"]
        warm_delta_l2_hits = after_warm["l2_cache_hits"] - after_cold["l2_cache_hits"]

        return {
            "slug": slug,
            "base_layer_id": stack["base_layer_id"],
            "segments": len(segs),
            "meta_erofs_bytes": meta_bytes_total,
            "data_blob_bytes": blob_bytes_total,
            "total_erofs_bytes": total_erofs_bytes,
            "tree_summary": tree_summary,
            "meta_prefetch_ms": round(meta_prefetch_ms, 2),
            "erofs_mount_ms": round(erofs_mount_ms, 2),
            "full_tree_stat_walk_ms": round(walk_ms, 2),
            "stat_only_remote_chunks_fetched": after_stat["chunks_fetched_remote"],
            "total_256k_chunks": after_cold["total_chunks"],
            "cold_unique_256k_chunks_touched": after_cold["unique_chunks_touched"],
            "cold_remote_chunks_fetched": after_cold["chunks_fetched_remote"],
            "cold_remote_data_bytes_fetched": cold_remote_bytes,
            "cold_total_network_bytes_with_meta": meta_bytes_total + cold_remote_bytes,
            "cold_blob_sparse_chunk_ratio_pct": round(
                (after_cold["unique_chunks_touched"] / max(after_cold["total_chunks"], 1)) * 100.0,
                3,
            ),
            "cold_total_erofs_sparse_read_pct": round(
                ((meta_bytes_total + cold_remote_bytes) / max(total_erofs_bytes, 1)) * 100.0,
                3,
            ),
            "cold_vs_logical_rootfs_read_pct": round(
                ((meta_bytes_total + cold_remote_bytes) / logical_bytes) * 100.0,
                3,
            ),
            "cold_replay_ms": round(cold_replay_ms, 2),
            "warm_l2_replay_ms": round(warm_replay_ms, 2),
            "warm_l2_additional_remote_chunks": warm_delta_remote,
            "warm_l2_cache_hits_delta": warm_delta_l2_hits,
            "commands_executed": len(commands),
            "command_samples": cmd_samples[:8],
        }
    finally:
        for mp in [ovl_merged2, ovl_merged1, stat_merged] + erofs_lowers_bot_to_top + [p.parent for p in fuse_blobs]:
            subprocess.run(["umount", "-l", str(mp)], capture_output=True)
        time.sleep(0.1)
        for proc, _ in procs_and_stats:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        shutil.rmtree(work, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--multidev-dir", default="/mnt/shared-3fs/multidev")
    ap.add_argument("--commands-json", default="")
    ap.add_argument("--work-base", default="/var/lib/stratabox/store")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    script_dir = Path(__file__).resolve().parent
    fuse_bin = Path("/usr/local/bin/fuse_blob_256k")
    ensure_fuse_helper_binary(script_dir / "fuse_blob_256k.c", fuse_bin)

    mdev_dir = Path(args.multidev_dir)
    stacks = discover_multidev_stacks(mdev_dir)
    if not stacks:
        raise SystemExit(f"No multi-device EROFS manifests found under {mdev_dir}")

    cmd_map: Dict[str, Any] = {}
    if args.commands_json and Path(args.commands_json).exists():
        cmd_map = json.loads(Path(args.commands_json).read_text())

    default_cmds = [
        "pwd && git status -s && git log -n 3 --oneline",
        "which pytest && pytest --version || python -m pytest --version",
        "find . -maxdepth 3 -name '*.py' | head -n 30 | xargs head -n 25 >/dev/null 2>&1 || true",
        "git diff HEAD",
    ]

    results = []
    for st in stacks:
        entry = cmd_map.get(st["slug"]) or cmd_map.get("default") or {}
        if isinstance(entry, dict):
            wdir = entry.get("workdir", "/testbed")
            aliases = entry.get("workspace_aliases") or []
            cmds = entry.get("commands") or default_cmds
        elif isinstance(entry, list):
            wdir = "/testbed"
            aliases = []
            cmds = entry
        else:
            wdir = "/testbed"
            aliases = []
            cmds = default_cmds
        rep = measure_stack(
            fuse_bin=fuse_bin,
            stack=st,
            workdir=wdir,
            aliases=aliases,
            commands=cmds,
            work_base=Path(args.work_base),
        )
        results.append(rep)

    n = len(results)
    summary = {
        "benchmark": "erofs_fuse_256k_sparse_paging",
        "chunk_size_bytes": 262144,
        "kernel_release": os.uname().release,
        "images_measured": n,
        "mean_cold_blob_sparse_chunk_ratio_pct": round(
            sum(r["cold_blob_sparse_chunk_ratio_pct"] for r in results) / n, 3
        ),
        "mean_cold_total_erofs_sparse_read_pct": round(
            sum(r["cold_total_erofs_sparse_read_pct"] for r in results) / n, 3
        ),
        "mean_cold_vs_logical_rootfs_read_pct": round(
            sum(r["cold_vs_logical_rootfs_read_pct"] for r in results) / n, 3
        ),
        "all_stat_walks_zero_data_chunks": all(
            r["stat_only_remote_chunks_fetched"] == 0 for r in results
        ),
        "all_warm_l2_replays_zero_remote_chunks": all(
            r["warm_l2_additional_remote_chunks"] == 0 for r in results
        ),
        "per_image": results,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
