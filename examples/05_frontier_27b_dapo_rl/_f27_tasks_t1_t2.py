"""Tier 1 (`container`) segmented WAL holdout task and Tier 1/2 task bindings."""

from __future__ import annotations

from _f27_tasks_spec import TaskSpec, _BASE_BY_ID, _make_verify_script

_T1_WAL_FILES = {
    "workspace/wal/format.py": r'''import struct, zlib

HEADER_FMT = ">IIQ"  # magic(4), payload_len(4), seq(8)
HEADER_SIZE = struct.calcsize(HEADER_FMT)
CRC_FMT = ">I"
CRC_SIZE = struct.calcsize(CRC_FMT)
MAGIC = 0x57414C31  # "WAL1"
MAX_SEGMENT_BYTES = 512

def encode_record(seq: int, payload: bytes) -> bytes:
    header = struct.pack(HEADER_FMT, MAGIC, len(payload), seq)
    body = header + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack(CRC_FMT, crc)
''',
    "workspace/wal/engine.py": r'''import os, pathlib
from format import HEADER_FMT, HEADER_SIZE, CRC_FMT, CRC_SIZE, MAGIC, MAX_SEGMENT_BYTES, encode_record

class SegmentedWAL:
    def __init__(self, data_dir: str, max_segment_bytes: int = MAX_SEGMENT_BYTES):
        self.data_dir = pathlib.Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.max_segment_bytes = max_segment_bytes
        self.next_seq = 1
        self._seg_id = 1

    def _seg_path(self, seg_id: int) -> pathlib.Path:
        return self.data_dir / f"seg_{seg_id:06d}.wal"

    def append(self, payload: bytes) -> int:
        # Missing segment rotation, fsync, and reopen sequence recovery
        seq = self.next_seq
        self.next_seq += 1
        with open(self._seg_path(self._seg_id), "ab") as f:
            f.write(encode_record(seq, payload))
        return seq

    def replay(self) -> list[tuple[int, bytes]]:
        # Missing CRC validation and torn-tail truncation
        return []

    def compact(self, snapshot_seq: int) -> int:
        return 0
''',
    "workspace/wal/test_public.py": r'''import pathlib, sys, tempfile
sys.path.insert(0, "/workspace/wal")
from engine import SegmentedWAL

with tempfile.TemporaryDirectory() as d:
    w = SegmentedWAL(d, max_segment_bytes=128)
    s1 = w.append(b"alpha-record-0001")
    s2 = w.append(b"beta-record-0002")
    assert (s1, s2) == (1, 2), f"bad seqs {(s1, s2)}"
    recs = w.replay()
    assert recs == [(1, b"alpha-record-0001"), (2, b"beta-record-0002")], f"bad replay: {recs}"
    w2 = SegmentedWAL(d, max_segment_bytes=128)
    s3 = w2.append(b"gamma-record-0003")
    assert s3 == 3, f"expected seq 3 after reopen, got {s3}"
print("PUBLIC_WAL_OK")
''',
}

_T1_WAL_ORACLE = r'''from __future__ import annotations

import os
import pathlib
import struct
import zlib

from format import (
    CRC_FMT,
    CRC_SIZE,
    HEADER_FMT,
    HEADER_SIZE,
    MAGIC,
    MAX_SEGMENT_BYTES,
    encode_record,
)


class SegmentedWAL:
    def __init__(self, data_dir: str, max_segment_bytes: int = MAX_SEGMENT_BYTES) -> None:
        self.data_dir = pathlib.Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.max_segment_bytes = max(64, int(max_segment_bytes))
        self._seg_id = 1
        self.next_seq = 1
        self._recover_state()

    def _seg_path(self, seg_id: int) -> pathlib.Path:
        return self.data_dir / f"seg_{seg_id:06d}.wal"

    def _list_segments(self) -> list[tuple[int, pathlib.Path]]:
        segs: list[tuple[int, pathlib.Path]] = []
        for p in self.data_dir.glob("seg_*.wal"):
            stem = p.stem
            try:
                sid = int(stem.split("_", 1)[1])
                segs.append((sid, p))
            except (IndexError, ValueError):
                continue
        segs.sort(key=lambda x: x[0])
        return segs

    def _scan_segment(self, path: pathlib.Path, truncate_corrupt: bool) -> list[tuple[int, bytes]]:
        data = path.read_bytes()
        pos = 0
        n = len(data)
        records: list[tuple[int, bytes]] = []
        valid_end = 0
        while pos < n:
            if pos + HEADER_SIZE > n:
                break
            magic, plen, seq = struct.unpack_from(HEADER_FMT, data, pos)
            if magic != MAGIC:
                break
            rec_end = pos + HEADER_SIZE + plen + CRC_SIZE
            if rec_end > n:
                break
            body = data[pos : pos + HEADER_SIZE + plen]
            (stored_crc,) = struct.unpack_from(CRC_FMT, data, pos + HEADER_SIZE + plen)
            calc_crc = zlib.crc32(body) & 0xFFFFFFFF
            if stored_crc != calc_crc:
                break
            payload = data[pos + HEADER_SIZE : pos + HEADER_SIZE + plen]
            records.append((seq, payload))
            pos = rec_end
            valid_end = rec_end

        if truncate_corrupt and valid_end < n:
            with open(path, "r+b") as f:
                f.truncate(valid_end)
                f.flush()
                os.fsync(f.fileno())
        return records

    def _recover_state(self) -> None:
        segs = self._list_segments()
        if not segs:
            self._seg_id = 1
            self.next_seq = 1
            return
        max_seq = 0
        for idx, (sid, path) in enumerate(segs):
            is_last = idx == len(segs) - 1
            recs = self._scan_segment(path, truncate_corrupt=is_last)
            for seq, _ in recs:
                if seq > max_seq:
                    max_seq = seq
            self._seg_id = sid
        self.next_seq = max_seq + 1

    def append(self, payload: bytes) -> int:
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes")
        raw = bytes(payload)
        seq = self.next_seq
        rec = encode_record(seq, raw)
        cur_path = self._seg_path(self._seg_id)
        if cur_path.exists() and cur_path.stat().st_size > 0 and (cur_path.stat().st_size + len(rec) > self.max_segment_bytes):
            self._seg_id += 1
            cur_path = self._seg_path(self._seg_id)
        with open(cur_path, "ab") as f:
            f.write(rec)
            f.flush()
            os.fsync(f.fileno())
        self.next_seq += 1
        return seq

    def replay(self) -> list[tuple[int, bytes]]:
        segs = self._list_segments()
        out: list[tuple[int, bytes]] = []
        for idx, (_, path) in enumerate(segs):
            is_last = idx == len(segs) - 1
            out.extend(self._scan_segment(path, truncate_corrupt=is_last))
        return out

    def compact(self, snapshot_seq: int) -> int:
        segs = self._list_segments()
        removed = 0
        for sid, path in segs:
            if sid == self._seg_id:
                continue
            recs = self._scan_segment(path, truncate_corrupt=False)
            if not recs or max(seq for seq, _ in recs) <= snapshot_seq:
                path.unlink(missing_ok=True)
                removed += 1
        return removed
'''

_T1_WAL_VERIFY = _make_verify_script(
    "container",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        sys.path.insert(0, "/workspace/wal")
        import importlib
        import engine as eng_mod
        importlib.reload(eng_mod)
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            w = eng_mod.SegmentedWAL(d, max_segment_bytes=120)
            exp = []
            for i in range(10):
                p = f"payload-item-{i:03d}-xxxxxxxxxxxxxxxx".encode()
                s = w.append(p)
                exp.append((s, p))
            segs = sorted(pathlib.Path(d).glob("seg_*.wal"))
            if len(segs) >= 3 and [s for s, _ in exp] == list(range(1, 11)) and w.replay() == exp:
                passed += 1
            else:
                details.append(f"t1_rotation_failed:segs={len(segs)}")

            w2 = eng_mod.SegmentedWAL(d, max_segment_bytes=120)
            s11 = w2.append(b"after-reopen")
            if s11 == 11 and len(w2.replay()) == 11 and w2.replay()[-1] == (11, b"after-reopen"):
                passed += 1
            else:
                details.append(f"t2_reopen_failed:s11={s11}")

            last_seg = sorted(pathlib.Path(d).glob("seg_*.wal"))[-1]
            with open(last_seg, "ab") as f:
                f.write(b"\x57\x41\x4c\x31\x00\x00\x00\x50\x00\x00")
            w3 = eng_mod.SegmentedWAL(d, max_segment_bytes=120)
            recs3 = w3.replay()
            s12 = w3.append(b"post-torn-recovery")
            recs3b = w3.replay()
            if len(recs3) == 11 and s12 == 12 and recs3b[-1] == (12, b"post-torn-recovery"):
                passed += 1
            else:
                details.append(f"t3_torn_tail_failed:len3={len(recs3)},s12={s12},last={recs3b[-1] if recs3b else None}")

            from format import encode_record
            last_seg = sorted(pathlib.Path(d).glob("seg_*.wal"))[-1]
            corrupt = bytearray(encode_record(13, b"corrupted-data"))
            corrupt[-5] ^= 0xFF
            with open(last_seg, "ab") as f:
                f.write(bytes(corrupt))
            w4 = eng_mod.SegmentedWAL(d, max_segment_bytes=120)
            recs4 = w4.replay()
            s13_clean = w4.append(b"clean-13")
            if len(recs4) == 12 and s13_clean == 13 and w4.replay()[-1] == (13, b"clean-13"):
                passed += 1
            else:
                details.append(f"t4_crc_failed:len4={len(recs4)},s13={s13_clean}")

            before_segs = sorted(pathlib.Path(d).glob("seg_*.wal"))
            removed = w4.compact(snapshot_seq=6)
            after_segs = sorted(pathlib.Path(d).glob("seg_*.wal"))
            rem_seqs = [s for s, _ in w4.replay()]
            if removed >= 1 and len(after_segs) == len(before_segs) - removed and 13 in rem_seqs and 7 in rem_seqs:
                passed += 1
            else:
                details.append(f"t5_compact_failed:rem={removed},before={len(before_segs)},after={len(after_segs)},seqs={rem_seqs}")
    except Exception as e:
        err_code = 1; details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(passed=passed, total=total, err_code=err_code, isolation_ok=iso_ok, isolation_note=iso_note, details=details, marker=args.marker, harbor_dir=args.write_harbor_dir)
''',
)

TASK_CTR_LEDGER = _BASE_BY_ID["ctr-ledger-txn"]
TASK_CTR_ROUTER = _BASE_BY_ID["ctr-http-router"]
TASK_CTR_HOLDOUT_WAL = TaskSpec(
    task_id="ctr-holdout-event-wal",
    backend="container",
    tier=1,
    domain="swe_multifile",
    split="holdout",
    turns=3,
    layer_id="ws:ctr-holdout-event-wal",
    title="Fix `/workspace/wal/engine.py` segmented crash-recoverable WAL (CRC32, torn-tail truncation, rotation, compaction)",
    instruction=(
        "Fix `SegmentedWAL` in `/workspace/wal/engine.py`:\n"
        "- Reuse the frame wire format in `/workspace/wal/format.py` (`MAGIC`, `HEADER_FMT`, `CRC_FMT`, `encode_record`);\n"
        "- `append(payload: bytes) -> int`: rotate to the next `seg_XXXXXX.wal` when appending would exceed `max_segment_bytes`, "
        "`flush + fsync` each write, and return a monotonically increasing 1-based `seq`;\n"
        "- Initialization / reopen and `replay() -> list[tuple[int, bytes]]`: scan segments in numeric order, verify `MAGIC` and `CRC32`, "
        "and truncate + `fsync` any torn or CRC-corrupted tail on the active segment so subsequent `append` calls continue cleanly;\n"
        "- `compact(snapshot_seq: int) -> int`: delete closed segments whose records all have `seq <= snapshot_seq` "
        "(never deleting the active segment) and return the number of deleted segment files."
    ),
    target_file="/workspace/wal/engine.py",
    patch_lang="python",
    inspect_hint="Inspect `/workspace/wal/format.py` and `/workspace/wal/engine.py`, then run `python3 /workspace/wal/test_public.py`.",
    files=_T1_WAL_FILES,
    oracle_solution=_T1_WAL_ORACLE,
    verify_py=_T1_WAL_VERIFY,
    expected_checks=5,
    max_new_tokens_t2=1536,
)

TASK_MVM_AST_SANDBOX = _BASE_BY_ID["mvm-ast-expr-sandbox"]
TASK_MVM_RLIMIT_RUNNER = _BASE_BY_ID["mvm-subproc-rlimit-runner"]
TASK_MVM_HOLDOUT_SSRF = _BASE_BY_ID["mvm-holdout-ssrf-url-guard"]
