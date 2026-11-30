"""Tier 0 (`fncall`) training oracles and verifiers: MVCC+SSI store and Raft replicator."""

from __future__ import annotations

from _f27_tasks_spec import _make_verify_script

_T0_MVCC_SSI_VERIFY = _make_verify_script(
    "fncall",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        spec = importlib.util.spec_from_file_location("sol", "/workspace/solution.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls = getattr(mod, "MVCCStore", None)
        if cls is None:
            err_code = 1; details.append("missing_MVCCStore")
        else:
            db = cls()
            t0 = db.begin()
            db.put(t0, "a", 1); db.put(t0, "b", 2)
            assert db.get(t0, "a") == 1
            db.delete(t0, "b")
            assert db.get(t0, "b") is None
            assert db.commit(t0) is True
            ta = db.begin(); db.put(ta, "a", 999); db.abort(ta)
            tchk = db.begin()
            ok1 = (db.get(tchk, "a") == 1 and db.get(tchk, "b") is None and db.commit(tchk) is True)
            if ok1: passed += 1
            else: details.append("t1_basic_crud_abort_failed")

            db2 = cls()
            t0 = db2.begin(); db2.put(t0, "k", 10); db2.commit(t0)
            t1 = db2.begin()
            t2 = db2.begin(); db2.put(t2, "k", 20)
            assert db2.get(t1, "k") == 10
            assert db2.commit(t2) is True
            assert db2.get(t1, "k") == 10
            assert db2.commit(t1) is True
            t3 = db2.begin()
            ok2 = (db2.get(t3, "k") == 20 and db2.commit(t3) is True)
            if ok2: passed += 1
            else: details.append("t2_snapshot_isolation_failed")

            db3 = cls()
            t0 = db3.begin(); db3.put(t0, "x", 0); db3.commit(t0)
            t1 = db3.begin(); t2 = db3.begin()
            db3.put(t1, "x", 1); db3.put(t2, "x", 2)
            r1 = db3.commit(t1); r2 = db3.commit(t2)
            t3 = db3.begin(); vx = db3.get(t3, "x"); db3.commit(t3)
            ok3 = (r1 is True and r2 is False and vx == 1)
            if ok3: passed += 1
            else: details.append(f"t3_fcw_failed:r1={r1},r2={r2},vx={vx}")

            db4 = cls()
            t0 = db4.begin(); db4.put(t0, "acct_a", 100); db4.put(t0, "acct_b", 100); db4.commit(t0)
            t1 = db4.begin(); t2 = db4.begin()
            va1 = db4.get(t1, "acct_a"); vb1 = db4.get(t1, "acct_b")
            va2 = db4.get(t2, "acct_a"); vb2 = db4.get(t2, "acct_b")
            assert va1 == 100 and vb1 == 100 and va2 == 100 and vb2 == 100
            db4.put(t1, "acct_a", -50)
            db4.put(t2, "acct_b", -50)
            c1 = db4.commit(t1); c2 = db4.commit(t2)
            tchk = db4.begin(); final_sum = db4.get(tchk, "acct_a") + db4.get(tchk, "acct_b"); db4.commit(tchk)
            t3 = db4.begin(); t4 = db4.begin()
            assert db4.get(t3, "slot1") is None and db4.get(t4, "slot2") is None
            db4.put(t3, "slot2", "taken"); db4.put(t4, "slot1", "taken")
            c3 = db4.commit(t3); c4 = db4.commit(t4)
            ok4 = (c1 is True and c2 is False and final_sum == 50 and (c3 and not c4))
            if ok4: passed += 1
            else: details.append(f"t4_write_skew_failed:c1={c1},c2={c2},sum={final_sum},c3={c3},c4={c4}")

            db5 = cls()
            t0 = db5.begin(); db5.put(t0, "a", 1); db5.put(t0, "b", 1); db5.put(t0, "c", 1); db5.commit(t0)
            td1 = db5.begin(); td2 = db5.begin()
            _ = db5.get(td1, "a"); db5.put(td1, "a", 10)
            _ = db5.get(td2, "b"); db5.put(td2, "b", 20)
            disjoint_ok = (db5.commit(td1) is True and db5.commit(td2) is True)
            tr = db5.begin(); tw = db5.begin()
            _ = db5.get(tr, "a")
            db5.put(tw, "a", 11)
            ro_ok = (db5.commit(tw) is True and db5.commit(tr) is True)
            ta = db5.begin(); tb = db5.begin(); tc = db5.begin()
            _ = db5.get(ta, "a"); _ = db5.get(tb, "b"); _ = db5.get(tc, "c")
            db5.put(ta, "b", 2); db5.put(tb, "c", 2); db5.put(tc, "a", 2)
            ca = db5.commit(ta); cb = db5.commit(tb); cc = db5.commit(tc)
            cycle_blocked = not (ca and cb and cc) and (ca is True)
            if disjoint_ok and ro_ok and cycle_blocked:
                passed += 1
            else:
                details.append(f"t5_disjoint_cycle_failed:disj={disjoint_ok},ro={ro_ok},cyc={(ca,cb,cc)}")
    except Exception as e:
        err_code = 1; details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(passed=passed, total=total, err_code=err_code, isolation_ok=iso_ok, isolation_note=iso_note, details=details, marker=args.marker, harbor_dir=args.write_harbor_dir)
''',
)

_T0_MVCC_SSI_ORACLE = r'''from __future__ import annotations

_DELETED = object()


class MVCCStore:
    def __init__(self) -> None:
        self._next_tx_id = 1
        self._commit_seq = 0
        self._versions: dict[str, list[tuple[int, object]]] = {}
        self._active: dict[int, dict] = {}
        self._committed: list[dict] = []

    def begin(self) -> int:
        tx_id = self._next_tx_id
        self._next_tx_id += 1
        self._active[tx_id] = {
            "tx_id": tx_id,
            "snapshot_ts": self._commit_seq,
            "reads": set(),
            "writes": {},
        }
        return tx_id

    def _get_tx(self, tx_id: int) -> dict:
        tx = self._active.get(tx_id)
        if tx is None:
            raise ValueError(f"Transaction {tx_id} is not active")
        return tx

    def get(self, tx_id: int, key: str):
        tx = self._get_tx(tx_id)
        if key in tx["writes"]:
            val = tx["writes"][key]
            return None if val is _DELETED else val
        tx["reads"].add(key)
        snap = tx["snapshot_ts"]
        hist = self._versions.get(key)
        if not hist:
            return None
        for ts, val in reversed(hist):
            if ts <= snap:
                return None if val is _DELETED else val
        return None

    def put(self, tx_id: int, key: str, value) -> None:
        tx = self._get_tx(tx_id)
        tx["writes"][key] = value

    def delete(self, tx_id: int, key: str) -> None:
        tx = self._get_tx(tx_id)
        tx["writes"][key] = _DELETED

    def abort(self, tx_id: int) -> None:
        self._active.pop(tx_id, None)

    def commit(self, tx_id: int) -> bool:
        tx = self._active.get(tx_id)
        if tx is None:
            return False
        writes = tx["writes"]
        reads = tx["reads"]
        snap = tx["snapshot_ts"]

        for key in writes:
            hist = self._versions.get(key)
            if hist and hist[-1][0] > snap:
                self._active.pop(tx_id, None)
                return False

        if writes:
            concurrent_committed = [c for c in self._committed if c["commit_ts"] > snap]
            new_out_rw: set[int] = set()
            new_in_rw: set[int] = set()
            write_keys = set(writes.keys())
            for c in concurrent_committed:
                if reads & c["writes"]:
                    new_out_rw.add(c["tx_id"])
                if c["reads"] & write_keys:
                    new_in_rw.add(c["tx_id"])

            if new_in_rw and new_out_rw:
                self._active.pop(tx_id, None)
                return False
            for c in concurrent_committed:
                cid = c["tx_id"]
                c_in = bool(c["in_rw"]) or (cid in new_out_rw)
                c_out = bool(c["out_rw"]) or (cid in new_in_rw)
                if c_in and c_out:
                    self._active.pop(tx_id, None)
                    return False

            self._commit_seq += 1
            cts = self._commit_seq
            for key, val in writes.items():
                self._versions.setdefault(key, []).append((cts, val))

            rec = {
                "tx_id": tx_id,
                "snapshot_ts": snap,
                "commit_ts": cts,
                "reads": set(reads),
                "writes": write_keys,
                "in_rw": set(new_in_rw),
                "out_rw": set(new_out_rw),
            }
            for c in concurrent_committed:
                cid = c["tx_id"]
                if cid in new_out_rw:
                    c["in_rw"].add(tx_id)
                if cid in new_in_rw:
                    c["out_rw"].add(tx_id)
            self._committed.append(rec)
            self._active.pop(tx_id, None)
            return True

        self._active.pop(tx_id, None)
        return True
'''

_T0_RAFT_VERIFY = _make_verify_script(
    "fncall",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        spec = importlib.util.spec_from_file_location("sol", "/workspace/solution.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls = getattr(mod, "RaftNode", None)
        if cls is None:
            err_code = 1; details.append("missing_RaftNode")
        else:
            n = cls(node_id=1, peer_ids=[2, 3])
            n.current_term = 2
            n.log = [(1, "a"), (2, "b")]
            g0, t0 = n.step_request_vote(term=1, candidate_id=2, last_log_index=5, last_log_term=5)
            g1, t1 = n.step_request_vote(term=2, candidate_id=2, last_log_index=1, last_log_term=2)
            g2, t2 = n.step_request_vote(term=3, candidate_id=2, last_log_index=10, last_log_term=1)
            term_bumped = (n.current_term == 3 and n.voted_for is None)
            g3, t3 = n.step_request_vote(term=3, candidate_id=3, last_log_index=2, last_log_term=2)
            g4, t4 = n.step_request_vote(term=3, candidate_id=2, last_log_index=5, last_log_term=3)
            g5, t5 = n.step_request_vote(term=3, candidate_id=3, last_log_index=2, last_log_term=2)
            if (g0 is False and t0 == 2 and g1 is False and g2 is False and term_bumped
                and g3 is True and t3 == 3 and g4 is False and g5 is True):
                passed += 1
            else:
                details.append(f"t1_vote_failed:{(g0,t0,g1,g2,term_bumped,g3,t3,g4,g5)}")

            n2 = cls(node_id=1, peer_ids=[2, 3])
            n2.current_term = 3
            n2.log = [(1, "a"), (2, "b"), (2, "c")]
            r_stale = n2.step_append_entries(term=2, leader_id=2, prev_log_index=0, prev_log_term=0, entries=[], leader_commit=0)
            r_gap = n2.step_append_entries(term=3, leader_id=2, prev_log_index=5, prev_log_term=2, entries=[], leader_commit=0)
            r_mis = n2.step_append_entries(term=3, leader_id=2, prev_log_index=2, prev_log_term=1, entries=[], leader_commit=0)
            if (r_stale["success"] is False and r_stale["term"] == 3
                and r_gap["success"] is False and r_mis["success"] is False):
                passed += 1
            else:
                details.append(f"t2_ae_consistency_failed:{(r_stale, r_gap, r_mis)}")

            n3 = cls(node_id=1, peer_ids=[2, 3])
            n3.current_term = 3
            n3.log = [(1, "a"), (2, "b"), (2, "c"), (2, "d")]
            r_conf = n3.step_append_entries(term=3, leader_id=2, prev_log_index=2, prev_log_term=2, entries=[(3, "x"), (3, "y")], leader_commit=3)
            after_conf = list(n3.log)
            r_dup = n3.step_append_entries(term=3, leader_id=2, prev_log_index=1, prev_log_term=1, entries=[(2, "b"), (3, "x")], leader_commit=2)
            after_dup = list(n3.log)
            if (r_conf["success"] is True and after_conf == [(1, "a"), (2, "b"), (3, "x"), (3, "y")]
                and r_dup["success"] is True and after_dup == after_conf and n3.commit_index == 3):
                passed += 1
            else:
                details.append(f"t3_trunc_dup_failed:conf={after_conf},dup={after_dup},ci={n3.commit_index}")

            n4 = cls(node_id=1, peer_ids=[2, 3])
            n4.current_term = 2
            n4.log = [(1, "a"), (2, "b"), (2, "c")]
            n4b = cls(node_id=1, peer_ids=[2, 3])
            r4 = n4b.step_append_entries(term=2, leader_id=2, prev_log_index=0, prev_log_term=0, entries=[(2, "a"), (2, "b")], leader_commit=10)
            ok4a = (r4["success"] is True and n4b.commit_index == 2)
            n4.role = "leader"
            r4b = n4.step_append_entries(term=4, leader_id=3, prev_log_index=0, prev_log_term=0, entries=[], leader_commit=0)
            ok4b = (r4b["success"] is True and n4.role == "follower" and n4.current_term == 4)
            if ok4a and ok4b:
                passed += 1
            else:
                details.append(f"t4_commit_stepdown_failed:ok4a={ok4a},ci={n4b.commit_index},ok4b={ok4b}")

            ldr = cls(node_id=1, peer_ids=[2, 3, 4, 5])
            ldr.role = "leader"
            ldr.current_term = 4
            ldr.log = [(2, "e1"), (2, "e2"), (3, "e3")]
            ldr.match_index = {2: 3, 3: 3, 4: 3, 5: 0}
            ldr.advance_commit_index()
            ci_old_only = ldr.commit_index
            ldr.log.append((4, "e4"))
            ldr.match_index = {2: 4, 3: 3, 4: 3, 5: 0}
            ldr.advance_commit_index()
            ci_no_maj = ldr.commit_index
            ldr.match_index = {2: 4, 3: 4, 4: 3, 5: 0}
            ldr.advance_commit_index()
            ci_with_maj = ldr.commit_index
            if ci_old_only == 0 and ci_no_maj == 0 and ci_with_maj == 4:
                passed += 1
            else:
                details.append(f"t5_fig8_failed:old={ci_old_only},nomaj={ci_no_maj},maj={ci_with_maj}")
    except Exception as e:
        err_code = 1; details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(passed=passed, total=total, err_code=err_code, isolation_ok=iso_ok, isolation_note=iso_note, details=details, marker=args.marker, harbor_dir=args.write_harbor_dir)
''',
)

_T0_RAFT_ORACLE = r'''from __future__ import annotations


class RaftNode:
    def __init__(self, node_id: int, peer_ids: list[int]) -> None:
        self.node_id = node_id
        self.peer_ids = list(peer_ids)
        self.current_term: int = 0
        self.voted_for: int | None = None
        self.role: str = "follower"
        self.log: list[tuple[int, object]] = []
        self.commit_index: int = 0
        self.match_index: dict[int, int] = {pid: 0 for pid in self.peer_ids}

    def _last_log_info(self) -> tuple[int, int]:
        if not self.log:
            return 0, 0
        return len(self.log), self.log[-1][0]

    def _step_down(self, term: int) -> None:
        self.current_term = term
        self.role = "follower"
        self.voted_for = None

    def step_request_vote(
        self,
        term: int,
        candidate_id: int,
        last_log_index: int,
        last_log_term: int,
    ) -> tuple[bool, int]:
        if term < self.current_term:
            return False, self.current_term
        if term > self.current_term:
            self._step_down(term)

        my_last_idx, my_last_term = self._last_log_info()
        up_to_date = (last_log_term > my_last_term) or (
            last_log_term == my_last_term and last_log_index >= my_last_idx
        )
        if (self.voted_for is None or self.voted_for == candidate_id) and up_to_date:
            self.voted_for = candidate_id
            return True, self.current_term
        return False, self.current_term

    def step_append_entries(
        self,
        term: int,
        leader_id: int,
        prev_log_index: int,
        prev_log_term: int,
        entries: list[tuple[int, object]],
        leader_commit: int,
    ) -> dict:
        if term < self.current_term:
            return {"term": self.current_term, "success": False}
        if term > self.current_term:
            self._step_down(term)
        else:
            self.role = "follower"

        if prev_log_index > 0:
            if prev_log_index > len(self.log):
                return {"term": self.current_term, "success": False}
            if self.log[prev_log_index - 1][0] != prev_log_term:
                return {"term": self.current_term, "success": False}

        idx = prev_log_index
        for entry in entries:
            idx += 1
            if idx <= len(self.log):
                if self.log[idx - 1][0] != entry[0]:
                    del self.log[idx - 1 :]
                    self.log.append(entry)
            else:
                self.log.append(entry)

        last_new_index = prev_log_index + len(entries)
        if leader_commit > self.commit_index:
            new_ci = min(leader_commit, last_new_index) if entries else min(leader_commit, len(self.log))
            if new_ci > self.commit_index:
                self.commit_index = new_ci

        return {"term": self.current_term, "success": True}

    def advance_commit_index(self) -> int:
        if self.role != "leader":
            return self.commit_index
        total_nodes = 1 + len(self.peer_ids)
        majority = total_nodes // 2 + 1
        for n in range(len(self.log), self.commit_index, -1):
            if self.log[n - 1][0] != self.current_term:
                continue
            replicated = 1 + sum(1 for pid in self.peer_ids if self.match_index.get(pid, 0) >= n)
            if replicated >= majority:
                self.commit_index = n
                break
        return self.commit_index
'''
