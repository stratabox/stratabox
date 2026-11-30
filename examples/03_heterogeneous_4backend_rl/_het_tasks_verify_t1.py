"""Tier 1 (`container`) multi-file SWE verification scripts."""

from __future__ import annotations

import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_verify_t0 import _make_verify_script  # noqa: E402

_T1_LEDGER_VERIFY = _make_verify_script(
    "container",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        sys.path.insert(0, "/workspace/repo")
        import models, ledger
        fn = ledger.apply_transfers
        # 1. Normal transfer with 1% floor fee (FEE_BPS=100)
        b1 = {"alice": 1000, "bob": 100}
        r1 = fn(b1, [{"src": "alice", "dst": "bob", "amount": 250}])
        if r1 == {"alice": 748, "bob": 350} and b1 == {"alice": 1000, "bob": 100}:
            passed += 1
        else:
            details.append(f"t1_fee_or_mutate:r1={r1},b1={b1}")
        # 2. Exact overdraft boundary including fee (OVERDRAFT_LIMIT=-100)
        try:
            fn({"a": 100, "b": 0}, [{"src": "a", "dst": "b", "amount": 200}])
            details.append("t2_overdraft_not_raised")
        except models.LedgerError:
            passed += 1
        # 3. Atomic batch rollback: second tx fails, original dict unchanged
        b3 = {"a": 100, "b": 0}
        try:
            fn(b3, [{"src": "a", "dst": "b", "amount": 50}, {"src": "a", "dst": "b", "amount": 300}])
            details.append("t3_batch_not_raised")
        except models.LedgerError:
            if b3 == {"a": 100, "b": 0}:
                passed += 1
            else:
                details.append(f"t3_mutated:{b3}")
        # 4. Self-transfer charges 0 fee & validates account existence
        r4 = fn({"a": 50}, [{"src": "a", "dst": "a", "amount": 200}])
        ok4 = (r4 == {"a": 50})
        try:
            fn({"a": 50}, [{"src": "ghost", "dst": "ghost", "amount": 10}])
            ok4 = False
        except models.LedgerError:
            pass
        if ok4:
            passed += 1
        else:
            details.append(f"t4_self:{r4}")
        # 5. Reject zero or negative amount
        ok5 = True
        for bad_amt in (0, -10):
            try:
                fn({"a": 100, "b": 100}, [{"src": "a", "dst": "b", "amount": bad_amt}])
                ok5 = False
            except models.LedgerError:
                pass
        if ok5:
            passed += 1
        else:
            details.append("t5_bad_amount_allowed")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T1_DAG_VERIFY = _make_verify_script(
    "container",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        sys.path.insert(0, "/workspace/repo")
        import graph_types as gt, scheduler
        TS = gt.TaskSpec
        fn = scheduler.schedule_dag
        # 1. Priority desc + lexicographic asc tie-break
        t1 = [TS("b", 5, []), TS("a", 5, []), TS("c", 10, []), TS("d", 20, ["a"])]
        r1 = fn(t1)
        if r1 == ["c", "a", "d", "b"]:
            passed += 1
        else:
            details.append(f"t1_prio:{r1}")
        # 2. Duplicate deps handled without double-counting in-degree
        t2 = [TS("root", 1, []), TS("child", 10, ["root", "root"])]
        r2 = fn(t2)
        if r2 == ["root", "child"]:
            passed += 1
        else:
            details.append(f"t2_dup_deps:{r2}")
        # 3. Disconnected cycle detected
        t3 = [TS("ok", 1, []), TS("x", 1, ["y"]), TS("y", 1, ["x"])]
        try:
            fn(t3)
            details.append("t3_cycle_missed")
        except gt.CycleError:
            passed += 1
        # 4. Unknown dependency raises KeyError
        t4 = [TS("a", 1, ["missing"])]
        try:
            fn(t4)
            details.append("t4_unknown_dep_missed")
        except KeyError:
            passed += 1
        # 5. Diamond DAG with priorities
        t5 = [TS("init", 1, []), TS("left", 3, ["init"]), TS("right", 8, ["init"]), TS("join", 100, ["left", "right"])]
        r5 = fn(t5)
        if r5 == ["init", "right", "left", "join"]:
            passed += 1
        else:
            details.append(f"t5_diamond:{r5}")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T1_ROUTER_VERIFY = _make_verify_script(
    "container",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        sys.path.insert(0, "/workspace/repo")
        import route_spec as rs, router
        R, MR = rs.Route, rs.MatchResult
        fn = router.match_route
        routes = [
            R("GET", "/users/:id", "user_by_id"),
            R("GET", "/users/me", "user_me"),
            R("GET", "/files/*filepath", "file_wild"),
            R("GET", "/files/:bucket", "file_bucket"),
            R("GET", "/", "root_get"),
            R("POST", "/users/me", "user_me_post"),
        ]
        # 1. Static beats :param regardless of registration order
        m1 = fn(routes, "GET", "/users/me")
        if m1 == MR("user_me", {}):
            passed += 1
        else:
            details.append(f"t1_static:{m1}")
        # 2. Trailing slash normalization + param capture
        m2 = fn(routes, "GET", "/users/42/")
        if m2 == MR("user_by_id", {"id": "42"}):
            passed += 1
        else:
            details.append(f"t2_slash:{m2}")
        # 3. :param beats *wildcard on single segment; *wildcard captures multi-segment
        m3a = fn(routes, "GET", "/files/avatars")
        m3b = fn(routes, "GET", "/files/a/b/c.png")
        if m3a == MR("file_bucket", {"bucket": "avatars"}) and m3b == MR("file_wild", {"filepath": "a/b/c.png"}):
            passed += 1
        else:
            details.append(f"t3_wild:{m3a},{m3b}")
        # 4. HEAD falls back to GET; explicit HEAD beats GET
        routes_h = routes + [R("HEAD", "/users/me", "user_me_head")]
        m4a = fn(routes, "HEAD", "/users/42")
        m4b = fn(routes_h, "HEAD", "/users/me")
        if m4a == MR("user_by_id", {"id": "42"}) and m4b == MR("user_me_head", {}):
            passed += 1
        else:
            details.append(f"t4_head:{m4a},{m4b}")
        # 5. Root path '/' and unmatched wildcard empty remainder
        m5a = fn(routes, "GET", "/")
        m5b = fn(routes, "GET", "/files/")
        if m5a == MR("root_get", {}) and m5b is None:
            passed += 1
        else:
            details.append(f"t5_root:{m5a},{m5b}")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T1_BREAKER_VERIFY = _make_verify_script(
    "container",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        sys.path.insert(0, "/workspace/repo")
        import config, breaker
        BC = config.BreakerConfig
        fn = breaker.simulate_breaker
        # 1. Success in CLOSED resets consecutive failure count
        r1 = fn([(1, False), (2, True), (3, False), (4, True)], BC(2, 10, 2))
        if r1 == ["ALLOW", "ALLOW", "ALLOW", "ALLOW"]:
            passed += 1
        else:
            details.append(f"t1_reset:{r1}")
        # 2. Opens after failure_threshold consecutive failures and rejects before timeout
        r2 = fn([(1, False), (2, False), (5, True), (11, True)], BC(2, 10, 2))
        if r2 == ["ALLOW", "ALLOW", "REJECT", "REJECT"]:
            passed += 1
        else:
            details.append(f"t2_open:{r2}")
        # 3. Exact recovery_timeout boundary (>=) transitions to HALF_OPEN -> PROBE
        r3 = fn([(1, False), (2, False), (12, True), (13, True), (14, True)], BC(2, 10, 2))
        if r3 == ["ALLOW", "ALLOW", "PROBE", "PROBE", "ALLOW"]:
            passed += 1
        else:
            details.append(f"t3_halfopen_close:{r3}")
        # 4. Failure during HALF_OPEN reopens immediately and resets opened_at=ts
        r4 = fn([(0, False), (1, False), (11, True), (12, False), (21, True), (22, True)], BC(2, 10, 2))
        if r4 == ["ALLOW", "ALLOW", "PROBE", "PROBE", "REJECT", "PROBE"]:
            passed += 1
        else:
            details.append(f"t4_halfopen_fail:{r4}")
        # 5. Empty events
        if fn([], BC(2, 5, 1)) == []:
            passed += 1
        else:
            details.append("t5_empty")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)
