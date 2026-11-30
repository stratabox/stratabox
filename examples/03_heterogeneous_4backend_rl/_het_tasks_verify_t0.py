"""Shared verifier harness prelude and Tier 0 (`fncall`) verification scripts."""

from __future__ import annotations

import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_models import BackendName  # noqa: E402

_VERIFY_HARNESS_PRELUDE = r'''import argparse, importlib.util, json, os, pathlib, socket, subprocess, sys

def _check_isolation(expected_backend: str) -> tuple[bool, str]:
    if os.environ.get("STRATABOX_LOCAL_SELFTEST") == "1":
        return True, "local_selftest_bypass"
    if expected_backend not in ("microvm", "fullvm"):
        return True, f"{expected_backend}_ok"
    try:
        cpuinfo = pathlib.Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore")
    except Exception as e:
        return False, f"cpuinfo_err:{e}"
    try:
        cmdline = pathlib.Path("/proc/cmdline").read_text(encoding="utf-8", errors="ignore")
    except Exception as e:
        return False, f"cmdline_err:{e}"
    if "hypervisor" not in cpuinfo:
        return False, "missing_kvm_hypervisor_flag"
    if "stratabox.layers=" not in cmdline:
        return False, "missing_stratabox_guest_cmdline"
    if expected_backend == "microvm":
        if "pci=off" not in cmdline:
            return False, "not_firecracker_microvm"
        # Verify strict no-network egress denial inside Firecracker MicroVM
        try:
            s = socket.create_connection(("1.1.1.1", 443), timeout=0.25)
            s.close()
            return False, "egress_not_blocked"
        except OSError:
            pass
        return True, "firecracker_kvm_no_network_ok"
    if expected_backend == "fullvm":
        if "stratabox.fullvm=1" not in cmdline:
            return False, "missing_stratabox_fullvm_flag"
        return True, "qemu_fullvm_kernel_ok"
    return True, "ok"

def _emit_result(
    *,
    passed: int,
    total: int,
    err_code: int,
    isolation_ok: bool,
    isolation_note: str,
    details: list[str],
    marker: str | None,
    harbor_dir: str | None,
) -> None:
    raw_ratio = round(passed / total, 4) if total > 0 else 0.0
    effective_ratio = raw_ratio if isolation_ok else round(raw_ratio * 0.5, 4)
    all_ok = 1 if (err_code == 0 and passed == total and total > 0 and isolation_ok) else 0
    payload = {
        "reward": effective_ratio,
        "raw_pass_ratio": raw_ratio,
        "passed": passed,
        "total": total,
        "all_passed": all_ok,
        "isolation_ok": 1 if isolation_ok else 0,
        "isolation_note": isolation_note,
        "err_code": err_code,
        "details": details[:12],
    }
    if harbor_dir:
        hdir = pathlib.Path(harbor_dir)
        hdir.mkdir(parents=True, exist_ok=True)
        (hdir / "reward.txt").write_text(f"{effective_ratio:.4f}\n", encoding="utf-8")
        # Harbor `Verifier.verify()` parses `reward.json` as strict `dict[str, float | int]`.
        numeric_rewards = {
            "reward": effective_ratio,
            "raw_pass_ratio": raw_ratio,
            "passed": int(passed),
            "total": int(total),
            "all_passed": int(all_ok),
            "isolation_ok": 1 if isolation_ok else 0,
            "err_code": int(err_code),
        }
        (hdir / "reward.json").write_text(
            json.dumps(numeric_rewards, ensure_ascii=False), encoding="utf-8"
        )
        (hdir / "verifier_meta.json").write_text(
            json.dumps(payload, ensure_ascii=False), encoding="utf-8"
        )
    if marker:
        print(marker + json.dumps(payload, ensure_ascii=False), flush=True)
    else:
        print("SB_4TIER_VERIFY " + json.dumps(payload, ensure_ascii=False), flush=True)

def _parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--marker", default=os.environ.get("STRATABOX_VERIFY_MARKER", ""))
    ap.add_argument("--write-harbor-dir", default=os.environ.get("STRATABOX_HARBOR_LOG_DIR", ""))
    return ap.parse_args()
'''


def _make_verify_script(backend: BackendName, body_code: str) -> str:
    return (
        _VERIFY_HARNESS_PRELUDE
        + f"\nEXPECTED_BACKEND = {backend!r}\n\n"
        + body_code.strip()
        + "\n\nif __name__ == '__main__':\n    main()\n"
    )


_T0_WEIGHTED_SCHEDULE_VERIFY = _make_verify_script(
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
        fn = getattr(mod, "max_non_overlapping_weight", None)
        if not callable(fn):
            err_code = 1
            details.append("missing_func")
        else:
            big = [[i * 2, i * 2 + 1, (i % 7) + 1] for i in range(1200)]
            big_exp = sum((i % 7) + 1 for i in range(1200))
            cases = [
                ("inclusive_touch_conflict", [[[1, 3, 5], [3, 5, 6]]], 6),
                ("strictly_disjoint", [[[1, 2, 5], [3, 5, 6]]], 11),
                ("negative_and_zero_weights", [[[1, 2, -5], [2, 4, 0], [1, 5, 3], [6, 8, -2]]], 3),
                ("unsorted_branching", [[[5, 8, 10], [1, 4, 6], [2, 6, 11], [7, 9, 4], [1, 3, 5]]], 16),
                ("scale_1200_jobs", [big], big_exp),
            ]
            for name, cargs, exp in cases:
                try:
                    got = fn(*cargs)
                    if type(got) is int and got == exp:
                        passed += 1
                    else:
                        details.append(f"{name}:got={got!r},exp={exp!r}")
                except Exception as e:
                    details.append(f"{name}:exc={type(e).__name__}")
    except Exception as e:
        err_code = 2
        details.append(f"load:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T0_CRON_NEXT_VERIFY = _make_verify_script(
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
        fn = getattr(mod, "next_trigger_minutes", None)
        if not callable(fn):
            err_code = 1
            details.append("missing_func")
        else:
            cases = [
                ("step_range_normal", ["*/15 9-17", 540], 15),
                ("strict_after_exact_wrap", ["0 0", 0], 1440),
                ("wrap_past_midnight", ["30 6", 1400], 430),
                ("range_step_comma_wrap", ["5-10/2,55 8,23", 1436], 489),
                ("invalid_exprs", ["60 12", 10], -1),
            ]
            for name, cargs, exp in cases:
                try:
                    got = fn(*cargs)
                    if name == "invalid_exprs":
                        got2 = fn("*/0 *", 10)
                        got3 = fn("10-5 8", 10)
                        if got == -1 and got2 == -1 and got3 == -1:
                            passed += 1
                        else:
                            details.append(f"{name}:got={(got, got2, got3)!r}")
                    elif type(got) is int and got == exp:
                        passed += 1
                    else:
                        details.append(f"{name}:got={got!r},exp={exp!r}")
                except Exception as e:
                    details.append(f"{name}:exc={type(e).__name__}")
    except Exception as e:
        err_code = 2
        details.append(f"load:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T0_EXPR_EVAL_VERIFY = _make_verify_script(
    "fncall",
    r'''
import ast as _ast

def _uses_forbidden_eval(src: str) -> bool:
    tree = _ast.parse(src)
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Call):
            if isinstance(node.func, _ast.Name) and node.func.id in ("eval", "exec", "compile"):
                return True
            if isinstance(node.func, _ast.Attribute) and node.func.attr in ("eval", "exec", "compile"):
                return True
    return False

def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        src = pathlib.Path("/workspace/solution.py").read_text(encoding="utf-8")
        if _uses_forbidden_eval(src):
            err_code = 3
            details.append("forbidden_eval_call")
        else:
            spec = importlib.util.spec_from_file_location("sol", "/workspace/solution.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fn = getattr(mod, "eval_int_expr", None)
            if not callable(fn):
                err_code = 1
                details.append("missing_func")
            else:
                cases = [
                    ("precedence", ["2 + 3 * 4 - 6 / 2"], 11),
                    ("neg_div_trunc_zero_a", ["-7 / 2"], -3),
                    ("neg_div_trunc_zero_b", ["7 / -2 + -9 / -4"], -1),
                    ("nested_unary_parens", ["-(3 - 8) * -2 + --4"], -6),
                    ("deep_nested_ws", ["  100 / ( -3 * (2 + 1) ) + ((10 - 3 * 4) * (5 + -8)) / 2 "], -8),
                ]
                for name, cargs, exp in cases:
                    try:
                        got = fn(*cargs)
                        if type(got) is int and got == exp:
                            passed += 1
                        else:
                            details.append(f"{name}:got={got!r},exp={exp!r}")
                    except Exception as e:
                        details.append(f"{name}:exc={type(e).__name__}")
    except Exception as e:
        err_code = 2
        details.append(f"load:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T0_SEMVER_VERIFY = _make_verify_script(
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
        fn = getattr(mod, "sort_semver", None)
        if not callable(fn):
            err_code = 1
            details.append("missing_func")
        else:
            cases = [
                ("core_numeric", [["1.10.0", "1.2.0", "1.2.10", "1.2.2"]], ["1.2.0", "1.2.2", "1.2.10", "1.10.0"]),
                ("prerelease_before_release", [["1.0.0", "1.0.0-alpha", "1.0.0-rc.1"]], ["1.0.0-alpha", "1.0.0-rc.1", "1.0.0"]),
                (
                    "prerelease_num_vs_lex",
                    [["1.0.0-alpha.beta", "1.0.0-alpha.10", "1.0.0-alpha.2", "1.0.0-alpha.1", "1.0.0-alpha", "1.0.0-1"]],
                    ["1.0.0-1", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-alpha.beta"],
                ),
                (
                    "build_meta_stable_tie",
                    [["1.0.0+b2", "1.0.0+b1", "1.0.0-rc.1+z", "1.0.0-rc.1+a"]],
                    ["1.0.0-rc.1+z", "1.0.0-rc.1+a", "1.0.0+b2", "1.0.0+b1"],
                ),
                ("empty_and_single", [[]], []),
            ]
            for name, cargs, exp in cases:
                try:
                    got = fn(*cargs)
                    if type(got) is list and got == exp:
                        passed += 1
                    else:
                        details.append(f"{name}:got={got!r},exp={exp!r}")
                except Exception as e:
                    details.append(f"{name}:exc={type(e).__name__}")
    except Exception as e:
        err_code = 2
        details.append(f"load:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)
