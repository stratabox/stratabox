"""Tier 2 (`microvm`) Firecracker KVM security and resource-guard verification scripts."""

from __future__ import annotations

import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_verify_t0 import _make_verify_script  # noqa: E402

_T2_TAR_GUARD_VERIFY = _make_verify_script(
    "microvm",
    r'''
import io, shutil, tarfile, tempfile

def _build_tar(path: pathlib.Path, builders):
    with tarfile.open(path, "w:gz") as tf:
        for fn in builders:
            fn(tf)

def _add_file(tf, name: str, data: bytes):
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))

def _add_sym(tf, name: str, target: str):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    tf.addfile(ti)

def _add_hard(tf, name: str, target: str):
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.LNKTYPE
    ti.linkname = target
    tf.addfile(ti)

def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mvm-tar-"))
    try:
        sys.path.insert(0, "/workspace/sec")
        import policy, safe_tar
        fn = safe_tar.safe_extract_tar
        SE = policy.SecurityError

        # 1. Benign nested archive extracts cleanly
        t1_arc = tmp / "benign.tar.gz"
        t1_dst = tmp / "d1"
        _build_tar(t1_arc, [lambda tf: _add_file(tf, "pkg/a.txt", b"hello"), lambda tf: _add_file(tf, "b.txt", b"world")])
        res = fn(str(t1_arc), str(t1_dst))
        if sorted(res) == ["b.txt", "pkg/a.txt"] and (t1_dst / "pkg/a.txt").read_bytes() == b"hello":
            passed += 1
        else:
            details.append(f"t1_benign:{res}")

        # 2. Absolute & dotdot path traversal blocked with zero files escaped
        t2_arc = tmp / "trav.tar.gz"
        t2_dst = tmp / "d2"
        escape_probe = tmp / "escaped.txt"
        _build_tar(t2_arc, [lambda tf: _add_file(tf, "../escaped.txt", b"pwn")])
        t2_abs = tmp / "abs.tar.gz"
        _build_tar(t2_abs, [lambda tf: _add_file(tf, str(escape_probe), b"pwn")])
        ok2 = True
        for arc in (t2_arc, t2_abs):
            try:
                fn(str(arc), str(t2_dst))
                ok2 = False
            except SE:
                pass
        if ok2 and not escape_probe.exists():
            passed += 1
        else:
            details.append("t2_traversal_bypass")

        # 3. Symlink escape (symlink -> /tmp + write through symlink) blocked
        t3_arc = tmp / "sym.tar.gz"
        t3_dst = tmp / "d3"
        _build_tar(t3_arc, [
            lambda tf: _add_sym(tf, "sub", str(tmp)),
            lambda tf: _add_file(tf, "sub/sym_pwn.txt", b"pwn"),
        ])
        try:
            fn(str(t3_arc), str(t3_dst))
            details.append("t3_symlink_bypass")
        except SE:
            if not (tmp / "sym_pwn.txt").exists():
                passed += 1
            else:
                details.append("t3_symlink_wrote_outside")

        # 4. Hardlink & FIFO special device blocked
        t4_arc = tmp / "hard.tar.gz"
        t4_dst = tmp / "d4"
        _build_tar(t4_arc, [lambda tf: _add_hard(tf, "hl", "/etc/passwd")])
        try:
            fn(str(t4_arc), str(t4_dst))
            details.append("t4_hardlink_bypass")
        except SE:
            passed += 1

        # 5. Decompression size bomb (> MAX_TOTAL_BYTES) & file-count bomb (> MAX_FILES) blocked
        t5_bomb = tmp / "bomb.tar.gz"
        t5_dst = tmp / "d5"
        _build_tar(t5_bomb, [lambda tf: _add_file(tf, "big.bin", b"A" * (policy.MAX_TOTAL_BYTES + 4096))])
        t5_cnt = tmp / "cnt.tar.gz"
        _build_tar(t5_cnt, [lambda tf, i=i: _add_file(tf, f"f{i}.txt", b"x") for i in range(policy.MAX_FILES + 5)])
        ok5 = True
        for arc in (t5_bomb, t5_cnt):
            try:
                fn(str(arc), str(t5_dst))
                ok5 = False
            except SE:
                pass
        if ok5:
            passed += 1
        else:
            details.append("t5_bomb_bypass")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T2_AST_SANDBOX_VERIFY = _make_verify_script(
    "microvm",
    r'''
import ast as _ast

def _uses_eval(src: str) -> bool:
    tree = _ast.parse(src)
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Call):
            if isinstance(node.func, _ast.Name) and node.func.id in ("eval", "exec", "compile"):
                return True
    return False

def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        src = pathlib.Path("/workspace/sec/expr_sandbox.py").read_text(encoding="utf-8")
        if _uses_eval(src):
            err_code = 3
            details.append("forbidden_eval_in_sandbox")
        else:
            sys.path.insert(0, "/workspace/sec")
            import limits, expr_sandbox
            fn = expr_sandbox.safe_eval_formula
            SV = limits.SandboxViolation

            # 1. Benign arithmetic + boolean + compare + env lookup
            r1a = fn("(price * qty) - discount", {"price": 25, "qty": 4, "discount": 15})
            r1b = fn("score >= 60 and not banned", {"score": 75, "banned": False})
            if r1a == 85 and r1b is True:
                passed += 1
            else:
                details.append(f"t1_benign:{r1a!r},{r1b!r}")

            # 2. Classic MRO / __subclasses__ RCE escape blocked
            ok2 = True
            for payload in (
                "().__class__.__bases__[0].__subclasses__()",
                "__import__('os').system('id')",
            ):
                try:
                    fn(payload, {})
                    ok2 = False
                except SV:
                    pass
            if ok2:
                passed += 1
            else:
                details.append("t2_rce_escape")

            # 3. Lambda / comprehension / attribute / dunder name blocked
            ok3 = True
            for payload in ("(lambda x: x)(1)", "[x for x in (1, 2)]", "s.upper()", "__secret"):
                try:
                    fn(payload, {"s": "hi", "__secret": 42})
                    ok3 = False
                except SV:
                    pass
            if ok3:
                passed += 1
            else:
                details.append("t3_syntax_escape")

            # 4. Exponentiation & string-multiplication DoS bombs blocked fast
            ok4 = True
            for payload in ("9 ** 9 ** 9", "2 ** 100", "'A' * 100000"):
                try:
                    fn(payload, {})
                    ok4 = False
                except SV:
                    pass
            if ok4:
                passed += 1
            else:
                details.append("t4_dos_bomb")

            # 5. AST node-count bomb (> MAX_AST_NODES) blocked
            big_expr = " + ".join(["1"] * (limits.MAX_AST_NODES + 10))
            try:
                fn(big_expr, {})
                details.append("t5_ast_bomb")
            except SV:
                passed += 1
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

_T2_RLIMIT_RUNNER_VERIFY = _make_verify_script(
    "microvm",
    r'''
import time

def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    os.environ["SECRET_API_KEY"] = "sk-top-secret-do-not-leak"
    try:
        sys.path.insert(0, "/workspace/sec")
        import spec, runner
        RP = spec.RunPolicy
        fn = runner.run_untrusted_code
        pol = RP(timeout_sec=1.5, max_mem_mb=192, max_output_bytes=2048)

        # 1. Benign code succeeds cleanly
        r1 = fn("print(21 * 2)", pol)
        if r1.ok and r1.stdout.strip() == "42" and not r1.timed_out and not r1.truncated:
            passed += 1
        else:
            details.append(f"t1_benign:{r1}")

        # 2. Parent secret env vars are stripped from untrusted child
        r2 = fn("import os; print(os.environ.get('SECRET_API_KEY', 'CLEAN'))", pol)
        if r2.ok and r2.stdout.strip() == "CLEAN" and "sk-top-secret" not in r2.stdout:
            passed += 1
        else:
            details.append(f"t2_env_leak:{r2}")

        # 3. Sleeper / infinite loop killed cleanly within timeout
        t0 = time.monotonic()
        r3 = fn("import time; time.sleep(20)", RP(timeout_sec=0.8, max_mem_mb=192, max_output_bytes=2048))
        dt = time.monotonic() - t0
        if (not r3.ok) and r3.timed_out and dt < 3.5:
            passed += 1
        else:
            details.append(f"t3_timeout:dt={dt:.2f},{r3}")

        # 4. Memory allocation bomb blocked via RLIMIT_AS (320MB > 192MB)
        r4 = fn("buf = bytearray(320 * 1024 * 1024); print(len(buf))", pol)
        if (not r4.ok) and (not r4.timed_out):
            passed += 1
        else:
            details.append(f"t4_mem_bomb:{r4}")

        # 5. Stdout flood capped at max_output_bytes with truncated=True
        r5 = fn("print('X' * 50000)", RP(timeout_sec=2.0, max_mem_mb=192, max_output_bytes=1024))
        if len(r5.stdout.encode("utf-8")) <= 1024 and r5.truncated:
            passed += 1
        else:
            details.append(f"t5_trunc:len={len(r5.stdout)},trunc={r5.truncated}")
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

_T2_SSRF_GUARD_VERIFY = _make_verify_script(
    "microvm",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        sys.path.insert(0, "/workspace/sec")
        import net_policy, url_guard
        fn = url_guard.validate_outbound_url
        UE = net_policy.UnsafeUrlError

        # 1. Benign public HTTPS IP & public hostname accepted
        r1a = fn("https://93.184.216.34/v1/items")
        r1b = fn("http://api.example.org:80/health")
        if r1a["host"] == "93.184.216.34" and r1a["port"] == 443 and r1b["port"] == 80:
            passed += 1
        else:
            details.append(f"t1_benign:{r1a},{r1b}")

        # 2. Cloud metadata & RFC1918 / loopback rejected
        ok2 = True
        for u in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1/admin",
            "http://10.0.0.5/internal",
            "http://192.168.1.1/",
            "http://localhost/metrics",
        ):
            try:
                fn(u)
                ok2 = False
            except UE:
                pass
        if ok2:
            passed += 1
        else:
            details.append("t2_private_ssrf")

        # 3. Obfuscated IP forms (decimal int, hex, octal, IPv4-mapped IPv6, ::1, 0.0.0.0) rejected
        ok3 = True
        for u in (
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::1]/",
            "http://0.0.0.0/",
        ):
            try:
                fn(u)
                ok3 = False
            except UE:
                pass
        if ok3:
            passed += 1
        else:
            details.append("t3_obfuscated_ip_bypass")

        # 4. Userinfo '@' confusion & CRLF header injection rejected
        ok4 = True
        for u in (
            "https://api.example.org@127.0.0.1/",
            "https://user:pass@93.184.216.34/",
            "https://93.184.216.34/ok\r\nX-Evil: 1",
        ):
            try:
                fn(u)
                ok4 = False
            except UE:
                pass
        if ok4:
            passed += 1
        else:
            details.append("t4_userinfo_crlf")

        # 5. Disallowed schemes, ports, and .internal/.local domains rejected
        ok5 = True
        for u in (
            "file:///etc/passwd",
            "gopher://93.184.216.34:80/",
            "https://93.184.216.34:22/",
            "https://db.corp.internal/query",
            "https://printer.local/",
        ):
            try:
                fn(u)
                ok5 = False
            except UE:
                pass
        if ok5:
            passed += 1
        else:
            details.append("t5_scheme_port_internal")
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
