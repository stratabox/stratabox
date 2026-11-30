//! Persistent in-container warm Python 3 worker bootstrap script and JSON-line protocol types.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tokio::io::BufReader;

/// Embedded bootstrap script for persistent warm Python 3 worker processes running inside
/// each isolated `FnCall` container slot (`/workspace` cwd).
pub(crate) const WARM_PYTHON_BOOTSTRAP: &str = r#"
import sys, os, io, json, math, collections, itertools, functools, heapq, bisect
import re, time, hashlib, base64, random, pathlib, traceback

req_in = os.fdopen(3, "r", encoding="utf-8", buffering=1)
resp_out = os.fdopen(4, "w", encoding="utf-8", buffering=1)
orig_cwd = "/workspace"
orig_path = list(sys.path)
orig_env = dict(os.environ)

class BoundedWriter(io.TextIOBase):
    def __init__(self, cap):
        self.cap = max(0, int(cap))
        self.chunks = []
        self.used = 0
        self.truncated = False
    def write(self, s):
        if not isinstance(s, str):
            s = str(s)
        b = s.encode("utf-8", errors="replace")
        rem = self.cap - self.used
        if rem > 0:
            if len(b) <= rem:
                self.chunks.append(s)
                self.used += len(b)
            else:
                self.chunks.append(b[:rem].decode("utf-8", errors="ignore"))
                self.used = self.cap
                self.truncated = True
        elif len(b) > 0:
            self.truncated = True
        return len(s)
    def flush(self):
        pass
    def getvalue(self):
        return "".join(self.chunks)

resp_out.write("READY\n")
resp_out.flush()

for raw_line in req_in:
    raw_line = raw_line.strip()
    if not raw_line:
        continue
    req = json.loads(raw_line)
    if req.get("op") == "shutdown":
        break
    work_dir = req["work_dir"]
    code = req["code"]
    stdin_data = req.get("stdin") or ""
    max_bytes = req.get("max_output_bytes", 16777216)
    cuda_devs = req.get("cuda_visible_devices", "")
    gpu_det = req.get("gpu_hardware_detected", "0")
    gpu_mode = req.get("gpu_allocation_mode", "none")
    extra_env = req.get("env") or {}

    out_buf = BoundedWriter(max_bytes)
    err_buf = BoundedWriter(max_bytes)
    old_in, old_out, old_err = sys.stdin, sys.stdout, sys.stderr
    old_argv = sys.argv
    exit_code = 0

    t0 = time.monotonic()
    try:
        os.environ.clear()
        os.environ.update(orig_env)
        for _ek, _ev in extra_env.items():
            if not (isinstance(_ek, str) and isinstance(_ev, str) and _ek and "\x00" not in _ek and "\x00" not in _ev and "=" not in _ek):
                continue
            _ku = _ek.upper()
            if _ku.startswith("STRATABOX_") or _ku.startswith("__STRATABOX_") or _ku in (
                "CUDA_VISIBLE_DEVICES",
                "NVIDIA_VISIBLE_DEVICES",
                "ROCR_VISIBLE_DEVICES",
                "HIP_VISIBLE_DEVICES",
                "LD_PRELOAD",
                "LD_AUDIT",
                "VM_IMAGE",
            ):
                continue
            os.environ[_ek] = _ev
        os.environ["CUDA_VISIBLE_DEVICES"] = cuda_devs
        os.environ["STRATABOX_GPU_HARDWARE_DETECTED"] = gpu_det
        os.environ["STRATABOX_GPU_ALLOCATION_MODE"] = gpu_mode
        os.chdir(work_dir)
        sys.path[:] = [work_dir] + orig_path
        sys.argv = [os.path.join(work_dir, "main.py")]
        sys.stdin = io.StringIO(stdin_data)
        sys.stdout = out_buf
        sys.stderr = err_buf
        ns = {"__name__": "__main__", "__file__": os.path.join(work_dir, "main.py")}
        compiled = compile(code, ns["__file__"], "exec")
        exec(compiled, ns, ns)
    except SystemExit as se:
        if se.code is None:
            exit_code = 0
        elif isinstance(se.code, int):
            exit_code = se.code
        else:
            err_buf.write(str(se.code) + "\n")
            exit_code = 1
    except BaseException:
        traceback.print_exc(file=err_buf)
        exit_code = 1
    finally:
        sys.stdin, sys.stdout, sys.stderr = old_in, old_out, old_err
        sys.argv = old_argv
        sys.path[:] = list(orig_path)
        os.environ.clear()
        os.environ.update(orig_env)
        try:
            os.chdir(orig_cwd)
        except OSError:
            pass

    dur_ms = int((time.monotonic() - t0) * 1000)
    reply = {
        "exit_code": int(exit_code),
        "stdout": out_buf.getvalue(),
        "stderr": err_buf.getvalue(),
        "truncated": bool(out_buf.truncated or err_buf.truncated),
        "run_duration_ms": dur_ms,
    }
    resp_out.write(json.dumps(reply) + "\n")
    resp_out.flush()
"#;

#[derive(Serialize)]
pub(crate) struct WarmPyReq<'a> {
    pub(crate) op: &'a str,
    pub(crate) work_dir: &'a str,
    pub(crate) code: &'a str,
    pub(crate) stdin: Option<&'a str>,
    pub(crate) max_output_bytes: usize,
    pub(crate) cuda_visible_devices: &'a str,
    pub(crate) gpu_hardware_detected: &'a str,
    pub(crate) gpu_allocation_mode: &'a str,
    pub(crate) env: &'a BTreeMap<String, String>,
}

#[derive(Deserialize)]
pub(crate) struct WarmPyResp {
    pub(crate) exit_code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) truncated: bool,
    pub(crate) run_duration_ms: u64,
}

pub(crate) struct WarmPythonProcess {
    pub(crate) in_ns_pgid: i32,
    pub(crate) req_writer: tokio::fs::File,
    pub(crate) resp_reader: BufReader<tokio::fs::File>,
}

pub(crate) fn locate_python3_binary() -> PathBuf {
    for cand in ["/usr/bin/python3", "/bin/python3", "/usr/local/bin/python3"] {
        let p = Path::new(cand);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    PathBuf::from("/usr/bin/python3")
}
