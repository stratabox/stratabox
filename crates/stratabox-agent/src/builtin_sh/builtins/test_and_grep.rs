//! `grep` and POSIX `test` / `[ ... ]` built-ins for `builtin_sh`.

use super::read_input_or_file;
use crate::builtin_sh::ShellEvalState;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub(in crate::builtin_sh) fn builtin_grep(
    st: &ShellEvalState,
    args: &[String],
    in_r: &mut dyn Read,
    out_w: &mut dyn Write,
    err_w: &mut dyn Write,
) -> i32 {
    let quiet = args.iter().any(|a| a.starts_with('-') && a.contains('q'));
    let invert = args.iter().any(|a| a.starts_with('-') && a.contains('v'));
    let non_flags: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let Some(pattern) = non_flags.first() else {
        return 2;
    };
    let content = match read_input_or_file(st, non_flags.get(1).copied(), in_r, err_w) {
        Ok(c) => c,
        Err(_) => return 2,
    };
    let mut matched = false;
    for line in content.lines() {
        let hit = line.contains(pattern.as_str()) ^ invert;
        if hit {
            matched = true;
            if quiet {
                return 0;
            }
            let _ = writeln!(out_w, "{line}");
        }
    }
    if matched { 0 } else { 1 }
}

pub(in crate::builtin_sh) fn builtin_test(
    st: &ShellEvalState,
    cmd: &str,
    raw_args: &[String],
) -> i32 {
    let mut args = raw_args;
    if cmd == "[" {
        let Some((last, head)) = args.split_last() else {
            return 2;
        };
        if last != "]" {
            return 2;
        }
        args = head;
    }
    if eval_test_expr(st, args) { 0 } else { 1 }
}

fn eval_test_expr(st: &ShellEvalState, args: &[String]) -> bool {
    if args.is_empty() {
        return false;
    }
    if args[0] == "!" {
        return !eval_test_expr(st, &args[1..]);
    }
    if args.len() == 1 {
        return !args[0].is_empty();
    }
    if args.len() == 2 {
        let op = args[0].as_str();
        let val = &args[1];
        let p = st.resolve_path(val);
        return match op {
            "-z" => val.is_empty(),
            "-n" => !val.is_empty(),
            "-e" => fs::symlink_metadata(&p).is_ok(),
            "-f" => fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false),
            "-d" => fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false),
            "-L" | "-h" => fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false),
            "-s" => fs::metadata(&p).map(|m| m.len() > 0).unwrap_or(false),
            "-r" => check_access(&p, libc::R_OK),
            "-w" => check_access(&p, libc::W_OK),
            "-x" => check_access(&p, libc::X_OK),
            _ => false,
        };
    }
    if args.len() == 3 {
        let lhs = &args[0];
        let op = args[1].as_str();
        let rhs = &args[2];
        return match op {
            "=" | "==" => lhs == rhs,
            "!=" => lhs != rhs,
            "-eq" => lhs.parse::<i64>().ok() == rhs.parse::<i64>().ok(),
            "-ne" => lhs.parse::<i64>().ok() != rhs.parse::<i64>().ok(),
            "-lt" => cmp_i64(lhs, rhs, |a, b| a < b),
            "-le" => cmp_i64(lhs, rhs, |a, b| a <= b),
            "-gt" => cmp_i64(lhs, rhs, |a, b| a > b),
            "-ge" => cmp_i64(lhs, rhs, |a, b| a >= b),
            _ => false,
        };
    }
    false
}

fn check_access(p: &Path, mode: libc::c_int) -> bool {
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c.as_ptr(), mode) == 0 }
}

fn cmp_i64<F: FnOnce(i64, i64) -> bool>(a: &str, b: &str, f: F) -> bool {
    match (a.parse::<i64>(), b.parse::<i64>()) {
        (Ok(x), Ok(y)) => f(x, y),
        _ => false,
    }
}
