//! Built-in POSIX file/text/test commands for `builtin_sh` (`FROM scratch` zero-dependency fallback).

mod test_and_grep;

pub(super) use test_and_grep::{builtin_grep, builtin_test};

use super::ShellEvalState;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub(super) fn builtin_printf(args: &[String], out_w: &mut dyn Write) -> i32 {
    let Some(fmt) = args.first() else {
        return 0;
    };
    let rest = &args[1..];
    let mut arg_idx = 0usize;

    loop {
        let start_arg = arg_idx;
        let bytes = fmt.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b'n' => {
                        let _ = out_w.write_all(b"\n");
                        i += 2;
                    }
                    b'r' => {
                        let _ = out_w.write_all(b"\r");
                        i += 2;
                    }
                    b't' => {
                        let _ = out_w.write_all(b"\t");
                        i += 2;
                    }
                    b'0' => {
                        let _ = out_w.write_all(b"\0");
                        i += 2;
                    }
                    b'\\' => {
                        let _ = out_w.write_all(b"\\");
                        i += 2;
                    }
                    other => {
                        let _ = out_w.write_all(&[other]);
                        i += 2;
                    }
                }
            } else if bytes[i] == b'%' && i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b'%' => {
                        let _ = out_w.write_all(b"%");
                        i += 2;
                    }
                    b's' | b'd' | b'b' => {
                        let val = rest.get(arg_idx).map(String::as_str).unwrap_or("");
                        arg_idx += 1;
                        let _ = out_w.write_all(val.as_bytes());
                        i += 2;
                    }
                    _ => {
                        let _ = out_w.write_all(&[bytes[i]]);
                        i += 1;
                    }
                }
            } else {
                let ch = fmt[i..].chars().next().unwrap();
                let mut b = [0u8; 4];
                let _ = out_w.write_all(ch.encode_utf8(&mut b).as_bytes());
                i += ch.len_utf8();
            }
        }
        if arg_idx == start_arg || arg_idx >= rest.len() {
            break;
        }
    }
    0
}

pub(super) fn builtin_cat(
    st: &ShellEvalState,
    args: &[String],
    in_r: &mut dyn Read,
    out_w: &mut dyn Write,
    err_w: &mut dyn Write,
) -> i32 {
    let files: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if files.is_empty() {
        let mut buf = Vec::new();
        if in_r.read_to_end(&mut buf).is_ok() {
            let _ = out_w.write_all(&buf);
        }
        return 0;
    }
    let mut rc = 0;
    for f in files {
        let p = st.resolve_path(f);
        match fs::read(&p) {
            Ok(bytes) => {
                let _ = out_w.write_all(&bytes);
            }
            Err(e) => {
                let _ = writeln!(err_w, "cat: {f}: {e}");
                rc = 1;
            }
        }
    }
    rc
}

pub(super) fn builtin_ls(
    st: &ShellEvalState,
    args: &[String],
    out_w: &mut dyn Write,
    err_w: &mut dyn Write,
) -> i32 {
    let show_all = args.iter().any(|a| a.starts_with('-') && a.contains('a'));
    let targets: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let list_paths = if targets.is_empty() {
        vec!["."]
    } else {
        targets
    };
    let mut rc = 0;
    for t in list_paths {
        let p = st.resolve_path(t);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_dir() => match fs::read_dir(&p) {
                Ok(rd) => {
                    let mut names: Vec<String> = rd
                        .flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .filter(|n| show_all || !n.starts_with('.'))
                        .collect();
                    names.sort();
                    for n in names {
                        let _ = writeln!(out_w, "{n}");
                    }
                }
                Err(e) => {
                    let _ = writeln!(err_w, "ls: {t}: {e}");
                    rc = 1;
                }
            },
            Ok(_) => {
                let _ = writeln!(out_w, "{t}");
            }
            Err(e) => {
                let _ = writeln!(err_w, "ls: {t}: {e}");
                rc = 1;
            }
        }
    }
    rc
}

pub(super) fn builtin_mkdir(st: &ShellEvalState, args: &[String], err_w: &mut dyn Write) -> i32 {
    let parents = args.iter().any(|a| a.starts_with('-') && a.contains('p'));
    let mut rc = 0;
    for a in args.iter().filter(|a| !a.starts_with('-')) {
        let p = st.resolve_path(a);
        let res = if parents {
            fs::create_dir_all(&p)
        } else {
            fs::create_dir(&p)
        };
        if let Err(e) = res {
            let _ = writeln!(err_w, "mkdir: {a}: {e}");
            rc = 1;
        }
    }
    rc
}

pub(super) fn builtin_rm(st: &ShellEvalState, args: &[String], err_w: &mut dyn Write) -> i32 {
    let mut force = false;
    let mut recursive = false;
    for a in args.iter().filter(|a| a.starts_with('-')) {
        if a.contains('f') {
            force = true;
        }
        if a.contains('r') || a.contains('R') {
            recursive = true;
        }
    }
    let mut rc = 0;
    for a in args.iter().filter(|a| !a.starts_with('-')) {
        let p = st.resolve_path(a);
        match fs::symlink_metadata(&p) {
            Ok(m) => {
                let res = if m.file_type().is_dir() {
                    if recursive {
                        fs::remove_dir_all(&p)
                    } else {
                        fs::remove_dir(&p)
                    }
                } else {
                    fs::remove_file(&p)
                };
                if let Err(e) = res {
                    if !force {
                        let _ = writeln!(err_w, "rm: {a}: {e}");
                        rc = 1;
                    }
                }
            }
            Err(e) => {
                if !force {
                    let _ = writeln!(err_w, "rm: {a}: {e}");
                    rc = 1;
                }
            }
        }
    }
    rc
}

pub(super) fn builtin_cp(st: &ShellEvalState, args: &[String], err_w: &mut dyn Write) -> i32 {
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if paths.len() < 2 {
        let _ = writeln!(err_w, "cp: missing operand");
        return 1;
    }
    let src = st.resolve_path(paths[0]);
    let mut dst = st.resolve_path(paths[1]);
    if dst.is_dir() {
        if let Some(name) = src.file_name() {
            dst = dst.join(name);
        }
    }
    match fs::copy(&src, &dst) {
        Ok(_) => 0,
        Err(e) => {
            let _ = writeln!(err_w, "cp: {}: {e}", paths[0]);
            1
        }
    }
}

pub(super) fn builtin_mv(st: &ShellEvalState, args: &[String], err_w: &mut dyn Write) -> i32 {
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if paths.len() < 2 {
        let _ = writeln!(err_w, "mv: missing operand");
        return 1;
    }
    let src = st.resolve_path(paths[0]);
    let mut dst = st.resolve_path(paths[1]);
    if dst.is_dir() {
        if let Some(name) = src.file_name() {
            dst = dst.join(name);
        }
    }
    match fs::rename(&src, &dst) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err_w, "mv: {}: {e}", paths[0]);
            1
        }
    }
}

pub(super) fn builtin_ln(st: &ShellEvalState, args: &[String], err_w: &mut dyn Write) -> i32 {
    let sym = args.iter().any(|a| a.starts_with('-') && a.contains('s'));
    let force = args.iter().any(|a| a.starts_with('-') && a.contains('f'));
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if paths.len() < 2 {
        let _ = writeln!(err_w, "ln: missing operand");
        return 1;
    }
    let dst = st.resolve_path(paths[1]);
    if force {
        let _ = fs::remove_file(&dst);
    }
    let res = if sym {
        std::os::unix::fs::symlink(paths[0], &dst)
    } else {
        fs::hard_link(st.resolve_path(paths[0]), &dst)
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err_w, "ln: {e}");
            1
        }
    }
}

pub(super) fn builtin_touch(st: &ShellEvalState, args: &[String], err_w: &mut dyn Write) -> i32 {
    let mut rc = 0;
    for a in args.iter().filter(|a| !a.starts_with('-')) {
        let p = st.resolve_path(a);
        if OpenOptions::new().create(true).append(true).open(&p).is_err() {
            let _ = writeln!(err_w, "touch: cannot touch '{a}'");
            rc = 1;
        }
    }
    rc
}

pub(super) fn builtin_chmod(st: &ShellEvalState, args: &[String], err_w: &mut dyn Write) -> i32 {
    if args.len() < 2 {
        let _ = writeln!(err_w, "chmod: missing operand");
        return 1;
    }
    let mode_str = &args[0];
    let mode = if mode_str.contains("+x") {
        None
    } else {
        u32::from_str_radix(mode_str.trim_start_matches('0'), 8)
            .ok()
            .or_else(|| u32::from_str_radix(mode_str, 8).ok())
    };
    let mut rc = 0;
    for f in &args[1..] {
        let p = st.resolve_path(f);
        let new_mode = match mode {
            Some(m) => m,
            None => fs::metadata(&p).map(|m| m.mode() | 0o111).unwrap_or(0o755),
        };
        if let Err(e) = fs::set_permissions(&p, fs::Permissions::from_mode(new_mode & 0o7777)) {
            let _ = writeln!(err_w, "chmod: {f}: {e}");
            rc = 1;
        }
    }
    rc
}

fn read_input_or_file(
    st: &ShellEvalState,
    file_arg: Option<&String>,
    in_r: &mut dyn Read,
    err_w: &mut dyn Write,
) -> Result<String, i32> {
    if let Some(f) = file_arg {
        let p = st.resolve_path(f);
        match fs::read(&p) {
            Ok(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
            Err(e) => {
                let _ = writeln!(err_w, "{f}: {e}");
                Err(1)
            }
        }
    } else {
        let mut b = Vec::new();
        let _ = in_r.read_to_end(&mut b);
        Ok(String::from_utf8_lossy(&b).into_owned())
    }
}

pub(super) fn builtin_head(
    st: &ShellEvalState,
    args: &[String],
    in_r: &mut dyn Read,
    out_w: &mut dyn Write,
    err_w: &mut dyn Write,
) -> i32 {
    let mut n = 10usize;
    let mut file_arg = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" && i + 1 < args.len() {
            n = args[i + 1].parse().unwrap_or(10);
            i += 2;
        } else if let Some(num) = args[i].strip_prefix('-') {
            if let Ok(parsed) = num.parse::<usize>() {
                n = parsed;
            }
            i += 1;
        } else {
            file_arg = Some(&args[i]);
            i += 1;
        }
    }
    let content = match read_input_or_file(st, file_arg, in_r, err_w) {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    for line in content.lines().take(n) {
        let _ = writeln!(out_w, "{line}");
    }
    0
}

pub(super) fn builtin_tail(
    st: &ShellEvalState,
    args: &[String],
    in_r: &mut dyn Read,
    out_w: &mut dyn Write,
    err_w: &mut dyn Write,
) -> i32 {
    let mut n = 10usize;
    let mut file_arg = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" && i + 1 < args.len() {
            n = args[i + 1].parse().unwrap_or(10);
            i += 2;
        } else if let Some(num) = args[i].strip_prefix('-') {
            if let Ok(parsed) = num.parse::<usize>() {
                n = parsed;
            }
            i += 1;
        } else {
            file_arg = Some(&args[i]);
            i += 1;
        }
    }
    let content = match read_input_or_file(st, file_arg, in_r, err_w) {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    let lines: Vec<&str> = content.lines().collect();
    let skip = lines.len().saturating_sub(n);
    for line in &lines[skip..] {
        let _ = writeln!(out_w, "{line}");
    }
    0
}

pub(super) fn builtin_wc(
    st: &ShellEvalState,
    args: &[String],
    in_r: &mut dyn Read,
    out_w: &mut dyn Write,
    err_w: &mut dyn Write,
) -> i32 {
    let lines_only = args.iter().any(|a| a == "-l");
    let bytes_only = args.iter().any(|a| a == "-c");
    let file_arg = args.iter().find(|a| !a.starts_with('-'));
    let content = match read_input_or_file(st, file_arg, in_r, err_w) {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    if lines_only {
        let _ = writeln!(out_w, "{}", content.lines().count());
    } else if bytes_only {
        let _ = writeln!(out_w, "{}", content.len());
    } else {
        let _ = writeln!(
            out_w,
            "{} {} {}",
            content.lines().count(),
            content.split_whitespace().count(),
            content.len()
        );
    }
    0
}
