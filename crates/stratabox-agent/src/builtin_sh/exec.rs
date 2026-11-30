//! Command dispatch (stateful shell builtins, POSIX utilities, and external binary execution).

use super::builtins::{
    builtin_cat, builtin_chmod, builtin_cp, builtin_grep, builtin_head, builtin_ln, builtin_ls,
    builtin_mkdir, builtin_mv, builtin_printf, builtin_rm, builtin_tail, builtin_test,
    builtin_touch, builtin_wc,
};
use super::ShellEvalState;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

impl ShellEvalState {
    pub(super) fn dispatch_command(
        &mut self,
        argv: &[String],
        in_r: &mut dyn Read,
        out_w: &mut dyn Write,
        err_w: &mut dyn Write,
    ) -> i32 {
        let cmd = argv[0].as_str();
        let args = &argv[1..];

        if let Some(body) = self.functions.get(cmd).cloned() {
            let prev_pos = std::mem::replace(&mut self.positional, args.to_vec());
            let rc = self.eval_for_capture(&body, out_w);
            self.positional = prev_pos;
            return rc;
        }

        match cmd {
            ":" | "true" => 0,
            "false" => 1,
            "exit" => {
                let code = args
                    .first()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(self.last_status);
                self.exit_code = Some(code);
                code
            }
            "set" => 0,
            "exec" => 0,
            "trap" => {
                if args.len() >= 2 && args.last().is_some_and(|s| s == "EXIT" || s == "0") {
                    let action = &args[0];
                    if action == "-" {
                        self.exit_trap = None;
                    } else {
                        self.exit_trap = Some(action.clone());
                    }
                }
                0
            }
            "cd" => {
                let target = args
                    .first()
                    .cloned()
                    .or_else(|| self.vars.get("HOME").cloned())
                    .unwrap_or_else(|| "/".to_string());
                let candidate = self.resolve_path(&target);
                match fs::canonicalize(&candidate).or_else(|_| {
                    if candidate.is_dir() {
                        Ok(candidate.clone())
                    } else {
                        Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
                    }
                }) {
                    Ok(canon) if canon.is_dir() => {
                        let old = self.cwd.to_string_lossy().into_owned();
                        self.set_var("OLDPWD", &old);
                        let new_s = canon.to_string_lossy().into_owned();
                        self.cwd = canon;
                        self.set_var("PWD", &new_s);
                        0
                    }
                    _ => {
                        let _ = writeln!(err_w, "cd: {}: No such directory", target);
                        1
                    }
                }
            }
            "pwd" => {
                let _ = writeln!(out_w, "{}", self.cwd.display());
                0
            }
            "export" => {
                if args.is_empty() {
                    for k in &self.exported {
                        if let Some(v) = self.vars.get(k) {
                            let _ = writeln!(out_w, "export {k}='{v}'");
                        }
                    }
                    return 0;
                }
                for a in args {
                    if a == "-p" {
                        for k in &self.exported {
                            if let Some(v) = self.vars.get(k) {
                                let _ = writeln!(out_w, "export {k}='{v}'");
                            }
                        }
                        continue;
                    }
                    if let Some((k, v)) = a.split_once('=') {
                        self.vars.insert(k.to_string(), v.to_string());
                        self.exported.insert(k.to_string());
                    } else {
                        self.exported.insert(a.to_string());
                    }
                }
                0
            }
            "unset" => {
                for a in args {
                    if a.starts_with('-') {
                        continue;
                    }
                    self.vars.remove(a);
                    self.exported.remove(a);
                }
                0
            }
            "env" | "/usr/bin/env" | "/bin/env" => {
                let nul_sep = args.iter().any(|a| a == "-0" || a == "--null");
                if !nul_sep && args.iter().any(|a| !a.starts_with('-') && !a.contains('=')) {
                    let mut idx = 0;
                    let mut overrides = Vec::new();
                    while idx < args.len()
                        && (args[idx].starts_with('-') || args[idx].contains('='))
                    {
                        if let Some((k, v)) = args[idx].split_once('=') {
                            overrides.push((k.to_string(), v.to_string()));
                        }
                        idx += 1;
                    }
                    if idx < args.len() {
                        let mut sub = self.clone();
                        for (k, v) in overrides {
                            sub.vars.insert(k.clone(), v);
                            sub.exported.insert(k);
                        }
                        return sub.dispatch_command(&args[idx..], in_r, out_w, err_w);
                    }
                }
                for k in &self.exported {
                    if let Some(v) = self.vars.get(k) {
                        if nul_sep {
                            let _ = write!(out_w, "{k}={v}\0");
                        } else {
                            let _ = writeln!(out_w, "{k}={v}");
                        }
                    }
                }
                0
            }
            "echo" => {
                let mut newline = true;
                let mut start = 0usize;
                if args.first().is_some_and(|a| a == "-n") {
                    newline = false;
                    start = 1;
                }
                let joined = args[start..].join(" ");
                let _ = out_w.write_all(joined.as_bytes());
                if newline {
                    let _ = out_w.write_all(b"\n");
                }
                0
            }
            "printf" => builtin_printf(args, out_w),
            "cat" => builtin_cat(self, args, in_r, out_w, err_w),
            "ls" => builtin_ls(self, args, out_w, err_w),
            "mkdir" => builtin_mkdir(self, args, err_w),
            "rm" => builtin_rm(self, args, err_w),
            "cp" => builtin_cp(self, args, err_w),
            "mv" => builtin_mv(self, args, err_w),
            "ln" => builtin_ln(self, args, err_w),
            "touch" => builtin_touch(self, args, err_w),
            "chmod" => builtin_chmod(self, args, err_w),
            "head" => builtin_head(self, args, in_r, out_w, err_w),
            "tail" => builtin_tail(self, args, in_r, out_w, err_w),
            "wc" => builtin_wc(self, args, in_r, out_w, err_w),
            "grep" => builtin_grep(self, args, in_r, out_w, err_w),
            "test" | "[" => builtin_test(self, cmd, args),
            "uname" => {
                let flag = args.first().map(String::as_str).unwrap_or("-s");
                match flag {
                    "-m" => {
                        let _ = writeln!(out_w, "{}", std::env::consts::ARCH);
                    }
                    "-a" => {
                        let _ = writeln!(out_w, "Linux stratabox 7.0.0 {}", std::env::consts::ARCH);
                    }
                    _ => {
                        let _ = writeln!(out_w, "Linux");
                    }
                }
                0
            }
            "id" => {
                let uid = unsafe { libc::geteuid() };
                let gid = unsafe { libc::getegid() };
                match args.first().map(String::as_str) {
                    Some("-u") => {
                        let _ = writeln!(out_w, "{uid}");
                    }
                    Some("-g") => {
                        let _ = writeln!(out_w, "{gid}");
                    }
                    _ => {
                        let _ = writeln!(out_w, "uid={uid} gid={gid}");
                    }
                }
                0
            }
            "whoami" => {
                let uid = unsafe { libc::geteuid() };
                if let Some(u) = self.vars.get("USER") {
                    let _ = writeln!(out_w, "{u}");
                } else if uid == 0 {
                    let _ = writeln!(out_w, "root");
                } else {
                    let _ = writeln!(out_w, "{uid}");
                }
                0
            }
            "sleep" => {
                if let Some(sec_s) = args.first() {
                    if let Ok(secs) = sec_s.parse::<f64>() {
                        if secs > 0.0 {
                            thread::sleep(Duration::from_secs_f64(secs));
                        }
                    }
                }
                0
            }
            _ => self.spawn_external(cmd, args, in_r, out_w, err_w),
        }
    }

    fn spawn_external(
        &self,
        cmd_name: &str,
        args: &[String],
        in_r: &mut dyn Read,
        out_w: &mut dyn Write,
        err_w: &mut dyn Write,
    ) -> i32 {
        let resolved_bin = if cmd_name.contains('/') {
            let p = self.resolve_path(cmd_name);
            if p.exists() {
                Some(p)
            } else {
                None
            }
        } else {
            let path_var = self
                .vars
                .get("PATH")
                .map(String::as_str)
                .unwrap_or("/usr/local/bin:/usr/bin:/bin:/sbin");
            path_var
                .split(':')
                .filter(|d| !d.is_empty())
                .map(|d| Path::new(d).join(cmd_name))
                .find(|p| p.is_file())
        };

        let Some(bin) = resolved_bin else {
            let _ = writeln!(err_w, "sh: {cmd_name}: not found");
            return 127;
        };

        let mut child_cmd = Command::new(&bin);
        child_cmd
            .args(args)
            .current_dir(&self.cwd)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for k in &self.exported {
            if let Some(v) = self.vars.get(k) {
                child_cmd.env(k, v);
            }
        }

        let mut child = match child_cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = writeln!(err_w, "sh: {}: {e}", bin.display());
                return 126;
            }
        };

        if let Some(mut child_in) = child.stdin.take() {
            let mut in_buf = Vec::new();
            if in_r.read_to_end(&mut in_buf).is_ok() && !in_buf.is_empty() {
                let _ = child_in.write_all(&in_buf);
            }
        }

        match child.wait_with_output() {
            Ok(out) => {
                let _ = out_w.write_all(&out.stdout);
                let _ = err_w.write_all(&out.stderr);
                out.status.code().unwrap_or(1)
            }
            Err(e) => {
                let _ = writeln!(err_w, "sh: wait failed: {e}");
                1
            }
        }
    }
}
