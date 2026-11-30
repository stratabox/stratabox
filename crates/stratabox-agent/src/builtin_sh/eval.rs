//! Script, pipeline, redirection, and parameter/command-substitution evaluation for `builtin_sh`.

use super::parser::{
    is_assignment_word, match_paren, parse_function_def, parse_words_and_redirects,
    split_group_and_tail, split_statements, split_unquoted_pipes, ChainOp, RedirectOp,
};
use super::ShellEvalState;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;

impl ShellEvalState {
    pub(super) fn eval_script(&mut self, script: &str) -> i32 {
        let stmts = split_statements(script);
        for (op, stmt) in stmts {
            if let Some(ec) = self.exit_code {
                return ec;
            }
            let trimmed = stmt.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            match op {
                ChainOp::Always => {}
                ChainOp::And => {
                    if self.last_status != 0 {
                        continue;
                    }
                }
                ChainOp::Or => {
                    if self.last_status == 0 {
                        continue;
                    }
                }
            }
            self.last_status = self.eval_pipeline(trimmed);
            if let Some(ec) = self.exit_code {
                return ec;
            }
        }
        self.last_status
    }

    pub(super) fn eval_pipeline(&mut self, line: &str) -> i32 {
        if let Some((fname, body)) = parse_function_def(line) {
            self.functions.insert(fname, body);
            return 0;
        }

        let stages = split_unquoted_pipes(line);
        if stages.len() == 1 {
            let mut out = io::stdout();
            let mut err = io::stderr();
            let mut empty_in: &[u8] = &[];
            return self.eval_single_stage(stages[0].trim(), None, &mut empty_in, &mut out, &mut err);
        }

        let mut prev_output: Vec<u8> = Vec::new();
        let mut status = 0;
        for (idx, stage) in stages.iter().enumerate() {
            let mut stage_state = self.clone();
            let mut next_out: Vec<u8> = Vec::new();
            let mut in_slice: &[u8] = &prev_output;
            if idx + 1 < stages.len() {
                let mut err = io::stderr();
                status = stage_state.eval_single_stage(
                    stage.trim(),
                    Some(&prev_output),
                    &mut in_slice,
                    &mut next_out,
                    &mut err,
                );
                prev_output = next_out;
            } else {
                let mut out = io::stdout();
                let mut err = io::stderr();
                status = stage_state.eval_single_stage(
                    stage.trim(),
                    Some(&prev_output),
                    &mut in_slice,
                    &mut out,
                    &mut err,
                );
            }
        }
        status
    }

    pub(super) fn eval_single_stage(
        &mut self,
        stage: &str,
        piped_stdin: Option<&[u8]>,
        stdin_reader: &mut dyn Read,
        stdout_writer: &mut dyn Write,
        stderr_writer: &mut dyn Write,
    ) -> i32 {
        let trimmed = stage.trim();
        if trimmed.is_empty() {
            return 0;
        }

        if let Some((is_subshell, inner, rest)) = split_group_and_tail(trimmed) {
            let (_, redirects) = parse_words_and_redirects(rest, self);
            return self.with_redirects(
                &redirects,
                piped_stdin,
                stdin_reader,
                stdout_writer,
                stderr_writer,
                |st, _in_r, out_w, _err_w| {
                    if is_subshell {
                        let mut sub = st.clone();
                        sub.eval_for_capture(&inner, out_w)
                    } else {
                        st.eval_for_capture(&inner, out_w)
                    }
                },
            );
        }

        let (words, redirects) = parse_words_and_redirects(trimmed, self);
        if words.is_empty() {
            return 0;
        }

        let mut cmd_idx = 0usize;
        while cmd_idx < words.len() && is_assignment_word(&words[cmd_idx]) {
            cmd_idx += 1;
        }
        if cmd_idx == words.len() {
            for w in &words {
                if let Some((k, v)) = w.split_once('=') {
                    self.set_var(k, v);
                }
            }
            return 0;
        }

        let temp_assigns = &words[..cmd_idx];
        let argv = &words[cmd_idx..];

        self.with_redirects(
            &redirects,
            piped_stdin,
            stdin_reader,
            stdout_writer,
            stderr_writer,
            |st, in_r, out_w, err_w| {
                let mut saved = Vec::new();
                for a in temp_assigns {
                    if let Some((k, v)) = a.split_once('=') {
                        saved.push((
                            k.to_string(),
                            st.vars.get(k).cloned(),
                            st.exported.contains(k),
                        ));
                        st.vars.insert(k.to_string(), v.to_string());
                        st.exported.insert(k.to_string());
                    }
                }
                let rc = st.dispatch_command(argv, in_r, out_w, err_w);
                for (k, prev, was_exported) in saved {
                    match prev {
                        Some(v) => {
                            st.vars.insert(k.clone(), v);
                        }
                        None => {
                            st.vars.remove(&k);
                        }
                    }
                    if !was_exported {
                        st.exported.remove(&k);
                    }
                }
                rc
            },
        )
    }

    pub(super) fn eval_for_capture(&mut self, script: &str, out_w: &mut dyn Write) -> i32 {
        let stmts = split_statements(script);
        for (op, stmt) in stmts {
            if let Some(ec) = self.exit_code {
                return ec;
            }
            let t = stmt.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            match op {
                ChainOp::Always => {}
                ChainOp::And if self.last_status != 0 => continue,
                ChainOp::Or if self.last_status == 0 => continue,
                _ => {}
            }
            let stages = split_unquoted_pipes(t);
            if stages.len() == 1 {
                if let Some((fname, body)) = parse_function_def(stages[0].trim()) {
                    self.functions.insert(fname, body);
                    self.last_status = 0;
                } else {
                    let mut empty_in: &[u8] = &[];
                    let mut err = io::stderr();
                    self.last_status = self.eval_single_stage(
                        stages[0].trim(),
                        None,
                        &mut empty_in,
                        out_w,
                        &mut err,
                    );
                }
            } else {
                let mut prev: Vec<u8> = Vec::new();
                for (idx, s) in stages.iter().enumerate() {
                    let mut sub = self.clone();
                    let mut in_s: &[u8] = &prev;
                    if idx + 1 < stages.len() {
                        let mut next = Vec::new();
                        let mut err = io::stderr();
                        self.last_status = sub.eval_single_stage(
                            s.trim(),
                            Some(&prev),
                            &mut in_s,
                            &mut next,
                            &mut err,
                        );
                        prev = next;
                    } else {
                        let mut err = io::stderr();
                        self.last_status = sub.eval_single_stage(
                            s.trim(),
                            Some(&prev),
                            &mut in_s,
                            out_w,
                            &mut err,
                        );
                    }
                }
            }
        }
        self.last_status
    }

    fn with_redirects<F>(
        &mut self,
        redirects: &[RedirectOp],
        piped_stdin: Option<&[u8]>,
        default_in: &mut dyn Read,
        default_out: &mut dyn Write,
        default_err: &mut dyn Write,
        f: F,
    ) -> i32
    where
        F: FnOnce(&mut Self, &mut dyn Read, &mut dyn Write, &mut dyn Write) -> i32,
    {
        let mut in_file: Option<File> = None;
        let mut out_file: Option<File> = None;
        let mut err_file: Option<File> = None;
        let mut err_to_out = false;

        for r in redirects {
            match r {
                RedirectOp::ReadFile { path } => {
                    let resolved = self.resolve_path(path);
                    match File::open(&resolved) {
                        Ok(fl) => in_file = Some(fl),
                        Err(e) => {
                            let _ = writeln!(default_err, "sh: {}: {e}", path);
                            return 1;
                        }
                    }
                }
                RedirectOp::WriteFile { fd, path, append } => {
                    let resolved = self.resolve_path(path);
                    let mut opts = OpenOptions::new();
                    opts.create(true).write(true);
                    if *append {
                        opts.append(true);
                    } else {
                        opts.truncate(true);
                    }
                    match opts.open(&resolved) {
                        Ok(fl) => {
                            if *fd == 2 {
                                err_file = Some(fl);
                            } else {
                                out_file = Some(fl);
                            }
                        }
                        Err(e) => {
                            let _ = writeln!(default_err, "sh: {}: {e}", path);
                            return 1;
                        }
                    }
                }
                RedirectOp::DupFd { src_fd, dst_fd } => {
                    if *src_fd == 2 && *dst_fd == 1 {
                        err_to_out = true;
                    } else if *src_fd == 1 && *dst_fd >= 3 {
                        // SAFETY: duplicate target FD (`>&32`) so dropping `out_file` keeps the caller's FD open.
                        let duped = unsafe { libc::dup(*dst_fd) };
                        if duped >= 0 {
                            out_file = Some(unsafe { File::from_raw_fd(duped) });
                        }
                    }
                }
                RedirectOp::CloseFd { fd } => {
                    if *fd >= 3 {
                        unsafe {
                            let _ = libc::close(*fd);
                        }
                    }
                }
            }
        }

        let mut piped_cursor = piped_stdin.map(io::Cursor::new);
        let in_ref: &mut dyn Read = if let Some(ref mut fl) = in_file {
            fl
        } else if let Some(ref mut cur) = piped_cursor {
            cur
        } else {
            default_in
        };

        if err_to_out {
            let mut shared_buf = Vec::new();
            let rc = {
                let mut err_sink = Vec::new();
                let r = f(self, in_ref, &mut shared_buf, &mut err_sink);
                shared_buf.extend_from_slice(&err_sink);
                r
            };
            if let Some(ref mut fl) = out_file {
                let _ = fl.write_all(&shared_buf);
            } else {
                let _ = default_out.write_all(&shared_buf);
            }
            return rc;
        }

        let out_ref: &mut dyn Write = match out_file.as_mut() {
            Some(fl) => fl,
            None => default_out,
        };
        let err_ref: &mut dyn Write = match err_file.as_mut() {
            Some(fl) => fl,
            None => default_err,
        };
        f(self, in_ref, out_ref, err_ref)
    }

    pub(super) fn expand_word(&mut self, raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = String::new();
        let mut i = 0usize;
        let mut in_single = false;
        let mut in_double = false;

        while i < bytes.len() {
            let b = bytes[i];
            if in_single {
                if b == b'\'' {
                    in_single = false;
                } else {
                    out.push(b as char);
                }
                i += 1;
                continue;
            }
            if b == b'\'' && !in_double {
                in_single = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                in_double = !in_double;
                i += 1;
                continue;
            }
            if b == b'\\' {
                if i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if !in_double || matches!(next, b'"' | b'$' | b'`' | b'\\' | b'\n') {
                        out.push(next as char);
                        i += 2;
                        continue;
                    }
                }
                out.push('\\');
                i += 1;
                continue;
            }
            if b == b'$' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                    if let Some((sub_src, end_idx)) = match_paren(&raw[i + 2..]) {
                        let mut captured = Vec::new();
                        let mut sub = self.clone();
                        self.last_status = sub.eval_for_capture(&sub_src, &mut captured);
                        let s = String::from_utf8_lossy(&captured);
                        out.push_str(s.trim_end_matches(['\n', '\r']));
                        i += 2 + end_idx;
                        continue;
                    }
                }
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    if let Some(close) = raw[i + 2..].find('}') {
                        let name = &raw[i + 2..i + 2 + close];
                        out.push_str(&self.lookup_var(name));
                        i += 3 + close;
                        continue;
                    }
                }
                if i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    if next == b'?' {
                        out.push_str(&self.last_status.to_string());
                        i += 2;
                        continue;
                    }
                    if next == b'$' {
                        out.push_str(&std::process::id().to_string());
                        i += 2;
                        continue;
                    }
                    if next.is_ascii_digit() {
                        let idx = (next - b'0') as usize;
                        if idx >= 1 && idx <= self.positional.len() {
                            out.push_str(&self.positional[idx - 1]);
                        }
                        i += 2;
                        continue;
                    }
                    if next.is_ascii_alphabetic() || next == b'_' {
                        let mut end = i + 2;
                        while end < bytes.len()
                            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                        {
                            end += 1;
                        }
                        let name = &raw[i + 1..end];
                        out.push_str(&self.lookup_var(name));
                        i = end;
                        continue;
                    }
                }
                out.push('$');
                i += 1;
                continue;
            }

            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn lookup_var(&self, name: &str) -> String {
        if name == "PWD" {
            return self.cwd.to_string_lossy().into_owned();
        }
        self.vars.get(name).cloned().unwrap_or_default()
    }
}
