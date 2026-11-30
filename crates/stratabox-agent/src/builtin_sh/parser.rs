//! Tokenizer, statement/pipe splitter, and redirection parser for `builtin_sh`.

use super::ShellEvalState;

#[derive(Debug, Clone)]
pub(super) enum RedirectOp {
    WriteFile { fd: i32, path: String, append: bool },
    ReadFile { path: String },
    DupFd { src_fd: i32, dst_fd: i32 },
    CloseFd { fd: i32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ChainOp {
    Always,
    And,
    Or,
}

pub(super) fn is_assignment_word(word: &str) -> bool {
    let Some((k, _)) = word.split_once('=') else {
        return false;
    };
    let mut chars = k.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn parse_function_def(line: &str) -> Option<(String, String)> {
    let l = line.trim();
    let open_paren = l.find("()")?;
    let name = l[..open_paren].trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let after = l[open_paren + 2..].trim();
    let inner = after.strip_prefix('{')?.strip_suffix('}')?;
    Some((name.to_string(), inner.to_string()))
}

pub(super) fn split_group_and_tail(line: &str) -> Option<(bool, String, &str)> {
    let bytes = line.as_bytes();
    let first = *bytes.first()?;
    let (is_sub, open, close) = if first == b'(' {
        (true, b'(', b')')
    } else if first == b'{' && bytes.get(1).is_some_and(|c| c.is_ascii_whitespace()) {
        (false, b'{', b'}')
    } else {
        return None;
    };

    let mut depth = 0i32;
    let mut in_s = false;
    let mut in_d = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_s {
            if b == b'\'' {
                in_s = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_d {
            in_s = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_d = !in_d;
            i += 1;
            continue;
        }
        if !in_d {
            if b == open {
                depth += 1;
            } else if b == close {
                depth -= 1;
                if depth == 0 {
                    let inner = line[1..i].to_string();
                    let tail = line[i + 1..].trim();
                    return Some((is_sub, inner, tail));
                }
            }
        }
        i += 1;
    }
    None
}

pub(super) fn match_paren(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut depth = 1i32;
    let mut in_s = false;
    let mut in_d = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_s {
            if b == b'\'' {
                in_s = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_d {
            in_s = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_d = !in_d;
            i += 1;
            continue;
        }
        if !in_d {
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                depth -= 1;
                if depth == 0 {
                    return Some((s[..i].to_string(), i + 1));
                }
            }
        }
        i += 1;
    }
    None
}

pub(super) fn split_statements(script: &str) -> Vec<(ChainOp, String)> {
    let bytes = script.as_bytes();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut next_op = ChainOp::Always;
    let mut in_s = false;
    let mut in_d = false;
    let mut paren_depth = 0i32;
    let mut brace_depth = 0i32;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_s {
            if b == b'\'' {
                in_s = false;
            }
            let ch = script[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            cur.push('\\');
            let ch = script[i + 1..].chars().next().unwrap();
            cur.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'\'' && !in_d {
            in_s = true;
            cur.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_d = !in_d;
            cur.push('"');
            i += 1;
            continue;
        }
        if !in_d {
            if b == b'#' && (cur.trim().is_empty() || cur.ends_with([' ', '\t', '\n'])) {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' && paren_depth > 0 {
                paren_depth -= 1;
            } else if b == b'{'
                && (i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')')
            {
                brace_depth += 1;
            } else if b == b'}' && brace_depth > 0 {
                brace_depth -= 1;
            }

            if paren_depth == 0 && brace_depth == 0 {
                if b == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                    out.push((next_op, std::mem::take(&mut cur)));
                    next_op = ChainOp::And;
                    i += 2;
                    continue;
                }
                if b == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    out.push((next_op, std::mem::take(&mut cur)));
                    next_op = ChainOp::Or;
                    i += 2;
                    continue;
                }
                if b == b';' || b == b'\n' {
                    out.push((next_op, std::mem::take(&mut cur)));
                    next_op = ChainOp::Always;
                    i += 1;
                    continue;
                }
            }
        }
        let ch = script[i..].chars().next().unwrap();
        cur.push(ch);
        i += ch.len_utf8();
    }
    if !cur.trim().is_empty() {
        out.push((next_op, cur));
    }
    out
}

pub(super) fn split_unquoted_pipes(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_s = false;
    let mut in_d = false;
    let mut paren = 0i32;
    let mut brace = 0i32;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_s {
            if b == b'\'' {
                in_s = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == b'\'' && !in_d {
            in_s = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_d = !in_d;
            i += 1;
            continue;
        }
        if !in_d {
            match b {
                b'(' => paren += 1,
                b')' if paren > 0 => paren -= 1,
                b'{' => brace += 1,
                b'}' if brace > 0 => brace -= 1,
                b'|' if paren == 0 && brace == 0 => {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                        i += 2;
                        continue;
                    }
                    parts.push(&line[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    parts.push(&line[start..]);
    parts
}

pub(super) fn parse_words_and_redirects(
    line: &str,
    state: &mut ShellEvalState,
) -> (Vec<String>, Vec<RedirectOp>) {
    let raw_tokens = tokenize_shell_words(line);
    let mut words = Vec::new();
    let mut redirects = Vec::new();
    let mut i = 0usize;

    while i < raw_tokens.len() {
        let tok = &raw_tokens[i];
        if let Some(redir) = try_parse_inline_redirect(tok, raw_tokens.get(i + 1), state) {
            let consumed_next = redir.1;
            redirects.push(redir.0);
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        words.push(state.expand_word(tok));
        i += 1;
    }
    (words, redirects)
}

fn try_parse_inline_redirect(
    tok: &str,
    next_tok: Option<&String>,
    state: &mut ShellEvalState,
) -> Option<(RedirectOp, bool)> {
    // Do not treat quoted strings starting with `>` or `<` as redirects.
    if tok.starts_with('\'') || tok.starts_with('"') {
        return None;
    }

    // Optional leading FD digits, e.g. `2>/dev/null`, `2>&1`, `32>&-`, `>&32`
    let digit_len = tok.bytes().take_while(|b| b.is_ascii_digit()).count();
    let (fd_opt, rest) = if digit_len > 0 && tok.len() > digit_len {
        let fd = tok[..digit_len].parse::<i32>().ok()?;
        (Some(fd), &tok[digit_len..])
    } else {
        (None, tok)
    };

    if let Some(after) = rest.strip_prefix(">&") {
        let src_fd = fd_opt.unwrap_or(1);
        if after == "-" {
            return Some((RedirectOp::CloseFd { fd: src_fd }, false));
        }
        if !after.is_empty() {
            if let Ok(dst_fd) = state.expand_word(after).parse::<i32>() {
                return Some((RedirectOp::DupFd { src_fd, dst_fd }, false));
            }
        } else if let Some(nt) = next_tok {
            let exp = state.expand_word(nt);
            if exp == "-" {
                return Some((RedirectOp::CloseFd { fd: src_fd }, true));
            }
            if let Ok(dst_fd) = exp.parse::<i32>() {
                return Some((RedirectOp::DupFd { src_fd, dst_fd }, true));
            }
        }
    }

    if let Some(after) = rest.strip_prefix(">>") {
        let fd = fd_opt.unwrap_or(1);
        if !after.is_empty() {
            return Some((
                RedirectOp::WriteFile {
                    fd,
                    path: state.expand_word(after),
                    append: true,
                },
                false,
            ));
        }
        let nt = next_tok?;
        return Some((
            RedirectOp::WriteFile {
                fd,
                path: state.expand_word(nt),
                append: true,
            },
            true,
        ));
    }

    if let Some(after) = rest.strip_prefix('>') {
        let fd = fd_opt.unwrap_or(1);
        if !after.is_empty() {
            return Some((
                RedirectOp::WriteFile {
                    fd,
                    path: state.expand_word(after),
                    append: false,
                },
                false,
            ));
        }
        let nt = next_tok?;
        return Some((
            RedirectOp::WriteFile {
                fd,
                path: state.expand_word(nt),
                append: false,
            },
            true,
        ));
    }

    if let Some(after) = rest.strip_prefix('<') {
        if !after.is_empty() {
            return Some((
                RedirectOp::ReadFile {
                    path: state.expand_word(after),
                },
                false,
            ));
        }
        let nt = next_tok?;
        return Some((
            RedirectOp::ReadFile {
                path: state.expand_word(nt),
            },
            true,
        ));
    }

    None
}

fn tokenize_shell_words(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_s = false;
    let mut in_d = false;
    let mut paren = 0i32;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_s {
            if b == b'\'' {
                in_s = false;
            }
            let ch = line[i..].chars().next().unwrap();
            cur.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            cur.push('\\');
            let ch = line[i + 1..].chars().next().unwrap();
            cur.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if b == b'\'' && !in_d {
            in_s = true;
            cur.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_d = !in_d;
            cur.push('"');
            i += 1;
            continue;
        }
        if !in_d {
            if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                paren += 1;
                cur.push_str("$(");
                i += 2;
                continue;
            }
            if paren > 0 {
                if b == b'(' {
                    paren += 1;
                } else if b == b')' {
                    paren -= 1;
                }
                let ch = line[i..].chars().next().unwrap();
                cur.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if b.is_ascii_whitespace() {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
                i += 1;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap();
        cur.push(ch);
        i += ch.len_utf8();
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}
