//! Shell completion script generator (`stratabox completion <shell>`) and hidden dynamic
//! completion engine (`stratabox __complete [WORDS...]`).

mod dynamic;
mod scripts;
#[cfg(test)]
mod tests;

pub use scripts::render_completion_script;

use super::args::build_cli_command;
use clap::ValueEnum;
use dynamic::{
    fetch_layer_candidates, fetch_sandbox_candidates, fetch_snapshot_candidates,
    resolve_completion_auth,
};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Write as _;
use stratabox_proto::models::LayerKind;

/// Supported target shells for `stratabox completion <shell>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    /// Bourne Again SHell (`bash`)
    #[value(name = "bash")]
    Bash,
    /// Z shell (`zsh`)
    #[value(name = "zsh")]
    Zsh,
    /// Friendly Interactive SHell (`fish`)
    #[value(name = "fish")]
    Fish,
    /// PowerShell (`powershell` / `pwsh`)
    #[value(name = "powershell", alias = "pwsh")]
    Powershell,
}

impl fmt::Display for CompletionShell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bash => f.write_str("bash"),
            Self::Zsh => f.write_str("zsh"),
            Self::Fish => f.write_str("fish"),
            Self::Powershell => f.write_str("powershell"),
        }
    }
}

/// Single completion item emitted by `stratabox __complete` (`<value>\t<description>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionCandidate {
    pub value: String,
    pub description: String,
}

impl CompletionCandidate {
    pub fn new(value: impl Into<String>, description: impl Into<String>) -> Self {
        let clean_desc = description
            .into()
            .lines()
            .next()
            .unwrap_or_default()
            .replace('\t', " ")
            .trim()
            .to_string();
        Self {
            value: value.into(),
            description: clean_desc,
        }
    }

    pub fn format_line(&self) -> String {
        if self.description.is_empty() {
            self.value.clone()
        } else {
            format!("{}\t{}", self.value, self.description)
        }
    }
}

pub(crate) fn run_completion_command(bin_name: &str, shell: CompletionShell) {
    let script = render_completion_script(bin_name, shell);
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(script.as_bytes());
    let _ = stdout.flush();
}

pub(crate) fn run_complete_engine_command(bin_name: &'static str, words: &[String]) {
    let candidates = complete_cli_words(bin_name, words);
    if candidates.is_empty() {
        return;
    }
    let mut stdout = std::io::stdout().lock();
    for cand in &candidates {
        let _ = writeln!(stdout, "{}", cand.format_line());
    }
    let _ = stdout.flush();
}

fn arg_takes_value(arg: &clap::Arg) -> bool {
    arg.get_action().takes_values()
}

fn arg_help_text(arg: &clap::Arg) -> String {
    arg.get_help().map(|h| h.to_string()).unwrap_or_default()
}

fn lookup_long_arg<'a>(
    cmd: &'a clap::Command,
    globals: &[&'a clap::Arg],
    long_name: &str,
) -> Option<&'a clap::Arg> {
    cmd.get_arguments()
        .chain(globals.iter().copied())
        .find(|a| {
            !a.is_hide_set()
                && (a.get_long() == Some(long_name)
                    || a.get_all_aliases()
                        .is_some_and(|aliases| aliases.contains(&long_name)))
        })
}

fn lookup_short_arg<'a>(
    cmd: &'a clap::Command,
    globals: &[&'a clap::Arg],
    short_ch: char,
) -> Option<&'a clap::Arg> {
    cmd.get_arguments()
        .chain(globals.iter().copied())
        .find(|a| {
            !a.is_hide_set()
                && (a.get_short() == Some(short_ch)
                    || a.get_all_short_aliases()
                        .is_some_and(|aliases| aliases.contains(&short_ch)))
        })
}

/// Compute completion candidates for `words` (arguments after `bin_name`, where the last element
/// is the word currently under the cursor).
pub fn complete_cli_words(bin_name: &'static str, words: &[String]) -> Vec<CompletionCandidate> {
    let mut root_cmd = build_cli_command(bin_name);
    root_cmd.build();

    let slice: &[String] = if words.len() > 1
        && matches!(words[0].as_str(), "stratabox" | "stratabox-daemon")
        && words[0] == bin_name
    {
        &words[1..]
    } else {
        words
    };

    let (prior_words, cur) = if slice.is_empty() {
        (&[][..], "")
    } else {
        (&slice[..slice.len() - 1], slice[slice.len() - 1].as_str())
    };

    let mut global_args: Vec<&clap::Arg> = root_cmd
        .get_arguments()
        .filter(|a| a.is_global_set() && !a.is_hide_set())
        .collect();

    let mut current_cmd: &clap::Command = &root_cmd;
    let mut cmd_path: Vec<String> = Vec::new();
    let mut pending_opt: Option<&clap::Arg> = None;
    let mut after_double_dash = false;
    let mut in_trailing_cmd = false;
    let mut positional_values: Vec<String> = Vec::new();

    for token in prior_words {
        let s = token.as_str();
        if after_double_dash || in_trailing_cmd {
            positional_values.push(token.clone());
            continue;
        }
        if pending_opt.is_some() {
            pending_opt = None;
            continue;
        }
        if s == "--" {
            after_double_dash = true;
            continue;
        }
        if let Some(long_part) = s.strip_prefix("--") {
            if !long_part.contains('=') {
                if let Some(arg) = lookup_long_arg(current_cmd, &global_args, long_part) {
                    if arg_takes_value(arg) {
                        pending_opt = Some(arg);
                    }
                }
            }
            continue;
        }
        if let Some(short_cluster) = s.strip_prefix('-') {
            if !short_cluster.is_empty() {
                let mut chars = short_cluster.chars();
                if let Some(first_ch) = chars.next() {
                    if chars.as_str().is_empty() {
                        if let Some(arg) = lookup_short_arg(current_cmd, &global_args, first_ch) {
                            if arg_takes_value(arg) {
                                pending_opt = Some(arg);
                            }
                        }
                    }
                }
                continue;
            }
        }

        if current_cmd.has_subcommands() && positional_values.is_empty() {
            if let Some(sub) = current_cmd
                .get_subcommands()
                .find(|sub| sub.get_name() == s || sub.get_all_aliases().any(|alias| alias == s))
            {
                cmd_path.push(sub.get_name().to_string());
                current_cmd = sub;
                for ga in current_cmd
                    .get_arguments()
                    .filter(|a| a.is_global_set() && !a.is_hide_set())
                {
                    if !global_args
                        .iter()
                        .any(|existing| existing.get_id() == ga.get_id())
                    {
                        global_args.push(ga);
                    }
                }
                continue;
            }
        }

        positional_values.push(token.clone());
        if current_cmd
            .get_positionals()
            .any(|p| p.is_trailing_var_arg_set())
        {
            in_trailing_cmd = true;
        }
    }

    if after_double_dash || in_trailing_cmd {
        return Vec::new();
    }

    let env_ep = std::env::var("STRATABOX_ENDPOINT").ok();
    let env_tok = std::env::var("STRATABOX_TOKEN").ok();
    let (endpoint, token) =
        resolve_completion_auth(prior_words, env_ep.as_deref(), env_tok.as_deref());

    if let Some(opt) = pending_opt {
        return complete_option_value(&cmd_path, opt, cur, &endpoint, &token);
    }

    if let Some(long_expr) = cur.strip_prefix("--") {
        if let Some((flag_name, val_prefix)) = long_expr.split_once('=') {
            if let Some(opt) = lookup_long_arg(current_cmd, &global_args, flag_name) {
                if arg_takes_value(opt) {
                    return complete_option_value(&cmd_path, opt, val_prefix, &endpoint, &token)
                        .into_iter()
                        .map(|mut c| {
                            c.value = format!("--{flag_name}={}", c.value);
                            c
                        })
                        .collect();
                }
            }
            return Vec::new();
        }
    }

    if cur.starts_with('-') {
        return complete_flags(current_cmd, &global_args, cur);
    }

    let mut out = Vec::new();
    if current_cmd.has_subcommands() && positional_values.is_empty() {
        let mut seen = BTreeSet::new();
        for sub in current_cmd.get_subcommands() {
            if sub.is_hide_set() {
                continue;
            }
            let name = sub.get_name();
            let about = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
            if name.starts_with(cur) && seen.insert(name.to_string()) {
                out.push(CompletionCandidate::new(name, &about));
            }
            for alias in sub.get_visible_aliases() {
                if alias.starts_with(cur) && seen.insert(alias.to_string()) {
                    let alias_desc = if about.is_empty() {
                        format!("Alias for '{name}'")
                    } else {
                        format!("Alias for '{name}' — {about}")
                    };
                    out.push(CompletionCandidate::new(alias, alias_desc));
                }
            }
        }
    }

    let pos_args: Vec<&clap::Arg> = current_cmd
        .get_positionals()
        .filter(|p| !p.is_hide_set())
        .collect();
    if let Some(active_pos) = pos_args
        .get(positional_values.len())
        .or_else(|| pos_args.last())
    {
        out.extend(complete_static_possible_values(active_pos, cur));
    }

    let already_used: BTreeSet<&str> = positional_values.iter().map(String::as_str).collect();
    let path_refs: Vec<&str> = cmd_path.iter().map(String::as_str).collect();
    match path_refs.as_slice() {
        ["exec"]
        | ["ssh"]
        | ["sandbox", "ssh"]
        | ["fork"]
        | ["snapshot", "create"]
            if positional_values.is_empty() =>
        {
            out.extend(fetch_sandbox_candidates(&endpoint, &token, cur));
        }
        ["rm"] | ["stop"] | ["inspect"] | ["pause"] | ["resume"] => {
            for cand in fetch_sandbox_candidates(&endpoint, &token, cur) {
                if !already_used.contains(cand.value.as_str()) {
                    out.push(cand);
                }
            }
        }
        ["snapshot", "inspect"] | ["snapshot", "clone"] if positional_values.is_empty() => {
            out.extend(fetch_snapshot_candidates(&endpoint, &token, cur));
        }
        ["snapshot", "rm"] | ["snapshot", "delete"] => {
            for cand in fetch_snapshot_candidates(&endpoint, &token, cur) {
                if !already_used.contains(cand.value.as_str()) {
                    out.push(cand);
                }
            }
        }
        ["layer", "rm"] => {
            for cand in fetch_layer_candidates(&endpoint, &token, None, cur) {
                if !already_used.contains(cand.value.as_str()) {
                    out.push(cand);
                }
            }
        }
        _ => {}
    }

    out
}

fn complete_flags(
    current_cmd: &clap::Command,
    global_args: &[&clap::Arg],
    cur: &str,
) -> Vec<CompletionCandidate> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let only_long = cur.starts_with("--");

    for arg in current_cmd
        .get_arguments()
        .chain(global_args.iter().copied())
    {
        if arg.is_hide_set() || arg.is_positional() {
            continue;
        }
        let help = arg_help_text(arg);
        if let Some(long) = arg.get_long() {
            let flag = format!("--{long}");
            if flag.starts_with(cur) && seen.insert(flag.clone()) {
                out.push(CompletionCandidate::new(flag, &help));
            }
        }
        if let Some(aliases) = arg.get_visible_aliases() {
            for alias in aliases {
                let flag = format!("--{alias}");
                if flag.starts_with(cur) && seen.insert(flag.clone()) {
                    out.push(CompletionCandidate::new(flag, &help));
                }
            }
        }
        if !only_long {
            if let Some(short) = arg.get_short() {
                let flag = format!("-{short}");
                if flag.starts_with(cur) && seen.insert(flag.clone()) {
                    out.push(CompletionCandidate::new(flag, &help));
                }
            }
            if let Some(short_aliases) = arg.get_visible_short_aliases() {
                for sa in short_aliases {
                    let flag = format!("-{sa}");
                    if flag.starts_with(cur) && seen.insert(flag.clone()) {
                        out.push(CompletionCandidate::new(flag, &help));
                    }
                }
            }
        }
    }

    out
}

fn complete_static_possible_values(arg: &clap::Arg, cur: &str) -> Vec<CompletionCandidate> {
    let Some(pvs) = arg.get_value_parser().possible_values() else {
        return Vec::new();
    };
    let all_pvs: Vec<clap::builder::PossibleValue> = pvs.collect();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for pv in &all_pvs {
        if pv.is_hide_set() {
            continue;
        }
        let name = pv.get_name();
        let help = pv.get_help().map(|h| h.to_string()).unwrap_or_default();
        if name.starts_with(cur) && seen.insert(name.to_string()) {
            out.push(CompletionCandidate::new(name, &help));
        }
    }

    if out.is_empty() && !cur.is_empty() {
        for pv in &all_pvs {
            if pv.is_hide_set() {
                continue;
            }
            let help = pv.get_help().map(|h| h.to_string()).unwrap_or_default();
            for alias in pv.get_name_and_aliases().skip(1) {
                if alias.starts_with(cur) && seen.insert(alias.to_string()) {
                    out.push(CompletionCandidate::new(alias, &help));
                }
            }
        }
    }

    out
}

fn complete_option_value(
    cmd_path: &[String],
    opt: &clap::Arg,
    cur: &str,
    endpoint: &str,
    token: &str,
) -> Vec<CompletionCandidate> {
    let is_create_or_run = matches!(cmd_path.first().map(String::as_str), Some("create" | "run"))
        && cmd_path.len() == 1;

    if is_create_or_run {
        match opt.get_long() {
            Some("base-layer") => {
                return fetch_layer_candidates(endpoint, token, Some(LayerKind::Base), cur);
            }
            Some("image") => {
                return fetch_layer_candidates(endpoint, token, None, cur);
            }
            Some("workspace-layer") => {
                return fetch_layer_candidates(endpoint, token, Some(LayerKind::Workspace), cur);
            }
            Some("toolkit-layer") => {
                return fetch_layer_candidates(endpoint, token, Some(LayerKind::Toolkit), cur);
            }
            Some("from-snapshot") => {
                return fetch_snapshot_candidates(endpoint, token, cur);
            }
            _ => {}
        }
    }

    complete_static_possible_values(opt, cur)
}
