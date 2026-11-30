use super::*;
use std::net::TcpListener as StdTcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn completion_scripts_render_for_both_binaries_and_pass_bash_syntax_check() {
    for bin in ["stratabox", "stratabox-daemon"] {
        let bash_script = render_completion_script(bin, CompletionShell::Bash);
        assert!(bash_script.contains("complete -o bashdefault -F _"));
        assert!(bash_script.contains(bin));
        assert!(bash_script.contains("__complete"));

        let mut child = Command::new("bash")
            .arg("-n")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn bash -n");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(bash_script.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "bash -n failed for {bin}:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let zsh_script = render_completion_script(bin, CompletionShell::Zsh);
        assert!(zsh_script.starts_with(&format!("#compdef {bin}")));
        assert!(zsh_script.contains("__complete"));

        let fish_script = render_completion_script(bin, CompletionShell::Fish);
        assert!(fish_script.contains(&format!("complete -c {bin}")));
        assert!(fish_script.contains("__complete"));

        let ps_script = render_completion_script(bin, CompletionShell::Powershell);
        assert!(ps_script.contains(&format!(
            "Register-ArgumentCompleter -Native -CommandName '{bin}'"
        )));
        assert!(ps_script.contains("__complete"));
    }
}

#[test]
fn static_complete_walks_subcommands_aliases_flags_enums_and_stops_after_dashdash() {
    let top = complete_cli_words("stratabox", &words(&[""]));
    let top_vals: Vec<&str> = top.iter().map(|c| c.value.as_str()).collect();
    for expected in [
        "create",
        "run",
        "completion",
        "doctor",
        "fleet",
        "status",
        "layer",
        "ps",
        "exec",
        "rm",
    ] {
        assert!(
            top_vals.contains(&expected),
            "missing {expected} in {top_vals:?}"
        );
    }
    assert!(!top_vals.contains(&"__complete"));

    let layer_subs = complete_cli_words("stratabox", &words(&["layer", ""]));
    let layer_vals: Vec<&str> = layer_subs.iter().map(|c| c.value.as_str()).collect();
    for expected in [
        "build",
        "import",
        "import-oci",
        "compact",
        "ls",
        "list",
        "rm",
        "delete",
    ] {
        assert!(
            layer_vals.contains(&expected),
            "missing layer subcommand {expected} in {layer_vals:?}"
        );
    }

    let run_flags = complete_cli_words("stratabox", &words(&["run", "--rm", "-m", "512", "--ba"]));
    let run_flag_vals: Vec<&str> = run_flags.iter().map(|c| c.value.as_str()).collect();
    assert!(run_flag_vals.contains(&"--backend"));
    assert!(run_flag_vals.contains(&"--base-layer"));

    let short_flags = complete_cli_words("stratabox", &words(&["run", "-"]));
    let short_vals: Vec<&str> = short_flags.iter().map(|c| c.value.as_str()).collect();
    for s in [
        "-b", "-w", "-m", "-c", "-u", "-e", "-d", "-i", "--rm", "--local",
    ] {
        assert!(
            short_vals.contains(&s),
            "missing flag {s} in {short_vals:?}"
        );
    }

    assert!(complete_cli_words("stratabox", &words(&["exec", "sbx-1", "--", "--"])).is_empty());
    assert!(complete_cli_words("stratabox", &words(&["run", "--rm", "echo", "--"])).is_empty());

    let backends = complete_cli_words("stratabox", &words(&["create", "--backend", ""]));
    assert_eq!(backends.len(), 4);
    assert!(backends.iter().all(|c| !c.description.is_empty()));
    assert!(backends.iter().any(|c| c.value == "microvm"));

    let alias_bk = complete_cli_words("stratabox", &words(&["run", "-b", "uvm"]));
    assert_eq!(alias_bk.len(), 1);
    assert_eq!(alias_bk[0].value, "uvm");

    let qos = complete_cli_words("stratabox", &words(&["run", "--qos="]));
    let qos_vals: Vec<&str> = qos.iter().map(|c| c.value.as_str()).collect();
    assert_eq!(qos_vals, vec!["--qos=be", "--qos=ls"]);

    let restore = complete_cli_words("stratabox", &words(&["create", "--restore-mode", ""]));
    let restore_vals: Vec<&str> = restore.iter().map(|c| c.value.as_str()).collect();
    assert_eq!(restore_vals, vec!["uffd", "eager"]);

    let log_fmt = complete_cli_words("stratabox", &words(&["--log-format", ""]));
    let log_vals: Vec<&str> = log_fmt.iter().map(|c| c.value.as_str()).collect();
    assert_eq!(log_vals, vec!["text", "json"]);

    let parsed_complete = crate::ops_cli::parse_cli_from(
        "stratabox",
        ["stratabox", "__complete", "--log-format", "j"],
    )
    .expect("__complete must bypass clap global flag parsing");
    match parsed_complete.command {
        crate::ops_cli::Commands::Complete { words: raw_words } => {
            assert_eq!(raw_words, vec!["--log-format", "j"]);
            let cands = complete_cli_words("stratabox", &raw_words);
            assert_eq!(cands.len(), 1);
            assert_eq!(cands[0].value, "json");
        }
        other => panic!("expected Complete, got {other:?}"),
    }

    let kinds = complete_cli_words("stratabox", &words(&["layer", "ls", "--kind", ""]));
    let kind_vals: Vec<&str> = kinds.iter().map(|c| c.value.as_str()).collect();
    assert_eq!(kind_vals, vec!["base", "workspace", "toolkit"]);

    let shells = complete_cli_words("stratabox", &words(&["completion", ""]));
    let shell_vals: Vec<&str> = shells.iter().map(|c| c.value.as_str()).collect();
    assert_eq!(shell_vals, vec!["bash", "zsh", "fish", "powershell"]);
}

#[test]
fn auth_precedence_and_unresponsive_server_silent_250ms_timeout() {
    let (ep, tok) = resolve_completion_auth(
        &words(&[
            "exec",
            "--endpoint=http://127.0.0.1:19999",
            "--token",
            "cli-tok",
        ]),
        Some("http://env-host:18080"),
        Some("env-tok"),
    );
    assert_eq!(ep, "http://127.0.0.1:19999");
    assert_eq!(tok, "cli-tok");

    let (ep2, tok2) = resolve_completion_auth(
        &words(&["exec"]),
        Some("http://env-host:18080"),
        Some("env-tok"),
    );
    assert_eq!(ep2, "http://env-host:18080");
    assert_eq!(tok2, "env-tok");

    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let tarpit = std::thread::spawn(move || {
        if let Ok((_stream, _peer)) = listener.accept() {
            std::thread::sleep(Duration::from_millis(600));
        }
    });

    let endpoint_url = format!("http://{addr}");
    let t0 = Instant::now();
    let res = complete_cli_words(
        "stratabox",
        &words(&["exec", "--endpoint", &endpoint_url, ""]),
    );
    let elapsed = t0.elapsed();
    assert!(
        res.is_empty(),
        "expected silent empty fallback, got {res:?}"
    );
    assert!(
        elapsed < Duration::from_millis(450),
        "expected fast ~250ms timeout fallback, took {elapsed:?}"
    );
    let _ = tarpit.join();
}
