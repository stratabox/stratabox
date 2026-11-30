//! Shell completion registration script templates (`bash`, `zsh`, `fish`, `powershell`).

use super::CompletionShell;

/// Render the shell completion registration script for `bin_name` (`stratabox` or `stratabox-daemon`).
pub fn render_completion_script(bin_name: &str, shell: CompletionShell) -> String {
    let fn_id: String = bin_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();

    match shell {
        CompletionShell::Bash => render_bash_script(bin_name, &fn_id),
        CompletionShell::Zsh => render_zsh_script(bin_name, &fn_id),
        CompletionShell::Fish => render_fish_script(bin_name, &fn_id),
        CompletionShell::Powershell => render_powershell_script(bin_name),
    }
}

fn render_bash_script(bin_name: &str, fn_id: &str) -> String {
    format!(
        r#"# bash completion for {bin_name} -*- shell-script -*-
_{fn_id}_completions() {{
    COMPREPLY=()
    local line_prefix="${{COMP_LINE:0:${{COMP_POINT}}}}"
    local -a args=()
    local word="" in_squote=0 in_dquote=0 escaped=0 started=0 i ch

    for (( i=0; i<${{#line_prefix}}; i++ )); do
        ch="${{line_prefix:i:1}}"
        if (( escaped )); then
            word+="${{ch}}"
            escaped=0
            started=1
            continue
        fi
        if [[ "${{ch}}" == "\\" ]] && (( ! in_squote )); then
            escaped=1
            started=1
            continue
        fi
        if [[ "${{ch}}" == "'" ]] && (( ! in_dquote )); then
            in_squote=$(( 1 - in_squote ))
            started=1
            continue
        fi
        if [[ "${{ch}}" == '"' ]] && (( ! in_squote )); then
            in_dquote=$(( 1 - in_dquote ))
            started=1
            continue
        fi
        if [[ "${{ch}}" =~ [[:space:]] ]] && (( ! in_squote && ! in_dquote )); then
            if (( started )); then
                args+=("${{word}}")
                word=""
                started=0
            fi
        else
            word+="${{ch}}"
            started=1
        fi
    done

    if (( started )); then
        args+=("${{word}}")
    else
        args+=("")
    fi

    local -a query_words=()
    if (( ${{#args[@]}} > 1 )); then
        query_words=("${{args[@]:1}}")
    else
        query_words=("")
    fi
    local real_cur="${{query_words[${{#query_words[@]}}-1]}}"
    local bin_exec="${{COMP_WORDS[0]:-{bin_name}}}"

    local raw_out
    raw_out="$("${{bin_exec}}" __complete "${{query_words[@]}}" 2>/dev/null)" || return 0

    local line val
    while IFS= read -r line; do
        [[ -z "${{line}}" ]] && continue
        val="${{line%%$'\t'*}}"
        if [[ "${{val}}" == "${{real_cur}}"* ]]; then
            COMPREPLY+=("${{val}}")
        fi
    done <<< "${{raw_out}}"

    local wb_breaks=""
    if [[ "${{COMP_WORDBREAKS:-}}" == *:* ]]; then
        wb_breaks+=":"
    fi
    if [[ "${{COMP_WORDBREAKS:-}}" == *=* ]]; then
        wb_breaks+="="
    fi
    if [[ -n "${{wb_breaks}}" ]]; then
        local trim_len=0 j bch
        for (( j=${{#real_cur}}-1; j>=0; j-- )); do
            bch="${{real_cur:j:1}}"
            if [[ "${{wb_breaks}}" == *"${{bch}}"* ]]; then
                trim_len=$(( j + 1 ))
                break
            fi
        done
        if (( trim_len > 0 )); then
            local wb_prefix="${{real_cur:0:${{trim_len}}}}"
            local idx
            for idx in "${{!COMPREPLY[@]}}"; do
                COMPREPLY[${{idx}}]="${{COMPREPLY[${{idx}}]#"${{wb_prefix}}"}}"
            done
        fi
    fi

    if [[ ${{#COMPREPLY[@]}} -eq 0 && "${{real_cur}}" != -* ]]; then
        compopt -o default 2>/dev/null || true
    fi
    return 0
}}

complete -o bashdefault -F _{fn_id}_completions {bin_name}
"#
    )
}

fn render_zsh_script(bin_name: &str, fn_id: &str) -> String {
    format!(
        r#"#compdef {bin_name}

_{fn_id}() {{
    local -a completions
    local -a query_words
    local bin_exec="${{words[1]:-{bin_name}}}"
    query_words=("${{words[@]:1:$((CURRENT - 1))}}")
    if (( ${{#query_words[@]}} == 0 )); then
        query_words=("")
    fi

    local raw_out line val desc escaped_val
    raw_out="$("${{bin_exec}}" __complete "${{query_words[@]}}" 2>/dev/null)"
    if [[ -n "${{raw_out}}" ]]; then
        while IFS= read -r line; do
            [[ -z "${{line}}" ]] && continue
            if [[ "${{line}}" == *$'\t'* ]]; then
                val="${{line%%$'\t'*}}"
                desc="${{line#*$'\t'}}"
                escaped_val="${{val//:/\\:}}"
                completions+=("${{escaped_val}}:${{desc}}")
            else
                val="${{line}}"
                escaped_val="${{val//:/\\:}}"
                completions+=("${{escaped_val}}")
            fi
        done <<< "${{raw_out}}"
    fi

    if (( ${{#completions[@]}} > 0 )); then
        _describe -t values '{bin_name}' completions
    else
        _files
    fi
}}

if [[ "${{zsh_eval_context[-1]}}" == loadautofunc ]]; then
    _{fn_id} "$@"
else
    compdef _{fn_id} {bin_name}
fi
"#
    )
}

fn render_fish_script(bin_name: &str, fn_id: &str) -> String {
    format!(
        r#"# fish completion for {bin_name}
function __{fn_id}_complete
    set -l tokens (commandline -cop)
    set -l cur (commandline -ct)
    set -l bin_exec {bin_name}
    if test (count $tokens) -ge 1
        set bin_exec $tokens[1]
    end
    set -l args
    if test (count $tokens) -ge 2
        set args $tokens[2..-1]
    end
    $bin_exec __complete $args "$cur" 2>/dev/null
end

complete -c {bin_name} -f -a "(__{fn_id}_complete)"
"#
    )
}

fn render_powershell_script(bin_name: &str) -> String {
    format!(
        r#"# PowerShell completion for {bin_name}
Register-ArgumentCompleter -Native -CommandName '{bin_name}' -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)
    $elements = $commandAst.CommandElements
    $binExec = if ($elements.Count -gt 0) {{ $elements[0].Value }} else {{ '{bin_name}' }}
    $argsList = @()
    for ($i = 1; $i -lt $elements.Count; $i++) {{
        $el = $elements[$i]
        if ($el.Extent.EndOffset -le $cursorPosition) {{
            $argsList += $el.ToString()
        }}
    }}
    if ($wordToComplete -eq '') {{
        $argsList += ''
    }} elseif ($argsList.Count -eq 0 -or $argsList[-1] -ne $wordToComplete) {{
        $argsList += $wordToComplete
    }}
    $lines = & $binExec __complete @argsList 2>$null
    foreach ($line in $lines) {{
        if ([string]::IsNullOrWhiteSpace($line)) {{ continue }}
        $parts = $line -split "`t", 2
        $val = $parts[0]
        $desc = if ($parts.Count -gt 1 -and $parts[1]) {{ $parts[1] }} else {{ $val }}
        [System.Management.Automation.CompletionResult]::new($val, $val, 'ParameterValue', $desc)
    }}
}}
"#
    )
}
