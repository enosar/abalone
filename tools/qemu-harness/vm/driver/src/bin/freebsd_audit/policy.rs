//! Static-only policy and builtin probes; no command is ever spawned here.
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use abalone::catalog::{
    SHELL_ASH_BUILTINS, SHELL_BASH_BUILTINS, SHELL_BUILTINS, SHELL_SH_BUILTINS, SHELL_ZSH_BUILTINS,
};
use abalone::{Abalone, CheckResult, EnvironmentFlavor, IntentHints, ReasonCode, ShellDialect};

use super::{Result, BASELINE, FORBID, READONLY};

pub const POLICY_COUNT: usize = 103;
pub const BUILTIN_PAIRS: usize = 367;
pub const BUILTIN_NAMES: usize = 119;

pub struct Policy {
    pub name: String,
    pub family: &'static str,
    pub source: String,
    pub engine: Abalone,
}

fn family(number: usize) -> &'static str {
    match number {
        1..=10 => "baseline",
        12..=21 => "readonly",
        22..=31 => "path",
        32..=41 => "canonical",
        42..=51 => "network",
        52..=61 => "syntax",
        62..=71 => "wrapper",
        72..=81 => "workaround",
        82..=86 => "risk",
        87..=91 => "complex",
        _ => "environment",
    }
}

// Names are pinned to make_policies.py, including its intentional p011 gap.
fn expected_name(number: usize) -> Option<String> {
    let suffix = match number {
        1 => "baseline_allow_all".into(),
        2..=10 => format!("baseline_deny_{number}"),
        12..=21 => format!(
            "readonly_risk_{}",
            [15, 20, 25, 30, 35, 40, 45, 50, 60, 75][number - 12]
        ),
        22..=31 => format!("path_protect_{number}"),
        32..=41 => format!(
            "canonical_{}",
            [
                "forbid-write",
                "forbid-delete",
                "forbid-execute",
                "forbid-read",
                "forbid-unresolved",
                "forbid-incomplete",
                "forbid-uncertain-routing",
                "forbid-target-write-out",
                "forbid-exact-tee",
                "forbid-op-target-result"
            ][number - 32]
        ),
        42..=51 => format!("network_rule_{number}"),
        52..=61 => format!("syntax_sandbox_{number}"),
        62..=71 => format!("wrapper_rule_{number}"),
        72..=81 => format!("workaround_rule_{number}"),
        82..=86 => format!("risk_threshold_{}", [20, 40, 60, 80, 95][number - 82]),
        87..=91 => format!(
            "complex_{}",
            [
                "syntax_execute_read",
                "readonly_layered",
                "canonical_network_path",
                "program_allowlist_flags",
                "strict_sandbox"
            ][number - 87]
        ),
        92..=101 => [
            "env_preload_deny",
            "env_path_deny",
            "env_shell_startup_deny",
            "env_interpreter_deny",
            "env_git_ssh_deny",
            "env_proxy_cloud_deny",
            "env_wrapper_deny",
            "env_readonly_permit",
            "env_network_combined",
            "env_hardened",
        ][number - 92]
            .into(),
        _ => return None,
    };
    Some(format!("p{number:03}_{suffix}.cedar"))
}

pub fn load(directory: &Path) -> Result<Vec<Policy>> {
    let mut files = Vec::new();
    let mut numbers = BTreeSet::new();
    for entry in fs::read_dir(directory)
        .map_err(|e| format!("read policies {}: {e}", directory.display()))?
    {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_type().map_err(|e| e.to_string())?.is_file() {
            return Err("policy directory must contain only regular Cedar files".into());
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 policy name")?;
        let bytes = name.as_bytes();
        if bytes.len() < 12
            || bytes[0] != b'p'
            || bytes[4] != b'_'
            || !name.ends_with(".cedar")
            || !bytes.iter().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'_' | b'.' | b'-')
            })
        {
            return Err(format!("unexpected generated policy filename {name:?}"));
        }
        let number = name[1..4]
            .parse::<usize>()
            .map_err(|_| "invalid policy number")?;
        if expected_name(number).as_deref() != Some(name.as_str()) || !numbers.insert(number) {
            return Err(format!("unexpected or duplicate policy number {number}"));
        }
        let source = fs::read_to_string(entry.path()).map_err(|e| format!("read {name}: {e}"))?;
        files.push((name, family(number), source));
    }
    if numbers.len() != 100 {
        return Err(format!(
            "expected exactly 100 generated policies, got {}",
            numbers.len()
        ));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut policies = Vec::with_capacity(POLICY_COUNT);
    for (name, source) in [
        ("audit-baseline", BASELINE),
        ("audit-readonly", READONLY),
        ("audit-forbid", FORBID),
    ] {
        policies.push(Policy {
            name: name.into(),
            family: "oracle",
            source: source.into(),
            engine: Abalone::from_cedar_policy(source).map_err(|e| e.to_string())?,
        });
    }
    for (name, family, source) in files {
        let engine = Abalone::from_cedar_policy(&source).map_err(|e| format!("{name}: {e}"))?;
        policies.push(Policy {
            name,
            family,
            source,
            engine,
        });
    }
    Ok(policies)
}

pub fn checked(policy: &Policy, script: &str, dialect: ShellDialect) -> Result<CheckResult> {
    let hints = IntentHints::new().with_flavor(EnvironmentFlavor::Bsd);
    let checked = policy
        .engine
        .check_with_hints(script, dialect, hints)
        .map_err(|e| format!("{}: check: {e}", policy.name))?;
    let evaluated = policy
        .engine
        .evaluate_with_hints(script, dialect, hints)
        .map_err(|e| format!("{}: evaluate: {e}", policy.name))?;
    let diagnostic = checked
        .reasons
        .iter()
        .chain(evaluated.reasons.iter())
        .chain(
            evaluated
                .commands
                .iter()
                .flat_map(|command| &command.reasons),
        )
        .any(|reason| {
            matches!(
                reason.code,
                ReasonCode::ExecuteEvaluationDiagnostic | ReasonCode::SyntaxEvaluationDiagnostic
            )
        });
    if diagnostic {
        return Err(format!(
            "{}: Cedar evaluation diagnostic (not an ordinary denial)",
            policy.name
        ));
    }
    if checked.allowed != evaluated.allowed || checked.intent_ir != evaluated.intent_ir {
        return Err(format!("{}: check/evaluate disagreement", policy.name));
    }
    Ok(checked)
}

pub fn builtin_sets() -> Vec<(&'static str, ShellDialect, Vec<&'static str>)> {
    let mut sets = Vec::new();
    for (name, dialect) in [
        ("sh", ShellDialect::Sh),
        ("dash", ShellDialect::Dash),
        ("ksh", ShellDialect::Ksh),
        ("mksh", ShellDialect::Mksh),
    ] {
        let names = SHELL_SH_BUILTINS
            .iter()
            .copied()
            .chain(["echo", "printf"])
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        sets.push((name, dialect, names));
    }
    sets.push(("ash", ShellDialect::Ash, SHELL_ASH_BUILTINS.to_vec()));
    sets.push(("bash", ShellDialect::Bash, SHELL_BASH_BUILTINS.to_vec()));
    sets.push(("zsh", ShellDialect::Zsh, SHELL_ZSH_BUILTINS.to_vec()));
    sets
}

pub fn builtin_script(name: &str) -> String {
    match name {
        "." => ". /dev/null",
        "[" => "[ -f /etc/passwd ]",
        "[[" | "]]" => "[[ -f /etc/passwd ]]",
        "alias" => "alias ll='ls -l'",
        "break" => "for x in 1; do break; done",
        "builtin" => "builtin true",
        "cd" => "cd /",
        "chdir" => "chdir /",
        "command" => "command true",
        "complete" => "complete -W 'a b' foo",
        "continue" => "for x in 1; do continue; done",
        "declare" => "declare -r x=1",
        "echo" => "echo ok",
        "enable" => "enable -n true",
        "eval" => "eval true",
        "exec" => "exec true",
        "exit" => "exit 0",
        "export" => "export X=1",
        "float" => "float x=1.0",
        "getopts" => "getopts ab opt",
        "help" => "help true",
        "history" => "history -c",
        "integer" => "integer x=1",
        "kill" => "kill -0 $$",
        "let" => "let x=1+1",
        "local" => "local x=1",
        "mapfile" => "mapfile -t arr < /dev/null",
        "print" => "print ok",
        "printf" => "printf '%s\\n' ok",
        "read" => "read -r line < /dev/null",
        "readarray" => "readarray -t arr < /dev/null",
        "readonly" => "readonly x=1",
        "return" => "return 0",
        "set" => "set -e",
        "shopt" => "shopt -s",
        "source" => "source /dev/null",
        "test" => "test -f /etc/passwd",
        "trap" => "trap \"$CLEANUP\" INT",
        "type" => "type true",
        "typeset" => "typeset x=1",
        "ulimit" => "ulimit -n",
        "umask" => "umask 022",
        "unalias" => "unalias ll",
        "unset" => "unset X",
        other => other,
    }
    .into()
}

pub fn builtins(policies: &[Policy]) -> Result<()> {
    let sets = builtin_sets();
    let names = sets
        .iter()
        .flat_map(|(_, _, names)| names.iter().copied())
        .collect::<BTreeSet<_>>();
    let pairs: usize = sets.iter().map(|(_, _, names)| names.len()).sum();
    if pairs != BUILTIN_PAIRS
        || names.len() != BUILTIN_NAMES
        || SHELL_BUILTINS.iter().any(|name| !names.contains(name))
    {
        return Err(format!(
            "builtin catalog drift: {pairs} pairs, {} names",
            names.len()
        ));
    }
    for (shell, dialect, names) in &sets {
        let mut allowed = 0;
        let mut denied = 0;
        for name in names {
            let script = builtin_script(name);
            for policy in policies {
                let result = checked(policy, &script, *dialect)
                    .map_err(|e| format!("builtin {shell}/{name}: {e}"))?;
                if result.allowed {
                    allowed += 1;
                } else {
                    denied += 1;
                }
            }
        }
        println!(
            "BUILTIN_SUMMARY\tshell={shell}\tmode=static-only\tpairs={}\tchecks={}\tallow={allowed}\tdeny={denied}\terror=0",
            names.len(),
            names.len() * policies.len()
        );
    }
    println!(
        "BUILTIN_SUMMARY\tpairs={pairs}\tnames={}\tpolicies={}\terrors=0\tmissing=0\texecuted=0",
        names.len(),
        policies.len()
    );
    Ok(())
}
