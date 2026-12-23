//! Pre-execution hook binary for Bash/shell tool calls.
//!
//! Reads a command (raw text on stdin, `--command`, or Claude Code
//! `PreToolUse` hook JSON with `tool_input.command`), evaluates it with the
//! configured Cedar policy, and exits:
//! - for Claude Code hook JSON: `0` allows (normal permission flow continues),
//!   `2` blocks the tool call and sends the reason to stderr (which Claude Code
//!   feeds back to the model). Exit `1` is a non-blocking hook error in Claude
//!   Code, so it is never used for blocked/Claude-hook failures.
//! - for raw command input: `0` allows, `1` blocks or reports errors.
//!
//! Blocking reasons and errors are printed to stderr.

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;

use abalone::{Abalone, EnvironmentFlavor, IntentHints, ShellDialect, ValidationSpec};
use serde_json::Value;

struct Config {
    policy: Option<PathBuf>,
    shell: ShellDialect,
    flavor: EnvironmentFlavor,
    max_risk: Option<u8>,
    command: Option<String>,
    verbose: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            policy: None,
            shell: ShellDialect::Bash,
            flavor: EnvironmentFlavor::Auto,
            max_risk: None,
            command: None,
            verbose: false,
        }
    }
}

enum ParsedInput {
    Command { command: String, claude: bool },
    NotApplicable,
}

fn usage() -> &'static str {
    "Usage: abalone-hook --policy <file> [options]\n\
     \n\
     Reads a shell command from stdin (raw command text or Claude Code PreToolUse\n\
     hook JSON with tool_input.command) or from --command, evaluates it with Cedar,\n\
     and exits 0 if allowed. For Claude Code hook JSON, blocking and errors exit 2\n\
     (the Claude Code PreToolUse blocking convention); for raw command input they\n\
     exit 1. Denial details and errors are written to stderr.\n\
     \n\
     Options:\n\
       --policy <path>     Cedar policy file (or ABALONE_POLICY env var)\n\
       --shell <dialect>   sh|dash|ash|bash|zsh|fish|ksh|mksh (default bash;\n\
                           or ABALONE_SHELL)\n\
       --flavor <flavor>   auto|gnu|bsd|busybox (default auto; or ABALONE_FLAVOR)\n\
       --max-risk <0-99>   Maximum allowed risk score (or ABALONE_MAX_RISK_SCORE)\n\
       --command <string>  Command to check instead of reading stdin\n\
       -v, --verbose       Print policy feedback on allowed decisions to stderr\n\
       -h, --help          Show this help\n"
}

fn parse_args() -> Result<Option<Config>, String> {
    let mut config = Config::default();
    if let Ok(policy) = env::var("ABALONE_POLICY") {
        if !policy.is_empty() {
            config.policy = Some(PathBuf::from(policy));
        }
    }
    if let Ok(shell) = env::var("ABALONE_SHELL") {
        if !shell.is_empty() {
            config.shell = parse_shell(&shell)?;
        }
    }
    if let Ok(flavor) = env::var("ABALONE_FLAVOR") {
        if !flavor.is_empty() {
            config.flavor = EnvironmentFlavor::from_str(&flavor)
                .map_err(|e| format!("invalid ABALONE_FLAVOR `{flavor}`: {e}"))?;
        }
    }
    if let Ok(max) = env::var("ABALONE_MAX_RISK_SCORE") {
        if !max.is_empty() {
            config.max_risk = Some(parse_max_risk(&max)?);
        }
    }
    if env::var("ABALONE_VERBOSE").is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "yes")) {
        config.verbose = true;
    }

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", usage());
                return Ok(None);
            }
            "-v" | "--verbose" => config.verbose = true,
            "--policy" => {
                let value = next_value(&mut args, "--policy")?;
                config.policy = Some(PathBuf::from(value));
            }
            "--shell" => {
                let value = next_value(&mut args, "--shell")?;
                config.shell = parse_shell(&value)?;
            }
            "--flavor" => {
                let value = next_value(&mut args, "--flavor")?;
                config.flavor = EnvironmentFlavor::from_str(&value)
                    .map_err(|e| format!("invalid --flavor `{value}`: {e}"))?;
            }
            "--max-risk" => {
                let value = next_value(&mut args, "--max-risk")?;
                config.max_risk = Some(parse_max_risk(&value)?);
            }
            "--command" => {
                let value = next_value(&mut args, "--command")?;
                config.command = Some(value);
            }
            _ => {
                if let Some(value) = arg.strip_prefix("--policy=") {
                    config.policy = Some(PathBuf::from(value));
                } else if let Some(value) = arg.strip_prefix("--shell=") {
                    config.shell = parse_shell(value)?;
                } else if let Some(value) = arg.strip_prefix("--flavor=") {
                    config.flavor = EnvironmentFlavor::from_str(value)
                        .map_err(|e| format!("invalid --flavor `{value}`: {e}"))?;
                } else if let Some(value) = arg.strip_prefix("--max-risk=") {
                    config.max_risk = Some(parse_max_risk(value)?);
                } else if let Some(value) = arg.strip_prefix("--command=") {
                    config.command = Some(value.to_string());
                } else {
                    return Err(format!("unknown argument `{arg}`\n\n{}", usage()));
                }
            }
        }
    }
    Ok(Some(config))
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}\n\n{}", usage()))
}

fn parse_shell(value: &str) -> Result<ShellDialect, String> {
    ShellDialect::from_str(&value.to_ascii_lowercase())
        .map_err(|e| format!("invalid shell dialect `{value}`: {e}"))
}

fn parse_max_risk(value: &str) -> Result<u8, String> {
    let parsed: u8 = value
        .parse()
        .map_err(|_| format!("invalid --max-risk `{value}`: expected integer 0..=99"))?;
    if parsed > 99 {
        return Err(format!("invalid --max-risk `{value}`: expected 0..=99"));
    }
    Ok(parsed)
}

fn parse_input(raw: &str) -> Result<ParsedInput, (String, bool)> {
    let trimmed_start = raw.trim_start();
    if trimmed_start.is_empty() {
        return Err((
            "no command provided (expected raw command text or hook JSON on stdin, or --command)"
                .to_string(),
            false,
        ));
    }
    if trimmed_start.starts_with('{') {
        let value: Value = serde_json::from_str(trimmed_start)
            .map_err(|e| (format!("invalid hook JSON on stdin: {e}"), true))?;
        let claude = value.get("hook_event_name").is_some()
            || (value.get("tool_name").is_some() && value.get("tool_input").is_some());
        if let Some(tool) = value.get("tool_name").and_then(Value::as_str) {
            if !tool.eq_ignore_ascii_case("bash") && !tool.eq_ignore_ascii_case("shell") {
                return Ok(ParsedInput::NotApplicable);
            }
        }
        if let Some(command) = value.pointer("/tool_input/command").and_then(Value::as_str) {
            return Ok(ParsedInput::Command {
                command: command.to_string(),
                claude,
            });
        }
        if claude {
            return Err((
                "Claude hook JSON missing string `tool_input.command`".to_string(),
                true,
            ));
        }
        for key in ["command", "cmd"] {
            if let Some(command) = value.get(key).and_then(Value::as_str) {
                return Ok(ParsedInput::Command {
                    command: command.to_string(),
                    claude: false,
                });
            }
        }
        return Err((
            "hook JSON missing string `tool_input.command` or `command`".to_string(),
            claude,
        ));
    }
    Ok(ParsedInput::Command {
        command: raw.trim_end_matches(['\r', '\n']).to_string(),
        claude: false,
    })
}

struct Failure {
    message: String,
    exit_code: u8,
}

fn run() -> Result<(), Failure> {
    let Some(config) = parse_args().map_err(|message| Failure {
        message,
        exit_code: 1,
    })?
    else {
        return Ok(());
    };

    let raw_input = match config.command {
        Some(command) => command,
        None => {
            let mut input = String::new();
            io::stdin()
                .read_to_string(&mut input)
                .map_err(|e| Failure {
                    message: format!("failed to read stdin: {e}"),
                    exit_code: 1,
                })?;
            input
        }
    };

    let (command, claude) = match parse_input(&raw_input) {
        Ok(ParsedInput::Command { command, claude }) => (command, claude),
        Ok(ParsedInput::NotApplicable) => {
            if config.verbose {
                eprintln!("abalone-hook: allowed (no applicable Bash hook input)");
            }
            return Ok(());
        }
        Err((message, claude)) => {
            return Err(Failure {
                message,
                exit_code: if claude { 2 } else { 1 },
            });
        }
    };
    let failure_exit = if claude { 2 } else { 1 };

    let policy_path = config.policy.as_ref().ok_or_else(|| Failure {
        message: "missing --policy <file> (or ABALONE_POLICY)".to_string(),
        exit_code: failure_exit,
    })?;
    let policy_src = fs::read_to_string(policy_path).map_err(|e| Failure {
        message: format!("failed to read policy `{}`: {e}", policy_path.display()),
        exit_code: failure_exit,
    })?;

    let mut spec = ValidationSpec::from_policy(policy_src);
    if let Some(max) = config.max_risk {
        spec = spec.with_max_risk_score(max);
    }
    let engine = Abalone::new(spec).map_err(|e| Failure {
        message: format!("failed to load Cedar policy: {e}"),
        exit_code: failure_exit,
    })?;

    let hints = IntentHints::new().with_flavor(config.flavor);
    let result = engine
        .check_with_hints(&command, config.shell, hints)
        .map_err(|e| Failure {
            message: format!("execution analysis failed: {e}"),
            exit_code: failure_exit,
        })?;

    if result.allowed {
        if config.verbose {
            if result.explanations.is_empty() {
                eprintln!("abalone-hook: allowed");
            } else {
                eprintln!("abalone-hook: allowed ({})", result.explanations.join("; "));
            }
        }
        return Ok(());
    }

    for violation in &result.violations {
        eprintln!(
            "abalone-hook: blocked [{}]: {}",
            violation.rule, violation.detail
        );
    }
    if result.violations.is_empty() {
        eprintln!("abalone-hook: blocked by policy");
    }
    Err(Failure {
        message: String::new(),
        exit_code: failure_exit,
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            if !failure.message.is_empty() {
                eprintln!("abalone-hook: error: {}", failure.message);
            }
            ExitCode::from(failure.exit_code)
        }
    }
}
