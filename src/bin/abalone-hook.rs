//! Pre-execution hook binary for Bash/shell tool calls.
//!
//! Reads a command (raw text on stdin, `--command`, or agent hook JSON) and
//! evaluates it with the configured Cedar policy, adapting exit/output behavior
//! to the calling harness:
//! - Claude Code / Codex / Gemini CLI hook JSON: exit `0` allows; exit `2`
//!   blocks or reports errors with the reason on stderr.
//! - Cursor `beforeShellExecution` / `preToolUse` JSON: print Cursor's JSON
//!   permission response (`allow` or `deny` with messages) and exit `0`.
//! - Raw command input: exit `0` allows; exit `1` blocks or reports errors.
//!
//! Blocking reasons and errors are written to stderr for exit-code harnesses and
//! to Cursor's JSON messages for Cursor.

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Harness {
    Raw,
    HookExit2,
    Cursor,
}

enum ParsedInput {
    Command { command: String, harness: Harness },
    NotApplicable,
}

enum FailureKind {
    Error(String),
    Blocked(Vec<String>),
}

struct Failure {
    kind: FailureKind,
    harness: Harness,
}

impl Failure {
    fn error(message: impl Into<String>, harness: Harness) -> Self {
        Self {
            kind: FailureKind::Error(message.into()),
            harness,
        }
    }
}

fn usage() -> &'static str {
    "Usage: abalone-hook --policy <file> [options]\n\
     \n\
     Reads a shell command from stdin (raw command text or agent hook JSON) or from\n\
     --command, evaluates it with Cedar, and reports allowed/blocked.\n\
     Supported hook JSON: Claude Code PreToolUse, OpenAI Codex PreToolUse, Cursor\n\
     beforeShellExecution/preToolUse, and Gemini CLI BeforeTool.\n\
     \n\
     Exit behavior:\n\
       - Claude Code / Codex / Gemini hook JSON: 0 allowed, 2 blocked/error (stderr)\n\
       - Cursor hook JSON: JSON permission response on stdout, exit 0\n\
       - Raw command input: 0 allowed, 1 blocked/error (stderr)\n\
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

fn is_shell_tool(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "bash" | "shell" | "run_shell_command"
    )
}

fn parse_input(raw: &str) -> Result<ParsedInput, Failure> {
    let trimmed_start = raw.trim_start();
    if trimmed_start.is_empty() {
        return Err(Failure::error(
            "no command provided (expected raw command text or hook JSON on stdin, or --command)",
            Harness::Raw,
        ));
    }
    if trimmed_start.starts_with('{') {
        let value: Value = serde_json::from_str(trimmed_start).map_err(|e| {
            Failure::error(
                format!("invalid hook JSON on stdin: {e}"),
                Harness::HookExit2,
            )
        })?;
        let event = value.get("hook_event_name").and_then(Value::as_str);
        let is_cursor = value.get("cursor_version").is_some()
            || event.is_some_and(|event| matches!(event, "preToolUse" | "beforeShellExecution"))
            || (event.is_none() && value.get("command").is_some_and(Value::is_string));
        let harness = if is_cursor {
            Harness::Cursor
        } else if event.is_some()
            || (value.get("tool_name").is_some() && value.get("tool_input").is_some())
        {
            Harness::HookExit2
        } else {
            Harness::Raw
        };

        if let Some(tool) = value.get("tool_name").and_then(Value::as_str) {
            if !is_shell_tool(tool) {
                return Ok(ParsedInput::NotApplicable);
            }
        }
        if let Some(command) = value.pointer("/tool_input/command").and_then(Value::as_str) {
            return Ok(ParsedInput::Command {
                command: command.to_string(),
                harness,
            });
        }
        if let Some(command) = value.get("command").and_then(Value::as_str) {
            return Ok(ParsedInput::Command {
                command: command.to_string(),
                harness,
            });
        }
        if harness != Harness::Raw {
            return Err(Failure::error(
                "hook JSON missing string `tool_input.command` (or `command`)",
                harness,
            ));
        }
        for key in ["cmd"] {
            if let Some(command) = value.get(key).and_then(Value::as_str) {
                return Ok(ParsedInput::Command {
                    command: command.to_string(),
                    harness: Harness::Raw,
                });
            }
        }
        return Err(Failure::error(
            "hook JSON missing string `tool_input.command` or `command`",
            Harness::Raw,
        ));
    }
    Ok(ParsedInput::Command {
        command: raw.trim_end_matches(['\r', '\n']).to_string(),
        harness: Harness::Raw,
    })
}

fn emit_cursor_deny(message: &str) {
    let user_message = "Command blocked by abalone policy";
    let response = serde_json::json!({
        "permission": "deny",
        "user_message": user_message,
        "agent_message": message,
    });
    println!("{response}");
}

fn run() -> Result<(), Failure> {
    let Some(config) = parse_args().map_err(|message| Failure::error(message, Harness::Raw))?
    else {
        return Ok(());
    };

    let raw_input = match config.command {
        Some(command) => command,
        None => {
            let mut input = String::new();
            io::stdin()
                .read_to_string(&mut input)
                .map_err(|e| Failure::error(format!("failed to read stdin: {e}"), Harness::Raw))?;
            input
        }
    };

    let (command, harness) = match parse_input(&raw_input)? {
        ParsedInput::Command { command, harness } => (command, harness),
        ParsedInput::NotApplicable => {
            if config.verbose {
                eprintln!("abalone-hook: allowed (no applicable shell hook input)");
            }
            return Ok(());
        }
    };

    let policy_path = config
        .policy
        .as_ref()
        .ok_or_else(|| Failure::error("missing --policy <file> (or ABALONE_POLICY)", harness))?;
    let policy_src = fs::read_to_string(policy_path).map_err(|e| {
        Failure::error(
            format!("failed to read policy `{}`: {e}", policy_path.display()),
            harness,
        )
    })?;

    let mut spec = ValidationSpec::from_policy(policy_src);
    if let Some(max) = config.max_risk {
        spec = spec.with_max_risk_score(max);
    }
    let engine = Abalone::new(spec)
        .map_err(|e| Failure::error(format!("failed to load Cedar policy: {e}"), harness))?;

    let hints = IntentHints::new().with_flavor(config.flavor);
    let result = engine
        .check_with_hints(&command, config.shell, hints)
        .map_err(|e| Failure::error(format!("execution analysis failed: {e}"), harness))?;

    if result.allowed {
        match harness {
            Harness::Cursor => println!(r#"{{"permission":"allow"}}"#),
            Harness::Raw | Harness::HookExit2 => {
                if config.verbose {
                    if result.explanations.is_empty() {
                        eprintln!("abalone-hook: allowed");
                    } else {
                        eprintln!("abalone-hook: allowed ({})", result.explanations.join("; "));
                    }
                }
            }
        }
        return Ok(());
    }

    let mut reasons: Vec<String> = result
        .violations
        .iter()
        .map(|violation| {
            format!(
                "abalone-hook: blocked [{}]: {}",
                violation.rule, violation.detail
            )
        })
        .collect();
    if reasons.is_empty() {
        reasons.push("abalone-hook: blocked by policy".to_string());
    }

    match harness {
        Harness::Cursor => {
            emit_cursor_deny(&reasons.join("\n"));
            Ok(())
        }
        Harness::Raw | Harness::HookExit2 => Err(Failure {
            kind: FailureKind::Blocked(reasons),
            harness,
        }),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => match failure.kind {
            FailureKind::Blocked(lines) => match failure.harness {
                Harness::Raw => {
                    for line in lines {
                        eprintln!("{line}");
                    }
                    ExitCode::from(1)
                }
                Harness::HookExit2 => {
                    for line in lines {
                        eprintln!("{line}");
                    }
                    ExitCode::from(2)
                }
                Harness::Cursor => {
                    emit_cursor_deny(&lines.join("\n"));
                    ExitCode::SUCCESS
                }
            },
            FailureKind::Error(message) => match failure.harness {
                Harness::Raw => {
                    eprintln!("abalone-hook: error: {message}");
                    ExitCode::from(1)
                }
                Harness::HookExit2 => {
                    eprintln!("abalone-hook: error: {message}");
                    ExitCode::from(2)
                }
                Harness::Cursor => {
                    emit_cursor_deny(&format!("abalone-hook error: {message}"));
                    ExitCode::SUCCESS
                }
            },
        },
    }
}
