use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn hook_bin() -> &'static str {
    env!("CARGO_BIN_EXE_abalone-hook")
}

fn policy_01() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples/policies/01-deny-dangerous-and-unknown.cedar")
}

fn run_hook(args: &[&str], stdin: Option<&str>) -> Output {
    let mut command = Command::new(hook_bin());
    command.args(args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = command.spawn().expect("hook binary should start");
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("hook binary should exit")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn hook_allows_raw_command_with_exit_zero() {
    let policy = policy_01();
    let policy = policy.to_str().expect("utf8 path");
    let output = run_hook(&["--policy", policy], Some("ls -la\n"));
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stderr(&output).is_empty());
}

#[test]
fn hook_blocks_denied_command_with_exit_one_and_human_reason() {
    let policy = policy_01();
    let policy = policy.to_str().expect("utf8 path");
    let output = run_hook(&["--policy", policy], Some("rm -rf /tmp/x\n"));
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(err.contains("blocked"), "{err}");
    assert!(err.contains("deny-dangerous-or-unknown"), "{err}");
    assert!(err.contains("Dangerous operations"), "{err}");
}

#[test]
fn hook_accepts_claude_style_hook_json() {
    let policy = policy_01();
    let policy = policy.to_str().expect("utf8 path");
    let allowed_json = r#"{"tool_name":"Bash","tool_input":{"command":"ls -la"}}"#;
    let allowed = run_hook(&["--policy", policy], Some(allowed_json));
    assert_eq!(allowed.status.code(), Some(0), "{}", stderr(&allowed));

    let denied_json = r#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/x"}}"#;
    let denied = run_hook(&["--policy", policy], Some(denied_json));
    assert_eq!(denied.status.code(), Some(2));
    assert!(stderr(&denied).contains("Dangerous operations"));

    let claude_denied = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/x"}}"#;
    let claude_denied = run_hook(&["--policy", policy], Some(claude_denied));
    assert_eq!(claude_denied.status.code(), Some(2));
    assert!(stderr(&claude_denied).contains("Dangerous operations"));

    let non_bash_json = r#"{"tool_name":"Read","tool_input":{"file_path":"README.md"}}"#;
    let non_bash = run_hook(&["--policy", policy], Some(non_bash_json));
    assert_eq!(non_bash.status.code(), Some(0), "{}", stderr(&non_bash));
}

#[test]
fn hook_fails_closed_with_claude_blocking_exit_for_claude_errors() {
    let policy = policy_01();
    let policy = policy.to_str().expect("utf8 path");
    let missing_command = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{}}"#;
    let output = run_hook(&["--policy", policy], Some(missing_command));
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("missing string"));

    let nonexistent_policy = run_hook(
        &["--policy", "/definitely/missing/policy.cedar"],
        Some(
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        ),
    );
    assert_eq!(nonexistent_policy.status.code(), Some(2));
    assert!(stderr(&nonexistent_policy).contains("failed to read policy"));
}

#[test]
fn hook_supports_cursor_json_permission_responses() {
    let policy = policy_01();
    let policy = policy.to_str().expect("utf8 path");

    let allowed = run_hook(
        &["--policy", policy],
        Some(r#"{"command":"ls -la","cwd":"/tmp","sandbox":false}"#),
    );
    let stdout = String::from_utf8_lossy(&allowed.stdout);
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&allowed)
    );
    assert!(stdout.contains(r#""permission":"allow""#), "{stdout}");

    let denied = run_hook(
        &["--policy", policy],
        Some(r#"{"command":"rm -rf /tmp/x","cwd":"/tmp","sandbox":false}"#),
    );
    let stdout = String::from_utf8_lossy(&denied.stdout);
    assert_eq!(denied.status.code(), Some(0), "stderr: {}", stderr(&denied));
    assert!(stdout.contains(r#""permission":"deny""#), "{stdout}");
    assert!(stdout.contains("Dangerous operations"), "{stdout}");

    let pre_tool = run_hook(
        &["--policy", policy],
        Some(
            r#"{"hook_event_name":"preToolUse","tool_name":"Shell","tool_input":{"command":"rm -rf /tmp/x"}}"#,
        ),
    );
    let stdout = String::from_utf8_lossy(&pre_tool.stdout);
    assert_eq!(pre_tool.status.code(), Some(0));
    assert!(stdout.contains(r#""permission":"deny""#), "{stdout}");
}

#[test]
fn hook_supports_codex_and_gemini_shell_tool_json() {
    let policy = policy_01();
    let policy = policy.to_str().expect("utf8 path");
    for json in [
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/x"}}"#,
        r#"{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"rm -rf /tmp/x"}}"#,
    ] {
        let output = run_hook(&["--policy", policy], Some(json));
        assert_eq!(output.status.code(), Some(2), "stderr: {}", stderr(&output));
        assert!(stderr(&output).contains("Dangerous operations"));
    }
}

#[test]
fn hook_supports_command_flag_and_environment_policy() {
    let policy = policy_01();
    let output = Command::new(hook_bin())
        .env("ABALONE_POLICY", policy)
        .args(["--command", "rm -rf /tmp/x"])
        .output()
        .expect("hook binary should run");
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("Dangerous operations"));
}

#[test]
fn hook_prints_execution_issues_and_blocks_on_error() {
    let missing = run_hook(
        &["--policy", "/definitely/missing/abalone-policy.cedar"],
        Some("ls -la"),
    );
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("failed to read policy"));

    let policy = policy_01();
    let policy = policy.to_str().expect("utf8 path");
    let parse_error = run_hook(&["--policy", policy], Some("ls 'unterminated\n"));
    assert_eq!(parse_error.status.code(), Some(1));
    assert!(stderr(&parse_error).contains("execution analysis failed"));
}

#[test]
fn hook_verbose_reports_allowed_reason() {
    let policy = policy_01();
    let policy = policy.to_str().expect("utf8 path");
    let output = run_hook(&["--policy", policy, "--verbose"], Some("ls -la"));
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("allowed"), "{err}");
    assert!(err.contains("Baseline permit"), "{err}");
}
