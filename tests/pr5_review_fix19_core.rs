use std::time::{Duration, Instant};

use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, ScriptEvaluation, ShellDialect,
};

fn lower_commands(script: &str) -> Vec<CommandIntent> {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    lower_to_intent(&syntax, ShellDialect::Sh).intents
}

fn lower(script: &str) -> CommandIntent {
    let mut intents = lower_commands(script);
    assert_eq!(intents.len(), 1, "{script}: {intents:?}");
    intents.remove(0)
}

fn assert_display_forbidden_absent(
    command: &CommandIntent,
    evaluation: &ScriptEvaluation,
    forbidden: &[&str],
    script: &str,
) {
    let actions = command.describe_actions().join(" ");
    let all_actions = evaluation.all_actions.join(" ");
    for value in forbidden {
        for (label, text) in [
            ("actions", actions.as_str()),
            ("all_actions", all_actions.as_str()),
        ] {
            assert!(
                !text.contains(value),
                "{script}: {value:?} leaked into {label}: {text}"
            );
        }
        for evaluated in &evaluation.commands {
            assert!(
                evaluated
                    .actions
                    .iter()
                    .all(|action| !action.contains(value)),
                "{script}: {value:?} leaked into evaluated actions: {:?}",
                evaluated.actions
            );
        }
        for effect in &command.effects {
            let description = effect.describe();
            assert!(
                !description.contains(value),
                "{script}: {value:?} leaked into effect description: {description}"
            );
        }
    }
}

#[test]
fn combined_single_label_and_empty_port_credentials_redact_in_actions() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";

    let network_cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!("curl 'alice:{secret}@proxy:/report'"),
            vec![secret, "alice"],
            vec!["proxy:/report"],
        ),
        (
            format!("curl 'alice:{secret}@proxy:'"),
            vec![secret, "alice"],
            vec!["proxy:"],
        ),
        (
            format!("curl 'https://alice:{secret}@proxy:/report'"),
            vec![secret, "alice"],
            vec!["proxy:/report"],
        ),
        (
            format!("curl 'alice:{secret}@$SCHEME:/report'"),
            vec![secret, "alice"],
            vec![],
        ),
        (
            format!("curl 'alice:{secret}@${{SCHEME}}:/report'"),
            vec![secret, "alice"],
            vec![],
        ),
        (
            format!("curl '$SCHEME:/alice:{secret}@proxy:/report'"),
            vec![secret, "alice"],
            vec![],
        ),
        (
            format!("curl 'alice:{secret}@proxy:$PORT/report'"),
            vec![secret, "alice", "$PORT"],
            vec!["proxy"],
        ),
    ];

    for (script, forbidden, destinations) in network_cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        for destination in destinations {
            assert!(
                actions.contains(destination),
                "{script}: {destination:?} was lost: {actions}"
            );
        }
    }

    let file_cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!("alice:{secret}@proxy:/report"),
            vec![secret, "alice"],
            vec!["proxy:/report"],
        ),
        (
            format!("alice:{secret}@proxy:"),
            vec![secret, "alice"],
            vec!["proxy:"],
        ),
        (
            format!("alice:{secret}@$SCHEME:/report"),
            vec![secret, "alice"],
            vec!["/report"],
        ),
        (
            format!("alice:{secret}@${{SCHEME}}:/report"),
            vec![secret, "alice"],
            vec!["/report"],
        ),
        (
            format!("$SCHEME:/alice:{secret}@proxy:/report"),
            vec![secret, "alice"],
            vec!["proxy:/report"],
        ),
        (
            format!("https://alice:{secret}@proxy:/report"),
            vec![secret, "alice"],
            vec!["proxy:/report"],
        ),
    ];

    for (raw_path, forbidden, destinations) in file_cases {
        let script = format!("curl -o '{raw_path}' https://origin.example/source");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        for destination in destinations {
            assert!(
                actions.contains(destination),
                "{script}: {destination:?} was lost: {actions}"
            );
        }
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path == &raw_path),
            "{script}: structured path changed: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn nested_authorities_stop_before_outer_query_values_with_at_signs() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";
    let password = "PASSWORDMARKER";

    let cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!(
                "https://files.example/report?next=https://other.example&token=user@{secret}"
            ),
            vec![secret, "user@", "token=", "next="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!("https://files.example?next=https://other.example&token=user@{secret}"),
            vec![secret, "user@", "token=", "next="],
            vec!["https://files.example", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example#frag{other}&token=user@{secret}"
            ),
            vec![secret, other, "user@", "frag", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example&first=user@{other}&token=admin@{secret}"
            ),
            vec![secret, other, "user@", "admin@", "first=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://bob:{password}@other.example&token=user@{secret}"
            ),
            vec![secret, password, "bob", "user@", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
    ];

    for (raw_target, forbidden, destinations) in cases {
        let script = format!("curl '{raw_target}'");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        for destination in &destinations {
            assert!(
                actions.contains(destination),
                "{script}: {destination:?} was lost: {actions}"
            );
        }
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == &raw_target),
            "{script}: structured raw target changed: {:?}",
            command.network_targets()
        );

        let file_script = format!("curl -o '{raw_target}' https://origin.example/source");
        let file_command = lower(&file_script);
        let file_evaluation = engine.evaluate(&file_script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&file_command, &file_evaluation, &forbidden, &file_script);
        let file_actions = file_command.describe_actions().join(" ");
        for destination in &destinations {
            assert!(
                file_actions.contains(destination),
                "{file_script}: {destination:?} was lost: {file_actions}"
            );
        }
        assert!(
            file_command
                .affected_paths()
                .iter()
                .any(|path| path == &raw_target),
            "{file_script}: structured path changed: {:?}",
            file_command.affected_paths()
        );
    }
}

#[test]
fn enclosing_query_state_survives_comma_and_semicolon_nested_urls() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";

    let cases: Vec<(String, Vec<&str>)> = vec![
        (
            format!(
                "https://files.example/report?next=https://one.example/a,https://two.example/b&token={secret}"
            ),
            vec![
                "https://files.example/report",
                "https://one.example/a,https://two.example/b",
            ],
        ),
        (
            format!(
                "https://files.example/report?next=https://one.example/a;https://two.example/b&token={secret}"
            ),
            vec![
                "https://files.example/report",
                "https://one.example/a;https://two.example/b",
            ],
        ),
        (
            format!(
                "https://files.example/report?next=https://one.example/a,https://two.example/b;https://three.example/c&token={secret}"
            ),
            vec![
                "https://files.example/report",
                "https://one.example/a,https://two.example/b;https://three.example/c",
            ],
        ),
        (
            format!(
                "https://files.example/report?next=https://one.example/a?x=1,https://two.example/b&token={secret}"
            ),
            vec![
                "https://files.example/report",
                "https://one.example/a,https://two.example/b",
            ],
        ),
    ];

    for (raw_target, destinations) in cases {
        let script = format!("curl '{raw_target}'");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(
            &command,
            &evaluation,
            &[secret, "token=", "next=", "x=1"],
            &script,
        );
        let actions = command.describe_actions().join(" ");
        for destination in &destinations {
            assert!(
                actions.contains(destination),
                "{script}: {destination:?} was lost: {actions}"
            );
        }
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == &raw_target),
            "{script}: structured raw target changed: {:?}",
            command.network_targets()
        );

        let file_script = format!("curl -o '{raw_target}' https://origin.example/source");
        let file_command = lower(&file_script);
        let file_evaluation = engine.evaluate(&file_script, ShellDialect::Sh).unwrap();
        let forbidden = [secret, "token=", "next=", "x=1"];
        assert_display_forbidden_absent(&file_command, &file_evaluation, &forbidden, &file_script);
        let file_actions = file_command.describe_actions().join(" ");
        for destination in &destinations {
            assert!(
                file_actions.contains(destination),
                "{file_script}: {destination:?} was lost: {file_actions}"
            );
        }
        assert!(
            file_command
                .affected_paths()
                .iter()
                .any(|path| path == &raw_target),
            "{file_script}: structured path changed: {:?}",
            file_command.affected_paths()
        );
    }
}

#[test]
fn repeated_invalid_authority_suffix_scanning_stays_linear() {
    const COMMA_COUNT: usize = 50_000;
    const PORT_DIGITS: usize = 25_000;

    let invalid_port = format!("{}x", "9".repeat(PORT_DIGITS));
    let raw_target = format!(
        "https://files.example/{}alice@proxy:{invalid_port}",
        "a,".repeat(COMMA_COUNT)
    );
    let script = format!("curl '{raw_target}'");
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "invalid long-port authority scan took {elapsed:?}"
    );
    assert!(
        actions.contains(&raw_target),
        "invalid authority display semantics changed"
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target == &raw_target),
        "structured raw target changed"
    );

    let secret = "TOKENMARKER";
    let huge_port = "9".repeat(PORT_DIGITS);
    let redact_target = format!(
        "https://files.example/{}alice:{secret}@proxy:{huge_port}",
        "a,".repeat(COMMA_COUNT)
    );
    let script = format!("curl '{redact_target}'");
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "valid huge-port authority scan took {elapsed:?}"
    );
    assert!(
        !actions.contains(secret) && !actions.contains("alice"),
        "credential leaked from comma-separated URL path: {actions}"
    );
    assert!(
        actions.contains(&format!("proxy:{huge_port}")),
        "valid huge-port destination was lost: {actions}"
    );
}
