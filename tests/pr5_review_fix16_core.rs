use std::time::{Duration, Instant};

use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, ScriptEvaluation, ShellDialect,
};

fn lower_with(script: &str, dialect: ShellDialect) -> CommandIntent {
    let syntax = parse_script(script, dialect)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    let mut intents = lower_to_intent(&syntax, dialect).intents;
    assert_eq!(intents.len(), 1, "{script}: {intents:?}");
    intents.remove(0)
}

fn lower(script: &str) -> CommandIntent {
    lower_with(script, ShellDialect::Sh)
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
    }
}

#[test]
fn schemeless_credentials_before_nested_and_multiple_authorities_are_sanitized() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let second = "OTHERMARKER";
    let query = "QUERYMARKER";
    let fragment = "FRAGMENTMARKER";

    let script = format!("curl 'alice:{secret}@files.example/report?next=https://other.example'");
    let command = lower(&script);
    let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    assert_display_forbidden_absent(&command, &evaluation, &[secret, "alice", "next="], &script);
    for text in [
        command.describe_actions().join(" "),
        evaluation.all_actions.join(" "),
    ] {
        assert!(
            text.contains("files.example") && text.contains("other.example"),
            "{script}: sanitized destinations were lost: {text}"
        );
    }
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target.contains(secret)),
        "{script}: raw structured target contract changed: {:?}",
        command.network_targets()
    );

    let cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!(
                "curl 'alice:{secret}@files.example/report?next=https://bob:{second}@other.example/path?token={query}#{fragment}'"
            ),
            vec![secret, second, query, fragment, "alice", "bob", "next=", "token="],
            vec!["files.example/report", "other.example"],
        ),
        (
            format!("curl 'alice:{secret}@files.example/report#next=https://other.example'"),
            vec![secret, "alice", "next="],
            vec!["files.example/report", "other.example"],
        ),
        (
            format!("curl 'alice:{secret}@files.example?token={query}'"),
            vec![secret, query, "alice", "token="],
            vec!["files.example"],
        ),
        (
            format!("curl 'alice:{secret}@files.example/report/extra?token={query}'"),
            vec![secret, query, "alice", "token="],
            vec!["files.example/report/extra"],
        ),
        (
            format!("curl 'alice:{secret}@one.example/a,bob:{second}@two.example/b'"),
            vec![secret, second, "alice", "bob"],
            vec!["one.example/a", "two.example/b"],
        ),
        (
            format!("curl 'alice:{secret}@one.example/a;bob:{second}@two.example/b'"),
            vec![secret, second, "alice", "bob"],
            vec!["one.example/a", "two.example/b"],
        ),
        (
            format!(
                "curl 'https://u:first@one.example/a,alice:{secret}@two.example/b?next=https://other.example'"
            ),
            vec!["first@one", secret, "alice", "next="],
            vec!["one.example/a", "two.example/b", "other.example"],
        ),
    ];
    for (script, forbidden, destinations) in cases {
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
}

#[test]
fn repeated_dynamic_scheme_tokens_are_scan_bounded_and_redacted() {
    const COUNT: usize = 50_000;
    let tokens = "${x}".repeat(COUNT);
    let script = format!("npm config set message '{tokens}://u:p@h'");
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();

    let start = Instant::now();
    let command = lower(&script);
    let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "repeated dynamic scheme tokens took {elapsed:?}"
    );

    let actions = command.describe_actions().join(" ");
    let all_actions = evaluation.all_actions.join(" ");
    for text in [actions.as_str(), all_actions.as_str()] {
        assert!(!text.contains("u:p"), "credential leaked into actions");
    }
    assert!(
        !format!("{command:?}").contains("u:p"),
        "credential leaked into command fields"
    );
    assert!(
        command
            .positional_args
            .iter()
            .all(|arg| !arg.contains("u:p")),
        "credential leaked into positional args"
    );
    assert!(
        command
            .network_targets()
            .iter()
            .all(|target| !target.contains("u:p")),
        "credential leaked into network targets"
    );

    let file_tokens = "${x}".repeat(5_000);
    let file_script = format!("curl -o '{file_tokens}://u:p@h' https://files.example");
    let file_command = lower(&file_script);
    let file_actions = file_command.describe_actions().join(" ");
    assert!(
        !file_actions.contains("u:p"),
        "dynamic scheme credential leaked into file actions"
    );
    assert!(
        file_actions.contains("://h"),
        "dynamic scheme destination was lost from file actions"
    );
}

#[test]
fn file_action_descriptions_redact_separator_and_nested_urls() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let second = "OTHERMARKER";
    let query = "QUERYMARKER";

    let cases: Vec<(String, String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!(
                "https://u:first@one.example/a,https://alice:{secret}@two.example/b"
            ),
            format!(
                "curl -o 'https://u:first@one.example/a,https://alice:{secret}@two.example/b' https://files.example"
            ),
            vec!["first@one", "alice", secret],
            vec!["https://one.example/a", "https://two.example/b"],
        ),
        (
            format!(
                "https://u:first@one.example/a;https://alice:{secret}@two.example/b"
            ),
            format!(
                "curl -o 'https://u:first@one.example/a;https://alice:{secret}@two.example/b' https://files.example"
            ),
            vec!["first@one", "alice", secret],
            vec!["https://one.example/a", "https://two.example/b"],
        ),
        (
            format!(
                "https://u:first@one.example/a;https://alice:{secret}@two.example/b,https://bob:{second}@three.example/c"
            ),
            format!(
                "curl -o 'https://u:first@one.example/a;https://alice:{secret}@two.example/b,https://bob:{second}@three.example/c' https://files.example"
            ),
            vec!["first@one", "alice", secret, "bob", second],
            vec![
                "https://one.example/a",
                "https://two.example/b",
                "https://three.example/c",
            ],
        ),
        (
            format!(
                "https://u:first@one.example/a?token={query},https://alice:{secret}@two.example/b?token={second}"
            ),
            format!(
                "curl -o 'https://u:first@one.example/a?token={query},https://alice:{secret}@two.example/b?token={second}' https://files.example"
            ),
            vec!["first@one", secret, second, query, "token="],
            vec!["https://one.example/a", "https://two.example/b"],
        ),
        (
            format!(
                "https://u:first@one.example/a?next=https://alice:{secret}@two.example/b"
            ),
            format!(
                "curl -o 'https://u:first@one.example/a?next=https://alice:{secret}@two.example/b' https://files.example"
            ),
            vec!["first@one", "alice", secret, "next="],
            vec!["https://one.example/a", "https://two.example/b"],
        ),
        (
            format!(
                "https://u:first@one.example/a/https://alice:{secret}@two.example/b,https://bob:{second}@three.example/c"
            ),
            format!(
                "curl -o 'https://u:first@one.example/a/https://alice:{secret}@two.example/b,https://bob:{second}@three.example/c' https://files.example"
            ),
            vec!["first@one", "alice", secret, "bob", second],
            vec![
                "https://one.example/a",
                "https://two.example/b",
                "https://three.example/c",
            ],
        ),
    ];

    for (raw_path, script, forbidden, destinations) in cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        for effect in &command.effects {
            let description = effect.describe();
            for value in &forbidden {
                assert!(
                    !description.contains(value),
                    "{script}: {value:?} leaked into effect description: {description}"
                );
            }
        }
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

    for (raw_path, preserved) in [
        ("/srv/a,b@c/report", "/srv/a,b@c/report"),
        (
            "/srv/alice@files.example/report",
            "/srv/alice@files.example/report",
        ),
        ("alice:secret@file", "alice:secret@file"),
        ("report@2024.txt", "report@2024.txt"),
        ("https://u:first@one.example/a,b", "https://one.example/a,b"),
    ] {
        let script = format!("curl -o '{raw_path}' https://files.example");
        let command = lower(&script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(preserved),
            "{script}: path with comma was not preserved sensibly: {actions}"
        );
        assert!(
            !actions.contains("first@one"),
            "{script}: credential leaked: {actions}"
        );
        assert!(
            command.affected_paths().iter().any(|path| path == raw_path),
            "{script}: structured path changed: {:?}",
            command.affected_paths()
        );
    }
}
