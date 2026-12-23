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
fn pathless_nested_urls_redact_outer_and_nested_query_parameters() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let nested = "NESTEDMARKER";
    let fragment = "FRAGMENTMARKER";
    let password = "PASSWORDMARKER";

    let network_cases: Vec<(String, String, Vec<&str>, Vec<&str>)> = vec![
        (
            "curl 'https://files.example/report?next=https://other.example&token=TOKENMARKER'"
                .to_string(),
            "https://files.example/report?next=https://other.example&token=TOKENMARKER".to_string(),
            vec![secret, "next=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=https://other.example?nested={nested}&token={secret}'"
            ),
            format!(
                "https://files.example/report?next=https://other.example?nested={nested}&token={secret}"
            ),
            vec![secret, nested, "next=", "nested=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=https://other.example#{fragment}&token={secret}'"
            ),
            format!(
                "https://files.example/report?next=https://other.example#{fragment}&token={secret}"
            ),
            vec![secret, fragment, "next=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=https://other.example&redirect=https://third.example/docs&token={secret}'"
            ),
            format!(
                "https://files.example/report?next=https://other.example&redirect=https://third.example/docs&token={secret}"
            ),
            vec![secret, "next=", "redirect=", "token="],
            vec![
                "https://files.example/report",
                "https://other.example",
                "https://third.example/docs",
            ],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=https://other.example;token={secret}'"
            ),
            format!(
                "https://files.example/report?next=https://other.example;token={secret}"
            ),
            vec![secret, "next=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=https://bob:{password}@other.example&token={secret}'"
            ),
            format!(
                "https://files.example/report?next=https://bob:{password}@other.example&token={secret}"
            ),
            vec![secret, password, "bob", "next=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
    ];

    for (script, raw_target, forbidden, destinations) in network_cases {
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
                .network_targets()
                .iter()
                .any(|target| target == &raw_target),
            "{script}: structured raw target changed: {:?}",
            command.network_targets()
        );
    }

    let file_bases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            "https://files.example/report?next=https://other.example&token=TOKENMARKER"
                .to_string(),
            vec![secret, "next=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example?nested={nested}&token={secret}"
            ),
            vec![secret, nested, "next=", "nested=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example#{fragment}&token={secret}"
            ),
            vec![secret, fragment, "next=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example&redirect=https://third.example/docs&token={secret}"
            ),
            vec![secret, "next=", "redirect=", "token="],
            vec![
                "https://files.example/report",
                "https://other.example",
                "https://third.example/docs",
            ],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example;token={secret}"
            ),
            vec![secret, "next=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://bob:{password}@other.example&token={secret}"
            ),
            vec![secret, password, "bob", "next=", "token="],
            vec!["https://files.example/report", "https://other.example"],
        ),
    ];

    for (raw_path, forbidden, destinations) in file_bases {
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
fn schemeless_credentials_redact_single_label_hosts_and_empty_ports() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";

    let network_cases: Vec<(String, String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!("curl --proxy 'alice:{secret}@proxy' https://files.example"),
            format!("alice:{secret}@proxy"),
            vec![secret, "alice"],
            vec!["proxy", "https://files.example"],
        ),
        (
            format!("curl 'alice:{secret}@proxy'"),
            format!("alice:{secret}@proxy"),
            vec![secret, "alice"],
            vec!["proxy"],
        ),
        (
            format!("curl 'alice:{secret}@files.example:/report'"),
            format!("alice:{secret}@files.example:/report"),
            vec![secret, "alice"],
            vec!["files.example:/report"],
        ),
        (
            format!("curl 'alice:{secret}@files.example:'"),
            format!("alice:{secret}@files.example:"),
            vec![secret, "alice"],
            vec!["files.example:"],
        ),
        (
            "curl 'alice@proxy'".to_string(),
            "alice@proxy".to_string(),
            vec!["alice"],
            vec!["proxy"],
        ),
        (
            format!("curl 'alice:{secret}@one.example/a,bob:{other}@proxy/b'"),
            format!("alice:{secret}@one.example/a,bob:{other}@proxy/b"),
            vec![secret, other, "alice", "bob"],
            vec!["one.example/a", "proxy/b"],
        ),
        (
            format!("curl 'alice:{secret}@one.example/a,bob:{other}@files.example:/report'"),
            format!("alice:{secret}@one.example/a,bob:{other}@files.example:/report"),
            vec![secret, other, "alice", "bob"],
            vec!["one.example/a", "files.example:/report"],
        ),
    ];

    for (script, raw_target, forbidden, destinations) in network_cases {
        let commands = lower_commands(&script);
        assert!(!commands.is_empty(), "{script}: no intents");
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        let mut actions_text = String::new();
        for command in &commands {
            assert_display_forbidden_absent(command, &evaluation, &forbidden, &script);
            let actions = command.describe_actions().join(" ");
            if command.program == "curl" {
                assert!(
                    command
                        .network_targets()
                        .iter()
                        .any(|target| target == &raw_target),
                    "{script}: structured raw target changed: {:?}",
                    command.network_targets()
                );
            }
            actions_text.push(' ');
            actions_text.push_str(&actions);
        }
        for destination in destinations {
            assert!(
                actions_text.contains(destination),
                "{script}: {destination:?} was lost: {actions_text}"
            );
        }
    }

    for (raw_path, expected_display) in [
        (
            format!("https://alice:{secret}@proxy/report"),
            "https://proxy/report".to_string(),
        ),
        (
            format!("https://alice:{secret}@files.example:/report"),
            "https://files.example:/report".to_string(),
        ),
    ] {
        let script = format!("curl -o '{raw_path}' https://origin.example/source");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &[secret, "alice"], &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(&expected_display),
            "{script}: sanitized file destination was lost: {actions}"
        );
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
        (
            "/srv/alice@files.example/report",
            "/srv/alice@files.example/report",
        ),
        ("alice:secret@file", "alice:secret@file"),
        ("report@2024.txt", "report@2024.txt"),
    ] {
        let script = format!("curl -o '{raw_path}' https://origin.example/source");
        let command = lower(&script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(preserved),
            "{script}: ordinary file path was over-redacted: {actions}"
        );
        assert!(
            command.affected_paths().iter().any(|path| path == raw_path),
            "{script}: structured path changed: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn comma_separated_url_paths_stay_linear_and_redact() {
    const COUNT: usize = 50_000;
    let suffix = "a,".repeat(COUNT);
    let raw_target = format!("https://files.example/{suffix}");
    let script = format!("curl '{raw_target}'");

    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "comma-separated URL path scan took {elapsed:?}"
    );
    assert!(
        actions.contains(&raw_target),
        "URL path display semantics changed"
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target == &raw_target),
        "structured raw target changed"
    );

    let secret = "TOKENMARKER";
    let redact_target = format!("https://files.example/{suffix}alice:{secret}@proxy");
    let script = format!("curl '{redact_target}'");
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "comma-separated URL credential scan took {elapsed:?}"
    );
    assert!(
        !actions.contains(secret) && !actions.contains("alice"),
        "credential leaked from comma-separated URL path: {actions}"
    );
    assert!(
        actions.contains("proxy"),
        "redacted destination was lost: {actions}"
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target == &redact_target),
        "structured raw target changed: {:?}",
        command.network_targets()
    );
}

#[test]
fn dynamic_one_slash_proxy_schemes_redact_userinfo() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";

    let scripts = [
        format!(
            "curl --proxy \"$(printf https):/alice:{secret}@proxy.example\" https://files.example"
        ),
        format!(
            "curl --proxy \"`printf https`:/alice:{secret}@proxy.example\" https://files.example"
        ),
        format!("curl --proxy '$(...):/alice:{secret}@proxy.example' https://files.example"),
        format!("curl --proxy '`...`:/alice:{secret}@proxy.example' https://files.example"),
        format!("curl --proxy '`...`://alice:{secret}@proxy.example' https://files.example"),
        format!("curl --proxy '`SCHEME`:/alice:{secret}@proxy.example' https://files.example"),
        format!("curl --proxy '$SCHEME:/alice:{secret}@proxy.example' https://files.example"),
        format!("curl --proxy '${{SCHEME}}:/alice:{secret}@proxy.example' https://files.example"),
        format!(
            "curl --proxy \"$(printf https)://alice:{secret}@proxy.example\" https://files.example"
        ),
        format!("curl --proxy '$SCHEME://alice:{secret}@proxy.example' https://files.example"),
        format!("curl --proxy '${{SCHEME}}://alice:{secret}@proxy.example' https://files.example"),
    ];

    for script in scripts {
        let commands = lower_commands(&script);
        assert!(!commands.is_empty(), "{script}: no intents");
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        let mut actions_text = String::new();
        for command in &commands {
            assert_display_forbidden_absent(command, &evaluation, &[secret, "alice"], &script);
            let actions = command.describe_actions().join(" ");
            actions_text.push(' ');
            actions_text.push_str(&actions);
            if command.program == "curl" {
                assert!(
                    command
                        .network_targets()
                        .iter()
                        .any(|target| target.contains(secret)),
                    "{script}: structured raw target changed: {:?}",
                    command.network_targets()
                );
            }
        }
        assert!(
            actions_text.contains("proxy.example"),
            "{script}: sanitized destination was lost: {actions_text}"
        );
    }

    for scheme in ["$(...)", "`...`", "$SCHEME", "${SCHEME}"] {
        for delimiter in [":/", "://"] {
            let raw_target = format!("{scheme}{delimiter}alice:{secret}@proxy.example");
            let script = format!("curl -o '{raw_target}' https://origin.example/source");
            let command = lower(&script);
            let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
            assert_display_forbidden_absent(&command, &evaluation, &[secret, "alice"], &script);
            let actions = command.describe_actions().join(" ");
            assert!(
                actions.contains("proxy.example"),
                "{script}: sanitized file destination was lost: {actions}"
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .any(|path| path == &raw_target),
                "{script}: structured path changed: {:?}",
                command.affected_paths()
            );
        }
    }

    for script in [
        "curl --proxy 'repo.example:/proxy' https://files.example",
        "curl --proxy 'a.b:/alice:password@proxy.example' https://files.example",
    ] {
        let command = lower(script);
        let actions = command.describe_actions().join(" ");
        assert!(
            !actions.contains("repo.example://proxy") && !actions.contains("a.b://proxy.example"),
            "{script}: static host-like scheme was normalized as a URL: {actions}"
        );
    }
}
