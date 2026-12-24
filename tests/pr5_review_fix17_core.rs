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

/// Display/action strings must never include credentials or query/fragment
/// parameters, while raw structured targets keep their normal contract.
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
fn url_userinfo_comma_semicolon_colon_and_at_signs_are_preserved_until_at() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";
    let first = "FIRSTMARKER";
    let query = "QUERYMARKER";

    let cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!("curl 'https://alice:{secret},x@files.example/report'"),
            vec![secret, "alice"],
            vec!["files.example/report"],
        ),
        (
            format!("curl 'https://alice:{secret};x@files.example/report'"),
            vec![secret, "alice"],
            vec!["files.example/report"],
        ),
        (
            format!("curl 'https://alice:pa:ss:{secret}@files.example/report'"),
            vec![secret, "alice", "pa:ss"],
            vec!["files.example/report"],
        ),
        (
            format!("curl 'https://alice:p@ss,{secret}@files.example/report'"),
            vec![secret, "alice", "p@ss"],
            vec!["files.example/report"],
        ),
        (
            format!("curl 'https://alice:{secret},x@one.example/report,bob:{other}@two.example/b'"),
            vec![secret, other, "alice", "bob"],
            vec!["one.example/report", "two.example/b"],
        ),
        (
            format!(
                "curl 'https://alice:{secret},x@files.example/report?next=https://bob:{other};y@other.example/path&token={query}'"
            ),
            vec![secret, other, query, "alice", "bob", "next=", "token="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!(
                "curl 'https://u:{first};@one.example/a,https://alice:{secret},x@two.example/b'"
            ),
            vec![first, secret, "alice"],
            vec!["one.example/a", "two.example/b"],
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
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains(secret)),
            "{script}: raw structured target contract changed: {:?}",
            command.network_targets()
        );
    }
}

#[test]
fn schemeless_and_url_dynamic_ports_redact_userinfo_and_strip_display_ports() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";
    let query = "QUERYMARKER";
    let fragment = "FRAGMENTMARKER";

    for port in ["$PORT", "${PORT}", "{{PORT}}"] {
        let cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
            (
                format!("curl 'alice:{secret}@files.example:{port}/report?token={query}#{fragment}'"),
                vec![secret, "alice", port, query, fragment, "token="],
                vec!["files.example/report"],
            ),
            (
                format!("curl 'https://alice:{secret}@files.example:{port}/report?token={query}'"),
                vec![secret, "alice", port, query, "token="],
                vec!["files.example/report"],
            ),
            (
                format!(
                    "curl 'alice:{secret}@files.example:{port}/report?next=https://bob:{other}@other.example:{port}/path&token={query}'"
                ),
                vec![secret, other, query, "alice", "bob", port, "next=", "token="],
                vec!["files.example/report", "other.example/path"],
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
            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target.contains(secret) && target.contains(port)),
                "{script}: raw structured target contract changed: {:?}",
                command.network_targets()
            );
        }
    }
}

#[test]
fn enclosing_query_parameters_stay_redacted_around_nested_urls() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";
    let fragment = "FRAGMENTMARKER";
    let nested = "NESTEDMARKER";

    let network_cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!("curl 'https://files.example/report?next=https://other.example/path&token={secret}'"),
            vec![secret, "next=", "token="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!("curl 'https://files.example/report?next=https://other.example/path;token={secret}'"),
            vec![secret, "next=", "token="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!("curl 'https://files.example/report#next=https://other.example/path&token={secret}#{fragment}'"),
            vec![secret, fragment, "next=", "token="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=https://other.example/path?nested={nested}&token={secret}'"
            ),
            vec![secret, nested, "next=", "token=", "nested="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=https://bob:{other}@other.example/path&redirect=https://third.example/docs&token={secret}'"
            ),
            vec![secret, other, "bob", "next=", "redirect=", "token="],
            vec![
                "files.example/report",
                "other.example/path",
                "third.example/docs",
            ],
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
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains(secret) || target.contains(other)),
            "{script}: raw structured target contract changed: {:?}",
            command.network_targets()
        );
    }

    let file_cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!("https://files.example/report?next=https://other.example/path&token={secret}"),
            vec![secret, "next=", "token="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!("https://files.example/report?next=https://other.example/path;token={secret}"),
            vec![secret, "next=", "token="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!("https://files.example/report#next=https://other.example/path&token={secret}#{fragment}"),
            vec![secret, fragment, "next=", "token="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example/path?nested={nested}&token={secret}"
            ),
            vec![secret, nested, "next=", "token=", "nested="],
            vec!["files.example/report", "other.example/path"],
        ),
        (
            format!(
                "https://files.example/report?next=https://bob:{other}@other.example/path&redirect=https://third.example/docs&token={secret}"
            ),
            vec![secret, other, "bob", "next=", "redirect=", "token="],
            vec![
                "files.example/report",
                "other.example/path",
                "third.example/docs",
            ],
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
fn unresolved_one_slash_schemes_never_derive_credential_filenames() {
    let secret = "TOKENMARKER";
    let cases = [
        format!("curl -O '$SCHEME:/alice:{secret}@files.example'"),
        format!("curl -O '${{SCHEME}}:/alice:{secret}@files.example'"),
        format!("curl -O '`SCHEME`:/alice:{secret}@files.example'"),
        format!("curl -O '{{{{SCHEME}}}}:/alice:{secret}@files.example'"),
        format!("curl -O 'http{{{{S}}}}:/alice:{secret}@files.example'"),
        format!("curl -O '$SCHEME:///alice:{secret}@files.example'"),
        format!("curl -O '$SCHEME:////alice:{secret}@files.example'"),
    ];

    for script in cases {
        let command = lower(&script);
        let paths = command.affected_paths();
        assert!(
            paths
                .iter()
                .any(|path| path == "unknown.invalid/unresolved-path"),
            "{script}: unresolved scheme did not use conservative path marker: {paths:?}"
        );
        assert!(
            paths
                .iter()
                .all(|path| !path.contains(secret) && !path.contains("alice")),
            "{script}: credentials leaked into affected paths: {paths:?}"
        );
        let actions = command.describe_actions().join(" ");
        assert!(
            !actions.contains(secret) && !actions.contains("alice"),
            "{script}: credentials leaked into actions: {actions}"
        );
        assert!(
            command.effects.iter().all(|effect| {
                let description = effect.describe();
                !description.contains(secret) && !description.contains("alice")
            }),
            "{script}: credentials leaked into effect descriptions"
        );
    }

    for (script, expected) in [
        (
            "curl -O 'https:/alice:password@example.org/report.txt'",
            "report.txt",
        ),
        (
            "curl -O 'https:///alice:password@example.org/report.txt'",
            "report.txt",
        ),
        (
            "curl -O 'https://alice:password@example.org/'",
            "example.org",
        ),
        (
            "curl -O 'https://alice:password@example.org/report'",
            "report",
        ),
    ] {
        let command = lower(script);
        let paths = command.affected_paths();
        assert!(
            paths.iter().any(|path| path == expected),
            "{script}: static URL derivation changed: {paths:?}"
        );
        assert!(
            paths
                .iter()
                .all(|path| !path.contains("alice") && !path.contains("password")),
            "{script}: credentials leaked into paths: {paths:?}"
        );
        let actions = command.describe_actions().join(" ");
        assert!(
            !actions.contains("alice") && !actions.contains("password"),
            "{script}: credentials leaked into actions: {actions}"
        );
    }

    for (script, expected) in [
        ("curl -O 'report.txt'", "report.txt"),
        ("curl -O 'releases/v2/report.txt'", "report.txt"),
    ] {
        let command = lower(script);
        assert!(
            command.affected_paths().iter().any(|path| path == expected),
            "{script}: local filename derivation changed: {:?}",
            command.affected_paths()
        );
    }
    for script in [
        "curl -o 'local:report.txt' https://files.example/source",
        "curl -o 'releases/report.txt' https://files.example/source",
    ] {
        let command = lower(script);
        let paths = command.affected_paths();
        assert!(
            paths.iter().any(|path| path.contains("report.txt")),
            "{script}: explicit local output path was lost: {paths:?}"
        );
    }
}

#[test]
fn repeated_dynamic_scheme_tokens_with_one_and_two_slashes_are_linear_and_redacted() {
    const COUNT: usize = 50_000;
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();

    for delimiter in ["://", ":/"] {
        let tokens = "${x}".repeat(COUNT);
        let script = format!("npm config set message '{tokens}{delimiter}u:p@h'");
        let start = Instant::now();
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "repeated {delimiter:?} dynamic scheme tokens took {elapsed:?}"
        );

        let actions = command.describe_actions().join(" ");
        let all_actions = evaluation.all_actions.join(" ");
        for text in [actions.as_str(), all_actions.as_str()] {
            assert!(
                !text.contains("u:p"),
                "{delimiter:?}: credential leaked into actions: {text}"
            );
        }
        assert!(
            !format!("{command:?}").contains("u:p"),
            "{delimiter:?}: credential leaked into command fields"
        );
        assert!(
            command
                .positional_args
                .iter()
                .all(|arg| !arg.contains("u:p")),
            "{delimiter:?}: credential leaked into positional args"
        );
        assert!(
            command
                .network_targets()
                .iter()
                .all(|target| !target.contains("u:p")),
            "{delimiter:?}: credential leaked into network targets"
        );
    }

    for delimiter in ["://", ":/"] {
        let tokens = "${x}".repeat(5_000);
        let script = format!("curl -o '{tokens}{delimiter}u:p@h' https://files.example");
        let command = lower(&script);
        let actions = command.describe_actions().join(" ");
        assert!(
            !actions.contains("u:p"),
            "{delimiter:?}: dynamic scheme credential leaked into file actions: {actions}"
        );
        assert!(
            actions.contains("://h"),
            "{delimiter:?}: dynamic scheme destination was lost: {actions}"
        );
    }
}
