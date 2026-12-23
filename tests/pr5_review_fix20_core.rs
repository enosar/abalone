use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, ScriptEvaluation,
    ShellDialect,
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
fn url_userinfo_punctuation_is_preserved_until_the_final_at_sign() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";

    let network_cases: Vec<(String, String, Vec<&str>)> = vec![
        (
            format!("curl 'https://alice:123&{secret}@proxy.example/report'"),
            "https://proxy.example/report".to_string(),
            vec![secret, "alice", "123&"],
        ),
        (
            format!("curl 'https://alice:123;{secret}@proxy.example/report'"),
            "https://proxy.example/report".to_string(),
            vec![secret, "alice", "123;"],
        ),
        (
            format!("curl 'https://alice:pa:ss:{secret}@proxy.example/report'"),
            "https://proxy.example/report".to_string(),
            vec![secret, "alice", "pa:ss"],
        ),
        (
            format!("curl 'https://alice:pa&ss;wo:rd,eq=ual@{secret}@proxy.example/report'"),
            "https://proxy.example/report".to_string(),
            vec![secret, "alice", "pa&ss", "eq=ual"],
        ),
        (
            format!("curl 'https://alice:p@ss,{secret}@proxy.example/report'"),
            "https://proxy.example/report".to_string(),
            vec![secret, "alice", "p@ss"],
        ),
        (
            format!("curl 'https://alice:123&{secret}@proxy.example://report'"),
            "https://proxy.example://report".to_string(),
            vec![secret, "alice", "123&"],
        ),
    ];

    for (script, destination, forbidden) in network_cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(&destination),
            "{script}: {destination:?} was lost: {actions}"
        );
    }

    let file_cases: Vec<(String, String, Vec<&str>)> = vec![
        (
            format!("https://alice:123&{secret}@proxy.example/report"),
            "https://proxy.example/report".to_string(),
            vec![secret, "alice"],
        ),
        (
            format!("https://alice:123;{secret}@proxy.example/report"),
            "https://proxy.example/report".to_string(),
            vec![secret, "alice"],
        ),
        (
            format!("https://alice:pa&ss;wo:rd,eq=ual@{secret}@proxy.example/report"),
            "https://proxy.example/report".to_string(),
            vec![secret, "alice"],
        ),
    ];

    for (raw_path, destination, forbidden) in file_cases {
        let script = format!("curl -o '{raw_path}' https://origin.example/source");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(&destination),
            "{script}: {destination:?} was lost: {actions}"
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
}

#[test]
fn nested_query_contexts_still_strip_outer_parameters_around_at_signs() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let password = "PASSWORDMARKER";
    let query = "QUERYMARKER";

    let network_cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!("curl 'https://files.example/report?next=https://other.example&token=user@{secret}'"),
            vec![secret, "user@", "token=", "next="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=https://bob:{password}@other.example/path&token={secret}'"
            ),
            vec![secret, password, "bob", "token=", "next="],
            vec!["https://files.example/report", "https://other.example/path"],
        ),
        (
            format!(
                "curl 'https://files.example/report?next=one,https://other.example/b&token={query}'"
            ),
            vec![query, "token=", "next="],
            vec!["https://files.example/report", "https://other.example/b"],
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
}

#[test]
fn schemeless_credentials_before_slash_paths_are_redacted() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";

    let network_cases: Vec<(String, String, Vec<&str>)> = vec![
        (
            format!("curl 'alice:{secret}@proxy:/report'"),
            "proxy:/report".to_string(),
            vec![secret, "alice"],
        ),
        (
            format!("curl 'alice:{secret}@proxy://report'"),
            "proxy://report".to_string(),
            vec![secret, "alice"],
        ),
        (
            format!("curl 'alice:{secret}@proxy:///report'"),
            "proxy:///report".to_string(),
            vec![secret, "alice"],
        ),
        (
            "curl 'alice@proxy://report'".to_string(),
            "proxy://report".to_string(),
            vec!["alice"],
        ),
        (
            "curl 'alice@proxy:///report'".to_string(),
            "proxy:///report".to_string(),
            vec!["alice"],
        ),
        (
            format!("curl 'alice:{secret}@proxy.example://report'"),
            "proxy.example://report".to_string(),
            vec![secret, "alice"],
        ),
        (
            format!("curl 'alice:{secret}@proxy.example:http://report'"),
            "proxy.example:http://report".to_string(),
            vec![secret, "alice"],
        ),
        (
            format!("curl 'https://alice:{secret}@proxy.example://report'"),
            "https://proxy.example://report".to_string(),
            vec![secret, "alice"],
        ),
    ];

    for (script, destination, forbidden) in network_cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(&destination),
            "{script}: {destination:?} was lost: {actions}"
        );
        let raw_target = script
            .trim_start_matches("curl '")
            .trim_end_matches('\'')
            .to_string();
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == &raw_target),
            "{script}: structured raw target changed: {:?}",
            command.network_targets()
        );
    }

    for (raw_path, destination, forbidden) in [
        (
            format!("alice:{secret}@proxy://report"),
            "proxy://report".to_string(),
            vec![secret, "alice"],
        ),
        (
            format!("alice:{secret}@proxy:///report"),
            "proxy:///report".to_string(),
            vec![secret, "alice"],
        ),
    ] {
        let script = format!("curl -o '{raw_path}' https://origin.example/source");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(&destination),
            "{script}: {destination:?} was lost: {actions}"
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
}

#[test]
fn enclosing_query_state_survives_comma_then_nested_url() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let query = "QUERYMARKER";

    let targets = [
        (
            format!("https://files.example/report?next=one,https://two.example/b&token={secret}"),
            vec![secret, "token=", "next="],
        ),
        (
            format!("https://files.example/report?next=one;https://two.example/b&token={secret}"),
            vec![secret, "token=", "next="],
        ),
        (
            format!("https://files.example/report?next=one,https://two.example/b;token={query}"),
            vec![query, "token=", "next="],
        ),
    ];

    for (raw_target, forbidden) in &targets {
        let script = format!("curl '{raw_target}'");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, forbidden, &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains("https://files.example/report")
                && actions.contains("https://two.example/b"),
            "{script}: sanitized destinations were lost: {actions}"
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == raw_target),
            "{script}: structured raw target changed: {:?}",
            command.network_targets()
        );

        let file_script = format!("curl -o '{raw_target}' https://origin.example/source");
        let file_command = lower(&file_script);
        let file_evaluation = engine.evaluate(&file_script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&file_command, &file_evaluation, forbidden, &file_script);
        let file_actions = file_command.describe_actions().join(" ");
        assert!(
            file_actions.contains("https://files.example/report")
                && file_actions.contains("https://two.example/b"),
            "{file_script}: sanitized destinations were lost: {file_actions}"
        );
        assert!(
            file_command
                .affected_paths()
                .iter()
                .any(|path| path == raw_target),
            "{file_script}: structured path changed: {:?}",
            file_command.affected_paths()
        );
    }
}

#[test]
fn relocated_schemeless_output_credentials_are_redacted_mid_path() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";

    let cases: Vec<(String, String, String)> = vec![
        (
            format!("curl --output-dir downloads -o 'alice:{secret}@proxy:/report' https://origin.example/source"),
            format!("downloads/alice:{secret}@proxy:/report"),
            "downloads/proxy:/report".to_string(),
        ),
        (
            format!("curl --output-dir downloads -o 'dir/alice:{secret}@proxy:/report' https://origin.example/source"),
            format!("downloads/dir/alice:{secret}@proxy:/report"),
            "downloads/dir/proxy:/report".to_string(),
        ),
        (
            format!("curl -o 'alice:{secret}@proxy:/report' https://origin.example/source"),
            format!("alice:{secret}@proxy:/report"),
            "proxy:/report".to_string(),
        ),
        (
            format!("curl -o 'downloads/alice:{secret}@proxy:/report' https://origin.example/source"),
            format!("downloads/alice:{secret}@proxy:/report"),
            "downloads/proxy:/report".to_string(),
        ),
    ];

    for (script, raw_path, destination) in cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &[secret, "alice"], &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(&destination),
            "{script}: {destination:?} was lost: {actions}"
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

    for (script, preserved) in [
        (
            "curl --output-dir downloads -o 'alice@file' https://origin.example/source".to_string(),
            "downloads/alice@file",
        ),
        (
            "curl -o 'downloads/alice@file' https://origin.example/source".to_string(),
            "downloads/alice@file",
        ),
        (
            "curl -o 'downloads/alice@files.example/report' https://origin.example/source"
                .to_string(),
            "downloads/alice@files.example/report",
        ),
        (
            "curl --output-dir downloads/cache-2026 -o 'report.txt' https://origin.example/source"
                .to_string(),
            "downloads/cache-2026/report.txt",
        ),
    ] {
        let command = lower(&script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(preserved),
            "{script}: genuine local path was over-redacted: {actions}"
        );
    }
}

#[test]
fn set_positional_parameters_do_not_become_environment_mutation_keys() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";

    let cases: Vec<(String, Vec<&str>, Vec<String>)> = vec![
        (
            format!("set -- 'https://alice:{secret}@proxy.example/report'"),
            vec![secret, "alice"],
            vec![format!("https://alice:{secret}@proxy.example/report")],
        ),
        (
            format!("set -- 'https://alice:{secret}@one.example/a' 'bob:{other}@two.example/b'"),
            vec![secret, other, "alice", "bob"],
            vec![
                format!("https://alice:{secret}@one.example/a"),
                format!("bob:{other}@two.example/b"),
            ],
        ),
        (
            format!("set -e -- foo 'https://alice:{secret}@proxy.example/report'"),
            vec![secret, "alice"],
            vec![
                "foo".to_string(),
                format!("https://alice:{secret}@proxy.example/report"),
            ],
        ),
    ];

    for (script, forbidden, expected_positional) in cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. })),
            "{script}: positional parameters became environment mutations: {:?}",
            command.effects
        );
        assert!(
            command.env_keys.is_empty(),
            "{script}: positional parameters became env keys: {:?}",
            command.env_keys
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| forbidden.iter().all(|value| !path.contains(value))),
            "{script}: credentials leaked into affected paths: {:?}",
            command.affected_paths()
        );
        assert_eq!(
            command.positional_args, expected_positional,
            "{script}: parameter operands changed"
        );
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::VariableAssignment)),
            "{script}: set intent changed: {:?}",
            command.intents
        );
    }

    for (script, expected_keys) in [
        ("set VAR=value", vec!["VAR"]),
        ("set VAR=value -- ignored", vec!["VAR"]),
        ("export VAR=value", vec!["VAR"]),
    ] {
        let command = lower(script);
        let keys: Vec<&str> = command
            .effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::EnvMutation { keys } => Some(keys.iter().map(String::as_str)),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(
            keys, expected_keys,
            "{script}: environment assignment changed"
        );
    }
}
