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

fn assert_forbidden_absent(
    command: &CommandIntent,
    evaluation: &ScriptEvaluation,
    forbidden: &[&str],
    script: &str,
) {
    let effects = format!("{:?}", command.effects);
    let intents = format!("{:?}", command.intents);
    let actions = command.describe_actions().join(" ");
    let all_actions = evaluation.all_actions.join(" ");
    let paths = command.affected_paths();
    let flags = format!("{:?}", command.flags);
    let positionals = format!("{:?}", command.positional_args);
    for value in forbidden {
        for (label, text) in [
            ("effects", effects.as_str()),
            ("intents", intents.as_str()),
            ("actions", actions.as_str()),
            ("all_actions", all_actions.as_str()),
            ("flags", flags.as_str()),
            ("positional_args", positionals.as_str()),
        ] {
            assert!(
                !text.contains(value),
                "{script}: {value:?} leaked into {label}: {text}"
            );
        }
        assert!(
            paths.iter().all(|path| !path.contains(value)),
            "{script}: {value:?} leaked into affected paths: {paths:?}"
        );
        for evaluated in &evaluation.commands {
            assert!(
                evaluated
                    .actions
                    .iter()
                    .all(|action| !action.contains(value)),
                "{script}: {value:?} leaked into evaluated actions: {:?}",
                evaluated.actions
            );
            assert!(
                evaluated
                    .affected_paths
                    .iter()
                    .all(|path| !path.contains(value)),
                "{script}: {value:?} leaked into evaluated affected paths: {:?}",
                evaluated.affected_paths
            );
            assert!(
                !format!("{:?}", evaluated.effects).contains(value),
                "{script}: {value:?} leaked into evaluated effects: {:?}",
                evaluated.effects
            );
            assert!(
                !format!("{:?}", evaluated.intents).contains(value),
                "{script}: {value:?} leaked into evaluated intents: {:?}",
                evaluated.intents
            );
        }
    }
}

/// Display/action strings must never include credentials, while the raw
/// structured network target keeps its existing contract.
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
fn one_slash_url_prefixes_are_sanitized_with_nested_query_urls() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let query = "QUERYMARKER";
    let fragment = "FRAGMENTMARKER";

    let script =
        format!("curl 'https:/alice:{secret}@files.example/report?next=https://other.example'");
    let command = lower(&script);
    let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    assert_display_forbidden_absent(&command, &evaluation, &[secret, "alice", "next="], &script);
    let actions = command.describe_actions().join(" ");
    let all_actions = evaluation.all_actions.join(" ");
    assert!(
        actions.contains("files.example") && actions.contains("other.example"),
        "{script}: sanitized destinations were lost: {actions}"
    );
    assert!(
        all_actions.contains("files.example") && all_actions.contains("other.example"),
        "{script}: sanitized destinations were lost: {all_actions}"
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target.contains(secret)),
        "{script}: raw structured target contract changed: {:?}",
        command.network_targets()
    );

    let cases = [
        (
            format!("curl 'https:/alice:{secret}@files.example/report?token={query}#{fragment}'"),
            vec![secret, "alice", query, fragment],
            true,
        ),
        (
            format!(
                "curl 'https:/alice:{secret}@files.example/report?next=https://bob:{query}@other.example/?token={fragment}'"
            ),
            vec![secret, query, fragment, "alice", "bob"],
            true,
        ),
        (
            format!(
                "npm config set message 'https:/alice:{secret}@one.example/a,https:/bob:{query}@two.example/b?token={fragment}'"
            ),
            vec![secret, query, fragment, "alice", "bob"],
            false,
        ),
        (
            format!(
                "npm config set message 'https:/alice:{secret}@one.example/a;https:/bob:{query}@two.example/b'"
            ),
            vec![secret, query, "alice", "bob"],
            false,
        ),
        (
            format!(
                "npm config set message 'https://alice:{secret}@one.example/a https:/bob:{query}@two.example/b'"
            ),
            vec![secret, query, "alice", "bob"],
            false,
        ),
        (
            format!(
                "npm config set message 'https://alice:{secret}@one.example/https:/bob:{query}@two.example/b'"
            ),
            vec![secret, query, "alice", "bob"],
            false,
        ),
    ];
    for (script, forbidden, raw_target_preserved) in cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        if raw_target_preserved {
            assert_display_forbidden_absent(&command, &evaluation, &forbidden, &script);
            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target.contains(secret)),
                "{script}: raw structured target contract changed: {:?}",
                command.network_targets()
            );
        } else {
            assert_forbidden_absent(&command, &evaluation, &forbidden, &script);
        }
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains("one.example") || actions.contains("files.example"),
            "{script}: first destination was lost: {actions}"
        );
        if script.contains("two.example") || script.contains("other.example") {
            assert!(
                actions.contains("two.example") || actions.contains("other.example"),
                "{script}: second destination was lost: {actions}"
            );
        }
    }
}

#[test]
fn cargo_extended_env_config_sensitive_names_and_values_are_filtered() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        format!(r#"cargo --config='env.CARGO_REGISTRY_TOKEN.value="{secret}"' fetch"#),
        format!(r#"cargo --config 'env.CARGO_REGISTRY_TOKEN.value="{secret}"' fetch"#),
        format!(r#"cargo --config='env."CARGO_REGISTRY_TOKEN".value="{secret}"' fetch"#),
        format!(r#"cargo --config='"env"."CARGO_REGISTRY_TOKEN"."value"="{secret}"' fetch"#),
        format!(r#"cargo --config="env.'CARGO_REGISTRY_PASSWORD'.value='{secret}'" fetch"#),
        format!(r#"cargo --config='env.MY_API_KEY.value="{secret}"' fetch"#),
        format!(r#"cargo --config='env.AWS_SECRET_ACCESS_KEY.value="{secret}"' fetch"#),
        format!(r#"cargo --config='env.GITHUB_AUTH.value="{secret}"' fetch"#),
        format!(r#"cargo --config='env."CARGO_REGISTRY_\u0054OKEN".value="{secret}"' fetch"#),
        format!(r#"cargo --config='env.FOO.value="PASSWORD{secret}"' fetch"#),
        format!(r#"cargo --config='env.CARGO_REGISTRY_TOKEN="{secret}"' fetch"#),
        format!(
            r#"cargo --config='env.CARGO_REGISTRY_TOKEN.value="{secret}"' --config net.offline=true fetch"#
        ),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(
            &command,
            &evaluation,
            &["TOKENMARKER", "CARGO_REGISTRY_TOKEN", "PASSWORD"],
            script,
        );
    }

    for (script, fragment) in [
        (
            r#"cargo --config='env.CARGO_HTTP_TIMEOUT.value="30"' fetch"#,
            "env.CARGO_HTTP_TIMEOUT.value",
        ),
        (
            r#"cargo --config 'env.RUST_LOG.value="debug"' fetch"#,
            "env.RUST_LOG.value",
        ),
        (
            r#"cargo --config='env.KEYRING_BACKEND.value="keyring"' fetch"#,
            "env.KEYRING_BACKEND.value",
        ),
        (
            r#"cargo --config='env.CARGO_NET_OFFLINE.value="true"' fetch"#,
            "env.CARGO_NET_OFFLINE.value",
        ),
    ] {
        let command = lower(script);
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path.contains(fragment)),
            "{script}: benign env config was lost: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn comma_separated_credential_urls_are_sanitized_linearly() {
    const COUNT: usize = 50_000;
    let mut value = String::with_capacity(COUNT * 14);
    for index in 0..COUNT {
        if index > 0 {
            value.push(',');
        }
        value.push_str("https://u:p@h");
    }
    let script = format!("npm config set message '{value}'");
    let command = lower(&script);
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();

    let actions = command.describe_actions().join(" ");
    let all_actions = evaluation.all_actions.join(" ");
    for text in [actions.as_str(), all_actions.as_str()] {
        assert!(!text.contains("u:p"), "credential leaked into actions");
        assert!(
            text.contains("https://h"),
            "sanitized destination was lost from actions"
        );
    }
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
}
