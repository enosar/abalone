use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, ScriptEvaluation, ShellDialect,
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
    let intent_ir = format!("{:?}", evaluation.intent_ir);
    for value in forbidden {
        for (label, text) in [
            ("effects", effects.as_str()),
            ("intents", intents.as_str()),
            ("actions", actions.as_str()),
            ("all_actions", all_actions.as_str()),
            ("flags", flags.as_str()),
            ("positional_args", positionals.as_str()),
            ("evaluation.intent_ir", intent_ir.as_str()),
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

#[test]
fn npm_multi_url_arguments_redact_every_authority() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let second = "OTHERMARKER";
    let cases = vec![
        (
            format!(
                "npm config set message 'https://a:first@one.example/a https://alice:{secret}@two.example/b'"
            ),
            vec!["TOKENMARKER", "alice", "first@one"],
        ),
        (
            format!(
                "npm config set message 'https://alice:{secret}@one.example/a https://bob:{second}@two.example/b'"
            ),
            vec![secret, second, "alice", "bob"],
        ),
        (
            format!(
                "pnpm config set message 'https://alice:{secret}@one.example/a https://bob:{second}@two.example/b'"
            ),
            vec![secret, second, "alice", "bob"],
        ),
        (
            format!(
                "npm config set message 'https://alice:{secret}@one.example/a,https://bob:{second}@two.example/b'"
            ),
            vec![secret, second, "alice", "bob"],
        ),
        (
            format!(
                "npm config set message 'https://alice:{secret}@one.example,https://bob:{second}@two.example'"
            ),
            vec![secret, second, "alice", "bob"],
        ),
        (
            format!(
                "npm config set message 'https://one.example/a https://alice:{secret}@two.example/b'"
            ),
            vec![secret, "alice"],
        ),
        (
            format!(
                "npm config set message 'https://alice:{secret}@one.example/a?token=QUERYONE https://bob:{second}@two.example/b?token=QUERYTWO'"
            ),
            vec![
                secret,
                second,
                "alice",
                "bob",
                "QUERYONE",
                "QUERYTWO",
            ],
        ),
        (
            format!(
                "npm config set message 'https://alice:{secret}@one.example/https://bob:{second}@two.example/b'"
            ),
            vec![secret, second, "alice", "bob"],
        ),
    ];
    for (script, forbidden) in cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        let forbidden_refs: Vec<&str> = forbidden.to_vec();
        assert_forbidden_absent(&command, &evaluation, &forbidden_refs, &script);
        let action = command.describe_actions().join(" ");
        assert!(
            action.contains("one.example") && action.contains("two.example"),
            "{script}: sanitized destinations were lost: {action}"
        );
        let targets = command.network_targets();
        assert!(
            targets
                .iter()
                .any(|target| target.contains("one.example") && target.contains("two.example")),
            "{script}: sanitized network target was lost: {targets:?}"
        );
        assert!(
            command.effects.iter().any(|effect| match effect {
                Effect::Network { targets, .. } => targets
                    .iter()
                    .any(|target| target.contains("one.example") && target.contains("two.example")),
                _ => false,
            }),
            "{script}: network effect lost destinations: {:?}",
            command.effects
        );
    }
}

#[test]
fn pip_clustered_index_options_are_sanitized_and_publish_destinations() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = vec![
        (
            format!(r#"pip install -vi"https://alice:{secret}@$HOST/simple" demo"#),
            "https://$HOST/simple",
            true,
        ),
        (
            format!(r#"pip install -vvi"https://alice:{secret}@$HOST/simple" -q demo"#),
            "https://$HOST/simple",
            true,
        ),
        (
            format!(
                r#"pip3 install -vi"https://alice:{secret}@packages.example:8443/simple" demo"#
            ),
            "https://packages.example:8443/simple",
            false,
        ),
        (
            format!(r#"pip install -v -i"https://alice:{secret}@packages.example/simple" demo"#),
            "https://packages.example/simple",
            false,
        ),
        (
            format!(r#"pip install -vi "https://alice:{secret}@$HOST/simple" demo"#),
            "https://$HOST/simple",
            true,
        ),
        (
            format!(
                r#"pip3 install --index-url="https://alice:{secret}@packages.example:8443/simple" demo"#
            ),
            "https://packages.example:8443/simple",
            false,
        ),
        (
            format!(r#"pip install --extra-index-url "https://alice:{secret}@$HOST/simple" demo"#),
            "https://$HOST/simple",
            true,
        ),
    ];
    for (script, expected_target, dynamic) in cases {
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], &script);
        assert!(
            command
                .flags
                .iter()
                .any(|flag| matches!(flag.as_str(), "-i" | "--index-url" | "--extra-index-url")),
            "{script}: index option missing from flags: {:?}",
            command.flags
        );
        assert!(
            command.positional_args.iter().any(|arg| arg == "demo"),
            "{script}: package operand was lost: {:?}",
            command.positional_args
        );
        assert!(
            command.has_network_effect(),
            "{script}: missing network effect: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == expected_target),
            "{script}: sanitized destination was lost: {:?}",
            command.network_targets()
        );
        assert_eq!(
            command.has_unknown(),
            dynamic,
            "{script}: dynamic/unknown state changed: {:?}",
            command.effects
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains(secret)
                    && !path.contains("alice")
                    && !path.contains("$HOST")),
            "{script}: index value leaked into file targets: {:?}",
            command.affected_paths()
        );
    }

    let flags_after = lower(&format!(
        r#"pip install -vvi"https://alice:{secret}@packages.example/simple" -q demo"#
    ));
    assert!(
        flags_after.flags.iter().any(|flag| flag == "-v")
            && flags_after.flags.iter().any(|flag| flag == "-q"),
        "cluster or trailing flags were lost: {:?}",
        flags_after.flags
    );
    assert!(
        flags_after
            .flags
            .iter()
            .any(|flag| flag.contains("https://packages.example/simple")),
        "sanitized cluster flag representation was lost: {:?}",
        flags_after.flags
    );
}

#[test]
fn cargo_sensitive_leaves_with_quoted_slash_keys_are_filtered() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = vec![
        format!(r#"cargo --config='registries."mirror/team".token="{secret}"' fetch"#),
        format!(r#"cargo --config 'registries."mirror/team".token="{secret}"' fetch"#),
        format!(r#"cargo --config='registries."mirror/team".password="{secret}"' fetch"#),
        format!(r#"cargo --config='registries."mirror/team".secret="{secret}"' fetch"#),
        format!(r#"cargo --config='registries."mirror/team"._auth="{secret}"' fetch"#),
        format!(r#"cargo --config='registries."mirror\u002fteam".token="{secret}"' fetch"#),
        format!(r#"cargo --config='source."host/team/path".token="{secret}"' publish"#),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(
            &command,
            &evaluation,
            &[secret, "mirror/team", "host/team"],
            script,
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains("token")
                    && !path.contains("password")
                    && !path.contains("secret")
                    && !path.contains("mirror/team")),
            "{script}: sensitive config leaked into file targets: {:?}",
            command.affected_paths()
        );
    }

    for (script, expected_fragment) in [
        (
            r#"cargo --config='registries."mirror/team".url="https://packages.example"' fetch"#,
            r#"registries."mirror/team".url"#,
        ),
        (
            r#"cargo --config='include="/srv/cargo-config.toml"' fetch"#,
            r#"include="/srv/cargo-config.toml""#,
        ),
        (
            r#"cargo --config /srv/cargo-config.toml fetch"#,
            "/srv/cargo-config.toml",
        ),
        (
            r#"cargo --config=/srv/inline-cargo.toml fetch"#,
            "/srv/inline-cargo.toml",
        ),
    ] {
        let command = lower(script);
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path.contains(expected_fragment)),
            "{script}: benign config/path was lost: {:?}",
            command.affected_paths()
        );
    }
}

fn layer2_command_from_payload(payload: &str) -> CommandIntent {
    let script = format!("npm config set message '{payload}'");
    lower(&script)
}

#[test]
fn npm_package_spec_scanning_is_linear_for_repeated_at_signs() {
    const COUNT: usize = 50_000;
    let mut payload = String::with_capacity(COUNT * 2);
    for _ in 0..COUNT {
        payload.push_str("a@");
    }
    let command = layer2_command_from_payload(&payload);
    assert_eq!(command.program, "npm");
    assert!(
        command.positional_args.iter().any(|arg| arg == "message"),
        "message key was lost: {:?}",
        &command.positional_args[..command.positional_args.len().min(8)]
    );
    assert!(
        command.positional_args.iter().any(|arg| arg == &payload),
        "malformed package spec operand was dropped"
    );

    let secret = "TOKENMARKER";
    let mut with_url = String::new();
    for _ in 0..2_000 {
        with_url.push_str("a@");
    }
    with_url.push_str(&format!("https://alice:{secret}@packages.example/demo.tgz"));
    let script = format!("npm config set message '{with_url}'");
    let command = lower(&script);
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], &script);
    assert!(
        command
            .affected_paths()
            .iter()
            .all(|path| !path.contains(secret) && !path.contains("alice")),
        "credential leaked into file targets: {:?}",
        command.affected_paths().iter().take(4).collect::<Vec<_>>()
    );
    assert!(
        command
            .intents
            .iter()
            .all(|intent| !format!("{intent:?}").contains(secret)),
        "credential leaked into intents"
    );
}
