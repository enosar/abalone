use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, ScriptEvaluation,
    ShellDialect,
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
    for value in forbidden {
        for (label, text) in [
            ("effects", effects.as_str()),
            ("intents", intents.as_str()),
            ("actions", actions.as_str()),
            ("all_actions", all_actions.as_str()),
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

fn write_targets(command: &CommandIntent) -> Vec<String> {
    command
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::WriteFiles { targets, .. } => Some(targets.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn pip_dynamic_index_restoration_redacts_credentials_and_preserves_destination() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        (
            format!(r#"pip install -i"https://alice:{secret}@$HOST/simple" demo"#),
            "https://$HOST/simple",
        ),
        (
            format!(r#"pip3 install --extra-index-url="https://alice:{secret}@$HOST/simple" demo"#),
            "https://$HOST/simple",
        ),
        (
            format!(r#"pipx install --index-url="$SCHEME://alice:{secret}@$HOST/simple" demo"#),
            "$SCHEME://$HOST/simple",
        ),
    ];
    for (script, expected_target) in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command.has_unknown(),
            "{script}: dynamic index destination must remain unknown: {:?}",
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
        assert!(
            command.affected_paths().iter().any(|path| path == "demo"),
            "{script}: package operand was lost: {:?}",
            command.affected_paths()
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains('@') && !path.contains(secret)),
            "{script}: credential URL leaked into file targets: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn cargo_toml_escaped_keys_are_decoded_before_sensitivity_checks() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        format!(r#"cargo --config='registry."to\u006ben"="{secret}"' publish"#),
        format!(r#"cargo --config 'registry."to\u006ben"="{secret}"' publish"#),
        format!(r#"cargo --config='registry."pass\u0077ord"="{secret}"' publish"#),
        format!(r#"cargo --config='registry."sec\u0072et"="{secret}"' publish"#),
        format!(r#"cargo --config='registry.to\u006ben="{secret}"' publish"#),
        format!(r#"cargo --config='registry."to\qken"="{secret}"' publish"#),
        format!(r#"cargo --config='registry.to\qken="{secret}"' publish"#),
        format!(
            r#"cargo --config='source."http\u003a//alice:{secret}@proxy.example".replace-with="x"' publish"#
        ),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], script);
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains("TOKENMARKER")),
            "{script}: escaped key credential leaked into paths: {:?}",
            command.affected_paths()
        );
    }

    for (script, expected_fragment) in [
        (
            r#"cargo --config 'registry."default"="https://registry.example.org"' fetch"#,
            "registry.\"default\"",
        ),
        (
            r#"cargo --config='net."off\u006cine"=true' fetch"#,
            "net.\"off\\u006cine\"=true",
        ),
        ("cargo --config net.offline=true fetch", "net.offline=true"),
        (
            r#"cargo --config 'http.proxy="http://proxy.example:8080"' fetch"#,
            "http.proxy",
        ),
    ] {
        let command = lower(script);
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path.contains(expected_fragment)),
            "{script}: benign config was lost: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn npm_package_url_operands_keep_sanitized_network_evidence_without_credentials() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        (
            "https://alice:TOKENMARKER@packages.example:8443/demo.tgz",
            "https://packages.example:8443/demo.tgz",
            "packages.example",
            8443,
        ),
        (
            "https://alice:TOKENMARKER@packages.example/demo.tgz",
            "https://packages.example/demo.tgz",
            "packages.example",
            443,
        ),
        (
            "git+https://alice:TOKENMARKER@git.example:9443/repo.git",
            "git+https://git.example:9443/repo.git",
            "git.example",
            9443,
        ),
        (
            "git+ssh://alice:TOKENMARKER@git.example:2222/repo.git",
            "git+ssh://git.example:2222/repo.git",
            "git.example",
            2222,
        ),
        (
            "git://alice:TOKENMARKER@git.example/repo.git",
            "git://git.example/repo.git",
            "git.example",
            9418,
        ),
    ];
    for manager in ["npm", "pnpm"] {
        for (raw_url, sanitized, domain, port) in cases {
            let script = format!("{manager} install {raw_url}");
            let command = lower(&script);
            let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
            assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], &script);
            assert!(
                command.has_network_effect(),
                "{script}: {:?}",
                command.effects
            );
            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == sanitized),
                "{script}: sanitized destination was lost: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|value| value == domain),
                "{script}: domain was lost: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&port),
                "{script}: port was lost: {:?}",
                command.affected_ports()
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .all(|path| !path.contains(secret) && !path.contains(raw_url)),
                "{script}: raw credential URL leaked into file targets: {:?}",
                command.affected_paths()
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .any(|path| path == "install"),
                "{script}: install operand was lost: {:?}",
                command.affected_paths()
            );

            let clean_script = format!("{manager} install {sanitized}");
            let clean = lower(&clean_script);
            assert!(
                clean.has_network_effect(),
                "{clean_script}: {:?}",
                clean.effects
            );
            assert!(
                clean
                    .network_targets()
                    .iter()
                    .any(|target| target == sanitized),
                "{clean_script}: credential-free target was lost: {:?}",
                clean.network_targets()
            );
            assert!(
                clean.network_domains().iter().any(|value| value == domain),
                "{clean_script}: credential-free domain was lost: {:?}",
                clean.network_domains()
            );
            assert!(
                clean.affected_ports().contains(&port),
                "{clean_script}: credential-free port was lost: {:?}",
                clean.affected_ports()
            );
        }
    }
}

#[test]
fn file_target_sanitizer_redacts_special_shell_parameter_schemes() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let schemes = [
        "$*", "$@", "$?", "$!", "$#", "$$", "$-", "$_", "$0", "$9", "${*}", "${@}", "${?}", "${#}",
        "${$}", "${-}", "${_}", "$*$@", "http$*", "$*_v1",
    ];
    let scripts: Vec<String> = schemes
        .iter()
        .map(|scheme| {
            if *scheme == "$*" {
                format!(
                    r#"curl -o "{scheme}://alice:{secret}@files.example/report" https://origin.example/file"#
                )
            } else {
                format!(
                    r#"curl -o '{scheme}://alice:{secret}@files.example/report' https://origin.example/file"#
                )
            }
        })
        .collect();
    for script in &scripts {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        let file_effects: Vec<String> = command
            .effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::FileRead { .. } | Effect::FileWrite { .. } => Some(effect.describe()),
                _ => None,
            })
            .collect();
        assert!(!file_effects.is_empty(), "{script}: {:?}", command.effects);
        for description in &file_effects {
            assert!(
                !description.contains(secret) && !description.contains("alice"),
                "{script}: credentials leaked in effect description: {description}"
            );
            assert!(
                description.contains("files.example") && description.contains("report"),
                "{script}: sanitized destination was lost: {description}"
            );
        }
        for action in command
            .describe_actions()
            .into_iter()
            .chain(evaluation.all_actions.iter().cloned())
        {
            assert!(
                !action.contains(secret) && !action.contains("alice"),
                "{script}: credentials leaked in action: {action}"
            );
        }
    }

    for (script, expected_path) in [
        (
            r#"curl -o '/srv/alice@files.example/report' https://origin.example/file"#,
            "/srv/alice@files.example/report",
        ),
        (
            r#"curl -o '/tmp/$*/report' https://origin.example/file"#,
            "/tmp/$*/report",
        ),
        (
            r#"curl -o '/tmp/$@/$?/report' https://origin.example/file"#,
            "/tmp/$@/$?/report",
        ),
    ] {
        let command = lower(script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains(expected_path),
            "{script}: ordinary path was over-redacted: {actions}"
        );
    }
}

#[test]
fn git_archive_consumes_option_operands_before_terminator() {
    for script in [
        "git archive -o -- --remote=ssh://git.example:2222/repo.git HEAD",
        "git archive --output -- --remote=ssh://git.example:2222/repo.git HEAD",
        "git archive -o -- --remote ssh://git.example:2222/repo.git HEAD",
    ] {
        let command = lower(script);
        assert!(
            write_targets(&command).iter().any(|target| target == "--"),
            "{script}: literal output operand was lost: {:?}",
            command.intents
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "--"),
            "{script}: output path was lost: {:?}",
            command.affected_paths()
        );
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .contains(&"ssh://git.example:2222/repo.git".to_string()),
            "{script}: remote target was lost: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_domains()
                .contains(&"git.example".to_string()),
            "{script}: remote domain was lost: {:?}",
            command.network_domains()
        );
        assert!(
            command.affected_ports().contains(&2222),
            "{script}: remote port was lost: {:?}",
            command.affected_ports()
        );
        assert!(
            !command.has_unknown(),
            "{script}: static remote was marked unknown: {:?}",
            command.effects
        );
    }

    let terminator =
        "git archive -o archive.tar -- --remote=ssh://ignored.example:2222/repo.git HEAD";
    let command = lower(terminator);
    assert!(
        write_targets(&command)
            .iter()
            .any(|target| target == "archive.tar"),
        "{terminator}: output was lost: {:?}",
        command.intents
    );
    assert!(
        !command.has_network_effect(),
        "{terminator}: remote after real terminator became network: {:?}",
        command.effects
    );
    assert!(
        command.network_targets().is_empty(),
        "{terminator}: {:?}",
        command.network_targets()
    );

    let hidden = lower("git archive --format --remote=ssh://fake.example:2222/repo.git HEAD");
    assert!(
        !hidden.has_network_effect(),
        "option operand was parsed as remote: {:?}",
        hidden.effects
    );

    let mixed = lower(
        "git archive --remote=ssh://real.example:2222/repo.git --format --remote=git://fake.example/repo.git HEAD",
    );
    assert!(
        mixed
            .network_targets()
            .contains(&"ssh://real.example:2222/repo.git".to_string()),
        "{:?}",
        mixed.network_targets()
    );
    assert!(
        mixed
            .network_domains()
            .contains(&"real.example".to_string()),
        "{:?}",
        mixed.network_domains()
    );
    assert!(
        !mixed
            .network_domains()
            .contains(&"fake.example".to_string()),
        "format operand was parsed as remote: {:?}",
        mixed.network_domains()
    );
}

#[test]
fn npm_unknown_option_lookahead_handles_many_future_options() {
    const COUNT: usize = 20_000;
    let mut script = String::from("npm ");
    for _ in 0..COUNT {
        script.push_str("--future x ");
    }
    script.push_str("token revoke npm_TOKENMARKER");
    let command = lower(&script);
    let paths = command.affected_paths();
    assert!(
        paths.iter().all(|path| !path.contains("TOKENMARKER")),
        "token operand leaked into paths"
    );
    assert!(
        paths.iter().any(|path| path == "token"),
        "token command operand was lost: {:?}",
        &paths[..paths.len().min(8)]
    );
    assert!(
        paths.iter().any(|path| path == "revoke"),
        "revoke action operand was lost: {:?}",
        &paths[..paths.len().min(8)]
    );
    assert!(
        command
            .positional_args
            .iter()
            .all(|arg| !arg.contains("TOKENMARKER")),
        "token operand remained positional"
    );
    assert!(
        !format!("{:?}", command.intents).contains("TOKENMARKER"),
        "token operand leaked into intents"
    );
    assert!(
        !format!("{:?}", command.effects).contains("TOKENMARKER"),
        "token operand leaked into effects"
    );
}

#[test]
fn pip_dynamic_index_deduplication_preserves_order_with_many_options() {
    const COUNT: usize = 2_000;
    let mut script = String::from("pip install ");
    let mut expected = Vec::with_capacity(COUNT);
    for index in 0..COUNT {
        let value = format!("$INDEX{index}");
        script.push_str(&format!("--extra-index-url=\"{value}\" "));
        expected.push(value);
    }
    for index in [0usize, 7, COUNT - 1] {
        script.push_str(&format!("--extra-index-url=\"$INDEX{index}\" "));
    }
    script.push_str("demo");
    let command = lower(&script);
    assert_eq!(command.network_targets(), expected);
    assert!(
        command.has_unknown(),
        "dynamic index destinations must remain unknown: {:?}",
        command.effects
    );
    assert!(
        command.affected_paths().iter().any(|path| path == "demo"),
        "package operand was lost: {:?}",
        command.affected_paths()
    );
    assert!(
        command
            .affected_paths()
            .iter()
            .all(|path| !path.contains("INDEX")),
        "dynamic index operand leaked into file targets: {:?}",
        command.affected_paths()
    );
    assert!(
        command
            .positional_args
            .iter()
            .all(|arg| !arg.contains("INDEX")),
        "dynamic index operand remained positional: {:?}",
        command.positional_args
    );
}

#[test]
fn git_archive_remote_evidence_deduplicates_many_remotes_in_order() {
    const COUNT: usize = 2_000;
    let mut script = String::from("git archive ");
    let mut expected_targets = Vec::with_capacity(COUNT);
    let mut expected_domains = Vec::with_capacity(COUNT);
    for index in 0..COUNT {
        let remote = format!("host{index}.example:repo{index}.git");
        script.push_str(&format!("--remote={remote} "));
        expected_targets.push(remote.clone());
        expected_domains.push(format!("host{index}.example"));
        if index % 53 == 0 {
            script.push_str(&format!("--remote={remote} "));
        }
    }
    script.push_str("HEAD");
    let command = lower(&script);
    assert_eq!(command.network_targets(), expected_targets);
    assert_eq!(command.network_domains(), expected_domains);
    assert_eq!(command.affected_ports(), vec![22]);
    assert!(
        !command.has_unknown(),
        "static archive remotes were marked unknown: {:?}",
        command.effects
    );
}
