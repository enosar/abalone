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

fn has_arbitrary_exec(command: &CommandIntent) -> bool {
    command.intents.iter().any(
        |intent| matches!(intent, IntentKind::ArbitraryExec { runner } if runner.contains("git")),
    )
}

fn has_process_exec(command: &CommandIntent) -> bool {
    command
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::ProcessExec { runner } if runner.contains("git")))
}

#[test]
fn git_archive_exec_overrides_emit_execution_without_operand_leaks() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let helper = "/tmp/helper";
    let static_cases = [
        format!("git archive --remote=ssh://git.example:2222/repo.git --exec={helper} HEAD"),
        format!("git archive --remote=ssh://git.example:2222/repo.git --exec {helper} HEAD"),
        format!("git archive --remote=ssh://git.example:2222/repo.git --exe={helper} HEAD"),
        format!("git archive --remote=ssh://git.example:2222/repo.git --exe {helper} HEAD"),
        format!(
            "env FOO=1 git archive --remote=ssh://git.example:2222/repo.git --exec={helper} HEAD"
        ),
        format!(
            "busybox env git archive --remote=ssh://git.example:2222/repo.git --exec={helper} HEAD"
        ),
    ];
    for script in &static_cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert!(
            has_arbitrary_exec(&command),
            "{script}: missing git execution override: {:?}",
            command.intents
        );
        assert!(
            has_process_exec(&command),
            "{script}: missing process_exec effect: {:?}",
            command.effects
        );
        assert_forbidden_absent(&command, &evaluation, &[helper], script);
        assert!(
            command.affected_paths().iter().any(|path| path == "HEAD"),
            "{script}: tree-ish operand was lost: {:?}",
            command.affected_paths()
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains("git.example") && !path.contains("ssh://")),
            "{script}: remote was treated as a file operand: {:?}",
            command.affected_paths()
        );
        assert!(
            command
                .positional_args
                .iter()
                .all(|arg| !arg.contains(helper) && !arg.contains("git.example")),
            "{script}: option operand leaked into positional args: {:?}",
            command.positional_args
        );
        assert!(
            command.positional_args.iter().any(|arg| arg == "HEAD"),
            "{script}: HEAD positional was lost: {:?}",
            command.positional_args
        );
        assert!(
            command
                .network_targets()
                .contains(&"ssh://git.example:2222/repo.git".to_string()),
            "{script}: archive remote evidence was lost: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_domains()
                .contains(&"git.example".to_string()),
            "{script}: archive remote domain was lost: {:?}",
            command.network_domains()
        );
        assert!(
            command.affected_ports().contains(&2222),
            "{script}: archive remote port was lost: {:?}",
            command.affected_ports()
        );
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
    }

    for script in [
        r#"git archive --remote=ssh://git.example:2222/repo.git --exec="$HELPER" HEAD"#,
        r#"git archive --remote=ssh://git.example:2222/repo.git --exec "$HELPER" HEAD"#,
    ] {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert!(
            has_arbitrary_exec(&command),
            "{script}: missing git execution override: {:?}",
            command.intents
        );
        assert!(
            has_process_exec(&command),
            "{script}: missing process_exec effect: {:?}",
            command.effects
        );
        assert_forbidden_absent(&command, &evaluation, &["$HELPER"], script);
        assert!(
            command.positional_args.iter().any(|arg| arg == "HEAD"),
            "{script}: HEAD positional was lost: {:?}",
            command.positional_args
        );
        assert!(
            command
                .network_targets()
                .contains(&"ssh://git.example:2222/repo.git".to_string()),
            "{script}: archive remote evidence was lost: {:?}",
            command.network_targets()
        );
    }

    for script in [
        "git archive --remote=ssh://git.example:2222/repo.git HEAD",
        "git archive --format --exec=/tmp/helper HEAD",
    ] {
        let command = lower(script);
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: unexpected execution override: {:?}",
            command.intents
        );
    }
}

#[test]
fn pip_attached_index_flags_are_sanitized_in_intent_ir_and_cedar_context() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        (
            format!(r#"pip install -i"https://alice:{secret}@$HOST/simple" demo"#),
            "-i",
            "https://$HOST/simple",
            true,
        ),
        (
            format!(
                r#"pip3 install --index-url="https://alice:{secret}@packages.example:8443/simple" demo"#
            ),
            "--index-url",
            "https://packages.example:8443/simple",
            false,
        ),
        (
            format!(
                r#"pip install --extra-index-url="https://alice:{secret}@packages.example/simple" demo"#
            ),
            "--extra-index-url",
            "https://packages.example/simple",
            false,
        ),
        (
            format!(r#"pip3 install -i "https://alice:{secret}@packages.example/simple" demo"#),
            "-i",
            "https://packages.example/simple",
            false,
        ),
        (
            format!(r#"env FOO=1 pip install -i"https://alice:{secret}@$HOST/simple" demo"#),
            "-i",
            "https://$HOST/simple",
            true,
        ),
    ];
    for (script, option, expected_target, dynamic) in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], script);
        assert!(
            command.flags.iter().any(|flag| flag == option),
            "{script}: index option was lost: {:?}",
            command.flags
        );
        assert!(
            command.positional_args.iter().any(|arg| arg == "demo"),
            "{script}: package operand was lost: {:?}",
            command.positional_args
        );
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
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
            *dynamic,
            "{script}: dynamic/unknown state changed: {:?}",
            command.effects
        );
    }
}

#[test]
fn cargo_slash_key_values_are_checked_for_credentials_while_paths_remain() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let credential_cases = [
        format!(
            r#"cargo --config='source."https://mirror.example".registry="https://alice:{secret}@packages.example"' fetch"#
        ),
        format!(
            r#"cargo --config 'source."https://mirror.example".registry="https://alice:{secret}@packages.example"' fetch"#
        ),
        format!(
            r#"cargo --config='source."https://mirror.example".registry="https://alice:{secret}@packages.example/?token={secret}"' fetch"#
        ),
    ];
    for script in &credential_cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], script);
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains("mirror.example") && !path.contains("packages.example")),
            "{script}: credential config leaked into file targets: {:?}",
            command.affected_paths()
        );
    }

    for (script, expected_fragment) in [
        (
            r#"cargo --config='source."https://mirror.example".registry="https://packages.example"' fetch"#,
            r#"source."https://mirror.example".registry"#,
        ),
        (
            r#"cargo --config 'source."https://mirror.example".registry="https://packages.example"' fetch"#,
            r#"source."https://mirror.example".registry"#,
        ),
        (
            r#"cargo --config='source."https://mirror.example".registry="/srv/config.toml"' fetch"#,
            r#"source."https://mirror.example".registry"#,
        ),
        (
            "cargo --config /srv/cargo-config.toml fetch",
            "/srv/cargo-config.toml",
        ),
        (
            "cargo --config=/srv/cargo-config.toml fetch",
            "/srv/cargo-config.toml",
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

#[test]
fn transfer_jump_and_rsh_options_are_absent_from_published_positionals() {
    let cases: [(&str, &[&str]); 10] = [
        (
            "scp -J alice@jump.example:2222 files.example:report local",
            &["files.example:report", "local"],
        ),
        (
            "scp -Jjump.example:2222 files.example:report local",
            &["files.example:report", "local"],
        ),
        (
            "scp -o ProxyJump=jump.example:2222 files.example:report local",
            &["files.example:report", "local"],
        ),
        (
            "scp -oProxyJump=alice@jump.example:2222 files.example:report local",
            &["files.example:report", "local"],
        ),
        (
            "scp files.example:report local -J jump.example:2222",
            &["files.example:report", "local"],
        ),
        (
            "sftp -J jump.example:2222 sftp://files.example/path",
            &["sftp://files.example/path"],
        ),
        (
            r#"rsync -e "ssh -J jump.example:2222" files.example:report local"#,
            &["files.example:report", "local"],
        ),
        (
            r#"rsync --rsh="ssh -o ProxyJump=jump.example:2222" files.example:report local"#,
            &["files.example:report", "local"],
        ),
        (
            r#"env FOO=1 scp -J "$USER@jump.example:2201" files.example:report local"#,
            &["files.example:report", "local"],
        ),
        (
            "busybox env scp -J jump.example:2222 files.example:report local",
            &["files.example:report", "local"],
        ),
    ];
    for (script, expected) in cases {
        let command = lower(script);
        assert_eq!(
            command.positional_args, expected,
            "{script}: projected positionals are wrong"
        );
        for path in command.affected_paths() {
            assert!(
                !path.contains("jump.example")
                    && !path.contains("ProxyJump")
                    && !path.contains("ssh -"),
                "{script}: transport option leaked into path {path:?}"
            );
        }
        assert!(
            command
                .network_domains()
                .contains(&"jump.example".to_string()),
            "{script}: jump host evidence was lost: {:?}",
            command.network_domains()
        );
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: main destination domain was lost: {:?}",
            command.network_domains()
        );
    }
}

#[test]
fn npm_named_package_urls_preserve_destination_and_package_name() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        (
            format!("npm install demo@https://alice:{secret}@packages.example:8443/demo.tgz"),
            "demo",
            "https://packages.example:8443/demo.tgz",
            "packages.example",
            8443,
            false,
        ),
        (
            format!(
                "npm install @scope/demo@https://alice:{secret}@packages.example:8443/demo.tgz"
            ),
            "@scope/demo",
            "https://packages.example:8443/demo.tgz",
            "packages.example",
            8443,
            false,
        ),
        (
            format!("pnpm install demo@https://alice:{secret}@$HOST/demo.tgz"),
            "demo",
            "https://$HOST/demo.tgz",
            "",
            443,
            true,
        ),
        (
            format!("npm install demo@git+https://alice:{secret}@git.example:9443/repo.git"),
            "demo",
            "git+https://git.example:9443/repo.git",
            "git.example",
            9443,
            false,
        ),
    ];
    for (script, package, target, domain, port, dynamic) in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|value| value == target),
            "{script}: sanitized destination was lost: {:?}",
            command.network_targets()
        );
        if !domain.is_empty() {
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|value| value == domain),
                "{script}: destination domain was lost: {:?}",
                command.network_domains()
            );
        }
        assert!(
            command.affected_ports().contains(port),
            "{script}: destination port was lost: {:?}",
            command.affected_ports()
        );
        assert!(
            command.positional_args.iter().any(|arg| arg == *package),
            "{script}: package name was lost: {:?}",
            command.positional_args
        );
        assert!(
            command.affected_paths().iter().any(|path| path == *package),
            "{script}: package path was lost: {:?}",
            command.affected_paths()
        );
        assert_eq!(
            command.has_unknown(),
            *dynamic,
            "{script}: dynamic/unknown state changed: {:?}",
            command.effects
        );
    }

    for (script, expected_operand) in [
        (
            "npm install demo@file:../local-package",
            "demo@file:../local-package",
        ),
        (
            "npm install demo@file:///tmp/local-package.tgz",
            "demo@file:///tmp/local-package.tgz",
        ),
        ("npm install ./local-dir", "./local-dir"),
        ("npm install demo@../local-dir", "demo@../local-dir"),
    ] {
        let command = lower(script);
        assert!(
            command
                .positional_args
                .iter()
                .any(|arg| arg == expected_operand),
            "{script}: local package spec was altered: {:?}",
            command.positional_args
        );
    }
}

#[test]
fn npm_config_many_scheme_prefixes_sanitize_final_credential_url() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let mut value = String::new();
    for _ in 0..5_000 {
        value.push_str("https://a/");
    }
    value.push_str(&format!(
        "https://alice:{secret}@packages.example:8443/report"
    ));
    let script = format!("npm config set message '{value}'");
    let command = lower(&script);
    let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], &script);
    let actions = command.describe_actions().join(" ");
    assert!(
        actions.contains("packages.example"),
        "sanitized final destination was lost from actions: {actions}"
    );

    let mut spaced = String::new();
    for _ in 0..2_000 {
        spaced.push_str("https://a/ ");
    }
    spaced.push_str(&format!("https://alice:{secret}@packages.example/report"));
    let script = format!("npm config set message '{spaced}'");
    let command = lower(&script);
    let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    assert_forbidden_absent(&command, &evaluation, &[secret, "alice"], &script);
    let actions = command.describe_actions().join(" ");
    assert!(
        !actions.contains(secret) && !actions.contains("alice"),
        "spaced credential URL leaked into actions: {actions}"
    );
}
