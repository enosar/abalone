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

fn read_targets(command: &CommandIntent) -> Vec<String> {
    command
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ReadFiles { targets } => Some(targets.clone()),
            _ => None,
        })
        .flatten()
        .collect()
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
fn npm_token_revocation_removes_every_operand_and_preserves_other_commands() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let cases: &[(&str, &[&str])] = &[
        ("npm token rm npm_TOKENMARKER", &["TOKENMARKER"]),
        (
            "npm token revoke npm_FIRST npm_TOKENMARKER",
            &["FIRST", "TOKENMARKER"],
        ),
        (
            "npm token revoke --registry https://registry.example.org npm_FIRST npm_TOKENMARKER",
            &["FIRST", "TOKENMARKER"],
        ),
        (
            "npm token revoke --registry=https://registry.example.org --otp 123456 npm_FIRST npm_TOKENMARKER",
            &["123456", "FIRST", "TOKENMARKER"],
        ),
        (
            "pnpm token rm --registry https://registry.example.org npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "pnpm token delete --registry=https://registry.example.org npm_FIRST npm_TOKENMARKER",
            &["FIRST", "TOKENMARKER"],
        ),
        (
            "npm token revoke --registry https://registry.example.org --//registry.example.org/:_authToken AUTHMARKER npm_FIRST npm_TOKENMARKER",
            &["AUTHMARKER", "FIRST", "TOKENMARKER"],
        ),
    ];
    for (script, forbidden) in cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, forbidden, script);
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains('@')),
            "{script}: credential path leaked: {:?}",
            command.affected_paths()
        );
        if script.contains("registry.example.org") {
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == "registry.example.org"),
                "{script}: registry endpoint was lost: {:?}",
                command.effects
            );
            assert!(
                command
                    .network_targets()
                    .contains(&"https://registry.example.org".to_string()),
                "{script}: registry target was lost: {:?}",
                command.network_targets()
            );
        }
    }

    for script in [
        "npm token list --registry https://registry.example.org",
        "npm token create --registry https://registry.example.org --otp 123456",
        "pnpm token create --registry=https://registry.example.org --otp=123456",
    ] {
        let command = lower(script);
        assert!(
            command
                .network_domains()
                .iter()
                .any(|domain| domain == "registry.example.org"),
            "{script}: registry endpoint was lost: {:?}",
            command.effects
        );
        let actions = command.describe_actions().join(" ");
        assert!(
            !actions.contains("123456"),
            "{script}: OTP leaked in actions: {actions}"
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "token"),
            "{script}: token command operand was lost: {:?}",
            command.affected_paths()
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path == "list" || path == "create"),
            "{script}: action operand was lost: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn cargo_config_url_userinfo_delimiters_are_recognized_and_filtered() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        format!(
            r#"cargo --config='http.proxy="http://alice:abc,{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config 'http.proxy="http://alice:abc;{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config='http.proxy="http://alice:abc:{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config=http.proxy="http://alice:abc,{secret}@proxy.example:8080" fetch"#
        ),
        format!(
            r#"cargo fetch --config 'http.proxy="http://alice:{secret}%40escaped@proxy.example:8080"'"#
        ),
        format!(
            r#"cargo --config 'http.proxy="http://alice:p@ss:{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config 'http.proxy="http://alice:abc,{secret}@proxy.example:8080"' --config net.offline=true fetch"#
        ),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret], script);
    }

    let mixed = lower(&format!(
        r#"cargo --config 'http.proxy="http://alice:abc,{secret}@proxy.example:8080"' --config /srv/cargo-config.toml fetch"#
    ));
    assert!(
        mixed
            .affected_paths()
            .contains(&"/srv/cargo-config.toml".to_string()),
        "{:?}",
        mixed.affected_paths()
    );
    assert!(
        mixed
            .affected_paths()
            .iter()
            .all(|path| !path.contains(secret)),
        "{:?}",
        mixed.affected_paths()
    );
    let mixed_inline = lower(&format!(
        r#"cargo --config=http.proxy="http://alice:abc,{secret}@proxy.example:8080" --config net.offline=true fetch"#
    ));
    assert!(
        mixed_inline
            .affected_paths()
            .contains(&"net.offline=true".to_string()),
        "{:?}",
        mixed_inline.affected_paths()
    );

    let inline_benign = lower(r#"cargo --config 'http.proxy="http://proxy.example:8080"' fetch"#);
    assert!(
        inline_benign
            .affected_paths()
            .iter()
            .any(|path| path.contains("http.proxy") && path.contains("proxy.example:8080")),
        "benign inline config was lost: {:?}",
        inline_benign.affected_paths()
    );
    let benign_value = lower("cargo --config net.offline=true fetch");
    assert!(
        benign_value
            .affected_paths()
            .contains(&"net.offline=true".to_string()),
        "{:?}",
        benign_value.affected_paths()
    );
}

fn assert_git_config_read(script: &str, expected_target: &str) {
    let command = lower(script);
    assert_eq!(
        command.affected_paths(),
        vec![expected_target.to_string()],
        "{script}"
    );
    assert!(
        matches!(
            command.primary_intent(),
            Some(IntentKind::ReadFiles { targets })
                if targets == &vec![expected_target.to_string()]
        ),
        "{script}: {:?}",
        command.intents
    );
    assert!(
        !command
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::WriteFiles { .. })),
        "{script}: read action reported a write: {:?}",
        command.intents
    );
}

fn assert_git_config_write(script: &str, expected_target: &str) {
    let command = lower(script);
    assert_eq!(
        command.affected_paths(),
        vec![expected_target.to_string()],
        "{script}"
    );
    assert!(
        matches!(
            command.primary_intent(),
            Some(IntentKind::WriteFiles { targets, .. })
                if targets == &vec![expected_target.to_string()]
        ),
        "{script}: {:?}",
        command.intents
    );
    assert!(
        !command
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ReadFiles { .. })),
        "{script}: write action reported a read: {:?}",
        command.intents
    );
}

#[test]
fn git_config_stops_option_parsing_at_the_first_key() {
    let secret = "TOKENMARKER";
    let write_cases = [
        ("git config --global example.setting -1", "~/.gitconfig"),
        ("git config set --global example.setting -1", "~/.gitconfig"),
        ("git config --local example.setting --other", ".git/config"),
        (
            "git config --global example.setting --file=TOKENMARKER",
            "~/.gitconfig",
        ),
        (
            "git config set --global example.setting --file=TOKENMARKER",
            "~/.gitconfig",
        ),
        (
            "git config set --file /srv/repo.gitconfig example.setting --file=TOKENMARKER",
            "/srv/repo.gitconfig",
        ),
        ("git config --global example.setting value", "~/.gitconfig"),
    ];
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    for (script, expected_target) in write_cases {
        assert_git_config_write(script, expected_target);
        if script.contains(secret) {
            let command = lower(script);
            let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
            assert_forbidden_absent(&command, &evaluation, &[secret], script);
        }
    }

    let read_cases = [
        ("git config --global example.setting", "~/.gitconfig"),
        ("git config get --global example.setting", "~/.gitconfig"),
        (
            "git config get --file /srv/repo.gitconfig --global example.setting",
            "/srv/repo.gitconfig",
        ),
        (
            "git config --global --get example.setting --file=TOKENMARKER",
            "~/.gitconfig",
        ),
        (
            "git config get --global --default -1 example.setting",
            "~/.gitconfig",
        ),
    ];
    for (script, expected_target) in read_cases {
        assert_git_config_read(script, expected_target);
        if script.contains(secret) {
            let command = lower(script);
            let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
            assert_forbidden_absent(&command, &evaluation, &[secret], script);
        }
    }
}

#[test]
fn pip_direct_references_preserve_network_evidence_without_credential_leaks() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        format!("pip install 'demo @ https://alice:{secret}@packages.example/demo.zip'"),
        format!(
            "pip install 'demo[extra,other] @ https://alice:{secret}@packages.example/demo.zip ; python_version >= \"3.10\"'"
        ),
        format!(
            "pip install -e 'pkg @ https://alice:{secret}@packages.example/pkg.whl'"
        ),
        format!(
            "pip3 install --index-url https://alice:{secret}@index.example simple"
        ),
        format!(
            "pip install 'demo @ https://packages.example/demo.zip?token={secret}'"
        ),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret], script);
        assert!(
            command
                .network_domains()
                .iter()
                .any(|domain| domain == "packages.example" || domain == "index.example"),
            "{script}: network domain was lost: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("packages.example")
                    || target.contains("index.example")),
            "{script}: network target was lost: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains(" @ ")),
            "{script}: raw requirement became a file target: {:?}",
            command.affected_paths()
        );
        assert!(
            command
                .positional_args
                .iter()
                .all(|arg| !arg.contains(secret) && !arg.contains(" @ ")),
            "{script}: raw requirement remained positional: {:?}",
            command.positional_args
        );
    }

    let repro = lower(&format!(
        "pip install 'demo @ https://alice:{secret}@packages.example/demo.zip'"
    ));
    assert!(
        repro
            .network_targets()
            .contains(&"https://packages.example/demo.zip".to_string()),
        "{:?}",
        repro.network_targets()
    );

    for (script, expected_domain) in [
        (
            "pip install 'demo @ https://packages.example/demo.zip'",
            "packages.example",
        ),
        (
            "pip install 'demo @ git+https://github.com/example/repo.git@v1'",
            "github.com",
        ),
        (
            "pip install -e 'pkg @ git+https://github.com/example/repo.git@v1'",
            "github.com",
        ),
    ] {
        let command = lower(script);
        assert!(
            command
                .network_domains()
                .iter()
                .any(|domain| domain == expected_domain),
            "{script}: domain was lost: {:?}",
            command.effects
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains(" @ ")),
            "{script}: raw requirement became a file target: {:?}",
            command.affected_paths()
        );
    }

    for (script, expected_path) in [
        ("pip install ./local-pkg", "./local-pkg"),
        ("pip install demo", "demo"),
        ("pip install /tmp/local.whl", "/tmp/local.whl"),
        ("pip install -e .", "."),
    ] {
        let command = lower(script);
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path == expected_path),
            "{script}: local path/package operand was lost: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn install_strip_programs_report_execution_and_remain_outside_transfer_operands() {
    let secret_program = "/bin/true";
    let scripts = [
        format!("install -s --strip-program {secret_program} source destination"),
        format!("install --strip --strip-program={secret_program} source destination"),
        format!("install --strip-program {secret_program} -s source destination"),
        format!("busybox install -s --strip-program {secret_program} source destination"),
        format!("env busybox install -s --strip-program {secret_program} source destination"),
        format!("env install -s --strip-program {secret_program} source destination"),
    ];
    for script in &scripts {
        let command = lower(script);
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: missing arbitrary_exec: {:?}",
            command.intents
        );
        assert!(
            command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: missing process_exec: {:?}",
            command.effects
        );
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::ProcessExec { runner } if runner.contains(secret_program)
            )),
            "{script}: strip program missing from execution evidence: {:?}",
            command.effects
        );
        assert_eq!(
            read_targets(&command),
            vec!["source".to_string()],
            "{script}: {:?}",
            command.intents
        );
        assert_eq!(
            write_targets(&command),
            vec!["destination".to_string()],
            "{script}: {:?}",
            command.intents
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| path != secret_program && !path.contains(secret_program)),
            "{script}: strip program became a transfer operand: {:?}",
            command.affected_paths()
        );
        assert!(
            command
                .positional_args
                .iter()
                .all(|arg| arg != secret_program),
            "{script}: strip program remained positional: {:?}",
            command.positional_args
        );
    }

    let wrapped = lower(&format!(
        "busybox install -s --strip-program {secret_program} source destination"
    ));
    assert_eq!(wrapped.program, "busybox");
    assert_eq!(wrapped.delegated_program.as_deref(), Some("install"));

    for script in [
        format!("install --strip-program {secret_program} source destination"),
        format!("install --strip-program={secret_program} source destination"),
    ] {
        let command = lower(&script);
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: strip program reported execution without -s: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: process_exec reported without -s: {:?}",
            command.effects
        );
        assert_eq!(read_targets(&command), vec!["source".to_string()]);
        assert_eq!(write_targets(&command), vec!["destination".to_string()]);
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| path != secret_program && !path.contains(secret_program)),
            "{script}: strip program became a transfer operand: {:?}",
            command.affected_paths()
        );
    }

    let multiple = lower(&format!(
        "install -s --strip-program {secret_program} --strip-program=/bin/false source destination"
    ));
    assert_eq!(
        multiple
            .intents
            .iter()
            .filter(|intent| matches!(intent, IntentKind::ArbitraryExec { .. }))
            .count(),
        2,
        "{:?}",
        multiple.intents
    );
    assert_eq!(read_targets(&multiple), vec!["source".to_string()]);
    assert_eq!(write_targets(&multiple), vec!["destination".to_string()]);

    let static_program = lower("install -s --strip-program /opt/tools/strip source destination");
    assert!(
        static_program.effects.iter().any(|effect| matches!(
            effect,
            Effect::ProcessExec { runner } if runner.contains("/opt/tools/strip")
        )),
        "{:?}",
        static_program.effects
    );

    let dynamic_program = lower("install -s --strip-program \"$STRIP\" source destination");
    assert!(
        dynamic_program
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
        "{:?}",
        dynamic_program.intents
    );
    assert_eq!(read_targets(&dynamic_program), vec!["source".to_string()]);
    assert_eq!(
        write_targets(&dynamic_program),
        vec!["destination".to_string()]
    );
    assert!(
        dynamic_program
            .affected_paths()
            .iter()
            .all(|path| !path.contains("STRIP")),
        "{:?}",
        dynamic_program.affected_paths()
    );
}
