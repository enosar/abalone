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

#[test]
fn npm_auth_operands_are_excluded_from_effects_paths_actions_and_intents() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let cases: &[(&str, &[&str])] = &[
        ("npm publish --otp 123456 package.tgz", &["123456"]),
        ("npm publish --otp=123456 package.tgz", &["123456"]),
        ("npm token revoke npm_TOKENMARKER", &["TOKENMARKER"]),
        ("npm token delete npm_TOKENMARKER", &["TOKENMARKER"]),
        (
            "npm token revoke --otp 123456 npm_TOKENMARKER",
            &["123456", "TOKENMARKER"],
        ),
        (
            "pnpm publish --otp 123456 package.tgz",
            &["123456"],
        ),
        (
            "npm login --username USERMARKER --password PASSMARKER --email EMAILMARKER --otp 123456",
            &["USERMARKER", "PASSMARKER", "EMAILMARKER", "123456"],
        ),
    ];
    for (script, forbidden) in cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, forbidden, script);
    }

    for script in [
        "npm publish --otp 123456 package.tgz",
        "npm publish --otp=123456 package.tgz",
    ] {
        let command = lower(script);
        assert!(
            command
                .affected_paths()
                .contains(&"package.tgz".to_string()),
            "{script}: ordinary package operand was lost: {:?}",
            command.affected_paths()
        );
    }

    let network = lower("npm install --registry https://registry.example.org example-pkg");
    assert!(
        network
            .network_domains()
            .contains(&"registry.example.org".to_string()),
        "{:?}",
        network.effects
    );
    assert!(network
        .affected_paths()
        .contains(&"example-pkg".to_string()));

    let config = lower("npm config set //registry.example.org/:always-auth=true");
    assert!(
        config
            .affected_paths()
            .contains(&"//registry.example.org/:always-auth=true".to_string()),
        "{:?}",
        config.affected_paths()
    );
}

#[test]
fn cargo_config_credentials_are_filtered_while_benign_config_remains() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let cases: &[(&str, &[&str])] = &[
        (
            r#"cargo --config 'registry.token="TOKENMARKER"' publish"#,
            &["TOKENMARKER"],
        ),
        (
            "cargo --config=registry.token=TOKENMARKER publish",
            &["TOKENMARKER"],
        ),
        (
            r#"cargo publish --config 'registry.token="TOKENMARKER"'"#,
            &["TOKENMARKER"],
        ),
        (
            "cargo --config registries.private.token=TOKENMARKER --config net.offline=true publish",
            &["TOKENMARKER"],
        ),
        (
            r#"cargo --config 'registry.token="TOKENMARKER"' --config /srv/cargo-config.toml publish"#,
            &["TOKENMARKER"],
        ),
    ];
    for (script, forbidden) in cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, forbidden, script);
    }

    let mixed = lower(
        r#"cargo --config 'registry.token="TOKENMARKER"' --config /srv/cargo-config.toml publish"#,
    );
    assert!(
        mixed
            .affected_paths()
            .contains(&"/srv/cargo-config.toml".to_string()),
        "{:?}",
        mixed.affected_paths()
    );

    let inline_path = lower("cargo --config=/srv/inline-cargo.toml publish");
    assert!(
        inline_path
            .affected_paths()
            .contains(&"/srv/inline-cargo.toml".to_string()),
        "{:?}",
        inline_path.affected_paths()
    );

    let benign = lower("cargo --config net.offline=true publish");
    assert!(
        benign
            .affected_paths()
            .contains(&"net.offline=true".to_string()),
        "{:?}",
        benign.affected_paths()
    );
}

#[test]
fn git_config_secrets_are_excluded_and_config_targets_are_modeled() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let scripts = [
        format!("git config --global http.extraHeader 'Authorization: Bearer {secret}'"),
        format!("git config --local http.extraHeader 'Authorization: Bearer {secret}'"),
        format!("git config --system http.extraHeader 'Authorization: Bearer {secret}'"),
        format!("git config --worktree http.extraHeader 'Authorization: Bearer {secret}'"),
        format!(
            "git config --file /srv/repo.gitconfig http.extraHeader 'Authorization: Bearer {secret}'"
        ),
        format!(
            "git config --file=/srv/repo.gitconfig http.extraHeader 'Authorization: Bearer {secret}'"
        ),
        format!(
            "git config -f /srv/repo.gitconfig http.extraHeader 'Authorization: Bearer {secret}'"
        ),
        "git config --global --get http.extraHeader".to_string(),
        "git config --global --unset http.extraHeader".to_string(),
        "git config --global --unset-all http.extraHeader".to_string(),
        format!("git config --global --add http.extraHeader 'Authorization: Bearer {secret}'"),
    ];
    for script in &scripts {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(
            &command,
            &evaluation,
            &[secret, "http.extraHeader", "Authorization"],
            script,
        );
    }

    let write_cases = [
        (
            format!("git config --global http.extraHeader 'Authorization: Bearer {secret}'"),
            "~/.gitconfig",
        ),
        (
            "git config --local http.extraHeader test".to_string(),
            ".git/config",
        ),
        (
            "git config --system http.extraHeader test".to_string(),
            "/etc/gitconfig",
        ),
        (
            "git config --worktree http.extraHeader test".to_string(),
            ".git/config.worktree",
        ),
        (
            "git config --file /srv/repo.gitconfig http.extraHeader test".to_string(),
            "/srv/repo.gitconfig",
        ),
        (
            "git config --file=/srv/repo.gitconfig http.extraHeader test".to_string(),
            "/srv/repo.gitconfig",
        ),
        (
            "git config -f /srv/repo.gitconfig http.extraHeader test".to_string(),
            "/srv/repo.gitconfig",
        ),
        (
            "git config --global --unset http.extraHeader".to_string(),
            "~/.gitconfig",
        ),
        (
            "git config --global --unset-all http.extraHeader".to_string(),
            "~/.gitconfig",
        ),
    ];
    for (script, expected_target) in write_cases {
        let command = lower(&script);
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
    }

    let read_cases = [
        ("git config --global --get http.extraHeader", "~/.gitconfig"),
        ("git config --local --get http.extraHeader", ".git/config"),
        (
            "git config --file /srv/custom.gitconfig --get http.extraHeader",
            "/srv/custom.gitconfig",
        ),
        ("git config --global --list", "~/.gitconfig"),
        ("git config --global http.extraHeader", "~/.gitconfig"),
    ];
    for (script, expected_target) in read_cases {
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
            "{script}: get/list form reported a write: {:?}",
            command.intents
        );
    }
}

#[test]
fn mapfile_and_readarray_callbacks_emit_execution_and_retain_read_and_assignment() {
    let callback = "CALLBACKMARKER";
    let scripts = [
        format!("mapfile -C 'echo {callback}' -c 1 rows < input.txt"),
        format!("readarray -C 'echo {callback}' -c 1 rows < input.txt"),
        format!("mapfile -C'echo {callback}' rows < input.txt"),
        format!("readarray --callback 'echo {callback}' rows < input.txt"),
    ];
    for script in &scripts {
        let command = lower_with(script, ShellDialect::Bash);
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: missing arbitrary_exec: {:?}",
            command.intents
        );
        assert_eq!(
            command.primary_intent_name(),
            "arbitrary_exec",
            "{script}: {:?}",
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
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::VariableAssignment)),
            "{script}: assignment intent was lost: {:?}",
            command.intents
        );
        assert!(
            command.intents.iter().any(|intent| matches!(
                intent,
                IntentKind::ReadFiles { targets } if targets.contains(&"input.txt".to_string())
            )),
            "{script}: read intent was lost: {:?}",
            command.intents
        );
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileRead { paths } if paths.contains(&"input.txt".to_string())
            )),
            "{script}: file read effect was lost: {:?}",
            command.effects
        );
        assert_eq!(
            command.affected_paths(),
            vec!["input.txt".to_string()],
            "{script}: callback or option operands became file targets"
        );
    }

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    for script in &scripts {
        let result = engine.check(script, ShellDialect::Bash).unwrap();
        assert!(
            !result.allowed,
            "{script}: policy denying arbitrary_exec should deny mapfile callback"
        );
        let command = &result.intent_ir.intents[0];
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            command.intents
        );
        assert!(
            command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: {:?}",
            command.effects
        );
    }
}

#[test]
fn mapfile_non_callback_options_do_not_emit_execution_or_leak_operands() {
    let scripts = [
        "mapfile rows < input.txt",
        "mapfile -t rows < input.txt",
        "mapfile -n 5 rows < input.txt",
        "mapfile -O 2 rows < input.txt",
        "mapfile -s 1 rows < input.txt",
        "mapfile -u 0 rows < input.txt",
        "readarray -t -n 5 -O 2 -s 1 -u 0 rows < input.txt",
        "mapfile -n -C rows < input.txt",
        "readarray -n -C rows < input.txt",
    ];
    for script in scripts {
        let command = lower_with(script, ShellDialect::Bash);
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: non-callback mapfile option reported execution: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: non-callback mapfile option reported process_exec: {:?}",
            command.effects
        );
        assert_eq!(
            command.affected_paths(),
            vec!["input.txt".to_string()],
            "{script}: option operand became a file target: {:?}",
            command.affected_paths()
        );
        let env_keys = command.effects.iter().find_map(|effect| match effect {
            Effect::EnvMutation { keys } => Some(keys.clone()),
            _ => None,
        });
        assert_eq!(
            env_keys,
            Some(vec!["rows".to_string()]),
            "{script}: option operand became a variable name: {:?}",
            command.effects
        );
    }
}

#[test]
fn command_bearing_process_launchers_emit_execution_without_process_control() {
    let scripts = [
        "taskset 1 sh -c 'echo finished'",
        "taskset -c 0 sh -c 'echo finished'",
        "busybox taskset 1 sh -c 'echo finished'",
        "ssh-agent sh -c 'echo finished'",
        "ssh-agent -a /tmp/agent.sock sh -c 'echo finished'",
    ];
    for script in scripts {
        let command = lower(script);
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: missing arbitrary_exec: {:?}",
            command.intents
        );
        assert_eq!(
            command.primary_intent_name(),
            "arbitrary_exec",
            "{script}: {:?}",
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
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ProcessControl { .. })),
            "{script}: command-bearing launcher kept process_control: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessSignal { .. })),
            "{script}: command-bearing launcher kept process_signal: {:?}",
            command.effects
        );
    }

    let wrapped = lower("busybox taskset 1 sh -c 'echo finished'");
    assert_eq!(wrapped.delegated_program.as_deref(), Some("taskset"));

    let control_scripts = [
        "ssh-agent -k",
        "ssh-agent -l",
        "ssh-agent -s",
        "ssh-agent -a /tmp/agent.sock",
        "taskset -p",
        "taskset -p 1234",
        "taskset -p 0x3 1234",
        "taskset -c 0",
        "taskset 1",
        "busybox taskset -p",
        "busybox taskset -c 0",
    ];
    for script in control_scripts {
        let command = lower(script);
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: control/inspection form reported execution: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: control/inspection form reported process_exec: {:?}",
            command.effects
        );
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ProcessControl { .. })),
            "{script}: control/inspection form lost process_control: {:?}",
            command.intents
        );
    }
}

#[test]
fn external_trap_fallback_uses_external_command_unknown_while_builtin_stays_inspect() {
    for script in ["/tmp/trap -p", "env trap -p", "/bin/trap -l"] {
        let command = lower(script);
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ExternalCommand)),
            "{script}: missing external_command fallback: {:?}",
            command.intents
        );
        assert!(
            command.has_unknown(),
            "{script}: missing unknown effect: {:?}",
            command.effects
        );
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::SystemInspect)),
            "{script}: external trap incorrectly used builtin inspection: {:?}",
            command.intents
        );
    }

    let builtin = lower_with("trap -p", ShellDialect::Bash);
    assert!(
        builtin
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::SystemInspect)),
        "{:?}",
        builtin.intents
    );
    assert!(
        !builtin
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ExternalCommand)),
        "{:?}",
        builtin.intents
    );
    assert!(!builtin.has_unknown(), "{:?}", builtin.effects);
}

#[test]
fn numeric_trap_first_operand_resets_all_signals_without_execution() {
    let reset_cases = [
        ("trap 2 15", ShellDialect::Sh, vec!["2", "15"]),
        ("trap 2", ShellDialect::Bash, vec!["2"]),
        ("trap -- 2 15", ShellDialect::Sh, vec!["2", "15"]),
        ("trap - 2 15", ShellDialect::Bash, vec!["2", "15"]),
        ("trap '2' SIGINT", ShellDialect::Bash, vec!["2", "SIGINT"]),
        ("trap 0", ShellDialect::Sh, vec!["0"]),
    ];
    for (script, dialect, expected_targets) in reset_cases {
        let command = lower_with(script, dialect);
        assert!(
            !command.intents.iter().any(|intent| matches!(
                intent,
                IntentKind::ArbitraryExec { .. } | IntentKind::ExternalCommand
            )),
            "{script}: reset reported execution: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: reset reported process_exec: {:?}",
            command.effects
        );
        let targets = command
            .intents
            .iter()
            .find_map(|intent| match intent {
                IntentKind::ProcessControl { targets, .. } => Some(targets),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{script}: missing process_control intent"));
        let expected: Vec<String> = expected_targets.into_iter().map(str::to_string).collect();
        assert_eq!(targets, &expected, "{script}");
    }

    let command_cases = [
        ("trap 'echo 2' 15", ShellDialect::Sh, vec!["15"]),
        ("trap \"echo 2\" 2", ShellDialect::Bash, vec!["2"]),
        (
            "trap '2; echo finished' SIGINT",
            ShellDialect::Sh,
            vec!["SIGINT"],
        ),
    ];
    for (script, dialect, expected_signals) in command_cases {
        let command = lower_with(script, dialect);
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: command-bearing trap missing arbitrary_exec: {:?}",
            command.intents
        );
        assert_eq!(
            command.primary_intent_name(),
            "arbitrary_exec",
            "{script}: {:?}",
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
        let targets = command
            .intents
            .iter()
            .find_map(|intent| match intent {
                IntentKind::ProcessControl { targets, .. } => Some(targets),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{script}: missing process_control intent"));
        let expected: Vec<String> = expected_signals.into_iter().map(str::to_string).collect();
        assert_eq!(targets, &expected, "{script}");
    }
}
