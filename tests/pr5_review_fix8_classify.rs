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

fn assert_execution_launcher(script: &str) {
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
    let applet = script.strip_prefix("busybox ").and_then(|rest| {
        rest.split_whitespace()
            .next()
            .filter(|name| matches!(*name, "taskset" | "ionice" | "chrt" | "ssh-agent"))
    });
    if let Some(applet) = applet {
        assert_eq!(
            command.delegated_program.as_deref(),
            Some(applet),
            "{script}: delegated program changed: {command:?}"
        );
        assert_eq!(command.program, "busybox", "{script}");
    }
}

fn assert_non_execution_control(script: &str) {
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

#[test]
fn npm_token_operands_skip_option_values_and_preserve_registry_endpoints() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let cases: &[(&str, &[&str])] = &[
        (
            "npm token revoke --registry https://registry.example.org npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm token revoke --registry=https://registry.example.org npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm token revoke --otp 123456 --registry https://registry.example.org npm_TOKENMARKER",
            &["123456", "TOKENMARKER"],
        ),
        (
            "npm token revoke --registry https://registry.example.org --otp 123456 npm_TOKENMARKER",
            &["123456", "TOKENMARKER"],
        ),
        (
            "npm token delete --registry https://registry.example.org npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm token remove --registry=https://registry.example.org npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm token revoke --registry https://registry.example.org --//registry.example.org/:_authToken AUTHMARKER npm_TOKENMARKER",
            &["AUTHMARKER", "TOKENMARKER"],
        ),
        (
            "npm --registry https://registry.example.org token revoke npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "pnpm token revoke --registry https://registry.example.org npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "pnpm token delete --registry=https://registry.example.org npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        ("npm token revoke npm_TOKENMARKER", &["TOKENMARKER"]),
    ];
    for (script, forbidden) in cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, forbidden, script);
        if script.contains("registry.example.org") {
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == "registry.example.org"),
                "{script}: genuine registry endpoint was lost: {:?}",
                command.effects
            );
        }
    }

    let repro = lower("npm token revoke --registry https://registry.example.org npm_TOKENMARKER");
    assert!(
        repro
            .network_targets()
            .contains(&"https://registry.example.org".to_string()),
        "{:?}",
        repro.effects
    );
    assert!(!repro
        .affected_paths()
        .iter()
        .any(|path| path.contains("TOKENMARKER")));

    let basic = lower("npm token revoke npm_TOKENMARKER");
    assert_eq!(
        basic.affected_paths(),
        vec!["token".to_string(), "revoke".to_string()],
        "{:?}",
        basic.affected_paths()
    );

    for (script, forbidden) in [
        (
            "npm token create --registry https://registry.example.org --otp 123456",
            &["123456"][..],
        ),
        (
            "npm adduser --registry https://registry.example.org --otp 123456",
            &["123456"][..],
        ),
        (
            "npm adduser --registry https://registry.example.org --//registry.example.org/:_authToken AUTHMARKER",
            &["AUTHMARKER"][..],
        ),
    ] {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, forbidden, script);
        assert!(
            command
                .network_domains()
                .iter()
                .any(|domain| domain == "registry.example.org"),
            "{script}: registry endpoint lost: {:?}",
            command.effects
        );
    }
}

#[test]
fn cargo_config_url_credentials_are_filtered_across_config_forms() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        format!(r#"cargo --config='http.proxy="http://alice:{secret}@proxy.example:8080"' fetch"#),
        format!(r#"cargo --config 'http.proxy="http://alice:{secret}@proxy.example:8080"' fetch"#),
        format!(r#"cargo --config=http.proxy="http://alice:{secret}@proxy.example:8080" fetch"#),
        format!(r#"cargo fetch --config 'http.proxy="http://{secret}@proxy.example:8080"'"#),
        format!(r#"cargo --config 'http.proxy="http://proxy.example:8080/?token={secret}"' fetch"#),
        format!(
            r#"cargo --config 'http.proxy="http://alice:{secret}@proxy.example:8080"' --config net.offline=true fetch"#
        ),
        format!(
            r#"cargo --config=http.proxy="http://alice:{secret}@proxy.example:8080" --config=/srv/cargo-config.toml fetch"#
        ),
        format!(
            r#"cargo publish --config 'http.proxy="http://alice:{secret}@proxy.example:8080"'"#
        ),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret], script);
    }

    let mixed = lower(&format!(
        r#"cargo --config 'http.proxy="http://alice:{secret}@proxy.example:8080"' --config /srv/cargo-config.toml fetch"#
    ));
    assert!(
        mixed
            .affected_paths()
            .contains(&"/srv/cargo-config.toml".to_string()),
        "{:?}",
        mixed.affected_paths()
    );

    let mixed_inline = lower(&format!(
        r#"cargo --config=http.proxy="http://alice:{secret}@proxy.example:8080" --config net.offline=true fetch"#
    ));
    assert!(
        mixed_inline
            .affected_paths()
            .contains(&"net.offline=true".to_string()),
        "{:?}",
        mixed_inline.affected_paths()
    );

    let benign = lower(r#"cargo --config 'http.proxy="http://proxy.example:8080"' fetch"#);
    assert!(
        benign
            .affected_paths()
            .iter()
            .any(|path| path.contains("http.proxy"))
            && benign
                .affected_paths()
                .iter()
                .any(|path| path.contains("proxy.example:8080")),
        "benign inline config was lost: {:?}",
        benign.affected_paths()
    );

    let inline_path = lower("cargo --config=/srv/inline-cargo.toml fetch");
    assert!(
        inline_path
            .affected_paths()
            .contains(&"/srv/inline-cargo.toml".to_string()),
        "{:?}",
        inline_path.affected_paths()
    );
}

#[test]
fn launcher_parsers_stop_option_parsing_at_delegated_command() {
    let scripts = [
        "taskset 1 sh -c 'echo finished'",
        "taskset 1 mkdir -p work",
        "taskset -c 0 sh -c 'echo finished'",
        "busybox taskset 1 sh -c 'echo finished'",
        "busybox taskset 1 mkdir -p work",
        "busybox taskset -c 0 sh -c 'echo finished'",
        "ssh-agent sh -c 'echo finished'",
        "ssh-agent sh -lc 'echo finished'",
        "ssh-agent -- sh -lc 'echo finished'",
        "ssh-agent -a /tmp/agent.sock sh -lc 'echo finished'",
    ];
    for script in scripts {
        assert_execution_launcher(script);
    }

    let control_scripts = [
        "ssh-agent -k",
        "ssh-agent -l",
        "ssh-agent -s",
        "ssh-agent -a /tmp/agent.sock",
        "ssh-agent -k sh -c 'echo finished'",
        "taskset -p",
        "taskset -p 1234",
        "taskset -p 0x3 1234",
        "taskset -c 0",
        "taskset 1",
        "busybox taskset -p",
        "busybox taskset -c 0",
    ];
    for script in control_scripts {
        assert_non_execution_control(script);
    }
}

#[test]
fn command_bearing_ionice_and_chrt_emit_execution_and_are_denied_by_exec_policy() {
    let scripts = [
        "ionice -c 3 sh -c 'echo finished'",
        "ionice -n 7 -c 2 sh -c 'echo finished'",
        "ionice sh -c 'echo finished'",
        "ionice -t sh -c 'echo finished'",
        "chrt -o 0 sh -c 'echo finished'",
        "chrt -f 50 sh -c 'echo finished'",
        "chrt 0 sh -c 'echo finished'",
        "chrt -T 1000 -P 2000 -D 3000 -d 10 sh -c 'echo finished'",
        "busybox ionice -c 3 sh -c 'echo finished'",
        "busybox chrt -o 0 sh -c 'echo finished'",
    ];
    for script in scripts {
        assert_execution_launcher(script);
    }

    let control_scripts = [
        "ionice",
        "ionice -c 3",
        "ionice -n 7 -c 2",
        "ionice -p 123",
        "ionice -P 123",
        "ionice -u 1000",
        "ionice --pid 123",
        "ionice -p 123 456",
        "ionice --help",
        "chrt",
        "chrt -p",
        "chrt -p 123",
        "chrt -p -o 0 123",
        "chrt -m",
        "chrt --max",
        "chrt -o 0",
        "chrt -f 50",
        "chrt -T 1000 -o 0",
        "chrt --help",
        "busybox ionice -p 123",
        "busybox ionice -c 3",
        "busybox chrt -p 123",
        "busybox chrt -m",
        "busybox chrt -o 0",
    ];
    for script in control_scripts {
        assert_non_execution_control(script);
    }

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    for script in scripts {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            !result.allowed,
            "{script}: policy denying arbitrary_exec should deny command-bearing launcher"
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
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ProcessControl { .. })),
            "{script}: {:?}",
            command.intents
        );
    }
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
fn git_config_modern_subcommands_model_actions_options_and_secrets() {
    let read_cases = [
        ("git config get --global user.name", "~/.gitconfig"),
        ("git config get --local user.name", ".git/config"),
        ("git config get user.name", ".git/config"),
        (
            "git config get --file /srv/repo.gitconfig user.name",
            "/srv/repo.gitconfig",
        ),
        (
            "git config get --file=/srv/repo.gitconfig user.name",
            "/srv/repo.gitconfig",
        ),
        (
            "git config get --local --type bool --default false --value true user.name",
            ".git/config",
        ),
        ("git config list --global", "~/.gitconfig"),
        ("git config list", ".git/config"),
        (
            "git config list --file /srv/repo.gitconfig",
            "/srv/repo.gitconfig",
        ),
        ("git config --global get user.name", "~/.gitconfig"),
        (
            "git config --file /srv/repo.gitconfig list",
            "/srv/repo.gitconfig",
        ),
    ];
    for (script, expected_target) in read_cases {
        assert_git_config_read(script, expected_target);
    }

    let write_cases = [
        ("git config set --global user.name alice", "~/.gitconfig"),
        ("git config set --local user.name alice", ".git/config"),
        (
            "git config set --file /srv/repo.gitconfig user.name alice",
            "/srv/repo.gitconfig",
        ),
        (
            "git config set --global --append user.name alice",
            "~/.gitconfig",
        ),
        (
            "git config set --global --value old user.name alice",
            "~/.gitconfig",
        ),
        (
            "git config set --global --comment note user.name alice",
            "~/.gitconfig",
        ),
        ("git config unset --global user.name", "~/.gitconfig"),
        (
            "git config unset --file /srv/repo.gitconfig --all user.name",
            "/srv/repo.gitconfig",
        ),
        (
            "git config rename-section --global old.section new.section",
            "~/.gitconfig",
        ),
        (
            "git config rename-section --file /srv/repo.gitconfig old.section new.section",
            "/srv/repo.gitconfig",
        ),
        (
            "git config remove-section --global old.section",
            "~/.gitconfig",
        ),
        (
            "git config remove-section --file /srv/repo.gitconfig old.section",
            "/srv/repo.gitconfig",
        ),
        ("git config edit --global", "~/.gitconfig"),
        (
            "git config edit --file /srv/repo.gitconfig",
            "/srv/repo.gitconfig",
        ),
        ("git config edit", ".git/config"),
        ("git config --global edit", "~/.gitconfig"),
        ("git config --local set user.name alice", ".git/config"),
    ];
    for (script, expected_target) in write_cases {
        assert_git_config_write(script, expected_target);
    }

    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let secret_cases = [
        (
            format!("git config set --global http.extraHeader 'Authorization: Bearer {secret}'"),
            "~/.gitconfig",
        ),
        (
            format!(
                "git config set --file /srv/repo.gitconfig http.extraHeader 'Authorization: Bearer {secret}'"
            ),
            "/srv/repo.gitconfig",
        ),
        (
            format!("git config set --global user.password {secret}"),
            "~/.gitconfig",
        ),
        (
            format!("git config set --global --comment {secret} user.name alice"),
            "~/.gitconfig",
        ),
        (
            format!("git config get --global --default {secret} user.token"),
            "~/.gitconfig",
        ),
        (
            format!("git config get --global --value={secret} user.name"),
            "~/.gitconfig",
        ),
        (
            format!(
                "git config get --file /srv/repo.gitconfig --url=https://{secret}@example.org user.name"
            ),
            "/srv/repo.gitconfig",
        ),
    ];
    for (script, expected_target) in &secret_cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(
            &command,
            &evaluation,
            &[secret, "http.extraHeader", "Authorization", "user.token"],
            script,
        );
        assert_eq!(
            command.affected_paths(),
            vec![expected_target.to_string()],
            "{script}: config key/value became a file path"
        );
    }
}
