use std::time::{Duration, Instant};

use abalone::{lower_to_intent, parse_script, Abalone, CommandIntent, Effect, ShellDialect};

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

fn lower_bash(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Bash)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    let mut intents = lower_to_intent(&syntax, ShellDialect::Bash).intents;
    assert_eq!(intents.len(), 1, "{script}: {intents:?}");
    intents.remove(0)
}

fn env_keys(command: &CommandIntent) -> Vec<String> {
    command
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::EnvMutation { keys } => Some(keys.iter().cloned()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn assert_no_secret_evidence(command: &CommandIntent, forbidden: &[&str], script: &str) {
    let actions = command.describe_actions().join(" ");
    assert!(
        forbidden.iter().all(|value| !actions.contains(value)),
        "{script}: secret leaked into actions: {actions}"
    );
    assert!(
        command
            .env_keys
            .iter()
            .all(|key| forbidden.iter().all(|value| !key.contains(value))),
        "{script}: secret leaked into env_keys: {:?}",
        command.env_keys
    );
    assert!(
        command.effects.iter().all(|effect| {
            let description = effect.describe();
            forbidden.iter().all(|value| !description.contains(value))
        }),
        "{script}: secret leaked into effects: {:?}",
        command.effects
    );
}

#[test]
fn outer_query_values_with_dotted_hostnames_are_redacted() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";

    let cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!(
                "https://files.example/report?next=https://other.example&token=user@{secret}.example"
            ),
            vec![secret, "user@", "token=", "next="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example;token=user@{secret}.example"
            ),
            vec![secret, "user@", "token=", "next="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example&token=user:pass@{secret}.example"
            ),
            vec![secret, "user:pass", "token=", "next="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example&user@{secret}.example"
            ),
            vec![secret, "user@", "next="],
            vec!["https://files.example/report", "https://other.example"],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example:8080&token=user@{secret}.example"
            ),
            vec![secret, "user@", "token=", "next="],
            vec![
                "https://files.example/report",
                "https://other.example:8080",
            ],
        ),
        (
            format!(
                "https://files.example/report?next=https://other.example:8080&user@{secret}.example"
            ),
            vec![secret, "user@", "next="],
            vec![
                "https://files.example/report",
                "https://other.example:8080",
            ],
        ),
        (
            format!(
                "https://files.example/report?next=https://bob:pass@other.example/path&token=user@{secret}.example"
            ),
            vec![
                secret, "bob", "pass", "user@", "token=", "next=",
            ],
            vec![
                "https://files.example/report",
                "https://other.example/path",
            ],
        ),
        (
            format!(
                "https://files.example/report?next=https://alice:{secret}:123&extra@proxy.example/report&token=user@{other}.example"
            ),
            vec![
                secret, other, "alice", ":123", "extra", "user@", "token=", "next=",
            ],
            vec![
                "https://files.example/report",
                "https://proxy.example/report",
            ],
        ),
    ];

    for (raw_target, forbidden, destinations) in cases {
        let script = format!("curl '{raw_target}'");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_no_secret_evidence(&command, &forbidden, &script);
        assert!(
            evaluation
                .commands
                .iter()
                .flat_map(|evaluated| evaluated.actions.iter())
                .all(|action| forbidden.iter().all(|value| !action.contains(value))),
            "{script}: secret leaked into evaluated actions"
        );
        let actions = command.describe_actions().join(" ");
        for destination in &destinations {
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

        let file_script = format!("curl -o '{raw_target}' https://origin.example/source");
        let file_command = lower(&file_script);
        let file_evaluation = engine.evaluate(&file_script, ShellDialect::Sh).unwrap();
        assert_no_secret_evidence(&file_command, &forbidden, &file_script);
        assert!(
            file_evaluation
                .commands
                .iter()
                .flat_map(|evaluated| evaluated.actions.iter())
                .all(|action| forbidden.iter().all(|value| !action.contains(value))),
            "{file_script}: secret leaked into evaluated actions"
        );
        let file_actions = file_command.describe_actions().join(" ");
        for destination in &destinations {
            assert!(
                file_actions.contains(destination),
                "{file_script}: {destination:?} was lost: {file_actions}"
            );
        }
        assert!(
            file_command
                .affected_paths()
                .iter()
                .any(|path| path == &raw_target),
            "{file_script}: structured path changed: {:?}",
            file_command.affected_paths()
        );
    }
}

#[test]
fn relocated_file_userinfo_scan_with_many_commas_stays_linear() {
    const COUNT: usize = 50_000;
    let suffix = "a,".repeat(COUNT);
    let secret = "TOKENMARKER";

    let raw_target = format!("downloads/{suffix}alice@files.example/report");
    let script = format!("curl -o '{raw_target}' https://origin.example/source");
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "comma-separated relocated file userinfo scan took {elapsed:?}"
    );
    assert!(
        actions.contains(&raw_target),
        "ordinary local @file path was altered: {actions}"
    );
    assert!(
        command
            .affected_paths()
            .iter()
            .any(|path| path == &raw_target),
        "structured path changed: {:?}",
        command.affected_paths()
    );

    let credential_target = format!("downloads/{suffix}alice:{secret}@proxy.example/report");
    let script = format!("curl -o '{credential_target}' https://origin.example/source");
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "comma-separated relocated credential scan took {elapsed:?}"
    );
    assert!(
        !actions.contains(secret) && !actions.contains("alice"),
        "credential leaked from comma-separated relocated path: {actions}"
    );
    assert!(
        actions.contains("proxy.example/report"),
        "redacted destination was lost: {actions}"
    );
    assert!(
        command
            .affected_paths()
            .iter()
            .any(|path| path == &credential_target),
        "structured path changed: {:?}",
        command.affected_paths()
    );
}

#[test]
fn getopts_treats_lone_dash_as_option_spec_and_keeps_only_destination() {
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";

    let cases = [
        (format!("getopts - opt {secret}"), vec!["opt"], vec![secret]),
        (
            format!("getopts a:b: opt -a {secret}"),
            vec!["opt"],
            vec![secret],
        ),
        (
            format!("getopts -- a:b: opt -a {secret}"),
            vec!["opt"],
            vec![secret],
        ),
        (
            format!("getopts a:b: opt extra {secret}"),
            vec!["opt"],
            vec![secret, "extra"],
        ),
        (
            format!("getopts ':ab:' flag -a {secret}"),
            vec!["flag"],
            vec![secret],
        ),
    ];

    for (script, expected_keys, forbidden) in cases {
        let command = lower(&script);
        assert_eq!(
            env_keys(&command),
            expected_keys,
            "{script}: unexpected environment keys"
        );
        assert_no_secret_evidence(&command, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            !actions.contains("a:") && !actions.contains("https://"),
            "{script}: getopts option spec or operand leaked into actions: {actions}"
        );
    }

    let script = format!("getopts - first {secret}; getopts a:b: second -a {other}");
    let commands = lower_commands(&script);
    assert_eq!(commands.len(), 2, "{script}: {commands:?}");
    assert_eq!(env_keys(&commands[0]), vec!["first"]);
    assert_eq!(env_keys(&commands[1]), vec!["second"]);
    assert_no_secret_evidence(&commands[0], &[secret], &script);
    assert_no_secret_evidence(&commands[1], &[other], &script);
}

#[test]
fn read_excludes_option_values_from_mutation_keys() {
    let secret = "TOKENMARKER";
    let prompt = "PROMPTMARKER";
    let delim = "DELIMMARKER";

    let cases: Vec<(String, Vec<&str>, Vec<&str>)> = vec![
        (
            format!("read -e -i {secret} answer"),
            vec!["answer"],
            vec![secret],
        ),
        (
            format!("read -d {delim} -n 1 -N 2 -t 3 -u 4 -p {prompt} -i {secret} first second"),
            vec!["first", "second"],
            vec![secret, prompt, delim],
        ),
        (
            format!("read -eri {secret} answer"),
            vec!["answer"],
            vec![secret],
        ),
        (
            format!("read -ei{secret} answer"),
            vec!["answer"],
            vec![secret],
        ),
        (
            format!("read -erp {prompt} answer"),
            vec!["answer"],
            vec![prompt],
        ),
        ("read -rn5 answer".to_string(), vec!["answer"], vec![]),
        ("read -a arr".to_string(), vec!["arr"], vec![]),
        ("read -aarr".to_string(), vec!["arr"], vec![]),
        (
            format!("read -i {secret} -a arr"),
            vec!["arr"],
            vec![secret],
        ),
        (
            "read -a arr first second".to_string(),
            vec!["arr"],
            vec!["first", "second"],
        ),
        (
            "read first second".to_string(),
            vec!["first", "second"],
            vec![],
        ),
        ("read -- -i answer".to_string(), vec!["answer"], vec!["-i"]),
    ];

    for (script, expected_keys, forbidden) in cases {
        let command = lower(&script);
        assert_eq!(
            env_keys(&command),
            expected_keys,
            "{script}: unexpected environment keys"
        );
        assert_no_secret_evidence(&command, &forbidden, &script);
    }
}

#[test]
fn bash_append_assignments_preserve_variable_keys() {
    for (script, expected) in [
        ("export PATH+=:/opt/bin", vec!["PATH"]),
        ("declare -x PATH+=:/opt/bin", vec!["PATH"]),
        ("typeset -x PATH+=:/opt/bin", vec!["PATH"]),
        ("set PATH+=:/opt/bin", vec!["PATH"]),
        ("readonly PATH+=:/opt/bin", vec!["PATH"]),
        ("local PATH+=:/opt/bin", vec!["PATH"]),
        ("export PATH=/opt/bin", vec!["PATH"]),
        ("export PATH+=:/opt/bin OTHER=2", vec!["PATH", "OTHER"]),
    ] {
        let command = lower_bash(script);
        assert_eq!(
            env_keys(&command),
            expected,
            "{script}: append assignment keys changed"
        );
    }

    for script in [
        "export +=1",
        "set +=value",
        "declare PATH++=1",
        "export +PATH=1",
        "export FOO-BAR+=1",
        "export =value",
        "readonly 1FOO+=2",
    ] {
        let command = lower_bash(script);
        assert!(
            env_keys(&command).is_empty(),
            "{script}: malformed append assignment became environment keys: {:?}",
            env_keys(&command)
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. })),
            "{script}: malformed append assignment became an environment mutation: {:?}",
            command.effects
        );
    }
}
