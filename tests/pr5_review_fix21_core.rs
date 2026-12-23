use std::time::{Duration, Instant};

use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, ShellDialect,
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
fn nested_query_passwords_redact_through_query_separators() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";

    for separator in [";", "&", ","] {
        let raw_target = format!(
            "https://files.example/report?next=https://alice:{secret}:123{separator}extra@proxy.example/report"
        );
        let forbidden = [secret, "alice", ":123", "extra", "next="];

        let script = format!("curl '{raw_target}'");
        let command = lower(&script);
        let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        assert_no_secret_evidence(&command, &forbidden, &script);
        let actions = command.describe_actions().join(" ");
        assert!(
            actions.contains("https://files.example/report")
                && actions.contains("https://proxy.example/report"),
            "{script}: sanitized destinations were lost: {actions}"
        );
        assert!(
            evaluation
                .commands
                .iter()
                .flat_map(|evaluated| evaluated.actions.iter())
                .all(|action| forbidden.iter().all(|value| !action.contains(value))),
            "{script}: secret leaked into evaluated actions"
        );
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
        let file_actions = file_command.describe_actions().join(" ");
        assert!(
            file_actions.contains("https://files.example/report")
                && file_actions.contains("https://proxy.example/report"),
            "{file_script}: sanitized destinations were lost: {file_actions}"
        );
        assert!(
            file_evaluation
                .commands
                .iter()
                .flat_map(|evaluated| evaluated.actions.iter())
                .all(|action| forbidden.iter().all(|value| !action.contains(value))),
            "{file_script}: secret leaked into evaluated actions"
        );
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
fn many_comma_pieces_before_file_userinfo_stay_linear_and_redact() {
    const COUNT: usize = 50_000;
    let suffix = "a,".repeat(COUNT);
    let secret = "TOKENMARKER";

    let raw_target = format!("https://files.example/{suffix}alice@file:///report");
    let script = format!("curl '{raw_target}'");
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "comma-separated file userinfo scan took {elapsed:?}"
    );
    assert!(
        actions.contains(&raw_target),
        "ordinary local @file path was altered: {actions}"
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target == &raw_target),
        "structured raw target changed"
    );

    let file_credential_target =
        format!("https://files.example/{suffix}alice:{secret}@file:///report");
    let script = format!("curl '{file_credential_target}'");
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "comma-separated file-host credential scan took {elapsed:?}"
    );
    assert!(
        !actions.contains(secret) && !actions.contains("alice"),
        "credential leaked from comma-separated file-host path: {actions}"
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target == &file_credential_target),
        "structured raw target changed: {:?}",
        command.network_targets()
    );

    let credential_target =
        format!("https://files.example/{suffix}alice:{secret}@proxy.example/report");
    let script = format!("curl '{credential_target}'");
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions().join(" ");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "comma-separated credential scan took {elapsed:?}"
    );
    assert!(
        !actions.contains(secret) && !actions.contains("alice"),
        "credential leaked from comma-separated path: {actions}"
    );
    assert!(
        actions.contains("proxy.example/report"),
        "redacted destination was lost: {actions}"
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target == &credential_target),
        "structured raw target changed: {:?}",
        command.network_targets()
    );
}

#[test]
fn getopts_only_collects_destination_variable_as_environment_key() {
    let secret = "TOKENMARKER";
    let other = "OTHERMARKER";
    let cases = [
        (
            format!("getopts 'a:' opt -a 'https://alice:{secret}@proxy.example/report'"),
            vec!["opt"],
            vec![secret, "alice"],
        ),
        (
            format!("getopts ':ab:' flag -a 'https://alice:{secret}@proxy.example/report'"),
            vec!["flag"],
            vec![secret, "alice"],
        ),
        (
            format!("getopts -- 'a:' opt -a 'https://alice:{secret}@proxy.example/report'"),
            vec!["opt"],
            vec![secret, "alice"],
        ),
        (
            format!(
                "getopts 'a:b:' first -a 'https://alice:{secret}@one.example/a' -b 'https://bob:{other}@two.example/b'"
            ),
            vec!["first"],
            vec![secret, other, "alice", "bob"],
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
            !actions.contains("a:") && !actions.contains("https://") && !actions.contains("?next="),
            "{script}: getopts option spec or operand leaked into actions: {actions}"
        );
    }

    let script = format!(
        "getopts 'a:' first -a 'https://alice:{secret}@one.example/a'; getopts 'b:' second -b 'https://bob:{other}@two.example/b'"
    );
    let commands = lower_commands(&script);
    assert_eq!(commands.len(), 2, "{script}: {commands:?}");
    assert_eq!(env_keys(&commands[0]), vec!["first"]);
    assert_eq!(env_keys(&commands[1]), vec!["second"]);
    for (command, forbidden) in commands
        .iter()
        .zip([vec![secret, "alice"], vec![other, "bob"]])
    {
        assert_no_secret_evidence(command, &forbidden, &script);
    }
}

#[test]
fn set_rejects_nonidentifier_assignment_operands() {
    let secret = "TOKENMARKER";

    let invalid_scripts = vec![
        format!("set 'https://alice:{secret}@proxy.example/report?next=x'"),
        format!("set 'https://alice:{secret}@proxy.example/report?next=x&other=y'"),
        "set FOO-BAR=1".to_string(),
        "set FOO.BAR=1".to_string(),
        "set 1FOO=1".to_string(),
        "set =value".to_string(),
        format!("export 'https://alice:{secret}@proxy.example/report?next=x'"),
        "declare FOO-BAR=1".to_string(),
    ];
    for script in invalid_scripts {
        let command = lower(&script);
        assert!(
            env_keys(&command).is_empty(),
            "{script}: nonidentifier assignment became environment keys: {:?}",
            env_keys(&command)
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::EnvMutation { .. })),
            "{script}: nonidentifier assignment became an environment mutation: {:?}",
            command.effects
        );
        assert_no_secret_evidence(
            &command,
            &[secret, "alice", "next=", "FOO-BAR", "FOO.BAR", "1FOO"],
            &script,
        );
    }

    for (script, expected) in [
        ("set VAR=value", vec!["VAR"]),
        ("set FOO=1 BAR=hello", vec!["FOO", "BAR"]),
        ("set VAR=value -- ignored", vec!["VAR"]),
        ("set _PRIVATE_2=value", vec!["_PRIVATE_2"]),
        (
            "set -- 'https://alice:TOKENMARKER@proxy.example/report'",
            vec![],
        ),
        ("export VAR=value", vec!["VAR"]),
        ("export VAR=value OTHER=2", vec!["VAR", "OTHER"]),
    ] {
        let command = lower(script);
        assert_eq!(
            env_keys(&command),
            expected,
            "{script}: valid assignment keys changed"
        );
    }

    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let declare_url = format!("declare 'https://alice:{secret}@proxy.example/report?next=x'");
    for (script, expected) in [
        ("declare -x VAR=value", vec!["VAR"]),
        ("declare VAR=value OTHER=2", vec!["VAR", "OTHER"]),
        ("declare FOO-BAR=1", vec![]),
        (declare_url.as_str(), vec![]),
    ] {
        let syntax = parse_script(script, ShellDialect::Bash).expect("parse should succeed");
        let lowered = lower_to_intent(&syntax, ShellDialect::Bash);
        let command = lowered.intents.first().expect("lowered command intent");
        assert_eq!(
            env_keys(command),
            expected,
            "{script}: valid Bash declaration keys changed"
        );
        assert_no_secret_evidence(command, &[secret, "alice", "next=", "FOO-BAR"], script);
        if script.contains(secret) {
            let evaluation = engine.evaluate(script, ShellDialect::Bash).unwrap();
            assert!(
                evaluation
                    .commands
                    .iter()
                    .flat_map(|evaluated| evaluated.actions.iter())
                    .all(|action| !action.contains(secret) && !action.contains("alice")),
                "{script}: declaration secret leaked into evaluated actions"
            );
        }
    }
}

fn grep_read_targets(command: &CommandIntent) -> Vec<String> {
    command
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ReadFiles { targets } => Some(targets.iter().cloned()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn has_git_exec(command: &CommandIntent) -> bool {
    command.intents.iter().any(
        |intent| matches!(intent, IntentKind::ArbitraryExec { runner } if runner.contains("git")),
    ) && command
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::ProcessExec { runner } if runner.contains("git")))
}

#[test]
fn git_grep_pager_variants_request_execution_and_keep_read_intents() {
    let secret = "TOKENMARKER";
    let variants = [
        "git grep --open-files-in-pager=less pattern",
        "git grep --open-files-in-pager less pattern",
        "git grep --open-files-in-pager=less pattern README.md",
        "git grep --open-files-in-pager less pattern README.md",
        "git grep -Oless pattern",
        "git grep -O less pattern",
        "git grep -Oless pattern README.md",
        "git grep -O less pattern README.md",
        "git grep -nOless pattern README.md",
        "git grep -n -O less pattern README.md",
        "git grep --open-files-in-pager=$PAGER pattern README.md",
        "git grep --open-files-in-pager $PAGER pattern README.md",
        "git grep -O$PAGER pattern README.md",
        "git grep -O $PAGER pattern README.md",
        "git grep --open-files-in-pager pattern README.md",
        "git grep -O pattern README.md",
        "git grep --open-files-in-pager 'less -R' pattern README.md",
    ];

    for script in variants {
        let command = lower(script);
        assert!(
            has_git_exec(&command),
            "{script}: missing git grep execution evidence: {:?}",
            command.intents
        );
        let targets = grep_read_targets(&command);
        assert!(
            targets.iter().any(|target| target == "pattern"),
            "{script}: grep pattern read intent was lost: {targets:?}"
        );
        if script.contains("README.md") {
            assert!(
                targets.iter().any(|target| target == "README.md"),
                "{script}: grep path read intent was lost: {targets:?}"
            );
        }
        let attached_pager = script.contains("--open-files-in-pager=less")
            || script.contains("--open-files-in-pager=$PAGER")
            || script.contains("-Oless")
            || script.contains("-O$PAGER");
        if attached_pager {
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .all(|path| path != "less" && !path.contains("$PAGER")),
                "{script}: attached pager value leaked into affected paths: {:?}",
                command.affected_paths()
            );
        }
        assert_no_secret_evidence(&command, &[secret, "alice"], script);
    }

    for script in [
        "git grep --open-files-in-pager=less -- pattern README.md".to_string(),
        format!("git grep --open-files-in-pager=https://alice:{secret}@proxy.example/pager pattern README.md"),
        format!("git grep --open-files-in-pager=https://alice:{secret}@proxy.example/pager pattern"),
        format!("git grep -Ohttps://alice:{secret}@proxy.example/pager pattern README.md"),
    ] {
        let command = lower(&script);
        assert!(
            has_git_exec(&command),
            "{script}: missing git grep execution evidence for pager URL"
        );
        assert_no_secret_evidence(&command, &[secret, "alice"], &script);
        let targets = grep_read_targets(&command);
        assert!(
            targets.iter().any(|target| target == "pattern"),
            "{script}: grep pattern read intent was lost: {targets:?}"
        );
    }
}

#[test]
fn ordinary_git_grep_remains_read_only() {
    for script in [
        "git grep pattern README.md",
        "git grep --only-matching pattern README.md",
        "git grep -n -o pattern README.md",
        "git grep --no-open-files-in-pager pattern README.md",
        "git grep -e pattern README.md",
        "git grep --output=pattern README.md",
    ] {
        let command = lower(script);
        assert!(
            !has_git_exec(&command),
            "{script}: unexpected execution override: {:?}",
            command.intents
        );
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: unexpected arbitrary execution: {:?}",
            command.intents
        );
        let targets = grep_read_targets(&command);
        assert!(
            targets.iter().any(|target| target == "README.md"),
            "{script}: grep path read intent was lost: {targets:?}"
        );
    }
}
