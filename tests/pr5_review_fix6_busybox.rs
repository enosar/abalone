use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, ShellDialect,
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

#[test]
fn password_generating_applets_exclude_password_operands_from_file_effects() {
    let marker = "TOKENMARKER";
    let scripts = [
        format!("busybox mkpasswd {marker}"),
        format!("busybox cryptpw {marker}"),
        format!("mkpasswd {marker}"),
        format!("cryptpw {marker}"),
        format!("env busybox mkpasswd {marker}"),
        format!("busybox mkpasswd -m sha256 {marker}"),
        format!("cryptpw -m sha512 {marker}"),
    ];
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();

    for script in scripts {
        let command = lower(&script);
        assert!(
            command.intents.iter().all(|intent| !matches!(
                intent,
                IntentKind::WriteFiles { .. } | IntentKind::ModifyFiles { .. }
            )),
            "{script}: unexpectedly emitted a file write/modify intent: {:?}",
            command.intents
        );
        assert!(
            command.effects.iter().all(|effect| !matches!(
                effect,
                Effect::FileWrite { .. } | Effect::FileMetadata { .. }
            )),
            "{script}: unexpectedly emitted a file write/metadata effect: {:?}",
            command.effects
        );
        assert_eq!(
            command.primary_intent_name(),
            "text_output",
            "{script}: {:?}",
            command.intents
        );

        let effects = format!("{:?}", command.effects);
        let intents = format!("{:?}", command.intents);
        let actions = command.describe_actions().join(" ");
        let paths = command.affected_paths();
        for value in [effects.as_str(), intents.as_str(), actions.as_str()] {
            assert!(
                !value.contains(marker),
                "{script}: password operand leaked into `{value}`"
            );
        }
        assert!(
            paths.iter().all(|path| !path.contains(marker)),
            "{script}: password operand leaked into affected paths: {paths:?}"
        );

        let eval = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        let eval_actions = eval.all_actions.join(" ");
        assert!(
            !eval_actions.contains(marker),
            "{script}: password operand leaked into evaluate().all_actions: {eval_actions}"
        );
        for evaluated in &eval.commands {
            assert!(
                evaluated
                    .actions
                    .iter()
                    .all(|action| !action.contains(marker)),
                "{script}: password operand leaked into evaluated actions: {:?}",
                evaluated.actions
            );
            assert!(
                evaluated
                    .affected_paths
                    .iter()
                    .all(|path| !path.contains(marker)),
                "{script}: password operand leaked into evaluated affected paths: {:?}",
                evaluated.affected_paths
            );
        }
    }
}

#[test]
fn command_bearing_traps_emit_execution_without_leaking_handler_as_signal_target() {
    let handler_marker = "HANDLERMARKER";
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let cases = [
        (
            "trap 'echo HANDLERMARKER' EXIT",
            ShellDialect::Sh,
            vec!["EXIT"],
        ),
        (
            "trap 'echo HANDLERMARKER' INT TERM",
            ShellDialect::Bash,
            vec!["INT", "TERM"],
        ),
        (
            "trap -- 'echo HANDLERMARKER' EXIT",
            ShellDialect::Zsh,
            vec!["EXIT"],
        ),
        ("trap \"echo HANDLERMARKER\" 0", ShellDialect::Sh, vec!["0"]),
    ];

    for (script, dialect, expected_signals) in cases {
        let command = lower_with(script, dialect);
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: missing arbitrary_exec intent: {:?}",
            command.intents
        );
        assert!(
            command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: missing process_exec effect: {:?}",
            command.effects
        );
        assert_eq!(
            command.primary_intent_name(),
            "arbitrary_exec",
            "{script}: {:?}",
            command.intents
        );

        let control_targets = command
            .intents
            .iter()
            .find_map(|intent| match intent {
                IntentKind::ProcessControl { targets, .. } => Some(targets),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{script}: missing process_control intent"));
        let expected_signals: Vec<String> =
            expected_signals.into_iter().map(str::to_string).collect();
        assert_eq!(control_targets, &expected_signals, "{script}");
        assert!(
            control_targets
                .iter()
                .all(|target| !target.contains(handler_marker)),
            "{script}: handler leaked into process_control targets: {control_targets:?}"
        );

        for effect in &command.effects {
            if let Effect::ProcessSignal { targets, .. } = effect {
                assert!(
                    targets
                        .iter()
                        .all(|target| !target.contains(handler_marker)),
                    "{script}: handler leaked into process_signal targets: {targets:?}"
                );
            }
        }

        let effects = format!("{:?}", command.effects);
        let intents = format!("{:?}", command.intents);
        let actions = command.describe_actions().join(" ");
        for value in [effects.as_str(), intents.as_str(), actions.as_str()] {
            assert!(
                !value.contains(handler_marker),
                "{script}: handler leaked into `{value}`"
            );
        }
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains(handler_marker)),
            "{script}: handler leaked into affected paths"
        );

        let eval = engine.evaluate(script, dialect).unwrap();
        let eval_actions = eval.all_actions.join(" ");
        assert!(
            !eval_actions.contains(handler_marker),
            "{script}: handler leaked into evaluate().all_actions: {eval_actions}"
        );
    }
}

#[test]
fn trap_inspection_reset_and_ignore_forms_do_not_report_execution() {
    let inspection_cases = [
        ("trap", ShellDialect::Sh),
        ("trap -p", ShellDialect::Sh),
        ("trap -p EXIT", ShellDialect::Bash),
        ("trap -l", ShellDialect::Sh),
        ("trap -P INT", ShellDialect::Bash),
        ("trap -L", ShellDialect::Zsh),
        ("trap --", ShellDialect::Sh),
    ];
    for (script, dialect) in inspection_cases {
        let command = lower_with(script, dialect);
        assert!(
            !command.intents.iter().any(|intent| matches!(
                intent,
                IntentKind::ArbitraryExec { .. } | IntentKind::ExternalCommand
            )),
            "{script}: inspection reported execution: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: inspection reported process_exec: {:?}",
            command.effects
        );
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::SystemInspect)),
            "{script}: expected system_inspect: {:?}",
            command.intents
        );
    }

    let non_execution_cases = [
        ("trap - SIGINT", ShellDialect::Sh, vec!["SIGINT"]),
        ("trap - INT TERM", ShellDialect::Bash, vec!["INT", "TERM"]),
        ("trap -- - EXIT", ShellDialect::Sh, vec!["EXIT"]),
        ("trap '' SIGINT", ShellDialect::Sh, vec!["SIGINT"]),
        ("trap \"\" HUP", ShellDialect::Bash, vec!["HUP"]),
        (
            "trap -- '' INT TERM",
            ShellDialect::Zsh,
            vec!["INT", "TERM"],
        ),
        ("trap SIGINT", ShellDialect::Bash, vec!["SIGINT"]),
        ("trap 2 15", ShellDialect::Sh, vec!["2", "15"]),
        ("trap -- 2 15", ShellDialect::Bash, vec!["2", "15"]),
        ("trap '2' SIGINT", ShellDialect::Sh, vec!["2", "SIGINT"]),
    ];
    for (script, dialect, expected_targets) in non_execution_cases {
        let command = lower_with(script, dialect);
        assert!(
            !command.intents.iter().any(|intent| matches!(
                intent,
                IntentKind::ArbitraryExec { .. } | IntentKind::ExternalCommand
            )),
            "{script}: reset/ignore reported execution: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: reset/ignore reported process_exec: {:?}",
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
        let expected_targets: Vec<String> =
            expected_targets.into_iter().map(str::to_string).collect();
        assert_eq!(targets, &expected_targets, "{script}");
    }
}

#[test]
fn cedar_denying_arbitrary_exec_sees_command_bearing_traps() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    for script in [
        "trap 'echo finished' EXIT",
        "trap -- 'echo finished' INT TERM",
    ] {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            !result.allowed,
            "{script}: policy denying arbitrary_exec should deny command-bearing trap"
        );
        assert!(
            result.intent_ir.intents[0]
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            result.intent_ir.intents[0].intents
        );
        assert!(
            result.intent_ir.intents[0]
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: {:?}",
            result.intent_ir.intents[0].effects
        );
    }

    for script in [
        "trap",
        "trap -p",
        "trap -l",
        "trap - SIGINT",
        "trap '' SIGINT",
        "trap 2 15",
    ] {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            result.allowed,
            "{script}: non-executing trap form should be allowed: {:?}",
            result.violations
        );
    }
}
