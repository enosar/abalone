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
fn command_bearing_traps_lower_handler_commands_without_signal_target_leaks() {
    let handler_marker = "HANDLERMARKER";
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let cases = [
        ("trap 'echo HANDLERMARKER' EXIT", ShellDialect::Sh),
        ("trap 'echo HANDLERMARKER' INT TERM", ShellDialect::Bash),
        ("trap -- 'echo HANDLERMARKER' EXIT", ShellDialect::Zsh),
        ("trap \"echo HANDLERMARKER\" 0", ShellDialect::Sh),
    ];

    for (script, dialect) in cases {
        let lowered = lower_to_intent(&parse_script(script, dialect).unwrap(), dialect);
        assert!(lowered.has_conditionals, "{script}");
        let handler = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "echo")
            .unwrap_or_else(|| {
                panic!(
                    "{script}: handler command intent missing: {:?}",
                    lowered.intents
                )
            });
        assert!(handler.in_conditional, "{script}");

        for command in &lowered.intents {
            for kind in &command.intents {
                if let IntentKind::ProcessControl { targets, .. } = kind {
                    assert!(
                        targets
                            .iter()
                            .all(|target| !target.contains(handler_marker)),
                        "{script}: handler leaked into process_control targets: {targets:?}"
                    );
                }
            }
        }
        for effect in &handler.effects {
            if let Effect::ProcessSignal { targets, .. } = effect {
                assert!(
                    targets
                        .iter()
                        .all(|target| !target.contains(handler_marker)),
                    "{script}: handler leaked into process_signal targets: {targets:?}"
                );
            }
        }

        let effects = format!("{:?}", handler.effects);
        let actions = handler.describe_actions().join(" ");
        for value in [effects.as_str(), actions.as_str()] {
            assert!(
                !value.contains(handler_marker),
                "{script}: handler leaked into `{value}`"
            );
        }
        assert!(
            handler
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
        let lowered = lower_to_intent(&parse_script(script, dialect).unwrap(), dialect);
        assert!(
            lowered.intents.is_empty(),
            "{script}: inert trap action should lower no intents: {:?}",
            lowered.intents
        );
    }

    let non_execution_cases = [
        ("trap - SIGINT", ShellDialect::Sh),
        ("trap - INT TERM", ShellDialect::Bash),
        ("trap -- - EXIT", ShellDialect::Sh),
        ("trap '' SIGINT", ShellDialect::Sh),
        ("trap \"\" HUP", ShellDialect::Bash),
        ("trap -- '' INT TERM", ShellDialect::Zsh),
        ("trap SIGINT", ShellDialect::Bash),
        ("trap 2 15", ShellDialect::Sh),
        ("trap -- 2 15", ShellDialect::Bash),
    ];
    for (script, dialect) in non_execution_cases {
        let lowered = lower_to_intent(&parse_script(script, dialect).unwrap(), dialect);
        assert!(
            lowered.intents.is_empty(),
            "{script}: reset/ignore trap should lower no intents: {:?}",
            lowered.intents
        );
    }
}

#[test]
fn cedar_denying_handler_effects_sees_command_bearing_traps() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("delete_files") &&
            !context.intents.contains("write_files")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    for script in [
        "trap 'rm -f /tmp/lock' EXIT",
        "trap -- 'touch /tmp/marker' INT TERM",
    ] {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            !result.allowed,
            "{script}: policy denying handler effects should deny command-bearing trap"
        );
        assert!(
            result.intent_ir.intents.iter().any(|command| matches!(
                command.primary_intent(),
                Some(IntentKind::DeleteFiles { .. } | IntentKind::WriteFiles { .. })
            )),
            "{script}: {:?}",
            result.intent_ir.intents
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
        assert!(
            result.intent_ir.intents.is_empty(),
            "{script}: inert trap form should lower no commands: {:?}",
            result.intent_ir.intents
        );
    }
}
