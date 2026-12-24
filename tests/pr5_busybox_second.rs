use abalone::{
    lower_to_intent, parse_script, score_intent_program, Abalone, CommandIntent, IntentKind,
    ShellDialect,
};

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    let mut program = lower_to_intent(&syntax, ShellDialect::Sh).intents;
    assert_eq!(program.len(), 1, "{script}: {program:?}");
    program.remove(0)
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
fn busybox_installer_mode_emits_destination_write_evidence() {
    for (script, expected_destination) in [
        ("busybox --install /tmp/install", "/tmp/install"),
        ("busybox --install -s /tmp/install", "/tmp/install"),
        ("busybox --install=/tmp/install", "/tmp/install"),
        ("busybox --install", "unknown.invalid/unresolved-path"),
        ("busybox --install -s", "unknown.invalid/unresolved-path"),
        ("busybox --install=", "unknown.invalid/unresolved-path"),
    ] {
        let command = lower(script);
        assert!(command.has_file_write(), "{script}: {:?}", command.effects);
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::WriteFiles { .. })),
            "{script}: {:?}",
            command.intents
        );
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::SystemInspect)),
            "{script} should not fall back to bare SystemInspect: {:?}",
            command.intents
        );
        assert!(
            write_targets(&command).contains(&expected_destination.to_string()),
            "{script}: {:?}",
            write_targets(&command)
        );
        assert!(
            command
                .affected_paths()
                .contains(&expected_destination.to_string()),
            "{script}: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn busybox_installer_preserves_flags_and_positional_destination() {
    let with_symlink = lower("busybox --install -s /tmp/install");
    assert!(with_symlink.flags.contains(&"--install".to_string()));
    assert!(with_symlink.flags.contains(&"-s".to_string()));
    assert_eq!(
        with_symlink.positional_args,
        vec!["/tmp/install".to_string()]
    );

    let inline = lower("busybox --install=/tmp/install");
    assert!(inline.flags.contains(&"--install".to_string()));
    assert!(inline.positional_args.is_empty());
    assert!(inline.has_file_write());

    let default = lower("busybox --install");
    assert!(default.flags.contains(&"--install".to_string()));
    assert!(default.positional_args.is_empty());
    assert!(default.has_file_write());
    assert!(
        default.has_unknown(),
        "default `.` destination should be conservative: {:?}",
        default.effects
    );
}

#[test]
fn busybox_installer_dynamic_and_unmodeled_destinations_are_conservative() {
    let dynamic = lower(r#"busybox --install "$DIR""#);
    assert!(dynamic.has_file_write(), "{:?}", dynamic.effects);
    assert!(dynamic.has_unknown(), "{:?}", dynamic.effects);
    assert!(
        !dynamic
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::SystemInspect)),
        "{:?}",
        dynamic.intents
    );

    let unknown_option = lower("busybox --install --unmodeled /tmp/install");
    assert!(
        unknown_option.has_file_write(),
        "{:?}",
        unknown_option.effects
    );
    assert!(unknown_option.has_unknown(), "{:?}", unknown_option.effects);
    let targets = write_targets(&unknown_option);
    assert!(targets.contains(&"/tmp/install".to_string()), "{targets:?}");
    assert!(
        targets.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{targets:?}"
    );
}

#[test]
fn env_wrapped_busybox_installer_preserves_delegated_program() {
    let script = "env busybox --install /tmp/bin";
    let syntax = parse_script(script, ShellDialect::Sh).unwrap();
    let program = lower_to_intent(&syntax, ShellDialect::Sh);
    assert_eq!(program.intents.len(), 1);
    let command = &program.intents[0];
    assert_eq!(command.delegated_program.as_deref(), Some("busybox"));
    assert_eq!(command.primary_intent_name(), "write_files");
    assert!(command.has_file_write());
    assert!(write_targets(command).contains(&"/tmp/bin".to_string()));
    assert!(command.affected_paths().contains(&"/tmp/bin".to_string()));
    assert!(!command.has_unknown(), "{:?}", command.effects);
    assert!(!command
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })));
    assert!(!command
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::SystemInspect)));

    let direct = lower("busybox --install /tmp/bin");
    assert_eq!(direct.delegated_program, None);
    assert_eq!(direct.primary_intent_name(), "write_files");
    assert!(direct.has_file_write());

    let known_applet = lower("env busybox rm -f /tmp/x");
    assert_eq!(known_applet.delegated_program.as_deref(), Some("rm"));
    assert_eq!(known_applet.primary_intent_name(), "delete_files");
    assert!(!known_applet.has_unknown());

    let risk = score_intent_program(&program);
    assert!(
        risk.factors
            .iter()
            .any(|factor| factor.category == "command" && factor.reason.contains("env -> busybox")),
        "{:?}",
        risk.factors
    );

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "env" &&
            context.delegated_program == "busybox" &&
            context.intent == "write_files" &&
            context.affected_paths.contains("/tmp/bin")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    assert!(engine.check(script, ShellDialect::Sh).unwrap().allowed);
    assert!(
        !engine
            .check("env busybox --install /tmp/other", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !engine
            .check("env busybox rm -f /tmp/bin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
}
