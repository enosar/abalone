use abalone::{lower_to_intent, parse_script, Effect, IntentKind, ShellDialect};

fn lower(script: &str) -> abalone::IntentProgram {
    let syntax = parse_script(script, ShellDialect::Sh).unwrap();
    lower_to_intent(&syntax, ShellDialect::Sh)
}

fn has_uncertainty(cmd: &abalone::CommandIntent) -> bool {
    cmd.has_unknown()
        || cmd
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. }))
}

fn assert_conservative_busybox(script: &str) {
    let lowered = lower(script);
    assert_eq!(lowered.intents.len(), 1, "{script}: {:?}", lowered.intents);
    let cmd = &lowered.intents[0];
    assert!(
        has_uncertainty(cmd),
        "{script} should expose arbitrary_exec or unknown: {:?}",
        cmd.intents
    );
    assert!(
        !cmd.intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::SystemInspect)),
        "{script} must not fall back to bare SystemInspect: {:?}",
        cmd.intents
    );
    assert!(
        cmd.effects
            .iter()
            .any(|effect| matches!(effect, Effect::ProcessExec { .. } | Effect::Unknown { .. })),
        "{script} should expose execute or unknown effects: {:?}",
        cmd.effects
    );
}

#[test]
fn busybox_standalone_and_informational_invocations_stay_system_inspect() {
    for script in [
        "busybox",
        "busybox --help",
        "busybox --list",
        "busybox --version",
    ] {
        let lowered = lower(script);
        assert_eq!(lowered.intents.len(), 1, "{script}: {:?}", lowered.intents);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::SystemInspect)),
            "{script}: {:?}",
            cmd.intents
        );
        assert!(
            !cmd.intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            cmd.intents
        );
        assert!(!cmd.has_unknown(), "{script}: {:?}", cmd.effects);
    }
}

#[test]
fn busybox_unresolved_applet_operands_are_conservative() {
    for script in [
        r#"busybox "$APPLET""#,
        r#"busybox "$APPLET" -rf /tmp/x"#,
        r#"busybox "$DIR/rm" -rf /tmp/x"#,
        "busybox definitely-not-an-applet /tmp/x",
    ] {
        assert_conservative_busybox(script);
    }
}

#[test]
fn busybox_known_applet_still_delegates() {
    let lowered = lower("busybox rm -f /tmp/x");
    assert_eq!(lowered.intents.len(), 1);
    let cmd = &lowered.intents[0];
    assert_eq!(cmd.delegated_program.as_deref(), Some("rm"));
    assert_eq!(cmd.primary_intent_name(), "delete_files");
    assert!(cmd.has_file_delete());
    assert!(cmd
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::DeleteFiles { .. })));
    assert!(!cmd
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })));
    assert!(!cmd.has_unknown());
}

#[test]
fn nested_env_busybox_dynamic_applet_is_conservative() {
    assert_conservative_busybox(r#"env busybox "$APPLET""#);

    let lowered = lower(r#"env FOO=1 busybox "$APPLET" > /tmp/out"#);
    assert_eq!(lowered.intents.len(), 1);
    let cmd = &lowered.intents[0];
    assert!(
        cmd.intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
        "{:?}",
        cmd.intents
    );
    assert!(!cmd
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::SystemInspect)));
    assert!(cmd
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::VariableAssignment)));
    assert_eq!(cmd.env_keys, vec!["FOO"]);
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"/tmp/out".to_string()));
}
