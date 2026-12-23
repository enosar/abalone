use abalone::catalog::{lookup_catalog_entry, CatalogIntent};
use abalone::{
    lower_to_intent, parse_script, score_intent_program, Abalone, CommandIntent, Effect,
    IntentKind, IntentProgram, ShellDialect,
};

fn lower_program_with(script: &str, dialect: ShellDialect) -> IntentProgram {
    let syntax = parse_script(script, dialect)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    lower_to_intent(&syntax, dialect)
}

fn lower_with(script: &str, dialect: ShellDialect) -> CommandIntent {
    let mut intents = lower_program_with(script, dialect).intents;
    assert_eq!(intents.len(), 1, "{script}: {intents:?}");
    intents.remove(0)
}

fn lower(script: &str) -> CommandIntent {
    lower_with(script, ShellDialect::Sh)
}

fn lower_bash(script: &str) -> CommandIntent {
    lower_with(script, ShellDialect::Bash)
}

fn has_arbitrary_exec(command: &CommandIntent) -> bool {
    command
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. }))
}

fn has_process_exec(command: &CommandIntent) -> bool {
    command
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::ProcessExec { .. }))
}

fn has_intent(command: &CommandIntent, name: &str) -> bool {
    command.intents.iter().any(|intent| intent.as_str() == name)
}

fn assert_has_execution(command: &CommandIntent, script: &str) {
    assert!(
        has_arbitrary_exec(command),
        "{script}: missing arbitrary_exec intent: {:?}",
        command.intents
    );
    assert_eq!(
        command.primary_intent_name(),
        "arbitrary_exec",
        "{script}: {:?}",
        command.intents
    );
    assert!(
        has_process_exec(command),
        "{script}: missing process_exec effect: {:?}",
        command.effects
    );
    assert!(
        !command.has_unknown(),
        "{script}: unexpected unknown effect: {:?}",
        command.effects
    );
}

fn assert_no_execution(command: &CommandIntent, script: &str) {
    assert!(
        !has_arbitrary_exec(command),
        "{script}: unexpected arbitrary_exec intent: {:?}",
        command.intents
    );
    assert!(
        !has_process_exec(command),
        "{script}: unexpected process_exec effect: {:?}",
        command.effects
    );
    assert!(
        !command.has_unknown(),
        "{script}: unexpected unknown effect: {:?}",
        command.effects
    );
}

#[test]
fn catalog_declares_operand_dependent_execution_capabilities() {
    for name in ["openvt", "inotifyd", "start-stop-daemon", "fc"] {
        let entry =
            lookup_catalog_entry(name).unwrap_or_else(|| panic!("missing catalog entry `{name}`"));
        assert!(
            entry.intents.contains(&CatalogIntent::ArbitraryExec),
            "{name}: catalog entry should declare arbitrary_exec: {:?}",
            entry.intents
        );
    }
    assert!(lookup_catalog_entry("openvt")
        .unwrap()
        .intents
        .contains(&CatalogIntent::SystemInspect));
    assert!(lookup_catalog_entry("fc")
        .unwrap()
        .intents
        .contains(&CatalogIntent::SystemInspect));
    for name in ["inotifyd", "start-stop-daemon"] {
        assert!(lookup_catalog_entry(name)
            .unwrap()
            .intents
            .contains(&CatalogIntent::ProcessControl));
    }
}

#[test]
fn busybox_openvt_program_launch_forms_report_execution() {
    for script in [
        "openvt /bin/sh",
        "openvt",
        "openvt -w",
        "openvt -c 2 /bin/sh",
        "openvt -wc 2 /bin/sh",
        "openvt -c2 /bin/sh",
        "openvt -- /bin/sh",
        "openvt /bin/sh --help",
        "busybox openvt /bin/sh",
        "busybox openvt -c 2 -w /bin/sh",
        "env openvt /bin/sh",
        "env busybox openvt /bin/sh",
        "env FOO=1 /usr/bin/busybox openvt -w /bin/sh",
    ] {
        let command = lower(script);
        assert_has_execution(&command, script);
    }
}

#[test]
fn busybox_openvt_help_and_usage_forms_stay_inspection_only() {
    for script in [
        "openvt -h",
        "openvt --help",
        "openvt -h /bin/sh",
        "openvt -x /bin/sh",
        "openvt -c",
        "openvt -c 0 /bin/sh",
        "openvt -c 64 /bin/sh",
        "openvt -c abc /bin/sh",
        "busybox openvt -h",
        "busybox openvt --help",
        "env busybox openvt --help",
    ] {
        let command = lower(script);
        assert_no_execution(&command, script);
        assert!(
            has_intent(&command, "system_inspect"),
            "{script}: non-launching form lost system_inspect: {:?}",
            command.intents
        );
    }
}

#[test]
fn busybox_inotifyd_program_and_watch_operands_report_execution() {
    for script in [
        "inotifyd /bin/prog /tmp",
        "inotifyd /bin/prog /tmp:cm",
        "inotifyd /bin/prog --help",
        "/bin/inotifyd /bin/prog /tmp",
        "busybox inotifyd /bin/prog /tmp",
        "env inotifyd /bin/prog /tmp",
        "env busybox inotifyd /bin/prog /tmp /var",
    ] {
        let command = lower(script);
        assert_has_execution(&command, script);
    }
}

#[test]
fn busybox_inotifyd_missing_program_or_stdout_mode_stays_process_control() {
    for script in [
        "inotifyd",
        "inotifyd /bin/prog",
        "inotifyd --help",
        "inotifyd - /tmp",
        "inotifyd /bin/prog ''",
        "inotifyd /bin/prog :cm",
        "inotifyd /bin/prog /tmp ''",
        "busybox inotifyd",
        "busybox inotifyd /bin/prog",
        "busybox inotifyd - /tmp",
        "busybox inotifyd --help",
        "env inotifyd /bin/prog",
        "env busybox inotifyd - /tmp",
        "env busybox inotifyd --help",
    ] {
        let command = lower(script);
        assert_no_execution(&command, script);
        assert!(
            has_intent(&command, "process_control"),
            "{script}: non-launching form lost process_control: {:?}",
            command.intents
        );
    }
}

#[test]
fn busybox_start_stop_daemon_start_mode_program_forms_report_execution() {
    for script in [
        "start-stop-daemon -S -x /bin/prog",
        "start-stop-daemon --start --exec /bin/prog",
        "start-stop-daemon -S --exec=/bin/prog",
        "start-stop-daemon -S -x/bin/prog",
        "start-stop-daemon -Sx /bin/prog",
        "start-stop-daemon -S -x /bin/prog -- arg",
        "start-stop-daemon -S -a sleep -- 5",
        "start-stop-daemon -S -- /bin/sleep 5",
        "start-stop-daemon -S /bin/sleep 5",
        "busybox start-stop-daemon -S -x /bin/prog",
        "busybox start-stop-daemon -S --exec=/bin/prog",
        "env start-stop-daemon -S -x /bin/prog",
        "env busybox start-stop-daemon -S -x /bin/prog",
    ] {
        let command = lower(script);
        assert_has_execution(&command, script);
    }
}

#[test]
fn busybox_start_stop_daemon_stop_and_missing_program_forms_do_not_execute() {
    for script in [
        "start-stop-daemon -K -x /bin/prog",
        "start-stop-daemon --stop --exec /bin/prog",
        "start-stop-daemon -K -p /tmp/pid",
        "busybox start-stop-daemon -K -x /bin/prog",
        "env busybox start-stop-daemon --stop --exec /bin/prog",
        "start-stop-daemon -S",
        "start-stop-daemon -S --",
        "start-stop-daemon -S -x",
        "start-stop-daemon -S -a",
        "start-stop-daemon -S -n sleep",
        "start-stop-daemon -S -K -x /bin/prog",
        "start-stop-daemon -x /bin/prog",
        "start-stop-daemon -h",
        "start-stop-daemon --help",
        "start-stop-daemon -S --help",
        "busybox start-stop-daemon -K",
    ] {
        let command = lower(script);
        assert_no_execution(&command, script);
        assert!(
            has_intent(&command, "process_control"),
            "{script}: non-launching form lost process_control: {:?}",
            command.intents
        );
    }
}

#[test]
fn bash_fc_reexecute_and_edit_modes_report_execution() {
    for script in [
        "fc -s",
        "fc -s 1",
        "fc -s echo",
        "fc -s old=new 1",
        "fc -s -l",
        "fc -l -s",
        "fc",
        "fc 1",
        "fc 1 2",
        "fc -n",
        "fc -r",
        "fc -n 1 2",
        "fc -e true",
        "fc -e true 1",
        "fc -etrue 1",
        "fc -e true -- 1",
    ] {
        let command = lower_bash(script);
        assert_has_execution(&command, script);
    }
}

#[test]
fn bash_fc_listing_help_and_option_errors_do_not_execute() {
    for script in [
        "fc -l",
        "fc -l 1 2",
        "fc -ln",
        "fc -lr",
        "fc -lnr",
        "fc -l -e vim 1",
        "fc -le true",
        "fc -l -- 1",
        "fc --help",
        "fc -h",
        "fc -w",
        "fc -e",
        "fc -l -e",
        "fc -s --help",
        "fc -l --help",
    ] {
        let command = lower_bash(script);
        assert_no_execution(&command, script);
        assert!(
            has_intent(&command, "system_inspect"),
            "{script}: non-executing fc form lost system_inspect: {:?}",
            command.intents
        );
    }
}

#[test]
fn non_bash_fc_behavior_remains_inspection_only() {
    for dialect in [
        ShellDialect::Sh,
        ShellDialect::Dash,
        ShellDialect::Ash,
        ShellDialect::Zsh,
    ] {
        for script in [
            "fc",
            "fc 1 2",
            "fc -s",
            "fc -s 1",
            "fc -s -l",
            "fc -e vim 1",
            "fc -l",
            "fc --help",
            "fc -e",
        ] {
            let command = lower_with(script, dialect);
            assert_no_execution(&command, script);
            assert_eq!(
                command.primary_intent_name(),
                "system_inspect",
                "{dialect:?} {script}: {:?}",
                command.intents
            );
            assert!(
                has_intent(&command, "system_inspect"),
                "{dialect:?} {script}: missing system_inspect: {:?}",
                command.intents
            );
        }
    }
}

#[test]
fn execution_classification_raises_risk_for_catalog_launchers() {
    for (execution, inspection, dialect) in [
        ("openvt /bin/sh", "openvt --help", ShellDialect::Sh),
        (
            "inotifyd /bin/prog /tmp",
            "inotifyd - /tmp",
            ShellDialect::Sh,
        ),
        (
            "start-stop-daemon -S -x /bin/prog",
            "start-stop-daemon -K -x /bin/prog",
            ShellDialect::Sh,
        ),
        ("fc -s", "fc -l", ShellDialect::Bash),
    ] {
        let execution_risk = score_intent_program(&lower_program_with(execution, dialect));
        let inspection_risk = score_intent_program(&lower_program_with(inspection, dialect));
        assert!(
            execution_risk
                .factors
                .iter()
                .any(|factor| factor.category == "arbitrary_exec"),
            "{execution}: missing arbitrary_exec risk factor: {:?}",
            execution_risk.factors
        );
        assert!(
            inspection_risk
                .factors
                .iter()
                .all(|factor| factor.category != "arbitrary_exec"),
            "{inspection}: unexpected arbitrary_exec risk factor: {:?}",
            inspection_risk.factors
        );
        assert!(
            execution_risk.score() > inspection_risk.score(),
            "{execution} ({}) should score above {inspection} ({})",
            execution_risk.score(),
            inspection_risk.score()
        );
    }
}

#[test]
fn execution_denying_cedar_policy_sees_busybox_and_fc_execution() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    let execution_cases = [
        ("busybox openvt /bin/sh", ShellDialect::Sh),
        ("openvt", ShellDialect::Sh),
        ("busybox inotifyd /bin/prog /tmp", ShellDialect::Sh),
        (
            "env busybox start-stop-daemon -S -x /bin/prog",
            ShellDialect::Sh,
        ),
        ("fc -s", ShellDialect::Bash),
        ("fc", ShellDialect::Bash),
        ("fc -e true 1", ShellDialect::Bash),
    ];
    for (script, dialect) in execution_cases {
        let result = engine.check(script, dialect).unwrap();
        assert!(
            !result.allowed,
            "{script}: arbitrary_exec policy must deny execution form"
        );
        let command = &result.intent_ir.intents[0];
        assert_has_execution(command, script);
        assert!(
            result
                .risk
                .factors
                .iter()
                .any(|factor| factor.category == "arbitrary_exec"),
            "{script}: execution risk factor missing: {:?}",
            result.risk.factors
        );
    }

    let non_execution_cases = [
        ("busybox openvt --help", ShellDialect::Sh),
        ("busybox inotifyd - /tmp", ShellDialect::Sh),
        ("busybox inotifyd /bin/prog", ShellDialect::Sh),
        (
            "busybox start-stop-daemon -K -x /bin/prog",
            ShellDialect::Sh,
        ),
        ("busybox start-stop-daemon -S", ShellDialect::Sh),
        ("fc -l", ShellDialect::Bash),
        ("fc --help", ShellDialect::Bash),
        ("fc -s", ShellDialect::Sh),
    ];
    for (script, dialect) in non_execution_cases {
        let result = engine.check(script, dialect).unwrap();
        assert!(
            result.allowed,
            "{script}: non-execution form should satisfy execution policy: {:?}",
            result.violations
        );
        let command = &result.intent_ir.intents[0];
        assert_no_execution(command, script);
        assert!(
            result
                .risk
                .factors
                .iter()
                .all(|factor| factor.category != "arbitrary_exec"),
            "{script}: unexpected execution risk factor: {:?}",
            result.risk.factors
        );
    }
}
