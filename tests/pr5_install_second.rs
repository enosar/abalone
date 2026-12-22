use abalone::{lower_to_intent, parse_script, CommandIntent, Effect, IntentKind, ShellDialect};

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    let mut program = lower_to_intent(&syntax, ShellDialect::Sh).intents;
    assert_eq!(program.len(), 1, "{script}: {program:?}");
    program.remove(0)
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

fn has_file_read(command: &CommandIntent) -> bool {
    command
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::FileRead { .. }))
}

#[test]
fn gnu_install_directory_mode_targets_all_operands_without_reading() {
    for script in [
        "install -d first second",
        "install --directory first second",
        "install -dm 755 first second",
        "install -d -m 755 first second",
        "install -d -- first second",
    ] {
        let command = lower(script);
        assert_eq!(command.primary_intent_name(), "write_files", "{script}");
        let written = write_targets(&command);
        assert!(
            written.contains(&"first".to_string()),
            "{script}: {written:?}"
        );
        assert!(
            written.contains(&"second".to_string()),
            "{script}: {written:?}"
        );
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ReadFiles { .. })),
            "{script}: {:?}",
            command.intents
        );
        assert!(!has_file_read(&command), "{script}: {:?}", command.effects);
        let affected = command.affected_paths();
        assert!(
            affected.contains(&"first".to_string()),
            "{script}: {affected:?}"
        );
        assert!(
            affected.contains(&"second".to_string()),
            "{script}: {affected:?}"
        );
    }

    let cluster_with_unmodeled_mode = lower("install -dm first second");
    let written = write_targets(&cluster_with_unmodeled_mode);
    assert!(written.contains(&"first".to_string()), "{written:?}");
    assert!(written.contains(&"second".to_string()), "{written:?}");
    assert!(!has_file_read(&cluster_with_unmodeled_mode));
}

#[test]
fn gnu_install_target_directory_reads_sources_and_writes_destination() {
    for script in [
        "install -t dest src1 src2",
        "install --target-directory=dest src1 src2",
        "install --target-directory dest src1 src2",
    ] {
        let command = lower(script);
        let written = write_targets(&command);
        assert_eq!(written, vec!["dest".to_string()], "{script}: {written:?}");
        let read = read_targets(&command);
        assert_eq!(
            read,
            vec!["src1".to_string(), "src2".to_string()],
            "{script}: {read:?}"
        );
        assert!(
            !read.iter().any(|path| path == "dest"),
            "{script} should not read target directory: {read:?}"
        );
        let affected = command.affected_paths();
        for expected in ["dest", "src1", "src2"] {
            assert!(
                affected.contains(&expected.to_string()),
                "{script}: {affected:?}"
            );
        }
        assert_eq!(command.primary_intent_name(), "write_files", "{script}");
    }

    let attached = lower("install -tdest src");
    assert_eq!(write_targets(&attached), vec!["dest".to_string()]);
    assert_eq!(read_targets(&attached), vec!["src".to_string()]);
    assert!(
        !attached.flags.contains(&"-d".to_string()),
        "{:?}",
        attached.flags
    );
}

#[test]
fn gnu_install_suffix_and_backup_options_do_not_trigger_directory_mode() {
    for script in [
        "install -b -S.old src dst",
        "install -S .old src dst",
        "install --suffix=.old src dst",
        "install --suffix .old src dst",
    ] {
        let command = lower(script);
        assert_eq!(
            write_targets(&command),
            vec!["dst".to_string()],
            "{script}: {:?}",
            command.intents
        );
        assert_eq!(
            read_targets(&command),
            vec!["src".to_string()],
            "{script}: {:?}",
            command.intents
        );
        assert!(has_file_read(&command), "{script}: {:?}", command.effects);
        assert!(command.has_file_write(), "{script}: {:?}", command.effects);
        assert!(
            !command.flags.contains(&"-d".to_string()),
            "{script} synthesized -d from an option value: {:?}",
            command.flags
        );
        let affected = command.affected_paths();
        assert!(
            affected.contains(&"src".to_string()),
            "{script}: {affected:?}"
        );
        assert!(
            affected.contains(&"dst".to_string()),
            "{script}: {affected:?}"
        );
    }

    let backup = lower("install -b -S.old src dst");
    assert!(
        backup.flags.contains(&"-b".to_string()),
        "{:?}",
        backup.flags
    );
    assert!(
        backup.flags.contains(&"-S".to_string()),
        "{:?}",
        backup.flags
    );
    assert_eq!(backup.positional_args, vec!["src", "dst"]);
}

#[test]
fn gnu_install_value_options_are_consumed_without_becoming_operands() {
    for (script, expected_flags) in [
        (
            "install -m 755 -o root -g root src dst",
            vec!["-m", "-o", "-g"],
        ),
        (
            "install -m755 -oroot -groot src dst",
            vec!["-m", "-o", "-g"],
        ),
        (
            "install --mode=755 --owner=root --group=root src dst",
            vec!["--mode", "--owner", "--group"],
        ),
        (
            "install --mode 755 --owner root --group root src dst",
            vec!["--mode", "--owner", "--group"],
        ),
    ] {
        let command = lower(script);
        assert_eq!(
            write_targets(&command),
            vec!["dst".to_string()],
            "{script}: {:?}",
            command.intents
        );
        assert_eq!(
            read_targets(&command),
            vec!["src".to_string()],
            "{script}: {:?}",
            command.intents
        );
        assert!(
            !command.flags.contains(&"-d".to_string()),
            "{script}: {:?}",
            command.flags
        );
        assert_eq!(command.positional_args, vec!["src", "dst"], "{script}");
        for flag in expected_flags {
            assert!(
                command.flags.contains(&flag.to_string()),
                "{script}: missing {flag}: {:?}",
                command.flags
            );
        }
    }
}

#[test]
fn gnu_install_normal_and_no_target_directory_transfers() {
    for script in [
        "install src dst",
        "install -T src dst",
        "install -b src dst",
    ] {
        let command = lower(script);
        assert_eq!(command.primary_intent_name(), "write_files", "{script}");
        assert_eq!(
            write_targets(&command),
            vec!["dst".to_string()],
            "{script}: {:?}",
            command.intents
        );
        assert_eq!(
            read_targets(&command),
            vec!["src".to_string()],
            "{script}: {:?}",
            command.intents
        );
        let affected = command.affected_paths();
        assert!(
            affected.contains(&"src".to_string()),
            "{script}: {affected:?}"
        );
        assert!(
            affected.contains(&"dst".to_string()),
            "{script}: {affected:?}"
        );
    }

    let multi = lower("install src1 src2 destdir");
    assert_eq!(write_targets(&multi), vec!["destdir".to_string()]);
    assert_eq!(
        read_targets(&multi),
        vec!["src1".to_string(), "src2".to_string()]
    );
}

#[test]
fn gnu_install_directory_and_target_directory_remains_write_only() {
    let command = lower("install -d -t dest first second");
    assert!(command.has_file_write(), "{:?}", command.effects);
    assert!(!has_file_read(&command), "{:?}", command.effects);
    let written = write_targets(&command);
    for expected in ["first", "second", "dest"] {
        assert!(
            written.contains(&expected.to_string()),
            "{expected}: {written:?}"
        );
    }
}
