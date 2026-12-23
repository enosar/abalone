use abalone::{lower_to_intent, parse_script, CommandIntent, Effect, ShellDialect};

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    lower_to_intent(&syntax, ShellDialect::Sh)
        .intents
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no command lowered for {script:?}"))
}

fn assert_no_unknown(command: &CommandIntent, script: &str) {
    assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
    assert!(
        command.network_targets().iter().all(|target| {
            !target.contains("unknown.invalid")
                && !target.contains("unresolved")
                && !target.contains('$')
        }),
        "{script}: {:?}",
        command.network_targets()
    );
}

fn assert_unresolved_network(command: &CommandIntent, script: &str) {
    assert!(
        command.has_network_effect(),
        "{script}: {:?}",
        command.effects
    );
    assert!(
        command.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("unresolved network")
        )),
        "{script}: {:?}",
        command.effects
    );
    assert!(
        command.network_targets().iter().any(|target| {
            target.contains("unknown.invalid")
                || target.contains("unresolved")
                || target.contains('$')
        }),
        "{script}: {:?}",
        command.network_targets()
    );
}

fn sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values
}

fn assert_option_operands_absent(command: &CommandIntent, script: &str) {
    for value in command
        .affected_paths()
        .into_iter()
        .chain(command.network_targets())
    {
        assert!(
            !value.contains("$PORT") && !value.contains("Port=") && value != "Port",
            "{script}: option operand leaked as target: {value:?} in {:?}",
            command.effects
        );
    }
}

fn assert_ports(command: &CommandIntent, script: &str, expected: u16, forbidden: &[u16]) {
    let ports = command.affected_ports();
    assert!(
        ports.contains(&expected),
        "{script}: missing port {expected}: {ports:?}"
    );
    for port in forbidden {
        assert!(
            !ports.contains(port),
            "{script}: unexpected port {port}: {ports:?}"
        );
    }
}

#[test]
fn transfer_config_ports_resolve_static_openssh_port_values() {
    for (script, expected, default, remote) in [
        (
            "sftp -oPort=2200 sftp://files.example/path",
            2200,
            22,
            "sftp://files.example/path",
        ),
        (
            "sftp -o Port=2200 sftp://files.example/path",
            2200,
            22,
            "sftp://files.example/path",
        ),
        (
            r#"sftp -o 'Port="2200"' sftp://files.example/path"#,
            2200,
            22,
            "sftp://files.example/path",
        ),
        (
            r#"sftp -o 'Port 2200' sftp://files.example/path"#,
            2200,
            22,
            "sftp://files.example/path",
        ),
        (
            "scp -oPort=2200 files.example:report local",
            2200,
            22,
            "files.example:report",
        ),
        (
            "scp -o Port=2200 files.example:report local",
            2200,
            22,
            "files.example:report",
        ),
        (
            r#"scp -o 'Port="2200"' files.example:report local"#,
            2200,
            22,
            "files.example:report",
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.network_targets().contains(&remote.to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, expected, &[default]);
        assert_option_operands_absent(&command, script);
    }
}

#[test]
fn transfer_config_ports_preserve_uri_override_and_dynamic_uncertainty() {
    for (script, expected, forbidden, remote) in [
        (
            "sftp -oPort=2200 sftp://files.example:2026/path",
            2026,
            vec![2200, 22],
            "sftp://files.example:2026/path",
        ),
        (
            "scp -o Port=2200 scp://files.example:2026/path local.txt",
            2026,
            vec![2200, 22],
            "scp://files.example:2026/path",
        ),
        (
            r#"sftp -oPort="$PORT" sftp://files.example:2026/path"#,
            2026,
            vec![22],
            "sftp://files.example:2026/path",
        ),
        (
            r#"scp -o Port="$PORT" scp://files.example:2026/path local.txt"#,
            2026,
            vec![22],
            "scp://files.example:2026/path",
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert!(
            command.network_targets().contains(&remote.to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, expected, &forbidden);
        assert_option_operands_absent(&command, script);
    }

    for (script, default, remote) in [
        (
            r#"sftp -oPort="$PORT" sftp://files.example/path"#,
            22,
            "sftp://files.example/path",
        ),
        (
            r#"sftp -o Port="$PORT" sftp://files.example/path"#,
            22,
            "sftp://files.example/path",
        ),
        (
            r#"sftp -o "Port $PORT" sftp://files.example/path"#,
            22,
            "sftp://files.example/path",
        ),
        (
            r#"scp -oPort="$PORT" files.example:report local"#,
            22,
            "files.example:report",
        ),
        (
            r#"scp -o Port="$PORT" files.example:report local"#,
            22,
            "files.example:report",
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.network_targets().contains(&remote.to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            !command.affected_ports().contains(&default),
            "{script}: unresolved config port must not use default {default}: {:?}",
            command.affected_ports()
        );
        assert_option_operands_absent(&command, script);
    }
}

#[test]
fn transfer_config_ports_follow_openssh_and_flag_precedence() {
    for (script, expected, forbidden) in [
        (
            "sftp -o Port=2222 -o Port=2200 sftp://files.example/path",
            2222,
            vec![2200, 22],
        ),
        (
            "sftp -oPort=2222 -oPort=2200 sftp://files.example/path",
            2222,
            vec![2200, 22],
        ),
        (
            "sftp -oPort=2222 -o Port=2200 sftp://files.example/path",
            2222,
            vec![2200, 22],
        ),
        (
            "scp -oPort=2222 -o Port=2200 files.example:report local",
            2222,
            vec![2200, 22],
        ),
        (
            r#"sftp -o Port=2200 -o Port="$PORT" sftp://files.example/path"#,
            2200,
            vec![22],
        ),
        (
            "sftp -P 2222 -o Port=2200 sftp://files.example/path",
            2200,
            vec![2222, 22],
        ),
        (
            "sftp -o Port=2200 -P 2222 sftp://files.example/path",
            2200,
            vec![2222, 22],
        ),
        (
            "scp -P 2222 -o Port=2200 files.example:report local",
            2200,
            vec![2222, 22],
        ),
        (
            r#"sftp -P "$PORT" -o Port=2200 sftp://files.example/path"#,
            2200,
            vec![22],
        ),
        ("sftp -P 2222 sftp://files.example/path", 2222, vec![22]),
        (
            "sftp -P 2200 -P 2222 sftp://files.example/path",
            2222,
            vec![2200, 22],
        ),
        (
            "scp -P 2200 -P 2222 files.example:report local",
            2222,
            vec![2200, 22],
        ),
        (
            "rsync --port 2200 --port 2222 rsync://files.example/path local.txt",
            2222,
            vec![2200, 873],
        ),
        (
            "rsync -o --port 2200 rsync://files.example/path local.txt",
            2200,
            vec![22, 873],
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_ports(&command, script, expected, &forbidden);
    }

    for (script, forbidden) in [
        (
            r#"sftp -o Port="$PORT" -o Port=2200 sftp://files.example/path"#,
            vec![2200, 22],
        ),
        (
            r#"scp -oPort="$PORT" -oPort=2200 files.example:report local"#,
            vec![2200, 22],
        ),
        (
            r#"sftp -P 2222 -o Port="$PORT" sftp://files.example/path"#,
            vec![2222, 22],
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        for port in forbidden {
            assert!(
                !command.affected_ports().contains(&port),
                "{script}: unresolved first value must not leak port {port}: {:?}",
                command.affected_ports()
            );
        }
    }
}

#[test]
fn ssh_open_ssh_config_ports_remain_unresolved_and_first_wins() {
    for (script, expected) in [
        ("ssh -oPort=2200 target.example", 2200),
        ("ssh -o Port=2200 target.example", 2200),
        (r#"ssh -o 'Port="2200"' target.example"#, 2200),
        ("ssh -o Port=2222 -o Port=2200 target.example", 2222),
        ("ssh -oPort=2222 -oPort=2200 target.example", 2222),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"target.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert_ports(&command, script, expected, &[22]);
    }

    for script in [
        r#"ssh -oPort="$PORT" target.example"#,
        r#"ssh -o Port="$PORT" target.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            !command.affected_ports().contains(&22),
            "{script}: dynamic config port must suppress default 22: {:?}",
            command.affected_ports()
        );
    }
}

#[test]
fn separated_and_attached_transfer_port_options_produce_equivalent_targets() {
    for (separated, attached, expected, default) in [
        (
            r#"sftp -P "$PORT" sftp://files.example:2026/path"#,
            r#"sftp -P"$PORT" sftp://files.example:2026/path"#,
            2026,
            22,
        ),
        (
            r#"scp -P "$PORT" scp://files.example:2026/path local.txt"#,
            r#"scp -P"$PORT" scp://files.example:2026/path local.txt"#,
            2026,
            22,
        ),
        (
            r#"rsync --port "$PORT" rsync://files.example:2026/path local.txt"#,
            r#"rsync --port="$PORT" rsync://files.example:2026/path local.txt"#,
            2026,
            873,
        ),
        (
            r#"sftp -o Port="$PORT" sftp://files.example:2026/path"#,
            r#"sftp -oPort="$PORT" sftp://files.example:2026/path"#,
            2026,
            22,
        ),
        (
            r#"scp -o Port="$PORT" scp://files.example:2026/path local.txt"#,
            r#"scp -oPort="$PORT" scp://files.example:2026/path local.txt"#,
            2026,
            22,
        ),
    ] {
        let separated_command = lower(separated);
        let attached_command = lower(attached);
        assert_no_unknown(&separated_command, separated);
        assert_no_unknown(&attached_command, attached);
        assert_eq!(
            sorted(separated_command.network_targets()),
            sorted(attached_command.network_targets()),
            "{separated} vs {attached}"
        );
        assert_eq!(
            sorted(separated_command.affected_paths()),
            sorted(attached_command.affected_paths()),
            "{separated} vs {attached}"
        );
        assert_ports(&separated_command, separated, expected, &[default]);
        assert_ports(&attached_command, attached, expected, &[default]);
        assert_option_operands_absent(&separated_command, separated);
        assert_option_operands_absent(&attached_command, attached);
    }
}

#[test]
fn separated_transfer_options_are_excluded_from_positional_targets_and_uncertainty() {
    for (separated, attached, remote, has_local) in [
        (
            r#"sftp -P "$PORT" sftp://files.example/path"#,
            r#"sftp -P"$PORT" sftp://files.example/path"#,
            "sftp://files.example/path",
            false,
        ),
        (
            r#"scp -P "$PORT" files.example:report local"#,
            r#"scp -P"$PORT" files.example:report local"#,
            "files.example:report",
            true,
        ),
        (
            r#"rsync --port "$PORT" files.example:report local"#,
            r#"rsync --port="$PORT" files.example:report local"#,
            "files.example:report",
            true,
        ),
        (
            r#"scp -o Port="$PORT" files.example:report local"#,
            r#"scp -oPort="$PORT" files.example:report local"#,
            "files.example:report",
            true,
        ),
    ] {
        let separated_command = lower(separated);
        let attached_command = lower(attached);
        assert_unresolved_network(&separated_command, separated);
        assert_unresolved_network(&attached_command, attached);
        assert_eq!(
            sorted(separated_command.network_targets()),
            sorted(attached_command.network_targets()),
            "{separated} vs {attached}"
        );
        assert_eq!(
            sorted(separated_command.affected_paths()),
            sorted(attached_command.affected_paths()),
            "{separated} vs {attached}"
        );
        assert!(
            separated_command
                .network_targets()
                .contains(&remote.to_string()),
            "{separated}: {:?}",
            separated_command.network_targets()
        );
        assert!(
            separated_command
                .affected_paths()
                .contains(&remote.to_string()),
            "{separated}: {:?}",
            separated_command.affected_paths()
        );
        if has_local {
            assert!(
                separated_command
                    .affected_paths()
                    .contains(&"local".to_string()),
                "{separated}: {:?}",
                separated_command.affected_paths()
            );
        }
        assert_option_operands_absent(&separated_command, separated);
        assert_option_operands_absent(&attached_command, attached);
    }

    for (separated, attached, remote) in [
        (
            "scp -o Port=2200 files.example:report local",
            "scp -oPort=2200 files.example:report local",
            "files.example:report",
        ),
        (
            "sftp -o Port=2200 sftp://files.example/path",
            "sftp -oPort=2200 sftp://files.example/path",
            "sftp://files.example/path",
        ),
    ] {
        let separated_command = lower(separated);
        let attached_command = lower(attached);
        assert_no_unknown(&separated_command, separated);
        assert_no_unknown(&attached_command, attached);
        assert_eq!(
            sorted(separated_command.network_targets()),
            sorted(attached_command.network_targets()),
            "{separated} vs {attached}"
        );
        assert_eq!(
            sorted(separated_command.affected_paths()),
            sorted(attached_command.affected_paths()),
            "{separated} vs {attached}"
        );
        assert!(
            separated_command
                .network_targets()
                .contains(&remote.to_string()),
            "{separated}: {:?}",
            separated_command.network_targets()
        );
        assert_option_operands_absent(&separated_command, separated);
        assert_option_operands_absent(&attached_command, attached);
    }

    let rsync_rsh = lower(r#"rsync -e "ssh -p 2200" rsync://files.example:2026/path local.txt"#);
    assert_no_unknown(&rsync_rsh, "rsync separated -e option");
    assert!(
        !rsync_rsh
            .affected_paths()
            .iter()
            .any(|path| path.contains("ssh")),
        "{:?}",
        rsync_rsh.affected_paths()
    );
    assert_ports(&rsync_rsh, "rsync separated -e option", 2026, &[873]);
}
