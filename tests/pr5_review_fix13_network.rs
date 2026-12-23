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
        command.has_unknown(),
        "{script}: expected unresolved network evidence in {:?}",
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

fn assert_ports(command: &CommandIntent, script: &str, expected: &[u16], forbidden: &[u16]) {
    let ports = command.affected_ports();
    for port in expected {
        assert!(
            ports.contains(port),
            "{script}: missing port {port}: {ports:?}"
        );
    }
    for port in forbidden {
        assert!(
            !ports.contains(port),
            "{script}: unexpected port {port}: {ports:?}"
        );
    }
}

#[test]
fn sftp_bare_destination_default_port_is_independent_of_jumps() {
    for (script, jump_target, dest_target) in [
        (
            "sftp -J jump.example:2222 files.example",
            "jump.example:2222",
            "files.example",
        ),
        (
            "sftp -Jjump.example:2222 user@files.example",
            "jump.example:2222",
            "user@files.example",
        ),
        (
            "sftp -o ProxyJump=jump.example:2222 files.example",
            "jump.example:2222",
            "files.example",
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert_ports(&command, script, &[22, 2222], &[]);
        let targets = command.network_targets();
        assert!(
            targets.contains(&jump_target.to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&dest_target.to_string()),
            "{script}: {targets:?}"
        );
    }

    for script in ["sftp files.example", "sftp user@files.example"] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert_ports(&command, script, &[22], &[2222]);
    }

    let explicit = lower("sftp -P 2026 -J jump.example:2222 files.example");
    assert_no_unknown(&explicit, "sftp explicit destination port");
    assert_ports(
        &explicit,
        "sftp explicit destination port",
        &[2026, 2222],
        &[22],
    );
    let dynamic_explicit = lower(r#"sftp -P "$PORT" -J jump.example:2222 files.example"#);
    assert_unresolved_network(&dynamic_explicit, "sftp dynamic destination port with jump");
    assert_ports(
        &dynamic_explicit,
        "sftp dynamic destination port with jump",
        &[2222],
        &[22],
    );

    let jump_only = lower("sftp -J jump.example:2222");
    assert_no_unknown(&jump_only, "sftp jump-only operands");
    assert_ports(&jump_only, "sftp jump-only operands", &[2222], &[22]);
}

#[test]
fn sftp_dynamic_jump_and_destination_hosts_keep_separate_port_evidence() {
    for (script, jump_port, jump_target) in [
        (
            r#"sftp -J "$USER@jump.example:2201" files.example"#,
            2201,
            "$USER@jump.example:2201",
        ),
        (
            r#"sftp -o ProxyJump="$USER@jump.example:2201" files.example"#,
            2201,
            "$USER@jump.example:2201",
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert_ports(&command, script, &[22, jump_port], &[]);
        let targets = command.network_targets();
        assert!(
            targets.contains(&jump_target.to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&"files.example".to_string()),
            "{script}: {targets:?}"
        );
    }

    for (script, dest_target) in [
        (
            r#"sftp -J jump.example:2222 "$USER@files.example""#,
            "$USER@files.example",
        ),
        (r#"sftp -J jump.example:2222 "$HOST""#, "$HOST"),
        (
            r#"sftp -J jump.example:2222 "$HOST:report""#,
            "$HOST:report",
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert_ports(&command, script, &[22, 2222], &[]);
        let targets = command.network_targets();
        assert!(
            targets.contains(&"jump.example:2222".to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&dest_target.to_string()),
            "{script}: {targets:?}"
        );
    }

    let fully_dynamic_jump = lower(r#"sftp -J "$JUMP" files.example"#);
    assert_unresolved_network(&fully_dynamic_jump, "sftp fully dynamic jump");
    assert!(
        fully_dynamic_jump
            .network_domains()
            .contains(&"files.example".to_string()),
        "{:?}",
        fully_dynamic_jump.network_domains()
    );
    assert_ports(&fully_dynamic_jump, "sftp fully dynamic jump", &[22], &[]);
    assert!(
        fully_dynamic_jump
            .network_targets()
            .contains(&"$JUMP".to_string()),
        "{:?}",
        fully_dynamic_jump.network_targets()
    );
}

#[test]
fn scp_and_ssh_jump_defaults_remain_distinct_from_jump_ports() {
    let scp = lower("scp -J jump.example:2222 files.example:report local");
    assert_no_unknown(&scp, "scp static destination with jump");
    assert_ports(&scp, "scp static destination with jump", &[22, 2222], &[]);
    assert!(scp
        .network_targets()
        .contains(&"files.example:report".to_string()));
    assert!(scp
        .network_targets()
        .contains(&"jump.example:2222".to_string()));

    let dynamic_scp = lower(r#"scp -J jump.example:2222 "$HOST:report" local"#);
    assert_unresolved_network(&dynamic_scp, "scp dynamic destination with jump");
    assert_ports(
        &dynamic_scp,
        "scp dynamic destination with jump",
        &[22, 2222],
        &[],
    );
    assert!(dynamic_scp
        .network_targets()
        .contains(&"$HOST:report".to_string()));
    assert!(dynamic_scp
        .network_domains()
        .contains(&"jump.example".to_string()));

    let ssh = lower("ssh -J jump.example:2222 target.example");
    assert_no_unknown(&ssh, "ssh static destination with jump");
    assert_ports(&ssh, "ssh static destination with jump", &[22, 2222], &[]);
    assert!(ssh
        .network_domains()
        .contains(&"target.example".to_string()));
    assert!(ssh.network_domains().contains(&"jump.example".to_string()));

    let ssh_uri = lower("ssh -J jump.example:2222 ssh://target.example:2200");
    assert_no_unknown(&ssh_uri, "ssh explicit URI destination with jump");
    assert_ports(
        &ssh_uri,
        "ssh explicit URI destination with jump",
        &[2200, 2222],
        &[22],
    );
}

#[test]
fn rsync_rsh_ssh_ports_resolve_for_ssh_backed_shells() {
    for script in [
        r#"rsync -e "ssh -p 2200" files.example:report local"#,
        r#"rsync -e "ssh -p2200" files.example:report local"#,
        r#"rsync -e "ssh -oPort=2200" files.example:report local"#,
        r#"rsync -e "ssh -o Port=2200" files.example:report local"#,
        r#"rsync -e "ssh -p '2200'" files.example:report local"#,
        r#"rsync -e "ssh -o 'Port=2200'" files.example:report local"#,
        r#"rsync -e 'ssh -o Port="2200"' files.example:report local"#,
        r#"rsync --rsh="ssh -p 2200" files.example:report local"#,
        r#"rsync --rsh "ssh -oPort=2200" files.example:report local"#,
        r#"rsync -e "/usr/bin/ssh -p 2200" files.example:report local"#,
        r#"rsync -e "./ssh -p 2200" files.example:report local"#,
        r#"rsync -e "bin/ssh -oPort=2200" files.example:report local"#,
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
            command
                .network_targets()
                .contains(&"files.example:report".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[2200], &[22]);
        for path in command.affected_paths() {
            assert!(
                !path.contains("ssh") && !path.contains("Port="),
                "{script}: rsh operand leaked into path {path:?}"
            );
        }
    }
}

#[test]
fn rsync_rsh_ports_combine_with_jumps_and_explicit_port_precedence() {
    for script in [
        r#"rsync -e "ssh -J jump.example:2222 -p 2200" files.example:report local"#,
        r#"rsync -e "ssh -p2200 -o ProxyJump=jump.example:2222" files.example:report local"#,
        r#"rsync --rsh "ssh -J jump.example:2222 -oPort=2200" files.example:report local"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert_ports(&command, script, &[2200, 2222], &[22]);
        let targets = command.network_targets();
        assert!(
            targets.contains(&"jump.example:2222".to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&"files.example:report".to_string()),
            "{script}: {targets:?}"
        );
    }

    for script in [
        r#"rsync --port 2026 -e "ssh -J jump.example:2222 -p 2200" files.example:report local"#,
        r#"rsync --port=2026 --rsh="ssh -p 2200 -o ProxyJump=jump.example:2222" files.example:report local"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_ports(&command, script, &[2026, 2222], &[2200, 22]);
    }

    let explicit_precedence =
        lower(r#"rsync --port 2026 -e "ssh -p $PORT" files.example:report local"#);
    assert_no_unknown(
        &explicit_precedence,
        "rsync explicit port overrides dynamic rsh port",
    );
    assert_ports(
        &explicit_precedence,
        "rsync explicit port overrides dynamic rsh port",
        &[2026],
        &[22],
    );

    for script in [
        r#"rsync -e "ssh -p $PORT" files.example:report local"#,
        r#"rsync -e "ssh -p \"$PORT\"" files.example:report local"#,
        r#"rsync -e "ssh -oPort=$PORT" files.example:report local"#,
        r#"rsync --rsh="ssh -o Port=$PORT" files.example:report local"#,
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
        assert_ports(&command, script, &[], &[22, 2200]);
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("unresolved-transfer-port")),
            "{script}: {:?}",
            command.network_targets()
        );
    }
}

#[test]
fn rsync_non_ssh_rsh_and_daemon_transfers_ignore_ssh_options() {
    for script in [
        r#"rsync -e "rsh -p 2200" files.example:report local"#,
        r#"rsync -e "rsh -J jump.example:2222 -oPort=2200" files.example:report local"#,
        r#"rsync --rsh="rsh -p2200 -Jjump.example:2222" files.example:report local"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"jump.example".to_string()),
            "{script}: non-ssh rsh leaked jump host: {domains:?}"
        );
        assert!(
            !command
                .network_targets()
                .contains(&"jump.example:2222".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[22], &[2200, 2222]);
    }

    for script in [
        r#"rsync -e "ssh -p 2200" rsync://files.example/path local"#,
        r#"rsync -e "ssh -p 2200" files.example::module local"#,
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
        assert_ports(&command, script, &[873], &[22, 2200]);
    }

    let daemon_port_override =
        lower(r#"rsync --port 2026 -e "ssh -p 2200" files.example::module local"#);
    assert_no_unknown(
        &daemon_port_override,
        "rsync daemon explicit port with ssh rsh",
    );
    assert_ports(
        &daemon_port_override,
        "rsync daemon explicit port with ssh rsh",
        &[2026],
        &[22, 873, 2200],
    );

    for script in [
        r#"rsync -e "ssh -p $PORT" rsync://files.example/path local"#,
        r#"rsync -e "ssh -p $PORT" files.example::module local"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_ports(&command, script, &[873], &[22]);
    }
}

#[test]
fn rsync_rsh_literal_backslashes_preserve_transport_evidence() {
    for script in [
        r#"rsync -e 'ssh -p 2222 -i key\' files.example:report local"#,
        r#"rsync --rsh 'ssh -p2222 -i key\' files.example:report local"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_ports(&command, script, &[2222], &[22]);
        assert!(
            command
                .network_targets()
                .contains(&"files.example:report".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
    }

    let jump = lower(r#"rsync -e 'ssh -J jump.example:2222 -i key\' files.example:report local"#);
    assert_no_unknown(&jump, "rsync rsh jump with trailing backslash");
    assert_ports(
        &jump,
        "rsync rsh jump with trailing backslash",
        &[2222],
        &[],
    );
    assert!(
        jump.network_targets()
            .contains(&"jump.example:2222".to_string()),
        "{:?}",
        jump.network_targets()
    );
}
