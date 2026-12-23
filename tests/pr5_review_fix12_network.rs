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

#[test]
fn scp_and_sftp_jump_options_retain_hosts_ports_and_main_destination() {
    for (script, main_host, main_port, main_target, jump_target) in [
        (
            "scp -J alice@jump.example:2222 files.example:2026/report local",
            "files.example",
            22,
            "files.example:2026/report",
            "alice@jump.example:2222",
        ),
        (
            "scp -Jjump.example:2222 files.example:report local",
            "files.example",
            22,
            "files.example:report",
            "jump.example:2222",
        ),
        (
            r#"scp -J "jump.example:2222" files.example:report local"#,
            "files.example",
            22,
            "files.example:report",
            "jump.example:2222",
        ),
        (
            r#"scp -J 'jump.example:2222' files.example:report local"#,
            "files.example",
            22,
            "files.example:report",
            "jump.example:2222",
        ),
        (
            "scp -o ProxyJump=jump.example:2222 files.example:report local",
            "files.example",
            22,
            "files.example:report",
            "jump.example:2222",
        ),
        (
            "scp -oProxyJump=alice@jump.example:2222 files.example:report local",
            "files.example",
            22,
            "files.example:report",
            "alice@jump.example:2222",
        ),
        (
            r#"scp -o 'ProxyJump="jump.example:2222"' files.example:report local"#,
            "files.example",
            22,
            "files.example:report",
            "jump.example:2222",
        ),
        (
            r#"scp -o 'ProxyJump jump.example:2222' files.example:report local"#,
            "files.example",
            22,
            "files.example:report",
            "jump.example:2222",
        ),
        (
            "scp files.example:report local -J jump.example:2222",
            "files.example",
            22,
            "files.example:report",
            "jump.example:2222",
        ),
        (
            "sftp -J jump.example:2222 sftp://files.example/path",
            "files.example",
            22,
            "sftp://files.example/path",
            "jump.example:2222",
        ),
        (
            "sftp -Jjump.example:2222 files.example:report",
            "files.example",
            22,
            "files.example:report",
            "jump.example:2222",
        ),
        (
            r#"sftp -J 'jump.example:2222' sftp://files.example/path"#,
            "files.example",
            22,
            "sftp://files.example/path",
            "jump.example:2222",
        ),
        (
            "sftp -o ProxyJump=jump.example:2222 sftp://files.example/path",
            "files.example",
            22,
            "sftp://files.example/path",
            "jump.example:2222",
        ),
        (
            r#"sftp -o 'ProxyJump="jump.example:2222"' sftp://files.example/path"#,
            "files.example",
            22,
            "sftp://files.example/path",
            "jump.example:2222",
        ),
        (
            r#"sftp -o 'ProxyJump jump.example:2222' sftp://files.example/path"#,
            "files.example",
            22,
            "sftp://files.example/path",
            "jump.example:2222",
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&main_host.to_string()),
            "{script}: {domains:?}"
        );
        let ports = command.affected_ports();
        assert!(
            ports.contains(&2222),
            "{script}: missing jump port: {ports:?}"
        );
        assert!(
            ports.contains(&main_port),
            "{script}: missing main destination port {main_port}: {ports:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&main_target.to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&jump_target.to_string()),
            "{script}: {targets:?}"
        );
        for path in command.affected_paths() {
            assert!(
                !path.contains("jump.example") && !path.contains("ProxyJump"),
                "{script}: jump operand leaked into path {path:?}"
            );
        }
    }
}

#[test]
fn scp_and_sftp_jump_preserve_explicit_transfer_port_and_dynamic_components() {
    for (script, main_port, jump_port) in [
        (
            "scp -J jump.example:2222 -P 2026 files.example:report local",
            2026,
            2222,
        ),
        (
            "sftp -P 2026 -J jump.example:2222 files.example:report",
            2026,
            2222,
        ),
        (
            "scp -o Port=2026 -o ProxyJump=jump.example:2222 files.example:report local",
            2026,
            2222,
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let ports = command.affected_ports();
        assert!(
            ports.contains(&main_port),
            "{script}: missing explicit transfer port {main_port}: {ports:?}"
        );
        assert!(
            ports.contains(&jump_port),
            "{script}: missing jump port {jump_port}: {ports:?}"
        );
        assert!(
            !ports.contains(&22),
            "{script}: explicit transfer port must not fall back to 22: {ports:?}"
        );
        assert!(
            command
                .network_domains()
                .contains(&"jump.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
    }

    for (script, main_host, main_target, jump_target) in [
        (
            r#"scp -J "$USER@jump.example:2201" files.example:report local"#,
            "files.example",
            "files.example:report",
            "$USER@jump.example:2201",
        ),
        (
            r#"sftp -J"$USER@jump.example:2201" sftp://files.example/path"#,
            "files.example",
            "sftp://files.example/path",
            "$USER@jump.example:2201",
        ),
        (
            r#"scp -o ProxyJump="$USER@jump.example:2201" files.example:report local"#,
            "files.example",
            "files.example:report",
            "$USER@jump.example:2201",
        ),
        (
            r#"sftp -o 'ProxyJump $USER@jump.example:2201' sftp://files.example/path"#,
            "files.example",
            "sftp://files.example/path",
            "$USER@jump.example:2201",
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&main_host.to_string()),
            "{script}: {domains:?}"
        );
        let ports = command.affected_ports();
        assert!(
            ports.contains(&2201),
            "{script}: missing static jump port: {ports:?}"
        );
        assert!(
            ports.contains(&22),
            "{script}: missing main destination default port: {ports:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&jump_target.to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&main_target.to_string()),
            "{script}: {targets:?}"
        );
        for path in command.affected_paths() {
            assert!(
                !path.contains("jump.example") && !path.contains("ProxyJump"),
                "{script}: jump operand leaked into path {path:?}"
            );
        }
    }

    for script in [
        r#"scp -J "$JUMP" files.example:report local"#,
        r#"sftp -o ProxyJump="$JUMP" sftp://files.example/path"#,
        r#"scp -o "ProxyJump $JUMP" files.example:report local"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command
                .network_domains()
                .iter()
                .all(|domain| domain != "jump.example"),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.network_targets().contains(&"$JUMP".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            command.affected_ports().contains(&22),
            "{script}: {:?}",
            command.affected_ports()
        );
    }

    let host_only = lower(r#"scp -J "$USER@jump.example" files.example:report local"#);
    assert_unresolved_network(&host_only, "dynamic user on static jump host");
    assert!(host_only
        .network_domains()
        .contains(&"jump.example".to_string()));
    assert!(host_only.affected_ports().contains(&22));
}

#[test]
fn rsync_rsh_jumps_retain_hop_evidence_without_leaking_operands() {
    for script in [
        r#"rsync -e "ssh -J jump.example:2222" files.example:report local"#,
        r#"rsync -e"ssh -J jump.example:2222" files.example:report local"#,
        r#"rsync --rsh="ssh -J jump.example:2222" files.example:report local"#,
        r#"rsync --rsh "ssh -o ProxyJump=jump.example:2222" files.example:report local"#,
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
        assert!(
            command.affected_ports().contains(&2222),
            "{script}: {:?}",
            command.affected_ports()
        );
        assert!(
            command
                .network_targets()
                .contains(&"jump.example:2222".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        for path in command.affected_paths() {
            assert!(
                !path.contains("jump.example")
                    && !path.contains("ProxyJump")
                    && !path.contains("ssh -"),
                "{script}: rsh operand leaked into path {path:?}"
            );
        }
    }
}

#[test]
fn ssh_jump_extraction_remains_bounded_to_pre_command_options() {
    for script in [
        "ssh -J jump.example:2201 target.example",
        "ssh -Jjump.example:2201 target.example",
        r#"ssh -J "jump.example:2201" target.example"#,
        "ssh -o ProxyJump=jump.example:2201 target.example",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"target.example".to_string()),
            "{script}: {domains:?}"
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&2201), "{script}: {ports:?}");
        assert!(ports.contains(&22), "{script}: {ports:?}");
    }

    let dynamic = lower(r#"ssh -J "$USER@jump.example:2201" target.example"#);
    assert_unresolved_network(&dynamic, "dynamic ssh jump");
    assert!(dynamic
        .network_domains()
        .contains(&"jump.example".to_string()));
    assert!(dynamic
        .network_domains()
        .contains(&"target.example".to_string()));
    assert!(dynamic.affected_ports().contains(&2201));
    assert!(dynamic.affected_ports().contains(&22));

    let ignored = lower("ssh target.example echo -J jump.example:2201");
    assert_no_unknown(&ignored, "post-command ssh jump option");
    assert_eq!(
        ignored.network_domains(),
        vec!["target.example".to_string()]
    );
    assert_eq!(ignored.affected_ports(), vec![22]);
}
