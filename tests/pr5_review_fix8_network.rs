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

fn bind_ports(command: &CommandIntent) -> Vec<u16> {
    let mut ports = Vec::new();
    for effect in &command.effects {
        if let Effect::PortBind { ports: bound } = effect {
            for &port in bound {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

fn network_ports(command: &CommandIntent) -> Vec<u16> {
    let mut ports = Vec::new();
    for effect in &command.effects {
        if let Effect::Network { ports: remote, .. } = effect {
            for &port in remote {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

#[test]
fn dynamic_ssh_forward_ports_preserve_uncertainty_and_listener() {
    for script in [
        r#"ssh -D"$PORT" target.example"#,
        r#"ssh -D$PORT target.example"#,
        r#"ssh -D "$PORT" target.example"#,
        r#"ssh "-D$PORT" target.example"#,
        r#"ssh -D '$PORT' target.example"#,
        r#"ssh -o "DynamicForward $PORT" target.example"#,
        r#"ssh -oDynamicForward="$PORT" target.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: dynamic -D must preserve listener evidence: {:?}",
            command.effects
        );
        assert!(
            command
                .network_domains()
                .contains(&"target.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert_eq!(
            network_ports(&command),
            vec![22],
            "{script}: dynamic bind must not fabricate a port or drop transport 22"
        );
        assert!(
            bind_ports(&command).is_empty(),
            "{script}: dynamic bind must not fabricate a bind port: {:?}",
            bind_ports(&command)
        );
    }
}

#[test]
fn dynamic_ssh_forward_remote_or_bind_ports_retain_static_fields() {
    for (script, expected_bind) in [
        (r#"ssh -L8080:db.example:"$PORT" target.example"#, 8080),
        (r#"ssh -L 8080:db.example:"$PORT" target.example"#, 8080),
        (r#"ssh "-L8080:db.example:$PORT" target.example"#, 8080),
        (r#"ssh -L "8080:db.example:$PORT" target.example"#, 8080),
        (r#"ssh -R9000:db.example:"$PORT" target.example"#, 9000),
        (r#"ssh -R 9000:db.example:"$PORT" target.example"#, 9000),
        (r#"ssh "-R9000:db.example:$PORT" target.example"#, 9000),
        (r#"ssh -R "9000:db.example:$PORT" target.example"#, 9000),
        (
            r#"ssh -o "LocalForward 8080 db.example:$PORT" target.example"#,
            8080,
        ),
        (
            r#"ssh -o "RemoteForward 9000 db.example:$PORT" target.example"#,
            9000,
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert_eq!(
            bind_ports(&command),
            vec![expected_bind],
            "{script}: static bind port must be retained"
        );
        let domains = command.network_domains();
        for domain in ["db.example", "target.example"] {
            assert!(
                domains.contains(&domain.to_string()),
                "{script}: {domain} missing from {domains:?}"
            );
        }
        assert!(
            command
                .network_targets()
                .contains(&"db.example".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&expected_bind), "{script}: {ports:?}");
        assert!(ports.contains(&22), "{script}: {ports:?}");
        assert_eq!(
            network_ports(&command),
            vec![22],
            "{script}: dynamic remote port must not fabricate an endpoint port"
        );
    }

    for (script, expected_remote) in [
        (r#"ssh -L"$PORT":db.example:5432 target.example"#, 5432),
        (r#"ssh -L "$PORT:db.example:5432" target.example"#, 5432),
        (r#"ssh "-L$PORT:db.example:5432" target.example"#, 5432),
        (r#"ssh -R"$PORT":db.example:5432 target.example"#, 5432),
        (r#"ssh -R "$PORT:db.example:5432" target.example"#, 5432),
        (
            r#"ssh -o "LocalForward $PORT db.example:5432" target.example"#,
            5432,
        ),
        (
            r#"ssh -o "RemoteForward $PORT db.example:5432" target.example"#,
            5432,
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            bind_ports(&command).is_empty(),
            "{script}: dynamic bind port must not fabricate a bind: {:?}",
            bind_ports(&command)
        );
        let domains = command.network_domains();
        for domain in ["db.example", "target.example"] {
            assert!(
                domains.contains(&domain.to_string()),
                "{script}: {domain} missing from {domains:?}"
            );
        }
        let ports = command.affected_ports();
        assert!(
            ports.contains(&expected_remote),
            "{script}: static remote port must be retained: {ports:?}"
        );
        assert!(ports.contains(&22), "{script}: {ports:?}");
        assert!(
            network_ports(&command).contains(&expected_remote),
            "{script}: {:?}",
            network_ports(&command)
        );
    }
}

#[test]
fn static_ssh_forward_ports_remain_resolved() {
    for (script, expected_bind, expected_remote) in [
        ("ssh -D1080 target.example", 1080, None),
        ("ssh -D 1080 target.example", 1080, None),
        ("ssh -D127.0.0.1:1080 target.example", 1080, None),
        ("ssh -o 'DynamicForward 1080' target.example", 1080, None),
        (
            "ssh -L8080:db.example:5432 target.example",
            8080,
            Some((5432, "db.example")),
        ),
        (
            "ssh -L 8080:db.example:5432 target.example",
            8080,
            Some((5432, "db.example")),
        ),
        (
            "ssh -R9000:db.example:5432 target.example",
            9000,
            Some((5432, "db.example")),
        ),
        (
            "ssh -R 9000:db.example:5432 target.example",
            9000,
            Some((5432, "db.example")),
        ),
        (
            "ssh -o 'LocalForward 8080 db.example:5432' target.example",
            8080,
            Some((5432, "db.example")),
        ),
        (
            "ssh -o 'RemoteForward 9000 db.example:5432' target.example",
            9000,
            Some((5432, "db.example")),
        ),
    ] {
        let command = lower(script);
        assert!(
            !command.has_unknown(),
            "{script}: static forwarding must stay resolved: {:?}",
            command.effects
        );
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert_eq!(
            bind_ports(&command),
            vec![expected_bind],
            "{script}: {:?}",
            command.effects
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&expected_bind), "{script}: {ports:?}");
        assert!(ports.contains(&22), "{script}: {ports:?}");
        assert!(
            command
                .network_domains()
                .contains(&"target.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        if let Some((remote_port, remote_host)) = expected_remote {
            assert!(ports.contains(&remote_port), "{script}: {ports:?}");
            assert!(
                command.network_domains().contains(&remote_host.to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }
    }
}

#[test]
fn rsync_daemon_remotes_use_port_873_without_ssh_default() {
    for (script, remote) in [
        (
            "rsync files.example::module/report.txt local.txt",
            "files.example::module/report.txt",
        ),
        (
            "rsync user@files.example::module/report.txt local.txt",
            "user@files.example::module/report.txt",
        ),
        (
            "rsync files.example::module local.txt",
            "files.example::module",
        ),
        (
            "rsync user@files.example::module local.txt",
            "user@files.example::module",
        ),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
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
        let ports = command.affected_ports();
        assert!(ports.contains(&873), "{script}: {ports:?}");
        assert!(!ports.contains(&22), "{script}: {ports:?}");
        assert!(!ports.contains(&2026), "{script}: {ports:?}");
    }

    for (script, expected_port, remote) in [
        (
            "rsync --port 2222 files.example::module/report.txt local.txt",
            2222,
            "files.example::module/report.txt",
        ),
        (
            "rsync --port=2222 user@files.example::module/report.txt local.txt",
            2222,
            "user@files.example::module/report.txt",
        ),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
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
        let ports = command.affected_ports();
        assert!(ports.contains(&expected_port), "{script}: {ports:?}");
        assert!(!ports.contains(&873), "{script}: {ports:?}");
        assert!(!ports.contains(&22), "{script}: {ports:?}");
    }

    for (script, expected_port, target) in [
        (
            "rsync user@files.example:2026/report.txt local.txt",
            22,
            "user@files.example:2026/report.txt",
        ),
        (
            "rsync --port 2222 user@files.example:2026/report.txt local.txt",
            2222,
            "user@files.example:2026/report.txt",
        ),
        (
            "rsync rsync://files.example:2222/2026/report.txt local.txt",
            2222,
            "rsync://files.example:2222/2026/report.txt",
        ),
        (
            "rsync rsync://files.example/2026/report.txt local.txt",
            873,
            "rsync://files.example/2026/report.txt",
        ),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.network_targets().contains(&target.to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&expected_port), "{script}: {ports:?}");
        assert!(!ports.contains(&2026), "{script}: {ports:?}");
        if expected_port == 22 {
            assert!(!ports.contains(&873), "{script}: {ports:?}");
        } else {
            assert!(!ports.contains(&22), "{script}: {ports:?}");
        }
    }
}

#[test]
fn sftp_numeric_remote_paths_are_not_transport_ports() {
    for (script, remote) in [
        (
            "sftp user@files.example:2026/report.txt",
            "user@files.example:2026/report.txt",
        ),
        (
            "sftp files.example:2026/report.txt",
            "files.example:2026/report.txt",
        ),
        ("sftp user@files.example:2026", "user@files.example:2026"),
        ("sftp files.example:2026", "files.example:2026"),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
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
        let ports = command.affected_ports();
        assert!(ports.contains(&22), "{script}: {ports:?}");
        assert!(!ports.contains(&2026), "{script}: {ports:?}");
    }

    for (script, expected_port, remote) in [
        (
            "sftp -P 2200 user@files.example:2026/report.txt",
            2200,
            "user@files.example:2026/report.txt",
        ),
        (
            "sftp -P2200 files.example:2026/report.txt",
            2200,
            "files.example:2026/report.txt",
        ),
        ("sftp -P 2200 files.example", 2200, "files.example"),
        (
            "sftp 'sftp://user@files.example:2026/path'",
            2026,
            "sftp://user@files.example:2026/path",
        ),
        (
            "sftp 'sftp://user@files.example/path'",
            22,
            "sftp://user@files.example/path",
        ),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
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
        let ports = command.affected_ports();
        assert!(ports.contains(&expected_port), "{script}: {ports:?}");
        if expected_port != 22 {
            assert!(!ports.contains(&22), "{script}: {ports:?}");
        }
        if expected_port != 2026 {
            assert!(!ports.contains(&2026), "{script}: {ports:?}");
        }
    }
}
