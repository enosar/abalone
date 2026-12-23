use abalone::{
    lower_to_intent, parse_script, CommandIntent, Effect, NetworkOperation, ShellDialect,
};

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

fn assert_no_unknown_markers(command: &CommandIntent, script: &str) {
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

#[test]
fn dynamic_transfer_transport_ports_are_unresolved() {
    for (script, remote) in [
        (
            r#"rsync --port="$PORT" files.example::module/report.txt local.txt"#,
            "files.example::module/report.txt",
        ),
        (
            r#"rsync --port=$PORT files.example::module/report.txt local.txt"#,
            "files.example::module/report.txt",
        ),
        (
            r#"rsync --port "$PORT" files.example::module/report.txt local.txt"#,
            "files.example::module/report.txt",
        ),
        (
            r#"rsync --port="$PORT" user@files.example:2026/report.txt local.txt"#,
            "user@files.example:2026/report.txt",
        ),
        (
            r#"rsync --port "$PORT" user@files.example:2026/report.txt local.txt"#,
            "user@files.example:2026/report.txt",
        ),
        (
            r#"sftp -P"$PORT" files.example:2026/report.txt"#,
            "files.example:2026/report.txt",
        ),
        (
            r#"sftp -P$PORT files.example:2026/report.txt"#,
            "files.example:2026/report.txt",
        ),
        (
            r#"sftp -P "$PORT" files.example:2026/report.txt"#,
            "files.example:2026/report.txt",
        ),
        (
            r#"sftp "-P$PORT" user@files.example:2026/report.txt"#,
            "user@files.example:2026/report.txt",
        ),
        (
            r#"scp -P"$PORT" files.example:2026/report.txt local.txt"#,
            "files.example:2026/report.txt",
        ),
        (
            r#"scp -P$PORT files.example:2026/report.txt local.txt"#,
            "files.example:2026/report.txt",
        ),
        (
            r#"scp -P "$PORT" user@files.example:2026/report.txt local.txt"#,
            "user@files.example:2026/report.txt",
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
        let ports = command.affected_ports();
        for forbidden in [22, 873, 2026] {
            assert!(
                !ports.contains(&forbidden),
                "{script}: unresolved transport port must not fabricate {forbidden}: {ports:?}"
            );
        }
    }
}

#[test]
fn static_transfer_transport_ports_remain_resolved() {
    for (script, expected, remote) in [
        (
            "rsync --port=873 files.example::module/report.txt local.txt",
            873,
            "files.example::module/report.txt",
        ),
        (
            "rsync --port 873 files.example::module/report.txt local.txt",
            873,
            "files.example::module/report.txt",
        ),
        (
            "rsync --port=2222 user@files.example:2026/report.txt local.txt",
            2222,
            "user@files.example:2026/report.txt",
        ),
        (
            "rsync --port 2222 user@files.example:2026/report.txt local.txt",
            2222,
            "user@files.example:2026/report.txt",
        ),
        (
            "rsync --port=2222 files.example::module/report.txt local.txt",
            2222,
            "files.example::module/report.txt",
        ),
        (
            "sftp -P2200 files.example:2026/report.txt",
            2200,
            "files.example:2026/report.txt",
        ),
        (
            "sftp -P 2200 files.example:2026/report.txt",
            2200,
            "files.example:2026/report.txt",
        ),
        (
            "sftp -P2200 user@files.example:2026/report.txt",
            2200,
            "user@files.example:2026/report.txt",
        ),
        (
            "scp -P2200 files.example:2026/report.txt local.txt",
            2200,
            "files.example:2026/report.txt",
        ),
        (
            "scp -P 2200 user@files.example:2026/report.txt local.txt",
            2200,
            "user@files.example:2026/report.txt",
        ),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert_no_unknown_markers(&command, script);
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
        assert!(
            ports.contains(&expected),
            "{script}: missing static port {expected}: {ports:?}"
        );
        for forbidden in [22, 873, 2026] {
            if forbidden != expected {
                assert!(
                    !ports.contains(&forbidden),
                    "{script}: unexpected port {forbidden}: {ports:?}"
                );
            }
        }
    }
}

#[test]
fn dynamic_ssh_forward_bind_addresses_are_unresolved() {
    for (script, expected_bind, remote_port, host) in [
        (
            r#"ssh -L"$BIND":8080:db.example:5432 target.example"#,
            8080,
            Some(5432),
            Some("db.example"),
        ),
        (
            r#"ssh -L "$BIND:8080:db.example:5432" target.example"#,
            8080,
            Some(5432),
            Some("db.example"),
        ),
        (
            r#"ssh -R"$BIND":9000:db.example:5432 target.example"#,
            9000,
            Some(5432),
            Some("db.example"),
        ),
        (
            r#"ssh -R "$BIND:9000:db.example:5432" target.example"#,
            9000,
            Some(5432),
            Some("db.example"),
        ),
        (
            r#"ssh -L"[$BIND]":8080:db.example:5432 target.example"#,
            8080,
            Some(5432),
            Some("db.example"),
        ),
        (
            r#"ssh -R"[$BIND]":9000:db.example:5432 target.example"#,
            9000,
            Some(5432),
            Some("db.example"),
        ),
        (
            r#"ssh -o "LocalForward $BIND:8080 db.example:5432" target.example"#,
            8080,
            Some(5432),
            Some("db.example"),
        ),
        (
            r#"ssh -o "RemoteForward $BIND:9000 db.example:5432" target.example"#,
            9000,
            Some(5432),
            Some("db.example"),
        ),
        (
            r#"ssh -R"$BIND":9000:/tmp/service.sock target.example"#,
            9000,
            None,
            None,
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
        let ports = command.affected_ports();
        assert!(
            ports.contains(&expected_bind),
            "{script}: missing bind port {expected_bind}: {ports:?}"
        );
        assert!(
            ports.contains(&22),
            "{script}: default SSH transport port must be retained: {ports:?}"
        );
        let domains = command.network_domains();
        assert!(
            domains.contains(&"target.example".to_string()),
            "{script}: {domains:?}"
        );
        if let Some(remote_port) = remote_port {
            assert!(
                ports.contains(&remote_port),
                "{script}: missing remote port {remote_port}: {ports:?}"
            );
        }
        if let Some(host) = host {
            assert!(
                domains.contains(&host.to_string()),
                "{script}: missing destination host {host}: {domains:?}"
            );
        }
    }
}

#[test]
fn static_ssh_forward_bind_addresses_remain_resolved() {
    for (script, expected_bind) in [
        ("ssh -L127.0.0.1:8080:db.example:5432 target.example", 8080),
        ("ssh -L 127.0.0.1:8080:db.example:5432 target.example", 8080),
        ("ssh -R127.0.0.1:9000:db.example:5432 target.example", 9000),
        (r#"ssh -L"*:8080:db.example:5432" target.example"#, 8080),
        (r#"ssh -L "*:8080:db.example:5432" target.example"#, 8080),
        (r#"ssh -R"*:9000:db.example:5432" target.example"#, 9000),
        (r#"ssh -L"[::1]:8080:db.example:5432" target.example"#, 8080),
        (
            r#"ssh -L "[::1]:8080:db.example:5432" target.example"#,
            8080,
        ),
        (r#"ssh -R"[::1]:9000:db.example:5432" target.example"#, 9000),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert_no_unknown_markers(&command, script);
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
        assert!(
            ports.contains(&expected_bind),
            "{script}: missing bind port {expected_bind}: {ports:?}"
        );
        assert!(
            ports.contains(&22),
            "{script}: missing SSH transport port: {ports:?}"
        );
        assert!(
            ports.contains(&5432),
            "{script}: missing remote port: {ports:?}"
        );
        let domains = command.network_domains();
        for domain in ["db.example", "target.example"] {
            assert!(
                domains.contains(&domain.to_string()),
                "{script}: {domain} missing from {domains:?}"
            );
        }
    }
}

#[test]
fn docker_publish_cluster_forms_keep_semantics() {
    for (script, listen) in [
        ("docker run -itP nginx", true),
        ("docker run -PP nginx", true),
        ("docker run -p8080:80 nginx", true),
        ("docker run -Pp8080:80 nginx", true),
        ("docker run -eFOO=bar nginx", false),
        ("docker run -P=false nginx", false),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert_eq!(
            command.has_network_listen(),
            listen,
            "{script}: {:?}",
            command.effects
        );
        if script.contains("8080") {
            let ports = command.affected_ports();
            assert!(ports.contains(&8080), "{script}: {ports:?}");
            assert!(ports.contains(&80), "{script}: {ports:?}");
        }
    }

    for script in [
        r#"docker run -P"$PUBLISH" nginx"#,
        r#"docker run -PP$PUBLISH nginx"#,
        r#"docker run -Pfoo$PUBLISH nginx"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
    }
}

#[test]
fn long_repeated_docker_publish_all_cluster_is_bounded() {
    let cluster = "P".repeat(65_536);
    let script = format!("docker run -{cluster} nginx");
    let command = lower(&script);
    assert!(
        command.has_network_listen(),
        "repeated publish-all cluster must set listener evidence: {:?}",
        command.effects
    );
    assert!(!command.has_unknown(), "{:?}", command.effects);
    assert!(command.affected_ports().is_empty());
    assert!(
        command
            .network_operations()
            .contains(&NetworkOperation::Listen),
        "{:?}",
        command.network_operations()
    );
    assert!(command.network_targets().len() <= 4);
}
