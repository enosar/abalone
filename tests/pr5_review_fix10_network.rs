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
fn transfer_port_options_apply_to_portless_uris() {
    for (script, expected, default, remote) in [
        (
            "sftp -P2200 sftp://files.example/path",
            2200,
            22,
            "sftp://files.example/path",
        ),
        (
            "sftp -P 2200 sftp://files.example/path",
            2200,
            22,
            "sftp://files.example/path",
        ),
        (
            "scp -P2200 scp://files.example/path local.txt",
            2200,
            22,
            "scp://files.example/path",
        ),
        (
            "scp -P 2200 scp://files.example/path local.txt",
            2200,
            22,
            "scp://files.example/path",
        ),
        (
            "rsync --port=2200 rsync://files.example/path local.txt",
            2200,
            873,
            "rsync://files.example/path",
        ),
        (
            "rsync --port 2200 rsync://files.example/path local.txt",
            2200,
            873,
            "rsync://files.example/path",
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
            "{script}: missing explicit transport port {expected}: {ports:?}"
        );
        assert!(
            !ports.contains(&default),
            "{script}: explicit transport port must replace default {default}: {ports:?}"
        );
    }
}

#[test]
fn unresolved_transfer_port_options_suppress_uri_defaults() {
    for (script, default, remote) in [
        (
            r#"sftp -P"$PORT" sftp://files.example/path"#,
            22,
            "sftp://files.example/path",
        ),
        (
            r#"sftp -P "$PORT" sftp://files.example/path"#,
            22,
            "sftp://files.example/path",
        ),
        (
            r#"scp -P"$PORT" scp://files.example/path local.txt"#,
            22,
            "scp://files.example/path",
        ),
        (
            r#"scp -P "$PORT" scp://files.example/path local.txt"#,
            22,
            "scp://files.example/path",
        ),
        (
            r#"rsync --port="$PORT" rsync://files.example/path local.txt"#,
            873,
            "rsync://files.example/path",
        ),
        (
            r#"rsync --port "$PORT" rsync://files.example/path local.txt"#,
            873,
            "rsync://files.example/path",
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
        assert!(
            !ports.contains(&default),
            "{script}: unresolved transport port must suppress URI default {default}: {ports:?}"
        );
        for forbidden in [22, 873] {
            if forbidden != default {
                assert!(
                    !ports.contains(&forbidden),
                    "{script}: unexpected port {forbidden}: {ports:?}"
                );
            }
        }
    }
}

#[test]
fn transfer_uri_explicit_ports_override_transport_options() {
    for (script, expected, forbidden_option, default, remote) in [
        (
            "sftp -P2200 sftp://files.example:2026/path",
            2026,
            2200,
            22,
            "sftp://files.example:2026/path",
        ),
        (
            "scp -P2200 scp://files.example:2026/path local.txt",
            2026,
            2200,
            22,
            "scp://files.example:2026/path",
        ),
        (
            "rsync --port=2200 rsync://files.example:2026/path local.txt",
            2026,
            2200,
            873,
            "rsync://files.example:2026/path",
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
            "{script}: missing URI port {expected}: {ports:?}"
        );
        assert!(
            !ports.contains(&forbidden_option),
            "{script}: URI port must override option port {forbidden_option}: {ports:?}"
        );
        assert!(
            !ports.contains(&default),
            "{script}: URI port must suppress default {default}: {ports:?}"
        );
    }
}

#[test]
fn transfer_uri_explicit_port_overrides_unresolved_transport_option() {
    for (script, expected, default, remote) in [
        (
            r#"sftp -P"$PORT" sftp://files.example:2026/path"#,
            2026,
            22,
            "sftp://files.example:2026/path",
        ),
        (
            r#"scp -P"$PORT" scp://files.example:2026/path local.txt"#,
            2026,
            22,
            "scp://files.example:2026/path",
        ),
        (
            r#"rsync --port="$PORT" rsync://files.example:2026/path local.txt"#,
            2026,
            873,
            "rsync://files.example:2026/path",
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
            "{script}: missing URI port {expected}: {ports:?}"
        );
        assert!(
            !ports.contains(&default),
            "{script}: URI port must suppress default {default}: {ports:?}"
        );
    }
}

#[test]
fn transfer_uri_dynamic_ports_remain_unresolved() {
    for (script, default, remote) in [
        (
            r#"sftp sftp://files.example:"$PORT"/path"#,
            22,
            "sftp://files.example:$PORT/path",
        ),
        (
            r#"scp scp://files.example:"$PORT"/path local.txt"#,
            22,
            "scp://files.example:$PORT/path",
        ),
        (
            r#"rsync rsync://files.example:"$PORT"/path local.txt"#,
            873,
            "rsync://files.example:$PORT/path",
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
        assert!(
            !ports.contains(&default),
            "{script}: dynamic URI port must suppress default {default}: {ports:?}"
        );
    }
}

#[test]
fn transfer_uris_keep_scheme_defaults_without_explicit_ports() {
    for (script, expected, remote) in [
        (
            "sftp sftp://files.example/path",
            22,
            "sftp://files.example/path",
        ),
        (
            "scp scp://files.example/path local.txt",
            22,
            "scp://files.example/path",
        ),
        (
            "rsync rsync://files.example/path local.txt",
            873,
            "rsync://files.example/path",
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
            "{script}: missing scheme default {expected}: {ports:?}"
        );
    }
}

#[test]
fn generic_url_consumers_keep_scheme_defaults() {
    for (script, expected) in [
        ("curl https://files.example/path", 443),
        ("wget http://files.example/path", 80),
        ("git clone https://files.example/repo.git", 443),
        ("aria2c https://files.example/path", 443),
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
        let ports = command.affected_ports();
        assert!(
            ports.contains(&expected),
            "{script}: missing scheme default {expected}: {ports:?}"
        );
    }
}

#[test]
fn dynamic_ssh_unix_socket_destinations_preserve_uncertainty_and_listener() {
    for (script, expected_bind) in [
        (r#"ssh -L8080:/tmp/"$SOCKET" target.example"#, 8080),
        (r#"ssh -L 8080:/tmp/"$SOCKET" target.example"#, 8080),
        (r#"ssh -R9000:/tmp/"$SOCKET" target.example"#, 9000),
        (r#"ssh -R 9000:/tmp/"$SOCKET" target.example"#, 9000),
        (
            r#"ssh -o 'LocalForward 8080 /tmp/$SOCKET' target.example"#,
            8080,
        ),
        (
            r#"ssh -o 'RemoteForward 9000 /tmp/$SOCKET' target.example"#,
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
        let ports = command.affected_ports();
        assert!(
            ports.contains(&expected_bind),
            "{script}: missing bind port {expected_bind}: {ports:?}"
        );
        assert!(
            ports.contains(&22),
            "{script}: default SSH transport port must be retained: {ports:?}"
        );
        assert!(
            command
                .network_domains()
                .contains(&"target.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
    }
}

#[test]
fn dynamic_ssh_forward_bind_addresses_with_unix_socket_destinations() {
    for (script, expected_bind) in [
        (
            r#"ssh -L"$BIND":8080:/tmp/service.sock target.example"#,
            8080,
        ),
        (
            r#"ssh -L "$BIND:8080:/tmp/service.sock" target.example"#,
            8080,
        ),
        (
            r#"ssh -R"$BIND":9000:/tmp/service.sock target.example"#,
            9000,
        ),
        (
            r#"ssh -R "$BIND:9000:/tmp/service.sock" target.example"#,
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
        let ports = command.affected_ports();
        assert!(
            ports.contains(&expected_bind),
            "{script}: missing bind port {expected_bind}: {ports:?}"
        );
        assert!(
            ports.contains(&22),
            "{script}: default SSH transport port must be retained: {ports:?}"
        );
        assert!(
            command
                .network_domains()
                .contains(&"target.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
    }
}

#[test]
fn static_ssh_unix_socket_destinations_remain_resolved() {
    for (script, expected_bind) in [
        ("ssh -L8080:/tmp/service.sock target.example", 8080),
        ("ssh -L 8080:/tmp/service.sock target.example", 8080),
        ("ssh -R9000:/tmp/service.sock target.example", 9000),
        ("ssh -R 9000:/tmp/service.sock target.example", 9000),
        (
            "ssh -o 'LocalForward 8080 /tmp/service.sock' target.example",
            8080,
        ),
        (
            "ssh -o 'RemoteForward 9000 /tmp/service.sock' target.example",
            9000,
        ),
        (
            "ssh -L127.0.0.1:8080:/tmp/service.sock target.example",
            8080,
        ),
        (
            "ssh -R127.0.0.1:9000:/tmp/service.sock target.example",
            9000,
        ),
    ] {
        let command = lower(script);
        assert!(
            !command.has_unknown(),
            "{script}: static Unix-socket forward must stay resolved: {:?}",
            command.effects
        );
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
            command
                .network_domains()
                .contains(&"target.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
    }
}
