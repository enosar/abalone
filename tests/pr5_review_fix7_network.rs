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

#[test]
fn dynamic_ssh_jumps_preserve_static_host_and_port_components() {
    for script in [
        r#"ssh -J"$USER@jump.example:2201" target.example"#,
        r#"ssh -J '$USER@jump.example:2201' target.example"#,
        r#"ssh "-J$USER@jump.example:2201" target.example"#,
        r#"ssh -J $USER@jump.example:2201 target.example"#,
        r#"ssh -o ProxyJump="$USER@jump.example:2201" target.example"#,
        r#"ssh -o "ProxyJump $USER@jump.example:2201" target.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"target.example".to_string()),
            "{script}: {domains:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&"$USER@jump.example:2201".to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&"target.example".to_string()),
            "{script}: {targets:?}"
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&2201), "{script}: {ports:?}");
        assert!(ports.contains(&22), "{script}: {ports:?}");
    }

    let multiple =
        lower(r#"ssh -J "$USER@jump.example:2201,$OTHER@other.example:2202" target.example"#);
    assert_unresolved_network(&multiple, "multiple dynamic jumps");
    let domains = multiple.network_domains();
    for domain in ["jump.example", "other.example", "target.example"] {
        assert!(
            domains.contains(&domain.to_string()),
            "{domain}: {domains:?}"
        );
    }
    let ports = multiple.affected_ports();
    for port in [22, 2201, 2202] {
        assert!(ports.contains(&port), "{port}: {ports:?}");
    }

    let static_host_only = lower(r#"ssh -J "$USER@jump.example" target.example"#);
    assert_unresolved_network(&static_host_only, "dynamic user on static jump host");
    assert!(static_host_only
        .network_domains()
        .contains(&"jump.example".to_string()));
    assert!(static_host_only.affected_ports().contains(&22));

    let fully_dynamic = lower(r#"ssh -J"$JUMP" target.example"#);
    assert_unresolved_network(&fully_dynamic, "fully dynamic jump");
    assert_eq!(
        fully_dynamic.network_domains(),
        vec!["target.example".to_string()]
    );
    assert!(
        !fully_dynamic
            .network_domains()
            .iter()
            .any(|domain| domain.contains("jump")),
        "{:?}",
        fully_dynamic.network_domains()
    );
    assert_eq!(fully_dynamic.affected_ports(), vec![22]);
}

#[test]
fn attached_dynamic_ssh_transport_ports_are_unresolved() {
    for script in [
        r#"ssh -p"$PORT" target.example"#,
        r#"ssh -p$PORT target.example"#,
        r#"ssh -p "$PORT" target.example"#,
        r#"ssh "-p$PORT" target.example"#,
        r#"ssh -o "Port=$PORT" target.example"#,
        r#"ssh -oPort=$PORT target.example"#,
        r#"ssh -o "Port $PORT" target.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"target.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            !command.affected_ports().contains(&22),
            "{script}: dynamic transport port must not fall back to 22: {:?}",
            command.affected_ports()
        );
    }

    for (script, expected) in [
        ("ssh target.example", 22),
        ("ssh -p 2222 target.example", 2222),
        ("ssh -p2222 target.example", 2222),
        ("ssh -o Port=2222 target.example", 2222),
        ("ssh -oPort=2222 target.example", 2222),
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert_eq!(command.affected_ports(), vec![expected], "{script}");
    }
}

#[test]
fn dynamic_docker_publish_all_flags_are_unresolved() {
    for script in [
        r#"docker run --publish-all="$PUBLISH" nginx"#,
        r#"docker run --publish-all "$PUBLISH" nginx"#,
        r#"docker run -P="$PUBLISH" nginx"#,
        r#"docker run -P "$PUBLISH" nginx"#,
        r#"docker run -P$PUBLISH nginx"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: dynamic publish-all must preserve listener uncertainty: {:?}",
            command.effects
        );
    }

    for script in [
        "docker run --publish-all nginx",
        "docker run -P nginx",
        "docker run --publish-all=true nginx",
        "docker run --publish-all=t nginx",
        "docker run -P=true nginx",
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command.network_targets().iter().all(|target| {
                !target.contains("unknown.invalid") && !target.contains("unresolved")
            }),
            "{script}: {:?}",
            command.network_targets()
        );
    }

    for script in [
        "docker run --publish-all=false nginx",
        "docker run -P=false nginx",
        "docker run nginx",
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert!(
            !command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
    }
}

#[test]
fn rsync_numeric_remote_paths_are_not_transport_ports() {
    for (script, remote) in [
        (
            "rsync user@files.example:2026/report.txt local.txt",
            "user@files.example:2026/report.txt",
        ),
        (
            "rsync files.example:2026/report.txt local.txt",
            "files.example:2026/report.txt",
        ),
        (
            "rsync user@files.example:2026 local.txt",
            "user@files.example:2026",
        ),
        ("rsync files.example:2026 local.txt", "files.example:2026"),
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

    for (script, expected_port) in [
        (
            "rsync --port 2222 user@files.example:2026/report.txt local.txt",
            2222,
        ),
        (
            "rsync --port=2222 user@files.example:2026/report.txt local.txt",
            2222,
        ),
        (
            "rsync rsync://files.example:2222/2026/report.txt local.txt",
            2222,
        ),
        ("rsync rsync://files.example/2026/report.txt local.txt", 873),
    ] {
        let command = lower(script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&expected_port), "{script}: {ports:?}");
        assert!(!ports.contains(&2026), "{script}: {ports:?}");
        if expected_port != 22 {
            assert!(!ports.contains(&22), "{script}: {ports:?}");
        }
    }
}
