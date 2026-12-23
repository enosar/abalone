use abalone::{lower_to_intent, parse_script, Effect, NetworkOperation, ShellDialect};

fn lower(script: &str) -> abalone::IntentProgram {
    let syntax = parse_script(script, ShellDialect::Sh).unwrap();
    lower_to_intent(&syntax, ShellDialect::Sh)
}

#[test]
fn truncated_docker_ranges_emit_unknown_while_preserving_endpoints_and_listeners() {
    let script = concat!(
        "docker run -p 1-65535:1-65535 nginx; ",
        "docker run -p 10000-50000:10000-50000 nginx; ",
        "docker run -p 8079-8081:90-92 nginx"
    );
    let lowered = lower(script);
    assert_eq!(lowered.intents.len(), 3);

    let first = &lowered.intents[0];
    assert!(!first.has_unknown(), "{:?}", first.effects);
    assert!(!first.effect_categories().contains(&"unknown"));
    assert!(first.has_network_listen());
    let first_ports = first.affected_ports();
    assert_eq!(first_ports.len(), 65535);
    assert!(first_ports.contains(&8080));
    assert!(first.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, listen: true, .. } if ports.contains(&8080)
    )));
    assert!(first
        .network_targets()
        .iter()
        .all(|target| !target.contains("unresolved") && !target.contains("unknown.invalid")));

    let second = &lowered.intents[1];
    assert!(second.has_unknown(), "{:?}", second.effects);
    assert!(second.effect_categories().contains(&"unknown"));
    assert!(second.has_network_listen());
    assert!(second
        .network_operations()
        .contains(&NetworkOperation::Listen));
    assert!(second.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("unresolved")
    )));
    assert!(second
        .network_targets()
        .iter()
        .any(|target| target.contains("unresolved") || target.contains("unknown.invalid")));
    let second_ports = second.affected_ports();
    for expected in [10000, 50000] {
        assert!(
            second_ports.contains(&expected),
            "missing {expected}: {second_ports:?}"
        );
    }
    assert!(
        !second_ports.contains(&20000),
        "interior port should be compacted: {second_ports:?}"
    );

    let third = &lowered.intents[2];
    assert!(third.has_unknown(), "{:?}", third.effects);
    assert!(third.has_network_listen());
    assert!(third
        .network_operations()
        .contains(&NetworkOperation::Listen));
    assert!(third
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::Unknown { .. })));
    let third_ports = third.affected_ports();
    for expected in [8079, 8081, 90, 92] {
        assert!(
            third_ports.contains(&expected),
            "missing endpoint {expected}: {third_ports:?}"
        );
    }
    assert!(
        !third_ports.contains(&8080),
        "interior bind port should be compacted: {third_ports:?}"
    );
    assert!(
        !third_ports.contains(&91),
        "interior remote port should be compacted: {third_ports:?}"
    );
    assert!(third.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&8079) && ports.contains(&8081)
    )));
    assert!(third.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&90) && ports.contains(&92)
    )));
}

#[test]
fn truncated_docker_ranges_keep_explicit_ports_and_fresh_budget_is_full() {
    let script = concat!(
        "docker run -p 1-65535:1-65535 nginx; ",
        "docker run -p 8079-8081:90-92 -p 9090:80 nginx; ",
        "docker run -p 8080:80 nginx"
    );
    let lowered = lower(script);
    assert_eq!(lowered.intents.len(), 3);

    let truncated = &lowered.intents[1];
    assert!(truncated.has_unknown(), "{:?}", truncated.effects);
    assert!(truncated.has_network_listen());
    let ports = truncated.affected_ports();
    for expected in [8079, 8081, 90, 92, 9090, 80] {
        assert!(ports.contains(&expected), "missing {expected}: {ports:?}");
    }
    assert!(
        !ports.contains(&8080),
        "interior port should be compacted: {ports:?}"
    );
    assert!(
        !ports.contains(&91),
        "interior port should be compacted: {ports:?}"
    );

    let explicit_only = &lowered.intents[2];
    assert!(!explicit_only.has_unknown(), "{:?}", explicit_only.effects);
    assert!(explicit_only.has_network_listen());
    let ports = explicit_only.affected_ports();
    assert!(ports.contains(&8080), "{ports:?}");
    assert!(ports.contains(&80), "{ports:?}");

    // Each lowering program receives a fresh aggregate range-expansion budget.
    let fresh = lower("docker run -p 1-65535:1-65535 nginx");
    assert_eq!(fresh.intents.len(), 1);
    let command = &fresh.intents[0];
    assert!(!command.has_unknown(), "{:?}", command.effects);
    assert!(command.has_network_listen());
    let ports = command.affected_ports();
    assert_eq!(ports.len(), 65535);
    assert!(ports.contains(&8080));
}

#[test]
fn dynamic_docker_publication_fields_emit_unknown_while_retaining_known_ports() {
    for script in [
        r#"docker run --publish="$PORT:8080" nginx"#,
        r#"docker run --publish "$PORT:8080" nginx"#,
        r#"docker run -p="$PORT:8080" nginx"#,
        r#"docker run -p "$PORT:8080" nginx"#,
    ] {
        let lowered = lower(script);
        let command = &lowered.intents[0];
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_unknown(), "{script}: {:?}", command.effects);
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("unresolved")
            )),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("unresolved") || target.contains("unknown.invalid")),
            "{script}: {:?}",
            command.network_targets()
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&8080), "{script}: {ports:?}");
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::Network { ports, .. } if ports.contains(&8080)
            )),
            "{script}: {:?}",
            command.effects
        );
        assert!(!command.has_port_bind(), "{script}: {:?}", command.effects);
    }

    let dynamic_container = lower(r#"docker run -p 8080:"$PORT" nginx"#);
    let command = &dynamic_container.intents[0];
    assert!(command.has_unknown(), "{:?}", command.effects);
    assert!(command.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    let ports = command.affected_ports();
    assert!(ports.contains(&8080), "{ports:?}");

    for script in [
        "docker run --publish=8080:80 nginx",
        "docker run --publish 8080:80 nginx",
        "docker run -p=8080:80 nginx",
        "docker run -p 8080:80 nginx",
        "docker run -p 127.0.0.1:8080:80 nginx",
    ] {
        let lowered = lower(script);
        let command = &lowered.intents[0];
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert!(command.has_network_listen(), "{script}");
        assert!(command.has_port_bind(), "{script}");
        let ports = command.affected_ports();
        assert!(ports.contains(&8080), "{script}: {ports:?}");
        assert!(ports.contains(&80), "{script}: {ports:?}");
        assert!(
            command
                .network_targets()
                .iter()
                .all(|target| !target.contains("unresolved") && !target.contains("unknown.invalid")),
            "{script}: {:?}",
            command.network_targets()
        );
    }
}

#[test]
fn compact_docker_endpoint_limit_omissions_are_unknown() {
    const RANGES: u16 = 160;
    let mut script = String::from("docker run -p 1-65535:1-65535 nginx; docker run ");
    for index in 0..RANGES {
        let bind = 1000 + index * 4;
        let remote = 2000 + index * 4;
        script.push_str(&format!("-p {bind}-{}:{remote}-{} ", bind + 2, remote + 2));
    }
    script.push_str("nginx");

    let lowered = lower(&script);
    assert_eq!(lowered.intents.len(), 2);
    assert!(!lowered.intents[0].has_unknown());

    let command = &lowered.intents[1];
    assert!(command.has_unknown(), "{:?}", command.effects);
    assert!(command.has_network_listen());
    assert!(command
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::Unknown { .. })));
    let ports = command.affected_ports();
    assert!(ports.contains(&1000));
    assert!(ports.contains(&1002));
    assert!(ports.contains(&2000));
    assert!(ports.contains(&2002));
    let omitted_bind = 1000 + 128 * 4;
    let omitted_remote = 2000 + 128 * 4;
    assert!(
        !ports.contains(&omitted_bind),
        "endpoint limit should truncate later bind ranges: {ports:?}"
    );
    assert!(
        !ports.contains(&omitted_remote),
        "endpoint limit should truncate later remote ranges: {ports:?}"
    );
    assert!(
        ports.len() <= 512,
        "endpoint limit exceeded: {}",
        ports.len()
    );
    assert!(
        ports.len() < usize::from(RANGES) * 6,
        "all compact endpoints should not be retained: {}",
        ports.len()
    );
}
