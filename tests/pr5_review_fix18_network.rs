use abalone::{lower_to_intent, parse_script, CommandIntent, Effect, IntentKind, ShellDialect};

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
                || target.contains("{{")
                || target.contains("}}")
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

fn dns_intent(command: &CommandIntent) -> &IntentKind {
    command
        .intents
        .iter()
        .find(|intent| matches!(intent, IntentKind::DnsResolve { .. }))
        .expect("DNS command should lower a DnsResolve intent")
}

fn dns_targets(command: &CommandIntent) -> (&[String], &[String]) {
    match dns_intent(command) {
        IntentKind::DnsResolve {
            domains,
            ip_addresses,
            ..
        } => (domains.as_slice(), ip_addresses.as_slice()),
        _ => unreachable!(),
    }
}

#[test]
fn static_and_missing_dns_ports_keep_existing_behavior() {
    for (script, expected_port) in [
        ("dig example.org", 53),
        ("dig -p 5353 example.org", 5353),
        ("dig -p5353 example.org", 5353),
        ("host example.org", 53),
        ("host -p 5353 example.org", 5353),
        ("host -p5353 example.org", 5353),
        ("nslookup example.org", 53),
        ("nslookup -port=5353 example.org", 5353),
        ("nslookup -po=5353 example.org", 5353),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"example.org".to_string()),
            "{script}: {domains:?}"
        );
        let (dns_domains, dns_ips) = dns_targets(&command);
        assert!(
            dns_domains.contains(&"example.org".to_string()),
            "{script}: {dns_domains:?}"
        );
        assert!(dns_ips.is_empty(), "{script}: {dns_ips:?}");
        assert_ports(
            &command,
            script,
            &[expected_port],
            if expected_port == 53 { &[] } else { &[53] },
        );
    }
}

#[test]
fn dynamic_dns_port_options_are_unresolved_without_default_53() {
    for script in [
        r#"dig -p"$PORT" example.org"#,
        r#"dig -p$PORT example.org"#,
        r#"dig -p "$PORT" example.org"#,
        r#"dig "-p$PORT" example.org"#,
        r#"dig -p '${PORT}' example.org"#,
        r#"host -p"$PORT" example.org"#,
        r#"host -p$PORT example.org"#,
        r#"host -p "$PORT" example.org"#,
        r#"host "-p$PORT" example.org"#,
        r#"nslookup -port="$PORT" example.org"#,
        r#"nslookup -port=$PORT example.org"#,
        r#"nslookup "-port=$PORT" example.org"#,
        r#"nslookup -po="$PORT" example.org"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"example.org".to_string()),
            "{script}: {domains:?}"
        );
        let (dns_domains, dns_ips) = dns_targets(&command);
        assert!(
            dns_domains.contains(&"example.org".to_string()),
            "{script}: {dns_domains:?}"
        );
        assert!(dns_ips.is_empty(), "{script}: {dns_ips:?}");
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("unresolved-dns-port")),
            "{script}: unresolved DNS port marker missing: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[], &[53]);
    }
}

#[test]
fn dynamic_dns_ports_compose_with_static_and_dynamic_queries() {
    for script in [
        r#"dig -p"$PORT" -q example.org"#,
        r#"dig -p "$PORT" --query example.org"#,
        r#"dig --query=example.org -p"$PORT""#,
        r#"host -p"$PORT" example.org"#,
        r#"nslookup -port="$PORT" example.org"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let (dns_domains, dns_ips) = dns_targets(&command);
        assert!(
            dns_domains.contains(&"example.org".to_string()),
            "{script}: {dns_domains:?}"
        );
        assert!(dns_ips.is_empty(), "{script}: {dns_ips:?}");
        assert_ports(&command, script, &[], &[53]);
    }

    for script in [
        r#"dig -p"$PORT" -q "$NAME""#,
        r#"dig --query="$NAME" -p "$PORT""#,
        r#"host -p"$PORT" "$NAME""#,
        r#"nslookup -port="$PORT" "$NAME""#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let (dns_domains, dns_ips) = dns_targets(&command);
        assert!(dns_domains.is_empty(), "{script}: {dns_domains:?}");
        assert!(dns_ips.is_empty(), "{script}: {dns_ips:?}");
        assert!(
            command.network_domains().is_empty(),
            "{script}: fabricated domain: {:?}",
            command.network_domains()
        );
        assert_ports(&command, script, &[], &[53]);
    }

    let static_port_dynamic_query = lower(r#"dig -p 5353 -q "$NAME""#);
    assert!(static_port_dynamic_query.has_unknown());
    assert_ports(
        &static_port_dynamic_query,
        "static port with dynamic query",
        &[5353],
        &[53],
    );
}

#[test]
fn wrapped_dns_commands_preserve_dynamic_port_evidence() {
    for script in [
        r#"env dig -p"$PORT" example.org"#,
        r#"env host -p "$PORT" example.org"#,
        r#"env nslookup -port="$PORT" example.org"#,
        r#"busybox nslookup -port="$PORT" example.org"#,
        r#"env busybox nslookup -port="$PORT" example.org"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"example.org".to_string()),
            "{script}: {domains:?}"
        );
        let (dns_domains, dns_ips) = dns_targets(&command);
        assert!(
            dns_domains.contains(&"example.org".to_string()),
            "{script}: {dns_domains:?}"
        );
        assert!(dns_ips.is_empty(), "{script}: {dns_ips:?}");
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("unresolved-dns-port")),
            "{script}: unresolved DNS port marker missing: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[], &[53]);
    }

    for script in [
        "env dig -p 5353 example.org",
        "env host -p 5353 example.org",
        "busybox nslookup -port=5353 example.org",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"example.org".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert_ports(&command, script, &[5353], &[53]);
    }
}
