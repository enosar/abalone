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

fn dns_targets(command: &CommandIntent) -> (&[String], &[String]) {
    command
        .intents
        .iter()
        .find_map(|intent| match intent {
            IntentKind::DnsResolve {
                domains,
                ip_addresses,
                ..
            } => Some((domains.as_slice(), ip_addresses.as_slice())),
            _ => None,
        })
        .expect("dig should lower a DnsResolve intent")
}

#[test]
fn dns_queries_with_underscore_owner_labels_are_preserved() {
    for (script, query, domain) in [
        (
            "dig _dmarc.example.org TXT",
            "_dmarc.example.org",
            "_dmarc.example.org",
        ),
        (
            "dig -q _sip._tcp.example.org",
            "_sip._tcp.example.org",
            "_sip._tcp.example.org",
        ),
        (
            "dig --query _dmarc.example.org",
            "_dmarc.example.org",
            "_dmarc.example.org",
        ),
        (
            "dig --query=_sip._tcp.example.org",
            "_sip._tcp.example.org",
            "_sip._tcp.example.org",
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let targets = command.network_targets();
        assert!(
            targets.contains(&query.to_string()),
            "{script}: raw query missing: {targets:?}"
        );
        let domains = command.network_domains();
        assert!(
            domains.contains(&domain.to_string()),
            "{script}: normalized domain missing: {domains:?}"
        );
        let (dns_domains, dns_ips) = dns_targets(&command);
        assert!(
            dns_domains.contains(&domain.to_string()),
            "{script}: DNS domain missing: {dns_domains:?}"
        );
        assert!(dns_ips.is_empty(), "{script}: {dns_ips:?}");
        assert_ports(&command, script, &[53], &[]);
    }

    let trailing = lower("dig _dmarc.example.org. TXT");
    assert_no_unknown(&trailing, "dig trailing-dot underscore query");
    assert!(
        trailing
            .network_domains()
            .contains(&"_dmarc.example.org".to_string()),
        "{:?}",
        trailing.network_domains()
    );

    let multiple = lower("dig _dmarc.example.org _sip._tcp.example.org TXT");
    assert_no_unknown(&multiple, "dig multiple underscore queries");
    assert_eq!(
        multiple.network_targets(),
        vec![
            "_dmarc.example.org".to_string(),
            "_sip._tcp.example.org".to_string()
        ]
    );
    assert_eq!(
        multiple.network_domains(),
        vec![
            "_dmarc.example.org".to_string(),
            "_sip._tcp.example.org".to_string()
        ]
    );
    assert_ports(&multiple, "dig multiple underscore queries", &[53], &[]);

    let repeated = lower("dig _dmarc.example.org _dmarc.example.org TXT");
    assert_no_unknown(&repeated, "dig repeated underscore query");
    assert_eq!(
        repeated.network_targets(),
        vec!["_dmarc.example.org".to_string()]
    );
    assert_eq!(
        repeated.network_domains(),
        vec!["_dmarc.example.org".to_string()]
    );
    assert_ports(&repeated, "dig repeated underscore query", &[53], &[]);

    let explicit_port = lower("dig -p 5353 _dmarc.example.org TXT");
    assert_no_unknown(&explicit_port, "dig explicit port underscore query");
    assert!(
        explicit_port
            .network_domains()
            .contains(&"_dmarc.example.org".to_string()),
        "{:?}",
        explicit_port.network_domains()
    );
    assert_ports(
        &explicit_port,
        "dig explicit port underscore query",
        &[5353],
        &[53],
    );

    let server = lower("dig @_server.example _dmarc.example.org TXT");
    assert_no_unknown(&server, "dig underscore query with underscore server");
    assert_eq!(
        server.network_domains(),
        vec!["_dmarc.example.org".to_string()]
    );

    for (script, dynamic_target) in [
        ("dig -q '$NAME'", "$NAME"),
        ("dig --query '$NAME'", "$NAME"),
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
        assert!(
            command.network_ip_addresses().is_empty(),
            "{script}: fabricated IP: {:?}",
            command.network_ip_addresses()
        );
        assert!(
            command
                .network_targets()
                .contains(&dynamic_target.to_string()),
            "{script}: dynamic query evidence missing: {:?}",
            command.network_targets()
        );
    }

    let dynamic_positional = lower("dig _dmarc.$TLD");
    assert!(dynamic_positional.has_unknown());
    assert!(
        dynamic_positional.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("unresolved network")
        )),
        "{:?}",
        dynamic_positional.effects
    );
    let (dns_domains, dns_ips) = dns_targets(&dynamic_positional);
    assert!(dns_domains.is_empty() && dns_ips.is_empty());
    assert!(dynamic_positional.network_domains().is_empty());
    assert!(dynamic_positional.network_ip_addresses().is_empty());

    for script in [
        "dig _bad..example.org TXT",
        "dig -bad.example.org TXT",
        "dig bad-.example.org TXT",
        "dig _dmarc..example.org TXT",
    ] {
        let command = lower(script);
        assert!(
            command.network_domains().is_empty(),
            "{script}: invalid owner name fabricated a domain: {:?}",
            command.network_domains()
        );
        assert!(
            command.network_ip_addresses().is_empty(),
            "{script}: {:?}",
            command.network_ip_addresses()
        );
        let (dns_domains, dns_ips) = dns_targets(&command);
        assert!(dns_domains.is_empty() && dns_ips.is_empty(), "{script}");
    }
}

#[test]
fn schemeless_destinations_with_dynamic_ports_preserve_host_without_defaults() {
    for (script, dynamic_marker) in [
        (r#"curl "files.example:$PORT/report""#, "$PORT"),
        (r#"curl --url "files.example:$PORT/report""#, "$PORT"),
        (r#"curl --url='files.example:$PORT/report'"#, "$PORT"),
        (r#"curl 'files.example:${PORT}/report'"#, "${PORT}"),
        (r#"curl 'files.example:{{PORT}}/report'"#, "{{PORT}}"),
        (r#"curl 'files.example:$(cat port)/report'"#, "$(cat port)"),
        (r#"curl "alice@files.example:$PORT/report""#, "$PORT"),
        (r#"curl --url "alice@files.example:$PORT/report""#, "$PORT"),
        (
            r#"curl --proto-default=https "files.example:$PORT/report""#,
            "$PORT",
        ),
        (
            r#"curl --proto-default=https --url "files.example:$PORT/report""#,
            "$PORT",
        ),
        (r#"wget "files.example:$PORT/report""#, "$PORT"),
        (r#"aria2c "files.example:$PORT/report""#, "$PORT"),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: static host lost: {:?}",
            command.network_domains()
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("files.example") && target.contains(dynamic_marker)),
            "{script}: raw dynamic target missing: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[], &[80, 443, 8443]);
    }

    for script in [
        r#"curl "$HOST:$PORT/report""#,
        r#"curl --url "$HOST:$PORT/report""#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.network_domains().is_empty(),
            "{script}: dynamic host fabricated domain: {:?}",
            command.network_domains()
        );
        assert_ports(&command, script, &[], &[80, 443]);
    }

    for script in [
        "curl files.example:8443/report",
        "curl --url files.example:8443/report",
        "curl --proto-default=https files.example:8443/report",
        "curl --proto-default=https --url files.example:8443/report",
        "wget files.example:8443/report",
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
                .contains(&"files.example:8443/report".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[8443], &[80, 443]);
    }

    for (script, expected, forbidden) in [
        ("curl files.example/report", 80, 443),
        ("curl --url files.example/report", 80, 443),
        ("curl files.example", 80, 443),
        ("curl --proto-default=https files.example/report", 443, 80),
        (
            "curl --proto-default=https --url files.example/report",
            443,
            80,
        ),
        ("wget files.example/report", 80, 443),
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
        assert_ports(&command, script, &[expected], &[forbidden]);
    }
}

#[test]
fn explicit_proxy_dynamic_ports_preserve_static_host_and_unknown() {
    for (script, origin_port, forbidden) in [
        (
            r#"curl --proxy "http://proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl --proxy="http://proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl --proxy "https://proxy.example:$PORT" http://files.example"#,
            80,
            vec![443, 1080],
        ),
        (
            r#"curl --proxy="https://proxy.example:$PORT" http://files.example"#,
            80,
            vec![443, 1080],
        ),
        (
            r#"curl --proxy "socks5://proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl --proxy="socks5://proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl --proxy "proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl --socks5 "proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl --socks5-hostname "proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl --socks5-hostname="proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl -x "http://proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
        (
            r#"curl --proxy "http://alice:secret@proxy.example:$PORT" https://files.example"#,
            443,
            vec![1080],
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"proxy.example".to_string()),
            "{script}: proxy host missing: {domains:?}"
        );
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: origin host missing: {domains:?}"
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("proxy.example") && target.contains("$PORT")),
            "{script}: unresolved proxy endpoint missing: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[origin_port], &forbidden);
    }

    for (script, expected, forbidden) in [
        (
            r#"curl --proxy "http://proxy.example" https://files.example"#,
            vec![1080, 443],
            vec![80],
        ),
        (
            r#"curl --proxy="https://proxy.example" http://files.example"#,
            vec![443, 80],
            vec![1080],
        ),
        (
            r#"curl --proxy "http://proxy.example:8080" https://files.example"#,
            vec![8080, 443],
            vec![1080, 80],
        ),
        (
            r#"curl --proxy="https://proxy.example:8443" http://files.example"#,
            vec![8443, 80],
            vec![443, 1080],
        ),
        (
            r#"curl --socks5 "proxy.example" https://files.example"#,
            vec![1080, 443],
            vec![80],
        ),
        (
            r#"curl --socks5 "proxy.example:1081" https://files.example"#,
            vec![1081, 443],
            vec![1080, 80],
        ),
        (
            r#"curl --proxy "socks5://proxy.example:1081" https://files.example"#,
            vec![1081, 443],
            vec![1080, 80],
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"proxy.example".to_string()),
            "{script}: proxy host missing: {domains:?}"
        );
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: origin host missing: {domains:?}"
        );
        assert_ports(&command, script, &expected, &forbidden);
    }
}

#[test]
fn rsync_effective_remote_shell_controls_jump_hosts() {
    for script in [
        r#"rsync -e 'ssh -J obsolete.example:2222' --rsh 'ssh -p 2200' local alias:report"#,
        r#"rsync --rsh 'ssh -J obsolete.example:2222' -e 'ssh -p 2200' local alias:report"#,
        r#"rsync --rsh='ssh -J obsolete.example:2222' -e 'ssh -p 2200' local alias:report"#,
        r#"rsync -e 'ssh -J obsolete.example:2222' -e 'ssh -p 2200' local alias:report"#,
        r#"rsync --rsh 'ssh -J jump.example:2222 -p 2200' -e 'ssh -p 2300' local alias:report"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"alias".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"obsolete.example".to_string())
                && !domains.contains(&"jump.example".to_string()),
            "{script}: superseded jump leaked: {domains:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&"alias:report".to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets
                .iter()
                .all(|target| !target.contains("obsolete.example")
                    && !target.contains("jump.example")),
            "{script}: superseded jump target leaked: {targets:?}"
        );
        let expected = if script.contains("2300") { 2300 } else { 2200 };
        let forbidden: &[u16] = if expected == 2300 {
            &[22, 2200, 2222]
        } else {
            &[22, 2222, 2300]
        };
        assert_ports(&command, script, &[expected], forbidden);
    }

    let effective_jump =
        lower(r#"rsync -e 'ssh -p 2200' -e 'ssh -J jump.example:2222' local alias:report"#);
    assert_no_unknown(&effective_jump, "rsync effective jump after port option");
    let domains = effective_jump.network_domains();
    assert!(
        domains.contains(&"jump.example".to_string()) && domains.contains(&"alias".to_string()),
        "{domains:?}"
    );
    assert!(
        effective_jump
            .network_targets()
            .contains(&"jump.example:2222".to_string()),
        "{:?}",
        effective_jump.network_targets()
    );
    assert_ports(
        &effective_jump,
        "rsync effective jump after port option",
        &[2222, 22],
        &[2200],
    );

    let repeated = lower(
        r#"rsync -e 'ssh -J first.example:2222' -e 'ssh -J second.example:3333' local alias:report"#,
    );
    assert_no_unknown(&repeated, "rsync repeated jump shells");
    let domains = repeated.network_domains();
    assert!(
        domains.contains(&"second.example".to_string())
            && !domains.contains(&"first.example".to_string()),
        "{domains:?}"
    );
    assert!(
        repeated
            .network_targets()
            .contains(&"second.example:3333".to_string())
            && !repeated
                .network_targets()
                .iter()
                .any(|target| target.contains("first.example")),
        "{:?}",
        repeated.network_targets()
    );
    assert_ports(
        &repeated,
        "rsync repeated jump shells",
        &[3333, 22],
        &[2222],
    );

    let dynamic_jump = lower(r#"rsync --rsh='ssh -J jump.example:$PORT' local alias:report"#);
    assert_unresolved_network(&dynamic_jump, "rsync dynamic jump port");
    let domains = dynamic_jump.network_domains();
    assert!(
        domains.contains(&"jump.example".to_string()) && domains.contains(&"alias".to_string()),
        "{domains:?}"
    );
    assert!(
        dynamic_jump
            .network_targets()
            .contains(&"jump.example:$PORT".to_string()),
        "{:?}",
        dynamic_jump.network_targets()
    );
    assert_ports(&dynamic_jump, "rsync dynamic jump port", &[22], &[2222]);

    let dynamic_transport = lower(
        r#"rsync -e 'ssh -p 2200' -e 'ssh -J jump.example:2222 -p $PORT' local alias:report"#,
    );
    assert_unresolved_network(&dynamic_transport, "rsync dynamic transport port with jump");
    assert!(
        dynamic_transport
            .network_domains()
            .contains(&"jump.example".to_string()),
        "{:?}",
        dynamic_transport.network_domains()
    );
    assert!(
        dynamic_transport
            .network_targets()
            .contains(&"jump.example:2222".to_string()),
        "{:?}",
        dynamic_transport.network_targets()
    );
    assert_ports(
        &dynamic_transport,
        "rsync dynamic transport port with jump",
        &[2222],
        &[22],
    );

    for script in [
        r#"rsync -e 'rsh -J obsolete.example:2222' --rsh 'rsh -p 2200' local alias:report"#,
        r#"rsync -e 'ssh -J obsolete.example:2222 -p 2200' --rsh 'rsh -p 2300' local alias:report"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert_eq!(domains, vec!["alias".to_string()], "{script}");
        assert!(
            command
                .network_targets()
                .iter()
                .all(|target| !target.contains("obsolete.example")),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[22], &[2200, 2222, 2300]);
    }
}
