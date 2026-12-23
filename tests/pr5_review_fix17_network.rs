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

fn assert_target_contains(command: &CommandIntent, script: &str, needle: &str) {
    let targets = command.network_targets();
    assert!(
        targets.iter().any(|target| target.contains(needle)),
        "{script}: missing target containing {needle:?}: {targets:?}"
    );
}

#[test]
fn curl_dns_servers_preserve_static_lists_and_ipv6_components() {
    for script in [
        r#"curl --dns-servers "192.0.2.1:5353,192.0.2.2" https://files.example"#,
        r#"curl --dns-servers="192.0.2.1:5353,192.0.2.2" https://files.example"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let ips = command.network_ip_addresses();
        assert!(
            ips.contains(&"192.0.2.1".to_string()) && ips.contains(&"192.0.2.2".to_string()),
            "{script}: {ips:?}"
        );
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&"https://files.example".to_string()),
            "{script}: application destination missing: {targets:?}"
        );
        assert!(
            targets.contains(&"192.0.2.1:5353".to_string())
                && targets.contains(&"192.0.2.2".to_string()),
            "{script}: resolver endpoints missing: {targets:?}"
        );
        assert_ports(&command, script, &[5353, 53, 443], &[80]);
    }

    for script in [
        r#"curl --dns-servers "[2001:db8::53]:5353,[2001:db8::54]" https://files.example"#,
        r#"curl --dns-servers="[2001:db8::53]:5353,[2001:db8::54]" https://files.example"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let ips = command.network_ip_addresses();
        assert!(
            ips.contains(&"2001:db8::53".to_string()) && ips.contains(&"2001:db8::54".to_string()),
            "{script}: {ips:?}"
        );
        assert_target_contains(&command, script, "[2001:db8::53]:5353");
        assert_target_contains(&command, script, "[2001:db8::54]");
        assert_ports(&command, script, &[5353, 53, 443], &[80]);
    }
}

#[test]
fn curl_dns_servers_recover_dynamic_components_and_unknown_evidence() {
    for script in [
        r#"curl --dns-servers "192.0.2.1:$PORT" https://files.example"#,
        r#"curl --dns-servers="192.0.2.1:$PORT" https://files.example"#,
        r#"curl --dns-servers "192.0.2.1:${PORT}" https://files.example"#,
        r#"curl --dns-servers="192.0.2.1:{{PORT}}" https://files.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let ips = command.network_ip_addresses();
        assert!(
            ips.contains(&"192.0.2.1".to_string()),
            "{script}: resolver IP lost: {ips:?}"
        );
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string())
                && domains.contains(&"unknown.invalid".to_string()),
            "{script}: {domains:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&"https://files.example".to_string())
                && targets.contains(&"192.0.2.1".to_string())
                && targets.contains(&"unknown.invalid".to_string()),
            "{script}: resolver evidence not separate from destination: {targets:?}"
        );
        assert_ports(&command, script, &[443], &[53, 80]);
    }

    for script in [
        r#"curl --dns-servers "[2001:db8::53]:$PORT" https://files.example"#,
        r#"curl --dns-servers="[2001:db8::53]:$PORT" https://files.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let ips = command.network_ip_addresses();
        assert!(
            ips.contains(&"2001:db8::53".to_string()),
            "{script}: resolver IPv6 lost: {ips:?}"
        );
        assert_target_contains(&command, script, "[2001:db8::53]");
        assert_ports(&command, script, &[443], &[53, 80]);
    }

    for script in [
        r#"curl --dns-servers "files.example:$PORT" https://origin.example"#,
        r#"curl --dns-servers="files.example:$PORT" https://origin.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string())
                && domains.contains(&"origin.example".to_string())
                && domains.contains(&"unknown.invalid".to_string()),
            "{script}: {domains:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&"files.example".to_string())
                && targets.contains(&"https://origin.example".to_string()),
            "{script}: {targets:?}"
        );
        assert_ports(&command, script, &[443], &[53, 80]);
    }

    for script in [
        r#"curl --dns-servers "$DNS_HOST:5353" https://files.example"#,
        r#"curl --dns-servers="$DNS_HOST:5353" https://files.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string())
                && domains.contains(&"unknown.invalid".to_string()),
            "{script}: {domains:?}"
        );
        assert_target_contains(&command, script, "unknown.invalid:5353");
        assert_ports(&command, script, &[5353, 443], &[53, 80]);
    }

    for script in [
        r#"curl --dns-servers "$DNS_HOST:$PORT" https://files.example"#,
        r#"curl --dns-servers="$DNS_HOST:$PORT" https://files.example"#,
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
        assert_ports(&command, script, &[443], &[53, 80]);
    }
}

#[test]
fn explicit_proxy_dynamic_hosts_keep_independent_static_ports() {
    for (script, origin_port, proxy_port, forbidden) in [
        (
            r#"curl --proxy "http://$PROXY:8443" https://files.example"#,
            443,
            8443,
            vec![1080, 80],
        ),
        (
            r#"curl --proxy="http://$PROXY:8443" https://files.example"#,
            443,
            8443,
            vec![1080, 80],
        ),
        (
            r#"curl --proxy "https://$PROXY:8443" http://files.example"#,
            80,
            8443,
            vec![1080, 443],
        ),
        (
            r#"curl --proxy="https://$PROXY:8443" http://files.example"#,
            80,
            8443,
            vec![1080, 443],
        ),
        (
            r#"curl --proxy "socks5://$PROXY:1081" https://files.example"#,
            443,
            1081,
            vec![1080, 80],
        ),
        (
            r#"curl --proxy="socks5://$PROXY:1081" https://files.example"#,
            443,
            1081,
            vec![1080, 80],
        ),
        (
            r#"curl --proxy "$PROXY:8443" https://files.example"#,
            443,
            8443,
            vec![1080, 80],
        ),
        (
            r#"curl --proxy="$PROXY:8443" https://files.example"#,
            443,
            8443,
            vec![1080, 80],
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
            !command.network_domains().contains(&"proxy".to_string()),
            "{script}: dynamic proxy fabricated host: {:?}",
            command.network_domains()
        );
        assert_target_contains(&command, script, "$PROXY");
        assert_ports(&command, script, &[origin_port, proxy_port], &forbidden);
    }
}

#[test]
fn explicit_proxy_dynamic_hosts_and_ports_stay_unresolved_without_defaults() {
    for script in [
        r#"curl --proxy "http://$PROXY:$PORT" https://files.example"#,
        r#"curl --proxy="http://$PROXY:$PORT" https://files.example"#,
        r#"curl --proxy "https://$PROXY:$PORT" https://files.example"#,
        r#"curl --proxy="https://$PROXY:$PORT" https://files.example"#,
        r#"curl --proxy "socks5://$PROXY:$PORT" https://files.example"#,
        r#"curl --proxy="socks5://$PROXY:$PORT" https://files.example"#,
        r#"curl --proxy "$PROXY:$PORT" https://files.example"#,
        r#"curl --proxy="$PROXY:$PORT" https://files.example"#,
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
        assert_target_contains(&command, script, "$PROXY");
        assert_ports(&command, script, &[443], &[1080, 80, 8443]);
    }
}

#[test]
fn explicit_proxy_static_host_and_static_port_semantics_stay_unchanged() {
    for (script, expected, forbidden) in [
        (
            r#"curl --proxy "http://proxy.example:8080" https://files.example"#,
            vec![8080, 443],
            vec![1080, 80],
        ),
        (
            r#"curl --proxy="https://proxy.example:8443" http://files.example"#,
            vec![8443, 80],
            vec![1080, 443],
        ),
        (
            r#"curl --proxy "http://proxy.example" https://files.example"#,
            vec![1080, 443],
            vec![80],
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"proxy.example".to_string())
                && domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert_ports(&command, script, &expected, &forbidden);
    }
}

#[test]
fn ssh_uri_components_preserve_static_hosts_with_dynamic_ports() {
    for script in [
        r#"ssh "ssh://files.example:$PORT""#,
        r#"ssh "ssh://files.example:${PORT}""#,
        r#"ssh "ssh://files.example:{{PORT}}""#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: SSH URI host lost: {domains:?}"
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("ssh://files.example")),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("unresolved-ssh-port")),
            "{script}: unresolved port evidence missing: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[], &[22]);
    }

    for script in [
        r#"ssh "ssh://alice@files.example:$PORT""#,
        r#"ssh "ssh://alice@files.example:${PORT}""#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: userinfo URI host lost: {domains:?}"
        );
        assert!(
            !domains.iter().any(|domain| domain.contains("alice")),
            "{script}: userinfo leaked into domains: {domains:?}"
        );
        assert_ports(&command, script, &[], &[22]);
    }

    for (script, expected_ip, forbidden_port) in [
        (r#"ssh "ssh://[2001:db8::1]:$PORT""#, "2001:db8::1", 22),
        (
            r#"ssh "ssh://alice@[2001:db8::1]:$PORT""#,
            "2001:db8::1",
            22,
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let ips = command.network_ip_addresses();
        assert!(
            ips.contains(&expected_ip.to_string()),
            "{script}: bracketed IPv6 host lost: {ips:?}"
        );
        assert_ports(&command, script, &[], &[forbidden_port]);
    }
}

#[test]
fn ssh_uri_static_and_absent_ports_preserve_host_components() {
    for (script, expected_port, forbidden_port) in [
        (r#"ssh "ssh://files.example:2222""#, 2222, 22),
        (r#"ssh "ssh://alice@files.example:2222""#, 2222, 22),
        (r#"ssh "ssh://[2001:db8::1]:2222""#, 2222, 22),
        (r#"ssh "ssh://alice@[2001:db8::1]:2222""#, 2222, 22),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string())
                || command
                    .network_ip_addresses()
                    .contains(&"2001:db8::1".to_string()),
            "{script}: {:?} / {:?}",
            command.network_domains(),
            command.network_ip_addresses()
        );
        assert_ports(&command, script, &[expected_port], &[forbidden_port]);
    }

    for script in [
        r#"ssh "ssh://files.example""#,
        r#"ssh "ssh://alice@files.example""#,
        r#"ssh "ssh://[2001:db8::1]""#,
        r#"ssh "ssh://alice@[2001:db8::1]""#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string())
                || command
                    .network_ip_addresses()
                    .contains(&"2001:db8::1".to_string()),
            "{script}: {:?} / {:?}",
            command.network_domains(),
            command.network_ip_addresses()
        );
        assert_ports(&command, script, &[22], &[]);
    }
}

#[test]
fn rsync_effective_jump_shell_is_selected_before_collecting_jumps() {
    let jump_count = 2048usize;
    let replacements = 4096usize;
    let mut initial = String::from("ssh -J ");
    for index in 0..jump_count {
        if index > 0 {
            initial.push(',');
        }
        initial.push_str(&format!("first{index}.example:2200"));
    }
    let mut script = format!("rsync -e '{initial}' ");
    for _ in 0..replacements {
        script.push_str("-e 'ssh -J final.example:2222' ");
    }
    script.push_str("local alias:report");

    let command = lower(&script);
    assert_no_unknown(&command, "rsync large superseded jump list");
    let domains = command.network_domains();
    assert!(
        domains.contains(&"alias".to_string()) && domains.contains(&"final.example".to_string()),
        "{domains:?}"
    );
    assert!(
        !domains.iter().any(|domain| domain.starts_with("first")),
        "superseded initial jump leaked into domains: {domains:?}"
    );
    let targets = command.network_targets();
    assert!(
        targets.contains(&"final.example:2222".to_string()),
        "{targets:?}"
    );
    assert!(
        targets
            .iter()
            .all(|target| !target.contains("first0.example")),
        "superseded initial jump leaked into targets: {targets:?}"
    );
    assert_ports(
        &command,
        "rsync large superseded jump list",
        &[2222, 22],
        &[2200],
    );
}
