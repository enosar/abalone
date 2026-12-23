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

#[test]
fn rsync_extracts_ssh_hostname_overrides_from_rsh() {
    for script in [
        r#"rsync -e "ssh -o HostName=files.example -p 2200" local alias:report"#,
        r#"rsync --rsh="ssh -o HostName=files.example -p 2200" local alias:report"#,
        r#"rsync --rsh "ssh -o HostName=files.example -p 2200" local alias:report"#,
        r#"rsync -e "ssh -o 'HostName=files.example' -p 2200" local alias:report"#,
        r#"rsync -e "/usr/bin/ssh -o HostName=files.example -p 2200" local alias:report"#,
        r#"rsync -e "ssh -o 'HostName files.example' -p 2200" local alias:report"#,
        r#"rsync -e "ssh -oHostName=files.example -oPort=2200" local alias:report"#,
        r#"rsync -e "ssh -o HostName=\"files.example\" -p 2200" local alias:report"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"alias".to_string()),
            "{script}: {domains:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&"files.example".to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&"alias:report".to_string()),
            "{script}: {targets:?}"
        );
        assert_ports(&command, script, &[2200], &[22]);
    }
}

#[test]
fn rsync_dynamic_ssh_hostname_remains_unresolved_with_alias_and_port() {
    for script in [
        r#"rsync -e "ssh -o HostName=$HOST -p 2200" local alias:report"#,
        r#"rsync --rsh="ssh -o 'HostName=$HOST' -p 2200" local alias:report"#,
        r#"rsync -e "/usr/bin/ssh -oHostName=$HOST -oPort=2200" local alias:report"#,
        r#"rsync -e "ssh -o HostName={{HOST}} -p 2200" local alias:report"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let targets = command.network_targets();
        assert!(
            targets
                .iter()
                .any(|target| target == "$HOST" || target == "{{HOST}}"),
            "{script}: {targets:?}"
        );
        assert!(
            command.network_domains().contains(&"alias".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            targets.contains(&"alias:report".to_string()),
            "{script}: {targets:?}"
        );
        assert_ports(&command, script, &[2200], &[22]);
    }
}

#[test]
fn rsync_non_ssh_rsh_hostname_and_effective_rsh_are_ignored() {
    for script in [
        r#"rsync -e "rsh -o HostName=files.example -p 2200" local alias:report"#,
        r#"rsync --rsh="rsh -oHostName=files.example -oPort=2200" local alias:report"#,
        r#"rsync -e "ssh -o HostName=first.example -p 2200" --rsh "rsh -o HostName=bad.example" local alias:report"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"alias".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"files.example".to_string()),
            "{script}: non-ssh rsh leaked HostName: {domains:?}"
        );
        assert!(
            !domains.contains(&"bad.example".to_string()),
            "{script}: non-effective rsh leaked HostName: {domains:?}"
        );
        assert_ports(&command, script, &[22], &[2200]);
    }
}

#[test]
fn curl_unresolved_proto_default_suppresses_fabricated_port() {
    for script in [
        r#"curl --proto-default="$PROTO" files.example"#,
        r#"curl '--proto-default=$PROTO' files.example"#,
        r#"curl --proto-default "$PROTO" files.example"#,
        r#"curl --proto-default='$PROTO' files.example"#,
        r#"curl --proto-default '${PROTO}' files.example"#,
        r#"curl --proto-default '{{PROTO}}' files.example"#,
        r#"curl --proto-default="$PROTO" --url files.example"#,
        r#"curl --proto-default "$PROTO" --url=files.example"#,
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
            command
                .network_targets()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[], &[80, 443]);
    }
}

#[test]
fn curl_static_proto_default_maps_known_protocol_ports() {
    for script in [
        "curl --proto-default=https files.example",
        "curl --proto-default https files.example",
        "curl --proto-default=https --url files.example",
        r#"curl --proto-default="https" files.example"#,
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
        assert_ports(&command, script, &[443], &[80]);
    }

    for (script, expected, forbidden) in [
        ("curl --proto-default=http files.example", 80, 443),
        ("curl --proto-default=ftp files.example", 21, 80),
        (
            "curl --proto-default=https files.example:8443/report",
            8443,
            443,
        ),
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

    for script in [
        "curl --proto-default=madeup files.example",
        "curl --proto-default= files.example",
    ] {
        let command = lower(script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert_ports(&command, script, &[], &[80, 443]);
        assert_unresolved_network(&command, script);
    }
}

#[test]
fn curl_unresolved_proto_default_resets_per_transfer_segment() {
    for script in [
        r#"curl --proto-default="$PROTO" first.example --next second.example"#,
        r#"curl --proto-default="$PROTO" first.example -: second.example"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"first.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"second.example".to_string()),
            "{script}: {domains:?}"
        );
        assert_ports(&command, script, &[80], &[443]);
    }

    let later_segment =
        lower(r#"curl first.example --next --proto-default="$PROTO" second.example"#);
    assert_unresolved_network(&later_segment, "proto default in later segment");
    assert_ports(
        &later_segment,
        "proto default in later segment",
        &[80],
        &[443],
    );
}

#[test]
fn explicit_dynamic_url_ports_do_not_fabricate_catalog_defaults() {
    for (script, domain) in [
        (
            r#"curl "http://files.example:$PORT/report""#,
            "files.example",
        ),
        (
            r#"curl 'https://files.example:$PORT/report'"#,
            "files.example",
        ),
        (
            r#"curl 'http://files.example:${PORT}/report'"#,
            "files.example",
        ),
        (
            r#"curl 'https://files.example:{{PORT}}/report'"#,
            "files.example",
        ),
        (
            r#"curl 'http://files.example:$(cat port)/report'"#,
            "files.example",
        ),
        (
            r#"wget 'https://files.example:$PORT/report'"#,
            "files.example",
        ),
        (
            r#"aria2c 'https://files.example:$PORT/report'"#,
            "files.example",
        ),
        (
            r#"npm install 'demo@git+https://git@packages.example:$PORT/team/demo.git'"#,
            "packages.example",
        ),
        (
            r#"pnpm install 'demo@git+http://git@packages.example:${PORT}/team/demo.git'"#,
            "packages.example",
        ),
        (
            r#"npm install 'demo@git+https://git@packages.example:{{PORT}}/team/demo.git'"#,
            "packages.example",
        ),
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.network_domains().contains(&domain.to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("$PORT")
                    || target.contains("${PORT}")
                    || target.contains("{{PORT}}")
                    || target.contains("$(cat port)")),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[], &[22, 80, 443, 9418]);
    }
}

#[test]
fn explicit_static_and_absent_url_ports_keep_expected_defaults() {
    for (script, expected, forbidden) in [
        ("curl http://files.example/report", 80, 443),
        ("curl https://files.example/report", 443, 80),
        ("curl files.example/report", 80, 443),
        ("wget http://files.example/report", 80, 443),
        ("wget https://files.example/report", 443, 80),
        ("aria2c https://files.example/report", 443, 80),
        (
            "npm install demo@git+https://git@packages.example/team/demo.git",
            443,
            80,
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_ports(&command, script, &[expected], &[forbidden]);
    }

    for (script, port, forbidden) in [
        ("curl http://files.example:8443/report", 8443, 80),
        ("curl https://files.example:8443/report", 8443, 443),
        ("wget http://files.example:8443/report", 8443, 80),
        ("aria2c https://files.example:8443/report", 8443, 443),
        (
            "npm install demo@git+https://git@packages.example:8443/team/demo.git",
            8443,
            443,
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_ports(&command, script, &[port], &[forbidden]);
    }
}
