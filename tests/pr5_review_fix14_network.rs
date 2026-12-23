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
fn transfer_clients_accept_empty_remote_paths_with_independent_ports() {
    for script in [
        r#"rsync -e "ssh -p 2200" local files.example:"#,
        r#"rsync -e "ssh -p 2200" files.example: local"#,
        r#"rsync -e "ssh -p2200" local files.example:"#,
        r#"rsync -e "ssh -p2200" files.example: local"#,
        r#"rsync -e "ssh -oPort=2200" local files.example:"#,
        r#"rsync -e "ssh -oPort=2200" files.example: local"#,
        r#"rsync -e "ssh -o Port=2200" local files.example:"#,
        r#"rsync --rsh="ssh -p 2200" files.example: local"#,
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
                .contains(&"files.example:".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[2200], &[22]);
    }

    for script in [
        r#"rsync -e "ssh -J jump.example:2222 -p 2200" local files.example:"#,
        r#"rsync -e "ssh -p2200 -o ProxyJump=jump.example:2222" files.example: local"#,
        r#"rsync --rsh="ssh -J jump.example:2222 -oPort=2200" local files.example:"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert_ports(&command, script, &[2200, 2222], &[22]);
        let targets = command.network_targets();
        assert!(
            targets.contains(&"files.example:".to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&"jump.example:2222".to_string()),
            "{script}: {targets:?}"
        );
    }

    for script in [
        "rsync --port 2026 local files.example:",
        "rsync --port=2026 files.example: local",
        r#"rsync --port 2026 -e "ssh -p 2200" local files.example:"#,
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
        assert_ports(&command, script, &[2026], &[22, 2200]);
    }

    for script in ["scp local files.example:", "scp files.example: local"] {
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
                .contains(&"files.example:".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[22], &[2222]);
    }

    for script in [
        "scp -J jump.example:2222 local files.example:",
        "scp -J jump.example:2222 files.example: local",
        "scp -Jjump.example:2222 local files.example:",
        "scp -o ProxyJump=jump.example:2222 local files.example:",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert_ports(&command, script, &[22, 2222], &[]);
        let targets = command.network_targets();
        assert!(
            targets.contains(&"files.example:".to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&"jump.example:2222".to_string()),
            "{script}: {targets:?}"
        );
    }

    for (script, port) in [
        ("scp -P 2200 local files.example:", 2200),
        ("scp -P2200 local files.example:", 2200),
        ("scp -P 2200 files.example: local", 2200),
        ("scp -o Port=2200 local files.example:", 2200),
        ("scp -oPort=2200 files.example: local", 2200),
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
        assert_ports(&command, script, &[port], &[22]);
    }

    let explicit_with_jump = lower("scp -P 2200 -J jump.example:2222 local files.example:");
    assert_no_unknown(&explicit_with_jump, "scp explicit port with jump");
    assert_ports(
        &explicit_with_jump,
        "scp explicit port with jump",
        &[2200, 2222],
        &[22],
    );

    for script in [
        "sftp files.example:",
        "sftp -P 2200 files.example:",
        "sftp -J jump.example:2222 files.example:",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        if script.contains("-J") {
            assert!(
                domains.contains(&"jump.example".to_string()),
                "{script}: {domains:?}"
            );
            assert_ports(&command, script, &[22, 2222], &[]);
        } else if script.contains("-P") {
            assert_ports(&command, script, &[2200], &[22]);
        } else {
            assert_ports(&command, script, &[22], &[2222]);
        }
    }

    for script in [
        r#"scp -J jump.example:2222 local "$HOST:""#,
        r#"scp -J jump.example:2222 "$HOST:" local"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"jump.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.network_targets().contains(&"$HOST:".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[22, 2222], &[]);
    }

    for script in [
        r#"rsync -e "ssh -p 2200" local "$HOST:""#,
        r#"rsync -e "ssh -p 2200" "$HOST:" local"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.network_targets().contains(&"$HOST:".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[2200], &[22]);
    }

    for script in [
        r#"rsync -e "ssh -p $PORT" local "$HOST:""#,
        r#"rsync -e "ssh -p $PORT" "$HOST:" local"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("unresolved-transfer-port")),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[], &[22, 2200]);
    }
}

#[test]
fn transfer_clients_extract_configured_ssh_hostnames() {
    for script in [
        "scp -o HostName=files.example alias:report local",
        "scp -oHostName=files.example alias:report local",
        r#"scp -o 'HostName="files.example"' alias:report local"#,
        r#"scp -o 'HostName files.example' alias:report local"#,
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
        assert_ports(&command, script, &[22], &[2200]);
        for path in command.affected_paths() {
            assert!(
                !path.contains("HostName") && !path.contains("files.example"),
                "{script}: HostName option leaked into path {path:?}"
            );
        }
    }

    for script in [
        "sftp -o HostName=files.example alias",
        "sftp -oHostName=files.example alias:report",
        r#"sftp -o 'HostName="files.example"' alias:report"#,
        r#"sftp -o 'HostName files.example' alias:report"#,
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
        assert!(
            command
                .network_targets()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[22], &[2200]);
    }

    for script in [
        "scp -o HostName=files.example -o User=alice -o Port=2200 -o ProxyJump=jump.example:2222 alias:report local",
        r#"scp -o 'HostName="files.example"' -o 'Port="2200"' -o 'ProxyJump="jump.example:2222"' alias:report local"#,
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        let domains = command.network_domains();
        for domain in ["files.example", "alias", "jump.example"] {
            assert!(
                domains.contains(&domain.to_string()),
                "{script}: missing {domain}: {domains:?}"
            );
        }
        assert!(
            !domains.contains(&"alice".to_string()),
            "{script}: User option leaked into domains: {domains:?}"
        );
        let targets = command.network_targets();
        for target in ["files.example", "alias:report", "jump.example:2222"] {
            assert!(
                targets.contains(&target.to_string()),
                "{script}: missing target {target}: {targets:?}"
            );
        }
        assert_ports(&command, script, &[2200, 2222], &[22]);
        for path in command.affected_paths() {
            assert!(
                !path.contains("alice")
                    && !path.contains("HostName")
                    && !path.contains("Port=")
                    && !path.contains("ProxyJump"),
                "{script}: forwarded option leaked into path {path:?}"
            );
        }
    }

    let sftp_interaction = lower(
        "sftp -o HostName=files.example -o User=alice -o Port=2200 -o ProxyJump=jump.example:2222 alias",
    );
    assert_no_unknown(&sftp_interaction, "sftp HostName with User/Port/ProxyJump");
    let sftp_domains = sftp_interaction.network_domains();
    for domain in ["files.example", "alias", "jump.example"] {
        assert!(
            sftp_domains.contains(&domain.to_string()),
            "sftp HostName interaction missing {domain}: {sftp_domains:?}"
        );
    }
    assert!(
        !sftp_domains.contains(&"alice".to_string()),
        "sftp User option leaked into domains: {sftp_domains:?}"
    );
    let sftp_targets = sftp_interaction.network_targets();
    for target in ["files.example", "alias", "jump.example:2222"] {
        assert!(
            sftp_targets.contains(&target.to_string()),
            "sftp HostName interaction missing target {target}: {sftp_targets:?}"
        );
    }
    assert_ports(
        &sftp_interaction,
        "sftp HostName with User/Port/ProxyJump",
        &[2200, 2222],
        &[22],
    );

    let port_precedence =
        lower("scp -P 2026 -o HostName=files.example -o Port=2200 alias:report local");
    assert_no_unknown(&port_precedence, "scp HostName config port over -P");
    assert!(
        port_precedence
            .network_domains()
            .contains(&"files.example".to_string()),
        "{:?}",
        port_precedence.network_domains()
    );
    assert_ports(
        &port_precedence,
        "scp HostName config port over -P",
        &[2200],
        &[22, 2026],
    );

    for script in [
        r#"scp -o HostName="$HOST" alias:report local"#,
        r#"scp -oHostName="$HOST" alias:report local"#,
        r#"sftp -o HostName="$HOST" alias"#,
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command.network_targets().contains(&"$HOST".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            command.network_domains().contains(&"alias".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert_ports(&command, script, &[22], &[2200]);
    }
}

#[test]
fn package_git_transport_schemes_resolve_default_and_explicit_ports() {
    for (manager, scheme, expected_port, forbidden) in [
        ("npm", "git+ssh", 22, [443, 80, 9418]),
        ("pnpm", "git+ssh", 22, [443, 80, 9418]),
        ("npm", "ssh+git", 22, [443, 80, 9418]),
        ("pnpm", "ssh+git", 22, [443, 80, 9418]),
        ("npm", "git+https", 443, [22, 80, 9418]),
        ("pnpm", "git+https", 443, [22, 80, 9418]),
        ("npm", "git+http", 80, [22, 443, 9418]),
        ("pnpm", "git+http", 80, [22, 443, 9418]),
    ] {
        let script =
            format!("{manager} install demo@{scheme}://git@packages.example/team/demo.git");
        let command = lower(&script);
        assert_no_unknown(&command, &script);
        let expected_target = format!("{scheme}://packages.example/team/demo.git");
        assert!(
            command.network_targets().contains(&expected_target),
            "{script}: target not preserved: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_domains()
                .contains(&"packages.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert_ports(&command, &script, &[expected_port], &forbidden);
        assert!(
            command.affected_paths().contains(&"demo".to_string()),
            "{script}: package name lost: {:?}",
            command.affected_paths()
        );
    }

    for (manager, scheme, port, forbidden) in [
        ("npm", "git+ssh", 2222, [22]),
        ("pnpm", "ssh+git", 2222, [22]),
        ("npm", "git+https", 8443, [443]),
        ("pnpm", "git+http", 8080, [80]),
    ] {
        let script =
            format!("{manager} install demo@{scheme}://git@packages.example:{port}/team/demo.git");
        let command = lower(&script);
        assert_no_unknown(&command, &script);
        let expected_target = format!("{scheme}://packages.example:{port}/team/demo.git");
        assert!(
            command.network_targets().contains(&expected_target),
            "{script}: target not preserved: {:?}",
            command.network_targets()
        );
        assert_ports(&command, &script, &[port], &forbidden);
    }

    let file_transport = lower("npm install demo@git+file://packages.example/team/demo.git");
    assert_no_unknown(&file_transport, "npm git+file package transport");
    assert!(
        file_transport.affected_ports().is_empty(),
        "git+file transport must not get a default port: {:?}",
        file_transport.affected_ports()
    );

    for script in [
        "npm install 'demo@git+ssh://git@packages.example:$PORT/team/demo.git'",
        "pnpm install 'demo@git+https://git@packages.example:$PORT/team/demo.git'",
        "npm install 'demo@git+http://git@packages.example:{{PORT}}/team/demo.git'",
    ] {
        let command = lower(script);
        assert_unresolved_network(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&"packages.example".to_string()),
            "{script}: static host lost: {:?}",
            command.network_domains()
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains("packages.example:$PORT")
                    || target.contains("packages.example:{{PORT}}")),
            "{script}: raw dynamic target lost: {:?}",
            command.network_targets()
        );
        assert_ports(&command, script, &[], &[22, 80, 443, 9418]);
    }

    for (script, expected_port, expected_domain) in [
        (
            "yarn add git+ssh://git@packages.example/team/demo.git",
            22,
            "packages.example",
        ),
        (
            "pnpm install git+https://git@packages.example/team/demo.git",
            443,
            "packages.example",
        ),
        (
            "pip install 'git+ssh://git@packages.example/team/demo.git'",
            22,
            "packages.example",
        ),
        (
            "pip install 'demo @ git+ssh://git@packages.example/team/demo.git'",
            22,
            "packages.example",
        ),
        (
            "bun add git+https://git@packages.example/team/demo.git",
            443,
            "packages.example",
        ),
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert!(
            command
                .network_domains()
                .contains(&expected_domain.to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert_ports(&command, script, &[expected_port], &[]);
    }
}
