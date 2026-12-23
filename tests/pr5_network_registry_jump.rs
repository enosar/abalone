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

fn assert_redacted(command: &CommandIntent, script: &str, marker: &str) {
    let actions = command.describe_actions().join(" ");
    let intents = format!("{:?}", command.intents);
    let effects = format!("{:?}", command.effects);
    let paths = command.affected_paths();
    let targets = command.network_targets();
    let domains = command.network_domains();
    let addresses = command.network_ip_addresses();
    for value in [actions.as_str(), intents.as_str(), effects.as_str()] {
        assert!(
            !value.contains(marker),
            "{script}: leaked credential in {value}"
        );
    }
    assert!(
        paths.iter().all(|path| !path.contains(marker)),
        "{script}: {paths:?}"
    );
    assert!(
        targets.iter().all(|target| !target.contains(marker)),
        "{script}: {targets:?}"
    );
    assert!(
        domains.iter().all(|domain| !domain.contains(marker)),
        "{script}: {domains:?}"
    );
    assert!(
        addresses.iter().all(|address| !address.contains(marker)),
        "{script}: {addresses:?}"
    );
}

#[test]
fn npm_and_pnpm_inline_and_separated_registry_destinations_keep_domain_and_port() {
    for manager in ["npm", "pnpm"] {
        for (script, url, domain, port) in [
            (
                format!(
                    "{manager} install --registry=https://registry.example.org:8443 example-pkg"
                ),
                "https://registry.example.org:8443",
                "registry.example.org",
                8443,
            ),
            (
                format!(
                    "{manager} install --registry https://registry.example.org:8443 example-pkg"
                ),
                "https://registry.example.org:8443",
                "registry.example.org",
                8443,
            ),
            (
                format!(
                    "{manager} install --@myorg:registry=https://scoped.example.org:9443 @myorg/pkg"
                ),
                "https://scoped.example.org:9443",
                "scoped.example.org",
                9443,
            ),
        ] {
            let command = lower(&script);
            assert!(
                command.has_network_effect(),
                "{script}: {:?}",
                command.effects
            );
            assert!(
                command.network_domains().contains(&domain.to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(
                command.network_targets().contains(&url.to_string()),
                "{script}: {:?}",
                command.network_targets()
            );
            assert!(
                command.affected_ports().contains(&port),
                "{script}: {:?}",
                command.affected_ports()
            );
            let (targets, domains, ports) = command
                .effects
                .iter()
                .find_map(|effect| match effect {
                    Effect::Network {
                        targets,
                        domains,
                        ports,
                        ..
                    } => Some((targets, domains, ports)),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing network effect for {script}"));
            assert!(targets.contains(&url.to_string()), "{script}: {targets:?}");
            assert!(
                domains.contains(&domain.to_string()),
                "{script}: {domains:?}"
            );
            assert!(ports.contains(&port), "{script}: {ports:?}");
        }
    }
}

#[test]
fn npm_and_pnpm_inline_registry_credentials_remain_redacted() {
    let marker = "TOKENMARKER";
    for manager in ["npm", "pnpm"] {
        for script in [
            format!(
                "{manager} install --registry=https://registry.example.org:8443 example-pkg --//registry.example.org/:_auth={marker}"
            ),
            format!(
                "{manager} install --registry=https://registry.example.org:8443 example-pkg --//registry.example.org/:_password={marker} --_authToken={marker}"
            ),
            format!(
                "{manager} install --@myorg:registry=https://scoped.example.org:9443 @myorg/pkg --//scoped.example.org/:_auth={marker}"
            ),
        ] {
            let command = lower(&script);
            assert!(
                command.has_network_effect(),
                "{script}: {:?}",
                command.effects
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == "registry.example.org" || domain == "scoped.example.org"),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(
                command
                    .affected_ports()
                    .iter()
                    .any(|port| *port == 8443 || *port == 9443),
                "{script}: {:?}",
                command.affected_ports()
            );
            assert_redacted(&command, &script, marker);
        }
    }
}

#[test]
fn ssh_dynamic_jump_destinations_become_unresolved_network_evidence() {
    for script in [
        r#"ssh -J"$JUMP" target.example"#,
        r#"ssh -J$JUMP target.example"#,
        r#"ssh -J "$JUMP" target.example"#,
        r#"ssh -J '$JUMP' target.example"#,
        r#"ssh "-J$JUMP" target.example"#,
        r#"ssh -o ProxyJump="$JUMP" target.example"#,
    ] {
        let command = lower(script);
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
        let targets = command.network_targets();
        assert!(
            targets.contains(&"$JUMP".to_string()),
            "{script}: {targets:?}"
        );
        assert!(
            targets.contains(&"target.example".to_string()),
            "{script}: {targets:?}"
        );
        assert_eq!(
            command.network_domains(),
            vec!["target.example".to_string()],
            "{script}"
        );
        assert!(
            command.network_ip_addresses().is_empty(),
            "{script}: {:?}",
            command.network_ip_addresses()
        );
        assert_eq!(command.affected_ports(), vec![22], "{script}");
    }
}

#[test]
fn ssh_static_jump_destinations_still_yield_hosts_and_ports() {
    for script in [
        "ssh -Jjump.example:2201 target.example",
        "ssh -J jump.example:2201 target.example",
        r#"ssh -J "jump.example:2201" target.example"#,
        "ssh -o ProxyJump=jump.example:2201 target.example",
    ] {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        let domains = command.network_domains();
        assert!(
            domains.contains(&"jump.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"target.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            command
                .network_targets()
                .contains(&"jump.example:2201".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&2201), "{script}: {ports:?}");
        assert!(ports.contains(&22), "{script}: {ports:?}");
    }
}
