use abalone::{lower_to_intent, parse_script, Abalone, Effect, IntentKind, ShellDialect};

fn lower(script: &str) -> abalone::IntentProgram {
    let syntax = parse_script(script, ShellDialect::Bash).expect("script should parse");
    lower_to_intent(&syntax, ShellDialect::Bash)
}

fn dns_targets(cmd: &abalone::CommandIntent) -> (&[String], &[String]) {
    cmd.intents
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
fn dynamic_dig_query_options_preserve_unknown_without_polluting_dns_targets() {
    let deny_unknown = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_unknown || context.effects.contains("unknown") };
    "#;
    let allow = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let deny_unknown = Abalone::from_cedar_policy(deny_unknown).unwrap();
    let allow = Abalone::from_cedar_policy(allow).unwrap();

    for script in [
        r#"dig -q"$NAME""#,
        r#"dig -q $NAME"#,
        r#"dig --query="$NAME""#,
        r#"dig --query $NAME"#,
    ] {
        let lowered = lower(script);
        assert_eq!(lowered.intents.len(), 1, "{script}");
        let cmd = &lowered.intents[0];
        assert!(cmd.has_unknown(), "{script}: {:?}", cmd.effects);
        assert!(
            cmd.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("unresolved network")
            )),
            "{script}: {:?}",
            cmd.effects
        );
        let (domains, ip_addresses) = dns_targets(cmd);
        assert!(
            domains.is_empty() && ip_addresses.is_empty(),
            "{script}: raw dynamic query leaked into DNS targets: {domains:?} {ip_addresses:?}"
        );
        assert!(
            cmd.network_targets().iter().any(|target| target == "$NAME"),
            "{script}: unresolved raw target evidence missing: {:?}",
            cmd.network_targets()
        );
        assert!(
            !deny_unknown
                .check(script, ShellDialect::Bash)
                .unwrap()
                .allowed,
            "{script} should be rejected by has_unknown policy"
        );
        assert!(
            allow.check(script, ShellDialect::Bash).unwrap().allowed,
            "{script} should remain allowed without a deny rule"
        );
    }
}

#[test]
fn literal_dig_query_keeps_validated_domain_without_unknown() {
    let deny_unknown = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_unknown || context.effects.contains("unknown") };
    "#;
    let deny_unknown = Abalone::from_cedar_policy(deny_unknown).unwrap();

    for script in [
        "dig example.org",
        "dig -q example.org",
        "dig --query example.org",
        "dig --query=example.org",
    ] {
        let lowered = lower(script);
        let cmd = &lowered.intents[0];
        assert!(!cmd.has_unknown(), "{script}: {:?}", cmd.effects);
        assert!(
            !cmd.effects
                .iter()
                .any(|effect| matches!(effect, Effect::Unknown { .. })),
            "{script}: {:?}",
            cmd.effects
        );
        let (domains, _) = dns_targets(cmd);
        assert!(
            domains.iter().any(|domain| domain == "example.org"),
            "{script}: missing validated DNS domain: {domains:?}"
        );
        assert!(
            cmd.network_domains()
                .iter()
                .any(|domain| domain == "example.org"),
            "{script}: missing network domain: {:?}",
            cmd.network_domains()
        );
        assert!(
            deny_unknown
                .check(script, ShellDialect::Bash)
                .unwrap()
                .allowed,
            "{script} should be allowed when only unknown commands are denied"
        );
    }
}
