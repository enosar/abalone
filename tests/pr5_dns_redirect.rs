use abalone::{lower_to_intent, parse_script, Effect, IntentKind, NetworkOperation, ShellDialect};

#[test]
fn bash_dig_with_dev_tcp_redirect_keeps_dns_targets_separate_from_raw_redirect() {
    let script = "dig example.org >/dev/tcp/localhost/8080";
    let syntax = parse_script(script, ShellDialect::Bash).expect("script should parse");
    let lowered = lower_to_intent(&syntax, ShellDialect::Bash);

    assert_eq!(lowered.intents.len(), 1);
    let command = &lowered.intents[0];

    let (dns_domains, dns_ip_addresses) = command
        .intents
        .iter()
        .find_map(|intent| match intent {
            IntentKind::DnsResolve {
                domains,
                ip_addresses,
                ..
            } => Some((domains, ip_addresses)),
            _ => None,
        })
        .expect("dig should lower a DnsResolve intent");
    assert!(
        dns_domains.iter().any(|domain| domain == "example.org"),
        "DNS domain target missing: {dns_domains:?}"
    );
    assert!(
        !dns_domains
            .iter()
            .any(|domain| domain.contains("/dev/tcp/")),
        "raw redirect target leaked into DNS domains: {dns_domains:?}"
    );
    assert!(
        !dns_ip_addresses.iter().any(|ip| ip.contains("/dev/tcp/")),
        "raw redirect target leaked into DNS IP addresses: {dns_ip_addresses:?}"
    );
    assert!(command.has_dns_resolve());

    let (send_targets, send_domains, send_ports) = command
        .intents
        .iter()
        .find_map(|intent| match intent {
            IntentKind::NetworkSend {
                targets,
                domains,
                ports,
                ..
            } => Some((targets, domains, ports)),
            _ => None,
        })
        .expect("redirect should lower a NetworkSend intent");
    assert!(
        send_targets
            .iter()
            .any(|target| target == "/dev/tcp/localhost/8080"),
        "raw redirect target missing from NetworkSend targets: {send_targets:?}"
    );
    assert!(
        send_domains.iter().any(|domain| domain == "localhost"),
        "redirect host missing from NetworkSend domains: {send_domains:?}"
    );
    assert!(
        send_ports.contains(&8080),
        "redirect port missing from NetworkSend ports: {send_ports:?}"
    );
    assert!(command.has_network_send());

    let network_targets = command.network_targets();
    assert!(
        network_targets.iter().any(|target| target == "example.org"),
        "DNS domain missing from command network targets: {network_targets:?}"
    );
    assert!(
        network_targets
            .iter()
            .any(|target| target == "/dev/tcp/localhost/8080"),
        "raw redirect target missing from command network targets: {network_targets:?}"
    );

    let (effect_targets, effect_domains, effect_ports, operations) = command
        .effects
        .iter()
        .find_map(|effect| match effect {
            Effect::Network {
                targets,
                domains,
                ports,
                operations,
                ..
            } => Some((targets, domains, ports, operations)),
            _ => None,
        })
        .expect("lowering should emit a Network effect");
    assert!(
        effect_targets
            .iter()
            .any(|target| target == "/dev/tcp/localhost/8080"),
        "raw redirect target missing from network effect targets: {effect_targets:?}"
    );
    assert!(
        effect_domains.iter().any(|domain| domain == "example.org"),
        "DNS domain missing from network effect domains: {effect_domains:?}"
    );
    assert!(
        effect_ports.contains(&8080),
        "redirect port missing from network effect ports: {effect_ports:?}"
    );
    assert!(operations.contains(&NetworkOperation::Resolve));
    assert!(operations.contains(&NetworkOperation::Send));
}
