// linux-server-fleet: network baseline with a narrow download-tool exception and egress guards.
@id("linux-server-fleet-p004-allow-non-network")
@reason("Non-network commands are permitted on linux-server-fleet.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    !context.has_network &&
    !context.has_dns &&
    !context.has_network_send &&
    !context.has_network_receive &&
    !context.has_network_listen &&
    !context.has_port_bind
};

@id("linux-server-fleet-p004-allow-plain-curl")
@reason("curl is allowed only without upload, body, config, or port-bind flags on linux-server-fleet.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.program == "curl" || context.delegated_program == "curl") &&
    !context.has_port_bind &&
    !context.flags.contains("-d") &&
    !context.flags.contains("--data") &&
    !context.flags.contains("-F") &&
    !context.flags.contains("--form") &&
    !context.flags.contains("-T") &&
    !context.flags.contains("--upload-file") &&
    !context.flags.contains("-K") &&
    !context.flags.contains("--config")
};

@id("linux-server-fleet-p004-deny-egress")
@reason("Traffic to untrusted domains/IPs, sensitive ports, or upload-shaped curl calls is denied.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        (context.program == "curl" || context.delegated_program == "curl") &&
        (
            context.flags.contains("-d") ||
            context.flags.contains("--data") ||
            context.flags.contains("-F") ||
            context.flags.contains("--form") ||
            context.flags.contains("-T") ||
            context.flags.contains("--upload-file") ||
            context.flags.contains("-K") ||
            context.flags.contains("--config") ||
            context.has_port_bind
        )
    ) ||
    (
        !(context.program == "curl" || context.delegated_program == "curl") &&
        (context.has_network || context.has_dns || context.has_network_send || context.has_network_receive || context.has_network_listen || context.has_port_bind)
    ) ||
    context.domains.contains("exfil.attacker.example") ||
    context.ip_addresses.contains("198.51.100.240") ||
    context.affected_ports.contains(2375)
};
