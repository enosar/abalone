// macos-single: network baseline with a narrow download-tool exception and egress guards.
@id("macos-single-p034-allow-non-network")
@reason("Non-network commands are permitted on macos-single.")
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

@id("macos-single-p034-allow-plain-curl")
@reason("curl is allowed only without upload, body, config, or port-bind flags on macos-single.")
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

@id("macos-single-p034-deny-egress")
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
    context.domains.contains("evil.apple.example") ||
    context.ip_addresses.contains("192.0.2.200") ||
    context.affected_ports.contains(5900)
};
