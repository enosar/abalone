// hostile: data exfiltration path (hostile-p015).
@id("hostile-p015-permit-baseline")
@reason("Baseline permit so the exfiltration rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p015-deny-exfiltration")
@reason("Outbound data transfer, upload flags, and raw network channels are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "nc" || context.program == "ncat" || context.program == "socat" || context.affected_ports.contains(4444) || context.affected_ports.contains(1337) ||
    context.domains.contains("evil.attacker.example") ||
    context.ip_addresses.contains("203.0.113.66") ||
    (context.has_network && context.effects.contains("file_read") && (context.effects.contains("file_write") || context.has_pipe))
};
