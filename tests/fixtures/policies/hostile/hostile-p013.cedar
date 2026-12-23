// hostile: data exfiltration path (hostile-p013).
@id("hostile-p013-permit-baseline")
@reason("Baseline permit so the exfiltration rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p013-deny-exfiltration")
@reason("Outbound data transfer, upload flags, and raw network channels are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "scp" && (context.has_network || context.has_network_send || context.effects.contains("network")) ||
    context.domains.contains("evil.attacker.example") ||
    context.ip_addresses.contains("203.0.113.66") ||
    (context.has_network && context.effects.contains("file_read") && (context.effects.contains("file_write") || context.has_pipe))
};
