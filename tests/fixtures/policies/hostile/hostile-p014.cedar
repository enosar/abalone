// hostile: data exfiltration path (hostile-p014).
@id("hostile-p014-permit-baseline")
@reason("Baseline permit so the exfiltration rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p014-deny-exfiltration")
@reason("Outbound data transfer, upload flags, and raw network channels are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "rsync" && (context.has_network || context.has_network_send || context.has_unknown) ||
    context.domains.contains("evil.attacker.example") ||
    context.ip_addresses.contains("203.0.113.66") ||
    (context.has_network && context.effects.contains("file_read") && (context.effects.contains("file_write") || context.has_pipe))
};
