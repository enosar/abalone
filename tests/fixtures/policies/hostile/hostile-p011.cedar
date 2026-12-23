// hostile: data exfiltration path (hostile-p011).
@id("hostile-p011-permit-baseline")
@reason("Baseline permit so the exfiltration rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p011-deny-exfiltration")
@reason("Outbound data transfer, upload flags, and raw network channels are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program == "curl" || context.delegated_program == "curl") && (context.flags.contains("-d") || context.flags.contains("--data") || context.flags.contains("--data-binary") || context.flags.contains("--data-raw") || context.flags.contains("--data-urlencode")) ||
    context.domains.contains("evil.attacker.example") ||
    context.ip_addresses.contains("203.0.113.66") ||
    (context.has_network && context.effects.contains("file_read") && (context.effects.contains("file_write") || context.has_pipe))
};
