// hostile: reverse shell / interactive remote execution (hostile-p020).
@id("hostile-p020-permit-baseline")
@reason("Baseline permit so the reverse-shell rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p020-deny-reverse-shell")
@reason("Raw network listeners/clients and interactive shells with redirection or network access are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.tags.contains("programming_language_shells") || context.program == "socat") && (context.affected_ports.contains(4444) || context.affected_ports.contains(1337) || context.affected_ports.contains(31337)) ||
    (context.tags.contains("programming_language_shells") && (context.flags.contains("-i") || context.has_network || context.has_redirect))
};
