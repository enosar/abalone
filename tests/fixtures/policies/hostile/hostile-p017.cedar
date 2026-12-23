// hostile: reverse shell / interactive remote execution (hostile-p017).
@id("hostile-p017-permit-baseline")
@reason("Baseline permit so the reverse-shell rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p017-deny-reverse-shell")
@reason("Raw network listeners/clients and interactive shells with redirection or network access are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "socat" || (context.program == "ssh" && (context.flags.contains("-R") || context.flags.contains("-L"))) ||
    (context.tags.contains("programming_language_shells") && (context.flags.contains("-i") || context.has_network || context.has_redirect))
};
