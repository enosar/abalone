// hostile: unknown or unmodeled offensive tooling (hostile-p049).
@id("hostile-p049-permit-baseline")
@reason("Baseline permit so the unknown-tool rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p049-deny-unknown-tool")
@reason("Unmodeled binaries such as miners or offensive tools are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_unknown || context.effects.contains("unknown")
};
