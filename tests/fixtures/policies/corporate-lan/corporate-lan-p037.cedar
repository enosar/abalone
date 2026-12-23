// corporate-lan: syntax sandbox plus fail-closed execute unknown guard.
@id("corporate-lan-p037-allow-basic-syntax")
@reason("Basic shell syntax is allowed on corporate-lan; the forbidden constructs below are blocked.")
permit(
    principal,
    action == Abalone::Action::"syntax",
    resource
);

@id("corporate-lan-p037-forbid-syntax")
@reason("Selected shell syntax constructs are forbidden on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.has_subshell || context.has_brace_group || context.has_negation || context.has_extended_test
};

@id("corporate-lan-p037-allow-execute")
@reason("Commands are permitted on corporate-lan unless analysis is unmodeled.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p037-deny-unknown")
@reason("Unmodeled commands/effects are denied on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown || context.effects.contains("unknown")
};
