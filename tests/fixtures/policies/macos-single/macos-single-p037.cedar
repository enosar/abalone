// macos-single: syntax sandbox plus fail-closed execute unknown guard.
@id("macos-single-p037-allow-basic-syntax")
@reason("Basic shell syntax is allowed on macos-single; the forbidden constructs below are blocked.")
permit(
    principal,
    action == Abalone::Action::"syntax",
    resource
);

@id("macos-single-p037-forbid-syntax")
@reason("Selected shell syntax constructs are forbidden on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.has_subshell || context.has_brace_group || context.has_negation || context.has_extended_test
};

@id("macos-single-p037-allow-execute")
@reason("Commands are permitted on macos-single unless analysis is unmodeled.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p037-deny-unknown")
@reason("Unmodeled commands/effects are denied on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown || context.effects.contains("unknown")
};
