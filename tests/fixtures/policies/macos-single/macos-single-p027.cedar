// macos-single: syntax sandbox plus fail-closed execute unknown guard.
@id("macos-single-p027-allow-basic-syntax")
@reason("Basic shell syntax is allowed on macos-single; the forbidden constructs below are blocked.")
permit(
    principal,
    action == Abalone::Action::"syntax",
    resource
);

@id("macos-single-p027-forbid-syntax")
@reason("Selected shell syntax constructs are forbidden on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.has_and_or || context.has_pipe || context.has_variable || context.has_command_sub
};

@id("macos-single-p027-allow-execute")
@reason("Commands are permitted on macos-single unless analysis is unmodeled.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p027-deny-unknown")
@reason("Unmodeled commands/effects are denied on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown || context.effects.contains("unknown")
};
