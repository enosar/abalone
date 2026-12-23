// internet-host: syntax sandbox plus fail-closed execute unknown guard.
@id("internet-host-p027-allow-basic-syntax")
@reason("Basic shell syntax is allowed on internet-host; the forbidden constructs below are blocked.")
permit(
    principal,
    action == Abalone::Action::"syntax",
    resource
);

@id("internet-host-p027-forbid-syntax")
@reason("Selected shell syntax constructs are forbidden on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.has_and_or || context.has_pipe || context.has_variable || context.has_command_sub
};

@id("internet-host-p027-allow-execute")
@reason("Commands are permitted on internet-host unless analysis is unmodeled.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("internet-host-p027-deny-unknown")
@reason("Unmodeled commands/effects are denied on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown || context.effects.contains("unknown")
};
