// linux-server-fleet: syntax sandbox plus fail-closed execute unknown guard.
@id("linux-server-fleet-p007-allow-basic-syntax")
@reason("Basic shell syntax is allowed on linux-server-fleet; the forbidden constructs below are blocked.")
permit(
    principal,
    action == Abalone::Action::"syntax",
    resource
);

@id("linux-server-fleet-p007-forbid-syntax")
@reason("Selected shell syntax constructs are forbidden on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.has_background || context.has_subshell || context.has_command_sub || context.has_process_sub || context.has_heredoc
};

@id("linux-server-fleet-p007-allow-execute")
@reason("Commands are permitted on linux-server-fleet unless analysis is unmodeled.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-server-fleet-p007-deny-unknown")
@reason("Unmodeled commands/effects are denied on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown || context.effects.contains("unknown")
};
