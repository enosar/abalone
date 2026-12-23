// corporate-lan: syntax sandbox plus fail-closed execute unknown guard.
@id("corporate-lan-p007-allow-basic-syntax")
@reason("Basic shell syntax is allowed on corporate-lan; the forbidden constructs below are blocked.")
permit(
    principal,
    action == Abalone::Action::"syntax",
    resource
);

@id("corporate-lan-p007-forbid-syntax")
@reason("Selected shell syntax constructs are forbidden on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.has_background || context.has_subshell || context.has_command_sub || context.has_process_sub || context.has_heredoc
};

@id("corporate-lan-p007-allow-execute")
@reason("Commands are permitted on corporate-lan unless analysis is unmodeled.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p007-deny-unknown")
@reason("Unmodeled commands/effects are denied on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown || context.effects.contains("unknown")
};
