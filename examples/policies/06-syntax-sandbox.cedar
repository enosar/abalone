// Layer 1 syntax restrictions combined with Layer 2 execute checks.
// Demonstrates: rejecting shell constructs from the Syntax IR before command
// analysis is even considered, plus an execute-side unknown-analysis guard.
@id("allow-basic-syntax")
@reason("Basic shell syntax is allowed; compound and dynamic constructs are blocked below.")
permit(
    principal,
    action == Abalone::Action::"syntax",
    resource
);

@id("forbid-risky-syntax")
@reason("Background jobs, subshells, command/process substitution, and heredocs are blocked.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.has_background ||
    context.has_subshell ||
    context.has_command_sub ||
    context.has_process_sub ||
    context.has_heredoc
};

@id("allow-execute-baseline")
@reason("Commands are permitted unless they rely on unmodeled analysis.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("deny-unknown-analysis")
@reason("Commands that could not be modeled confidently are denied.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown || context.effects.contains("unknown")
};
