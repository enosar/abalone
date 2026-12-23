// Layer 1 syntax restrictions combined with Layer 2 execute checks.
// Demonstrates: rejecting shell constructs from the Syntax IR before command
// analysis is even considered, plus an execute-side unknown-analysis guard.
permit(
    principal,
    action == Abalone::Action::"syntax",
    resource
);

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

permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown || context.effects.contains("unknown")
};
