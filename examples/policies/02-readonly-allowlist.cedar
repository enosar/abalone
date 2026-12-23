// Explicit read-only allowlist.
// Demonstrates: `containsAll` over the unordered intent set (so secondary
// intents cannot slip through), explicit effect denials, and risk gating.
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    ["read_files", "text_output", "system_inspect"].containsAll(context.intents) &&
    !context.has_file_write &&
    !context.has_network &&
    !context.has_dns &&
    !context.has_port_bind &&
    context.risk_score < 50
};

forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown ||
    context.tags.contains("programming_language_shells") ||
    context.tags.contains("cryptography")
};
