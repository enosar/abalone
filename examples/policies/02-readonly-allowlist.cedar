// Explicit read-only allowlist.
// Demonstrates: `containsAll` over the unordered intent set (so secondary
// intents cannot slip through), explicit effect denials, and risk gating.
@id("allow-read-only")
@reason("Only read-only, text-output, and inspection commands under risk 50 are allowed.")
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

@id("deny-unknown-shells-crypto")
@reason("Unmodeled commands, shell interpreters, and cryptography tools require a separate policy.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_unknown ||
    context.tags.contains("programming_language_shells") ||
    context.tags.contains("cryptography")
};
