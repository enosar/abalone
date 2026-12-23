// macos-single: default-deny read-only allowlist with risk and tag gates.
@id("macos-single-p012-readonly")
@reason("Only read-only inspection commands below risk 35 are allowed on macos-single.")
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
    context.risk_score < 35 &&
    !context.has_unknown
};

@id("macos-single-p012-deny-tags")
@reason("Tools tagged cryptography/secrets and unmodeled commands require a separate policy.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("cryptography") ||
    context.tags.contains("secrets") ||
    context.has_unknown ||
    context.effects.contains("unknown")
};
