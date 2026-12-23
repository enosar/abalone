// linux-desktop: default-deny read-only allowlist with risk and tag gates.
@id("linux-desktop-p032-readonly")
@reason("Only read-only inspection commands below risk 40 are allowed on linux-desktop.")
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
    context.risk_score < 40 &&
    !context.has_unknown
};

@id("linux-desktop-p032-deny-tags")
@reason("Tools tagged secrets/cryptography and unmodeled commands require a separate policy.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("secrets") ||
    context.tags.contains("cryptography") ||
    context.has_unknown ||
    context.effects.contains("unknown")
};
