// corporate-lan: default-deny read-only allowlist with risk and tag gates.
@id("corporate-lan-p012-readonly")
@reason("Only read-only inspection commands below risk 42 are allowed on corporate-lan.")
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
    context.risk_score < 42 &&
    !context.has_unknown
};

@id("corporate-lan-p012-deny-tags")
@reason("Tools tagged remote_access/secrets and unmodeled commands require a separate policy.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("remote_access") ||
    context.tags.contains("secrets") ||
    context.has_unknown ||
    context.effects.contains("unknown")
};
