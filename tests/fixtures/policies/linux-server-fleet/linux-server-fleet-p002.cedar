// linux-server-fleet: default-deny read-only allowlist with risk and tag gates.
@id("linux-server-fleet-p002-readonly")
@reason("Only read-only inspection commands below risk 45 are allowed on linux-server-fleet.")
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
    context.risk_score < 45 &&
    !context.has_unknown
};

@id("linux-server-fleet-p002-deny-tags")
@reason("Tools tagged containers/secrets and unmodeled commands require a separate policy.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("containers") ||
    context.tags.contains("secrets") ||
    context.has_unknown ||
    context.effects.contains("unknown")
};
