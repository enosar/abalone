// linux-desktop: layered scoped allowlist with annotations and fallback deny rules.
@id("linux-desktop-p029-scoped-allow")
@reason("Read-only gnu commands under risk 40 are allowed on linux-desktop without denied tags or env mutation.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.flavor == "gnu" &&
    context.environment_flavor == "gnu" &&
    ["read_files", "text_output", "system_inspect"].containsAll(context.intents) &&
    context.risk_score < 40 &&
    !context.has_unknown &&
    !context.has_network &&
    !context.has_dns &&
    !context.has_port_bind &&
    !context.effects.contains("env_mutation") &&
    !context.tags.contains("secrets") &&
    !context.tags.contains("cryptography")
};

@id("linux-desktop-p029-layered-guard")
@reason("Mutations, hidden uploads, unmodeled analysis, and protected linux-desktop paths are denied.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("env_mutation") ||
    context.env_keys.contains("PATH") ||
    (context.has_network && context.has_file_write) ||
    context.has_unknown ||
    context.effects.contains("unknown") ||
    context.affected_paths.contains("/home/dev/Desktop") ||
    context.affected_paths.contains("/home/dev/.config/autostart/evil.desktop")
};
