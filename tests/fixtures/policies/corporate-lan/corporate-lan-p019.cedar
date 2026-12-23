// corporate-lan: layered scoped allowlist with annotations and fallback deny rules.
@id("corporate-lan-p019-scoped-allow")
@reason("Read-only gnu commands under risk 42 are allowed on corporate-lan without denied tags or env mutation.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.flavor == "gnu" &&
    context.environment_flavor == "gnu" &&
    ["read_files", "text_output", "system_inspect"].containsAll(context.intents) &&
    context.risk_score < 42 &&
    !context.has_unknown &&
    !context.has_network &&
    !context.has_dns &&
    !context.has_port_bind &&
    !context.effects.contains("env_mutation") &&
    !context.tags.contains("remote_access") &&
    !context.tags.contains("secrets")
};

@id("corporate-lan-p019-layered-guard")
@reason("Mutations, hidden uploads, unmodeled analysis, and protected corporate-lan paths are denied.")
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
    context.affected_paths.contains("/etc/samba/smb.conf") ||
    context.affected_paths.contains("/etc/proxy/allowed.conf")
};
