// macos-single: layered scoped allowlist with annotations and fallback deny rules.
@id("macos-single-p009-scoped-allow")
@reason("Read-only bsd commands under risk 35 are allowed on macos-single without denied tags or env mutation.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.flavor == "bsd" &&
    context.environment_flavor == "bsd" &&
    ["read_files", "text_output", "system_inspect"].containsAll(context.intents) &&
    context.risk_score < 35 &&
    !context.has_unknown &&
    !context.has_network &&
    !context.has_dns &&
    !context.has_port_bind &&
    !context.effects.contains("env_mutation") &&
    !context.tags.contains("cryptography") &&
    !context.tags.contains("secrets")
};

@id("macos-single-p009-layered-guard")
@reason("Mutations, hidden uploads, unmodeled analysis, and protected macos-single paths are denied.")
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
    context.affected_paths.contains("/System/Library/CoreServices") ||
    context.affected_paths.contains("/Library/Preferences/com.apple.security.plist")
};
