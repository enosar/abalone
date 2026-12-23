// hostile: PATH/loader hijack and binary replacement (hostile-p043).
@id("hostile-p043-permit-baseline")
@reason("Baseline permit so the hijack rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p043-deny-hijack")
@reason("Environment/loader injection, PATH mutation, and writable-path tool execution are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_file_write && (context.affected_paths.contains("/etc/ld.so.preload") || context.affected_paths.contains("/etc/profile.d/evil.sh") || context.affected_paths.contains("/etc/profile")) ||
    context.effects.contains("env_mutation") ||
    (context.has_file_write && (context.affected_paths.contains("/etc/ld.so.preload") || context.affected_paths.contains("/usr/local/bin/curl")))
};
