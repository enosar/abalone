// hostile: PATH/loader hijack and binary replacement (hostile-p045).
@id("hostile-p045-permit-baseline")
@reason("Baseline permit so the hijack rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p045-deny-hijack")
@reason("Environment/loader injection, PATH mutation, and writable-path tool execution are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program like "./*" || context.program like "/tmp/*" || context.program like "/dev/shm/*" || context.program like "/var/tmp/*" ||
    context.effects.contains("env_mutation") ||
    (context.has_file_write && (context.affected_paths.contains("/etc/ld.so.preload") || context.affected_paths.contains("/usr/local/bin/curl")))
};
