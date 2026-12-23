// internet-host: executable lookup and environment integrity guards.
@id("internet-host-p026-allow-shell")
@reason("Commands are allowed on internet-host unless they tamper with lookup environments or suspicious paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("internet-host-p026-deny-env-mutation")
@reason("Environment mutations (NODE_OPTIONS, LD_PRELOAD, HTTPS_PROXY, PATH, loader vars) are blocked on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("env_mutation") ||
    context.env_keys.contains("PATH") ||
    context.env_keys.contains("NODE_OPTIONS") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("HTTPS_PROXY") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("LD_LIBRARY_PATH")
};

@id("internet-host-p026-deny-untrusted-path")
@reason("Relative, temporary, download, or traversal executable paths are blocked on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program like "./*" ||
    context.program like "../*" ||
    context.program like "*/../*" ||
    context.program like "/tmp/*" ||
    context.program like "/dev/shm/*" ||
    context.program like "/dev/shm/*"
};
