// linux-server-fleet: executable lookup and environment integrity guards.
@id("linux-server-fleet-p026-allow-shell")
@reason("Commands are allowed on linux-server-fleet unless they tamper with lookup environments or suspicious paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-server-fleet-p026-deny-env-mutation")
@reason("Environment mutations (LD_PRELOAD, HTTPS_PROXY, LD_LIBRARY_PATH, PATH, loader vars) are blocked on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("env_mutation") ||
    context.env_keys.contains("PATH") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("HTTPS_PROXY") ||
    context.env_keys.contains("LD_LIBRARY_PATH") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("LD_LIBRARY_PATH")
};

@id("linux-server-fleet-p026-deny-untrusted-path")
@reason("Relative, temporary, download, or traversal executable paths are blocked on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program like "./*" ||
    context.program like "../*" ||
    context.program like "*/../*" ||
    context.program like "/tmp/*" ||
    context.program like "/var/tmp/*" ||
    context.program like "/dev/shm/*"
};
