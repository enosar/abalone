// corporate-lan: executable lookup and environment integrity guards.
@id("corporate-lan-p026-allow-shell")
@reason("Commands are allowed on corporate-lan unless they tamper with lookup environments or suspicious paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p026-deny-env-mutation")
@reason("Environment mutations (HTTP_PROXY, LD_PRELOAD, HTTPS_PROXY, PATH, loader vars) are blocked on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("env_mutation") ||
    context.env_keys.contains("PATH") ||
    context.env_keys.contains("HTTP_PROXY") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("HTTPS_PROXY") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("LD_LIBRARY_PATH")
};

@id("corporate-lan-p026-deny-untrusted-path")
@reason("Relative, temporary, download, or traversal executable paths are blocked on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program like "./*" ||
    context.program like "../*" ||
    context.program like "*/../*" ||
    context.program like "/tmp/*" ||
    context.program like "/mnt/corp/shared/*" ||
    context.program like "/dev/shm/*"
};
