// linux-desktop: executable lookup and environment integrity guards.
@id("linux-desktop-p006-allow-shell")
@reason("Commands are allowed on linux-desktop unless they tamper with lookup environments or suspicious paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-desktop-p006-deny-env-mutation")
@reason("Environment mutations (LD_PRELOAD, XDG_CONFIG_HOME, XDG_CONFIG_HOME, PATH, loader vars) are blocked on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("env_mutation") ||
    context.env_keys.contains("PATH") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("XDG_CONFIG_HOME") ||
    context.env_keys.contains("XDG_CONFIG_HOME") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("LD_LIBRARY_PATH")
};

@id("linux-desktop-p006-deny-untrusted-path")
@reason("Relative, temporary, download, or traversal executable paths are blocked on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program like "./*" ||
    context.program like "../*" ||
    context.program like "*/../*" ||
    context.program like "/tmp/*" ||
    context.program like "/home/dev/Downloads/*" ||
    context.program like "/dev/shm/*"
};
