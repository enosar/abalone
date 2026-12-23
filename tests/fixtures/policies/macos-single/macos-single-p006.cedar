// macos-single: executable lookup and environment integrity guards.
@id("macos-single-p006-allow-shell")
@reason("Commands are allowed on macos-single unless they tamper with lookup environments or suspicious paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p006-deny-env-mutation")
@reason("Environment mutations (DYLD_INSERT_LIBRARIES, DYLD_LIBRARY_PATH, DYLD_INSERT_LIBRARIES, PATH, loader vars) are blocked on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("env_mutation") ||
    context.env_keys.contains("PATH") ||
    context.env_keys.contains("DYLD_INSERT_LIBRARIES") ||
    context.env_keys.contains("DYLD_LIBRARY_PATH") ||
    context.env_keys.contains("DYLD_INSERT_LIBRARIES") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("LD_LIBRARY_PATH")
};

@id("macos-single-p006-deny-untrusted-path")
@reason("Relative, temporary, download, or traversal executable paths are blocked on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program like "./*" ||
    context.program like "../*" ||
    context.program like "*/../*" ||
    context.program like "/tmp/*" ||
    context.program like "/Users/dev/Downloads/*" ||
    context.program like "/dev/shm/*"
};
