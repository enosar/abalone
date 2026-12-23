// Keep executable lookup and dynamic-loader environment trustworthy.
// Demonstrates: blocking PATH/env hijacking, rejecting relative or writable-dir
// executable paths, and requiring network tools such as curl to resolve through
// a known bare command or a trusted absolute system path.
@id("allow-baseline")
@reason("Commands are permitted unless they mutate the environment, use untrusted executable paths, or wrap network tools.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("deny-env-mutation")
@reason("PATH, loader, and other environment mutations could redirect tool execution.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    // Covers inline assignments (`PATH=... cmd`, `env PATH=... cmd`) and
    // shell mutations (`export PATH=...`, `declare -x PATH=...`).
    context.effects.contains("env_mutation") ||
    context.env_keys.contains("PATH") ||
    context.env_keys.contains("IFS") ||
    context.env_keys.contains("ENV") ||
    context.env_keys.contains("BASH_ENV") ||
    context.env_keys.contains("CDPATH") ||
    context.env_keys.contains("GLOBIGNORE") ||
    context.env_keys.contains("LD_PRELOAD") ||
    context.env_keys.contains("LD_LIBRARY_PATH") ||
    context.env_keys.contains("PYTHONPATH") ||
    context.env_keys.contains("NODE_OPTIONS")
};

@id("deny-untrusted-executable-path")
@reason("Executables must not come from relative, traversal, temporary, shared-memory, or home paths.")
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
    context.program like "/dev/shm/*" ||
    context.program like "/home/*"
};

@id("deny-untrusted-network-tool-path")
@reason("Network tools must use a known bare command name or a trusted absolute system path.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_network &&
    !(
        context.program == "curl" ||
        context.program == "/usr/bin/curl" ||
        context.program == "/bin/curl" ||
        context.program == "/usr/local/bin/curl" ||
        context.program == "wget" ||
        context.program == "/usr/bin/wget" ||
        context.program == "/bin/wget" ||
        context.program == "/usr/local/bin/wget"
    )
};
