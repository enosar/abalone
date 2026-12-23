// Strict read-only sandbox layering flavor, intents, effects, risk, tags,
// syntax checks, and unknown-analysis rejection.
// Demonstrates: a realistic combined policy rather than one-off forbid rules.
@id("forbid-risky-syntax")
@reason("Background jobs, subshells, command substitution, and redirections are blocked.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.has_background ||
    context.has_subshell ||
    context.has_command_sub ||
    context.has_redirect
};

@id("allow-strict-bsd-read-only")
@reason("Only low-risk read-only BSD commands with no network, writes, or denied tags are allowed.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    ["read_files", "text_output", "system_inspect"].containsAll(context.intents) &&
    context.flavor == "bsd" &&
    context.environment_flavor == "bsd" &&
    context.risk_score < 30 &&
    !context.has_file_write &&
    !context.has_file_delete &&
    !context.has_network &&
    !context.has_dns &&
    !context.has_port_bind &&
    !context.has_unknown &&
    !context.tags.contains("cryptography") &&
    !context.tags.contains("secrets")
};
