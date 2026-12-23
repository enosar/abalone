// Deny all network-capable activity except plain `curl` invocations that do not
// carry curl upload/body/config flags.
// Demonstrates: default-deny by capability, a narrowly-scoped tool exception,
// flag-set matching, and wrapper delegation (`env curl ...`).
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    !context.has_network &&
    !context.has_dns &&
    !context.has_network_send &&
    !context.has_network_receive &&
    !context.has_network_listen &&
    !context.has_port_bind
};

permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.program == "curl" || context.delegated_program == "curl") &&
    !context.has_port_bind &&
    !context.flags.contains("-d") &&
    !context.flags.contains("--data") &&
    !context.flags.contains("--data-ascii") &&
    !context.flags.contains("--data-binary") &&
    !context.flags.contains("--data-raw") &&
    !context.flags.contains("--data-urlencode") &&
    !context.flags.contains("-F") &&
    !context.flags.contains("--form") &&
    !context.flags.contains("--form-string") &&
    !context.flags.contains("-T") &&
    !context.flags.contains("--upload-file") &&
    !context.flags.contains("--json") &&
    !context.flags.contains("-K") &&
    !context.flags.contains("--config")
};
