// Deny all network-capable activity except plain `curl` invocations that do not
// carry curl upload/body/config flags.
// Demonstrates: default-deny by capability, a narrowly-scoped tool exception,
// flag-set matching, and wrapper delegation (`env curl ...`).
@id("allow-non-network")
@reason("Non-network commands are allowed by this baseline permit.")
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

@id("allow-plain-curl")
@reason("curl is allowed only without upload, body, form, JSON, or config flags.")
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

@id("deny-upload-and-other-network")
@reason("Only plain curl is allowed for network use; curl upload/body/config flags and all other network tools are denied.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        (
            context.program == "curl" ||
            context.delegated_program == "curl"
        ) &&
        (
            context.flags.contains("-d") ||
            context.flags.contains("--data") ||
            context.flags.contains("--data-ascii") ||
            context.flags.contains("--data-binary") ||
            context.flags.contains("--data-raw") ||
            context.flags.contains("--data-urlencode") ||
            context.flags.contains("-F") ||
            context.flags.contains("--form") ||
            context.flags.contains("--form-string") ||
            context.flags.contains("-T") ||
            context.flags.contains("--upload-file") ||
            context.flags.contains("--json") ||
            context.flags.contains("-K") ||
            context.flags.contains("--config") ||
            context.has_port_bind
        )
    ) ||
    (
        !(
            context.program == "curl" ||
            context.delegated_program == "curl"
        ) &&
        (
            context.has_network ||
            context.has_dns ||
            context.has_network_send ||
            context.has_network_receive ||
            context.has_network_listen ||
            context.has_port_bind
        )
    )
};
