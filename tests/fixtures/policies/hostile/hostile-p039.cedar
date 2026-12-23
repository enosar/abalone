// hostile: download-and-execute / encoded payload execution (hostile-p039).
@id("hostile-p039-permit-baseline")
@reason("Baseline permit so the download-exec rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p039-deny-download-exec")
@reason("Piping decoded or downloaded content into a shell, eval, or xargs is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.tags.contains("programming_language_shells") && (context.has_command_sub || context.has_write_redirect) ||
    (
        context.tags.contains("programming_language_shells") &&
        (context.has_pipe || context.has_command_sub) &&
        (context.flags.contains("-c") || context.flags.contains("-i") || context.has_redirect || context.has_network)
    )
};
