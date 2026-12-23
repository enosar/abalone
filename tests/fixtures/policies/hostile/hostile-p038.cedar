// hostile: download-and-execute / encoded payload execution (hostile-p038).
@id("hostile-p038-permit-baseline")
@reason("Baseline permit so the download-exec rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p038-deny-download-exec")
@reason("Piping decoded or downloaded content into a shell, eval, or xargs is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "base64" && context.flags.contains("-d") && context.has_pipe ||
    (
        context.tags.contains("programming_language_shells") &&
        (context.has_pipe || context.has_command_sub) &&
        (context.flags.contains("-c") || context.flags.contains("-i") || context.has_redirect || context.has_network)
    )
};
