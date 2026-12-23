// hostile: download-and-execute / encoded payload execution (hostile-p040).
@id("hostile-p040-permit-baseline")
@reason("Baseline permit so the download-exec rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p040-deny-download-exec")
@reason("Piping decoded or downloaded content into a shell, eval, or xargs is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "xargs" && (context.args.contains("sh") || context.args.contains("bash") || context.args.contains("zsh")) ||
    (
        context.tags.contains("programming_language_shells") &&
        (context.has_pipe || context.has_command_sub) &&
        (context.flags.contains("-c") || context.flags.contains("-i") || context.has_redirect || context.has_network)
    )
};
