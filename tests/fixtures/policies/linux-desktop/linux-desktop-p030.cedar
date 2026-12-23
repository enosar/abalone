// linux-desktop: argument/force-flag specialty policy.
@id("linux-desktop-p030-allow-nonempty")
@reason("Commands with arguments, low risk, and no denied package_management tag are allowed on linux-desktop.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count > 0 &&
    context.risk_score < 60 &&
    !context.tags.contains("package_management") &&
    !context.has_unknown
};

@id("linux-desktop-p030-deny-force-delegated")
@reason("Delegated notify-send or gsettings invocations with force flags are denied on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.delegated_program == "notify-send" || context.delegated_program == "gsettings" || context.program == "notify-send" || context.program == "gsettings") &&
    (context.flags.contains("--force") || context.flags.contains("-f") || context.args.contains("--yes"))
};
