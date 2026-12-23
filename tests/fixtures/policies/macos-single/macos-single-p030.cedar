// macos-single: argument/force-flag specialty policy.
@id("macos-single-p030-allow-nonempty")
@reason("Commands with arguments, low risk, and no denied remote_access tag are allowed on macos-single.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count > 0 &&
    context.risk_score < 55 &&
    !context.tags.contains("remote_access") &&
    !context.has_unknown
};

@id("macos-single-p030-deny-force-delegated")
@reason("Delegated security or defaults invocations with force flags are denied on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.delegated_program == "security" || context.delegated_program == "defaults" || context.program == "security" || context.program == "defaults") &&
    (context.flags.contains("--force") || context.flags.contains("-f") || context.args.contains("--yes"))
};
