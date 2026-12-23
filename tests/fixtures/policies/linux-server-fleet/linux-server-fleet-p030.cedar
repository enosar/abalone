// linux-server-fleet: argument/force-flag specialty policy.
@id("linux-server-fleet-p030-allow-nonempty")
@reason("Commands with arguments, low risk, and no denied system_administration tag are allowed on linux-server-fleet.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count > 0 &&
    context.risk_score < 70 &&
    !context.tags.contains("system_administration") &&
    !context.has_unknown
};

@id("linux-server-fleet-p030-deny-force-delegated")
@reason("Delegated journalctl or kubectl invocations with force flags are denied on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.delegated_program == "journalctl" || context.delegated_program == "kubectl" || context.program == "journalctl" || context.program == "kubectl") &&
    (context.flags.contains("--force") || context.flags.contains("-f") || context.args.contains("--yes"))
};
