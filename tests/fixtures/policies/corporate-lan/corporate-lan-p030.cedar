// corporate-lan: argument/force-flag specialty policy.
@id("corporate-lan-p030-allow-nonempty")
@reason("Commands with arguments, low risk, and no denied dns tag are allowed on corporate-lan.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count > 0 &&
    context.risk_score < 65 &&
    !context.tags.contains("dns") &&
    !context.has_unknown
};

@id("corporate-lan-p030-deny-force-delegated")
@reason("Delegated ldapsearch or kinit invocations with force flags are denied on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.delegated_program == "ldapsearch" || context.delegated_program == "kinit" || context.program == "ldapsearch" || context.program == "kinit") &&
    (context.flags.contains("--force") || context.flags.contains("-f") || context.args.contains("--yes"))
};
