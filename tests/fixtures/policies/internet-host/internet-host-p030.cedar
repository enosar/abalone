// internet-host: argument/force-flag specialty policy.
@id("internet-host-p030-allow-nonempty")
@reason("Commands with arguments, low risk, and no denied deployment tag are allowed on internet-host.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count > 0 &&
    context.risk_score < 50 &&
    !context.tags.contains("deployment") &&
    !context.has_unknown
};

@id("internet-host-p030-deny-force-delegated")
@reason("Delegated caddy or certbot invocations with force flags are denied on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.delegated_program == "caddy" || context.delegated_program == "certbot" || context.program == "caddy" || context.program == "certbot") &&
    (context.flags.contains("--force") || context.flags.contains("-f") || context.args.contains("--yes"))
};
