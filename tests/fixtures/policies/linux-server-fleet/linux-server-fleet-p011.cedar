// linux-server-fleet: simple baseline permit with a focused deny rule.
@id("linux-server-fleet-p011-baseline")
@reason("linux-server-fleet baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-server-fleet-p011-focused-deny")
@reason("High-risk command pattern is denied on this linux-server-fleet host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.intents.contains("privilege_escalation") || context.intents.contains("arbitrary_exec")
};
