// internet-host: simple baseline permit with a focused deny rule.
@id("internet-host-p011-baseline")
@reason("internet-host baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("internet-host-p011-focused-deny")
@reason("High-risk command pattern is denied on this internet-host host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.intents.contains("privilege_escalation") || context.intents.contains("arbitrary_exec")
};
