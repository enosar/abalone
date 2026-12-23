// linux-server-fleet: simple baseline permit with a focused deny rule.
@id("linux-server-fleet-p031-baseline")
@reason("linux-server-fleet baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-server-fleet-p031-focused-deny")
@reason("High-risk command pattern is denied on this linux-server-fleet host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.intents.contains("delete_files") && context.has_pipe && context.has_variable
};
