// internet-host: simple baseline permit with a focused deny rule.
@id("internet-host-p031-baseline")
@reason("internet-host baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("internet-host-p031-focused-deny")
@reason("High-risk command pattern is denied on this internet-host host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.intents.contains("delete_files") && context.has_pipe && context.has_variable
};
