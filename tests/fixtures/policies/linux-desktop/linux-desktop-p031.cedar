// linux-desktop: simple baseline permit with a focused deny rule.
@id("linux-desktop-p031-baseline")
@reason("linux-desktop baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-desktop-p031-focused-deny")
@reason("High-risk command pattern is denied on this linux-desktop host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.intents.contains("delete_files") && context.has_pipe && context.has_variable
};
