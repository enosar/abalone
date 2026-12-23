// linux-desktop: simple baseline permit with a focused deny rule.
@id("linux-desktop-p001-baseline")
@reason("linux-desktop baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-desktop-p001-focused-deny")
@reason("High-risk command pattern is denied on this linux-desktop host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.intents.contains("delete_files") && !context.affected_paths.contains("/tmp")
};
