// macos-single: simple baseline permit with a focused deny rule.
@id("macos-single-p001-baseline")
@reason("macos-single baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p001-focused-deny")
@reason("High-risk command pattern is denied on this macos-single host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.intents.contains("delete_files") && !context.affected_paths.contains("/tmp")
};
