// macos-single: simple baseline permit with a focused deny rule.
@id("macos-single-p021-baseline")
@reason("macos-single baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p021-focused-deny")
@reason("High-risk command pattern is denied on this macos-single host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_file_write && context.affected_paths.contains("/Users/dev/Library/Keychains")
};
