// corporate-lan: simple baseline permit with a focused deny rule.
@id("corporate-lan-p021-baseline")
@reason("corporate-lan baseline permits ordinary work and blocks a specific high-risk pattern.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p021-focused-deny")
@reason("High-risk command pattern is denied on this corporate-lan host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_file_write && context.affected_paths.contains("/etc/ssl/private")
};
