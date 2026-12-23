// Tool-category denylist using primary-purpose tags.
// Demonstrates: blocking whole tool classes without enumerating binaries, and
// retaining the rule across recognized wrappers (`busybox`, `env`).
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("cryptography") ||
    context.tags.contains("secrets") ||
    context.tags.contains("containers") ||
    context.tags.contains("cloud_iac") ||
    context.has_unknown
};
