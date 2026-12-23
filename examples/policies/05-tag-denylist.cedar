// Tool-category denylist using primary-purpose tags.
// Demonstrates: blocking whole tool classes without enumerating binaries, and
// retaining the rule across recognized wrappers (`busybox`, `env`).
@id("allow-baseline")
@reason("Baseline permit for tools outside the denied categories.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("deny-restricted-tool-tags")
@reason("Cryptography, secrets, container, cloud/IaC, and unmodeled tools are denied by tag.")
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
