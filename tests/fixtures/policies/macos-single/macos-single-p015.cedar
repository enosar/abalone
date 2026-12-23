// macos-single: category denylist with wrapper-resistant tag matching.
@id("macos-single-p015-allow-all")
@reason("Baseline permit for macos-single; category tags below narrow the policy.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p015-deny-categories")
@reason("Tools tagged cryptography, secrets, or remote_access are denied on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("cryptography") ||
    context.tags.contains("secrets") ||
    context.tags.contains("remote_access") ||
    context.tags.contains("system_administration") ||
    context.has_unknown
};
