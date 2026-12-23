// linux-desktop: category denylist with wrapper-resistant tag matching.
@id("linux-desktop-p025-allow-all")
@reason("Baseline permit for linux-desktop; category tags below narrow the policy.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-desktop-p025-deny-categories")
@reason("Tools tagged secrets, cryptography, or package_management are denied on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("secrets") ||
    context.tags.contains("cryptography") ||
    context.tags.contains("package_management") ||
    context.tags.contains("system_administration") ||
    context.has_unknown
};
