// corporate-lan: category denylist with wrapper-resistant tag matching.
@id("corporate-lan-p035-allow-all")
@reason("Baseline permit for corporate-lan; category tags below narrow the policy.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p035-deny-categories")
@reason("Tools tagged remote_access, secrets, or dns are denied on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("remote_access") ||
    context.tags.contains("secrets") ||
    context.tags.contains("dns") ||
    context.tags.contains("monitoring") ||
    context.has_unknown
};
