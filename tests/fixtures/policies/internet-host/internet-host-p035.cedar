// internet-host: category denylist with wrapper-resistant tag matching.
@id("internet-host-p035-allow-all")
@reason("Baseline permit for internet-host; category tags below narrow the policy.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("internet-host-p035-deny-categories")
@reason("Tools tagged security, secrets, or deployment are denied on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("security") ||
    context.tags.contains("secrets") ||
    context.tags.contains("deployment") ||
    context.tags.contains("monitoring") ||
    context.has_unknown
};
