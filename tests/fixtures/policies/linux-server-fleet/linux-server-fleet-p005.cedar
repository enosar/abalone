// linux-server-fleet: category denylist with wrapper-resistant tag matching.
@id("linux-server-fleet-p005-allow-all")
@reason("Baseline permit for linux-server-fleet; category tags below narrow the policy.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-server-fleet-p005-deny-categories")
@reason("Tools tagged containers, secrets, or system_administration are denied on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.tags.contains("containers") ||
    context.tags.contains("secrets") ||
    context.tags.contains("system_administration") ||
    context.tags.contains("orchestration") ||
    context.has_unknown
};
