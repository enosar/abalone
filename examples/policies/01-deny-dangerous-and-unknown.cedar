// Broad permit plus a small denylist.
// Demonstrates: default-permit workflows, primary/secondary intents, and failing
// closed on analysis the library could not model.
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
    context.intents.contains("delete_files") ||
    context.intents.contains("privilege_escalation") ||
    context.intents.contains("arbitrary_exec") ||
    context.has_unknown ||
    context.effects.contains("unknown")
};
