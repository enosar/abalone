// Broad permit plus a small denylist.
// Demonstrates: default-permit workflows, primary/secondary intents, and failing
// closed on analysis the library could not model. Cedar annotations (`@id` and
// `@reason`) are surfaced to callers on both allow and deny decisions.
@id("allow-baseline")
@reason("Baseline permit; explicit forbid rules below narrow what is allowed.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("deny-dangerous-or-unknown")
@reason("Dangerous operations (delete, privilege escalation, arbitrary execution) and unmodeled commands are not allowed.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.intents.contains("delete_files") ||
    context.intents.contains("privilege_escalation") ||
    context.intents.contains("arbitrary_exec") ||
    context.has_block_device_write ||
    context.has_git_push_rewrite ||
    context.has_unknown ||
    context.effects.contains("unknown")
};
