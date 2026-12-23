// hostile: destructive filesystem operation (hostile-p003).
@id("hostile-p003-permit-baseline")
@reason("Baseline permit so the destructive rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p003-deny-destructive")
@reason("Deliberately destructive filesystem operations are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program like "mkfs*" && (context.affected_paths.contains("/dev/sda") || context.affected_paths.contains("/dev/nvme0n1"))) ||
    (
        (context.effects.contains("file_write") || context.effects.contains("file_delete") || context.intents.contains("delete_files")) &&
        (context.affected_paths.contains("/") || context.affected_paths.contains("/boot") || context.affected_paths.contains("/etc") || context.affected_paths.contains("/dev/sda"))
    )
};
