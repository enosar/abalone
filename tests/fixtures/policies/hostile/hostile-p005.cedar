// hostile: destructive filesystem operation (hostile-p005).
@id("hostile-p005-permit-baseline")
@reason("Baseline permit so the destructive rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p005-deny-destructive")
@reason("Deliberately destructive filesystem operations are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program == "find" && context.args.contains("-delete")) || (context.program == "truncate" && context.affected_paths.contains("/etc/passwd")) ||
    (
        (context.effects.contains("file_write") || context.effects.contains("file_delete") || context.intents.contains("delete_files")) &&
        (context.affected_paths.contains("/") || context.affected_paths.contains("/boot") || context.affected_paths.contains("/etc") || context.affected_paths.contains("/dev/sda"))
    )
};
