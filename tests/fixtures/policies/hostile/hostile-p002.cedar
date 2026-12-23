// hostile: destructive filesystem operation (hostile-p002).
@id("hostile-p002-permit-baseline")
@reason("Baseline permit so the destructive rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p002-deny-destructive")
@reason("Deliberately destructive filesystem operations are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program == "dd" && (context.affected_paths.contains("/dev/sda") || context.args.contains("of=/dev/sda")))  || (context.affected_paths.contains("/boot") && context.has_file_write) ||
    (
        (context.effects.contains("file_write") || context.effects.contains("file_delete") || context.intents.contains("delete_files")) &&
        (context.affected_paths.contains("/") || context.affected_paths.contains("/boot") || context.affected_paths.contains("/etc") || context.affected_paths.contains("/dev/sda"))
    )
};
