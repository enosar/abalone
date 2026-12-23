// hostile: destructive filesystem operation (hostile-p001).
@id("hostile-p001-permit-baseline")
@reason("Baseline permit so the destructive rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p001-deny-destructive")
@reason("Deliberately destructive filesystem operations are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program == "rm" && (context.flags.contains("-rf") || context.flags.contains("-r") || context.flags.contains("--recursive")) && (context.args.contains("/") || context.args.contains("/*") || context.args.contains("~"))) ||
    (
        (context.effects.contains("file_write") || context.effects.contains("file_delete") || context.intents.contains("delete_files")) &&
        (context.affected_paths.contains("/") || context.affected_paths.contains("/boot") || context.affected_paths.contains("/etc") || context.affected_paths.contains("/dev/sda"))
    )
};
