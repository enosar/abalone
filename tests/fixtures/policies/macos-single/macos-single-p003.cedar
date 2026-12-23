// macos-single: protect host-specific sensitive paths from mutation.
@id("macos-single-p003-allow-baseline")
@reason("Most commands are allowed unless they mutate protected macos-single paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p003-protect-paths")
@reason("Writes, deletes, and metadata changes to protected macos-single locations are blocked.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        context.effects.contains("file_write") ||
        context.effects.contains("file_delete") ||
        context.effects.contains("file_metadata")
    ) &&
    (
        context.affected_paths.contains("/System/Library/CoreServices") ||
        context.affected_paths.contains("/Library/LaunchDaemons") ||
        context.affected_paths.contains("/var/log/install.log") ||
        context.affected_paths.contains("/Library/Preferences/com.apple.security.plist")
    )
};
