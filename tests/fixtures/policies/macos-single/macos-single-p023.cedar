// macos-single: protect host-specific sensitive paths from mutation.
@id("macos-single-p023-allow-baseline")
@reason("Most commands are allowed unless they mutate protected macos-single paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p023-protect-paths")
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
        context.affected_paths.contains("/Users/dev/Library/Keychains") ||
        context.affected_paths.contains("/Applications") ||
        context.affected_paths.contains("/var/log/install.log") ||
        context.affected_paths.contains("/Library/Preferences/com.apple.security.plist")
    )
};
