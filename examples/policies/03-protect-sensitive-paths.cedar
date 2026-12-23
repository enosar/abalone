// Protect system paths while allowing normal temporary file work.
// Demonstrates: correlating an operation (write/delete/metadata) with the exact
// affected paths extracted from redirects, arguments, and command analysis.
@id("allow-default-command")
@reason("Most commands are allowed unless they mutate protected system paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("deny-protected-system-writes")
@reason("Writes, deletes, or metadata changes to protected system paths are blocked.")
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
        context.affected_paths.contains("/etc/passwd") ||
        context.affected_paths.contains("/etc/shadow") ||
        context.affected_paths.contains("/etc/sudoers") ||
        context.affected_paths.contains("/etc/hosts") ||
        context.affected_paths.contains("/etc/resolv.conf") ||
        context.affected_paths.contains("/boot") ||
        context.affected_paths.contains("/usr/bin")
    )
};
