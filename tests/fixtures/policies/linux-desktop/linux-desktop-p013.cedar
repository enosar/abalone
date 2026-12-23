// linux-desktop: protect host-specific sensitive paths from mutation.
@id("linux-desktop-p013-allow-baseline")
@reason("Most commands are allowed unless they mutate protected linux-desktop paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-desktop-p013-protect-paths")
@reason("Writes, deletes, and metadata changes to protected linux-desktop locations are blocked.")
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
        context.affected_paths.contains("/usr/share/applications") ||
        context.affected_paths.contains("/var/log/syslog") ||
        context.affected_paths.contains("/home/dev/.config/autostart/evil.desktop")
    )
};
