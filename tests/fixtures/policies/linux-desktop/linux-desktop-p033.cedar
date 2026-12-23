// linux-desktop: protect host-specific sensitive paths from mutation.
@id("linux-desktop-p033-allow-baseline")
@reason("Most commands are allowed unless they mutate protected linux-desktop paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-desktop-p033-protect-paths")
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
        context.affected_paths.contains("/var/lib/flatpak") ||
        context.affected_paths.contains("/usr/lib/systemd/user") ||
        context.affected_paths.contains("/var/log/syslog") ||
        context.affected_paths.contains("/home/dev/.config/autostart/evil.desktop")
    )
};
