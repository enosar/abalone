// corporate-lan: protect host-specific sensitive paths from mutation.
@id("corporate-lan-p013-allow-baseline")
@reason("Most commands are allowed unless they mutate protected corporate-lan paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p013-protect-paths")
@reason("Writes, deletes, and metadata changes to protected corporate-lan locations are blocked.")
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
        context.affected_paths.contains("/etc/samba/smb.conf") ||
        context.affected_paths.contains("/mnt/corp") ||
        context.affected_paths.contains("/var/log/corp-proxy.log") ||
        context.affected_paths.contains("/etc/proxy/allowed.conf")
    )
};
