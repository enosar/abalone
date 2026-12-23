// internet-host: protect host-specific sensitive paths from mutation.
@id("internet-host-p003-allow-baseline")
@reason("Most commands are allowed unless they mutate protected internet-host paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("internet-host-p003-protect-paths")
@reason("Writes, deletes, and metadata changes to protected internet-host locations are blocked.")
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
        context.affected_paths.contains("/etc/letsencrypt") ||
        context.affected_paths.contains("/etc/nginx/sites-enabled") ||
        context.affected_paths.contains("/var/log/nginx/access.log") ||
        context.affected_paths.contains("/etc/nginx/sites-enabled/default")
    )
};
