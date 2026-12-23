// linux-server-fleet: protect host-specific sensitive paths from mutation.
@id("linux-server-fleet-p023-allow-baseline")
@reason("Most commands are allowed unless they mutate protected linux-server-fleet paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-server-fleet-p023-protect-paths")
@reason("Writes, deletes, and metadata changes to protected linux-server-fleet locations are blocked.")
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
        context.affected_paths.contains("/etc/cron.d") ||
        context.affected_paths.contains("/etc/sudoers.d") ||
        context.affected_paths.contains("/var/log/fleet-agent.log") ||
        context.affected_paths.contains("/etc/systemd/system/fleet-agent.service")
    )
};
