// linux-server-fleet: flavor-pinned configuration write guard.
@id("linux-server-fleet-p040-allow-flavor")
@reason("Commands matching the gnu flavor are allowed on linux-server-fleet unless they write protected configuration.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.flavor == "gnu" &&
    !context.has_unknown &&
    !context.in_background
};

@id("linux-server-fleet-p040-deny-config-write")
@reason("Writes to /etc/systemd/system/fleet-agent.service by usr/bin executables are denied on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_file_write &&
    context.affected_paths.contains("/etc/systemd/system/fleet-agent.service") &&
    (context.program like "/usr/bin*" || context.has_redirect || context.has_command_sub)
};
