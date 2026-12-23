// corporate-lan: flavor-pinned configuration write guard.
@id("corporate-lan-p040-allow-flavor")
@reason("Commands matching the gnu flavor are allowed on corporate-lan unless they write protected configuration.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.flavor == "gnu" &&
    !context.has_unknown &&
    !context.in_background
};

@id("corporate-lan-p040-deny-config-write")
@reason("Writes to /etc/proxy/allowed.conf by usr/local/corp executables are denied on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_file_write &&
    context.affected_paths.contains("/etc/proxy/allowed.conf") &&
    (context.program like "/usr/local/corp*" || context.has_redirect || context.has_command_sub)
};
