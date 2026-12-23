// internet-host: flavor-pinned configuration write guard.
@id("internet-host-p040-allow-flavor")
@reason("Commands matching the gnu flavor are allowed on internet-host unless they write protected configuration.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.flavor == "gnu" &&
    !context.has_unknown &&
    !context.in_background
};

@id("internet-host-p040-deny-config-write")
@reason("Writes to /etc/nginx/sites-enabled/default by usr/local/www executables are denied on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_file_write &&
    context.affected_paths.contains("/etc/nginx/sites-enabled/default") &&
    (context.program like "/usr/local/www*" || context.has_redirect || context.has_command_sub)
};
