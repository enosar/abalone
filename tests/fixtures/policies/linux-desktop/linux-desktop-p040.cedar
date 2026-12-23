// linux-desktop: flavor-pinned configuration write guard.
@id("linux-desktop-p040-allow-flavor")
@reason("Commands matching the gnu flavor are allowed on linux-desktop unless they write protected configuration.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.flavor == "gnu" &&
    !context.has_unknown &&
    !context.in_background
};

@id("linux-desktop-p040-deny-config-write")
@reason("Writes to /home/dev/.config/autostart/evil.desktop by usr/local/bin executables are denied on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_file_write &&
    context.affected_paths.contains("/home/dev/.config/autostart/evil.desktop") &&
    (context.program like "/usr/local/bin*" || context.has_redirect || context.has_command_sub)
};
