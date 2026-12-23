// linux-desktop: program-specific flag and argument guard.
@id("linux-desktop-p008-allow-baseline")
@reason("Baseline permit for linux-desktop; the guarded tool below is restricted.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-desktop-p008-guard-tool")
@reason("xdg-open with --force, /home/dev/.ssh/authorized_keys, or command substitution is denied on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        context.program == "xdg-open" ||
        context.program == "notify-send" ||
        context.program == "gsettings" ||
        context.delegated_program == "xdg-open"
    ) &&
    (
        context.flags.contains("--force") ||
        context.flags.contains("--no-verify") ||
        context.args.contains("/home/dev/.ssh/authorized_keys") ||
        context.has_command_sub ||
        context.risk_score >= 60
    )
};

@id("linux-desktop-p008-guard-alt-tool")
@reason("flatpak and dbus-send may not combine file writes with network activity on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.program == "flatpak" || context.program == "dbus-send") &&
    context.has_file_write &&
    context.has_network
};
