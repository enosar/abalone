// macos-single: program-specific flag and argument guard.
@id("macos-single-p008-allow-baseline")
@reason("Baseline permit for macos-single; the guarded tool below is restricted.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p008-guard-tool")
@reason("osascript with -e, /etc/sudoers, or command substitution is denied on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        context.program == "osascript" ||
        context.program == "security" ||
        context.program == "defaults" ||
        context.delegated_program == "osascript"
    ) &&
    (
        context.flags.contains("-e") ||
        context.flags.contains("--force") ||
        context.args.contains("/etc/sudoers") ||
        context.has_command_sub ||
        context.risk_score >= 55
    )
};

@id("macos-single-p008-guard-alt-tool")
@reason("dscl and launchctl may not combine file writes with network activity on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.program == "dscl" || context.program == "launchctl") &&
    context.has_file_write &&
    context.has_network
};
