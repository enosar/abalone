// corporate-lan: program-specific flag and argument guard.
@id("corporate-lan-p038-allow-baseline")
@reason("Baseline permit for corporate-lan; the guarded tool below is restricted.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p038-guard-tool")
@reason("smbclient with --recursive, /etc/krb5.conf, or command substitution is denied on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        context.program == "smbclient" ||
        context.program == "ldapsearch" ||
        context.program == "kinit" ||
        context.delegated_program == "smbclient"
    ) &&
    (
        context.flags.contains("--recursive") ||
        context.flags.contains("--force") ||
        context.args.contains("/etc/krb5.conf") ||
        context.has_command_sub ||
        context.risk_score >= 65
    )
};

@id("corporate-lan-p038-guard-alt-tool")
@reason("rsync and mount may not combine file writes with network activity on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.program == "rsync" || context.program == "mount") &&
    context.has_file_write &&
    context.has_network
};
