// internet-host: program-specific flag and argument guard.
@id("internet-host-p008-allow-baseline")
@reason("Baseline permit for internet-host; the guarded tool below is restricted.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("internet-host-p008-guard-tool")
@reason("nginx with --force, /etc/letsencrypt/accounts, or command substitution is denied on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        context.program == "nginx" ||
        context.program == "caddy" ||
        context.program == "certbot" ||
        context.delegated_program == "nginx"
    ) &&
    (
        context.flags.contains("--force") ||
        context.flags.contains("--deploy") ||
        context.args.contains("/etc/letsencrypt/accounts") ||
        context.has_command_sub ||
        context.risk_score >= 50
    )
};

@id("internet-host-p008-guard-alt-tool")
@reason("docker and systemctl may not combine file writes with network activity on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.program == "docker" || context.program == "systemctl") &&
    context.has_file_write &&
    context.has_network
};
