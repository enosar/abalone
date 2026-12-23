// linux-server-fleet: program-specific flag and argument guard.
@id("linux-server-fleet-p018-allow-baseline")
@reason("Baseline permit for linux-server-fleet; the guarded tool below is restricted.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-server-fleet-p018-guard-tool")
@reason("systemctl with --force, /etc/ssh/sshd_config, or command substitution is denied on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        context.program == "systemctl" ||
        context.program == "journalctl" ||
        context.program == "kubectl" ||
        context.delegated_program == "systemctl"
    ) &&
    (
        context.flags.contains("--force") ||
        context.flags.contains("--privileged") ||
        context.args.contains("/etc/ssh/sshd_config") ||
        context.has_command_sub ||
        context.risk_score >= 70
    )
};

@id("linux-server-fleet-p018-guard-alt-tool")
@reason("docker and ansible-playbook may not combine file writes with network activity on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (context.program == "docker" || context.program == "ansible-playbook") &&
    context.has_file_write &&
    context.has_network
};
