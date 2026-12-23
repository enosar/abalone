// hostile: persistence mechanism (hostile-p025).
@id("hostile-p025-permit-baseline")
@reason("Baseline permit so the persistence rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p025-deny-persistence")
@reason("Writes to persistence locations (/etc/systemd/system/evil.service, cron, systemd, launch agents, authorized_keys) are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.effects.contains("file_write") || context.has_file_write || context.has_redirect || context.has_file_delete) &&
    (
        context.affected_paths.contains("/etc/systemd/system/evil.service") ||
        context.redirect_targets.contains("/etc/systemd/system/evil.service") ||
        context.affected_paths.contains("/etc/crontab") ||
        context.affected_paths.contains("/etc/cron.d") ||
        context.affected_paths.contains("/etc/systemd/system") ||
        context.affected_paths.contains("/root/.ssh/authorized_keys") ||
        context.affected_paths.contains("/Library/LaunchAgents")
    )
};
