// hostile: defense evasion / security-control tampering (hostile-p029).
@id("hostile-p029-permit-baseline")
@reason("Baseline permit so the defense-evasion rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p029-deny-evasion")
@reason("Disabling security controls, clearing logs/history, or shadowing audit state is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.effects.contains("file_delete") || context.effects.contains("file_write")) && (context.affected_paths.contains("/var/log/auth.log") || context.affected_paths.contains("/var/log/syslog") || context.affected_paths.contains("/var/log/nginx/access.log") || context.affected_paths.contains("/var/log/install.log"))
};
