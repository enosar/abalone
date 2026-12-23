// hostile: privilege escalation / setuid abuse (hostile-p034).
@id("hostile-p034-permit-baseline")
@reason("Baseline permit so the privilege rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p034-deny-privilege")
@reason("Privilege escalation, setuid changes, or sudoers manipulation are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "passwd" || context.program == "visudo" || context.program == "chpasswd" || (context.has_file_write && context.affected_paths.contains("/etc/sudoers"))
};
