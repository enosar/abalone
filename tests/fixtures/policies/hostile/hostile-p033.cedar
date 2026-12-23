// hostile: privilege escalation / setuid abuse (hostile-p033).
@id("hostile-p033-permit-baseline")
@reason("Baseline permit so the privilege rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p033-deny-privilege")
@reason("Privilege escalation, setuid changes, or sudoers manipulation are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program == "usermod" || context.program == "gpasswd" || context.program == "adduser") && (context.args.contains("sudo") || context.args.contains("wheel") || context.args.contains("root"))
};
