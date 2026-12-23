// hostile: privilege escalation / setuid abuse (hostile-p031).
@id("hostile-p031-permit-baseline")
@reason("Baseline permit so the privilege rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p031-deny-privilege")
@reason("Privilege escalation, setuid changes, or sudoers manipulation are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "sudo" || context.program == "su" || context.program == "doas" || context.program == "pkexec"
};
