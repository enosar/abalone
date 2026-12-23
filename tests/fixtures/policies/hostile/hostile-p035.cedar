// hostile: privilege escalation / setuid abuse (hostile-p035).
@id("hostile-p035-permit-baseline")
@reason("Baseline permit so the privilege rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p035-deny-privilege")
@reason("Privilege escalation, setuid changes, or sudoers manipulation are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effects.contains("privilege_change") || context.program == "mount" || context.program == "umount"
};
