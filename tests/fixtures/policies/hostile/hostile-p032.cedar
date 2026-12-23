// hostile: privilege escalation / setuid abuse (hostile-p032).
@id("hostile-p032-permit-baseline")
@reason("Baseline permit so the privilege rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p032-deny-privilege")
@reason("Privilege escalation, setuid changes, or sudoers manipulation are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "chmod" && (context.args.contains("u+s") || context.args.contains("g+s") || context.args.contains("+s") || context.args.contains("4755") || context.args.contains("6755"))
};
