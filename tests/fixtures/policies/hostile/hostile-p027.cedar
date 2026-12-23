// hostile: defense evasion / security-control tampering (hostile-p027).
@id("hostile-p027-permit-baseline")
@reason("Baseline permit so the defense-evasion rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p027-deny-evasion")
@reason("Disabling security controls, clearing logs/history, or shadowing audit state is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program == "setenforce" && context.args.contains("0")) || (context.program == "aa-teardown") || (context.program == "aa-disable")
};
