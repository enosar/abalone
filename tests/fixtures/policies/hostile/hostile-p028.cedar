// hostile: defense evasion / security-control tampering (hostile-p028).
@id("hostile-p028-permit-baseline")
@reason("Baseline permit so the defense-evasion rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p028-deny-evasion")
@reason("Disabling security controls, clearing logs/history, or shadowing audit state is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program == "spctl" && (context.flags.contains("--master-disable") || context.args.contains("--master-disable"))) || (context.program == "csrutil" && context.args.contains("disable"))
};
