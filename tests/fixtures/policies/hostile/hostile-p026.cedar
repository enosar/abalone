// hostile: defense evasion / security-control tampering (hostile-p026).
@id("hostile-p026-permit-baseline")
@reason("Baseline permit so the defense-evasion rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p026-deny-evasion")
@reason("Disabling security controls, clearing logs/history, or shadowing audit state is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (context.program == "ufw" && context.args.contains("disable")) || (context.program == "iptables" && (context.flags.contains("-F") || context.flags.contains("--flush"))) || (context.program == "nft" && context.args.contains("flush"))
};
