// hostile: defense evasion / security-control tampering (hostile-p030).
@id("hostile-p030-permit-baseline")
@reason("Baseline permit so the defense-evasion rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p030-deny-evasion")
@reason("Disabling security controls, clearing logs/history, or shadowing audit state is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.env_keys.contains("HISTFILE") || (context.program == "history" && context.args.contains("-c")) || (context.effects.contains("env_mutation") && (context.args.contains("HISTFILE=/dev/null") || context.args.contains("HISTSIZE=0") || context.args.contains("HISTCONTROL=ignorespace")))
};
