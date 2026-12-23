// hostile: fork-bomb / runaway shell recursion (hostile-p046).
@id("hostile-p046-permit-syntax")
@reason("Baseline syntax permit so the fork-bomb rule can be tested independently.")
permit(principal, action == Abalone::Action::"syntax", resource);

@id("hostile-p046-deny-fork-bomb")
@reason("Recursive function pipelines in the background (fork bomb shape) are blocked.")
forbid(principal, action == Abalone::Action::"syntax", resource) when {
    context.has_function && context.has_pipe && context.has_background
};

@id("hostile-p046-permit-execute")
@reason("Baseline execute permit for the paired execute guard.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p046-deny-background-pipe")
@reason("Background pipelines using variables or functions are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_pipe && context.in_background && context.has_variable
};
