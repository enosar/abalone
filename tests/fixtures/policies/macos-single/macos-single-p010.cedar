// macos-single: peculiar small-argument policy with conditional tool deny.
@id("macos-single-p010-allow-small")
@reason("Small argument-count commands without redirection or unknown analysis are allowed on macos-single.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count <= 4 &&
    !context.has_redirect &&
    !context.has_unknown &&
    context.risk_score < 55
};

@id("macos-single-p010-deny-piped-tool")
@reason("osascript with redirection and variable expansion is denied on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program == "osascript" &&
    context.has_redirect &&
    context.has_variable &&
    context.has_pipe
};
