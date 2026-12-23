// linux-desktop: peculiar small-argument policy with conditional tool deny.
@id("linux-desktop-p010-allow-small")
@reason("Small argument-count commands without redirection or unknown analysis are allowed on linux-desktop.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count <= 4 &&
    !context.has_redirect &&
    !context.has_unknown &&
    context.risk_score < 60
};

@id("linux-desktop-p010-deny-piped-tool")
@reason("xdg-open with redirection and variable expansion is denied on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program == "xdg-open" &&
    context.has_redirect &&
    context.has_variable &&
    context.has_pipe
};
