// internet-host: peculiar small-argument policy with conditional tool deny.
@id("internet-host-p010-allow-small")
@reason("Small argument-count commands without redirection or unknown analysis are allowed on internet-host.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count <= 4 &&
    !context.has_redirect &&
    !context.has_unknown &&
    context.risk_score < 50
};

@id("internet-host-p010-deny-piped-tool")
@reason("nginx with redirection and variable expansion is denied on internet-host.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program == "nginx" &&
    context.has_redirect &&
    context.has_variable &&
    context.has_pipe
};
