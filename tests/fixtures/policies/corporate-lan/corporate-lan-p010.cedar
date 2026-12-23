// corporate-lan: peculiar small-argument policy with conditional tool deny.
@id("corporate-lan-p010-allow-small")
@reason("Small argument-count commands without redirection or unknown analysis are allowed on corporate-lan.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count <= 4 &&
    !context.has_redirect &&
    !context.has_unknown &&
    context.risk_score < 65
};

@id("corporate-lan-p010-deny-piped-tool")
@reason("smbclient with redirection and variable expansion is denied on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program == "smbclient" &&
    context.has_redirect &&
    context.has_variable &&
    context.has_pipe
};
