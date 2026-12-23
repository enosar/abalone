// linux-server-fleet: peculiar small-argument policy with conditional tool deny.
@id("linux-server-fleet-p010-allow-small")
@reason("Small argument-count commands without redirection or unknown analysis are allowed on linux-server-fleet.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.arg_count <= 4 &&
    !context.has_redirect &&
    !context.has_unknown &&
    context.risk_score < 70
};

@id("linux-server-fleet-p010-deny-piped-tool")
@reason("systemctl with redirection and variable expansion is denied on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.program == "systemctl" &&
    context.has_redirect &&
    context.has_variable &&
    context.has_pipe
};
