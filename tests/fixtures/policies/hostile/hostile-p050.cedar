// hostile: destructive combination with hidden substitution (hostile-p050).
@id("hostile-p050-permit-baseline")
@reason("Baseline permit so the hidden-substitution rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p050-deny-hidden-mutation")
@reason("Permission, ownership, or mount changes driven by command substitution/pipelines are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (
        context.has_command_sub ||
        context.has_pipe
    ) &&
    (
        context.program == "chmod" ||
        context.program == "chown" ||
        context.program == "mount" ||
        context.program == "curl" ||
        context.program == "tee"
    )
};
