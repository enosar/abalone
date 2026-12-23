// Restrict outbound network use while still allowing plain downloads.
// Demonstrates: combining network flags, pipes/command substitution, port
// evidence, and file effects into a practical exfiltration-oriented deny rule.
// Note: GET requests may carry both network_send and network_receive intents;
// this policy denies outward *payload-shaped* combinations rather than all sends.
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_network_send &&
    (
        context.has_file_write ||
        context.has_pipe ||
        context.has_command_sub ||
        context.flags.contains("-d") ||
        context.flags.contains("--data") ||
        context.flags.contains("-F") ||
        context.flags.contains("--form") ||
        context.flags.contains("-T") ||
        context.flags.contains("--upload-file")
    )
};

forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_network &&
    (
        context.affected_ports.contains(22) ||
        context.affected_ports.contains(23) ||
        context.affected_ports.contains(3389)
    )
};
