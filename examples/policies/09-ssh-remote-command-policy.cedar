// Block SSH inline remote commands that touch sensitive paths on selected hosts.
// Demonstrates: correlating SSH transport hosts (`context.remote_hosts`) with
// effects lowered from the inline remote command, including quoted remote
// commands. `affected_paths` is conservative over local and remote effects.
// Remote-command network destinations do not become remote hosts.
@id("allow-baseline")
@reason("Baseline permit for commands outside the SSH remote-command restriction.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("deny-unmodeled-ssh-remote")
@reason("SSH inline commands with unresolved or unparseable remote evidence are denied.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effective_program == "ssh" && context.has_unknown
};

@id("deny-ssh-remote-sensitive-paths")
@reason("SSH inline commands to production or staging hosts may not touch /etc/passwd (conservative affected-path restriction).")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effective_program == "ssh" &&
    (
        context.remote_hosts.contains("prod") ||
        context.remote_hosts.contains("staging")
    ) &&
    context.affected_paths.contains("/etc/passwd")
};
