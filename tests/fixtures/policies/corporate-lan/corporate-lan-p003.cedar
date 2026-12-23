// corporate-lan: protect host-specific sensitive paths from mutation.
@id("corporate-lan-p003-allow-baseline")
@reason("Most commands are allowed unless they mutate protected corporate-lan paths.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p003-protect-paths")
@reason("Writes, deletes, and metadata changes to protected corporate-lan locations are blocked.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    (
        context.effects.contains("file_write") ||
        context.effects.contains("file_delete") ||
        context.effects.contains("file_metadata")
    ) &&
    (
        context.affected_paths.contains("/etc/krb5.conf") ||
        context.affected_paths.contains("/etc/ldap/ldap.conf") ||
        context.affected_paths.contains("/var/log/corp-proxy.log") ||
        context.affected_paths.contains("/etc/proxy/allowed.conf")
    )
};
