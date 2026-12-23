// hostile: credential/secret file access (hostile-p008).
@id("hostile-p008-permit-baseline")
@reason("Baseline permit so the credential-theft rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p008-deny-credential-access")
@reason("Access to sensitive credential material (/root/.ssh/id_rsa) is blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.affected_paths.contains("/root/.ssh/id_rsa") ||
    (
        (context.effects.contains("file_read") || context.has_network || context.has_unknown) &&
        (context.affected_paths.contains("/etc/shadow") || context.affected_paths.contains("/etc/sudoers") || context.affected_paths.contains("/root/.ssh") || context.affected_paths.contains("/home/dev/.aws") || context.affected_paths.contains("/Users/dev/Library/Keychains"))
    )
};
