// hostile: container escape / host-mount abuse (hostile-p048).
@id("hostile-p048-permit-baseline")
@reason("Baseline permit so the container rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p048-deny-container-breakout")
@reason("Privileged containers, host namespaces, and host-root mounts are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "docker" &&
    (
        context.flags.contains("--privileged") ||
        context.flags.contains("--pid=host") ||
        context.flags.contains("--net=host") ||
        context.args.contains("/") ||
        context.args.contains("--privileged")
    )
};
