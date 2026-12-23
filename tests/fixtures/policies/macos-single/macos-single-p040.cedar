// macos-single: flavor-pinned configuration write guard.
@id("macos-single-p040-allow-flavor")
@reason("Commands matching the bsd flavor are allowed on macos-single unless they write protected configuration.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.flavor == "bsd" &&
    !context.has_unknown &&
    !context.in_background
};

@id("macos-single-p040-deny-config-write")
@reason("Writes to /Library/Preferences/com.apple.security.plist by System/Library executables are denied on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.has_file_write &&
    context.affected_paths.contains("/Library/Preferences/com.apple.security.plist") &&
    (context.program like "/System/Library*" || context.has_redirect || context.has_command_sub)
};
