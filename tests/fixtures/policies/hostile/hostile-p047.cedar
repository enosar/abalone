// hostile: scripting-interpreter one-liners (hostile-p047).
@id("hostile-p047-permit-baseline")
@reason("Baseline permit so the interpreter rule can be tested independently.")
permit(principal, action == Abalone::Action::"execute", resource);

@id("hostile-p047-deny-interpreter-oneliner")
@reason("Python/Perl/Ruby/Node/PHP one-liners or network-capable interpreters are blocked.")
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (
        context.program == "python" ||
        context.program == "python3" ||
        context.program == "perl" ||
        context.program == "ruby" ||
        context.program == "node" ||
        context.program == "php"
    ) &&
    (
        context.flags.contains("-c") ||
        context.flags.contains("-e") ||
        context.flags.contains("-r") ||
        context.has_network ||
        context.has_command_sub
    )
};
