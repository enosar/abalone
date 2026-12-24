// Demonstrate canonical generic operations, correlated exact provenance, and
// conservative unresolved/incomplete flags.
// Generic rules can match any canonical write; exact rules correlate
// operation/operator/program/delegated_program on the same canonical edge.
@id("allow-baseline")
@reason("Baseline permit; canonical restrictions below narrow it.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("deny-canonical-sensitive-write")
@reason("Block correlated canonical writes to /etc/config regardless of operator.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.canonical_operation_targets.contains({
        operation: "write",
        target: "/etc/config"
    })
};

@id("deny-exact-echo-redirect")
@reason("Block exact echo redirect writes matched on one correlated canonical edge.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.canonical_matches.contains({
        operation: "write",
        operator: ">",
        program: "echo",
        delegated_program: ""
    })
};

@id("deny-canonical-uncertain-routing")
@reason("Block unresolved canonical targets or possible/overridden canonical routes.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.canonical_unresolved || context.canonical_incomplete
};
