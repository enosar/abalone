// linux-server-fleet: metadata/pipeline specialty plus syntax statement bound.
@id("linux-server-fleet-p020-allow-all")
@reason("Baseline permit for linux-server-fleet with a focused metadata-pipeline deny.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-server-fleet-p020-deny-metadata-pipe")
@reason("Metadata changes piped through secrets-tagged tools are denied on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("file_metadata") &&
    context.has_pipe &&
    context.tags.contains("secrets")
};

@id("linux-server-fleet-p020-limit-statements")
@reason("Scripts with more than 24 statements are blocked on linux-server-fleet.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.statement_count > 24
};
