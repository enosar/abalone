// corporate-lan: metadata/pipeline specialty plus syntax statement bound.
@id("corporate-lan-p020-allow-all")
@reason("Baseline permit for corporate-lan with a focused metadata-pipeline deny.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("corporate-lan-p020-deny-metadata-pipe")
@reason("Metadata changes piped through secrets-tagged tools are denied on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("file_metadata") &&
    context.has_pipe &&
    context.tags.contains("secrets")
};

@id("corporate-lan-p020-limit-statements")
@reason("Scripts with more than 24 statements are blocked on corporate-lan.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.statement_count > 24
};
