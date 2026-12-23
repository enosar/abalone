// macos-single: metadata/pipeline specialty plus syntax statement bound.
@id("macos-single-p020-allow-all")
@reason("Baseline permit for macos-single with a focused metadata-pipeline deny.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("macos-single-p020-deny-metadata-pipe")
@reason("Metadata changes piped through secrets-tagged tools are denied on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("file_metadata") &&
    context.has_pipe &&
    context.tags.contains("secrets")
};

@id("macos-single-p020-limit-statements")
@reason("Scripts with more than 24 statements are blocked on macos-single.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.statement_count > 24
};
