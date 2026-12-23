// linux-desktop: metadata/pipeline specialty plus syntax statement bound.
@id("linux-desktop-p020-allow-all")
@reason("Baseline permit for linux-desktop with a focused metadata-pipeline deny.")
permit(
    principal,
    action == Abalone::Action::"execute",
    resource
);

@id("linux-desktop-p020-deny-metadata-pipe")
@reason("Metadata changes piped through cryptography-tagged tools are denied on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"execute",
    resource
) when {
    context.effects.contains("file_metadata") &&
    context.has_pipe &&
    context.tags.contains("cryptography")
};

@id("linux-desktop-p020-limit-statements")
@reason("Scripts with more than 24 statements are blocked on linux-desktop.")
forbid(
    principal,
    action == Abalone::Action::"syntax",
    resource
) when {
    context.statement_count > 24
};
