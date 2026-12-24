use std::collections::HashSet;

use abalone::{
    lower_to_intent, parse_script, score_intent_program, Abalone, CanonicalAccessMode,
    CanonicalCertainty, CanonicalEdgeFact, CanonicalEndpointKind, CanonicalGraph,
    CanonicalOccurrence, CanonicalOccurrenceKind, CanonicalOperation, CanonicalOutputAccess,
    CanonicalProjection, CanonicalProvenance, CanonicalViewBudget, Effect, IrPipelineOp,
    IrStatement, RedirectKind, ShellDialect, ValidationSpec,
};
use abalone_policy::cedar_engine::CedarValidator;

fn lower(script: &str, dialect: ShellDialect) -> abalone::IntentProgram {
    let syntax = parse_script(script, dialect).unwrap_or_else(|err| panic!("{script:?}: {err}"));
    lower_to_intent(&syntax, dialect)
}

fn all_facts(program: &abalone::IntentProgram) -> Vec<CanonicalEdgeFact> {
    program
        .canonical
        .edges()
        .iter()
        .map(|edge| program.canonical.edge_fact(edge))
        .collect()
}

fn has_fact(
    facts: &[CanonicalEdgeFact],
    operation: &str,
    operator: &str,
    program: &str,
    target: &str,
) -> bool {
    facts.iter().any(|fact| {
        fact.relation == operation
            && fact.operator == operator
            && fact.program == program
            && fact.target == target
    })
}

fn engine(policy: &str) -> Abalone {
    Abalone::from_cedar_policy(policy).expect("policy compiles")
}

fn manual_occurrence(command_index: Option<usize>, program: &str) -> CanonicalOccurrence {
    CanonicalOccurrence {
        id: 0,
        command_index,
        parent: None,
        kind: CanonicalOccurrenceKind::Command,
        remote: false,
        unresolved: false,
        program: program.to_string(),
        effective_program: program.to_string(),
        delegated_program: String::new(),
        flags: Vec::new(),
        args: Vec::new(),
    }
}

fn manual_endpoint(
    graph: &mut CanonicalGraph,
    kind: CanonicalEndpointKind,
    owner: usize,
    value: &str,
) -> usize {
    graph.push_endpoint(abalone::CanonicalEndpoint {
        kind,
        owner: Some(owner),
        value: value.to_string(),
        unresolved: false,
    })
}

fn manual_provenance(
    graph: &mut CanonicalGraph,
    occurrence: usize,
    operator: &str,
    raw_target: &str,
) -> usize {
    graph.push_provenance(CanonicalProvenance {
        occurrence,
        operator: operator.to_string(),
        raw_target: raw_target.to_string(),
        remote: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn manual_edge(
    graph: &mut CanonicalGraph,
    occurrence: usize,
    operation: CanonicalOperation,
    source: usize,
    target: usize,
    mode: CanonicalAccessMode,
    certainty: CanonicalCertainty,
    operator: &str,
    raw_target: &str,
) {
    let provenance = manual_provenance(graph, occurrence, operator, raw_target);
    graph.push_edge(abalone::CanonicalEdge {
        operation,
        source,
        target,
        provenance,
        mode,
        append: mode == CanonicalAccessMode::Append,
        certainty,
        unresolved: certainty == CanonicalCertainty::Unresolved,
        remote: false,
    });
}

#[test]
fn parser_retains_pipeline_and_redirect_operator_identity() {
    let program = parse_script("echo a | cat |& tee out", ShellDialect::Bash).unwrap();
    let IrStatement::List(list) = &program.statements[0] else {
        panic!("expected statement list: {:?}", program.statements[0]);
    };
    assert_eq!(
        list.first.pipes,
        vec![IrPipelineOp::Pipe, IrPipelineOp::PipeBoth]
    );
    assert_eq!(list.first.elements.len(), 3);
    let json = program.canonical_serialize();
    assert!(json.contains("\"pipes\":[\"Pipe\",\"PipeBoth\"]"), "{json}");
    assert_eq!(IrProgramRoundTrip::round(&program), program);

    let redirects = parse_script(
        "echo ok >| out; echo ok 2>|err; cat <> in; cat 2<>both",
        ShellDialect::Bash,
    )
    .unwrap();
    let mut kinds = Vec::new();
    for statement in &redirects.statements {
        if let IrStatement::List(list) = statement {
            let mut pipelines = vec![&list.first];
            pipelines.extend(list.rest.iter().map(|(_, pipeline)| pipeline));
            for pipeline in pipelines {
                for element in &pipeline.elements {
                    if let abalone::IrPipelineElement::Command(command) = element {
                        for redirect in &command.redirects {
                            kinds.push((redirect.kind, redirect.fd));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        kinds,
        vec![
            (RedirectKind::StdoutClobber, None),
            (RedirectKind::StdoutClobber, Some(2)),
            (RedirectKind::ReadWrite, None),
            (RedirectKind::ReadWrite, Some(2)),
        ]
    );
}

struct IrProgramRoundTrip;

impl IrProgramRoundTrip {
    fn round(program: &abalone::IrProgram) -> abalone::IrProgram {
        abalone::IrProgram::from_canonical_json(&program.canonical_serialize()).unwrap()
    }
}

#[test]
fn dialect_restrictions_preserve_operator_compatibility() {
    for dialect in [
        ShellDialect::Sh,
        ShellDialect::Dash,
        ShellDialect::Ash,
        ShellDialect::Ksh,
        ShellDialect::Mksh,
        ShellDialect::Fish,
    ] {
        let error = parse_script("echo a |& cat", dialect).unwrap_err();
        assert!(
            error.message.contains("|&") && error.message.contains("not supported"),
            "{dialect}: {error}"
        );
    }
    for dialect in [
        ShellDialect::Sh,
        ShellDialect::Bash,
        ShellDialect::Zsh,
        ShellDialect::Dash,
        ShellDialect::Ash,
        ShellDialect::Ksh,
        ShellDialect::Mksh,
    ] {
        assert!(
            parse_script("echo a >| out", dialect).is_ok(),
            "{dialect}: >|"
        );
        assert!(parse_script("cat <> in", dialect).is_ok(), "{dialect}: <>");
    }
    // Bash and Zsh are the modeled combined-output pipe dialects; ksh/mksh
    // reject `|&` rather than silently equating it with Bash semantics.
    assert!(parse_script("echo a |& cat", ShellDialect::Bash).is_ok());
    assert!(parse_script("echo a |& cat", ShellDialect::Zsh).is_ok());
    for dialect in [ShellDialect::Ksh, ShellDialect::Mksh] {
        assert!(parse_script("echo a |& cat", dialect).is_err());
    }
    for script in [
        "echo a >| out",
        "cat <> in",
        "trap 'echo hi >| out' EXIT",
        "trap 'cat <> in' EXIT",
    ] {
        let error = parse_script(script, ShellDialect::Fish).unwrap_err();
        assert!(
            error.message.contains("not supported in fish"),
            "{script}: {error}"
        );
    }
    assert!(parse_script("echo a | cat", ShellDialect::Fish).is_ok());
}

#[test]
fn canonical_json_rejects_lost_connector_identity_and_accepts_legacy_single_stage() {
    let program = parse_script("echo a | cat", ShellDialect::Sh).unwrap();
    let json = program.canonical_serialize();
    let legacy = json.replace(",\"pipes\":[\"Pipe\"]", "");
    assert_ne!(legacy, json);
    let error = abalone::IrProgram::from_canonical_json(&legacy).unwrap_err();
    assert!(
        error.message.contains("invalid canonical IR JSON")
            && error.message.contains("connector operator"),
        "{error}"
    );

    let malformed = json.replace("\"pipes\":[\"Pipe\"]", "\"pipes\":[]");
    let error = abalone::IrProgram::from_canonical_json(&malformed).unwrap_err();
    assert!(error.message.contains("connector operator"), "{error}");

    let single = parse_script("echo a", ShellDialect::Sh).unwrap();
    let single_json = single.canonical_serialize();
    let legacy_single = single_json.replace(",\"pipes\":[]", "");
    let decoded = abalone::IrProgram::from_canonical_json(&legacy_single)
        .expect("single-stage legacy pipeline remains valid");
    assert_eq!(decoded, single);
}

#[test]
fn canonical_writes_reads_and_append_distinguish_operators_and_commands() {
    let write = lower("echo hi > out", ShellDialect::Sh);
    assert!(has_fact(
        &all_facts(&write),
        "write",
        ">",
        "echo",
        "file:out"
    ));
    assert!(write
        .canonical
        .command_view(0)
        .operations
        .contains(&"write".to_string()));
    assert!(!write.canonical.command_view(0).incomplete);

    let clobber = lower("echo hi >| out", ShellDialect::Sh);
    assert!(has_fact(
        &all_facts(&clobber),
        "write",
        ">|",
        "echo",
        "file:out"
    ));
    assert!(!has_fact(
        &all_facts(&clobber),
        "write",
        ">",
        "echo",
        "file:out"
    ));

    let append = lower("echo hi >> out", ShellDialect::Sh);
    let append_fact = all_facts(&append)
        .into_iter()
        .find(|fact| fact.relation == "write" && fact.operator == ">>")
        .expect("append edge");
    assert!(append_fact.append);
    assert_eq!(append_fact.access, "append");

    let read_write = lower("cat <> in", ShellDialect::Sh);
    let facts = all_facts(&read_write);
    assert!(facts.iter().any(|fact| {
        fact.relation == "read"
            && fact.operator == "<>"
            && fact.program == "cat"
            && fact.source == "file:in"
    }));
    assert!(has_fact(&facts, "write", "<>", "cat", "file:in"));
    assert!(facts.iter().any(|fact| {
        fact.relation == "write"
            && fact.operator == "<>"
            && fact.access == "read_write"
            && !fact.append
    }));

    let command_writes = lower("tee out; tee -a log > redirect", ShellDialect::Sh);
    assert!(has_fact(
        &all_facts(&command_writes),
        "write",
        "command",
        "tee",
        "file:out"
    ));
    assert!(all_facts(&command_writes).iter().any(|fact| {
        fact.relation == "write"
            && fact.operator == "command"
            && fact.program == "tee"
            && fact.target == "file:log"
            && fact.append
    }));
    assert!(has_fact(
        &all_facts(&command_writes),
        "write",
        ">",
        "tee",
        "file:redirect"
    ));
}

#[test]
fn descriptor_duplication_snapshots_current_bindings_and_close_is_not_write() {
    let before = lower("echo hi 2>&1 1>out", ShellDialect::Bash);
    let before_facts = all_facts(&before);
    let dup_before = before_facts
        .iter()
        .find(|fact| fact.operator == "2>&")
        .expect("duplicate edge");
    assert_eq!(dup_before.source, "stdout");
    assert_eq!(dup_before.target, "stderr");
    assert_eq!(dup_before.relation, "modify");
    assert_eq!(dup_before.access, "duplicate");
    assert!(has_fact(&before_facts, "write", "1>", "echo", "file:out"));

    let after = lower("echo hi 1>out 2>&1", ShellDialect::Bash);
    let after_facts = all_facts(&after);
    let dup_after = after_facts
        .iter()
        .find(|fact| fact.operator == "2>&")
        .expect("duplicate edge after redirect");
    assert_eq!(dup_after.source, "file:out");
    assert_eq!(dup_after.target, "stderr");

    let close = lower("echo hi 2>&-", ShellDialect::Bash);
    let close_facts = all_facts(&close);
    let close_fact = close_facts
        .iter()
        .find(|fact| fact.operator == "2>&-")
        .expect("close edge");
    assert_eq!(close_fact.relation, "modify");
    assert_eq!(close_fact.access, "close");
    assert_eq!(close_fact.target, "closed");
    assert!(close_facts.iter().all(|fact| fact.relation != "write"));
    assert!(!close.intents[0].has_file_write());
}

#[test]
fn pipe_and_pipe_both_connect_expected_streams_and_override_certainty() {
    let plain = lower("echo hi | cat", ShellDialect::Sh);
    let plain_facts = all_facts(&plain);
    assert!(plain_facts.iter().any(|fact| {
        fact.relation == "stream_transfer"
            && fact.operator == "|"
            && fact.source == "stdout"
            && fact.target == "stdin"
    }));
    assert!(!plain_facts.iter().any(|fact| fact.operator == "|&"));

    let both = lower("echo hi |& cat", ShellDialect::Bash);
    let both_facts = all_facts(&both);
    assert!(both_facts.iter().any(|fact| {
        fact.relation == "stream_transfer"
            && fact.operator == "|&"
            && fact.source == "stdout"
            && fact.target == "stdin"
    }));
    assert!(both_facts.iter().any(|fact| {
        fact.relation == "stream_transfer"
            && fact.operator == "|&"
            && fact.source == "stderr"
            && fact.target == "stdin"
    }));

    // A consumer redirect overrides stdin; the pipe route must not be treated
    // as fully known connectivity.
    let overridden = lower("echo hi | cat < in", ShellDialect::Sh);
    let overridden_facts = all_facts(&overridden);
    let pipe_fact = overridden_facts
        .iter()
        .find(|fact| fact.operator == "|")
        .expect("pipe edge");
    assert_eq!(pipe_fact.certainty, "possible");
    let consumer_view = overridden.canonical.command_view(1);
    assert!(consumer_view.edges.iter().any(|fact| fact.operator == "|"));
    assert!(consumer_view.incomplete);
}

#[test]
fn substitutions_here_inputs_and_compounds_have_typed_canonical_endpoints() {
    let command_sub = lower("echo \"$(cat file)\"", ShellDialect::Bash);
    let facts = all_facts(&command_sub);
    assert!(facts.iter().any(|fact| {
        fact.operator == "$(...)"
            && fact.relation == "stream_transfer"
            && fact.target.starts_with("command_substitution:")
    }));
    let outer_index = command_sub
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("outer echo intent");
    let outer_view = command_sub.canonical.command_view(outer_index);
    assert!(outer_view.operations.contains(&"read".to_string()));
    assert!(outer_view
        .operations
        .contains(&"stream_transfer".to_string()));
    assert!(outer_view.operators.contains(&"$(...)".to_string()));

    let process_in = lower("cat <(echo hi)", ShellDialect::Bash);
    assert!(all_facts(&process_in).iter().any(|fact| {
        fact.operator == "<(...)" && fact.target.starts_with("process_substitution_input:")
    }));

    let process_out = lower("echo hi > >(cat)", ShellDialect::Bash);
    let process_facts = all_facts(&process_out);
    assert!(process_facts.iter().any(|fact| {
        fact.operator == ">(...)"
            && fact.source.starts_with("process_substitution_output:")
            && fact.target == "stdin"
    }));

    let here_string = lower("cat <<< hi", ShellDialect::Bash);
    let here_facts = all_facts(&here_string);
    assert!(here_facts.iter().any(|fact| {
        fact.relation == "stream_transfer"
            && fact.operator == "<<<"
            && fact.source.starts_with("here_string:")
            && fact.target == "stdin"
    }));
    assert!(here_facts.iter().all(|fact| fact.relation != "write"));

    let heredoc = lower("cat <<EOF\nbody\nEOF\n", ShellDialect::Bash);
    let heredoc_facts = all_facts(&heredoc);
    assert!(heredoc_facts.iter().any(|fact| {
        fact.relation == "stream_transfer"
            && fact.operator == "<<"
            && fact.source.starts_with("here_document:")
            && fact.target == "stdin"
    }));

    let process_redirect = lower("printf hi > >(cat)", ShellDialect::Bash);
    let process_redirect_endpoint = process_redirect
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
        .expect("process substitution output endpoint");
    let process_redirect_stdout = process_redirect
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.program == "printf")
        .and_then(|occurrence| {
            process_redirect
                .canonical
                .endpoints()
                .iter()
                .position(|endpoint| {
                    endpoint.kind == CanonicalEndpointKind::Stream
                        && endpoint.owner == Some(occurrence.id)
                        && endpoint.value == "1"
                })
        })
        .expect("process redirect stdout endpoint");
    assert!(process_redirect.canonical.edges().iter().any(|edge| {
        edge.operation == CanonicalOperation::StreamTransfer
            && edge.source == process_redirect_stdout
            && edge.target == process_redirect_endpoint
    }));
    assert!(process_redirect.canonical.edges().iter().any(|edge| {
        edge.operation == CanonicalOperation::StreamTransfer
            && edge.source == process_redirect_endpoint
    }));
    let multiple_process_redirect = lower("printf hi > >(cat) 2> >(wc)", ShellDialect::Bash);
    let mut process_programs = Vec::new();
    for (endpoint_id, endpoint) in multiple_process_redirect
        .canonical
        .endpoints()
        .iter()
        .enumerate()
    {
        if endpoint.kind != CanonicalEndpointKind::ProcessSubstitutionOutput {
            continue;
        }
        if let Some(child) = multiple_process_redirect
            .canonical
            .edges()
            .iter()
            .filter(|edge| edge.source == endpoint_id)
            .filter_map(|edge| {
                multiple_process_redirect
                    .canonical
                    .endpoints()
                    .get(edge.target)
                    .and_then(|endpoint| endpoint.owner)
            })
            .find_map(|owner| {
                multiple_process_redirect
                    .canonical
                    .occurrences()
                    .get(owner)
                    .filter(|occurrence| occurrence.kind == CanonicalOccurrenceKind::Command)
                    .map(|occurrence| occurrence.program.clone())
            })
        {
            process_programs.push(child);
        }
    }
    assert!(process_programs.iter().any(|program| program == "cat"));
    assert!(process_programs.iter().any(|program| program == "wc"));
    let mixed_process_path = lower("printf hi > /tmp/log.>(cat)", ShellDialect::Bash);
    let mixed_process_stdout = mixed_process_path
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.program == "printf")
        .and_then(|occurrence| {
            mixed_process_path
                .canonical
                .endpoints()
                .iter()
                .position(|endpoint| {
                    endpoint.kind == CanonicalEndpointKind::Stream
                        && endpoint.owner == Some(occurrence.id)
                        && endpoint.value == "1"
                })
        })
        .expect("mixed process stdout");
    let mixed_process_endpoint = mixed_process_path
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
        .expect("mixed process endpoint");
    assert!(!mixed_process_path
        .canonical
        .edges()
        .iter()
        .any(|edge| edge.source == mixed_process_stdout && edge.target == mixed_process_endpoint));
    let mixed_process_printf = mixed_process_path
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("mixed process printf intent");
    let mixed_process_view = mixed_process_path
        .canonical
        .command_view(mixed_process_printf);
    assert!(mixed_process_view
        .edges
        .iter()
        .any(|fact| { fact.relation == "write" && fact.operator == ">" && fact.unresolved }));
    let combined_process = lower("printf hi &> >(cat)", ShellDialect::Bash);
    let combined_process_endpoint = combined_process
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
        .expect("combined process endpoint");
    assert!(combined_process.canonical.edges().iter().any(|edge| {
        edge.operation == CanonicalOperation::StreamTransfer
            && edge.target == combined_process_endpoint
    }));
    assert!(!combined_process
        .canonical
        .endpoints()
        .iter()
        .any(|endpoint| endpoint.kind == CanonicalEndpointKind::File));
    let nested_process = lower("echo \"$(printf hi > >(cat))\"", ShellDialect::Bash);
    let nested_process_printf = nested_process
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("nested process printf");
    let nested_process_occurrence = nested_process
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(nested_process_printf))
        .expect("nested process printf occurrence")
        .id;
    let nested_process_stdout = nested_process
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(nested_process_occurrence)
                && endpoint.value == "1"
        })
        .expect("nested process stdout");
    let nested_process_endpoint = nested_process
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
        .expect("nested process endpoint");
    assert!(
        nested_process.canonical.edges().iter().any(|edge| {
            edge.operation == CanonicalOperation::StreamTransfer
                && edge.source == nested_process_stdout
                && edge.target == nested_process_endpoint
        }),
        "nested command-substitution redirect must target its process substitution: {:?}",
        nested_process.canonical.edges()
    );
    let stale_process = lower(
        "printf x > >(wc); echo \"$(printf hi > >(cat))\"",
        ShellDialect::Bash,
    );
    let mut stale_process_programs = Vec::new();
    for endpoint_id in 0..stale_process.canonical.endpoints().len() {
        if stale_process.canonical.endpoints()[endpoint_id].kind
            != CanonicalEndpointKind::ProcessSubstitutionOutput
        {
            continue;
        }
        if let Some(program) = stale_process
            .canonical
            .edges()
            .iter()
            .filter(|edge| edge.source == endpoint_id)
            .filter_map(|edge| {
                stale_process
                    .canonical
                    .endpoints()
                    .get(edge.target)
                    .and_then(|endpoint| endpoint.owner)
            })
            .find_map(|owner| {
                stale_process
                    .canonical
                    .occurrences()
                    .get(owner)
                    .filter(|occurrence| occurrence.kind == CanonicalOccurrenceKind::Command)
                    .map(|occurrence| occurrence.program.clone())
            })
        {
            stale_process_programs.push(program);
        }
    }
    assert!(stale_process_programs
        .iter()
        .any(|program| program == "cat"));
    assert!(stale_process_programs.iter().any(|program| program == "wc"));
    for script in ["{ printf hi; } > >(cat)", "{ printf hi; } &> >(cat)"] {
        let compound_process = lower(script, ShellDialect::Bash);
        let process_endpoint = compound_process
            .canonical
            .endpoints()
            .iter()
            .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
            .unwrap_or_else(|| panic!("compound process endpoint missing for {script}"));
        assert!(
            compound_process
                .canonical
                .edges()
                .iter()
                .any(|edge| edge.target == process_endpoint),
            "compound redirect must target its process substitution for {script}: {:?}",
            compound_process.canonical.edges()
        );
        assert!(
            !compound_process
                .canonical
                .endpoints()
                .iter()
                .any(|endpoint| endpoint.kind == CanonicalEndpointKind::File),
            "compound process redirect must not create a file target for {script}: {:?}",
            compound_process.canonical.endpoints()
        );
    }
    let nested_target_contexts = lower("{ printf hi > >(cat); } > >(wc)", ShellDialect::Bash);
    let nested_target_endpoints: Vec<usize> = nested_target_contexts
        .canonical
        .endpoints()
        .iter()
        .enumerate()
        .filter(|(_, endpoint)| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
        .map(|(id, _)| id)
        .collect();
    assert_eq!(nested_target_endpoints.len(), 2);
    for endpoint in nested_target_endpoints {
        assert!(
            nested_target_contexts
                .canonical
                .edges()
                .iter()
                .any(|edge| edge.target == endpoint),
            "each nested redirect target context must record its own process substitution: {:?}",
            nested_target_contexts.canonical.edges()
        );
    }
    let inherited_fd0_output = lower(
        "echo \"$( { tee /dev/fd/0 >/dev/null 2>&-; } 0>&1 )\"",
        ShellDialect::Bash,
    );
    let inherited_fd0_tee = inherited_fd0_output
        .intents
        .iter()
        .position(|intent| intent.program == "tee")
        .expect("inherited fd0 tee");
    let inherited_fd0_view = inherited_fd0_output
        .canonical
        .command_view(inherited_fd0_tee);
    assert!(
        inherited_fd0_view.operators.contains(&"$(...)".to_string()),
        "inherited fd0 output alias must expose capture: {inherited_fd0_view:?}"
    );
    let inherited_fd2_input = lower(
        "printf x > >( { read -u 2 v </dev/null; } 2<&0 )",
        ShellDialect::Bash,
    );
    let inherited_fd2_read = inherited_fd2_input
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("inherited fd2 read");
    let inherited_fd2_view = inherited_fd2_input
        .canonical
        .command_view(inherited_fd2_read);
    assert!(
        inherited_fd2_view.operators.contains(&">(...)".to_string()),
        "inherited fd2 input alias must expose process input: {inherited_fd2_view:?}"
    );
    let unresolved_group = lower(
        "echo \"$( { printf hi 3>&-; } 3>&1 1>&9 )\"",
        ShellDialect::Bash,
    );
    let unresolved_group_printf = unresolved_group
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("unresolved group printf");
    let unresolved_group_view = unresolved_group
        .canonical
        .command_view(unresolved_group_printf);
    assert!(
        !unresolved_group_view
            .operators
            .contains(&"$(...)".to_string()),
        "unresolved group route must not reconnect to captured stdout: {unresolved_group_view:?}"
    );
    let readwrite_process = lower("cat <> <(printf hi)", ShellDialect::Bash);
    let readwrite_process_endpoint = readwrite_process
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionInput)
        .expect("read-write process endpoint");
    assert!(
        readwrite_process
            .canonical
            .edges()
            .iter()
            .any(|edge| edge.source == readwrite_process_endpoint
                || edge.target == readwrite_process_endpoint),
        "read-write process redirect must stay connected: {:?}",
        readwrite_process.canonical.edges()
    );
    assert!(
        !readwrite_process
            .canonical
            .endpoints()
            .iter()
            .any(|endpoint| endpoint.kind == CanonicalEndpointKind::File),
        "read-write process redirect must not invent a file target: {:?}",
        readwrite_process.canonical.endpoints()
    );
    let nested_inherited_direction = lower(
        "echo \"$( { { tee /dev/fd/0 >/dev/null 2>&-; }; } 0>&1 )\"",
        ShellDialect::Bash,
    );
    let nested_inherited_tee = nested_inherited_direction
        .intents
        .iter()
        .position(|intent| intent.program == "tee")
        .expect("nested inherited tee");
    let nested_inherited_view = nested_inherited_direction
        .canonical
        .command_view(nested_inherited_tee);
    assert!(
        nested_inherited_view
            .operators
            .contains(&"$(...)".to_string()),
        "nested inherited fd0 output alias must expose capture: {nested_inherited_view:?}"
    );
    let pipeline_group = lower("printf x | { cat; }", ShellDialect::Bash);
    let pipeline_cat = pipeline_group
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("pipeline group cat");
    let pipeline_cat_occurrence = pipeline_group
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(pipeline_cat))
        .expect("pipeline group cat occurrence");
    let pipeline_group_occurrence = pipeline_cat_occurrence
        .parent
        .expect("pipeline cat parent group");
    let pipeline_printf = pipeline_group
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("pipeline printf");
    let pipeline_printf_occurrence = pipeline_group
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(pipeline_printf))
        .expect("pipeline printf occurrence")
        .id;
    let pipeline_endpoint = |owner: usize, value: &str| {
        pipeline_group
            .canonical
            .endpoints()
            .iter()
            .position(|endpoint| {
                endpoint.kind == CanonicalEndpointKind::Stream
                    && endpoint.owner == Some(owner)
                    && endpoint.value == value
            })
            .unwrap_or_else(|| panic!("missing pipeline endpoint {owner}:{value}"))
    };
    let producer_stdout = pipeline_endpoint(pipeline_printf_occurrence, "1");
    let group_stdin = pipeline_endpoint(pipeline_group_occurrence, "0");
    let cat_stdin = pipeline_endpoint(pipeline_cat_occurrence.id, "0");
    assert!(
        pipeline_group.canonical.edges().iter().any(|edge| {
            edge.source == producer_stdout
                && edge.target == group_stdin
                && edge.operation == CanonicalOperation::StreamTransfer
        }) && pipeline_group.canonical.edges().iter().any(|edge| {
            edge.source == group_stdin
                && edge.target == cat_stdin
                && edge.operation == CanonicalOperation::StreamTransfer
        }),
        "pipeline-installed group stdin must stay input-directed: {:?}",
        pipeline_group.canonical.edges()
    );
    let shadowed_route = lower("{ { printf hi; } 3>&9 1>&3; } 3>out", ShellDialect::Bash);
    let shadowed_printf = shadowed_route
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("shadowed route printf");
    let shadowed_occurrence = shadowed_route
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(shadowed_printf))
        .expect("shadowed printf occurrence")
        .id;
    let mut shadowed_reachable: Vec<usize> = shadowed_route
        .canonical
        .endpoints()
        .iter()
        .enumerate()
        .filter(|(_, endpoint)| endpoint.owner == Some(shadowed_occurrence))
        .map(|(id, _)| id)
        .collect();
    let mut shadowed_seen = HashSet::new();
    let mut shadowed_file_out = None;
    while let Some(endpoint) = shadowed_reachable.pop() {
        if !shadowed_seen.insert(endpoint) {
            continue;
        }
        if let Some(target) = shadowed_route.canonical.endpoints().get(endpoint) {
            if target.kind == CanonicalEndpointKind::File && target.value == "out" {
                shadowed_file_out = Some(endpoint);
                break;
            }
        }
        for edge in shadowed_route.canonical.edges() {
            if edge.source == endpoint
                && matches!(
                    edge.operation,
                    CanonicalOperation::StreamTransfer
                        | CanonicalOperation::Read
                        | CanonicalOperation::Write
                )
            {
                shadowed_reachable.push(edge.target);
            }
        }
    }
    assert!(
        shadowed_file_out.is_none(),
        "shadowed unresolved descriptor must not recover outer file route: {:?}",
        shadowed_route.canonical.edges()
    );
    let compound_readwrite = lower("{ cat; } <> <(printf hi)", ShellDialect::Bash);
    let compound_readwrite_cat = compound_readwrite
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("compound read-write cat");
    let compound_readwrite_process = compound_readwrite
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionInput)
        .expect("compound read-write process endpoint");
    let compound_readwrite_cat_occurrence = compound_readwrite
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(compound_readwrite_cat))
        .expect("compound read-write cat occurrence")
        .id;
    let compound_readwrite_cat_stdin = compound_readwrite
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(compound_readwrite_cat_occurrence)
                && endpoint.value == "0"
        })
        .expect("compound read-write cat stdin");
    let mut compound_readwrite_reachable = vec![compound_readwrite_process];
    let mut compound_readwrite_seen = HashSet::new();
    let mut compound_readwrite_connected = false;
    while let Some(endpoint) = compound_readwrite_reachable.pop() {
        if endpoint == compound_readwrite_cat_stdin {
            compound_readwrite_connected = true;
            break;
        }
        if !compound_readwrite_seen.insert(endpoint) {
            continue;
        }
        for edge in compound_readwrite.canonical.edges() {
            if edge.source == endpoint && edge.operation == CanonicalOperation::StreamTransfer {
                compound_readwrite_reachable.push(edge.target);
            }
        }
    }
    assert!(
        compound_readwrite_connected,
        "compound read-write process redirect must connect process input to cat stdin: {:?}",
        compound_readwrite.canonical.edges()
    );
    let inherited_nonstandard = lower(
        "printf x > >( { read -u 3 v </dev/null; } 3<&0 )",
        ShellDialect::Bash,
    );
    let inherited_nonstandard_read = inherited_nonstandard
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("inherited nonstandard read");
    let inherited_nonstandard_view = inherited_nonstandard
        .canonical
        .command_view(inherited_nonstandard_read);
    assert!(
        inherited_nonstandard_view
            .operators
            .contains(&">(...)".to_string()),
        "inherited nonstandard fd alias must remain visible: {inherited_nonstandard_view:?}"
    );
    let nested_inherited_nonstandard = lower(
        "printf x > >( { { read -u 3 v </dev/null; }; } 3<&0 )",
        ShellDialect::Bash,
    );
    let nested_inherited_read = nested_inherited_nonstandard
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("nested inherited read");
    let nested_inherited_view = nested_inherited_nonstandard
        .canonical
        .command_view(nested_inherited_read);
    assert!(
        nested_inherited_view
            .operators
            .contains(&">(...)".to_string()),
        "nested inherited nonstandard fd must stay visible: {nested_inherited_view:?}"
    );
    let closed_alias_shadow = lower(
        "printf x > >( { { read -u 3 v </dev/null; } 3<&-; } 3<&0 )",
        ShellDialect::Bash,
    );
    let closed_alias_read = closed_alias_shadow
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("closed alias read");
    let closed_alias_view = closed_alias_shadow
        .canonical
        .command_view(closed_alias_read);
    assert!(
        !closed_alias_view.operators.contains(&">(...)".to_string()),
        "closed local descriptor must shadow inherited process input: {closed_alias_view:?}"
    );
    let nested_readwrite_output = lower("{ { printf x; }; } 1<>out", ShellDialect::Bash);
    let nested_readwrite_printf = nested_readwrite_output
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("nested read-write printf");
    let nested_readwrite_occurrence = nested_readwrite_output
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(nested_readwrite_printf))
        .expect("nested read-write printf occurrence")
        .id;
    let nested_readwrite_stdout = nested_readwrite_output
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(nested_readwrite_occurrence)
                && endpoint.value == "1"
        })
        .expect("nested read-write stdout");
    let nested_readwrite_file = nested_readwrite_output
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::File && endpoint.value == "out"
        })
        .expect("nested read-write file");
    let mut nested_readwrite_reachable = vec![nested_readwrite_stdout];
    let mut nested_readwrite_seen = HashSet::new();
    let mut nested_readwrite_connected = false;
    while let Some(endpoint) = nested_readwrite_reachable.pop() {
        if endpoint == nested_readwrite_file {
            nested_readwrite_connected = true;
            break;
        }
        if !nested_readwrite_seen.insert(endpoint) {
            continue;
        }
        for edge in nested_readwrite_output.canonical.edges() {
            if edge.source == endpoint
                && matches!(
                    edge.operation,
                    CanonicalOperation::StreamTransfer | CanonicalOperation::Write
                )
            {
                nested_readwrite_reachable.push(edge.target);
            }
        }
    }
    assert!(
        nested_readwrite_connected,
        "nested compound read-write must preserve stdout-to-file connectivity: {:?}",
        nested_readwrite_output.canonical.edges()
    );
    let rebound_readwrite = lower(
        "printf x > >( { read -u 1 v </dev/null; } 1<>a 1<&0 )",
        ShellDialect::Bash,
    );
    let rebound_readwrite_read = rebound_readwrite
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("rebound read-write read");
    let rebound_readwrite_view = rebound_readwrite
        .canonical
        .command_view(rebound_readwrite_read);
    assert!(
        rebound_readwrite_view
            .operators
            .contains(&">(...)".to_string()),
        "rebound input alias must clear stale read-write capability: {rebound_readwrite_view:?}"
    );
    let self_dup_readwrite = lower("{ printf x; } 1<>out 1<&1", ShellDialect::Bash);
    let self_dup_printf = self_dup_readwrite
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("self-dup read-write printf");
    let self_dup_view = self_dup_readwrite.canonical.command_view(self_dup_printf);
    assert!(
        self_dup_view
            .edges
            .iter()
            .any(|fact| fact.relation == "write" && fact.target == "file:out"),
        "ordinary self-duplication must preserve read-write output route: {self_dup_view:?}"
    );
    let multi_readwrite = lower("{ printf x; printf y; } 1<>out", ShellDialect::Bash);
    for (index, intent) in multi_readwrite.intents.iter().enumerate() {
        if intent.program != "printf" {
            continue;
        }
        let view = multi_readwrite.canonical.command_view(index);
        assert!(
            view.edges
                .iter()
                .any(|fact| fact.relation == "write" && fact.target == "file:out"),
            "multi-child read-write connector must preserve output route: {view:?}"
        );
    }
    let inherited_readwrite = lower("{ read -u 3 v; } 3<>in", ShellDialect::Bash);
    let inherited_readwrite_read = inherited_readwrite
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("inherited read-write read");
    let inherited_readwrite_view = inherited_readwrite
        .canonical
        .command_view(inherited_readwrite_read);
    assert!(
        inherited_readwrite_view
            .edges
            .iter()
            .any(|fact| fact.operator == "3<>" && fact.source == "file:in"),
        "inherited nonstandard read-write descriptor must stay readable: {inherited_readwrite_view:?}"
    );
    let overwritten_readwrite = lower("{ printf x; } 1<>a >b", ShellDialect::Bash);
    let overwritten_readwrite_printf = overwritten_readwrite
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("overwritten read-write printf");
    let overwritten_readwrite_occurrence = overwritten_readwrite
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(overwritten_readwrite_printf))
        .expect("overwritten read-write printf occurrence")
        .id;
    let overwritten_readwrite_stdout = overwritten_readwrite
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(overwritten_readwrite_occurrence)
                && endpoint.value == "1"
        })
        .expect("overwritten read-write stdout");
    let overwritten_readwrite_file = overwritten_readwrite
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::File && endpoint.value == "a")
        .expect("overwritten read-write file");
    let mut overwritten_readwrite_reachable = vec![overwritten_readwrite_file];
    let mut overwritten_readwrite_seen = HashSet::new();
    let mut overwritten_readwrite_reconnected = false;
    while let Some(endpoint) = overwritten_readwrite_reachable.pop() {
        if endpoint == overwritten_readwrite_stdout {
            overwritten_readwrite_reconnected = true;
            break;
        }
        if !overwritten_readwrite_seen.insert(endpoint) {
            continue;
        }
        for edge in overwritten_readwrite.canonical.edges() {
            if edge.source == endpoint
                && matches!(
                    edge.operation,
                    CanonicalOperation::StreamTransfer | CanonicalOperation::Read
                )
            {
                overwritten_readwrite_reachable.push(edge.target);
            }
        }
    }
    assert!(
        !overwritten_readwrite_reconnected,
        "later redirect must clear stale read-write capability: {:?}",
        overwritten_readwrite.canonical.edges()
    );
    let closed_stdout_pipe_both = lower("printf x 1>&- |& cat", ShellDialect::Bash);
    let closed_stdout_printf = closed_stdout_pipe_both
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("closed stdout printf");
    let closed_stdout_view = closed_stdout_pipe_both
        .canonical
        .command_view(closed_stdout_printf);
    assert!(
        closed_stdout_view.edges.iter().any(|fact| {
            fact.operator == "2>&" && (fact.unresolved || fact.certainty == "unresolved")
        }),
        "implicit |& from closed stdout must stay unresolved: {closed_stdout_view:?}"
    );
    let readwrite_output = lower("{ printf x; } 1<>out", ShellDialect::Bash);
    let readwrite_output_printf = readwrite_output
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("read-write output printf");
    let readwrite_output_occurrence = readwrite_output
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(readwrite_output_printf))
        .expect("read-write output printf occurrence")
        .id;
    let readwrite_output_stdout = readwrite_output
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(readwrite_output_occurrence)
                && endpoint.value == "1"
        })
        .expect("read-write output stdout");
    let readwrite_output_file = readwrite_output
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::File && endpoint.value == "out"
        })
        .expect("read-write output file");
    let mut readwrite_output_reachable = vec![readwrite_output_stdout];
    let mut readwrite_output_seen = HashSet::new();
    let mut readwrite_output_connected = false;
    while let Some(endpoint) = readwrite_output_reachable.pop() {
        if endpoint == readwrite_output_file {
            readwrite_output_connected = true;
            break;
        }
        if !readwrite_output_seen.insert(endpoint) {
            continue;
        }
        for edge in readwrite_output.canonical.edges() {
            if edge.source == endpoint
                && matches!(
                    edge.operation,
                    CanonicalOperation::StreamTransfer | CanonicalOperation::Write
                )
            {
                readwrite_output_reachable.push(edge.target);
            }
        }
    }
    assert!(
        readwrite_output_connected,
        "compound read-write redirect must preserve stdout-to-file connectivity: {:?}",
        readwrite_output.canonical.edges()
    );
    let readwrite_process_output = lower("{ printf x; } 1<> >(cat)", ShellDialect::Bash);
    let readwrite_process_printf = readwrite_process_output
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("read-write process printf");
    let readwrite_process_occurrence = readwrite_process_output
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(readwrite_process_printf))
        .expect("read-write process printf occurrence")
        .id;
    let readwrite_process_stdout = readwrite_process_output
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(readwrite_process_occurrence)
                && endpoint.value == "1"
        })
        .expect("read-write process stdout");
    let readwrite_process_endpoint = readwrite_process_output
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
        .expect("read-write process endpoint");
    let mut readwrite_process_reachable = vec![readwrite_process_stdout];
    let mut readwrite_process_seen = HashSet::new();
    let mut readwrite_process_connected = false;
    while let Some(endpoint) = readwrite_process_reachable.pop() {
        if endpoint == readwrite_process_endpoint {
            readwrite_process_connected = true;
            break;
        }
        if !readwrite_process_seen.insert(endpoint) {
            continue;
        }
        for edge in readwrite_process_output.canonical.edges() {
            if edge.source == endpoint
                && matches!(
                    edge.operation,
                    CanonicalOperation::StreamTransfer | CanonicalOperation::Write
                )
            {
                readwrite_process_reachable.push(edge.target);
            }
        }
    }
    assert!(
        readwrite_process_connected,
        "compound read-write process redirect must preserve stdout-to-process connectivity: {:?}",
        readwrite_process_output.canonical.edges()
    );
    let nested_orphan_alias = lower(
        "for x in >( { { read -u 3 v </dev/null; }; } 3<&0 ); do :; done",
        ShellDialect::Bash,
    );
    let nested_orphan_read = nested_orphan_alias
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("nested orphan read");
    let nested_orphan_view = nested_orphan_alias
        .canonical
        .command_view(nested_orphan_read);
    assert!(
        nested_orphan_view.operators.contains(&">(...)".to_string()),
        "nested inherited alias must survive loop-word orphan analysis: {nested_orphan_view:?}"
    );
    let inherited_pipeline_stdout = lower("{ { printf x; } | cat; } 1<in", ShellDialect::Bash);
    let inherited_pipeline_printf = inherited_pipeline_stdout
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("inherited pipeline stdout printf");
    let inherited_pipeline_cat = inherited_pipeline_stdout
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("inherited pipeline stdout cat");
    let inherited_pipeline_printf_occurrence = inherited_pipeline_stdout
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(inherited_pipeline_printf))
        .expect("inherited pipeline printf occurrence")
        .id;
    let inherited_pipeline_cat_occurrence = inherited_pipeline_stdout
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(inherited_pipeline_cat))
        .expect("inherited pipeline cat occurrence")
        .id;
    let inherited_pipeline_stdout_endpoint = inherited_pipeline_stdout
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(inherited_pipeline_printf_occurrence)
                && endpoint.value == "1"
        })
        .expect("inherited pipeline printf stdout");
    let inherited_pipeline_stdin_endpoint = inherited_pipeline_stdout
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(inherited_pipeline_cat_occurrence)
                && endpoint.value == "0"
        })
        .expect("inherited pipeline cat stdin");
    let mut inherited_pipeline_reachable = vec![inherited_pipeline_stdout_endpoint];
    let mut inherited_pipeline_seen = HashSet::new();
    let mut inherited_pipeline_connected = false;
    while let Some(endpoint) = inherited_pipeline_reachable.pop() {
        if endpoint == inherited_pipeline_stdin_endpoint {
            inherited_pipeline_connected = true;
            break;
        }
        if !inherited_pipeline_seen.insert(endpoint) {
            continue;
        }
        for edge in inherited_pipeline_stdout.canonical.edges() {
            if edge.source == endpoint && edge.operation == CanonicalOperation::StreamTransfer {
                inherited_pipeline_reachable.push(edge.target);
            }
        }
    }
    assert!(
        inherited_pipeline_connected,
        "pipeline-installed stdout must reset inherited input direction: {:?}",
        inherited_pipeline_stdout.canonical.edges()
    );
    let ordinary_pipe_both = lower("printf hi |& wc", ShellDialect::Bash);
    assert!(
        !ordinary_pipe_both.canonical.incomplete,
        "ordinary |& pipeline must stay complete: {:?}",
        ordinary_pipe_both.canonical.edges()
    );
    let implicit_descriptor_target = lower("printf hi >out |& wc", ShellDialect::Bash);
    let implicit_descriptor_view = implicit_descriptor_target.canonical.command_view(0);
    assert!(implicit_descriptor_view
        .operation_target_records
        .iter()
        .all(|record| record.target.as_ref() != "1"));
    assert!(implicit_descriptor_view
        .operation_target_records
        .iter()
        .any(|record| record.target.as_ref() == "out"));
    let implicit_stderr_destination = lower("printf hi > >(cat) |& wc", ShellDialect::Bash);
    let implicit_stderr_process = implicit_stderr_destination
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
        .expect("implicit stderr process endpoint");
    let implicit_stderr_printf = implicit_stderr_destination
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("implicit stderr printf");
    let implicit_stderr_printf_occurrence = implicit_stderr_destination
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(implicit_stderr_printf))
        .expect("implicit stderr printf occurrence")
        .id;
    let implicit_stderr_fds: Vec<usize> = implicit_stderr_destination
        .canonical
        .endpoints()
        .iter()
        .enumerate()
        .filter(|(_, endpoint)| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(implicit_stderr_printf_occurrence)
                && endpoint.value == "2"
        })
        .map(|(id, _)| id)
        .collect();
    assert!(
        implicit_stderr_destination
            .canonical
            .edges()
            .iter()
            .any(|edge| implicit_stderr_fds.contains(&edge.source)
                && edge.target == implicit_stderr_process),
        "implicit |& must connect stderr to the redirected process destination: {:?}",
        implicit_stderr_destination.canonical.edges()
    );
    let trap_process = lower("trap - EXIT > >(cat)", ShellDialect::Bash);
    let trap_process_endpoint = trap_process
        .canonical
        .endpoints()
        .iter()
        .position(|endpoint| endpoint.kind == CanonicalEndpointKind::ProcessSubstitutionOutput)
        .expect("trap process endpoint");
    assert!(
        trap_process
            .canonical
            .edges()
            .iter()
            .any(|edge| edge.target == trap_process_endpoint),
        "trap redirect must target its process substitution: {:?}",
        trap_process.canonical.edges()
    );
    assert!(
        !trap_process
            .canonical
            .endpoints()
            .iter()
            .any(|endpoint| endpoint.kind == CanonicalEndpointKind::File),
        "trap process redirect must not create a file target: {:?}",
        trap_process.canonical.endpoints()
    );
    let pipeline_input_alias = lower(
        "printf data > >( { printf x | read -u 3 line 3<&0 </dev/null; } )",
        ShellDialect::Bash,
    );
    let pipeline_input_read = pipeline_input_alias
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("pipeline input read");
    let pipeline_input_view = pipeline_input_alias
        .canonical
        .command_view(pipeline_input_read);
    assert!(
        !pipeline_input_view
            .operators
            .contains(&">(...)".to_string()),
        "pipeline input alias must not inherit enclosing process input: {pipeline_input_view:?}"
    );
    let final_direction = lower(
        "echo \"$( { printf hi 3<&0 3>&1 >/dev/null; } 1>&1 )\"",
        ShellDialect::Bash,
    );
    let final_direction_printf = final_direction
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("final direction printf");
    let final_direction_view = final_direction
        .canonical
        .command_view(final_direction_printf);
    assert!(
        final_direction_view
            .operators
            .contains(&"$(...)".to_string()),
        "final output alias direction must preserve capture: {final_direction_view:?}"
    );
    let local_snapshot = lower(
        "echo \"$( { { printf hi 1>&3 2>&-; } 3>&2 2>&1; } )\"",
        ShellDialect::Bash,
    );
    let local_snapshot_printf = local_snapshot
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("local snapshot printf");
    let local_snapshot_view = local_snapshot.canonical.command_view(local_snapshot_printf);
    assert!(
        !local_snapshot_view
            .operators
            .contains(&"$(...)".to_string()),
        "local snapshot must not reconnect saved stderr to captured stdout: {local_snapshot_view:?}"
    );
    let self_duplicate = lower(
        "echo \"$( { { printf hi 1>&3 2>&-; } 3>&2 2>&1 2>&2; } )\"",
        ShellDialect::Bash,
    );
    let self_duplicate_printf = self_duplicate
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("self duplicate printf");
    let self_duplicate_view = self_duplicate.canonical.command_view(self_duplicate_printf);
    assert!(
        !self_duplicate_view
            .operators
            .contains(&"$(...)".to_string()),
        "self-duplicate must preserve the saved stderr rebound slot: {self_duplicate_view:?}"
    );
    let explicit_fd0_output = lower(
        "echo \"$( { tee /dev/fd/0 0>&3 >/dev/null 2>&-; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let explicit_fd0_tee = explicit_fd0_output
        .intents
        .iter()
        .position(|intent| intent.program == "tee")
        .expect("explicit fd0 tee");
    let explicit_fd0_view = explicit_fd0_output.canonical.command_view(explicit_fd0_tee);
    assert!(
        explicit_fd0_view.operators.contains(&"$(...)".to_string()),
        "explicit fd0 output direction must retain capture exposure: {explicit_fd0_view:?}"
    );
    let implicit_pipe_both = lower("{ printf hi 2<&0 1>&3 |& cat; } 3>&1", ShellDialect::Bash);
    let implicit_pipe_both_printf = implicit_pipe_both
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("implicit pipe-both printf");
    let implicit_pipe_both_view = implicit_pipe_both
        .canonical
        .command_view(implicit_pipe_both_printf);
    assert!(
        !implicit_pipe_both_view
            .operators
            .contains(&">(...)".to_string()),
        "implicit |& must clear stale stderr input direction: {implicit_pipe_both_view:?}"
    );
    let implicit_pipe_both_occurrence = implicit_pipe_both
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| occurrence.command_index == Some(implicit_pipe_both_printf))
        .expect("implicit pipe-both printf occurrence")
        .id;
    let implicit_pipe_both_stderr_fd: Vec<usize> = implicit_pipe_both
        .canonical
        .endpoints()
        .iter()
        .enumerate()
        .filter(|(_, endpoint)| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(implicit_pipe_both_occurrence)
                && endpoint.value == "2"
        })
        .map(|(id, _)| id)
        .collect();
    assert!(
        implicit_pipe_both.canonical.edges().iter().any(|edge| {
            implicit_pipe_both_stderr_fd.contains(&edge.source)
                && implicit_pipe_both
                    .canonical
                    .endpoints()
                    .get(edge.target)
                    .is_some_and(|endpoint| {
                        endpoint.value == "1"
                            && endpoint.owner != Some(implicit_pipe_both_occurrence)
                    })
        }),
        "implicit |& must route the rebound stderr slot toward group stdout: {:?}",
        implicit_pipe_both.canonical.edges()
    );
    let combined_network = lower("printf hi &>/dev/tcp/example.com/80", ShellDialect::Bash);
    let combined_network_view = combined_network.canonical.command_view(0);
    assert!(combined_network_view
        .operation_target_records
        .iter()
        .any(|record| record.target.contains("/dev/tcp/example.com/80")));
    let descriptor_target = lower("printf hi >out 2>&1", ShellDialect::Bash);
    let descriptor_target_view = descriptor_target.canonical.command_view(0);
    assert!(descriptor_target_view
        .operation_target_records
        .iter()
        .any(|record| record.target.as_ref() == "out"));
    assert!(descriptor_target_view
        .operation_target_records
        .iter()
        .all(|record| record.target.as_ref() != "1"));

    let compound = lower("{ echo hi; } > out", ShellDialect::Bash);
    let compound_facts = all_facts(&compound);
    assert!(compound_facts.iter().any(|fact| {
        fact.relation == "write" && fact.operator == ">" && fact.program == ":redirect"
    }));
    assert!(compound_facts.iter().any(|fact| {
        fact.operator == "compound"
            && fact.relation == "stream_transfer"
            && fact.source == "stdout"
            && fact.target == "stdout"
    }));

    let conditional = lower(
        "if true; then echo a; else echo b; fi > out",
        ShellDialect::Bash,
    );
    let conditional_facts = all_facts(&conditional);
    assert!(conditional_facts
        .iter()
        .any(|fact| fact.relation == "write" && fact.operator == ">"));
    let compound_edges: Vec<_> = conditional
        .canonical
        .edges()
        .iter()
        .filter(|edge| {
            conditional
                .canonical
                .provenance()
                .get(edge.provenance)
                .is_some_and(|prov| prov.operator == "compound")
        })
        .collect();
    assert!(compound_edges.len() >= 2);
    assert!(compound_edges
        .iter()
        .all(|edge| edge.certainty == CanonicalCertainty::Possible));
}

#[test]
fn dynamic_targets_and_network_redirects_stay_conservative() {
    let dynamic = lower("echo hi > \"$OUT\"", ShellDialect::Sh);
    let facts = all_facts(&dynamic);
    let write = facts
        .iter()
        .find(|fact| fact.relation == "write")
        .expect("dynamic write");
    assert!(write.unresolved);
    assert_eq!(write.certainty, "unresolved");
    assert!(dynamic.canonical.command_view(0).unresolved);

    let network = lower(
        "echo hi > /dev/tcp/example.com/80; cat < /dev/tcp/example.com/80",
        ShellDialect::Bash,
    );
    let net_facts = all_facts(&network);
    assert!(net_facts.iter().any(|fact| {
        fact.relation == "stream_transfer"
            && fact.operator == ">"
            && fact.target == "network:/dev/tcp/example.com/80"
    }));
    assert!(net_facts.iter().any(|fact| {
        fact.relation == "stream_transfer"
            && fact.operator == "<"
            && fact.source == "network:/dev/tcp/example.com/80"
    }));
    assert!(net_facts
        .iter()
        .all(|fact| !fact.target.starts_with("file:/dev/tcp")));

    let bidirectional = lower("cat <> /dev/tcp/example.com/80", ShellDialect::Bash);
    let net_ops = bidirectional.intents[0]
        .redirects
        .iter()
        .flat_map(|redirect| redirect.network_operations.iter().copied())
        .collect::<Vec<_>>();
    assert!(net_ops.contains(&abalone::NetworkOperation::Receive));
    assert!(net_ops.contains(&abalone::NetworkOperation::Send));
    let facts = all_facts(&bidirectional);
    assert_eq!(
        facts
            .iter()
            .filter(|fact| fact.operator == "<>" && fact.relation == "stream_transfer")
            .count(),
        2
    );
}

#[test]
fn canonical_equivalence_projection_is_path_based_and_provenance_preserving() {
    fn occurrence(graph: &mut CanonicalGraph, program: &str) -> usize {
        graph.push_occurrence(CanonicalOccurrence {
            id: 0,
            command_index: None,
            parent: None,
            kind: CanonicalOccurrenceKind::Command,
            remote: false,
            unresolved: false,
            program: program.to_string(),
            effective_program: program.to_string(),
            delegated_program: String::new(),
            flags: Vec::new(),
            args: Vec::new(),
        })
    }

    fn endpoint(graph: &mut CanonicalGraph, kind: CanonicalEndpointKind, value: &str) -> usize {
        graph.push_endpoint(abalone::CanonicalEndpoint {
            kind,
            owner: None,
            value: value.to_string(),
            unresolved: false,
        })
    }

    fn provenance(graph: &mut CanonicalGraph, occurrence: usize, operator: &str) -> usize {
        graph.push_provenance(CanonicalProvenance {
            occurrence,
            operator: operator.to_string(),
            raw_target: String::new(),
            remote: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn edge(
        graph: &mut CanonicalGraph,
        occurrence: usize,
        operator: &str,
        operation: CanonicalOperation,
        source: usize,
        target: usize,
        mode: CanonicalAccessMode,
    ) {
        let provenance = provenance(graph, occurrence, operator);
        graph.push_edge(abalone::CanonicalEdge {
            operation,
            source,
            target,
            provenance,
            mode,
            append: mode == CanonicalAccessMode::Append,
            certainty: CanonicalCertainty::Known,
            unresolved: false,
            remote: false,
        });
    }

    let input = "in.txt";
    // Direct abstract decoder: File(input) -> Read -> Decode -> Write -> File(out1).
    let mut direct = CanonicalGraph::new();
    let occ = occurrence(&mut direct, "decoder");
    let in_file = endpoint(&mut direct, CanonicalEndpointKind::File, input);
    let s0 = endpoint(&mut direct, CanonicalEndpointKind::Stream, "0");
    let s1 = endpoint(&mut direct, CanonicalEndpointKind::Stream, "1");
    let out1 = endpoint(&mut direct, CanonicalEndpointKind::File, "out1.bin");
    edge(
        &mut direct,
        occ,
        "<",
        CanonicalOperation::Read,
        in_file,
        s0,
        CanonicalAccessMode::Read,
    );
    edge(
        &mut direct,
        occ,
        "decode",
        CanonicalOperation::Decode,
        s0,
        s1,
        CanonicalAccessMode::Transfer,
    );
    edge(
        &mut direct,
        occ,
        ">",
        CanonicalOperation::Write,
        s1,
        out1,
        CanonicalAccessMode::Write,
    );
    let direct_projection = direct.project_equivalence();
    assert_eq!(direct_projection.len(), 1);
    assert_eq!(
        direct_projection[0],
        CanonicalProjection {
            input: format!("file:{input}"),
            transformations: vec![CanonicalOperation::Decode],
            output_access: CanonicalOutputAccess::Truncate,
            append: false,
            complete: true,
        }
    );

    // Piped form: same semantic relationship with transparent plumbing and a
    // different output filename/provenance.
    let mut piped = CanonicalGraph::new();
    let occ2 = occurrence(&mut piped, "decoder-piped");
    let in_file2 = endpoint(&mut piped, CanonicalEndpointKind::File, input);
    let s0b = endpoint(&mut piped, CanonicalEndpointKind::Stream, "0");
    let s1b = endpoint(&mut piped, CanonicalEndpointKind::Stream, "1");
    let s2b = endpoint(&mut piped, CanonicalEndpointKind::Stream, "2");
    let out2 = endpoint(&mut piped, CanonicalEndpointKind::File, "out2.bin");
    edge(
        &mut piped,
        occ2,
        "<",
        CanonicalOperation::Read,
        in_file2,
        s0b,
        CanonicalAccessMode::Read,
    );
    edge(
        &mut piped,
        occ2,
        "decode",
        CanonicalOperation::Decode,
        s0b,
        s1b,
        CanonicalAccessMode::Transfer,
    );
    edge(
        &mut piped,
        occ2,
        "|",
        CanonicalOperation::StreamTransfer,
        s1b,
        s2b,
        CanonicalAccessMode::Transfer,
    );
    edge(
        &mut piped,
        occ2,
        ">",
        CanonicalOperation::Write,
        s2b,
        out2,
        CanonicalAccessMode::Write,
    );
    let piped_projection = piped.project_equivalence();
    assert_eq!(piped_projection.len(), 1);
    assert_eq!(piped_projection, direct_projection);
    // Exact witnesses remain distinct on the original edges.
    let direct_operators: Vec<_> = all_facts_graph(&direct)
        .into_iter()
        .map(|fact| (fact.operator, fact.program))
        .collect();
    let piped_operators: Vec<_> = all_facts_graph(&piped)
        .into_iter()
        .map(|fact| (fact.operator, fact.program))
        .collect();
    assert_ne!(direct_operators, piped_operators);

    // Two transformations in different orders are not equivalent.
    let mut decode_then_encode = CanonicalGraph::new();
    let occ_de = occurrence(&mut decode_then_encode, "decode-encode");
    let in_de = endpoint(&mut decode_then_encode, CanonicalEndpointKind::File, input);
    let s0_de = endpoint(&mut decode_then_encode, CanonicalEndpointKind::Stream, "0");
    let s1_de = endpoint(&mut decode_then_encode, CanonicalEndpointKind::Stream, "1");
    let s2_de = endpoint(&mut decode_then_encode, CanonicalEndpointKind::Stream, "2");
    let out_de = endpoint(
        &mut decode_then_encode,
        CanonicalEndpointKind::File,
        "out.bin",
    );
    edge(
        &mut decode_then_encode,
        occ_de,
        "<",
        CanonicalOperation::Read,
        in_de,
        s0_de,
        CanonicalAccessMode::Read,
    );
    edge(
        &mut decode_then_encode,
        occ_de,
        "decode",
        CanonicalOperation::Decode,
        s0_de,
        s1_de,
        CanonicalAccessMode::Transfer,
    );
    edge(
        &mut decode_then_encode,
        occ_de,
        "encode",
        CanonicalOperation::Encode,
        s1_de,
        s2_de,
        CanonicalAccessMode::Transfer,
    );
    edge(
        &mut decode_then_encode,
        occ_de,
        ">",
        CanonicalOperation::Write,
        s2_de,
        out_de,
        CanonicalAccessMode::Write,
    );
    let mut encode_then_decode = CanonicalGraph::new();
    let occ_ed = occurrence(&mut encode_then_decode, "encode-decode");
    let in_ed = endpoint(&mut encode_then_decode, CanonicalEndpointKind::File, input);
    let s0_ed = endpoint(&mut encode_then_decode, CanonicalEndpointKind::Stream, "0");
    let s1_ed = endpoint(&mut encode_then_decode, CanonicalEndpointKind::Stream, "1");
    let s2_ed = endpoint(&mut encode_then_decode, CanonicalEndpointKind::Stream, "2");
    let out_ed = endpoint(
        &mut encode_then_decode,
        CanonicalEndpointKind::File,
        "out.bin",
    );
    edge(
        &mut encode_then_decode,
        occ_ed,
        "<",
        CanonicalOperation::Read,
        in_ed,
        s0_ed,
        CanonicalAccessMode::Read,
    );
    edge(
        &mut encode_then_decode,
        occ_ed,
        "encode",
        CanonicalOperation::Encode,
        s0_ed,
        s1_ed,
        CanonicalAccessMode::Transfer,
    );
    edge(
        &mut encode_then_decode,
        occ_ed,
        "decode",
        CanonicalOperation::Decode,
        s1_ed,
        s2_ed,
        CanonicalAccessMode::Transfer,
    );
    edge(
        &mut encode_then_decode,
        occ_ed,
        ">",
        CanonicalOperation::Write,
        s2_ed,
        out_ed,
        CanonicalAccessMode::Write,
    );
    let de = decode_then_encode.project_equivalence();
    let ed = encode_then_decode.project_equivalence();
    assert_eq!(
        de[0].transformations,
        vec![CanonicalOperation::Decode, CanonicalOperation::Encode]
    );
    assert_eq!(
        ed[0].transformations,
        vec![CanonicalOperation::Encode, CanonicalOperation::Decode]
    );
    assert_ne!(de, ed);

    // Different input is not equivalent.
    let mut different_input = direct.clone();
    different_input.endpoint_mut(in_file).unwrap().value = "other.txt".to_string();
    assert_ne!(different_input.project_equivalence(), direct_projection);

    // Different output access semantics (append) is not equivalent.
    let mut appended = direct.clone();
    let write_edge = appended
        .edges()
        .iter()
        .position(|edge| edge.operation == CanonicalOperation::Write)
        .unwrap();
    let write_slot = appended.edge_mut(write_edge).unwrap();
    write_slot.mode = CanonicalAccessMode::Append;
    write_slot.append = true;
    assert_ne!(appended.project_equivalence(), direct_projection);

    // Disconnected read/decode/write edges have no projection.
    let mut disconnected = CanonicalGraph::new();
    let occ3 = occurrence(&mut disconnected, "disconnected");
    let in3 = endpoint(&mut disconnected, CanonicalEndpointKind::File, input);
    let s03 = endpoint(&mut disconnected, CanonicalEndpointKind::Stream, "0");
    let s13 = endpoint(&mut disconnected, CanonicalEndpointKind::Stream, "1");
    let s23 = endpoint(&mut disconnected, CanonicalEndpointKind::Stream, "2");
    let out3 = endpoint(&mut disconnected, CanonicalEndpointKind::File, "out3.bin");
    edge(
        &mut disconnected,
        occ3,
        "<",
        CanonicalOperation::Read,
        in3,
        s03,
        CanonicalAccessMode::Read,
    );
    edge(
        &mut disconnected,
        occ3,
        "decode",
        CanonicalOperation::Decode,
        s13,
        s23,
        CanonicalAccessMode::Transfer,
    );
    edge(
        &mut disconnected,
        occ3,
        ">",
        CanonicalOperation::Write,
        s23,
        out3,
        CanonicalAccessMode::Write,
    );
    assert!(disconnected.project_equivalence().is_empty());

    // Unresolved/incomplete paths are not complete projections; decode alone
    // never constructs an execute operation.
    let mut unresolved = direct.clone();
    unresolved.endpoint_mut(out1).unwrap().unresolved = true;
    let projection = &unresolved.project_equivalence()[0];
    assert!(!projection.complete);
    let mut incomplete = direct.clone();
    incomplete.incomplete = true;
    assert!(!incomplete.project_equivalence()[0].complete);
    assert!(all_facts_graph(&direct)
        .iter()
        .all(|fact| fact.relation != "execute"));
}

fn all_facts_graph(graph: &CanonicalGraph) -> Vec<CanonicalEdgeFact> {
    graph
        .edges()
        .iter()
        .map(|edge| graph.edge_fact(edge))
        .collect()
}

#[test]
fn cedar_canonical_context_supports_generic_and_correlated_exact_rules() {
    let generic = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_operations.contains("write")
        };
    "#;
    let generic_engine = engine(generic);
    for script in ["echo hi > out", "tee out", "echo hi >| out"] {
        let result = generic_engine.check(script, ShellDialect::Sh).unwrap();
        assert!(!result.allowed, "generic write must deny {script:?}");
        assert!(result
            .reasons
            .iter()
            .any(|reason| reason.code == abalone::ReasonCode::ExecuteForbid));
    }
    assert!(
        generic_engine
            .check("ls", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    let exact = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_matches.contains({
                operation: "write",
                operator: ">",
                program: "echo",
                delegated_program: ""
            })
        };
    "#;
    let exact_engine = engine(exact);
    assert!(
        !exact_engine
            .check("echo hi > out", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        exact_engine
            .check("tee out", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        exact_engine
            .check("echo hi >| out", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    let target_exact = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_target_matches.contains({
                operation: "write",
                operator: ">",
                target: "blocked.txt"
            })
        };
    "#;
    let target_engine = engine(target_exact);
    assert!(
        !target_engine
            .check("echo hi > blocked.txt", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        target_engine
            .check("echo hi > allowed.txt", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    let unresolved_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_unresolved
        };
    "#;
    let unresolved_engine = engine(unresolved_policy);
    assert!(
        !unresolved_engine
            .check("echo hi > \"$OUT\"", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        unresolved_engine
            .check("echo hi > out", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
}

#[test]
fn evaluate_exposes_canonical_views_and_ssh_remote_scope() {
    let policy = r#"permit(principal, action == Abalone::Action::"execute", resource);"#;
    let checked = engine(policy)
        .evaluate("echo hi > out", ShellDialect::Sh)
        .unwrap();
    assert_eq!(checked.commands.len(), 1);
    assert!(checked.commands[0]
        .canonical
        .edges
        .iter()
        .any(|fact| fact.operator == ">" && fact.target == "file:out"));
    assert!(!checked.intent_ir.canonical.edges().is_empty());

    let ssh = lower(
        "echo ok; ssh user@prod 'cat /etc/passwd | wc -l' > local.log",
        ShellDialect::Sh,
    );
    assert_eq!(ssh.intents.len(), 2);
    let local_view = ssh.canonical.command_view(0);
    assert!(
        local_view
            .edges
            .iter()
            .all(|fact| fact.program == "echo" && !fact.remote),
        "remote SSH facts must not attach to the preceding local command: {local_view:?}"
    );
    let view = ssh.canonical.command_view(1);
    assert!(view
        .edges
        .iter()
        .any(|fact| { fact.operator == ">" && fact.target == "file:local.log" && !fact.remote }));
    assert!(view
        .edges
        .iter()
        .any(|fact| { fact.program == "cat" && fact.source == "file:/etc/passwd" && fact.remote }));
    assert!(view
        .edges
        .iter()
        .any(|fact| { fact.program == "cat" && fact.operator == "|" && fact.remote }));
    assert!(ssh
        .canonical
        .occurrences()
        .iter()
        .any(|occurrence| occurrence.remote && occurrence.program == "cat"));

    // Remote parse failure stays fail-closed and marks the canonical graph
    // incomplete rather than inventing remote connectivity.
    let bad_remote = lower("ssh user@prod 'echo \"unterminated'", ShellDialect::Sh);
    assert!(bad_remote.intents[0].has_unknown());
    assert!(bad_remote.canonical.incomplete);
}

#[test]
fn raw_canonical_graph_constructs_execute_only_as_explicit_abstract_sink() {
    let mut graph = CanonicalGraph::new();
    let occurrence = graph.push_occurrence(CanonicalOccurrence {
        id: 0,
        command_index: None,
        parent: None,
        kind: CanonicalOccurrenceKind::Command,
        remote: false,
        unresolved: false,
        program: "shell".to_string(),
        effective_program: "shell".to_string(),
        delegated_program: String::new(),
        flags: Vec::new(),
        args: Vec::new(),
    });
    let source = graph.push_endpoint(abalone::CanonicalEndpoint {
        kind: CanonicalEndpointKind::Stream,
        owner: Some(occurrence),
        value: "process.stdin".to_string(),
        unresolved: false,
    });
    let target = graph.push_endpoint(abalone::CanonicalEndpoint {
        kind: CanonicalEndpointKind::Stream,
        owner: Some(occurrence),
        value: "process.stdout".to_string(),
        unresolved: false,
    });
    let provenance = graph.push_provenance(CanonicalProvenance {
        occurrence,
        operator: "exec".to_string(),
        raw_target: String::new(),
        remote: false,
    });
    graph.push_edge(abalone::CanonicalEdge {
        operation: CanonicalOperation::Execute,
        source,
        target,
        provenance,
        mode: CanonicalAccessMode::Transfer,
        append: false,
        certainty: CanonicalCertainty::Known,
        unresolved: false,
        remote: false,
    });
    assert!(graph
        .edges()
        .iter()
        .any(|edge| edge.operation == CanonicalOperation::Execute));
    assert!(graph.project_equivalence().is_empty());
}

#[test]
fn review_trap_and_compound_boundary_edges_are_policy_visible() {
    let trap = lower("trap - EXIT >out", ShellDialect::Sh);
    let trap_occ = trap
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| {
            occurrence.kind == CanonicalOccurrenceKind::Trap && occurrence.program == "trap"
        })
        .expect("trap redirect boundary occurrence");
    assert!(trap_occ.command_index.is_none());
    assert!(trap.canonical.edges().iter().any(|edge| {
        edge.operation == CanonicalOperation::Write
            && trap
                .canonical
                .provenance()
                .get(edge.provenance)
                .is_some_and(|provenance| {
                    provenance.occurrence == trap_occ.id
                        && provenance.operator == ">"
                        && provenance.raw_target == "out"
                })
    }));
    assert!((0..trap.intents.len()).any(|index| trap
        .canonical
        .command_view(index)
        .operations
        .contains(&"write".to_string())));

    let trap_effect_free = lower("trap - EXIT 2>&1", ShellDialect::Sh);
    assert!(trap_effect_free.canonical.edges().iter().any(|edge| {
        edge.operation == CanonicalOperation::Modify
            && trap_effect_free
                .canonical
                .provenance()
                .get(edge.provenance)
                .is_some_and(|provenance| provenance.operator == "2>&")
    }));
    assert!(
        (0..trap_effect_free.intents.len()).any(|index| trap_effect_free
            .canonical
            .command_view(index)
            .operators
            .contains(&"2>&".to_string()))
    );

    let compound = lower("{ >inner; } >outer", ShellDialect::Bash);
    let outer_edge = compound
        .canonical
        .edges()
        .iter()
        .find(|edge| {
            edge.operation == CanonicalOperation::Write
                && compound
                    .canonical
                    .provenance()
                    .get(edge.provenance)
                    .is_some_and(|provenance| provenance.raw_target == "outer")
        })
        .expect("outer compound write");
    let outer_occurrence_id = compound.canonical.provenance()[outer_edge.provenance].occurrence;
    let outer_occurrence = &compound.canonical.occurrences()[outer_occurrence_id];
    assert_eq!(outer_occurrence.kind, CanonicalOccurrenceKind::BraceGroup);
    let carrier = outer_occurrence
        .command_index
        .expect("outer group redirect carrier");
    assert_eq!(compound.intents[carrier].program, ":redirect");
    assert!(compound.intents[carrier]
        .redirects
        .iter()
        .any(|redirect| redirect.target == "outer"));
    assert!(compound
        .canonical
        .command_view(carrier)
        .edges
        .iter()
        .any(|fact| fact.relation == "write"
            && fact.operator == ">"
            && fact.raw_target == "outer"));

    let pipes = lower("{ echo hi; } | { cat; }", ShellDialect::Bash);
    assert_eq!(pipes.intents.len(), 2);
    for index in 0..pipes.intents.len() {
        let view = pipes.canonical.command_view(index);
        assert!(
            view.edges.iter().any(|fact| fact.operator == "|"),
            "command view {index} must include the compound pipe boundary: {view:?}"
        );
    }
    let group_redirect = lower("{ echo hi; } 2>&1", ShellDialect::Bash);
    let echo_index = group_redirect
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("echo intent");
    let echo_view = group_redirect.canonical.command_view(echo_index);
    assert!(echo_view.operators.contains(&"2>&".to_string()));

    let trap_pipe = lower("trap - EXIT >out |& cat", ShellDialect::Bash);
    let trap_pipe_facts: Vec<_> = all_facts(&trap_pipe)
        .into_iter()
        .filter(|fact| fact.operator == "|&")
        .collect();
    assert_eq!(trap_pipe_facts.len(), 2);
    assert!(
        trap_pipe_facts
            .iter()
            .all(|fact| fact.certainty == "possible"),
        "trap redirect must override both pipeline routes: {trap_pipe_facts:?}"
    );

    let handler_trap = lower("trap 'echo hi; rm file' EXIT 2>&1", ShellDialect::Bash);
    let echo_index = handler_trap
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("handler echo intent");
    let rm_index = handler_trap
        .intents
        .iter()
        .position(|intent| intent.program == "rm")
        .expect("handler rm intent");
    let echo_view = handler_trap.canonical.command_view(echo_index);
    let rm_view = handler_trap.canonical.command_view(rm_index);
    assert!(
        !echo_view.operations.contains(&"delete".to_string()),
        "trap carrier must not import sibling handler effects: {echo_view:?}"
    );
    assert!(rm_view.operations.contains(&"delete".to_string()));
    assert!(echo_view.edges.iter().any(|fact| fact.operator == "2>&"));
    assert!(rm_view.edges.iter().any(|fact| fact.operator == "2>&"));

    let mixed_pipe = lower("echo hi | { cat; }", ShellDialect::Bash);
    assert_eq!(mixed_pipe.intents.len(), 2);
    for index in 0..mixed_pipe.intents.len() {
        let view = mixed_pipe.canonical.command_view(index);
        assert!(
            view.edges.iter().any(|fact| fact.operator == "|"),
            "compound consumer must see pipe boundary: index {index}: {view:?}"
        );
    }

    let nested = lower("{ { echo hi; }; cat; }", ShellDialect::Bash);
    let nested_echo = nested
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("nested echo intent");
    let nested_cat = nested
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("nested cat intent");
    let nested_echo_view = nested.canonical.command_view(nested_echo);
    let nested_cat_view = nested.canonical.command_view(nested_cat);
    assert!(nested_echo_view
        .edges
        .iter()
        .any(|fact| fact.operator == "compound" && fact.program.is_empty()));
    assert!(
        !nested_cat_view
            .edges
            .iter()
            .any(|fact| fact.operator == "compound" && fact.program.is_empty()),
        "nested sibling connector must not leak through shared group: {nested_cat_view:?}"
    );
}

#[test]
fn review_dynamic_occurrence_and_substitution_overrides_are_conservative() {
    for script in ["$CMD", "$CMD >out"] {
        let program = lower(script, ShellDialect::Sh);
        let index = program
            .intents
            .iter()
            .position(|intent| intent.program.contains("$CMD"))
            .unwrap_or(0);
        let view = program.canonical.command_view(index);
        assert!(
            view.unresolved,
            "dynamic command must mark unresolved: {script}"
        );
    }
    let dynamic_write = lower("$CMD >out", ShellDialect::Sh);
    let write_fact = all_facts(&dynamic_write)
        .into_iter()
        .find(|fact| fact.relation == "write")
        .expect("dynamic command redirect write");
    assert!(write_fact.unresolved);

    let command_sub = lower("echo \"$(printf hi >out)\"", ShellDialect::Bash);
    assert!(
        !all_facts(&command_sub)
            .iter()
            .any(|fact| fact.operator == "$(...)"),
        "redirected child stdout must not create a known capture transfer"
    );
    assert!(all_facts(&command_sub).iter().any(|fact| {
        fact.relation == "write" && fact.operator == ">" && fact.program == "printf"
    }));

    let pipeline_sub = lower("echo \"$(printf hi | cat >out)\"", ShellDialect::Bash);
    assert!(
        !all_facts(&pipeline_sub)
            .iter()
            .any(|fact| fact.operator == "$(...)"),
        "internal pipeline stage and redirected final stage must not create capture transfers"
    );

    let ssh_dynamic = lower("ssh example.com '$CMD'", ShellDialect::Bash);
    assert!(
        ssh_dynamic.canonical.command_view(0).unresolved,
        "edge-free remote unresolved occurrence must reach the SSH carrier view"
    );

    let process_sub = lower("echo hi > >(cat < in)", ShellDialect::Bash);
    assert!(
        !all_facts(&process_sub)
            .iter()
            .any(|fact| fact.operator == ">(...)"),
        "overridden process-substitution stdin must not create a known transfer"
    );
    let pipeline_process = lower("echo hi > >(cat < in | printf hi)", ShellDialect::Bash);
    assert!(
        !all_facts(&pipeline_process)
            .iter()
            .any(|fact| fact.operator == ">(...)"),
        "neither overridden first stage nor internal later stage may capture process input"
    );

    for script in ["echo \"$(trap -p)\"", "echo \"$(printf hi | trap -p)\""] {
        let trap_listing = lower(script, ShellDialect::Bash);
        let facts = all_facts(&trap_listing);
        assert!(
            facts
                .iter()
                .any(|fact| fact.operator == "$(...)" && fact.program == "trap"),
            "trap listing output must reach substitution capture with program provenance: {script}"
        );
        let outer_index = trap_listing
            .intents
            .iter()
            .position(|intent| intent.program == "echo")
            .expect("outer echo intent");
        let outer_view = trap_listing.canonical.command_view(outer_index);
        assert!(outer_view.match_records.iter().any(|record| {
            record.operator.as_ref() == "$(...)" && record.program.as_ref() == "trap"
        }));
    }

    let grouped_sub = lower(
        "echo \"$( { printf hi | cat >out; } )\"",
        ShellDialect::Bash,
    );
    let grouped_facts = all_facts(&grouped_sub);
    assert!(
        !grouped_facts.iter().any(|fact| {
            fact.operator == "compound" && fact.program == "printf" && fact.source == "stdout"
        }),
        "internal pipeline stdout must not connect to group output: {grouped_facts:?}"
    );
    assert!(
        !grouped_facts.iter().any(|fact| {
            fact.operator == "compound" && fact.program == "cat" && fact.source == "stdout"
        }),
        "redirected final stage stdout must not connect to group output"
    );
}

#[test]
fn review_descriptor_semantics_network_validation_and_overwritten_routes() {
    let pipe_both = lower("echo hi >out |& cat", ShellDialect::Bash);
    let pipe_facts: Vec<_> = all_facts(&pipe_both)
        .into_iter()
        .filter(|fact| fact.operator == "|&")
        .collect();
    assert_eq!(pipe_facts.len(), 2);
    assert!(pipe_facts.iter().all(|fact| fact.certainty == "possible"));

    let moved = lower("echo hi 3>out 4>&3- 5>&3", ShellDialect::Bash);
    let moved_facts = all_facts(&moved);
    let dup_four = moved_facts
        .iter()
        .find(|fact| fact.operator == "4>&")
        .expect("descriptor move edge");
    assert_eq!(dup_four.source, "file:out");
    assert_eq!(dup_four.target, "fd:4");
    assert!(!dup_four.unresolved);
    assert_eq!(dup_four.certainty, "known");
    let dup_five = moved_facts
        .iter()
        .find(|fact| fact.operator == "5>&")
        .expect("duplication from closed moved descriptor");
    assert_eq!(dup_five.source, "closed");
    assert_eq!(dup_five.target, "fd:5");
    assert!(dup_five.unresolved);
    assert_eq!(dup_five.certainty, "unresolved");

    let chained = lower("echo hi 2>&9 1>&2", ShellDialect::Bash);
    let chained_dups: Vec<_> = all_facts(&chained)
        .into_iter()
        .filter(|fact| fact.operator == "2>&" || fact.operator == "1>&")
        .collect();
    assert_eq!(chained_dups.len(), 2);
    assert!(chained_dups
        .iter()
        .all(|fact| fact.unresolved && fact.certainty == "unresolved"));
    assert!(chained.canonical.command_view(0).unresolved);

    let invalid_network = lower("echo hi >/dev/tcp//80", ShellDialect::Bash);
    let net_fact = all_facts(&invalid_network)
        .into_iter()
        .find(|fact| fact.operator == ">" && fact.relation == "stream_transfer")
        .expect("network redirect fact");
    assert!(net_fact.unresolved);
    assert_eq!(net_fact.certainty, "unresolved");
    assert_eq!(net_fact.target, "network:/dev/tcp//80");
    assert!(invalid_network.canonical.command_view(0).unresolved);

    let snapshot = lower("echo hi 2>&1 1>out", ShellDialect::Bash);
    let snapshot_facts = all_facts(&snapshot);
    let snapshot_dup = snapshot_facts
        .iter()
        .find(|fact| fact.operator == "2>&")
        .expect("descriptor snapshot");
    assert_eq!(snapshot_dup.source, "stdout");
    assert!(!snapshot_dup.unresolved);
    assert_eq!(snapshot_dup.certainty, "known");
    assert!(!snapshot.canonical.command_view(0).incomplete);

    let independent_tee = lower("tee out >log", ShellDialect::Bash);
    let tee_write = all_facts(&independent_tee)
        .into_iter()
        .find(|fact| fact.operator == "command" && fact.target == "file:out")
        .expect("command-origin tee write");
    assert_eq!(tee_write.certainty, "known");
    assert!(!independent_tee.canonical.command_view(0).incomplete);

    let independent_cat = lower("cat input <other", ShellDialect::Bash);
    let cat_read = all_facts(&independent_cat)
        .into_iter()
        .find(|fact| fact.operator == "command" && fact.source == "file:input")
        .expect("command-origin cat read");
    assert_eq!(cat_read.certainty, "known");
    assert!(!independent_cat.canonical.command_view(0).incomplete);

    let overwritten = lower("cat <a 0>b", ShellDialect::Bash);
    let report = overwritten.canonical.project_equivalence();
    assert!(report.iter().any(|projection| {
        projection.input == "file:a"
            && projection.output_access == CanonicalOutputAccess::Truncate
            && !projection.complete
    }));
    assert!(report.iter().all(|projection| !projection.complete));

    let combined_overwrite = lower("echo 1<>a &>b", ShellDialect::Bash);
    let combined_report = combined_overwrite.canonical.project_equivalence();
    assert!(
        combined_report
            .iter()
            .all(|projection| !projection.complete),
        "combined redirect must invalidate prior individual descriptor opens: {combined_report:?}"
    );

    let cat_redirect = lower("cat input 0>out", ShellDialect::Bash);
    let cat_report = cat_redirect.canonical.project_equivalence();
    assert!(
        cat_report.is_empty(),
        "independent operand/redirect route: {cat_report:?}"
    );
    let tee_redirect = lower("tee out 1<in", ShellDialect::Bash);
    let tee_report = tee_redirect.canonical.project_equivalence();
    assert!(
        tee_report.is_empty(),
        "independent redirect/operand route: {tee_report:?}"
    );

    let moved_closed = lower("echo 1<>a 3>&1- 3>&-", ShellDialect::Bash);
    let moved_closed_report = moved_closed.canonical.project_equivalence();
    assert!(
        moved_closed_report
            .iter()
            .all(|projection| !projection.complete),
        "descriptor move source close must invalidate active opens: {moved_closed_report:?}"
    );

    let dup_then_write = lower("echo hi 2>&1 2>out", ShellDialect::Bash);
    let dup_snapshot = all_facts(&dup_then_write)
        .into_iter()
        .find(|fact| fact.operator == "2>&")
        .expect("duplication before target rebind");
    assert_eq!(dup_snapshot.certainty, "known");
    assert!(!dup_then_write.canonical.command_view(0).incomplete);

    let close_then_write = lower("echo hi 3>&- 3>out", ShellDialect::Bash);
    let close_fact = all_facts(&close_then_write)
        .into_iter()
        .find(|fact| fact.operator == "3>&-")
        .expect("closure before target rebind");
    assert_eq!(close_fact.certainty, "known");
    assert!(!close_then_write.canonical.command_view(0).incomplete);

    let self_dup = lower("echo 3>&3 4>&3", ShellDialect::Bash);
    let self_dup_facts: Vec<_> = all_facts(&self_dup)
        .into_iter()
        .filter(|fact| fact.operator == "3>&" || fact.operator == "4>&")
        .collect();
    assert_eq!(self_dup_facts.len(), 2);
    assert!(self_dup_facts
        .iter()
        .all(|fact| fact.unresolved && fact.certainty == "unresolved"));

    let existing_self_dup = lower("cat 0<>io 0<&0", ShellDialect::Bash);
    let existing_report = existing_self_dup.canonical.project_equivalence();
    assert!(
        existing_report.iter().any(|projection| projection.complete),
        "ordinary self-duplication must preserve active opens: {existing_report:?}"
    );

    let pipe_both_open = lower("echo hi 2<>io |& cat", ShellDialect::Bash);
    let open_facts: Vec<_> = all_facts(&pipe_both_open)
        .into_iter()
        .filter(|fact| fact.operator == "2<>")
        .collect();
    assert_eq!(
        open_facts.len(),
        2,
        "read/write open must expose two edges before weakening: {open_facts:?}"
    );
    assert!(
        open_facts.iter().all(|fact| fact.certainty == "possible"),
        "implicit pipe-both stderr duplication must weaken both open edges: {open_facts:?}"
    );
    let pipe_both_report = pipe_both_open.canonical.project_equivalence();
    assert!(
        pipe_both_report
            .iter()
            .any(|projection| !projection.complete),
        "superseded open must retain an incomplete projection witness: {pipe_both_report:?}"
    );

    let grouped_combined = lower("{ echo hi; } &>out", ShellDialect::Bash);
    let grouped_graph = &grouped_combined.canonical;
    let echo_occurrence = grouped_graph
        .occurrences()
        .iter()
        .position(|occurrence| occurrence.program == "echo")
        .expect("grouped echo occurrence");
    let group_occurrence = grouped_graph
        .occurrences()
        .get(echo_occurrence)
        .and_then(|occurrence| occurrence.parent)
        .expect("grouped echo parent boundary");
    let combined_endpoint = grouped_graph
        .endpoints()
        .iter()
        .position(|endpoint| {
            endpoint.kind == CanonicalEndpointKind::Stream && endpoint.value == "1&2"
        })
        .expect("combined output endpoint");
    for fd in ["1", "2"] {
        let producer = grouped_graph
            .endpoints()
            .iter()
            .position(|endpoint| {
                endpoint.kind == CanonicalEndpointKind::Stream
                    && endpoint.owner == Some(echo_occurrence)
                    && endpoint.value == fd
            })
            .expect("producer stream endpoint");
        let boundary = grouped_graph
            .endpoints()
            .iter()
            .enumerate()
            .position(|(endpoint_id, endpoint)| {
                endpoint.kind == CanonicalEndpointKind::Stream
                    && endpoint.owner == Some(group_occurrence)
                    && endpoint.value == fd
                    && grouped_graph.edges().iter().any(|edge| {
                        edge.operation == CanonicalOperation::StreamTransfer
                            && edge.source == endpoint_id
                            && edge.target == combined_endpoint
                            && grouped_graph
                                .provenance()
                                .get(edge.provenance)
                                .is_some_and(|provenance| provenance.operator == "&>")
                    })
            })
            .expect("boundary route stream endpoint");
        assert!(grouped_graph.edges().iter().any(|edge| {
            edge.operation == CanonicalOperation::StreamTransfer
                && edge.source == producer
                && edge.target == boundary
        }));
        assert!(grouped_graph.edges().iter().any(|edge| {
            edge.operation == CanonicalOperation::StreamTransfer
                && edge.source == boundary
                && edge.target == combined_endpoint
                && grouped_graph
                    .provenance()
                    .get(edge.provenance)
                    .is_some_and(|provenance| provenance.operator == "&>")
        }));
    }
    assert!(grouped_graph.edges().iter().any(|edge| {
        edge.operation == CanonicalOperation::Write
            && edge.source == combined_endpoint
            && grouped_graph
                .endpoints()
                .get(edge.target)
                .is_some_and(|endpoint| {
                    endpoint.kind == CanonicalEndpointKind::File && endpoint.value == "out"
                })
    }));

    let dynamic_descriptor = lower("echo hi 2>&\"$FD\"", ShellDialect::Bash);
    let dynamic_descriptor_view = dynamic_descriptor.canonical.command_view(0);
    assert!(dynamic_descriptor_view.unresolved);
    assert!(dynamic_descriptor_view
        .edges
        .iter()
        .any(|fact| fact.relation == "modify" && fact.unresolved));
    assert!(dynamic_descriptor.intents[0]
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::Unknown { .. })));
    let unknown_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_unknown
        };
    "#;
    assert!(
        !engine(unknown_policy)
            .check("echo hi 2>&\"$FD\"", ShellDialect::Bash)
            .expect("dynamic descriptor evaluates")
            .allowed,
        "dynamic descriptor must emit policy-visible Unknown"
    );

    let long_dynamic_target = format!("${}", "F".repeat(5_000));
    let long_dynamic_descriptor = format!("echo hi 2>&\"{long_dynamic_target}\"");
    let long_descriptor = lower(&long_dynamic_descriptor, ShellDialect::Bash);
    assert!(long_descriptor.intents[0]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason }
                if reason.contains("dynamic descriptor redirect target")
        )));
    let static_quoted_descriptor = lower("echo hi 2>&'$FD'", ShellDialect::Bash);
    assert!(!static_quoted_descriptor.intents[0].has_unknown());
    let pending_descriptor = lower("echo \"$(printf a | ((1)) 2>&$FD)\"", ShellDialect::Bash);
    let pending_descriptor_echo = pending_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("pending echo");
    let pending_descriptor_printf = pending_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("pending printf");
    assert!(pending_descriptor.intents[pending_descriptor_echo]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));
    assert!(!pending_descriptor.intents[pending_descriptor_printf]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));

    let trap_nested_descriptor = lower(
        "trap 'echo \"$(printf a)\"' EXIT 2>&\"$FD\"",
        ShellDialect::Bash,
    );
    let trap_echo = trap_nested_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("trap handler echo");
    let trap_printf = trap_nested_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("nested trap printf");
    assert!(trap_nested_descriptor.intents[trap_echo]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));
    assert!(!trap_nested_descriptor.intents[trap_printf]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));

    let scoped_descriptor = lower("((1)) | { echo ok; } 2>&\"$FD\"", ShellDialect::Bash);
    let scoped_echo = scoped_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("scoped right echo");
    assert!(scoped_descriptor.intents[scoped_echo]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));
    for intent in &scoped_descriptor.intents {
        if intent.program == ":pipeline" {
            assert!(!intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
            )));
        }
    }

    let compound_sub_descriptor = lower("{ echo ok; } >out 2>&\"$(printf 2)\"", ShellDialect::Bash);
    let compound_printf = compound_sub_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("compound redirect nested printf");
    assert!(!compound_sub_descriptor.intents[compound_printf]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));
    let compound_redirect = compound_sub_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == ":redirect")
        .expect("compound redirect carrier");
    assert!(compound_sub_descriptor.intents[compound_redirect]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));

    let truncated_descriptor_stages = vec!["((1))"; 17].join(" | ");
    let truncated_descriptor_script =
        format!("{truncated_descriptor_stages} | {{ echo ok; }} 2>&\"$FD\"");
    let truncated_descriptor = lower(&truncated_descriptor_script, ShellDialect::Bash);
    let truncated_echo = truncated_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("represented echo after truncated stages");
    assert!(truncated_descriptor.intents[truncated_echo]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));
    for intent in &truncated_descriptor.intents {
        if intent.program == ":pipeline" {
            assert!(
                !intent.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::Unknown { reason }
                        if reason.contains("dynamic descriptor redirect target")
                )),
                "truncated unrelated carrier must not receive descriptor uncertainty"
            );
            assert!(intent.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("canonical dataflow evidence")
            )));
        }
    }

    let substitution_only_descriptor = lower("((1)) 2>&\"$(printf 2)\"", ShellDialect::Bash);
    let substitution_only_printf = substitution_only_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("nested descriptor printf");
    assert!(
        !substitution_only_descriptor.intents[substitution_only_printf]
            .effects
            .iter()
            .any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
            ))
    );
    let substitution_only_carrier = substitution_only_descriptor
        .intents
        .iter()
        .find(|intent| intent.program == ":pipeline")
        .expect("recipient-free dynamic descriptor carrier");
    assert!(substitution_only_carrier
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));

    let descriptor_with_sub = lower("echo \"$(printf a)\" 2>&\"$FD\"", ShellDialect::Bash);
    let descriptor_printf = descriptor_with_sub
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("nested printf intent");
    assert!(
        !descriptor_with_sub.intents[descriptor_printf].has_unknown(),
        "dynamic descriptor must not mark unrelated nested command unknown"
    );
    let combined_dynamic = lower("echo hi >&\"$OUT\"", ShellDialect::Bash);
    assert!(
        !combined_dynamic.intents[0]
            .effects
            .iter()
            .any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
            )),
        "combined file write must not add descriptor Unknown: {:?}",
        combined_dynamic.intents[0].effects
    );
    let synthetic_descriptor = lower("((1)) 2>&\"$FD\"", ShellDialect::Bash);
    let synthetic_descriptor_intent = synthetic_descriptor
        .intents
        .iter()
        .find(|intent| intent.program == ":pipeline")
        .expect("synthetic descriptor carrier");
    assert!(synthetic_descriptor_intent
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
        )));
    assert!(!synthetic_descriptor_intent
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("canonical dataflow evidence")
        )));
    let ssh_dynamic_descriptor = lower("ssh prod 'echo hi 2>&\"$FD\"'", ShellDialect::Bash);
    let ssh_descriptor_intent = ssh_dynamic_descriptor
        .intents
        .iter()
        .find(|intent| intent.program == "ssh")
        .expect("ssh intent");
    assert_eq!(
        ssh_descriptor_intent
            .effects
            .iter()
            .filter(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("dynamic descriptor redirect target")
            ))
            .count(),
        1,
        "SSH fold must deduplicate dynamic descriptor Unknown: {:?}",
        ssh_descriptor_intent.effects
    );

    let permission_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let validator = CedarValidator::new(&ValidationSpec::from_policy(permission_policy))
        .expect("validator compiles");
    let cloned_program = lower("echo ok", ShellDialect::Bash);
    let cloned_intent = cloned_program.intents[0].clone();
    let cloned_risk = score_intent_program(&cloned_program);
    let mut cloned_budget = CanonicalViewBudget::evaluation();
    let (cloned_view, cloned_result) = validator
        .evaluate_single_command_feedback_budgeted_with_view(
            &cloned_intent,
            &cloned_program,
            &cloned_risk,
            &mut cloned_budget,
        );
    assert!(cloned_result.is_ok());
    assert!(cloned_view.is_some());

    let sibling_substitution = lower("echo \"$(cat a; printf b)\"", ShellDialect::Bash);
    let first_sibling = sibling_substitution
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("first sibling intent");
    let first_sibling_view = sibling_substitution.canonical.command_view(first_sibling);
    assert!(first_sibling_view.match_records.iter().any(|record| {
        record.operator.as_ref() == "$(...)" && record.program.as_ref() == "cat"
    }));
    assert!(!first_sibling_view.match_records.iter().any(|record| {
        record.operator.as_ref() == "$(...)" && record.program.as_ref() == "printf"
    }));

    let aliased_capture = lower("echo \"$(ls missing 2>&1 >/dev/null)\"", ShellDialect::Bash);
    let aliased_ls = aliased_capture
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("aliased ls intent");
    let aliased_view = aliased_capture.canonical.command_view(aliased_ls);
    assert!(
        aliased_view.operators.contains(&"$(...)".to_string()),
        "surviving stderr alias must retain substitution capture: {aliased_view:?}"
    );
    let compound_alias = lower(
        "echo \"$( { ls missing 2>&1 >/dev/null; } )\"",
        ShellDialect::Bash,
    );
    let compound_alias_ls = compound_alias
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("compound alias ls intent");
    let compound_alias_view = compound_alias.canonical.command_view(compound_alias_ls);
    assert!(
        compound_alias_view
            .operators
            .contains(&"$(...)".to_string()),
        "compound boundary must preserve surviving alias capture: {compound_alias_view:?}"
    );
    let group_redirect_alias = lower(
        "echo \"$( { ls missing >/dev/null; } 2>&1 )\"",
        ShellDialect::Bash,
    );
    let group_redirect_ls = group_redirect_alias
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("group redirect alias ls");
    let group_redirect_view = group_redirect_alias
        .canonical
        .command_view(group_redirect_ls);
    assert!(
        group_redirect_view
            .operators
            .contains(&"$(...)".to_string()),
        "group stderr alias must expose captured stderr to child view: {group_redirect_view:?}"
    );
    let indexed_group_alias = lower(
        "echo \"$( { ls missing >/dev/null; } 2>&1 3>audit )\"",
        ShellDialect::Bash,
    );
    let indexed_group_ls = indexed_group_alias
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("indexed group alias ls");
    let indexed_group_view = indexed_group_alias.canonical.command_view(indexed_group_ls);
    assert!(
        indexed_group_view.operators.contains(&"$(...)".to_string()),
        "indexed compound boundary must retain exposed capture: {indexed_group_view:?}"
    );
    let inherited_descriptor = lower(
        "echo \"$( { ls missing >/dev/null 2>&3; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let inherited_ls = inherited_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("inherited descriptor ls");
    let inherited_view = inherited_descriptor.canonical.command_view(inherited_ls);
    assert!(
        inherited_view.operators.contains(&"$(...)".to_string()),
        "child must inherit enclosing group nonstandard descriptor capture: {inherited_view:?}"
    );
    assert!(
        !inherited_view.edges.iter().any(|fact| {
            fact.operator == "2>&" && (fact.unresolved || fact.certainty == "unresolved")
        }),
        "resolved inherited descriptor hop must not retain false uncertainty: {inherited_view:?}"
    );
    assert!(
        !inherited_view.unresolved,
        "inherited descriptor capture should resolve without unresolved evidence: {inherited_view:?}"
    );
    let chained_inherited = lower(
        "echo \"$( { ls missing >/dev/null 4>&3 2>&4; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let chained_ls = chained_inherited
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("chained inherited ls");
    let chained_view = chained_inherited.canonical.command_view(chained_ls);
    assert!(
        chained_view.operators.contains(&"$(...)".to_string()),
        "chained inherited descriptor capture must survive snapshots: {chained_view:?}"
    );
    assert!(
        !chained_view.edges.iter().any(|fact| {
            (fact.operator == "4>&" || fact.operator == "2>&")
                && (fact.unresolved || fact.certainty == "unresolved")
        }),
        "chained inherited descriptor hops must resolve statically: {chained_view:?}"
    );
    let nonfinal_stderr_capture = lower(
        "echo \"$( { ls missing >/dev/null 2>&3 | cat >/dev/null; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let nonfinal_ls = nonfinal_stderr_capture
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("nonfinal stderr ls");
    let nonfinal_view = nonfinal_stderr_capture.canonical.command_view(nonfinal_ls);
    assert!(
        nonfinal_view.operators.contains(&"$(...)".to_string()),
        "explicit inherited stderr must survive a nonfinal pipe stage: {nonfinal_view:?}"
    );
    let pipe_both_overwritten = lower(
        "echo \"$( { ls missing >/dev/null 2>&3 |& cat >/dev/null; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let pipe_both_ls = pipe_both_overwritten
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("pipe-both overwritten ls");
    let pipe_both_view = pipe_both_overwritten.canonical.command_view(pipe_both_ls);
    assert!(
        !pipe_both_view.operators.contains(&"$(...)".to_string()),
        "implicit |& overwrite must supersede inherited stderr capture: {pipe_both_view:?}"
    );
    let file_open_capture = lower(
        "echo \"$( { printf hi 2>&-; } 2>&1 1>/dev/null )\"",
        ShellDialect::Bash,
    );
    let file_open_printf = file_open_capture
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("file-open printf");
    let file_open_view = file_open_capture.canonical.command_view(file_open_printf);
    assert!(
        !file_open_view.operators.contains(&"$(...)".to_string()),
        "file-open group routing must not fabricate capture for closed stderr: {file_open_view:?}"
    );
    assert!(
        file_open_view
            .edges
            .iter()
            .any(|fact| fact.relation == "write" && fact.target == "file:/dev/null"),
        "file-open group routing must retain file write connectivity: {file_open_view:?}"
    );
    let file_chain_capture = lower(
        "echo \"$( { printf hi 2>&-; } 2>&1 3>out 1>&3 )\"",
        ShellDialect::Bash,
    );
    let file_chain_printf = file_chain_capture
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("file-chain printf");
    let file_chain_view = file_chain_capture.canonical.command_view(file_chain_printf);
    assert!(
        !file_chain_view.operators.contains(&"$(...)".to_string()),
        "snapshotted file route must not fabricate capture: {file_chain_view:?}"
    );
    assert!(
        file_chain_view.edges.iter().any(|fact| {
            fact.operator == "compound"
                && fact.relation == "stream_transfer"
                && fact.source == "stdout"
                && fact.target == "fd:3"
        }) && file_chain_view
            .edges
            .iter()
            .any(|fact| fact.relation == "write" && fact.target == "file:out"),
        "snapshotted file route must connect child output to the file route: {file_chain_view:?}"
    );
    let readwrite_capture = lower(
        "echo \"$( { printf hi 2>&-; } 2>&1 1<>out )\"",
        ShellDialect::Bash,
    );
    let readwrite_printf = readwrite_capture
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("readwrite printf");
    let readwrite_view = readwrite_capture.canonical.command_view(readwrite_printf);
    assert!(
        !readwrite_view.operators.contains(&"$(...)".to_string()),
        "bidirectional file route must not fabricate capture: {readwrite_view:?}"
    );
    assert!(
        readwrite_view.edges.iter().any(|fact| {
            fact.relation == "write" && fact.target == "file:out" && fact.access == "read_write"
        }) && readwrite_view.edges.iter().any(|fact| {
            fact.relation == "read" && fact.source == "file:out" && fact.access == "read_write"
        }),
        "bidirectional file route must preserve both read and write connectivity: {readwrite_view:?}"
    );
    let closed_standard_capture = lower("{ ls missing 2>&1; } 1>&-", ShellDialect::Bash);
    let closed_standard_ls = closed_standard_capture
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("closed standard ls");
    let closed_standard_view = closed_standard_capture
        .canonical
        .command_view(closed_standard_ls);
    assert!(
        closed_standard_view.edges.iter().any(|fact| {
            fact.operator == "2>&" && (fact.unresolved || fact.certainty == "unresolved")
        }),
        "duplication from inherited closed stdout must stay unresolved: {closed_standard_view:?}"
    );
    let group_pipe_both_overwrite = lower(
        "echo \"$( { { ls missing >/dev/null; } 2>&3 |& cat >/dev/null; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let group_pipe_both_ls = group_pipe_both_overwrite
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("group pipe-both overwrite ls");
    let group_pipe_both_view = group_pipe_both_overwrite
        .canonical
        .command_view(group_pipe_both_ls);
    assert!(
        !group_pipe_both_view
            .operators
            .contains(&"$(...)".to_string()),
        "inner group connectors must see |& overwrite before capture routing: {group_pipe_both_view:?}"
    );
    let compound_pipe_both_body = lower(
        "echo \"$( { { printf hi 1>&2 2>&-; } 1>&3 2>/dev/null |& cat >/dev/null; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let compound_body_printf = compound_pipe_both_body
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("compound body printf");
    let compound_body_view = compound_pipe_both_body
        .canonical
        .command_view(compound_body_printf);
    assert!(
        compound_body_view
            .operators
            .contains(&"$(...)".to_string()),
        "compound |& bindings must be installed before lowering body redirects: {compound_body_view:?}"
    );
    let pipeline_inherited = lower("{ ls missing 2>&1 | cat; } 1>&-", ShellDialect::Bash);
    let pipeline_inherited_ls = pipeline_inherited
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("pipeline inherited ls");
    let pipeline_inherited_view = pipeline_inherited
        .canonical
        .command_view(pipeline_inherited_ls);
    assert!(
        pipeline_inherited_view.edges.iter().any(|fact| {
            fact.operator == "2>&" && !fact.unresolved && fact.certainty != "unresolved"
        }),
        "producer stdout pipe must satisfy 2>&1 despite closed outer stdout: {pipeline_inherited_view:?}"
    );
    let pipeline_no_capture = lower(
        "echo \"$( { ls missing 2>&1 | cat; } 1>&1 )\"",
        ShellDialect::Bash,
    );
    let pipeline_no_capture_ls = pipeline_no_capture
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("pipeline no capture ls");
    let pipeline_no_capture_view = pipeline_no_capture
        .canonical
        .command_view(pipeline_no_capture_ls);
    assert!(
        !pipeline_no_capture_view
            .operators
            .contains(&"$(...)".to_string()),
        "nonfinal producer must not inherit substitution capture through 1>&1: {pipeline_no_capture_view:?}"
    );
    let plain_group_pipe_both = lower("{ echo hi; } |& cat", ShellDialect::Bash);
    assert!(!plain_group_pipe_both.canonical.incomplete);
    for edge in plain_group_pipe_both.canonical.edges() {
        let operator = plain_group_pipe_both
            .canonical
            .provenance()
            .get(edge.provenance)
            .map(|provenance| provenance.operator.as_str())
            .unwrap_or("");
        if operator == "|&" {
            assert_eq!(edge.certainty.as_str(), "known");
        }
    }
    let combined_route_capture = lower(
        "echo \"$( { printf hi 2>&-; } 3>&1 &>out 2>&3 3>&- )\"",
        ShellDialect::Bash,
    );
    let combined_route_printf = combined_route_capture
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("combined route printf");
    let combined_route_view = combined_route_capture
        .canonical
        .command_view(combined_route_printf);
    assert!(
        !combined_route_view
            .operators
            .contains(&"$(...)".to_string()),
        "combined redirect route must not fall back to captured stdout: {combined_route_view:?}"
    );
    assert!(
        combined_route_view
            .edges
            .iter()
            .any(|fact| fact.relation == "write" && fact.target == "file:out"),
        "combined redirect route must retain file output connectivity: {combined_route_view:?}"
    );
    let input_route_capture = lower(
        "printf data > >( { cat 3<&-; } 3<&0 <in )",
        ShellDialect::Bash,
    );
    let input_route_cat = input_route_capture
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("input route cat");
    let input_route_view = input_route_capture.canonical.command_view(input_route_cat);
    assert!(
        !input_route_view
            .operators
            .contains(&">(...)".to_string()),
        "input redirect route must not fall back to process substitution input: {input_route_view:?}"
    );
    assert!(
        input_route_view
            .edges
            .iter()
            .any(|fact| fact.relation == "read" && fact.source == "file:in"),
        "input redirect route must retain file input connectivity: {input_route_view:?}"
    );
    let input_alias = lower(
        "printf data > >( { read -u 3 line 3<&0 </dev/null; } 0<&0 )",
        ShellDialect::Bash,
    );
    let input_alias_read = input_alias
        .intents
        .iter()
        .position(|intent| intent.program == "read")
        .expect("input alias read");
    let input_alias_view = input_alias.canonical.command_view(input_alias_read);
    assert!(
        input_alias_view.operators.contains(&">(...)".to_string()),
        "nonstandard input alias must preserve substitution input exposure: {input_alias_view:?}"
    );
    let deterministic_alias = "{ printf hi 1>&3 2>&3; } 3>&1";
    let deterministic_first = lower(deterministic_alias, ShellDialect::Bash);
    let deterministic_second = lower(deterministic_alias, ShellDialect::Bash);
    assert_eq!(
        deterministic_first.canonical, deterministic_second.canonical,
        "compound descriptor connectors must be emitted deterministically"
    );
    let here_input_capture = lower(
        "printf data > >( { cat 3<&-; } 3<&0 <<<word )",
        ShellDialect::Bash,
    );
    let here_input_cat = here_input_capture
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("here input route cat");
    let here_input_view = here_input_capture.canonical.command_view(here_input_cat);
    assert!(
        !here_input_view.operators.contains(&">(...)".to_string()),
        "here-input route must not fall back to process substitution input: {here_input_view:?}"
    );
    assert!(
        here_input_view
            .edges
            .iter()
            .any(|fact| fact.relation == "stream_transfer" && fact.operator == "<<<"),
        "here-input route must retain here-string connectivity: {here_input_view:?}"
    );
    let implicit_rebind = lower(
        "echo \"$( { { printf hi 1>&4 2>&-; } 4>&2 1>&3 |& cat >/dev/null; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let implicit_rebind_printf = implicit_rebind
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("implicit rebind printf");
    let implicit_rebind_view = implicit_rebind
        .canonical
        .command_view(implicit_rebind_printf);
    assert!(
        !implicit_rebind_view
            .operators
            .contains(&"$(...)".to_string()),
        "implicit |& rebinding must use a separate descriptor slot: {implicit_rebind_view:?}"
    );
    let inherited_nonstandard = lower(
        "echo \"$( { printf hi 3>&1 >/dev/null; } 1>&1 )\"",
        ShellDialect::Bash,
    );
    let inherited_nonstandard_printf = inherited_nonstandard
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("inherited nonstandard printf");
    let inherited_nonstandard_view = inherited_nonstandard
        .canonical
        .command_view(inherited_nonstandard_printf);
    assert!(
        inherited_nonstandard_view
            .operators
            .contains(&"$(...)".to_string()),
        "saved nonstandard inherited stdout alias must preserve capture: {inherited_nonstandard_view:?}"
    );
    let local_route_separation = lower(
        "echo \"$( { { printf hi 1>&3 2>&-; } 3>&1 &>b; } )\"",
        ShellDialect::Bash,
    );
    let local_route_printf = local_route_separation
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("local route separation printf");
    let local_route_occurrence = local_route_separation
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| {
            occurrence.command_index == Some(local_route_printf) && occurrence.program == "printf"
        })
        .expect("local route printf occurrence");
    let mut reachable: Vec<usize> = local_route_separation
        .canonical
        .endpoints()
        .iter()
        .enumerate()
        .filter(|(_, endpoint)| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(local_route_occurrence.id)
                && endpoint.value == "1"
        })
        .map(|(endpoint, _)| endpoint)
        .collect();
    assert!(!reachable.is_empty(), "local route stdout endpoints");
    let mut seen = Vec::new();
    while let Some(endpoint) = reachable.pop() {
        if seen.contains(&endpoint) {
            continue;
        }
        seen.push(endpoint);
        for edge in local_route_separation.canonical.edges() {
            if edge.source == endpoint {
                reachable.push(edge.target);
            }
        }
    }
    let reachable_files: Vec<String> = seen
        .into_iter()
        .filter_map(|endpoint| {
            local_route_separation
                .canonical
                .endpoints()
                .get(endpoint)
                .filter(|endpoint| endpoint.kind == CanonicalEndpointKind::File)
                .map(|endpoint| endpoint.label())
        })
        .collect();
    assert!(
        !reachable_files.iter().any(|file| file == "file:b"),
        "saved original stdout must not reconnect to replacement combined route: {reachable_files:?}"
    );
    let simple_combined = lower("printf hi &>a &>>b", ShellDialect::Bash);
    let combined_writes: Vec<(String, String)> = simple_combined
        .canonical
        .edges()
        .iter()
        .filter(|edge| edge.operation == CanonicalOperation::Write)
        .filter_map(|edge| {
            let target = simple_combined.canonical.endpoints().get(edge.target)?;
            if target.kind != CanonicalEndpointKind::File {
                return None;
            }
            let operator = simple_combined
                .canonical
                .provenance()
                .get(edge.provenance)
                .map(|provenance| provenance.operator.clone())?;
            Some((operator, target.value.clone()))
        })
        .collect();
    assert!(combined_writes
        .iter()
        .any(|(operator, target)| operator == "&>" && target == "a"));
    assert!(combined_writes
        .iter()
        .any(|(operator, target)| operator == "&>>" && target == "b"));
    for (source, operation) in [
        ("cat /etc/config", "read"),
        ("rm /etc/config", "delete"),
        ("chmod 600 /etc/config", "modify"),
    ] {
        let policy = format!(
            r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {{
                context.canonical_operation_targets.contains({{
                    operation: "{operation}",
                    target: "/etc/config"
                }})
            }};
            "#
        );
        assert!(
            !engine(&policy)
                .check(source, ShellDialect::Bash)
                .expect("operation-target policy evaluates")
                .allowed,
            "{operation} operation/target record must be policy-visible"
        );
    }
    let rebound_snapshot = lower(
        "echo \"$( { { printf hi 2>&-; } 1>&2 2>&3; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let rebound_printf = rebound_snapshot
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("rebound snapshot printf");
    let rebound_view = rebound_snapshot.canonical.command_view(rebound_printf);
    assert!(
        !rebound_view.operators.contains(&"$(...)".to_string()),
        "rebound descriptor slot must stay separate from original snapshot: {rebound_view:?}"
    );
    let trap_pipe = lower("trap -p 1>&2 |& cat", ShellDialect::Bash);
    let trap_redirect = trap_pipe
        .canonical
        .edges()
        .iter()
        .find(|edge| {
            trap_pipe
                .canonical
                .provenance()
                .get(edge.provenance)
                .is_some_and(|provenance| provenance.operator == "1>&")
        })
        .expect("trap stdout-two redirect");
    let trap_source = trap_pipe
        .canonical
        .endpoints()
        .get(trap_redirect.source)
        .expect("trap redirect source endpoint");
    assert_eq!(trap_source.label(), "stderr");
    assert!(trap_pipe.canonical.edges().iter().any(|edge| {
        trap_pipe
            .canonical
            .provenance()
            .get(edge.provenance)
            .is_some_and(|provenance| provenance.operator == "|&")
            && edge.certainty.as_str() != "known"
    }));
    let repeated_combined = lower(
        "echo \"$( { printf hi 1>&3 2>&-; } &>a 3>&1 &>b )\"",
        ShellDialect::Bash,
    );
    let repeated_printf = repeated_combined
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("repeated combined printf");
    let repeated_printf_stdout = repeated_combined
        .canonical
        .occurrences()
        .iter()
        .find(|occurrence| {
            occurrence.command_index == Some(repeated_printf) && occurrence.program == "printf"
        })
        .expect("repeated combined printf occurrence");
    let stdout_endpoints: Vec<usize> = repeated_combined
        .canonical
        .endpoints()
        .iter()
        .enumerate()
        .filter(|(_, endpoint)| {
            endpoint.kind == CanonicalEndpointKind::Stream
                && endpoint.owner == Some(repeated_printf_stdout.id)
                && endpoint.value == "1"
        })
        .map(|(endpoint, _)| endpoint)
        .collect();
    let route_endpoint = repeated_combined
        .canonical
        .edges()
        .iter()
        .find(|edge| {
            edge.operation == CanonicalOperation::StreamTransfer
                && stdout_endpoints.contains(&edge.source)
                && repeated_combined
                    .canonical
                    .provenance()
                    .get(edge.provenance)
                    .is_some_and(|provenance| provenance.operator == "compound")
        })
        .map(|edge| edge.target)
        .expect("repeated combined route endpoint");
    let combined_endpoint = repeated_combined
        .canonical
        .edges()
        .iter()
        .find(|edge| {
            edge.operation == CanonicalOperation::StreamTransfer && edge.source == route_endpoint
        })
        .map(|edge| edge.target)
        .expect("repeated combined destination endpoint");
    let combined_files: Vec<String> = repeated_combined
        .canonical
        .edges()
        .iter()
        .filter(|edge| {
            edge.operation == CanonicalOperation::Write && edge.source == combined_endpoint
        })
        .filter_map(|edge| {
            repeated_combined
                .canonical
                .endpoints()
                .get(edge.target)
                .map(|endpoint| endpoint.label())
        })
        .collect();
    assert!(combined_files.iter().any(|file| file == "file:a"));
    assert!(!combined_files.iter().any(|file| file == "file:b"));
    let trap_inherited = lower(
        "echo \"$( { trap 'ls missing >/dev/null 2>&3' USR1; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let trap_inherited_ls = trap_inherited
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("trap handler inherited ls");
    let trap_inherited_view = trap_inherited.canonical.command_view(trap_inherited_ls);
    assert!(
        !trap_inherited_view
            .operators
            .contains(&"$(...)".to_string()),
        "deferred trap handler must not inherit enclosing capture: {trap_inherited_view:?}"
    );
    let trap_nested_boundary = lower(
        "echo \"$( { trap '{ ls missing >/dev/null 2>&3; }' USR1; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let trap_nested_ls = trap_nested_boundary
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("trap nested boundary ls");
    let trap_nested_view = trap_nested_boundary.canonical.command_view(trap_nested_ls);
    assert!(
        !trap_nested_view.operators.contains(&"$(...)".to_string()),
        "inherited lookup must stop at trap boundary: {trap_nested_view:?}"
    );
    let nested_inherited_descriptor = lower(
        "echo \"$( { { ls missing >/dev/null 2>&3; } } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let nested_inherited_ls = nested_inherited_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("nested inherited descriptor ls");
    let nested_inherited_view = nested_inherited_descriptor
        .canonical
        .command_view(nested_inherited_ls);
    assert!(
        nested_inherited_view
            .operators
            .contains(&"$(...)".to_string()),
        "nested child must inherit enclosing nonstandard descriptor capture: {nested_inherited_view:?}"
    );
    let nested_chained_inherited = lower(
        "echo \"$( { { ls missing >/dev/null 2>&4; } 4>&3; } 3>&1 )\"",
        ShellDialect::Bash,
    );
    let nested_chained_ls = nested_chained_inherited
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("nested chained inherited ls");
    let nested_chained_view = nested_chained_inherited
        .canonical
        .command_view(nested_chained_ls);
    assert!(
        nested_chained_view
            .operators
            .contains(&"$(...)".to_string()),
        "nested inherited snapshots must resolve through enclosing groups: {nested_chained_view:?}"
    );
    let closed_group_descriptor = lower(
        "echo \"$( { printf hi 2>&-; } 2>&1 1>&- )\"",
        ShellDialect::Bash,
    );
    let closed_printf = closed_group_descriptor
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("closed group printf");
    let closed_view = closed_group_descriptor
        .canonical
        .command_view(closed_printf);
    assert!(
        !closed_view.operators.contains(&"$(...)".to_string()),
        "closed group stdout descriptor must not reconnect child output to capture: {closed_view:?}"
    );
    let group_stderr_capture = lower(
        "echo \"$( { ls missing >/dev/null; } 2>&1 1>&- )\"",
        ShellDialect::Bash,
    );
    let group_stderr_ls = group_stderr_capture
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("group stderr capture ls");
    let group_stderr_view = group_stderr_capture.canonical.command_view(group_stderr_ls);
    assert!(
        group_stderr_view.operators.contains(&"$(...)".to_string()),
        "closed stdout must not hide a separate captured stderr alias: {group_stderr_view:?}"
    );
    let group_no_redirect = lower(
        "echo \"$( { ls missing >/dev/null; } )\"",
        ShellDialect::Bash,
    );
    let group_no_redirect_ls = group_no_redirect
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("group no redirect ls");
    let group_no_redirect_view = group_no_redirect
        .canonical
        .command_view(group_no_redirect_ls);
    assert!(
        !group_no_redirect_view
            .operators
            .contains(&"$(...)".to_string()),
        "redirected stdout and uncaptured group stderr must not fabricate capture: {group_no_redirect_view:?}"
    );
    let pipe_both_stderr_alias = lower("{ echo hi 1>&2 |& cat; } 2>err", ShellDialect::Bash);
    assert!(all_facts(&pipe_both_stderr_alias).iter().any(|fact| {
        fact.operator == "compound" && fact.program == "echo" && fact.source == "stderr"
    }));
    let pipe_both_process_sub = lower(
        "echo hi > >(cat 2<&0 </dev/null |& cat)",
        ShellDialect::Bash,
    );
    assert!(
        !all_facts(&pipe_both_process_sub)
            .iter()
            .any(|fact| fact.operator == ">(...)"),
        "implicit |& overwrite must invalidate process-substitution input alias"
    );

    let overwritten_alias = lower("echo \"$(ls missing >/dev/null 2>&1)\"", ShellDialect::Bash);
    let overwritten_ls = overwritten_alias
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("overwritten alias ls intent");
    let overwritten_view = overwritten_alias.canonical.command_view(overwritten_ls);
    assert!(
        !overwritten_view.operators.contains(&"$(...)".to_string()),
        "fully redirected output must not fabricate capture: {overwritten_view:?}"
    );

    let both_pipe = lower("{ echo hi |& cat; } 2>err", ShellDialect::Bash);
    assert!(!all_facts(&both_pipe).iter().any(|fact| {
        fact.operator == "compound" && fact.program == "echo" && fact.source == "stderr"
    }));
    let plain_pipe = lower("{ echo hi | cat; } 2>err", ShellDialect::Bash);
    assert!(all_facts(&plain_pipe).iter().any(|fact| {
        fact.operator == "compound" && fact.program == "echo" && fact.source == "stderr"
    }));
}

#[test]
fn review_projection_dedup_exhaustion_and_view_materialization_bounds() {
    // Parallel transfer edges to the same endpoint with different certainty
    // must keep completeness in traversal identity so the known route completes.
    let mut graph = CanonicalGraph::new();
    let occ = graph.push_occurrence(manual_occurrence(Some(0), "dedup"));
    let input = manual_endpoint(&mut graph, CanonicalEndpointKind::File, occ, "in");
    let s0 = manual_endpoint(&mut graph, CanonicalEndpointKind::Stream, occ, "0");
    let s1 = manual_endpoint(&mut graph, CanonicalEndpointKind::Stream, occ, "1");
    let output = manual_endpoint(&mut graph, CanonicalEndpointKind::File, occ, "out");
    manual_edge(
        &mut graph,
        occ,
        CanonicalOperation::Read,
        input,
        s0,
        CanonicalAccessMode::Read,
        CanonicalCertainty::Known,
        "<",
        "in",
    );
    manual_edge(
        &mut graph,
        occ,
        CanonicalOperation::StreamTransfer,
        s0,
        s1,
        CanonicalAccessMode::Transfer,
        CanonicalCertainty::Possible,
        "|",
        "",
    );
    manual_edge(
        &mut graph,
        occ,
        CanonicalOperation::StreamTransfer,
        s0,
        s1,
        CanonicalAccessMode::Transfer,
        CanonicalCertainty::Known,
        "|",
        "",
    );
    manual_edge(
        &mut graph,
        occ,
        CanonicalOperation::Write,
        s1,
        output,
        CanonicalAccessMode::Write,
        CanonicalCertainty::Known,
        ">",
        "out",
    );
    let dedup_report = graph.project_equivalence();
    assert!(
        dedup_report.iter().any(|projection| projection.complete),
        "known sibling transfer must yield a complete projection: {dedup_report:?}"
    );
    assert!(!dedup_report.incomplete);

    // Exhausting the traversal state budget must be reported explicitly, not
    // mistaken for an exhaustive empty result.
    let mut chain = CanonicalGraph::new();
    let occ = chain.push_occurrence(manual_occurrence(Some(0), "chain"));
    let input = manual_endpoint(&mut chain, CanonicalEndpointKind::File, occ, "in");
    let output = manual_endpoint(&mut chain, CanonicalEndpointKind::File, occ, "out");
    let mut previous = manual_endpoint(&mut chain, CanonicalEndpointKind::Stream, occ, "0");
    manual_edge(
        &mut chain,
        occ,
        CanonicalOperation::Read,
        input,
        previous,
        CanonicalAccessMode::Read,
        CanonicalCertainty::Known,
        "<",
        "in",
    );
    for index in 1..=16_500 {
        let next = manual_endpoint(
            &mut chain,
            CanonicalEndpointKind::Stream,
            occ,
            &index.to_string(),
        );
        manual_edge(
            &mut chain,
            occ,
            CanonicalOperation::StreamTransfer,
            previous,
            next,
            CanonicalAccessMode::Transfer,
            CanonicalCertainty::Known,
            "|",
            "",
        );
        previous = next;
    }
    manual_edge(
        &mut chain,
        occ,
        CanonicalOperation::Write,
        previous,
        output,
        CanonicalAccessMode::Write,
        CanonicalCertainty::Known,
        ">",
        "out",
    );
    let exhausted = chain.project_equivalence();
    assert!(exhausted.incomplete);
    assert!(exhausted.projections.is_empty());

    // Materializing edge facts with large shared occurrence metadata must be
    // bounded and fail closed through `incomplete` instead of quadratic growth.
    let mut bulk = CanonicalGraph::new();
    let mut occurrence = manual_occurrence(Some(0), "bulk");
    occurrence.flags = (0..1000)
        .map(|index| format!("flag-{index:04}-{}", "x".repeat(80)))
        .collect();
    let occ = bulk.push_occurrence(occurrence);
    let source = manual_endpoint(&mut bulk, CanonicalEndpointKind::Stream, occ, "1");
    for index in 0..12 {
        let target_value = format!("out{index}");
        let target = manual_endpoint(&mut bulk, CanonicalEndpointKind::File, occ, &target_value);
        manual_edge(
            &mut bulk,
            occ,
            CanonicalOperation::Write,
            source,
            target,
            CanonicalAccessMode::Write,
            CanonicalCertainty::Known,
            ">",
            &target_value,
        );
    }
    let view = bulk.command_view(0);
    assert!(view.incomplete);
    assert!(view.edges.len() < 12);
    assert!(view.operations.contains(&"write".to_string()));

    // Semantically identical shared-boundary redirects are deduplicated in
    // the edge index so every child view does not rescan the full group tail.
    let mut repeated_redirect_script = "{ ".to_string();
    for index in 0..60 {
        if index > 0 {
            repeated_redirect_script.push_str("; ");
        }
        repeated_redirect_script.push_str(&format!("echo c{index}"));
    }
    repeated_redirect_script.push_str("; }");
    for _ in 0..400 {
        repeated_redirect_script.push_str(" 2>&1");
    }
    let repeated_redirect = lower(&repeated_redirect_script, ShellDialect::Bash);
    assert!(!repeated_redirect
        .intents
        .iter()
        .any(|intent| intent.has_unknown()));
    for index in 0..60 {
        let program = "echo";
        let command = repeated_redirect
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| intent.program == program)
            .nth(index)
            .map(|(index, _)| index)
            .expect("repeated redirect echo command");
        let command_view = repeated_redirect.canonical.command_view(command);
        assert!(
            command_view.edges.iter().any(|fact| fact.operator == "2>&"),
            "shared-boundary redirect fact must remain visible"
        );
        assert_eq!(
            command_view
                .edges
                .iter()
                .filter(|fact| fact.operator == "2>&")
                .count(),
            1,
            "shared-boundary redirect facts must deduplicate per view"
        );
    }
    let long_target = format!("/tmp/{}", "x".repeat(900));
    let mut numbered_duplications = format!("{{ echo ok 3>{long_target}");
    for fd in 4..44 {
        numbered_duplications.push_str(&format!(" {fd}>&3"));
    }
    numbered_duplications.push_str("; }");
    let numbered = lower(&numbered_duplications, ShellDialect::Bash);
    let numbered_view = numbered.canonical.command_view(0);
    assert!(
        numbered_view.operators.contains(&"3>".to_string())
            && numbered_view.operators.contains(&"4>&".to_string()),
        "long file-open dedup key construction must preserve descriptor facts: {numbered_view:?}"
    );
    let mut repeated_inherited = "echo \"$( { ".to_string();
    for index in 0..40 {
        repeated_inherited.push_str(&format!("cat f{index} 2>&3; "));
    }
    repeated_inherited.push_str("} 3>&1 )\"");
    let repeated_inherited_program = lower(&repeated_inherited, ShellDialect::Bash);
    for index in 0..40 {
        let command = repeated_inherited_program
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| intent.program == "cat")
            .nth(index)
            .map(|(index, _)| index)
            .expect("repeated inherited cat command");
        let command_view = repeated_inherited_program.canonical.command_view(command);
        assert!(command_view.operators.contains(&"$(...)".to_string()));
        assert_eq!(
            command_view
                .edges
                .iter()
                .filter(|fact| fact.operator == "2>&")
                .count(),
            1
        );
    }
    let mut repeated_sibling_groups = "echo \"$( { ".to_string();
    for index in 0..30 {
        repeated_sibling_groups.push_str(&format!("{{ cat g{index}; }} 2>&3; "));
    }
    repeated_sibling_groups.push_str("} 3>&1 )\"");
    let repeated_sibling_program = lower(&repeated_sibling_groups, ShellDialect::Bash);
    for index in 0..30 {
        let command = repeated_sibling_program
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| intent.program == "cat")
            .nth(index)
            .map(|(index, _)| index)
            .expect("repeated sibling group cat");
        let command_view = repeated_sibling_program.canonical.command_view(command);
        assert!(command_view.operators.contains(&"$(...)".to_string()));
        assert_eq!(
            command_view
                .edges
                .iter()
                .filter(|fact| fact.operator == "2>&")
                .count(),
            1
        );
    }
    let mut outer_candidate = "echo".to_string();
    for index in 0..20 {
        outer_candidate.push_str(&format!(" \"$(cat f{index})\""));
    }
    for _ in 0..200 {
        outer_candidate.push_str(" 2>&1");
    }
    let outer_candidate_program = lower(&outer_candidate, ShellDialect::Bash);
    for index in 0..20 {
        let command = outer_candidate_program
            .intents
            .iter()
            .enumerate()
            .filter(|(_, intent)| intent.program == "cat")
            .nth(index)
            .map(|(index, _)| index)
            .expect("outer candidate cat");
        let command_view = outer_candidate_program.canonical.command_view(command);
        assert!(!command_view.edges.iter().any(|fact| fact.operator == "2>&"));
    }

    let mut projection_bytes_graph = CanonicalGraph::new();
    let projection_occ =
        projection_bytes_graph.push_occurrence(manual_occurrence(Some(0), "projection"));
    let large_input = format!("in-{}", "x".repeat(128 * 1024));
    let projection_input = manual_endpoint(
        &mut projection_bytes_graph,
        CanonicalEndpointKind::File,
        projection_occ,
        &large_input,
    );
    let projection_stream = manual_endpoint(
        &mut projection_bytes_graph,
        CanonicalEndpointKind::Stream,
        projection_occ,
        "s0",
    );
    let projection_output = manual_endpoint(
        &mut projection_bytes_graph,
        CanonicalEndpointKind::File,
        projection_occ,
        "out",
    );
    manual_edge(
        &mut projection_bytes_graph,
        projection_occ,
        CanonicalOperation::Read,
        projection_input,
        projection_stream,
        CanonicalAccessMode::Read,
        CanonicalCertainty::Known,
        "<",
        &large_input,
    );
    manual_edge(
        &mut projection_bytes_graph,
        projection_occ,
        CanonicalOperation::Decode,
        projection_stream,
        projection_stream,
        CanonicalAccessMode::Read,
        CanonicalCertainty::Known,
        "decode",
        "",
    );
    manual_edge(
        &mut projection_bytes_graph,
        projection_occ,
        CanonicalOperation::Write,
        projection_stream,
        projection_output,
        CanonicalAccessMode::Write,
        CanonicalCertainty::Known,
        ">",
        "out",
    );
    let retained_report = projection_bytes_graph.project_equivalence();
    assert!(retained_report.incomplete);
    assert!(retained_report.projections.len() < 100);

    let mut no_write_cycle = CanonicalGraph::new();
    let cycle_occ = no_write_cycle.push_occurrence(manual_occurrence(Some(0), "cycle"));
    let cycle_input = manual_endpoint(
        &mut no_write_cycle,
        CanonicalEndpointKind::File,
        cycle_occ,
        "in",
    );
    let cycle_stream = manual_endpoint(
        &mut no_write_cycle,
        CanonicalEndpointKind::Stream,
        cycle_occ,
        "s0",
    );
    manual_edge(
        &mut no_write_cycle,
        cycle_occ,
        CanonicalOperation::Read,
        cycle_input,
        cycle_stream,
        CanonicalAccessMode::Read,
        CanonicalCertainty::Known,
        "<",
        "in",
    );
    manual_edge(
        &mut no_write_cycle,
        cycle_occ,
        CanonicalOperation::Decode,
        cycle_stream,
        cycle_stream,
        CanonicalAccessMode::Read,
        CanonicalCertainty::Known,
        "decode",
        "",
    );
    let cycle_report = no_write_cycle.project_equivalence();
    assert!(cycle_report.incomplete);
    assert!(cycle_report.projections.is_empty());
}

#[test]
fn review_single_command_lookup_rejects_ambiguous_intents() {
    let program = lower("echo hi | cat; echo hi |& cat", ShellDialect::Bash);
    assert_eq!(program.intents[0], program.intents[2]);
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_operators.contains("|&")
        };
    "#;
    let spec = ValidationSpec::from_policy(policy);
    let validator = CedarValidator::new(&spec).expect("validator compiles");
    let risk = score_intent_program(&program);

    // The exact second producer reference must use its own `|&` canonical view.
    let exact = validator
        .evaluate_single_command(&program.intents[2], &program, &risk)
        .expect_err("second producer must see the |& connector");
    assert_eq!(exact.rule, "cedar_deny");
    assert!(!exact.policy_ids.is_empty());

    // A structurally equal clone is ambiguous because the first producer has
    // different canonical facts.
    let cloned = program.intents[2].clone();
    let ambiguous = validator
        .evaluate_single_command(&cloned, &program, &risk)
        .expect_err("ambiguous clone must be rejected");
    assert_eq!(ambiguous.rule, "cedar_command_index");

    let mut missing = program.intents[0].clone();
    missing.program = "not-present".to_string();
    let unmatched = validator
        .evaluate_single_command(&missing, &program, &risk)
        .expect_err("unmatched intent must be rejected");
    assert_eq!(unmatched.rule, "cedar_command_index");
}

#[test]
fn review_pipeline_connector_overflow_reports_unknown() {
    let script = vec![":"; 21_200].join(" | ");
    let syntax = parse_script(&script, ShellDialect::Sh).expect("long pipeline parses");
    let program = lower_to_intent(&syntax, ShellDialect::Sh);
    assert_eq!(program.canonical.occurrences().len(), 21_200);
    assert!(program.canonical.incomplete);
    assert!(program.intents.iter().any(|intent| {
        intent.effects.iter().any(|effect| {
            matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("canonical dataflow evidence")
            )
        })
    }));

    let compound_script = format!("{script}; {{ :; }} >out");
    let compound_syntax =
        parse_script(&compound_script, ShellDialect::Sh).expect("overflow compound parses");
    let compound_program = lower_to_intent(&compound_syntax, ShellDialect::Sh);
    let synthetic = compound_program
        .intents
        .iter()
        .rev()
        .find(|intent| intent.program == ":redirect")
        .expect("compound trailing redirect carrier");
    assert!(synthetic.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("canonical dataflow evidence")
    )));

    let trap_pipeline_script = vec!["trap -p"; 21_200].join(" | ");
    let trap_syntax =
        parse_script(&trap_pipeline_script, ShellDialect::Bash).expect("trap pipeline parses");
    let trap_program = lower_to_intent(&trap_syntax, ShellDialect::Bash);
    assert!(trap_program.canonical.incomplete);
    assert!(
        trap_program
            .intents
            .iter()
            .any(|intent| intent.program == ":pipeline"
                && intent.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::Unknown { reason } if reason.contains("canonical dataflow evidence")
                ))),
        "listing-only pipeline overflow needs a policy-visible synthetic carrier"
    );

    let prefix_budget_script = format!("{}; trap -p | trap -p", vec!["trap -p"; 36_472].join("; "));
    let prefix_budget_syntax = parse_script(&prefix_budget_script, ShellDialect::Bash)
        .expect("exhausted prefix budget script parses");
    let prefix_budget_program = lower_to_intent(&prefix_budget_syntax, ShellDialect::Bash);
    assert!(prefix_budget_program.canonical.incomplete);
    assert!(
        prefix_budget_program
            .intents
            .iter()
            .any(|intent| intent.program == ":pipeline"
                && intent.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::Unknown { reason } if reason.contains("canonical dataflow evidence")
                ))),
        "pipeline stage overflow before connectors needs a policy-visible synthetic carrier"
    );

    let trap_pipe = lower("trap -p | trap -p", ShellDialect::Bash);
    let trap_pipe_carrier = trap_pipe
        .intents
        .iter()
        .position(|intent| intent.program == ":pipeline")
        .expect("non-overflow command-less pipeline carrier");
    let trap_pipe_view = trap_pipe.canonical.command_view(trap_pipe_carrier);
    assert!(trap_pipe_view.operators.contains(&"|".to_string()));
    let pipe_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_operators.contains("|")
        };
    "#;
    assert!(
        !engine(pipe_policy)
            .check("trap -p | trap -p", ShellDialect::Bash)
            .expect("trap pipeline evaluates")
            .allowed,
        "command-less pipeline operations must reach Cedar"
    );

    let descriptor_only = lower("((1)) 2>&1", ShellDialect::Bash);
    let descriptor_carrier = descriptor_only
        .intents
        .iter()
        .position(|intent| intent.program == ":pipeline")
        .expect("descriptor-only compound carrier");
    let descriptor_view = descriptor_only.canonical.command_view(descriptor_carrier);
    assert!(descriptor_view.operators.contains(&"2>&".to_string()));
    let descriptor_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_operators.contains("2>&")
        };
    "#;
    assert!(
        !engine(descriptor_policy)
            .check("((1)) 2>&1", ShellDialect::Bash)
            .expect("descriptor-only compound evaluates")
            .allowed,
        "command-less descriptor modification must reach Cedar"
    );

    let descriptor_pipe = lower("((1)) 2>&1 | cat", ShellDialect::Bash);
    let descriptor_pipe_carrier = descriptor_pipe
        .intents
        .iter()
        .position(|intent| intent.program == ":pipeline")
        .expect("orphan compound descriptor carrier alongside cat");
    assert!(descriptor_pipe
        .canonical
        .command_view(descriptor_pipe_carrier)
        .operators
        .contains(&"2>&".to_string()));
    assert!(
        !engine(descriptor_policy)
            .check("((1)) 2>&1 | cat", ShellDialect::Bash)
            .expect("descriptor compound pipe evaluates")
            .allowed,
        "orphan compound operations must reach Cedar alongside command intents"
    );
    let represented_group_pipe = lower("{ echo hi; } | cat", ShellDialect::Bash);
    assert!(
        !represented_group_pipe
            .intents
            .iter()
            .any(|intent| intent.program == ":pipeline"),
        "group-owned operations represented by child intents must not add duplicate carriers"
    );

    let handler_capture = lower(
        "for x in $(trap 'echo hi' EXIT); do :; done",
        ShellDialect::Bash,
    );
    let handler_capture_echo = handler_capture
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("trap handler echo");
    assert!(!handler_capture
        .canonical
        .command_view(handler_capture_echo)
        .operators
        .contains(&"$(...)".to_string()));
    let handler_capture_carrier = handler_capture
        .intents
        .iter()
        .position(|intent| intent.program == ":pipeline")
        .expect("orphan capture carrier");
    assert!(handler_capture
        .canonical
        .command_view(handler_capture_carrier)
        .operators
        .contains(&"$(...)".to_string()));
    let capture_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_operators.contains("$(...)")
        };
    "#;
    assert!(
        !engine(capture_policy)
            .check(
                "for x in $(trap 'echo hi' EXIT); do :; done",
                ShellDialect::Bash
            )
            .expect("handler capture evaluates")
            .allowed,
        "orphan deferred-handler capture must reach Cedar"
    );

    let grouped_capture = lower(
        "for x in $( { ((1)) 2>&1; } ); do :; done",
        ShellDialect::Bash,
    );
    let grouped_capture_carrier = grouped_capture
        .intents
        .iter()
        .position(|intent| intent.program == ":pipeline")
        .expect("endpointless non-trap capture anchor carrier");
    let grouped_capture_view = grouped_capture
        .canonical
        .command_view(grouped_capture_carrier);
    assert!(grouped_capture_view
        .operators
        .contains(&"$(...)".to_string()));
    assert!(grouped_capture_view.operators.contains(&"2>&".to_string()));

    let stderr_capture = lower(
        "for x in $( { ls missing >/dev/null; } 2>&1 ); do :; done",
        ShellDialect::Bash,
    );
    assert!(
        !stderr_capture
            .intents
            .iter()
            .any(|intent| intent.program == ":pipeline"),
        "stderr-exposed compound producer must not create orphan pipeline carrier"
    );
    assert!(!stderr_capture
        .intents
        .iter()
        .any(|intent| intent.has_unknown()));
    let stderr_capture_ls = stderr_capture
        .intents
        .iter()
        .position(|intent| intent.program == "ls")
        .expect("stderr capture ls");
    assert!(stderr_capture
        .canonical
        .command_view(stderr_capture_ls)
        .operators
        .contains(&"$(...)".to_string()));

    let mut repeated_capture_script = "echo".to_string();
    for _ in 0..17 {
        repeated_capture_script.push_str(" \"$( { printf hi; } )\"");
    }
    let repeated_capture = lower(&repeated_capture_script, ShellDialect::Bash);
    assert!(
        !repeated_capture
            .intents
            .iter()
            .any(|intent| intent.program == ":pipeline"),
        "reachable compound capture owners must not create pipeline carriers"
    );
    assert!(!repeated_capture
        .intents
        .iter()
        .any(|intent| intent.has_unknown()));

    let pending_capture = lower(
        "echo \"$(for x in $(trap -p); do :; done)\"",
        ShellDialect::Bash,
    );
    assert!(
        !pending_capture
            .intents
            .iter()
            .any(|intent| intent.program == ":pipeline"),
        "pending enclosing command must represent its nested capture"
    );
    let pending_echo = pending_capture
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("pending enclosing echo intent");
    let pending_echo_view = pending_capture.canonical.command_view(pending_echo);
    assert!(pending_echo_view
        .match_records
        .iter()
        .any(|record| record.operator.as_ref() == "$(...)" && record.program.as_ref() == "trap"));
    let mut repeated_pending_script = "echo".to_string();
    for _ in 0..17 {
        repeated_pending_script.push_str(" \"$(for x in $(trap -p); do :; done)\"");
    }
    let repeated_pending = lower(&repeated_pending_script, ShellDialect::Bash);
    assert!(!repeated_pending
        .intents
        .iter()
        .any(|intent| intent.program == ":pipeline"));
    assert!(!repeated_pending
        .intents
        .iter()
        .any(|intent| intent.has_unknown()));

    let mut stream_exposed = CanonicalGraph::new();
    let command_occ = stream_exposed.push_occurrence(manual_occurrence(Some(0), "echo"));
    let boundary_occ = stream_exposed.push_occurrence(manual_occurrence(None, "group"));
    let command_out = manual_endpoint(
        &mut stream_exposed,
        CanonicalEndpointKind::Stream,
        command_occ,
        "1",
    );
    let boundary_out = manual_endpoint(
        &mut stream_exposed,
        CanonicalEndpointKind::Stream,
        boundary_occ,
        "1",
    );
    let capture_ep = manual_endpoint(
        &mut stream_exposed,
        CanonicalEndpointKind::CommandSubstitution,
        boundary_occ,
        "capture",
    );
    manual_edge(
        &mut stream_exposed,
        command_occ,
        CanonicalOperation::StreamTransfer,
        command_out,
        boundary_out,
        CanonicalAccessMode::Transfer,
        CanonicalCertainty::Known,
        "compound",
        "",
    );
    manual_edge(
        &mut stream_exposed,
        boundary_occ,
        CanonicalOperation::StreamTransfer,
        boundary_out,
        capture_ep,
        CanonicalAccessMode::Transfer,
        CanonicalCertainty::Known,
        "$(...)",
        "",
    );
    let stream_exposed_view = stream_exposed.command_view(0);
    assert!(
        stream_exposed_view
            .operators
            .contains(&"$(...)".to_string()),
        "candidate edges must include stream-exposed owners outside ancestry: {stream_exposed_view:?}"
    );

    let mut inbound_capture = CanonicalGraph::new();
    let inbound_command = inbound_capture.push_occurrence(manual_occurrence(Some(0), "echo"));
    let inbound_boundary = inbound_capture.push_occurrence(manual_occurrence(None, "group"));
    let inbound_command_in = manual_endpoint(
        &mut inbound_capture,
        CanonicalEndpointKind::Stream,
        inbound_command,
        "0",
    );
    let inbound_boundary_in = manual_endpoint(
        &mut inbound_capture,
        CanonicalEndpointKind::Stream,
        inbound_boundary,
        "0",
    );
    let inbound_boundary_out = manual_endpoint(
        &mut inbound_capture,
        CanonicalEndpointKind::Stream,
        inbound_boundary,
        "1",
    );
    manual_edge(
        &mut inbound_capture,
        inbound_boundary,
        CanonicalOperation::StreamTransfer,
        inbound_boundary_in,
        inbound_command_in,
        CanonicalAccessMode::Transfer,
        CanonicalCertainty::Known,
        "compound",
        "",
    );
    manual_edge(
        &mut inbound_capture,
        inbound_boundary,
        CanonicalOperation::StreamTransfer,
        inbound_boundary_out,
        inbound_boundary_in,
        CanonicalAccessMode::Transfer,
        CanonicalCertainty::Known,
        ">(...)",
        "",
    );
    let inbound_view = inbound_capture.command_view(0);
    assert!(
        inbound_view.operators.contains(&">(...)".to_string()),
        "both capture endpoint directions must be checked: {inbound_view:?}"
    );

    let shared_pipe = lower("echo hi | { cat <in >out; }", ShellDialect::Bash);
    let shared_cat = shared_pipe
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("redirected group cat");
    let shared_cat_view = shared_pipe.canonical.command_view(shared_cat);
    assert!(
        shared_cat_view.operators.contains(&"|".to_string()),
        "shared pipe boundary must reach unexposed group descendant: {shared_cat_view:?}"
    );
    let indexed_shared_pipe = lower("echo hi | { cat; } 3>audit", ShellDialect::Bash);
    let indexed_shared_cat = indexed_shared_pipe
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("indexed redirect group cat");
    let indexed_shared_view = indexed_shared_pipe
        .canonical
        .command_view(indexed_shared_cat);
    assert!(
        indexed_shared_view.operators.contains(&"|".to_string()),
        "indexed compound boundary must preserve shared pipe visibility: {indexed_shared_view:?}"
    );
    let unexposed_indexed_pipe = lower(
        "echo hi | { cat </dev/null >/dev/null 2>&-; } 3>audit",
        ShellDialect::Bash,
    );
    let unexposed_indexed_cat = unexposed_indexed_pipe
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("unexposed indexed redirect group cat");
    let unexposed_indexed_view = unexposed_indexed_pipe
        .canonical
        .command_view(unexposed_indexed_cat);
    assert!(
        unexposed_indexed_view.operators.contains(&"|".to_string()),
        "indexed compound ancestor shared pipe candidate must not depend on stream exposure: {unexposed_indexed_view:?}"
    );
    let shared_pipe_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "cat" && context.canonical_operators.contains("|")
        };
    "#;
    assert!(
        !engine(shared_pipe_policy)
            .check("echo hi | { cat <in >out; }", ShellDialect::Bash)
            .expect("shared pipe group evaluates")
            .allowed,
        "shared-boundary pipe prohibition must match redirected group cat"
    );
    assert!(
        !engine(shared_pipe_policy)
            .check(
                "echo hi | { cat </dev/null >/dev/null 2>&-; } 3>audit",
                ShellDialect::Bash
            )
            .expect("unexposed indexed shared pipe evaluates")
            .allowed,
        "shared-boundary pipe prohibition must match indexed no-exposure group cat"
    );
    let scoped_group_redirect = lower("{ { echo hi; } 2>&3; printf ok; } 3>&1", ShellDialect::Bash);
    let scoped_group_echo = scoped_group_redirect
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("scoped nested redirect echo");
    let scoped_group_echo_view = scoped_group_redirect
        .canonical
        .command_view(scoped_group_echo);
    assert!(
        scoped_group_echo_view
            .operators
            .contains(&"2>&".to_string()),
        "inner group redirect must remain visible to its own descendant: {scoped_group_echo_view:?}"
    );
    let scoped_group_printf = scoped_group_redirect
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("scoped nested redirect printf");
    let scoped_group_printf_view = scoped_group_redirect
        .canonical
        .command_view(scoped_group_printf);
    assert!(
        !scoped_group_printf_view
            .operators
            .contains(&"2>&".to_string()),
        "inner group redirect must not leak to sibling command: {scoped_group_printf_view:?}"
    );

    let ssh_capture_pipeline = lower(
        "ssh prod 'echo $(printf hi)' | ((1)) 2>&1",
        ShellDialect::Bash,
    );
    let ssh_capture_view = ssh_capture_pipeline
        .intents
        .iter()
        .position(|intent| intent.program == "ssh")
        .map(|index| ssh_capture_pipeline.canonical.command_view(index))
        .expect("ssh view");
    assert!(ssh_capture_view.operators.contains(&"$(...)".to_string()));
    let ssh_capture_carriers: Vec<_> = ssh_capture_pipeline
        .intents
        .iter()
        .enumerate()
        .filter(|(_, intent)| intent.program == ":pipeline")
        .map(|(index, _)| index)
        .collect();
    assert!(!ssh_capture_carriers.is_empty());
    for index in ssh_capture_carriers {
        let view = ssh_capture_pipeline.canonical.command_view(index);
        assert!(view.operators.contains(&"2>&".to_string()));
        assert!(
            !view.operators.contains(&"$(...)".to_string()),
            "local carrier must not inherit remote capture: {view:?}"
        );
    }

    let ssh_mixed_pipeline = lower("ssh prod 'echo hi |& cat' | ((1)) 2>&1", ShellDialect::Bash);
    let ssh_mixed_carriers: Vec<_> = ssh_mixed_pipeline
        .intents
        .iter()
        .enumerate()
        .filter(|(_, intent)| intent.program == ":pipeline")
        .map(|(index, _)| index)
        .collect();
    assert!(
        !ssh_mixed_carriers.is_empty(),
        "local descriptor orphan must create a carrier"
    );
    for index in ssh_mixed_carriers {
        let view = ssh_mixed_pipeline.canonical.command_view(index);
        assert!(
            view.operators.contains(&"2>&".to_string()),
            "local descriptor orphan carrier must expose local op: {view:?}"
        );
        assert!(
            !view.operators.contains(&"|&".to_string()),
            "local carrier must not inherit remote pipe-both operation: {view:?}"
        );
    }

    let loop_evidence_script = "for ((i=0; i<$LIMIT; i++)); do ((1)) 2>&1; echo ok; done";
    let loop_evidence = lower(loop_evidence_script, ShellDialect::Bash);
    let loop_echo = loop_evidence
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("loop body echo");
    assert!(loop_evidence.intents[loop_echo]
        .variables_used
        .contains(&"LIMIT".to_string()));
    if let Some(loop_carrier) = loop_evidence
        .intents
        .iter()
        .position(|intent| intent.program == ":pipeline")
    {
        assert!(!loop_evidence.intents[loop_carrier]
            .variables_used
            .contains(&"LIMIT".to_string()));
    }
    let loop_evidence_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "echo" && context.variables.contains("LIMIT")
        };
    "#;
    assert!(
        !engine(loop_evidence_policy)
            .check(loop_evidence_script, ShellDialect::Bash)
            .expect("loop evidence evaluates")
            .allowed,
        "loop header evidence must stay attached to the existing command carrier"
    );

    let literal_loop_script = "for ((i=0; i<$LIMIT; i++)); do :pipeline; echo ok; done";
    let literal_loop = lower(literal_loop_script, ShellDialect::Bash);
    let literal_carrier = literal_loop
        .intents
        .iter()
        .find(|intent| intent.program == ":pipeline")
        .expect("literal :pipeline intent");
    assert!(literal_carrier
        .variables_used
        .contains(&"LIMIT".to_string()));
    let literal_loop_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == ":pipeline" && context.variables.contains("LIMIT")
        };
    "#;
    assert!(
        !engine(literal_loop_policy)
            .check(literal_loop_script, ShellDialect::Bash)
            .expect("literal pipeline evidence evaluates")
            .allowed,
        "literal :pipeline command must keep its evidence carrier priority"
    );

    let eval_permit = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let descriptor_eval = engine(eval_permit)
        .evaluate("trap -p | trap -p", ShellDialect::Bash)
        .expect("descriptor-only pipeline evaluates");
    let descriptor_actions = descriptor_eval.all_actions.join(" ; ");
    assert!(descriptor_actions.contains("non-executing"));
    assert!(!descriptor_actions.contains("run `:pipeline`"));
    let literal_pipeline_eval = engine(eval_permit)
        .evaluate(":pipeline", ShellDialect::Bash)
        .expect("literal external :pipeline evaluates");
    assert!(literal_pipeline_eval
        .all_actions
        .iter()
        .any(|action| action.contains("unknown/unsupported analysis")));
    assert!(!literal_pipeline_eval
        .all_actions
        .iter()
        .any(|action| action.contains("non-executing")));
    let synthetic_pipeline_risk = score_intent_program(&trap_pipe);
    let literal_pipeline_risk = score_intent_program(&lower(":pipeline", ShellDialect::Bash));
    assert!(
        synthetic_pipeline_risk.score() < literal_pipeline_risk.score(),
        "synthetic :pipeline carrier must not receive unmodeled external risk: {} vs {}",
        synthetic_pipeline_risk.score(),
        literal_pipeline_risk.score()
    );

    let ssh_overflow_script = format!("ssh user@prod '{prefix_budget_script}'");
    let ssh_overflow_syntax = parse_script(&ssh_overflow_script, ShellDialect::Bash)
        .expect("remote overflow script parses");
    let ssh_overflow_program = lower_to_intent(&ssh_overflow_syntax, ShellDialect::Bash);
    let ssh_intent = ssh_overflow_program
        .intents
        .iter()
        .find(|intent| intent.program == "ssh")
        .expect("ssh carrier intent");
    assert_eq!(
        ssh_intent
            .effects
            .iter()
            .filter(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("canonical dataflow evidence")
            ))
            .count(),
        1,
        "remote overflow marker must be deduplicated when folded into SSH carrier: {:?}",
        ssh_intent.effects
    );
}

#[test]
fn review_nested_boundaries_and_aggregate_budgets() {
    // Unindexed boundary under an indexed outer carrier must still reach
    // boundary-owning descendant commands and synthetic trap carriers.
    let nested_pipe = lower("echo \"$(echo hi | { cat; })\"", ShellDialect::Bash);
    let cat_index = nested_pipe
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("nested cat intent");
    let cat_view = nested_pipe.canonical.command_view(cat_index);
    assert!(
        cat_view.edges.iter().any(|fact| fact.operator == "|"),
        "indexed outer ancestor must not hide inner pipe boundary: {cat_view:?}"
    );

    let nested_trap = lower("echo \"$(trap - EXIT >out)\"", ShellDialect::Bash);
    let trap_redirect_index = nested_trap
        .intents
        .iter()
        .position(|intent| intent.program == ":redirect")
        .expect("nested trap synthetic redirect carrier");
    let trap_view = nested_trap.canonical.command_view(trap_redirect_index);
    assert!(
        trap_view
            .edges
            .iter()
            .any(|fact| fact.relation == "write" && fact.raw_target == "out"),
        "indexed outer ancestor must not hide trap redirect carrier fact: {trap_view:?}"
    );

    // An unindexed capture endpoint must not leak a sibling producer's capture
    // edge into a redirected command's view.
    let sibling_sub = lower(
        "for x in $(printf hi; cat >out); do :; done",
        ShellDialect::Bash,
    );
    let redirected_cat = sibling_sub
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("redirected cat intent");
    let redirected_view = sibling_sub.canonical.command_view(redirected_cat);
    assert!(
        !redirected_view.operators.contains(&"$(...)".to_string()),
        "unowned capture endpoint must not attach to sibling command: {redirected_view:?}"
    );

    let wrapped_producer = lower(
        "for x in $( { printf hi; } ); do :; done",
        ShellDialect::Bash,
    );
    let producer_index = wrapped_producer
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("wrapped producer intent");
    let producer_view = wrapped_producer.canonical.command_view(producer_index);
    assert!(
        producer_view.operators.contains(&"$(...)".to_string()),
        "unindexed compound producer must retain capture ownership: {producer_view:?}"
    );

    let mixed_sub = lower(
        "for x in $( { printf hi; cat >out; } ); do :; done",
        ShellDialect::Bash,
    );
    let mixed_printf = mixed_sub
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("mixed exposed printf intent");
    let mixed_printf_view = mixed_sub.canonical.command_view(mixed_printf);
    assert!(
        mixed_printf_view.operators.contains(&"$(...)".to_string()),
        "exposed compound producer must retain capture ownership: {mixed_printf_view:?}"
    );
    let mixed_cat = mixed_sub
        .intents
        .iter()
        .position(|intent| intent.program == "cat")
        .expect("mixed redirected cat intent");
    let mixed_cat_view = mixed_sub.canonical.command_view(mixed_cat);
    assert!(
        !mixed_cat_view.operators.contains(&"$(...)".to_string()),
        "redirected compound child must not inherit sibling capture ownership: {mixed_cat_view:?}"
    );

    let trap_listing = lower("for x in $(trap -p 2>err); do :; done", ShellDialect::Bash);
    let trap_carrier = trap_listing
        .intents
        .iter()
        .position(|intent| intent.program == ":redirect")
        .expect("trap listing synthetic redirect carrier");
    let trap_carrier_view = trap_listing.canonical.command_view(trap_carrier);
    assert!(
        trap_carrier_view
            .match_records
            .iter()
            .any(|record| record.operator.as_ref() == "$(...)" && record.program.as_ref() == "trap"),
        "synthetic trap carrier must retain exposed trap capture provenance: {trap_carrier_view:?}"
    );

    let prefix_trap = lower("for x in $(X=one trap -p); do :; done", ShellDialect::Bash);
    let prefix_trap_index = prefix_trap
        .intents
        .iter()
        .position(|intent| intent.program == "trap")
        .expect("prefix trap synthetic intent");
    let prefix_trap_view = prefix_trap.canonical.command_view(prefix_trap_index);
    assert!(
        prefix_trap_view
            .match_records
            .iter()
            .any(|record| record.operator.as_ref() == "$(...)" && record.program.as_ref() == "trap"),
        "synthetic trap intent without redirects must retain exposed capture provenance: {prefix_trap_view:?}"
    );

    let combined_trap = lower(
        "for x in $(X=one trap -p 2>err); do :; done",
        ShellDialect::Bash,
    );
    for program in ["trap", ":redirect"] {
        let carrier_index = combined_trap
            .intents
            .iter()
            .position(|intent| intent.program == program)
            .unwrap_or_else(|| panic!("combined trap carrier {program}"));
        let carrier_view = combined_trap.canonical.command_view(carrier_index);
        assert!(
            carrier_view
                .match_records
                .iter()
                .any(|record| record.operator.as_ref() == "$(...)" && record.program.as_ref() == "trap"),
            "each combined synthetic trap carrier must retain exposed capture provenance: {carrier_view:?}"
        );
    }

    let mut cache_mutation = lower(
        "for x in $( { printf hi; } ); do :; done",
        ShellDialect::Bash,
    );
    let cache_printf = cache_mutation
        .intents
        .iter()
        .position(|intent| intent.program == "printf")
        .expect("cache mutation printf intent");
    let non_compound_provenance = cache_mutation
        .canonical
        .push_provenance(CanonicalProvenance {
            occurrence: 0,
            operator: "neutral".to_string(),
            raw_target: String::new(),
            remote: false,
        });
    assert!(cache_mutation
        .canonical
        .command_view(cache_printf)
        .operators
        .contains(&"$(...)".to_string()));
    let compound_edges: Vec<usize> = cache_mutation
        .canonical
        .edges()
        .iter()
        .enumerate()
        .filter(|(_, edge)| {
            cache_mutation
                .canonical
                .provenance()
                .get(edge.provenance)
                .is_some_and(|provenance| provenance.operator == "compound")
        })
        .map(|(index, _)| index)
        .collect();
    assert!(!compound_edges.is_empty());
    for edge in compound_edges {
        cache_mutation
            .canonical
            .edge_mut(edge)
            .expect("compound edge")
            .provenance = non_compound_provenance;
    }
    let mutated_view = cache_mutation.canonical.command_view(cache_printf);
    let cloned_view = cache_mutation.canonical.clone().command_view(cache_printf);
    assert!(!mutated_view.operators.contains(&"$(...)".to_string()));
    assert_eq!(mutated_view, cloned_view);

    let handler_loop_trap = lower(
        "for x in $(trap 'for ((i=0; i<$LIMIT; i++)); do ((1)); done' EXIT 2>err); do :; done",
        ShellDialect::Bash,
    );
    let handler_loop = handler_loop_trap
        .intents
        .iter()
        .position(|intent| intent.program == "for")
        .expect("synthetic handler loop intent");
    let handler_loop_view = handler_loop_trap.canonical.command_view(handler_loop);
    assert!(
        !handler_loop_view
            .match_records
            .iter()
            .any(|record| record.operator.as_ref() == "$(...)" && record.program.as_ref() == "trap"),
        "deferred handler loop must not inherit immediate trap capture: {handler_loop_view:?}"
    );
    let handler_redirect = handler_loop_trap
        .intents
        .iter()
        .position(|intent| intent.program == ":redirect")
        .expect("trap redirect carrier alongside handler loop");
    let handler_redirect_view = handler_loop_trap.canonical.command_view(handler_redirect);
    assert!(
        handler_redirect_view
            .match_records
            .iter()
            .any(|record| record.operator.as_ref() == "$(...)" && record.program.as_ref() == "trap"),
        "immediate trap redirect carrier retains capture: {handler_redirect_view:?}"
    );

    let handler_descriptor_trap = lower(
        "for x in $(trap 'for ((i=0; i<$LIMIT; i++)); do ((1)); done' EXIT 2>&1); do :; done",
        ShellDialect::Bash,
    );
    let handler_descriptor_loop = handler_descriptor_trap
        .intents
        .iter()
        .position(|intent| intent.program == "for")
        .expect("synthetic handler loop intent with descriptor metadata");
    let handler_descriptor_view = handler_descriptor_trap
        .canonical
        .command_view(handler_descriptor_loop);
    assert!(
        handler_descriptor_view
            .edges
            .iter()
            .any(|fact| fact.relation == "modify" && fact.operator == "2>&"),
        "deferred handler loop must retain shared descriptor metadata: {handler_descriptor_view:?}"
    );
    assert!(
        !handler_descriptor_view
            .match_records
            .iter()
            .any(|record| record.operator.as_ref() == "$(...)" && record.program.as_ref() == "trap"),
        "deferred handler loop must not inherit immediate trap capture: {handler_descriptor_view:?}"
    );

    let find_delete = lower("find -delete", ShellDialect::Bash);
    let find_view = find_delete.canonical.command_view(0);
    assert!(
        find_view
            .edges
            .iter()
            .any(|fact| fact.relation == "delete" && fact.source == "file:."),
        "implicit find -delete target must retain the default `.` root: {find_view:?}"
    );
    let delete_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_operations.contains("delete")
        };
    "#;
    let delete_result = engine(delete_policy)
        .check("find -delete", ShellDialect::Bash)
        .expect("find -delete evaluates");
    assert!(
        !delete_result.allowed,
        "generic canonical delete prohibition must match implicit find -delete"
    );
    let empty_predicate_delete = lower("find -printf '' -delete", ShellDialect::Bash);
    let empty_predicate_view = empty_predicate_delete.canonical.command_view(0);
    assert!(
        empty_predicate_view
            .edges
            .iter()
            .any(|fact| fact.relation == "delete" && fact.source == "file:."),
        "empty predicate operand must not hide implicit find -delete: {empty_predicate_view:?}"
    );
    let literal_marker_delete = lower("rm '<implicit>'", ShellDialect::Bash);
    let literal_marker_view = literal_marker_delete.canonical.command_view(0);
    assert!(
        literal_marker_view
            .edges
            .iter()
            .any(|fact| fact.relation == "delete"
                && fact.raw_target == "<implicit>"
                && !fact.unresolved
                && fact.certainty == "known"),
        "literal <implicit> filename must remain a known static path: {literal_marker_view:?}"
    );
    let predicate_delete = lower("find -type f -delete", ShellDialect::Bash);
    let predicate_delete_view = predicate_delete.canonical.command_view(0);
    assert!(
        predicate_delete_view.edges.iter().any(|fact| {
            fact.relation == "delete"
                && fact.raw_target == "."
                && fact.source == "file:."
                && !fact.unresolved
                && fact.certainty == "known"
        }),
        "find predicate with implicit default root must retain `.` delete evidence: {predicate_delete_view:?}"
    );
    let explicit_find_delete = lower("find /tmp -type f -delete", ShellDialect::Bash);
    let explicit_find_view = explicit_find_delete.canonical.command_view(0);
    assert!(
        explicit_find_view.edges.iter().any(|fact| {
            fact.relation == "delete"
                && fact.raw_target == "/tmp"
                && !fact.unresolved
                && fact.certainty == "known"
        }),
        "explicit find search root must stay known: {explicit_find_view:?}"
    );
    for script in [
        "find -L /tmp -type f -delete",
        "find -P /tmp -delete",
        "find -- /tmp -delete",
        "find -L -- /tmp -delete",
    ] {
        let optioned = lower(script, ShellDialect::Bash);
        let optioned_view = optioned.canonical.command_view(0);
        assert!(
            optioned_view.edges.iter().any(|fact| {
                fact.relation == "delete"
                    && fact.raw_target == "/tmp"
                    && !fact.unresolved
                    && fact.certainty == "known"
            }),
            "traversal options must preserve explicit find root ({script}): {optioned_view:?}"
        );
    }
    for script in ["find '(' -type f ')' -delete", "find ! -type f -delete"] {
        let expression = lower(script, ShellDialect::Bash);
        let expression_view = expression.canonical.command_view(0);
        assert!(
            expression_view.edges.iter().any(|fact| {
                fact.relation == "delete"
                    && fact.raw_target == "."
                    && fact.source == "file:."
                    && !fact.unresolved
            }) && !expression_view.edges.iter().any(|fact| {
                fact.relation == "delete" && matches!(fact.raw_target.as_str(), "(" | "!")
            }),
            "expression operator must not become a find root ({script}): {expression_view:?}"
        );
    }
    let find_read = lower("find -- /tmp -type f -delete", ShellDialect::Bash);
    let find_read_view = find_read.canonical.command_view(0);
    assert!(find_read_view
        .edges
        .iter()
        .any(|fact| { fact.relation == "read" && fact.raw_target == "/tmp" && !fact.unresolved }));
    assert!(!find_read_view.edges.iter().any(|fact| {
        fact.relation == "read" && (fact.raw_target == "f" || fact.raw_target == "-delete")
    }));
    let reference_delete = lower("find -newer /tmp/reference -delete", ShellDialect::Bash);
    let reference_delete_view = reference_delete.canonical.command_view(0);
    assert!(reference_delete_view.edges.iter().any(|fact| {
        fact.relation == "delete"
            && fact.raw_target == "."
            && fact.source == "file:."
            && !fact.unresolved
    }));
    assert!(!reference_delete_view
        .edges
        .iter()
        .any(|fact| { fact.relation == "delete" && fact.raw_target == "/tmp/reference" }));
    assert!(reference_delete_view.edges.iter().any(|fact| {
        fact.relation == "read" && fact.raw_target == "/tmp/reference" && !fact.unresolved
    }));
    let pattern_boundary_find = lower(
        "find /tmp -name '-newer' -newer \"$REFERENCE\"",
        ShellDialect::Bash,
    );
    let pattern_boundary_view = pattern_boundary_find.canonical.command_view(0);
    assert!(pattern_boundary_view.edges.iter().any(|fact| {
        fact.relation == "read" && fact.raw_target == "$REFERENCE" && fact.unresolved
    }));
    assert!(!pattern_boundary_view
        .edges
        .iter()
        .any(|fact| { fact.relation == "read" && fact.raw_target == "-newer" }));
    for script in [
        "find -E /tmp -delete",
        "find -x /tmp -delete",
        "find -f /tmp -delete",
    ] {
        let bsd_find = lower(script, ShellDialect::Bash);
        let bsd_view = bsd_find.canonical.command_view(0);
        assert!(
            bsd_view.edges.iter().any(|fact| {
                fact.relation == "delete" && fact.raw_target == "/tmp" && !fact.unresolved
            }),
            "BSD find root must survive traversal option ({script}): {bsd_view:?}"
        );
    }
    let find_double_dash = lower("find -- -d -fstype ext4 -delete", ShellDialect::Bash);
    let find_double_dash_view = find_double_dash.canonical.command_view(0);
    assert!(find_double_dash_view.edges.iter().any(|fact| {
        fact.relation == "delete"
            && fact.raw_target == "."
            && fact.source == "file:."
            && !fact.unresolved
    }));
    assert!(!find_double_dash_view.edges.iter().any(|fact| {
        fact.relation == "delete" && (fact.raw_target == "stype" || fact.raw_target == "ext4")
    }));
    let gnu_depth_find = lower("find -d -fstype ext4 -delete", ShellDialect::Bash);
    let gnu_depth_view = gnu_depth_find.canonical.command_view(0);
    assert!(gnu_depth_view.edges.iter().any(|fact| {
        fact.relation == "delete"
            && fact.raw_target == "."
            && fact.source == "file:."
            && !fact.unresolved
    }));
    assert!(!gnu_depth_view.edges.iter().any(|fact| {
        fact.relation == "delete" && (fact.raw_target == "stype" || fact.raw_target == "ext4")
    }));
    let bsd_option_after_root = lower("find /tmp -d -fstype ext4 -delete", ShellDialect::Bash);
    let bsd_option_after_root_view = bsd_option_after_root.canonical.command_view(0);
    assert!(bsd_option_after_root_view.edges.iter().any(|fact| {
        fact.relation == "delete" && fact.raw_target == "/tmp" && !fact.unresolved
    }));
    assert!(!bsd_option_after_root_view.edges.iter().any(|fact| {
        fact.relation == "delete" && (fact.raw_target == "stype" || fact.raw_target == "ext4")
    }));
    let bsd_option_predicate = lower("find -E -fstype /second -delete", ShellDialect::Bash);
    let bsd_option_view = bsd_option_predicate.canonical.command_view(0);
    for expected in ["stype", "/second"] {
        assert!(
            bsd_option_view.edges.iter().any(|fact| {
                fact.relation == "delete" && fact.raw_target == expected && !fact.unresolved
            }),
            "BSD option phase attached root {expected} must be preserved: {bsd_option_view:?}"
        );
    }
    let bsd_attached_predicate =
        lower("find -f /first -fstype /second -delete", ShellDialect::Bash);
    let bsd_attached_view = bsd_attached_predicate.canonical.command_view(0);
    for expected in ["/first", "stype", "/second"] {
        assert!(
            bsd_attached_view.edges.iter().any(|fact| {
                fact.relation == "delete" && fact.raw_target == expected && !fact.unresolved
            }),
            "BSD attached -f root {expected} must be preserved: {bsd_attached_view:?}"
        );
    }
    let bsd_dynamic_root = lower(
        "find -f /first -fstype \"$TARGET\" -delete",
        ShellDialect::Bash,
    );
    let bsd_dynamic_view = bsd_dynamic_root.canonical.command_view(0);
    assert!(bsd_dynamic_view.edges.iter().any(|fact| {
        fact.relation == "delete" && fact.raw_target == "$TARGET" && fact.unresolved
    }));
    let bsd_reference = lower("find /tmp -Bnewer /tmp/ref -delete", ShellDialect::Bash);
    let bsd_reference_view = bsd_reference.canonical.command_view(0);
    assert!(bsd_reference_view.edges.iter().any(|fact| {
        fact.relation == "read" && fact.raw_target == "/tmp/ref" && !fact.unresolved
    }));

    for script in [
        "find /tmp -exec echo + -exec ';' -newer \"$REFERENCE\"",
        "find /tmp -exec echo {} + -newer \"$REFERENCE\"",
    ] {
        let exec_find = lower(script, ShellDialect::Bash);
        let exec_view = exec_find.canonical.command_view(0);
        assert!(
            exec_view.edges.iter().any(|fact| {
                fact.relation == "read" && fact.raw_target == "$REFERENCE" && fact.unresolved
            }),
            "find -exec terminator must preserve following predicates ({script}): {exec_view:?}"
        );
    }
    let quoted_semicolon_exec = lower(
        "find /tmp -exec echo '\\;' -newer \"$REFERENCE\"",
        ShellDialect::Bash,
    );
    let quoted_semicolon_view = quoted_semicolon_exec.canonical.command_view(0);
    assert!(!quoted_semicolon_view
        .edges
        .iter()
        .any(|fact| { fact.relation == "read" && fact.raw_target == "$REFERENCE" }));
    for script in [
        "find -f /first -Ef /second /third -delete",
        "find -f/first -delete",
    ] {
        let clustered_find = lower(script, ShellDialect::Bash);
        let clustered_view = clustered_find.canonical.command_view(0);
        for expected in ["/first", "/second", "/third"] {
            if script.contains(expected) {
                assert!(
                    clustered_view.edges.iter().any(|fact| {
                        fact.relation == "delete" && fact.raw_target == expected && !fact.unresolved
                    }),
                    "BSD clustered -f must preserve root {expected} ({script}): {clustered_view:?}"
                );
            }
        }
    }
    let punctuation_find = lower("find /first ')' /second -delete", ShellDialect::Bash);
    let punctuation_view = punctuation_find.canonical.command_view(0);
    for expected in ["/first", ")", "/second"] {
        assert!(
            punctuation_view.edges.iter().any(|fact| {
                fact.relation == "delete" && fact.raw_target == expected && !fact.unresolved
            }),
            "punctuation-named root must be preserved ({expected}): {punctuation_view:?}"
        );
    }
    let xattr_find = lower(
        "find /tmp -xattrname '-name' -newer \"$REFERENCE\"",
        ShellDialect::Bash,
    );
    let xattr_view = xattr_find.canonical.command_view(0);
    assert!(xattr_view.edges.iter().any(|fact| {
        fact.relation == "read" && fact.raw_target == "$REFERENCE" && fact.unresolved
    }));
    assert!(!xattr_view
        .edges
        .iter()
        .any(|fact| { fact.relation == "read" && fact.raw_target == "-name" }));

    let fstype_delete = lower("find -fstype ext4 -delete", ShellDialect::Bash);
    let fstype_view = fstype_delete.canonical.command_view(0);
    assert!(fstype_view.edges.iter().any(|fact| {
        fact.relation == "delete"
            && fact.raw_target == "."
            && fact.source == "file:."
            && !fact.unresolved
    }));
    assert!(!fstype_view.edges.iter().any(|fact| {
        fact.relation == "delete" && (fact.raw_target == "stype" || fact.raw_target == "ext4")
    }));
    let files0_delete = lower("find -files0-from /tmp/roots -delete", ShellDialect::Bash);
    let files0_delete_view = files0_delete.canonical.command_view(0);
    assert!(files0_delete_view
        .edges
        .iter()
        .any(|fact| { fact.relation == "delete" && fact.unresolved }));
    assert!(!files0_delete_view
        .edges
        .iter()
        .any(|fact| fact.relation == "delete" && fact.raw_target == "."));
    assert!(!files0_delete_view
        .edges
        .iter()
        .any(|fact| { fact.relation == "delete" && fact.raw_target == "/tmp/roots" }));
    assert!(files0_delete_view.edges.iter().any(|fact| {
        fact.relation == "read" && fact.raw_target == "/tmp/roots" && !fact.unresolved
    }));
    let ok_find = lower(
        "find /tmp -ok echo {} + -fprintf ';' -newer \"$REFERENCE\"",
        ShellDialect::Bash,
    );
    let ok_view = ok_find.canonical.command_view(0);
    assert!(ok_view.edges.iter().any(|fact| {
        fact.relation == "read" && fact.raw_target == "$REFERENCE" && fact.unresolved
    }));

    let implicit_find = lower("find -type f", ShellDialect::Bash);
    let implicit_find_view = implicit_find.canonical.command_view(0);
    assert!(implicit_find_view.edges.iter().any(|fact| {
        fact.relation == "read"
            && fact.raw_target == "."
            && fact.source == "file:."
            && !fact.unresolved
    }));
    let read_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_operations.contains("read")
        };
    "#;
    assert!(
        !engine(read_policy)
            .check("find -type f", ShellDialect::Bash)
            .expect("implicit find read evaluates")
            .allowed,
        "generic canonical read prohibition must match implicit find traversal"
    );
    let reference_find = lower("find /tmp -newer \"$REFERENCE\"", ShellDialect::Bash);
    let reference_view = reference_find.canonical.command_view(0);
    assert!(reference_view.edges.iter().any(|fact| {
        fact.relation == "read" && fact.raw_target == "$REFERENCE" && fact.unresolved
    }));
    let files0_find = lower("find -files0-from /tmp/roots", ShellDialect::Bash);
    let files0_view = files0_find.canonical.command_view(0);
    assert!(files0_view.edges.iter().any(|fact| {
        fact.relation == "read" && fact.raw_target == "/tmp/roots" && !fact.unresolved
    }));
    let mktemp = lower("mktemp", ShellDialect::Bash);
    let mktemp_view = mktemp.canonical.command_view(0);
    assert!(
        mktemp_view.edges.iter().any(|fact| {
            fact.relation == "write"
                && fact.raw_target == "<implicit>"
                && fact.unresolved
                && fact.certainty == "unresolved"
        }),
        "mktemp implicit file target must retain an unresolved write: {mktemp_view:?}"
    );
    let write_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_operations.contains("write")
        };
    "#;
    assert!(
        !engine(write_policy)
            .check("mktemp", ShellDialect::Bash)
            .expect("mktemp evaluates")
            .allowed,
        "generic canonical write prohibition must match implicit mktemp write"
    );

    // Identical provenance IDs with repeated redirects must not exhaust record
    // caches before content deduplication.
    let repeated = format!("echo hi{}", " 2>&1".repeat(33_000));
    let repeated_program = lower(&repeated, ShellDialect::Bash);
    let repeated_view = repeated_program.canonical.command_view(0);
    assert!(!repeated_view.match_records_incomplete);
    assert_eq!(repeated_view.match_records.len(), 2);
    assert_eq!(repeated_view.target_match_records.len(), 2);

    let equivalent_provenance = lower(
        "echo \"$(env rm file >a; 'env -> rm' >b)\"",
        ShellDialect::Bash,
    );
    let outer_echo = equivalent_provenance
        .intents
        .iter()
        .position(|intent| intent.program == "echo")
        .expect("outer echo intent");
    let equivalent_view = equivalent_provenance.canonical.command_view(outer_echo);
    let write_targets: Vec<_> = equivalent_view
        .edges
        .iter()
        .filter(|fact| fact.operator == ">")
        .map(|fact| fact.raw_target.as_str())
        .collect();
    assert!(
        write_targets.contains(&"a") && write_targets.contains(&"b"),
        "outer view must include both redirect witnesses: {equivalent_view:?}"
    );
    assert_eq!(
        equivalent_view
            .provenance
            .iter()
            .filter(|fact| fact.origin == ">" && fact.detail == "env -> rm")
            .count(),
        1,
        "semantic-equivalent delegated/original provenance must deduplicate: {equivalent_view:?}"
    );

    // Retained per-command views across a large group are bounded fail-closed.
    let huge_arg = "x".repeat(262_144);
    let group_body = vec![":"; 4096].join("; ");
    let aggregate_script = format!("echo {huge_arg} | {{ {group_body}; }}");
    let permit_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    assert!(
        engine(permit_policy)
            .evaluate(&aggregate_script, ShellDialect::Bash)
            .unwrap_err()
            .to_string()
            .contains("canonical command view aggregate materialization budget exceeded"),
        "aggregate canonical view budget must fail closed with materialization error"
    );
    assert!(
        engine(permit_policy)
            .check(&aggregate_script, ShellDialect::Bash)
            .unwrap_err()
            .to_string()
            .contains("canonical command view aggregate materialization budget exceeded"),
        "check must fail closed with materialization error when aggregate budget is exhausted"
    );

    let denied_body = vec![":"; 90].join("; ");
    let denied_script = format!("echo {huge_arg} | {{ {denied_body}; }}");
    let deny_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == ":" && context.canonical_operators.contains("|")
        };
    "#;
    let eval_err = engine(deny_policy)
        .evaluate(&denied_script, ShellDialect::Bash)
        .unwrap_err()
        .to_string();
    assert!(
        eval_err.contains("canonical command view aggregate materialization budget exceeded")
            || eval_err.contains("canonical retained reason materialization budget exceeded"),
        "evaluation must fail closed when the shared aggregate budget is exhausted: {eval_err}"
    );
    let check_err = engine(deny_policy)
        .check(&denied_script, ShellDialect::Bash)
        .unwrap_err()
        .to_string();
    assert!(
        check_err.contains("canonical command view aggregate materialization budget exceeded")
            || check_err.contains("canonical retained reason materialization budget exceeded"),
        "check must fail closed when the shared aggregate budget is exhausted: {check_err}"
    );
}

#[test]
fn review_materialization_preserves_correlated_cedar_and_target_boundaries() {
    let long_arg = "x".repeat(65_536);
    let mut script = format!("echo {long_arg}");
    for _ in 0..16 {
        script.push_str(" 3>&-");
    }
    script.push_str(" >blocked.txt");
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_target_matches.contains({
                operation: "write",
                operator: ">",
                target: "blocked.txt"
            })
        };
    "#;
    let result = engine(policy)
        .check(&script, ShellDialect::Bash)
        .expect("duplicate-heavy command parses");
    assert!(
        !result.allowed,
        "bounded edge-fact materialization must not hide correlated exact Cedar matches"
    );
    assert!(result
        .reasons
        .iter()
        .any(|reason| reason.code == abalone::ReasonCode::ExecuteForbid));

    let program = lower(&script, ShellDialect::Bash);
    let view = program.canonical.command_view(0);
    assert!(view.target_match_records.iter().any(|record| {
        record.operation.as_ref() == "write"
            && record.operator.as_ref() == ">"
            && record.target.as_ref() == "blocked.txt"
    }));

    // Distinct operators/targets with expensive shared args exhaust edge-fact
    // materialization, yet both correlated Cedar record sets stay exact.
    let mut distinct_script = format!("echo {long_arg}");
    for fd in 1..=16 {
        distinct_script.push_str(&format!(" {fd}>file{fd}"));
    }
    let distinct = lower(&distinct_script, ShellDialect::Bash);
    let distinct_view = distinct.canonical.command_view(0);
    assert!(distinct_view.incomplete);
    assert!(distinct_view.edges.len() < 16);
    assert!(!distinct_view.match_records_incomplete);
    assert!(distinct_view.match_records.iter().any(|record| {
        record.operation.as_ref() == "write"
            && record.operator.as_ref() == "16>"
            && record.program.as_ref() == "echo"
    }));
    assert!(distinct_view.target_match_records.iter().any(|record| {
        record.operation.as_ref() == "write"
            && record.operator.as_ref() == "16>"
            && record.target.as_ref() == "file16"
    }));
    for policy in [
        r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.canonical_matches.contains({
                    operation: "write",
                    operator: "16>",
                    program: "echo",
                    delegated_program: ""
                })
            };
        "#,
        r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.canonical_target_matches.contains({
                    operation: "write",
                    operator: "16>",
                    target: "file16"
                })
            };
        "#,
    ] {
        let result = engine(policy)
            .check(&distinct_script, ShellDialect::Bash)
            .expect("distinct pressure script parses");
        assert!(
            !result.allowed,
            "correlated record must survive edge-fact cap: {policy}"
        );
    }

    // Correlated record materialization with a huge program repeated across
    // distinct operators must fail closed instead of amplifying memory.
    let huge_program = "p".repeat(65_536);
    let redirects = (1..=4096)
        .map(|fd| format!("{fd}>out"))
        .collect::<Vec<_>>()
        .join(" ");
    let huge_script = format!("{huge_program} {redirects}");
    let huge_program_lowered = lower(&huge_script, ShellDialect::Bash);
    let huge_view = huge_program_lowered.canonical.command_view(0);
    assert!(huge_view.match_records_incomplete);
    assert!(huge_view.incomplete);
    assert!(huge_view.match_records.len() < 4096);
    let permit_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    if let Ok(result) = engine(permit_policy).check(&huge_script, ShellDialect::Bash) {
        assert!(
            !result.allowed,
            "record-budget exhaustion must fail closed rather than allow"
        );
    }

    let unresolved_cmd = lower("$CMD <>io", ShellDialect::Sh);
    let unresolved_report = unresolved_cmd.canonical.project_equivalence();
    assert!(
        unresolved_report
            .iter()
            .all(|projection| !projection.complete),
        "unresolved occurrence owners must make projections incomplete: {unresolved_report:?}"
    );
    assert!(unresolved_report
        .iter()
        .any(|projection| projection.input == "file:io" && !projection.complete));

    let large_program = "p".repeat(550_000);
    let duplicate_provenance_script = format!("{large_program} 2>&1 2>&1");
    let duplicate_provenance = lower(&duplicate_provenance_script, ShellDialect::Bash);
    let duplicate_view = duplicate_provenance.canonical.command_view(0);
    assert!(!duplicate_view.incomplete);
    assert_eq!(duplicate_view.provenance.len(), 1);
    assert!(!duplicate_view.match_records_incomplete);

    let exact_target = "a".repeat(4096);
    let exact_script = format!("echo hi >{exact_target}");
    let exact = lower(&exact_script, ShellDialect::Sh);
    let exact_fact = all_facts(&exact)
        .into_iter()
        .find(|fact| fact.relation == "write" && fact.operator == ">")
        .expect("exact target write");
    assert!(!exact_fact.unresolved);
    assert_eq!(exact_fact.target, format!("file:{exact_target}"));

    let oversized_target = "a".repeat(4097);
    let oversized_script = format!("echo hi >{oversized_target}");
    let oversized = lower(&oversized_script, ShellDialect::Sh);
    let oversized_fact = all_facts(&oversized)
        .into_iter()
        .find(|fact| fact.relation == "write" && fact.operator == ">")
        .expect("oversized target write");
    assert!(oversized_fact.unresolved);
    assert_eq!(oversized_fact.certainty, "unresolved");
    assert_eq!(oversized_fact.target, "file:<truncated redirect target>");
}

#[test]
fn projection_bounds_total_edge_visits() {
    let mut graph = CanonicalGraph::new();
    let occurrence = graph.push_occurrence(manual_occurrence(Some(0), "cat"));
    let stream = manual_endpoint(&mut graph, CanonicalEndpointKind::Stream, occurrence, "0");
    for index in 0..9_000 {
        let file = manual_endpoint(
            &mut graph,
            CanonicalEndpointKind::File,
            occurrence,
            &format!("f{index}"),
        );
        manual_edge(
            &mut graph,
            occurrence,
            CanonicalOperation::Read,
            file,
            stream,
            CanonicalAccessMode::Read,
            CanonicalCertainty::Known,
            "<",
            &format!("f{index}"),
        );
        manual_edge(
            &mut graph,
            occurrence,
            CanonicalOperation::Write,
            stream,
            file,
            CanonicalAccessMode::Write,
            CanonicalCertainty::Known,
            ">",
            &format!("f{index}"),
        );
    }
    let report = graph.project_equivalence();
    assert!(
        report.incomplete,
        "edge visit cap must mark projection incomplete"
    );
}

#[test]
fn projection_bounds_wide_history_frontier() {
    let mut graph = CanonicalGraph::new();
    let occurrence = graph.push_occurrence(manual_occurrence(Some(0), "decode"));
    let input = manual_endpoint(&mut graph, CanonicalEndpointKind::File, occurrence, "in");
    let mut previous = manual_endpoint(&mut graph, CanonicalEndpointKind::Stream, occurrence, "0");
    manual_edge(
        &mut graph,
        occurrence,
        CanonicalOperation::Read,
        input,
        previous,
        CanonicalAccessMode::Read,
        CanonicalCertainty::Known,
        "<",
        "in",
    );
    for index in 0..300 {
        let next = manual_endpoint(
            &mut graph,
            CanonicalEndpointKind::Stream,
            occurrence,
            &format!("chain{index}"),
        );
        manual_edge(
            &mut graph,
            occurrence,
            CanonicalOperation::Decode,
            previous,
            next,
            CanonicalAccessMode::Transfer,
            CanonicalCertainty::Known,
            "decode",
            "",
        );
        previous = next;
    }
    for index in 0..5_600 {
        let next = manual_endpoint(
            &mut graph,
            CanonicalEndpointKind::Stream,
            occurrence,
            &format!("fanout{index}"),
        );
        manual_edge(
            &mut graph,
            occurrence,
            CanonicalOperation::Decode,
            previous,
            next,
            CanonicalAccessMode::Transfer,
            CanonicalCertainty::Known,
            "decode",
            "",
        );
    }
    let report = graph.project_equivalence();
    assert!(
        report.incomplete,
        "wide decode frontier must exhaust the retained-history budget"
    );
}
