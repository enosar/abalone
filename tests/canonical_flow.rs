use abalone::{
    lower_to_intent, parse_script, Abalone, CanonicalAccessMode, CanonicalCertainty,
    CanonicalEdgeFact, CanonicalEndpointKind, CanonicalGraph, CanonicalOccurrence,
    CanonicalOccurrenceKind, CanonicalOperation, CanonicalOutputAccess, CanonicalProjection,
    CanonicalProvenance, IrPipelineOp, IrStatement, RedirectKind, ShellDialect,
};

fn lower(script: &str, dialect: ShellDialect) -> abalone::IntentProgram {
    let syntax = parse_script(script, dialect).unwrap_or_else(|err| panic!("{script:?}: {err}"));
    lower_to_intent(&syntax, dialect)
}

fn all_facts(program: &abalone::IntentProgram) -> Vec<CanonicalEdgeFact> {
    program
        .canonical
        .edges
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
    for script in ["echo a >| out", "cat <> in"] {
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
    let outer_view = command_sub.canonical.command_view(0);
    assert!(outer_view.operations.contains(&"read".to_string()));
    assert!(outer_view
        .operations
        .contains(&"stream_transfer".to_string()));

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
        .edges
        .iter()
        .filter(|edge| {
            conditional
                .canonical
                .provenance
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

    // Different transformation order is not equivalent.
    let mut reversed = piped.clone();
    let decode_edge = reversed
        .edges
        .iter()
        .position(|edge| edge.operation == CanonicalOperation::Decode)
        .unwrap();
    reversed.edges[decode_edge].operation = CanonicalOperation::Encode;
    assert_ne!(reversed.project_equivalence(), direct_projection);

    // Different input is not equivalent.
    let mut different_input = direct.clone();
    different_input.endpoints[in_file].value = "other.txt".to_string();
    assert_ne!(different_input.project_equivalence(), direct_projection);

    // Different output access semantics (append) is not equivalent.
    let mut appended = direct.clone();
    let write_edge = appended
        .edges
        .iter()
        .position(|edge| edge.operation == CanonicalOperation::Write)
        .unwrap();
    appended.edges[write_edge].mode = CanonicalAccessMode::Append;
    appended.edges[write_edge].append = true;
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
    unresolved.endpoints[out1].unresolved = true;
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
        .edges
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
    assert!(!checked.intent_ir.canonical.edges.is_empty());

    let ssh = lower(
        "ssh user@prod 'cat /etc/passwd | wc -l' > local.log",
        ShellDialect::Sh,
    );
    assert_eq!(ssh.intents.len(), 1);
    let view = ssh.canonical.command_view(0);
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
        .occurrences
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
        .edges
        .iter()
        .any(|edge| edge.operation == CanonicalOperation::Execute));
    assert!(graph.project_equivalence().is_empty());
}
