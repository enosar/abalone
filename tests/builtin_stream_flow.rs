use abalone::{
    lower_to_intent, parse_script, Abalone, CanonicalCommandView, CanonicalOperation,
    CanonicalOutputAccess, CanonicalProjection, IntentKind, ShellDialect,
};

fn program(script: &str) -> abalone::IntentProgram {
    let syntax =
        parse_script(script, ShellDialect::Bash).unwrap_or_else(|e| panic!("{script:?}: {e}"));
    lower_to_intent(&syntax, ShellDialect::Bash)
}

fn check(policy: &str, script: &str) -> bool {
    Abalone::from_cedar_policy(policy)
        .expect("policy compiles")
        .check(script, ShellDialect::Bash)
        .expect("check runs")
        .allowed
}

const GENERIC_WRITE_FORBID: &str = r#"
    permit(principal, action == Abalone::Action::"syntax", resource);
    permit(principal, action == Abalone::Action::"execute", resource);
    forbid(principal, action == Abalone::Action::"execute", resource) when {
        context.canonical_operations.contains("write")
    };
"#;

fn view_for_program(script: &str, program_name: &str) -> CanonicalCommandView {
    let lowered = program(script);
    let index = lowered
        .intents
        .iter()
        .position(|intent| intent.program == program_name)
        .unwrap_or_else(|| panic!("missing {program_name}: {:?}", lowered.intents));
    lowered.canonical.command_view(index)
}

fn has_edge(view: &CanonicalCommandView, relation: &str, program: &str) -> bool {
    view.edges
        .iter()
        .any(|fact| fact.relation == relation && fact.program == program)
}

#[test]
fn issue8_builtin_producers_and_redirect_writes_are_canonical() {
    assert!(!check(GENERIC_WRITE_FORBID, "echo hi > out"));
    assert!(!check(GENERIC_WRITE_FORBID, "printf '%s\\n' hi | tee out"));
    assert!(!check(GENERIC_WRITE_FORBID, "echo hi >> out"));
    let view = view_for_program("echo hi", "echo");
    assert!(view
        .edges
        .iter()
        .any(|fact| fact.relation == "stream_transfer"
            && fact.program == "echo"
            && fact.target == "stdout"));
    let view = view_for_program("printf hi", "printf");
    assert!(view
        .edges
        .iter()
        .any(|fact| fact.relation == "stream_transfer" && fact.program == "printf"));
}

#[test]
fn issue8_read_and_mapfile_bindings_preserve_stdin_provenance() {
    let view = view_for_program("read -r line", "read");
    assert!(
        view.edges.iter().any(|fact| fact.relation == "read"
            && fact.program == "read"
            && fact.operator == "builtin"
            && fact.target.starts_with("variable:")),
        "{view:?}"
    );
    let view = view_for_program("mapfile -t arr", "mapfile");
    assert!(
        view.edges.iter().any(|fact| fact.relation == "read"
            && fact.program == "mapfile"
            && fact.target.starts_with("variable:")),
        "{view:?}"
    );
}

#[test]
fn issue8_exec_eval_source_and_shell_execution_sinks() {
    let exec_write = program("exec > out");
    let view = exec_write.canonical.command_view(0);
    assert!(
        view.edges.iter().any(|fact| fact.relation == "write"
            && fact.operator == ">"
            && fact.target == "file:out"),
        "{view:?}"
    );
    assert!(
        !view.edges.iter().any(|fact| fact.relation == "execute"),
        "{view:?}"
    );

    let exec = program("exec rm -rf /");
    assert!(
        exec.intents
            .iter()
            .any(|intent| intent.delegated_program.as_deref() == Some("rm")),
        "{:?}",
        exec.intents
    );
    assert!(exec.intents.iter().any(|intent| intent.intents.iter().any(|kind| matches!(kind, IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/".to_string())))));
    let view = exec.canonical.command_view(0);
    assert!(has_edge(&view, "execute", "exec"), "{view:?}");

    let eval = program("eval \"$(echo rm)\"");
    let view = eval.canonical.command_view(
        eval.intents
            .iter()
            .position(|intent| intent.program == "eval")
            .expect("eval intent"),
    );
    assert!(
        view.edges.iter().any(|fact| fact.relation == "execute"
            && fact.program == "eval"
            && fact.source.starts_with("command_substitution:")),
        "{view:?}"
    );

    let source = program("source script.sh");
    let view = source.canonical.command_view(
        source
            .intents
            .iter()
            .position(|intent| intent.program == "source")
            .expect("source intent"),
    );
    assert!(
        view.edges.iter().any(|fact| fact.relation == "read"
            && fact.program == "source"
            && fact.source == "file:script.sh"),
        "{view:?}"
    );
    assert!(has_edge(&view, "execute", "source"), "{view:?}");
    let dot = program(". ./script.sh");
    assert!(has_edge(
        &dot.canonical.command_view(
            dot.intents
                .iter()
                .position(|intent| intent.program == ".")
                .expect("dot intent")
        ),
        "execute",
        "."
    ));

    let shell_c = program("sh -c 'rm -rf /'");
    assert!(shell_c.intents.iter().any(|intent| intent.intents.iter().any(|kind| matches!(kind, IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/".to_string())))), "{:?}", shell_c.intents);
    let view = shell_c.canonical.command_view(0);
    assert!(has_edge(&view, "execute", "sh"), "{view:?}");
    assert!(
        view.edges
            .iter()
            .any(|fact| fact.relation == "delete" && fact.program == "rm"),
        "{view:?}"
    );

    let shell_script = program("sh script.sh");
    let view = shell_script.canonical.command_view(0);
    assert!(
        view.edges.iter().any(|fact| fact.relation == "execute"
            && fact.program == "sh"
            && fact.source == "stdin"),
        "{view:?}"
    );

    let heredoc = program("bash <<'EOF'\nrm -rf /\nEOF\n");
    assert!(heredoc.intents.iter().any(|intent| intent.intents.iter().any(|kind| matches!(kind, IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/".to_string())))), "{:?}", heredoc.intents);
    assert!(has_edge(
        &heredoc.canonical.command_view(0),
        "execute",
        "bash"
    ));

    let herestring = program("bash <<< 'rm -rf /'");
    assert!(herestring.intents.iter().any(|intent| intent.intents.iter().any(|kind| matches!(kind, IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/".to_string())))), "{:?}", herestring.intents);

    for script in ["command -v ls", "command -pv ls", "cat file | grep x"] {
        let lowered = program(script);
        let has_execute = lowered
            .canonical
            .edges()
            .iter()
            .any(|edge| edge.operation == CanonicalOperation::Execute);
        assert!(!has_execute, "{script}: execute edge should not exist");
    }
    let command_rm = program("command rm -rf /");
    assert!(
        command_rm
            .intents
            .iter()
            .any(|intent| intent.delegated_program.as_deref() == Some("rm")),
        "{:?}",
        command_rm.intents
    );
    let command_builtin = program("builtin command rm -rf /");
    assert!(command_builtin.intents.iter().any(|intent| intent.intents.iter().any(|kind| matches!(kind, IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/".to_string())))), "{:?}", command_builtin.intents);
}

#[test]
fn issue9_stream_file_commands_have_canonical_facts_and_projection() {
    for (script, read_target, write_target) in [
        ("cat in > out", "in", "out"),
        ("cp in out", "in", "out"),
        ("install in out", "in", "out"),
        ("mv in out", "in", "out"),
        ("dd if=in of=out", "in", "out"),
    ] {
        let lowered = program(script);
        let view = lowered.canonical.command_view(0);
        assert!(view.edges.iter().any(|fact| fact.relation == "read" && fact.source == format!("file:{read_target}")), "{script}: {view:?}");
        assert!(
            view.edges
                .iter()
                .any(|fact| fact.relation == "write"
                    && fact.target == format!("file:{write_target}")),
            "{script}: {view:?}"
        );
        let report = lowered.canonical.project_equivalence();
        assert!(
            report
                .iter()
                .any(|p| p.complete && p.input == format!("file:{read_target}")),
            "{script}: {report:?}"
        );
    }
    let view = view_for_program("echo hi | tee -a out", "tee");
    assert!(
        view.edges.iter().any(|fact| fact.relation == "write"
            && fact.program == "tee"
            && fact.access == "append"
            && fact.target == "file:out"),
        "{view:?}"
    );
    assert!(!check(GENERIC_WRITE_FORBID, "tee out"));

    let direct = program("base64 -d file > out");
    let direct_report = direct.canonical.project_equivalence();
    assert_eq!(direct_report.len(), 1, "{direct_report:?}");
    assert_eq!(
        direct_report[0].transformations,
        vec![CanonicalOperation::Decode]
    );
    assert_eq!(direct_report[0].input, "file:file");
    assert_eq!(
        direct_report[0].output_access,
        CanonicalOutputAccess::Truncate
    );
    assert!(direct_report[0].complete);

    let piped = program("echo \"$(base64 -d file)\" | tee output");
    let piped_report = piped.canonical.project_equivalence();
    assert_eq!(piped_report.len(), 1, "{piped_report:?}");
    assert_eq!(
        piped_report[0].transformations,
        vec![CanonicalOperation::Decode]
    );
    assert_eq!(piped_report[0].input, "file:file");
    assert!(piped_report[0].complete);
    assert_eq!(
        piped_report[0].transformations,
        direct_report[0].transformations
    );
    assert_eq!(piped_report[0].input, direct_report[0].input);
    assert_eq!(
        piped_report[0].output_access,
        direct_report[0].output_access
    );

    // Decoding alone is never execution.
    assert!(!direct
        .canonical
        .edges()
        .iter()
        .any(|edge| edge.operation == CanonicalOperation::Execute));
    assert!(!piped
        .canonical
        .edges()
        .iter()
        .any(|edge| edge.operation == CanonicalOperation::Execute));

    let exact_tee = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_matches.contains({
                operation: "write",
                operator: "command",
                program: "tee",
                delegated_program: ""
            })
        };
    "#;
    assert!(check(exact_tee, "base64 -d file > out"));
    assert!(!check(exact_tee, "echo hi | tee out"));

    let _ = CanonicalProjection {
        input: String::new(),
        transformations: Vec::new(),
        output_access: CanonicalOutputAccess::Truncate,
        append: false,
        complete: false,
    };
}

#[test]
fn issue8_same_script_literal_write_then_execute_exposes_edge_path() {
    use abalone::{CanonicalEndpointKind, CanonicalGraph};

    fn can_reach(
        graph: &CanonicalGraph,
        from: impl Fn(&abalone::CanonicalEndpoint) -> bool,
        to: impl Fn(&abalone::CanonicalEndpoint) -> bool,
    ) -> bool {
        let mut stack = Vec::new();
        for (id, endpoint) in graph.endpoints().iter().enumerate() {
            if from(endpoint) {
                stack.push(id);
            }
        }
        let mut seen = std::collections::HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if graph.endpoints().get(id).is_some_and(&to) {
                return true;
            }
            for edge in graph.edges() {
                if edge.source == id {
                    stack.push(edge.target);
                }
            }
        }
        false
    }

    let lowered = program("base64 -d blob > script; sh script");
    assert!(lowered.canonical.edges().iter().any(|edge| {
        edge.operation == CanonicalOperation::Write
            && lowered.canonical.endpoints()[edge.target].value == "script"
    }));
    assert!(
        can_reach(
            &lowered.canonical,
            |endpoint| endpoint.kind == CanonicalEndpointKind::File && endpoint.value == "script",
            |endpoint| endpoint.kind == CanonicalEndpointKind::Execution && endpoint.value == "sh",
        ),
        "{:?}",
        lowered.canonical.edges()
    );
}
