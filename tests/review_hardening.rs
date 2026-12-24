use abalone::{
    lower_to_intent, parse_script, Abalone, HistoryAnalysis, IntentKind, NetworkPayloadCategory,
    NetworkRequestDirection, ShellDialect, ValidationSpec,
};

fn program(script: &str) -> abalone::IntentProgram {
    let syntax =
        parse_script(script, ShellDialect::Bash).unwrap_or_else(|e| panic!("{script:?}: {e}"));
    lower_to_intent(&syntax, ShellDialect::Bash)
}

fn requests(script: &str) -> Vec<abalone::NetworkRequestOccurrence> {
    program(script).network_requests
}

fn eval_history(policy: &str, script: &str, history: &[String]) -> abalone::ScriptEvaluation {
    Abalone::from_cedar_policy(policy)
        .expect("policy compiles")
        .evaluate_with_history(script, ShellDialect::Bash, history)
        .expect("evaluation runs")
}

fn history_of(script: &str, history: &[String]) -> HistoryAnalysis {
    let policy = "permit(principal, action == Abalone::Action::\"syntax\", resource); permit(principal, action == Abalone::Action::\"execute\", resource);";
    eval_history(policy, script, history)
        .history
        .expect("history present")
}

#[test]
fn review_requests_only_for_network_capable_commands() {
    assert!(requests("echo hello").is_empty());
    assert!(requests("ssh-keygen -N ExampleSecret -f key").is_empty());
    let reqs = requests("curl https://example.com/");
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].host, "example.com");
}

#[test]
fn review_payload_links_preserve_correlations_not_cartesian_product() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.network_payload_matches.contains({
                program: "curl",
                delegated_program: "",
                payload: "header",
                source: "file:payload"
            }) ||
            context.network_payload_matches.contains({
                program: "curl",
                delegated_program: "",
                payload: "file",
                source: "literal"
            })
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    assert!(
        engine
            .check(
                "curl -H 'X-Test: 1' -d @payload https://example.com/",
                ShellDialect::Bash
            )
            .unwrap()
            .allowed
    );
    let reqs = requests("curl -H 'X-Test: 1' -d @payload https://example.com/");
    assert!(reqs[0]
        .payload_links
        .iter()
        .any(|link| link.category == NetworkPayloadCategory::Header && link.source == "literal"));
    assert!(
        reqs[0]
            .payload_links
            .iter()
            .any(|link| link.category == NetworkPayloadCategory::File
                && link.source == "file:payload")
    );
    assert!(!reqs[0].payload_links.iter().any(|link| link.category
        == NetworkPayloadCategory::Header
        && link.source == "file:payload"));
}

#[test]
fn review_file_backed_query_and_form_payloads_and_option_arity() {
    let reqs = requests("curl --url-query field@report.txt --data-urlencode field@body.txt -F 'f=<form.txt' https://example.com/");
    assert_eq!(reqs.len(), 1);
    for expected in ["file:report.txt", "file:body.txt", "file:form.txt"] {
        assert!(
            reqs[0].payload_links.iter().any(
                |link| link.source == expected && link.category == NetworkPayloadCategory::File
            ),
            "missing {expected}: {:?}",
            reqs[0].payload_links
        );
    }
    let inline = requests("curl --output=result --data-binary @payload https://example.com/");
    assert_eq!(inline.len(), 1);
    assert!(
        inline[0]
            .payload_links
            .iter()
            .any(|link| link.category == NetworkPayloadCategory::File
                && link.source == "file:payload")
    );
    let wget = requests("wget --method=DELETE https://example.com/resource");
    assert_eq!(wget[0].method, "DELETE");
}

#[test]
fn review_ssh_dns_and_listen_occurrences_are_retained() {
    let ssh = requests("ssh example.com echo key:value");
    assert!(ssh.iter().any(|request| request.host == "example.com"
        && request.direction == NetworkRequestDirection::Bidirectional));
    let dig = requests("dig -q example.com");
    assert!(dig.iter().any(|request| request.host == "example.com"
        && request.direction == NetworkRequestDirection::Resolve));
    let nc = requests("nc -l 8080");
    assert!(nc
        .iter()
        .any(|request| request.host == "8080"
            && request.direction == NetworkRequestDirection::Listen));
}

#[test]
fn review_wrapper_control_scan_stops_at_delegated_command() {
    let program = program("taskset -c 0 mkdir -p /tmp/output");
    let command = &program.intents[0];
    assert_eq!(command.effective_program(), "mkdir", "{command:?}");
    assert_eq!(command.delegated_program.as_deref(), Some("mkdir"));
    assert!(program
        .intents
        .iter()
        .any(|intent| intent.intents.iter().any(|kind| matches!(kind, IntentKind::WriteFiles { targets, .. } if targets.iter().any(|target| target.contains("/tmp/output"))))));
}

#[test]
fn review_history_preserves_provenance_across_conditional_denied_and_remote_mutations() {
    let conditional = vec![
        "curl -o script https://example.com/payload".to_string(),
        "if false; then rm script; fi".to_string(),
    ];
    let analysis = history_of("sh script", &conditional);
    assert!(analysis.current_commands[0]
        .edges
        .iter()
        .any(|edge| edge.relation == "download_to_execution" && edge.target == "script"));

    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.intents.contains("delete_files")
        };
    "#;
    let denied = vec![
        "curl -o script https://example.com/payload".to_string(),
        "rm script".to_string(),
    ];
    let eval = eval_history(policy, "sh script", &denied);
    assert!(eval.history.as_ref().unwrap().prior_denied);
    assert!(eval.commands[0]
        .history
        .as_ref()
        .unwrap()
        .edges
        .iter()
        .any(|edge| edge.relation == "download_to_execution"));

    let remote = vec![
        "curl -o script https://example.com/payload".to_string(),
        "ssh example.com rm script".to_string(),
    ];
    let analysis = history_of("sh script", &remote);
    assert!(analysis
        .prior_states
        .iter()
        .any(|state| state.path == "script" && state.provenance.iter().any(|p| p == "downloaded")));
    assert!(analysis.current_commands[0]
        .edges
        .iter()
        .any(|edge| edge.relation == "download_to_execution"));
}

#[test]
fn review_history_pipeline_and_chmod_and_shell_cluster() {
    let pipeline = vec!["curl https://example.com/script | tee script".to_string()];
    let analysis = history_of("sh script", &pipeline);
    assert!(analysis
        .prior_states
        .iter()
        .any(|state| state.path == "script" && state.provenance.iter().any(|p| p == "downloaded")));
    assert!(analysis.current_commands[0]
        .edges
        .iter()
        .any(|edge| edge.relation == "download_to_execution"));

    let analysis = history_of(
        "./script",
        &["echo hi > script".into(), "chmod 700 script".into()],
    );
    assert!(
        analysis
            .prior_states
            .iter()
            .find(|s| s.path == "script")
            .unwrap()
            .executable
    );
    let analysis = history_of(
        "./example",
        &["echo hi > example".into(), "chmod 644 example".into()],
    );
    assert!(
        !analysis
            .prior_states
            .iter()
            .find(|s| s.path == "example")
            .unwrap()
            .executable
    );
    let analysis = history_of(
        "./script",
        &["echo hi > script".into(), "chmod +x script".into()],
    );
    assert!(
        analysis
            .prior_states
            .iter()
            .find(|s| s.path == "script")
            .unwrap()
            .executable
    );
    let analysis = history_of(
        "./script",
        &[
            "echo hi > script".into(),
            "chmod +x script".into(),
            "chmod -x script".into(),
        ],
    );
    assert!(
        !analysis
            .prior_states
            .iter()
            .find(|s| s.path == "script")
            .unwrap()
            .executable
    );

    let cluster = program("bash -ce 'rm victim'");
    assert!(cluster.intents.iter().any(|intent| intent.effects.iter().any(|effect| matches!(effect, abalone::Effect::FileDelete { paths, .. } if paths.iter().any(|p| p == "victim")))));
    assert!(!cluster.intents.iter().any(|intent| intent
        .effects
        .iter()
        .any(|effect| matches!(effect, abalone::Effect::Unknown { .. }))));
}

#[test]
fn review_mount_all_keeps_privileged_mutation() {
    let program = program("mount -a");
    let command = &program.intents[0];
    assert!(
        !command.intents.contains(&IntentKind::SystemInspect),
        "{command:?}"
    );
    assert!(command.intents.iter().any(|kind| matches!(
        kind,
        IntentKind::PrivilegeEscalation
            | IntentKind::ModifyFiles { .. }
            | IntentKind::WriteFiles { .. }
    )));
}

#[test]
fn review_history_admission_cap_and_risk_threshold_denial() {
    let history: Vec<String> = (0..4097).map(|_| "echo x".to_string()).collect();
    let analysis = history_of("echo hi", &history);
    assert!(analysis.incomplete, "{analysis:?}");
    assert_eq!(analysis.prior_command_count, 4097);

    let policy = "permit(principal, action == Abalone::Action::\"syntax\", resource); permit(principal, action == Abalone::Action::\"execute\", resource);";
    let engine = Abalone::new(ValidationSpec::from_policy(policy).with_max_risk_score(10)).unwrap();
    let eval = engine
        .evaluate_with_history(
            "echo hi",
            ShellDialect::Bash,
            &["rm -rf /srv/data".to_string()],
        )
        .unwrap();
    assert!(eval.history.as_ref().unwrap().prior_denied);
}

#[test]
fn review_dd_mixed_flows_connect_redirect_descriptors_and_remote_wrapper_paths() {
    let dd_redirect_out = program("dd if=input > output");
    let view = dd_redirect_out.canonical.command_view(0);
    assert!(view
        .edges
        .iter()
        .any(|edge| edge.relation == "stream_transfer" && edge.operator == "command"));
    // The operand read, command transfer and redirect write form one path.
    assert!(dd_redirect_out
        .canonical
        .endpoints()
        .iter()
        .any(
            |endpoint| endpoint.kind == abalone::CanonicalEndpointKind::File
                && endpoint.value == "input"
        ));
    assert!(dd_redirect_out
        .canonical
        .endpoints()
        .iter()
        .any(
            |endpoint| endpoint.kind == abalone::CanonicalEndpointKind::File
                && endpoint.value == "output"
        ));

    let ssh_stdin = program("ssh example.com bash <<'EOF'\nrm -rf /tmp/x\nEOF");
    let remote_view = ssh_stdin.canonical.command_view(0);
    assert!(remote_view
        .edges
        .iter()
        .any(|edge| edge.remote && edge.relation == "delete"));

    let wrapper_history = vec!["echo hi > /tmp/script".to_string()];
    let analysis = history_of("./tmp/script", &wrapper_history);
    assert!(!analysis.prior_states.is_empty());

    let env_history = vec!["echo hi > /tmp/script".to_string()];
    let analysis = history_of("env /tmp/script", &env_history);
    assert!(
        analysis.current_commands[0].edges.iter().any(|edge| {
            edge.relation == "execution_of_prior_file" && edge.target == "/tmp/script"
        }),
        "{:?}",
        analysis.current_commands[0]
    );
}

#[test]
fn review_final_round_transition_archive_descriptor_and_request_edge_cases() {
    // touch preserves downloaded content provenance; chmod 600 is not executable.
    let touched = history_of(
        "sh script",
        &[
            "curl -o script https://example.com/x".into(),
            "touch script".into(),
        ],
    );
    assert!(touched.current_commands[0]
        .edges
        .iter()
        .any(|edge| edge.relation == "download_to_execution"));
    let chmod600 = history_of(
        "./script",
        &["echo hi > script".into(), "chmod 600 script".into()],
    );
    assert!(
        !chmod600
            .prior_states
            .iter()
            .find(|state| state.path == "script")
            .unwrap()
            .executable
    );

    // Shell input redirection and conditional nested shell deletions preserve provenance.
    let stdin_history = history_of(
        "sh < script",
        &["curl -o script https://example.com/x".into()],
    );
    assert!(stdin_history.current_commands[0]
        .edges
        .iter()
        .any(|edge| edge.relation == "download_to_execution"));
    let nested_conditional = history_of(
        "sh script",
        &[
            "curl -o script https://example.com/x".into(),
            "sh -c 'if false; then rm script; fi'".into(),
        ],
    );
    assert!(nested_conditional.current_commands[0]
        .edges
        .iter()
        .any(|edge| edge.relation == "download_to_execution"));

    // Bulk mount mutations and explicit container entrypoints remain conservative.
    let mount = program("mount -a -n");
    assert!(!program("mount -a -n").intents[0]
        .intents
        .contains(&IntentKind::SystemInspect));
    let _ = mount;
    let entry = program("docker run --entrypoint /bin/sh alpine -c 'rm victim'");
    assert!(entry.intents.iter().any(|intent| {
        intent.effects.iter().any(|effect| {
            matches!(effect, abalone::Effect::FileDelete { paths, .. } if paths.iter().any(|p| p == "victim"))
        })
    }), "{entry:?}");

    // Archive append/update and compression explicit outputs model real targets.
    let tar = program("tar -rf archive.tar file");
    assert!(tar.intents[0].effects.iter().any(|effect| {
        matches!(effect, abalone::Effect::FileWrite { paths, append: true } if paths.iter().any(|p| p == "archive.tar"))
    }), "{:?}", tar.intents[0]);
    let zstd = program("zstd -o result.zst input");
    assert!(zstd.intents[0].effects.iter().any(|effect| {
        matches!(effect, abalone::Effect::FileWrite { paths, .. } if paths.iter().any(|p| p == "result.zst"))
    }), "{:?}", zstd.intents[0]);
    assert!(!zstd.intents[0].effects.iter().any(|effect| {
        matches!(effect, abalone::Effect::FileWrite { paths, .. } if paths.iter().any(|p| p == "result.zst.zst"))
    }));

    // Request source/grammar edge cases.
    let scp = requests("scp report host.example:");
    assert!(scp
        .iter()
        .any(|r| r.direction == NetworkRequestDirection::Send));
    let multi = requests("scp first.txt second.txt host.example:/dest/");
    assert!(multi.iter().any(
        |r| r.payload_links.iter().any(|l| l.source == "file:first.txt")
            && r.payload_links
                .iter()
                .any(|l| l.source == "file:second.txt")
    ));
    let dns = requests("dig _dmarc.example.org TXT");
    assert!(dns.iter().any(|r| r.host == "_dmarc.example.org"));
    assert!(requests("git status").is_empty());
    let dynamic = requests("curl \"$URL\" https://example.com/");
    assert_eq!(dynamic.len(), 2, "{dynamic:?}");
    let httpie = requests("http https://example.com/search?q=value");
    assert_eq!(httpie[0].method, "GET");
    let data_raw = requests("curl --data-raw @example https://example.com/");
    assert!(data_raw[0]
        .payload_links
        .iter()
        .all(|link| link.category != NetworkPayloadCategory::File));

    // Original history count is preserved after admission truncation.
    let history: Vec<String> = (0..4099).map(|_| "echo x".to_string()).collect();
    let analysis = history_of("echo hi", &history);
    assert_eq!(analysis.prior_command_count, 4099);
}
