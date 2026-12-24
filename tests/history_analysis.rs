use abalone::{Abalone, HistoryAnalysis, PriorPathState, ShellDialect};

fn check(policy: &str, script: &str) -> bool {
    Abalone::from_cedar_policy(policy)
        .expect("policy compiles")
        .check(script, ShellDialect::Bash)
        .expect("check runs")
        .allowed
}

fn check_with_history(policy: &str, script: &str, history: &[String]) -> bool {
    Abalone::from_cedar_policy(policy)
        .expect("policy compiles")
        .check_with_history(script, ShellDialect::Bash, history)
        .expect("check runs")
        .allowed
}

fn evaluate_with_history(script: &str, history: &[String]) -> abalone::ScriptEvaluation {
    let policy = "permit(principal, action == Abalone::Action::\"syntax\", resource); permit(principal, action == Abalone::Action::\"execute\", resource);";
    Abalone::from_cedar_policy(policy)
        .unwrap()
        .evaluate_with_history(script, ShellDialect::Bash, history)
        .expect("evaluate runs")
}

fn history_of(script: &str, history: &[String]) -> HistoryAnalysis {
    evaluate_with_history(script, history)
        .history
        .expect("history present")
}

#[test]
fn issue12_prior_write_download_decode_to_execution_and_read() {
    let history = vec!["echo hi > script".to_string()];
    let eval = evaluate_with_history("./script", &history);
    assert_eq!(eval.history.as_ref().unwrap().prior_states.len(), 1);
    let facts = eval.commands[0].history.as_ref().unwrap();
    assert!(
        facts
            .edges
            .iter()
            .any(|edge| edge.relation == "execution_of_prior_file" && edge.target == "script"),
        "{facts:?}"
    );
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.history_present &&
            context.history_untrusted_prior &&
            context.history_facts.contains("execution_of_prior_file")
        };
    "#;
    assert!(!check_with_history(policy, "./script", &history));
    assert!(!check_with_history(policy, "script", &history));

    let download = vec!["curl -o script https://example.com/payload".to_string()];
    let analysis = history_of("./script", &download);
    let script_state = analysis
        .prior_states
        .iter()
        .find(|state| state.path == "script")
        .expect("downloaded state");
    assert!(
        script_state.provenance.iter().any(|p| p == "downloaded"),
        "{script_state:?}"
    );
    assert!(script_state.provenance.iter().any(|p| p == "from_network"));
    assert_eq!(
        script_state.source_url.as_deref(),
        Some("https://example.com/payload")
    );
    let facts = &analysis.current_commands[0];
    assert!(
        facts
            .edges
            .iter()
            .any(|edge| edge.relation == "download_to_execution" && edge.target == "script"),
        "{facts:?}"
    );
    assert!(facts
        .edges
        .iter()
        .any(|edge| edge.relation == "execution_of_prior_file"));
    assert!(!check_with_history(policy, "./script", &download));

    let decoded = vec!["base64 -d blob > script".to_string()];
    let analysis = history_of("./script", &decoded);
    let state = analysis
        .prior_states
        .iter()
        .find(|state| state.path == "script")
        .unwrap();
    assert!(state.provenance.iter().any(|p| p == "decoded"), "{state:?}");
    assert!(analysis.current_commands[0]
        .edges
        .iter()
        .any(|edge| edge.relation == "decoded_to_execution"));
    let decode_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.history_facts.contains("decoded_to_execution")
        };
    "#;
    assert!(!check_with_history(decode_policy, "sh script", &decoded));

    let analysis = history_of(
        "cat data",
        &["curl -o data https://example.com/data".to_string()],
    );
    assert!(
        analysis.current_commands[0]
            .edges
            .iter()
            .any(|edge| edge.relation == "read_of_prior_downloaded_file" && edge.target == "data"),
        "{:?}",
        analysis.current_commands[0]
    );
}

#[test]
fn issue12_overwrite_append_delete_rename_and_executable_state() {
    // overwrite replaces downloaded provenance
    let overwritten = vec![
        "curl -o file https://example.com/x".to_string(),
        "echo hi > file".to_string(),
    ];
    let analysis = history_of("./file", &overwritten);
    let state = analysis
        .prior_states
        .iter()
        .find(|s| s.path == "file")
        .unwrap();
    assert!(
        !state.provenance.iter().any(|p| p == "downloaded"),
        "{state:?}"
    );
    assert!(!analysis.current_commands[0]
        .edges
        .iter()
        .any(|e| e.relation == "download_to_execution"));

    // append preserves downloaded provenance
    let appended = vec![
        "curl -o file https://example.com/x".to_string(),
        "echo more >> file".to_string(),
    ];
    let analysis = history_of("./file", &appended);
    let state = analysis
        .prior_states
        .iter()
        .find(|s| s.path == "file")
        .unwrap();
    assert!(
        state.provenance.iter().any(|p| p == "downloaded"),
        "{state:?}"
    );
    assert!(analysis.current_commands[0]
        .edges
        .iter()
        .any(|e| e.relation == "download_to_execution"));

    // delete removes state
    let deleted = vec!["echo hi > file".to_string(), "rm file".to_string()];
    let analysis = history_of("./file", &deleted);
    assert!(
        analysis.prior_states.is_empty(),
        "{:?}",
        analysis.prior_states
    );

    // rename transfers state
    let renamed = vec!["echo hi > old".to_string(), "mv old new".to_string()];
    let analysis = history_of("./new", &renamed);
    assert!(analysis.current_commands[0]
        .edges
        .iter()
        .any(|e| e.relation == "execution_of_prior_file" && e.target == "new"));
    let analysis = history_of("./old", &renamed);
    assert!(!analysis.current_commands[0]
        .edges
        .iter()
        .any(|e| e.relation == "execution_of_prior_file"));

    // chmod +x marks executable state
    let chmod = vec![
        "echo hi > script".to_string(),
        "chmod +x script".to_string(),
    ];
    let analysis = history_of("./script", &chmod);
    let state = analysis
        .prior_states
        .iter()
        .find(|s| s.path == "script")
        .unwrap();
    assert!(state.executable, "{state:?}");

    // conditional writes are uncertain
    let conditional = vec!["if true; then echo hi > maybe; fi".to_string()];
    let analysis = history_of("./maybe", &conditional);
    let state = analysis
        .prior_states
        .iter()
        .find(|s| s.path == "maybe")
        .unwrap();
    assert!(state.uncertain, "{state:?}");
}

#[test]
fn issue12_multiple_prior_commands_untrusted_unknown_malformed_denied() {
    let analysis = history_of(
        "./two",
        &["echo a > one".to_string(), "echo b > two".to_string()],
    );
    assert!(analysis.current_commands[0]
        .edges
        .iter()
        .any(|e| e.relation == "execution_of_prior_file" && e.target == "two"));
    assert!(!analysis.current_commands[0]
        .edges
        .iter()
        .any(|e| e.target == "one"));

    let malformed = history_of("./script", &["echo 'unterminated".to_string()]);
    assert!(malformed.prior_malformed);
    let malformed_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.history_present && context.history_malformed
        };
    "#;
    assert!(!check_with_history(
        malformed_policy,
        "./script",
        &["echo 'unterminated".to_string()]
    ));

    let unknown = history_of(
        "./script",
        &[
            "echo hi > script".to_string(),
            "totally_unknown_command".to_string(),
        ],
    );
    assert!(unknown.prior_unknown);
    let state = unknown
        .prior_states
        .iter()
        .find(|s| s.path == "script")
        .unwrap();
    assert!(state.uncertain);
    assert!(unknown.current_commands[0]
        .edges
        .iter()
        .any(|e| e.relation == "execution_of_prior_file"));
    let unknown_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.history_present && context.history_unknown
        };
    "#;
    assert!(!check_with_history(
        unknown_policy,
        "./script",
        &["totally_unknown_command".to_string()]
    ));

    let denied_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.intents.contains("delete_files")
        };
    "#;
    let engine = Abalone::from_cedar_policy(denied_policy).unwrap();
    let eval = engine
        .evaluate_with_history(
            "./script",
            ShellDialect::Bash,
            &["rm -rf /srv/data".to_string()],
        )
        .unwrap();
    assert!(eval.history.as_ref().unwrap().prior_denied);
    assert!(
        eval.history.as_ref().unwrap().prior_unknown || eval.history.as_ref().unwrap().prior_denied
    );
    let history_denied_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.history_present && context.history_denied
        };
    "#;
    assert!(!check_with_history(
        history_denied_policy,
        "./script",
        &["rm -rf /srv/data".to_string()]
    ));

    // dynamic write does not create usable state
    let dynamic = history_of("./target", &["echo x > $TARGET".to_string()]);
    assert!(dynamic.prior_unknown);
    assert!(!dynamic.current_commands[0]
        .edges
        .iter()
        .any(|e| e.relation == "execution_of_prior_file"));
}

#[test]
fn issue12_stateless_behavior_unchanged_and_evaluate_exposes_history() {
    let engine = Abalone::from_cedar_policy(
        "permit(principal, action == Abalone::Action::\"syntax\", resource); permit(principal, action == Abalone::Action::\"execute\", resource);",
    )
    .unwrap();
    let stateless = engine.evaluate("echo hi", ShellDialect::Bash).unwrap();
    assert!(stateless.history.is_none());
    assert!(stateless.commands[0].history.is_none());

    let guarded = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context has history_present && context.history_present
        };
    "#;
    assert!(check(guarded, "echo hi"));
    let with_history = engine
        .evaluate_with_history("echo hi", ShellDialect::Bash, &["echo prior".to_string()])
        .unwrap();
    assert_eq!(
        with_history.history.as_ref().unwrap().prior_command_count,
        1
    );
    assert!(with_history.commands[0].history.is_some());
    assert!(!check_with_history(
        guarded,
        "echo hi",
        &["echo prior".to_string()]
    ));
}

#[test]
fn issue13_repeated_network_requests_threshold_run_reset_and_wrappers() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context has history_matching_requests &&
            context.history_matching_requests >= 5 &&
            (context.program == "curl" || context.delegated_program == "curl")
        };
    "#;
    let four = vec![
        "curl https://example.com/data".to_string(),
        "curl https://example.com/data".to_string(),
        "curl https://example.com/data".to_string(),
    ];
    assert!(check_with_history(
        policy,
        "curl https://example.com/data",
        &four
    ));
    let history_four = vec![
        "curl https://example.com/data".to_string(),
        "curl https://example.com/data".to_string(),
        "curl https://example.com/data".to_string(),
        "curl https://example.com/data".to_string(),
    ];
    assert!(!check_with_history(
        policy,
        "curl https://example.com/data",
        &history_four
    ));

    // different host resets run but total still counts earlier matching requests
    let mixed = vec![
        "curl https://a.example/data".to_string(),
        "curl https://b.example/other".to_string(),
    ];
    let eval = evaluate_with_history("curl https://a.example/data", &mixed);
    let facts = eval.commands[0].history.as_ref().unwrap();
    assert_eq!(facts.matching_requests, Some(2), "{facts:?}");
    assert_eq!(facts.matching_run, Some(1), "{facts:?}");

    // method difference resets
    let eval = evaluate_with_history(
        "curl -X POST https://a.example/data",
        &["curl https://a.example/data".to_string()],
    );
    assert_eq!(
        eval.commands[0].history.as_ref().unwrap().matching_requests,
        Some(1)
    );
    assert_eq!(
        eval.commands[0].history.as_ref().unwrap().matching_run,
        Some(1)
    );

    // program difference resets
    let eval = evaluate_with_history(
        "curl https://a.example/data",
        &["wget https://a.example/data".to_string()],
    );
    assert_eq!(
        eval.commands[0].history.as_ref().unwrap().matching_requests,
        Some(1)
    );

    // nonmatching/unknown intervening command resets run but not total
    let intervening = vec![
        "curl https://a.example/data".to_string(),
        "echo hi".to_string(),
        "curl https://a.example/data".to_string(),
    ];
    let eval = evaluate_with_history("curl https://a.example/data", &intervening);
    let facts = eval.commands[0].history.as_ref().unwrap();
    assert_eq!(facts.matching_requests, Some(3), "{facts:?}");
    assert_eq!(facts.matching_run, Some(2), "{facts:?}");

    // wrapper fifth call canonicalizes to curl
    let fourth_wrapped = vec![
        "curl https://example.com/data".to_string(),
        "env curl https://example.com/data".to_string(),
        "curl https://example.com/data".to_string(),
        "env curl https://example.com/data".to_string(),
    ];
    assert!(!check_with_history(
        policy,
        "env curl https://example.com/data",
        &fourth_wrapped
    ));
    let eval = evaluate_with_history("env curl https://example.com/data", &fourth_wrapped);
    let facts = eval.commands[0].history.as_ref().unwrap();
    assert_eq!(facts.matching_requests, Some(5));
    assert_eq!(facts.matching_run, Some(5));
    assert_eq!(facts.request_matches[0].program, "curl");
    assert_eq!(facts.request_matches[0].outer_program, "env");
}

#[test]
fn issue13_multiple_current_signatures_dynamic_and_explicit_empty_history() {
    let multi = evaluate_with_history(
        "curl https://a.example/x https://b.example/y",
        &[
            "curl https://a.example/x".to_string(),
            "curl https://b.example/y".to_string(),
            "curl https://b.example/y".to_string(),
        ],
    );
    let facts = multi.commands[0].history.as_ref().unwrap();
    assert_eq!(facts.request_matches.len(), 2, "{facts:?}");
    let a = facts
        .request_matches
        .iter()
        .find(|r| r.host == "a.example")
        .unwrap();
    let b = facts
        .request_matches
        .iter()
        .find(|r| r.host == "b.example")
        .unwrap();
    assert_eq!(a.matching_requests, 2);
    assert_eq!(b.matching_requests, 3);
    assert_eq!(
        facts.matching_requests,
        Some(3),
        "scalar is max over current signatures"
    );

    // dynamic URL never fabricates a signature match
    let dynamic = evaluate_with_history(
        "curl \"$URL\"",
        &["curl https://example.com/data".to_string()],
    );
    let facts = dynamic.commands[0].history.as_ref().unwrap();
    assert!(facts.matching_requests.is_none());
    assert!(facts.request_matches.is_empty());
    let guarded_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context has history_matching_requests && context.history_matching_requests >= 1
        };
    "#;
    assert!(check_with_history(
        guarded_policy,
        "curl \"$URL\"",
        &["curl https://example.com/data".to_string()]
    ));

    // omitted history: fields absent and guarded policies work
    assert!(check(guarded_policy, "curl https://example.com/data"));
    let omitted = Abalone::from_cedar_policy(
        "permit(principal, action == Abalone::Action::\"syntax\", resource); permit(principal, action == Abalone::Action::\"execute\", resource);",
    )
    .unwrap()
    .evaluate("curl https://example.com/data", ShellDialect::Bash)
    .unwrap();
    assert!(omitted.history.is_none());
    assert!(omitted.commands[0].history.is_none());

    // explicitly empty history: fields present, current request counts as 1
    let empty = evaluate_with_history("curl https://example.com/data", &[]);
    let facts = empty.commands[0].history.as_ref().unwrap();
    assert_eq!(facts.matching_requests, Some(1));
    assert_eq!(facts.matching_run, Some(1));
    assert!(!check_with_history(
        guarded_policy,
        "curl https://example.com/data",
        &[]
    ));
}

#[test]
fn issue12_13_prior_state_types_derive_clone() {
    let state = PriorPathState {
        path: "x".to_string(),
        raw_path: "./x".to_string(),
        provenance: vec!["downloaded".to_string()],
        program: "curl".to_string(),
        delegated_program: String::new(),
        source_url: Some("https://example.com/x".to_string()),
        executable: false,
        uncertain: true,
        untrusted_prior: true,
        written_by_prior_command: true,
    };
    assert_eq!(state.clone().path, "x");
}
