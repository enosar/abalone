use abalone::{
    normalize_reasons, Abalone, AbaloneError, AuthorAnnotations, CanonicalEdgeFact, CommandTag,
    DecisionFacts, DecisionReason, IntentKind, ProvenanceFact, ReasonCategory, ReasonCode,
    ShellDialect, ValidationSpec,
};

fn engine(policy: &str) -> Abalone {
    Abalone::from_cedar_policy(policy).expect("policy should compile")
}

fn synthetic_reason(code: ReasonCode, program: &str) -> DecisionReason {
    DecisionReason::new(
        code,
        DecisionFacts {
            program: Some(program.to_string()),
            ..DecisionFacts::default()
        },
        Vec::new(),
        Vec::new(),
    )
}

#[test]
fn execute_forbid_with_annotations_preserves_generated_reason_core() {
    let policy = r#"
        @id("allow-baseline")
        @reason("Baseline permit.")
        permit(principal, action == Abalone::Action::"execute", resource);

        @id("deny-rm")
        @reason("Deleting files is blocked")
        @explanation("Use an approved archive workflow")
        @advice("Request an exception from the operator")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "rm"
        };
    "#;
    let engine = engine(policy);
    let result = engine.check("rm -rf /tmp/x", ShellDialect::Bash).unwrap();
    assert!(!result.allowed);
    assert_eq!(result.reasons.len(), 1);

    let reason = &result.reasons[0];
    assert_eq!(reason.code, ReasonCode::ExecuteForbid);
    assert_eq!(reason.code.as_str(), "cedar_deny");
    assert_eq!(reason.category(), ReasonCategory::CedarForbid);
    assert_eq!(reason.facts.program.as_deref(), Some("rm"));
    assert_eq!(reason.facts.delegated_program, None);
    assert!(reason
        .facts
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::DeleteFiles { .. })));
    assert!(reason.facts.tags.contains(&CommandTag::FileOperations));
    assert!(reason.facts.effects.contains(&"file_delete".to_string()));
    assert!(reason.facts.affected_paths.contains(&"/tmp/x".to_string()));
    assert!(reason.facts.targets.is_empty());
    assert!(reason.facts.affected_ports.is_empty());
    assert!(reason.facts.domains.is_empty());
    assert!(reason.facts.unknown_evidence.is_empty());
    assert_eq!(
        reason.facts.canonical_edges,
        Some(vec![CanonicalEdgeFact {
            source: "file:/tmp/x".to_string(),
            relation: "delete".to_string(),
            target: "closed".to_string(),
            operator: "command".to_string(),
            program: "rm".to_string(),
            delegated_program: String::new(),
            flags: vec!["-rf".to_string(), "-r".to_string(), "-f".to_string()],
            args: vec!["/tmp/x".to_string()],
            raw_target: "/tmp/x".to_string(),
            access: "close".to_string(),
            append: false,
            unresolved: false,
            certainty: "known".to_string(),
            remote: false,
        }])
    );
    assert_eq!(
        reason.facts.provenance,
        Some(vec![ProvenanceFact {
            origin: "command".to_string(),
            detail: "rm".to_string(),
        }])
    );
    assert_eq!(reason.matched_policy_ids, vec!["deny-rm".to_string()]);
    assert_eq!(
        reason.annotations,
        vec![AuthorAnnotations {
            reason: Some("Deleting files is blocked".to_string()),
            explanation: Some("Use an approved archive workflow".to_string()),
            advice: Some("Request an exception from the operator".to_string()),
        }]
    );
    assert_eq!(
        reason.explanation_texts(),
        vec![
            "Deleting files is blocked".to_string(),
            "Use an approved archive workflow".to_string(),
            "Request an exception from the operator".to_string(),
        ]
    );
    assert_eq!(
        reason.summary,
        "`rm` denied by Cedar forbid".to_string(),
        "generated summary must not be replaced by author text"
    );

    let violation = result
        .violations
        .iter()
        .find(|violation| violation.rule == "cedar_deny")
        .expect("execute deny violation");
    assert_eq!(violation.reason.as_deref(), Some(reason));
    assert_eq!(violation.policy_ids, vec!["deny-rm".to_string()]);
    assert_eq!(
        violation.explanations,
        vec![
            "Deleting files is blocked".to_string(),
            "Use an approved archive workflow".to_string(),
            "Request an exception from the operator".to_string(),
        ]
    );
    assert!(violation.detail.contains("denied by Cedar policy deny-rm"));
    assert!(violation.detail.contains("Deleting files is blocked"));

    let evaluation = engine
        .evaluate("rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap();
    assert!(!evaluation.allowed);
    assert_eq!(evaluation.commands.len(), 1);
    assert_eq!(evaluation.commands[0].reasons, vec![reason.clone()]);
    assert_eq!(evaluation.reasons, vec![reason.clone()]);
}

#[test]
fn execute_forbid_without_annotations_keeps_generated_core_and_ids() {
    let annotated_policy = r#"
        @id("deny-rm")
        @reason("Deleting files is blocked")
        @explanation("Use an approved archive workflow")
        @advice("Request an exception from the operator")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "rm"
        };
    "#;
    let plain_policy = r#"
        @id("deny-rm")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "rm"
        };
    "#;

    let annotated = engine(annotated_policy)
        .check("rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap();
    let plain = engine(plain_policy)
        .check("rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap();
    assert!(!annotated.allowed);
    assert!(!plain.allowed);

    let annotated_reason = &annotated.reasons[0];
    let plain_reason = &plain.reasons[0];
    assert_eq!(plain_reason.code, ReasonCode::ExecuteForbid);
    assert_eq!(plain_reason.code, annotated_reason.code);
    assert_eq!(plain_reason.facts, annotated_reason.facts);
    assert_eq!(plain_reason.summary, annotated_reason.summary);
    assert_eq!(
        plain_reason.matched_policy_ids,
        annotated_reason.matched_policy_ids
    );
    assert_eq!(plain_reason.matched_policy_ids, vec!["deny-rm".to_string()]);
    assert!(plain_reason.annotations.is_empty());
    assert!(plain_reason.explanation_texts().is_empty());
    assert!(plain.explanations.is_empty());
    assert!(!annotated_reason.annotations.is_empty());
    assert_ne!(plain_reason.annotations, annotated_reason.annotations);

    let bare_policy = r#"
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "rm"
        };
    "#;
    let bare = engine(bare_policy)
        .check("rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap();
    let bare_reason = &bare.reasons[0];
    assert_eq!(bare_reason.code, ReasonCode::ExecuteForbid);
    assert_eq!(bare_reason.matched_policy_ids.len(), 1);
    assert!(!bare_reason.matched_policy_ids[0].is_empty());
    assert!(bare_reason.annotations.is_empty());
    assert!(bare_reason.explanation_texts().is_empty());
    assert!(bare.explanations.is_empty());
}

#[test]
fn no_matching_permit_produces_missing_permit_reason() {
    let policy = r#"
        @id("allow-cat")
        @reason("Only cat is permitted")
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "cat"
        };
    "#;
    let result = engine(policy)
        .check("rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap();
    assert!(!result.allowed);
    assert_eq!(result.reasons.len(), 1);
    let reason = &result.reasons[0];
    assert_eq!(reason.code, ReasonCode::ExecuteNoMatchingPermit);
    assert_eq!(reason.code.as_str(), "cedar_no_matching_permit");
    assert_eq!(reason.category(), ReasonCategory::NoMatchingPermit);
    assert_eq!(reason.facts.program.as_deref(), Some("rm"));
    assert!(reason.matched_policy_ids.is_empty());
    assert!(reason.annotations.is_empty());
    assert_eq!(reason.summary, "`rm` denied (no matching permit policy)");

    let violation = &result.violations[0];
    assert_eq!(violation.rule, "cedar_deny");
    assert!(violation.detail.contains("no matching permit policy"));
    assert!(violation.policy_ids.is_empty());
    assert!(violation.explanations.is_empty());
    assert_eq!(violation.reason.as_deref(), Some(reason));
}

#[test]
fn cedar_evaluation_diagnostics_produce_fail_closed_reasons() {
    let execute_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.does_not_exist == "x"
        };
    "#;
    let result = engine(execute_policy)
        .check("ls", ShellDialect::Sh)
        .unwrap();
    assert!(!result.allowed);
    let violation = result
        .violations
        .iter()
        .find(|violation| violation.rule == "cedar_evaluation")
        .expect("execute evaluation violation");
    let reason = violation.reason.as_deref().expect("structured reason");
    assert_eq!(reason.code, ReasonCode::ExecuteEvaluationDiagnostic);
    assert_eq!(reason.code.as_str(), "cedar_evaluation");
    assert_eq!(reason.category(), ReasonCategory::CedarEvaluationDiagnostic);
    assert_eq!(reason.facts.program.as_deref(), Some("ls"));
    let diagnostic = reason
        .facts
        .evaluation_diagnostic
        .as_deref()
        .expect("evaluation diagnostic fact");
    assert!(diagnostic.contains("does_not_exist"), "{diagnostic}");
    assert!(reason.matched_policy_ids.is_empty());
    assert!(reason.annotations.is_empty());
    assert!(reason
        .summary
        .contains("denied by Cedar evaluation diagnostic"));
    assert_eq!(result.reasons, vec![reason.clone()]);

    let syntax_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"syntax", resource) when {
            context.missing_field == 1
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let result = engine(syntax_policy).check("ls", ShellDialect::Sh).unwrap();
    assert!(!result.allowed);
    let violation = result
        .violations
        .iter()
        .find(|violation| violation.rule == "cedar_syntax_evaluation")
        .expect("syntax evaluation violation");
    let reason = violation.reason.as_deref().expect("structured reason");
    assert_eq!(reason.code, ReasonCode::SyntaxEvaluationDiagnostic);
    assert_eq!(reason.code.as_str(), "cedar_syntax_evaluation");
    assert_eq!(reason.category(), ReasonCategory::CedarEvaluationDiagnostic);
    let diagnostic = reason
        .facts
        .evaluation_diagnostic
        .as_deref()
        .expect("evaluation diagnostic fact");
    assert!(diagnostic.contains("missing_field"), "{diagnostic}");
    assert!(reason.matched_policy_ids.is_empty());
    assert!(reason.annotations.is_empty());
    assert!(reason
        .summary
        .contains("`<script>` syntax denied by Cedar evaluation diagnostic"));
}

#[test]
fn risk_threshold_reason_distinguishes_exceeded_from_boundary() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let scoring_engine = engine(policy);
    let script = "sudo rm -rf /tmp/x";
    let score = scoring_engine
        .score(script, ShellDialect::Bash)
        .unwrap()
        .score();
    assert!(score > 0, "test command should have nonzero risk");
    assert!(
        score < 99,
        "test command should leave room for a lower threshold"
    );

    let below = Abalone::new(ValidationSpec::from_policy(policy).with_max_risk_score(score - 1))
        .unwrap()
        .check(script, ShellDialect::Bash)
        .unwrap();
    assert!(!below.allowed);
    assert_eq!(below.reasons.len(), 1);
    let reason = &below.reasons[0];
    assert_eq!(reason.code, ReasonCode::RiskThresholdExceeded);
    assert_eq!(reason.code.as_str(), "risk_threshold");
    assert_eq!(reason.category(), ReasonCategory::RiskThresholdExceeded);
    assert_eq!(reason.facts.risk_score, Some(score));
    assert_eq!(reason.facts.risk_threshold, Some(score - 1));
    assert_eq!(
        reason.summary,
        format!("risk score {score} exceeds maximum allowed {}", score - 1)
    );
    assert!(reason.matched_policy_ids.is_empty());
    assert!(reason.annotations.is_empty());
    let violation = &below.violations[0];
    assert_eq!(violation.rule, "risk_threshold");
    assert_eq!(violation.detail, reason.summary);
    assert_eq!(violation.reason.as_deref(), Some(reason));

    let boundary = Abalone::new(ValidationSpec::from_policy(policy).with_max_risk_score(score))
        .unwrap()
        .check(script, ShellDialect::Bash)
        .unwrap();
    assert!(boundary.allowed);
    assert!(boundary.violations.is_empty());
    assert!(boundary.reasons.is_empty());

    let evaluation =
        Abalone::new(ValidationSpec::from_policy(policy).with_max_risk_score(score - 1))
            .unwrap()
            .evaluate(script, ShellDialect::Bash)
            .unwrap();
    assert!(!evaluation.allowed);
    assert_eq!(evaluation.reasons.len(), 1);
    assert_eq!(
        evaluation.reasons[0].code,
        ReasonCode::RiskThresholdExceeded
    );
}

#[test]
fn syntax_policy_forbid_and_missing_required_permit_are_distinguished() {
    let forbid_policy = r#"
        @id("allow-basic-syntax")
        @reason("Basic shell syntax is allowed")
        permit(principal, action == Abalone::Action::"syntax", resource);

        @id("forbid-subshell")
        @reason("Subshells are blocked")
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_subshell
        };

        @id("allow-execute")
        @reason("Commands are allowed")
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let result = engine(forbid_policy)
        .check("(ls)", ShellDialect::Bash)
        .unwrap();
    assert!(!result.allowed);
    assert_eq!(result.reasons.len(), 1);
    let reason = &result.reasons[0];
    assert_eq!(reason.code, ReasonCode::SyntaxForbid);
    assert_eq!(reason.code.as_str(), "cedar_syntax_deny");
    assert_eq!(reason.category(), ReasonCategory::SyntaxPolicyViolation);
    assert_eq!(reason.facts.program, None);
    let syntax = reason
        .facts
        .syntax
        .as_ref()
        .expect("syntax facts should be populated for syntax denials");
    assert_eq!(syntax.dialect, ShellDialect::Bash);
    assert!(syntax.statement_count >= 1);
    assert!(syntax.has_subshell);
    assert!(!syntax.has_background);
    assert!(syntax.active_features().contains(&"has_subshell"));
    assert_eq!(
        reason.matched_policy_ids,
        vec!["forbid-subshell".to_string()]
    );
    assert_eq!(
        reason.annotations,
        vec![AuthorAnnotations {
            reason: Some("Subshells are blocked".to_string()),
            explanation: None,
            advice: None,
        }]
    );
    assert_eq!(
        reason.summary,
        "`<script>` syntax denied by Cedar policy".to_string()
    );
    let violation = result
        .violations
        .iter()
        .find(|violation| violation.rule == "cedar_syntax_deny")
        .expect("syntax deny violation");
    assert_eq!(violation.reason.as_deref(), Some(reason));
    assert_eq!(violation.policy_ids, vec!["forbid-subshell".to_string()]);
    assert_eq!(
        violation.explanations,
        vec!["Subshells are blocked".to_string()]
    );

    let missing_permit_policy = r#"
        @id("allow-execute")
        @reason("Commands are allowed")
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let result = Abalone::new(
        ValidationSpec::from_policy(missing_permit_policy).with_require_syntax_permit(true),
    )
    .unwrap()
    .check("ls", ShellDialect::Sh)
    .unwrap();
    assert!(!result.allowed);
    assert_eq!(result.reasons.len(), 1);
    let reason = &result.reasons[0];
    assert_eq!(reason.code, ReasonCode::SyntaxNoMatchingPermit);
    assert_eq!(reason.code.as_str(), "cedar_syntax_no_matching_permit");
    assert_eq!(reason.category(), ReasonCategory::SyntaxPolicyViolation);
    assert_eq!(reason.facts.program, None);
    let syntax = reason
        .facts
        .syntax
        .as_ref()
        .expect("syntax facts should be populated for missing syntax permit");
    assert_eq!(syntax.dialect, ShellDialect::Sh);
    assert_eq!(syntax.statement_count, 1);
    assert!(syntax.active_features().is_empty());
    assert!(reason.matched_policy_ids.is_empty());
    assert!(reason.annotations.is_empty());
    assert_eq!(
        reason.summary,
        "`<script>` syntax denied (no matching permit policy)".to_string()
    );
    let violation = result
        .violations
        .iter()
        .find(|violation| violation.rule == "cedar_syntax_deny")
        .expect("syntax deny violation");
    assert!(violation.detail.contains("no matching permit"));
    assert_eq!(violation.reason.as_deref(), Some(reason));
}

#[test]
fn unknown_evidence_is_supporting_fact_unless_policy_denies_it() {
    let allow_policy = r#"
        @id("allow-all")
        @reason("All commands are allowed")
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let allowed = engine(allow_policy)
        .check(
            "definitely-not-an-abalone-command --flag",
            ShellDialect::Bash,
        )
        .unwrap();
    assert!(allowed.allowed);
    assert!(allowed.violations.is_empty());
    assert!(allowed.reasons.is_empty());
    assert!(allowed.intent_ir.intents[0].has_unknown());
    assert!(allowed.policy_ids.contains(&"allow-all".to_string()));
    assert!(allowed
        .explanations
        .contains(&"All commands are allowed".to_string()));
    let allowed_eval = engine(allow_policy)
        .evaluate(
            "definitely-not-an-abalone-command --flag",
            ShellDialect::Bash,
        )
        .unwrap();
    assert!(allowed_eval.allowed);
    assert!(allowed_eval.reasons.is_empty());
    assert!(allowed_eval.commands[0].reasons.is_empty());

    let deny_policy = r#"
        @id("allow-all")
        @reason("All commands are allowed")
        permit(principal, action == Abalone::Action::"execute", resource);

        @id("deny-unknown")
        @reason("Unknown analysis is forbidden")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_unknown || context.effects.contains("unknown")
        };
    "#;
    let denied = engine(deny_policy)
        .check(
            "definitely-not-an-abalone-command --flag",
            ShellDialect::Bash,
        )
        .unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.reasons.len(), 1);
    let reason = &denied.reasons[0];
    assert_eq!(reason.code, ReasonCode::ExecuteForbid);
    assert_eq!(reason.category(), ReasonCategory::CedarForbid);
    assert!(reason.facts.has_unknown());
    assert!(!reason.facts.unknown_evidence.is_empty());
    assert!(reason.facts.effects.contains(&"unknown".to_string()));
    assert_eq!(reason.matched_policy_ids, vec!["deny-unknown".to_string()]);
    assert_eq!(
        reason.explanation_texts(),
        vec!["Unknown analysis is forbidden".to_string()]
    );
    assert_eq!(
        reason.summary,
        "`definitely-not-an-abalone-command` denied by Cedar forbid"
    );
}

#[test]
fn parser_and_specification_errors_remain_errors_not_reasons() {
    let engine = engine(r#"permit(principal, action == Abalone::Action::"execute", resource);"#);
    let parse_error = engine.check(";", ShellDialect::Sh).unwrap_err();
    assert!(matches!(parse_error, AbaloneError::Parse(_)));
    let parse_error = engine.evaluate(";", ShellDialect::Sh).unwrap_err();
    assert!(matches!(parse_error, AbaloneError::Parse(_)));

    let policy_error = Abalone::from_cedar_policy("not a cedar policy").unwrap_err();
    assert!(matches!(policy_error, AbaloneError::CedarSpec(_)));
    let schema_error = Abalone::new(
        ValidationSpec::from_policy(r#"permit(principal, action, resource);"#)
            .with_schema("not a schema"),
    )
    .unwrap_err();
    assert!(matches!(schema_error, AbaloneError::CedarSpec(_)));
    let entities_error = Abalone::new(
        ValidationSpec::from_policy(r#"permit(principal, action, resource);"#)
            .with_entities_json("{not json}"),
    )
    .unwrap_err();
    assert!(matches!(entities_error, AbaloneError::CedarSpec(_)));
}

#[test]
fn multiple_violations_are_ordered_and_deduplicated_deterministically() {
    let policy = r#"
        @id("forbid-syntax-subshell")
        @reason("Subshells are blocked")
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_subshell
        };

        @id("allow-cat")
        @reason("cat is allowed")
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "cat"
        };

        @id("forbid-rm")
        @reason("rm is forbidden")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "rm"
        };
    "#;
    let script = "(cat /etc/hosts; rm -rf /tmp/x; touch /tmp/y)";
    let base = engine(policy);
    let score = base.score(script, ShellDialect::Bash).unwrap().score();
    assert!(score > 0, "test script should have nonzero risk");
    let threshold_engine =
        Abalone::new(ValidationSpec::from_policy(policy).with_max_risk_score(score - 1)).unwrap();

    let first = threshold_engine.check(script, ShellDialect::Bash).unwrap();
    let second = threshold_engine.check(script, ShellDialect::Bash).unwrap();
    assert!(!first.allowed);
    assert_eq!(first.reasons, second.reasons);
    let codes: Vec<ReasonCode> = first.reasons.iter().map(|reason| reason.code).collect();
    assert_eq!(
        codes,
        vec![
            ReasonCode::SyntaxForbid,
            ReasonCode::ExecuteForbid,
            ReasonCode::ExecuteNoMatchingPermit,
            ReasonCode::RiskThresholdExceeded,
        ]
    );
    let evaluation = threshold_engine
        .evaluate(script, ShellDialect::Bash)
        .unwrap();
    assert!(!evaluation.allowed);
    assert_eq!(evaluation.reasons, first.reasons);
    assert_eq!(
        evaluation
            .commands
            .iter()
            .map(|command| command.allowed)
            .collect::<Vec<_>>(),
        vec![true, false, false]
    );
    assert!(evaluation.commands[0].reasons.is_empty());
    assert_eq!(
        evaluation.commands[1].reasons[0].code,
        ReasonCode::ExecuteForbid
    );
    assert_eq!(
        evaluation.commands[2].reasons[0].code,
        ReasonCode::ExecuteNoMatchingPermit
    );

    let duplicate_policy = r#"
        @id("forbid-rm")
        @reason("rm is forbidden")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "rm"
        };
    "#;
    let duplicate_script = "rm -rf /tmp/x; rm -rf /tmp/x";
    let duplicate_engine = engine(duplicate_policy);
    let evaluation = duplicate_engine
        .evaluate(duplicate_script, ShellDialect::Bash)
        .unwrap();
    assert_eq!(evaluation.commands.len(), 2);
    assert_eq!(evaluation.commands[0].reasons.len(), 1);
    assert_eq!(evaluation.commands[1].reasons.len(), 1);
    assert_eq!(
        evaluation.commands[0].reasons[0],
        evaluation.commands[1].reasons[0]
    );
    assert_eq!(evaluation.reasons.len(), 1);
    assert_eq!(evaluation.reasons[0].code, ReasonCode::ExecuteForbid);

    let checked = duplicate_engine
        .check(duplicate_script, ShellDialect::Bash)
        .unwrap();
    assert_eq!(checked.violations.len(), 2);
    assert_eq!(checked.reasons.len(), 1);
}

#[test]
fn per_command_reasons_are_scoped_and_aggregate_into_overall_result() {
    let policy = r#"
        @id("allow-cat")
        @reason("cat is allowed")
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "cat"
        };

        @id("forbid-rm")
        @reason("rm is forbidden")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "rm"
        };
    "#;
    let engine = engine(policy);

    let allowed = engine
        .evaluate("cat Cargo.toml", ShellDialect::Bash)
        .unwrap();
    assert!(allowed.allowed);
    assert!(allowed.reasons.is_empty());
    assert_eq!(allowed.commands.len(), 1);
    assert!(allowed.commands[0].allowed);
    assert!(allowed.commands[0].reasons.is_empty());
    assert!(allowed.commands[0].violation.is_none());

    let evaluation = engine
        .evaluate("cat Cargo.toml; rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap();
    assert!(!evaluation.allowed);
    assert_eq!(evaluation.commands.len(), 2);
    assert!(evaluation.commands[0].allowed);
    assert!(evaluation.commands[0].reasons.is_empty());
    assert!(!evaluation.commands[1].allowed);
    assert_eq!(evaluation.commands[1].reasons.len(), 1);
    let command_reason = &evaluation.commands[1].reasons[0];
    assert_eq!(command_reason.code, ReasonCode::ExecuteForbid);
    assert_eq!(
        command_reason.matched_policy_ids,
        vec!["forbid-rm".to_string()]
    );
    assert_eq!(evaluation.reasons, vec![command_reason.clone()]);
    assert!(evaluation.policy_ids.contains(&"allow-cat".to_string()));
    assert!(evaluation.policy_ids.contains(&"forbid-rm".to_string()));
    assert!(evaluation
        .explanations
        .contains(&"cat is allowed".to_string()));
    assert!(evaluation
        .explanations
        .contains(&"rm is forbidden".to_string()));

    let check = engine
        .check("cat Cargo.toml; rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap();
    assert!(!check.allowed);
    assert_eq!(check.violations.len(), 1);
    assert_eq!(check.reasons, vec![command_reason.clone()]);
    assert_eq!(check.violations[0].reason.as_deref(), Some(command_reason));
}

#[test]
fn facts_include_wrapper_delegation_and_raw_network_evidence() {
    let policy = r#"
        @id("deny-env-curl")
        @reason("env-wrapped curl is blocked")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "env" && context.delegated_program == "curl"
        };
    "#;
    let result = engine(policy)
        .check("env curl https://example.com", ShellDialect::Bash)
        .unwrap();
    assert!(!result.allowed);
    let reason = &result.reasons[0];
    assert_eq!(reason.facts.program.as_deref(), Some("env"));
    assert_eq!(reason.facts.delegated_program.as_deref(), Some("curl"));
    assert!(!reason.facts.targets.is_empty());
    assert!(reason
        .facts
        .targets
        .iter()
        .any(|target| target.value.contains("example.com")));
    assert!(reason.facts.domains.contains(&"example.com".to_string()));
    assert!(reason.facts.effects.contains(&"network".to_string()));
}

#[test]
fn generated_summaries_omit_raw_credentials_while_facts_keep_policy_visible_values() {
    let policy = r#"
        @id("deny-network")
        @reason("Network access is blocked")
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_network || context.has_dns
        };
    "#;
    let result = engine(policy)
        .check(
            "curl https://user:supersecret@example.com/secret?token=abc",
            ShellDialect::Bash,
        )
        .unwrap();
    assert!(!result.allowed);
    let reason = &result.reasons[0];

    assert!(reason.summary.contains("curl"));
    assert!(reason.summary.contains("denied by Cedar forbid"));
    assert!(
        !reason.summary.contains("supersecret"),
        "{}",
        reason.summary
    );
    assert!(!reason.summary.contains("user:"), "{}", reason.summary);
    assert!(!reason.summary.contains("token=abc"), "{}", reason.summary);
    // Raw structured facts retain the existing policy-visible target evidence.
    assert!(reason
        .facts
        .targets
        .iter()
        .any(|target| target.value.contains("supersecret")));
    assert!(reason.facts.domains.contains(&"example.com".to_string()));
}

#[test]
fn synthetic_summaries_sanitize_program_labels_and_omit_raw_diagnostics() {
    for raw_program in [
        "https://alice:supersecret@example.com/private?token=abc#fragment",
        "deploy:supersecret@prod.example:8443/script?token=abc",
    ] {
        let facts = DecisionFacts {
            program: Some(raw_program.to_string()),
            ..DecisionFacts::default()
        };
        let reason = DecisionReason::new(ReasonCode::ExecuteForbid, facts, Vec::new(), Vec::new());
        assert_eq!(reason.facts.program.as_deref(), Some(raw_program));
        assert!(reason.summary.contains("denied by Cedar forbid"));
        for secret in ["alice", "supersecret", "token=abc", "fragment", "deploy:"] {
            assert!(
                !reason.summary.contains(secret),
                "summary leaked `{secret}`: {}",
                reason.summary
            );
        }
    }

    let raw_diagnostic =
        "entity Abalone::Command::\"https://bob:diagnosticsecret@example.org?token=xyz\" missing"
            .to_string();
    let facts = DecisionFacts {
        program: Some("curl".to_string()),
        evaluation_diagnostic: Some(raw_diagnostic.clone()),
        ..DecisionFacts::default()
    };
    let reason = DecisionReason::new(
        ReasonCode::ExecuteEvaluationDiagnostic,
        facts,
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(
        reason.facts.evaluation_diagnostic.as_deref(),
        Some(raw_diagnostic.as_str())
    );
    assert!(reason
        .summary
        .contains("`curl` denied by Cedar evaluation diagnostic"));
    for secret in ["bob", "diagnosticsecret", "token=xyz", "example.org"] {
        assert!(
            !reason.summary.contains(secret),
            "summary leaked `{secret}`: {}",
            reason.summary
        );
    }
}

#[test]
fn normalize_reasons_preserves_stable_order_and_dedups_at_scale() {
    let ordered = normalize_reasons(vec![
        synthetic_reason(ReasonCode::ExecuteForbid, "b"),
        synthetic_reason(ReasonCode::RiskThresholdExceeded, "risk"),
        synthetic_reason(ReasonCode::SyntaxForbid, "a"),
        synthetic_reason(ReasonCode::ExecuteForbid, "b"),
        synthetic_reason(ReasonCode::ExecuteNoMatchingPermit, "c"),
    ]);
    assert_eq!(
        ordered.iter().map(|reason| reason.code).collect::<Vec<_>>(),
        vec![
            ReasonCode::SyntaxForbid,
            ReasonCode::ExecuteForbid,
            ReasonCode::ExecuteNoMatchingPermit,
            ReasonCode::RiskThresholdExceeded,
        ]
    );
    assert_eq!(ordered[0].facts.program.as_deref(), Some("a"));
    assert_eq!(ordered[1].facts.program.as_deref(), Some("b"));

    let mut many = Vec::with_capacity(5000);
    for index in 0..4000 {
        let program = format!("command-{index}");
        let reason = synthetic_reason(ReasonCode::ExecuteForbid, &program);
        many.push(reason.clone());
        if index % 7 == 0 {
            many.push(reason);
        }
    }
    many.push(synthetic_reason(ReasonCode::SyntaxForbid, "syntax"));
    let normalized = normalize_reasons(many);
    assert_eq!(normalized.len(), 4001);
    assert_eq!(normalized[0].code, ReasonCode::SyntaxForbid);
    assert!(normalized[1..]
        .iter()
        .all(|reason| reason.code == ReasonCode::ExecuteForbid));
    assert_eq!(normalized[1].facts.program.as_deref(), Some("command-0"));
    assert_eq!(
        normalized[4000].facts.program.as_deref(),
        Some("command-3999")
    );
}
