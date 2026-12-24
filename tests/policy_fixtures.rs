use std::collections::BTreeSet;
use std::fs;

use abalone::{Abalone, AbaloneError, ShellDialect};
use serde_json::Value;

fn manifest() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/policy_cases/v1/cases.json"
    );
    let content = fs::read_to_string(path).expect("fixture manifest exists");
    serde_json::from_str(&content).expect("fixture manifest is valid JSON")
}

fn string_array(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| item.as_str().expect("string fixture item").to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn edge_matches(edge: &abalone::CanonicalEdgeFact, expected: &Value) -> bool {
    let Some(fields) = expected.as_object() else {
        return false;
    };
    for (key, value) in fields {
        let Some(expected) = value.as_str() else {
            return false;
        };
        let actual = match key.as_str() {
            "relation" => edge.relation.as_str(),
            "source" => edge.source.as_str(),
            "target" => edge.target.as_str(),
            "operator" => edge.operator.as_str(),
            "program" => edge.program.as_str(),
            "delegated_program" => edge.delegated_program.as_str(),
            "raw_target" => edge.raw_target.as_str(),
            "access" => edge.access.as_str(),
            other => panic!("unknown edge expectation field {other}"),
        };
        if actual != expected {
            return false;
        }
    }
    true
}

fn request_matches(request: &abalone::NetworkRequestOccurrence, expected: &Value) -> bool {
    let Some(fields) = expected.as_object() else {
        return false;
    };
    for (key, value) in fields {
        match key.as_str() {
            "payload_contains" => {
                let Some(categories) = value.as_array() else {
                    return false;
                };
                for category in categories {
                    let Some(name) = category.as_str() else {
                        return false;
                    };
                    if !request
                        .payloads
                        .iter()
                        .any(|payload| payload.as_str() == name)
                    {
                        return false;
                    }
                }
            }
            "program" => {
                if request.program != value.as_str().unwrap_or_default() {
                    return false;
                }
            }
            "delegated_program" => {
                if request.delegated_program != value.as_str().unwrap_or_default() {
                    return false;
                }
            }
            "host" => {
                if request.host != value.as_str().unwrap_or_default() {
                    return false;
                }
            }
            "method" => {
                if request.method != value.as_str().unwrap_or_default() {
                    return false;
                }
            }
            "direction" => {
                if request.direction.as_str() != value.as_str().unwrap_or_default() {
                    return false;
                }
            }
            "unresolved" => {
                if request.unresolved != value.as_bool().unwrap_or(false) {
                    return false;
                }
            }
            "url_length" => {
                if request.url_bytes.map(|length| length as i64) != value.as_i64() {
                    return false;
                }
            }
            other => panic!("unknown request expectation field {other}"),
        }
    }
    true
}

#[test]
fn issue14_versioned_policy_fixture_corpus_matches_intended_contract() {
    let doc = manifest();
    assert_eq!(doc.get("version").and_then(Value::as_u64), Some(1));
    let valid = doc
        .get("valid")
        .and_then(Value::as_array)
        .expect("valid fixture array");
    let invalid = doc
        .get("invalid")
        .and_then(Value::as_array)
        .expect("invalid fixture array");
    assert!(!valid.is_empty());
    assert!(!invalid.is_empty());

    let mut categories = BTreeSet::new();
    let mut issues = BTreeSet::new();
    let mut valid_count = 0usize;
    let mut denied_count = 0usize;
    for case in valid {
        let id = case.get("id").and_then(Value::as_str).expect("fixture id");
        let policy = case
            .get("policy")
            .and_then(Value::as_str)
            .expect("fixture policy");
        let script = case
            .get("script")
            .and_then(Value::as_str)
            .expect("fixture script");
        let expect = case
            .get("expect")
            .and_then(Value::as_str)
            .expect("fixture expectation");
        let category = case
            .get("category")
            .and_then(Value::as_str)
            .expect("fixture category");
        categories.insert(category.to_string());
        if let Some(case_issues) = case.get("issues") {
            if let Some(number) = case_issues.as_u64() {
                issues.insert(number);
            } else if let Some(list) = case_issues.as_array() {
                for number in list {
                    if let Some(number) = number.as_u64() {
                        issues.insert(number);
                    }
                }
            }
        }
        let engine = Abalone::from_cedar_policy(policy)
            .unwrap_or_else(|error| panic!("{id}: policy failed to compile: {error}"));
        let history = if case.get("history").is_some() {
            Some(string_array(case, "history"))
        } else {
            None
        };
        let evaluation = if let Some(history) = &history {
            engine
                .evaluate_with_history(script, ShellDialect::Bash, history)
                .unwrap_or_else(|error| panic!("{id}: evaluation failed: {error}"))
        } else {
            engine
                .evaluate(script, ShellDialect::Bash)
                .unwrap_or_else(|error| panic!("{id}: evaluation failed: {error}"))
        };
        valid_count += 1;
        match expect {
            "allow" => {
                assert!(
                    evaluation.allowed,
                    "{id}: expected allow, got {evaluation:#?}"
                );
                assert!(
                    evaluation.reasons.is_empty(),
                    "{id}: successful decisions must carry no denial reasons: {:#?}",
                    evaluation.reasons
                );
            }
            "deny" => {
                denied_count += 1;
                assert!(
                    !evaluation.allowed,
                    "{id}: expected deny; requests={:?}",
                    evaluation.intent_ir.network_requests
                );
                let expected_codes = string_array(case, "reason_codes");
                assert!(
                    !expected_codes.is_empty(),
                    "{id}: denied fixture must name expected reason codes"
                );
                for code in &expected_codes {
                    assert!(
                        evaluation
                            .reasons
                            .iter()
                            .any(|reason| reason.code.as_str() == code),
                        "{id}: missing reason code {code}: {:#?}",
                        evaluation.reasons
                    );
                }
            }
            other => panic!("{id}: unknown expectation {other}"),
        }
        for expected_annotation in string_array(case, "annotations") {
            assert!(
                evaluation
                    .explanations
                    .iter()
                    .any(|text| text == &expected_annotation),
                "{id}: missing author annotation {expected_annotation:?}: {:?}",
                evaluation.explanations
            );
        }
        if let Some(expected_edges) = case.get("canonical_edges").and_then(Value::as_array) {
            for expected in expected_edges {
                assert!(
                    evaluation.commands.iter().any(|command| {
                        command
                            .canonical
                            .edges
                            .iter()
                            .any(|edge| edge_matches(edge, expected))
                    }),
                    "{id}: missing canonical edge {expected}: {:#?}",
                    evaluation
                        .commands
                        .iter()
                        .map(|command| &command.canonical.edges)
                        .collect::<Vec<_>>()
                );
            }
        }
        if let Some(expected_requests) = case.get("network_requests").and_then(Value::as_array) {
            for expected in expected_requests {
                assert!(
                    evaluation
                        .intent_ir
                        .network_requests
                        .iter()
                        .any(|request| request_matches(request, expected)),
                    "{id}: missing network request {expected}: {:#?}",
                    evaluation.intent_ir.network_requests
                );
            }
        }
        if let Some(expected_relations) = case.get("history_relations").and_then(Value::as_array) {
            for expected in expected_relations {
                let expected = expected.as_str().expect("history relation string");
                assert!(
                    evaluation.commands.iter().any(|command| {
                        command.history.as_ref().is_some_and(|history| {
                            history.edges.iter().any(|edge| edge.relation == expected)
                        })
                    }),
                    "{id}: missing history relation {expected}: {:#?}",
                    evaluation.history
                );
            }
        }
        if let Some(expected_requests) = case
            .get("history_matching_requests")
            .and_then(Value::as_u64)
        {
            assert!(
                evaluation.commands.iter().any(|command| {
                    command
                        .history
                        .as_ref()
                        .and_then(|history| history.matching_requests)
                        == Some(expected_requests as usize)
                }),
                "{id}: expected history_matching_requests {expected_requests}: {:#?}",
                evaluation.history
            );
        }
        if let Some(expected_run) = case.get("history_matching_run").and_then(Value::as_u64) {
            assert!(
                evaluation.commands.iter().any(|command| {
                    command
                        .history
                        .as_ref()
                        .and_then(|history| history.matching_run)
                        == Some(expected_run as usize)
                }),
                "{id}: expected history_matching_run {expected_run}: {:#?}",
                evaluation.history
            );
        }
    }
    assert!(
        valid_count >= 30,
        "fixture corpus must stay broad: {valid_count}"
    );
    assert!(
        denied_count >= 15,
        "fixture corpus needs denial coverage: {denied_count}"
    );
    for category in ["generic", "exact", "adversarial"] {
        assert!(
            categories.contains(category),
            "missing fixture category {category}"
        );
    }
    for issue in [7, 8, 9, 10, 11, 12, 13] {
        assert!(
            issues.contains(&issue),
            "fixture corpus missing issue #{issue}"
        );
    }

    for case in invalid {
        let id = case
            .get("id")
            .and_then(Value::as_str)
            .expect("invalid fixture id");
        let policy = case
            .get("policy")
            .and_then(Value::as_str)
            .expect("invalid fixture policy");
        let error = Abalone::from_cedar_policy(policy)
            .err()
            .unwrap_or_else(|| panic!("{id}: invalid policy unexpectedly compiled"));
        assert!(
            matches!(error, AbaloneError::CedarSpec(_)),
            "{id}: expected CedarSpec construction error, got {error:?}"
        );
    }
}
