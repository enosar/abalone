//! Deterministic property tests tying Lean model invariants to executable Rust.
//!
//! These tests intentionally use an in-tree, seedable PRNG instead of an
//! external property-testing crate: every run is deterministic, no new
//! dependency enters `Cargo.lock`, and failures print the exact seed/case/input.
//!
//! Mapping to Lean theorems (see `lean/README.md` for the full table):
//! - `AbaloneProofs.DecisionReasons.decision_result_*`, `evaluateCommand_invariant`,
//!   `evaluateSyntax_invariant`, `evaluateScript_overall_invariant`, and
//!   `evaluateScript_overall_allowed_iff` drive the check/evaluate agreement and
//!   reason-normalization properties.
//! - `deny_overrides_allow`, `attachAnnotations_preserves_*`, and
//!   `matched_policy_ids_annotation_independent` drive the forbid/annotation
//!   properties.
//! - `syntaxAllowed`/`syntaxReasons_eq_nil_iff_allowed` and
//!   `syntax_reason_corresponds` drive the shell-syntax feature properties.
//! - `AbaloneProofs.SshPolicy.*` and `SshTransport.*` drive the SSH remote
//!   command policy properties.

use std::fmt;

use abalone::{
    lower_to_intent_with_hints, normalize_reasons, parse_script, score_intent_program, Abalone,
    AbaloneError, AuthorAnnotations, CanonicalOperation, CommandIntent, DecisionFacts,
    DecisionReason, EnvironmentFlavor, IntentHints, IntentKind, IntentProgram, NetworkTargetKind,
    ReasonCategory, ReasonCode, RiskScore, ShellDialect, ValidationSpec, ValidationViolation,
};

fn cedar_str(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Small SplitMix64-based deterministic PRNG for property generation.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() % upper as u64) as usize
        }
    }

    fn chance(&mut self, numerator: u32, denominator: u32) -> bool {
        self.below(denominator as usize) < numerator as usize
    }

    fn pick<'a, T>(&mut self, values: &'a [T]) -> &'a T {
        &values[self.below(values.len())]
    }
}

fn run_property<T, G, P>(name: &str, seed: u64, cases: usize, mut generate: G, mut property: P)
where
    T: fmt::Debug,
    G: FnMut(&mut Rng) -> T,
    P: FnMut(&T),
{
    let mut rng = Rng::new(seed);
    for index in 0..cases {
        let input = generate(&mut rng);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| property(&input)));
        if let Err(payload) = outcome {
            let detail = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_else(|| "<non-string panic>".to_string());
            panic!("{name} failed at seed={seed:#x} case={index}: {detail}\ninput: {input:#?}");
        }
    }
}

fn spec_engine(spec: &ValidationSpec) -> Abalone {
    Abalone::new(spec.clone()).expect("generated Cedar spec should compile")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecExpectation {
    AllowAll,
    DefaultDenyNonEmpty,
    Unconstrained,
}

#[derive(Debug, Clone)]
struct GeneratedScript {
    script: String,
    dialect: ShellDialect,
    hints: IntentHints,
}

#[derive(Debug, Clone)]
struct GeneratedSpec {
    spec: ValidationSpec,
    expectation: SpecExpectation,
}

#[derive(Debug, Clone, Default)]
struct RuleAnnotations {
    id: Option<String>,
    reason: Option<String>,
    explanation: Option<String>,
    advice: Option<String>,
}

fn render_rule(
    effect: &str,
    action: &str,
    annotations: &RuleAnnotations,
    condition: Option<&str>,
) -> String {
    let mut rule = String::new();
    if let Some(id) = &annotations.id {
        rule.push_str(&format!("@id({})\n", cedar_str(id)));
    }
    if let Some(reason) = &annotations.reason {
        rule.push_str(&format!("@reason({})\n", cedar_str(reason)));
    }
    if let Some(explanation) = &annotations.explanation {
        rule.push_str(&format!("@explanation({})\n", cedar_str(explanation)));
    }
    if let Some(advice) = &annotations.advice {
        rule.push_str(&format!("@advice({})\n", cedar_str(advice)));
    }
    rule.push_str(&format!(
        "{effect}(principal, action == Abalone::Action::{action}, resource)"
    ));
    if let Some(condition) = condition {
        rule.push_str(&format!(" when {{ {condition} }}"));
    }
    rule.push_str(";\n");
    rule
}

fn annotated_rule(
    effect: &str,
    action: &str,
    id: Option<&str>,
    reason: Option<&str>,
    explanation: Option<&str>,
    advice: Option<&str>,
    condition: Option<&str>,
) -> String {
    render_rule(
        effect,
        &cedar_str(action),
        &RuleAnnotations {
            id: id.map(str::to_string),
            reason: reason.map(str::to_string),
            explanation: explanation.map(str::to_string),
            advice: advice.map(str::to_string),
        },
        condition,
    )
}

const PROGRAM_NAMES: &[&str] = &[
    "rm",
    "cat",
    "curl",
    "ssh",
    "ls",
    "echo",
    "env",
    "busybox",
    "sudo",
    "git",
    "true",
    "untracked-command",
];

const TAG_NAMES: &[&str] = &[
    "file_operations",
    "network",
    "cryptography",
    "remote_access",
    "encoding",
    "version_control",
    "encoding",
    "file_operations",
];

const SYNTAX_FEATURES: [&str; 17] = [
    "has_pipe",
    "has_and_or",
    "has_if",
    "has_loop",
    "has_case",
    "has_function",
    "has_arithmetic",
    "has_extended_test",
    "has_process_sub",
    "has_heredoc",
    "has_subshell",
    "has_brace_group",
    "has_background",
    "has_negation",
    "has_variable",
    "has_command_sub",
    "has_redirect",
];

fn random_context_condition(rng: &mut Rng) -> String {
    let program = *rng.pick(PROGRAM_NAMES);
    let tag = *rng.pick(TAG_NAMES);
    let path = *rng.pick(&[
        "/etc/passwd",
        "/etc/hosts",
        "/etc/shadow",
        "/tmp/out",
        "Cargo.toml",
    ]);
    let domain = *rng.pick(&["example.com", "example.org", "prod", "internal.example"]);
    match rng.below(18) {
        0 => format!("context.program == {}", cedar_str(program)),
        1 => format!("context.effective_program == {}", cedar_str(program)),
        2 => format!("context.delegated_program == {}", cedar_str(program)),
        3 => format!("context.tags.contains({})", cedar_str(tag)),
        4 => "context.has_unknown".to_string(),
        5 => "context.has_file_write".to_string(),
        6 => "context.has_file_delete".to_string(),
        7 => "context.has_network || context.has_dns".to_string(),
        8 => "context.has_network_send".to_string(),
        9 => "context.has_network_receive".to_string(),
        10 => "context.has_port_bind".to_string(),
        11 => format!("context.intents.contains({})", cedar_str(program)),
        12 => format!("context.affected_paths.contains({})", cedar_str(path)),
        13 => format!("context.domains.contains({})", cedar_str(domain)),
        14 => "context.affected_ports.contains(22)".to_string(),
        15 => "context.risk_score >= 30".to_string(),
        16 => "context.has_pipe || context.has_redirect".to_string(),
        _ => "context.has_variable && context.has_command_sub".to_string(),
    }
}

fn random_syntax_condition(rng: &mut Rng) -> String {
    match rng.below(20) {
        0 => "context.dialect == \"bash\"".to_string(),
        1 => "context.statement_count > 1".to_string(),
        2 => "context.statement_count == 1".to_string(),
        _ => {
            let feature = *rng.pick(&SYNTAX_FEATURES);
            format!("context.{feature}")
        }
    }
}

fn random_rule_annotations(rng: &mut Rng, fixed_id: Option<&str>) -> RuleAnnotations {
    let id = match fixed_id {
        Some(id) => Some(id.to_string()),
        None if rng.chance(1, 2) => Some(str::to_string(*rng.pick(&[
            "generated-rule",
            "policy-a",
            "policy-b",
            "allow-rule",
            "deny-rule",
        ]))),
        None => None,
    };
    let text = |rng: &mut Rng| -> Option<String> {
        rng.chance(1, 2).then(|| {
            (*rng.pick(&[
                "Generated policy explanation",
                "Author supplied reason",
                "See the operator runbook",
                "Use an approved workflow instead",
            ]))
            .to_string()
        })
    };
    RuleAnnotations {
        id,
        reason: text(rng),
        explanation: text(rng),
        advice: text(rng),
    }
}

fn polish_spec(mut spec: ValidationSpec, rng: &mut Rng) -> ValidationSpec {
    if rng.chance(1, 4) {
        spec = spec.with_principal(r#"Abalone::Principal::"harness""#);
    }
    spec
}

fn gen_spec(rng: &mut Rng) -> GeneratedSpec {
    let context_condition = random_context_condition(rng);
    let syntax_condition = random_syntax_condition(rng);
    let kind = rng.below(10);
    let (policy, expectation, spec_transform): (String, SpecExpectation, Option<String>) =
        match kind {
            0 => {
                let annotations = random_rule_annotations(rng, Some("allow-all"));
                (
                    render_rule("permit", "\"execute\"", &annotations, None),
                    SpecExpectation::AllowAll,
                    None,
                )
            }
            1 => ("".to_string(), SpecExpectation::DefaultDenyNonEmpty, None),
            2 => {
                let allow = random_rule_annotations(rng, Some("allow-exec"));
                let deny = random_rule_annotations(rng, Some("deny-exec"));
                (
                    format!(
                        "{}{}",
                        render_rule("permit", "\"execute\"", &allow, None),
                        render_rule("forbid", "\"execute\"", &deny, Some(&context_condition))
                    ),
                    SpecExpectation::Unconstrained,
                    None,
                )
            }
            3 => {
                let allow_syntax = random_rule_annotations(rng, Some("allow-syntax"));
                let allow_exec = random_rule_annotations(rng, Some("allow-exec"));
                let deny_syntax = random_rule_annotations(rng, Some("deny-syntax"));
                (
                    format!(
                        "{}{}{}",
                        render_rule("permit", "\"syntax\"", &allow_syntax, None),
                        render_rule("permit", "\"execute\"", &allow_exec, None),
                        render_rule(
                            "forbid",
                            "\"syntax\"",
                            &deny_syntax,
                            Some(&syntax_condition)
                        )
                    ),
                    SpecExpectation::Unconstrained,
                    None,
                )
            }
            4 => {
                let annotations = random_rule_annotations(rng, Some("allow-conditional"));
                (
                    render_rule(
                        "permit",
                        "\"execute\"",
                        &annotations,
                        Some(&context_condition),
                    ),
                    SpecExpectation::Unconstrained,
                    None,
                )
            }
            5 => {
                let allow_exec = random_rule_annotations(rng, Some("allow-exec"));
                let deny_syntax = random_rule_annotations(rng, Some("deny-syntax"));
                (
                    format!(
                        "{}{}",
                        render_rule("permit", "\"execute\"", &allow_exec, None),
                        render_rule(
                            "forbid",
                            "\"syntax\"",
                            &deny_syntax,
                            Some(&syntax_condition)
                        )
                    ),
                    SpecExpectation::Unconstrained,
                    None,
                )
            }
            6 => {
                let allow_syntax = random_rule_annotations(rng, Some("allow-syntax"));
                let deny_syntax = random_rule_annotations(rng, Some("deny-syntax"));
                (
                    format!(
                        "{}{}",
                        render_rule("permit", "\"syntax\"", &allow_syntax, None),
                        render_rule(
                            "forbid",
                            "\"syntax\"",
                            &deny_syntax,
                            Some(&syntax_condition)
                        )
                    ),
                    SpecExpectation::Unconstrained,
                    None,
                )
            }
            7 => {
                let allow = random_rule_annotations(rng, Some("allow-exec"));
                (
                    render_rule("permit", "\"execute\"", &allow, None),
                    SpecExpectation::Unconstrained,
                    Some("require_syntax".to_string()),
                )
            }
            8 => {
                let allow = random_rule_annotations(rng, Some("allow-exec"));
                let threshold = rng.below(100) as u8;
                (
                    render_rule("permit", "\"execute\"", &allow, None),
                    SpecExpectation::Unconstrained,
                    Some(format!("risk:{threshold}")),
                )
            }
            _ => {
                let allow_syntax = random_rule_annotations(rng, Some("allow-syntax"));
                let allow_exec = random_rule_annotations(rng, Some("allow-exec"));
                let deny_exec = random_rule_annotations(rng, Some("deny-exec"));
                let deny_syntax = random_rule_annotations(rng, Some("deny-syntax"));
                (
                    format!(
                        "{}{}{}{}",
                        render_rule("permit", "\"syntax\"", &allow_syntax, None),
                        render_rule("permit", "\"execute\"", &allow_exec, None),
                        render_rule(
                            "forbid",
                            "\"execute\"",
                            &deny_exec,
                            Some(&context_condition)
                        ),
                        render_rule(
                            "forbid",
                            "\"syntax\"",
                            &deny_syntax,
                            Some(&syntax_condition)
                        )
                    ),
                    SpecExpectation::Unconstrained,
                    None,
                )
            }
        };
    let mut spec = ValidationSpec::from_policy(policy);
    if let Some(transform) = spec_transform {
        if transform == "require_syntax" {
            spec = spec.with_require_syntax_permit(true);
        } else if let Some(value) = transform.strip_prefix("risk:") {
            let threshold: u8 = value.parse().expect("risk threshold");
            spec = spec.with_max_risk_score(threshold);
        }
    }
    spec = polish_spec(spec, rng);
    GeneratedSpec { spec, expectation }
}

const ATOMIC_SCRIPTS: &[&str] = &[
    "ls -la",
    "cat Cargo.toml",
    "cat /etc/passwd",
    "cat /etc/hosts",
    "echo hi",
    "echo hi > /tmp/out",
    "echo hi >> /tmp/out",
    "rm -rf /tmp/x",
    "rm /etc/hosts",
    "cp /tmp/a /tmp/b",
    "mv /etc/shadow /tmp/shadow",
    "chmod 777 /etc/passwd",
    "tee /tmp/out < /dev/null",
    "dd if=/dev/zero of=/tmp/out count=1",
    "curl https://example.com",
    "curl --data @/tmp/secret https://example.com/upload",
    "curl -s https://user:supersecret@example.com/path?token=abc",
    "wget http://example.com/file",
    "ssh user@prod cat /etc/passwd",
    "ssh user@prod 'cat /etc/passwd'",
    "ssh user@dev cat /etc/hosts",
    "ssh -o HostName=prod alias cat /etc/passwd",
    "ssh -o \"$OPT\" prod cat /etc/passwd",
    "ssh user@prod \"$CMD /etc/passwd\"",
    "ssh user@prod 'echo \"unterminated'",
    "scp /tmp/a user@prod:/tmp/b",
    "nc 192.0.2.1 23",
    "dig example.com",
    "nslookup example.com",
    "sudo id",
    "env curl https://example.com",
    "env PATH=/tmp curl https://example.com",
    "busybox rm -rf /tmp/x",
    "/usr/bin/ssh user@prod cat /etc/hosts",
    "definitely-not-a-command --flag",
    "openssl version",
    "git status",
    "docker ps",
    "base64 /etc/passwd",
    "var=$USER",
    "export PATH=/tmp",
    "echo $(id)",
    "echo $HOME",
    "cat <(echo hi)",
    "[[ -f /etc/passwd ]]",
    "(( x += 1 ))",
    "echo $((1 + 2))",
    "trap 'echo cleanup' EXIT",
    "coproc echo hi",
    "curl -X POST -d @/tmp/body https://example.com/api",
];

const COMPOUND_SCRIPTS: &[&str] = &[
    "if true; then rm -f /tmp/x; else cat /etc/hosts; fi",
    "for f in a b; do cat \"$f\"; done",
    "case \"$X\" in a) ls;; *) cat /etc/passwd;; esac",
    "f() { rm -f /tmp/x; }",
    "{ cat /etc/hosts; }",
    "( cat /etc/passwd )",
    "cat <<EOF\nhello\nEOF",
];

fn gen_script(rng: &mut Rng) -> GeneratedScript {
    let separator = *rng.pick(&["; ", " && ", " || ", "\n", " | ", " |& "]);
    let script = if rng.chance(1, 4) {
        rng.pick(COMPOUND_SCRIPTS).to_string()
    } else {
        let count = 1 + rng.below(3);
        let mut parts = Vec::with_capacity(count);
        for _ in 0..count {
            parts.push(*rng.pick(ATOMIC_SCRIPTS));
        }
        parts.join(separator)
    };
    let mut script = script;
    if rng.chance(1, 8) && !script.contains('\n') {
        script = format!("( {script} )");
    } else if rng.chance(1, 10) && !script.contains('\n') {
        script = format!("{{ {script}; }}");
    }
    if rng.chance(1, 12) && !script.contains('\n') {
        script.push_str(" 2>/dev/null");
    }
    let dialect = ShellDialect::Bash;
    let hints = IntentHints::new().with_flavor(*rng.pick(&[
        EnvironmentFlavor::Auto,
        EnvironmentFlavor::Gnu,
        EnvironmentFlavor::Bsd,
        EnvironmentFlavor::BusyBox,
    ]));
    GeneratedScript {
        script,
        dialect,
        hints,
    }
}

fn reason_code_for_violation(violation: &ValidationViolation) -> ReasonCode {
    match violation.rule.as_str() {
        "cedar_syntax_deny" => {
            if violation.policy_ids.is_empty() {
                ReasonCode::SyntaxNoMatchingPermit
            } else {
                ReasonCode::SyntaxForbid
            }
        }
        "cedar_syntax_evaluation" => ReasonCode::SyntaxEvaluationDiagnostic,
        "cedar_deny" => {
            if violation.policy_ids.is_empty() {
                ReasonCode::ExecuteNoMatchingPermit
            } else {
                ReasonCode::ExecuteForbid
            }
        }
        "cedar_evaluation" => ReasonCode::ExecuteEvaluationDiagnostic,
        "risk_threshold" => ReasonCode::RiskThresholdExceeded,
        other => panic!("unexpected violation rule `{other}`: {violation:?}"),
    }
}

fn assert_reason_shape(reason: &DecisionReason) {
    let rebuilt = DecisionReason::new(
        reason.code,
        reason.facts.clone(),
        reason.matched_policy_ids.clone(),
        reason.annotations.clone(),
    );
    assert_eq!(
        reason, &rebuilt,
        "reason must be normalized (dedup ids/annotations) with a derived summary: {reason:?}"
    );
    assert_eq!(reason.category(), reason.code.category());
}

fn assert_reasons_normalized(reasons: &[DecisionReason]) {
    for reason in reasons {
        assert_reason_shape(reason);
    }
    assert_eq!(
        normalize_reasons(reasons.to_vec()),
        reasons,
        "reasons must be stable-sorted by code rank and deduplicated"
    );
    for pair in reasons.windows(2) {
        assert!(
            pair[0].code.rank() <= pair[1].code.rank(),
            "reasons must be sorted by rank: {pair:?}"
        );
    }
}

fn assert_decision_invariants(
    spec: &ValidationSpec,
    script: &str,
    dialect: ShellDialect,
    hints: IntentHints,
) {
    let engine = spec_engine(spec);
    let checked = engine.check_with_hints(script, dialect, hints);
    let evaluated = engine.evaluate_with_hints(script, dialect, hints);
    let (check_result, evaluation) = match (checked, evaluated) {
        (Err(parse_check), Err(parse_evaluate)) => {
            assert_eq!(parse_check, parse_evaluate);
            return;
        }
        (Ok(check_result), Ok(evaluation)) => (check_result, evaluation),
        (checked, evaluated) => panic!(
            "check/evaluate disagreed on error vs success: checked={checked:?}, evaluated={evaluated:?}, script={script:?}"
        ),
    };

    assert_eq!(check_result.allowed, check_result.violations.is_empty());
    assert_eq!(check_result.allowed, check_result.reasons.is_empty());
    assert_reasons_normalized(&check_result.reasons);
    assert_eq!(check_result.allowed, evaluation.allowed);
    assert_eq!(check_result.risk, evaluation.risk);
    assert_eq!(check_result.intent_ir, evaluation.intent_ir);
    assert_eq!(check_result.reasons, evaluation.reasons);
    assert_eq!(check_result.policy_ids, evaluation.policy_ids);
    assert_eq!(check_result.explanations, evaluation.explanations);

    let max_risk = spec.max_risk_score;
    let risk_exceeded = max_risk.is_some_and(|max| check_result.risk.score() > max);
    let risk_reason = risk_exceeded.then(|| {
        DecisionReason::new(
            ReasonCode::RiskThresholdExceeded,
            DecisionFacts {
                risk_score: Some(check_result.risk.score()),
                risk_threshold: max_risk,
                ..DecisionFacts::default()
            },
            Vec::new(),
            Vec::new(),
        )
    });

    // CheckResult reasons are exactly the normalized reasons from violations.
    let check_reasons: Vec<DecisionReason> = check_result
        .violations
        .iter()
        .map(|violation| {
            let reason = violation
                .reason
                .as_deref()
                .expect("every surfaced violation must carry a structured reason");
            assert_eq!(
                violation.to_string(),
                format!("{}: {}", violation.rule, violation.detail)
            );
            assert_reason_shape(reason);
            assert_eq!(reason.code, reason_code_for_violation(violation));
            assert_eq!(violation.policy_ids, reason.matched_policy_ids);
            assert_eq!(violation.explanations, reason.explanation_texts());
            reason.clone()
        })
        .collect();
    assert_eq!(
        check_result.reasons,
        normalize_reasons(check_reasons),
        "check reasons must come from violations"
    );
    for reason in &check_result.reasons {
        assert!(check_result
            .violations
            .iter()
            .any(|violation| violation.reason.as_deref() == Some(reason)));
    }
    assert_eq!(
        check_result
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::RiskThresholdExceeded),
        risk_exceeded,
        "risk reason presence must match score > max"
    );
    if let Some(expected) = &risk_reason {
        assert!(check_result.reasons.contains(expected), "{check_result:?}");
    }

    // Evaluate invariants.
    assert_eq!(evaluation.allowed, evaluation.reasons.is_empty());
    assert_reasons_normalized(&evaluation.reasons);
    assert_eq!(
        evaluation.commands.len(),
        evaluation.intent_ir.intents.len()
    );
    let commands_ok = evaluation.commands.iter().all(|command| command.allowed);
    let risk_ok = !risk_exceeded;
    assert_eq!(
        evaluation.allowed,
        evaluation.syntax_violations.is_empty() && commands_ok && risk_ok,
        "overall allowed must aggregate syntax, commands, and risk: {evaluation:?}"
    );

    for (command_index, (command, intent)) in evaluation
        .commands
        .iter()
        .zip(&evaluation.intent_ir.intents)
        .enumerate()
    {
        assert_eq!(command.program, intent.program);
        assert_eq!(command.intents, intent.intents);
        assert_eq!(command.effects, intent.effects);
        assert_eq!(command.allowed, command.reasons.is_empty());
        assert_eq!(command.allowed, command.violation.is_none());
        assert_reasons_normalized(&command.reasons);
        if let Some(violation) = &command.violation {
            let reason = violation
                .reason
                .as_deref()
                .expect("command violation must carry a reason");
            assert_eq!(reason.code, reason_code_for_violation(violation));
            assert_eq!(command.reasons.len(), 1);
            assert_eq!(&command.reasons[0], reason);
            assert_eq!(violation.policy_ids, command.policy_ids);
            assert_eq!(violation.explanations, command.explanations);
            assert_eq!(violation.policy_ids, reason.matched_policy_ids);
            assert_eq!(violation.explanations, reason.explanation_texts());
            assert_eq!(
                reason.facts.program.as_deref(),
                Some(intent.program.as_str())
            );
            assert_eq!(reason.facts.intents, intent.intents);
            assert!(evaluation.reasons.contains(reason));
            let base =
                DecisionFacts::for_command_in_program(intent, &evaluation.intent_ir, command_index);
            if reason.code == ReasonCode::ExecuteEvaluationDiagnostic {
                assert!(reason.facts.evaluation_diagnostic.is_some());
                let mut expected = base;
                expected.evaluation_diagnostic = reason.facts.evaluation_diagnostic.clone();
                assert_eq!(reason.facts, expected);
            } else {
                assert_eq!(reason.facts, base);
            }
        }
    }

    for violation in &evaluation.syntax_violations {
        let reason = violation
            .reason
            .as_deref()
            .expect("syntax violation must carry a reason");
        assert_reasons_normalized(std::slice::from_ref(reason));
        assert!(
            matches!(
                reason.code,
                ReasonCode::SyntaxForbid
                    | ReasonCode::SyntaxNoMatchingPermit
                    | ReasonCode::SyntaxEvaluationDiagnostic
            ),
            "unexpected syntax reason code: {reason:?}"
        );
        assert_eq!(reason.code, reason_code_for_violation(violation));
        assert_eq!(violation.policy_ids, reason.matched_policy_ids);
        assert_eq!(violation.explanations, reason.explanation_texts());
        assert!(reason.facts.syntax.is_some());
        assert!(evaluation.reasons.contains(reason));
    }

    // Overall reasons are the normalized union of syntax, command, and risk reasons.
    let mut collected: Vec<DecisionReason> = evaluation
        .syntax_violations
        .iter()
        .filter_map(|violation| violation.reason.as_deref().cloned())
        .collect();
    for command in &evaluation.commands {
        collected.extend(command.reasons.iter().cloned());
    }
    if let Some(reason) = &risk_reason {
        collected.push(reason.clone());
    }
    assert_eq!(
        evaluation.reasons,
        normalize_reasons(collected),
        "overall evaluation reasons must aggregate sources deterministically"
    );

    // Check violations should match evaluate's syntax + command + risk violations exactly.
    let mut expected_violations = evaluation.syntax_violations.clone();
    for command in &evaluation.commands {
        if let Some(violation) = &command.violation {
            expected_violations.push(violation.clone());
        }
    }
    if let Some(reason) = &risk_reason {
        expected_violations.push(
            ValidationViolation::new("risk_threshold", reason.summary.clone())
                .with_reason(reason.clone()),
        );
    }
    assert_eq!(
        check_result.violations, expected_violations,
        "check violations must equal syntax + command + risk violations"
    );
}

#[test]
fn property_check_and_evaluate_agree_on_generated_decisions() {
    run_property(
        "property_check_and_evaluate_agree_on_generated_decisions",
        0xab_a1_0e_01,
        300,
        |rng| {
            let script = gen_script(rng);
            let spec = gen_spec(rng);
            (script, spec)
        },
        |(script, spec)| {
            let parse_ok = parse_script(&script.script, script.dialect).is_ok();
            assert!(
                parse_ok,
                "generator produced an unparseable script: {:?}",
                script.script
            );
            assert_decision_invariants(&spec.spec, &script.script, script.dialect, script.hints);
            let engine = spec_engine(&spec.spec);
            let result = engine
                .check_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated script should parse");
            match spec.expectation {
                SpecExpectation::AllowAll => {
                    assert!(
                        result.allowed,
                        "permit-all should allow {:?}: {result:?}",
                        script.script
                    );
                    assert!(result.reasons.is_empty());
                }
                SpecExpectation::DefaultDenyNonEmpty => {
                    if result.intent_ir.intents.is_empty() {
                        assert!(
                            result.allowed,
                            "empty policy should allow command-free script {:?}",
                            script.script
                        );
                        assert!(result.reasons.is_empty());
                    } else {
                        assert!(
                            !result.allowed,
                            "empty policy should deny {:?}",
                            script.script
                        );
                        assert!(!result.reasons.is_empty());
                        assert!(result
                            .reasons
                            .iter()
                            .all(|reason| reason.code == ReasonCode::ExecuteNoMatchingPermit));
                    }
                }
                SpecExpectation::Unconstrained => {}
            }
        },
    );
}

#[test]
fn property_reason_normalization_matches_lean_laws() {
    let codes = [
        ReasonCode::SyntaxForbid,
        ReasonCode::SyntaxNoMatchingPermit,
        ReasonCode::SyntaxEvaluationDiagnostic,
        ReasonCode::ExecuteForbid,
        ReasonCode::ExecuteNoMatchingPermit,
        ReasonCode::ExecuteEvaluationDiagnostic,
        ReasonCode::RiskThresholdExceeded,
    ];
    let mut sorted_codes = codes;
    sorted_codes.sort_by_key(|code| code.rank());
    assert_eq!(codes, sorted_codes, "ReasonCode::ALL must be rank ordered");
    let mut strings: Vec<&str> = codes.iter().map(|code| code.as_str()).collect();
    strings.sort_unstable();
    strings.dedup();
    assert_eq!(
        strings.len(),
        codes.len(),
        "reason code strings must be unique"
    );
    assert_eq!(
        ReasonCode::SyntaxEvaluationDiagnostic.category(),
        ReasonCategory::CedarEvaluationDiagnostic
    );
    assert_eq!(
        ReasonCode::SyntaxForbid.category(),
        ReasonCategory::SyntaxPolicyViolation
    );
    assert_eq!(
        ReasonCode::RiskThresholdExceeded.describe(),
        "denied (risk threshold exceeded)"
    );
    for code in codes {
        assert_eq!(code.to_string(), code.as_str());
        assert_eq!(code.category().to_string(), code.category().as_str());
    }
    for category in [
        ReasonCategory::CedarForbid,
        ReasonCategory::NoMatchingPermit,
        ReasonCategory::CedarEvaluationDiagnostic,
        ReasonCategory::RiskThresholdExceeded,
        ReasonCategory::SyntaxPolicyViolation,
    ] {
        assert!(!category.as_str().is_empty());
        assert_eq!(category.to_string(), category.as_str());
    }

    run_property(
        "property_reason_normalization_matches_lean_laws",
        0xab_a1_0e_02,
        300,
        |rng| {
            let count = 1 + rng.below(12);
            let mut reasons = Vec::with_capacity(count + 4);
            for _ in 0..count {
                let code = *rng.pick(&codes);
                let program = match rng.below(5) {
                    0 => None,
                    1 => Some("https://alice:secret@example.com/private?token=abc".to_string()),
                    2 => Some("<script>".to_string()),
                    _ => Some((*rng.pick(PROGRAM_NAMES)).to_string()),
                };
                let mut facts = DecisionFacts {
                    program,
                    ..DecisionFacts::default()
                };
                if code == ReasonCode::RiskThresholdExceeded {
                    facts.risk_score = rng.chance(1, 2).then(|| rng.below(100) as u8);
                    facts.risk_threshold = rng.chance(1, 2).then(|| rng.below(100) as u8);
                }
                if code == ReasonCode::ExecuteEvaluationDiagnostic {
                    facts.evaluation_diagnostic =
                        Some("missing attribute secret=token".to_string());
                }
                let ids = (0..rng.below(4))
                    .map(|_| format!("policy-{}", rng.below(5)))
                    .collect();
                let annotations = (0..rng.below(4))
                    .map(|_| AuthorAnnotations {
                        reason: rng.chance(1, 2).then(|| "reason text".to_string()),
                        explanation: rng.chance(1, 2).then(|| "explanation".to_string()),
                        advice: rng.chance(1, 2).then(|| "advice".to_string()),
                    })
                    .collect();
                reasons.push(DecisionReason::new(code, facts, ids, annotations));
            }
            // Deliberately include exact duplicates and equal-rank reasons with
            // different facts so deduplication and stable ordering are both
            // independently exercised.
            let duplicate = reasons
                .first()
                .expect("at least one generated reason")
                .clone();
            reasons.push(duplicate.clone());
            reasons.push(duplicate);
            let shared_code = *rng.pick(&codes);
            let first_fact = format!("same-rank-a-{}", rng.below(3));
            let second_fact = format!("same-rank-b-{}", rng.below(3));
            reasons.push(DecisionReason::new(
                shared_code,
                DecisionFacts {
                    program: Some(first_fact.clone()),
                    ..DecisionFacts::default()
                },
                vec!["duplicate-id".to_string(), "duplicate-id".to_string()],
                Vec::new(),
            ));
            reasons.push(DecisionReason::new(
                shared_code,
                DecisionFacts {
                    program: Some(first_fact),
                    ..DecisionFacts::default()
                },
                vec!["duplicate-id".to_string()],
                Vec::new(),
            ));
            reasons.push(DecisionReason::new(
                shared_code,
                DecisionFacts {
                    program: Some(second_fact),
                    ..DecisionFacts::default()
                },
                Vec::new(),
                Vec::new(),
            ));
            reasons
        },
        |reasons| {
            for reason in reasons {
                assert_reason_shape(reason);
            }
            let mut distinct = Vec::new();
            for reason in reasons {
                if !distinct.contains(reason) {
                    distinct.push(reason.clone());
                }
            }
            let normalized = normalize_reasons(reasons.clone());
            assert_reasons_normalized(&normalized);
            assert_eq!(
                normalized.len(),
                distinct.len(),
                "normalization must deduplicate exact reasons"
            );
            for reason in &normalized {
                assert_eq!(
                    normalized.iter().filter(|other| *other == reason).count(),
                    1,
                    "normalized reasons must be unique: {reason:?}"
                );
            }
            assert!(distinct.iter().all(|reason| normalized.contains(reason)));
            assert!(normalized.iter().all(|reason| reasons.contains(reason)));
            assert!(reasons.iter().all(|reason| normalized.contains(reason)));
            assert_eq!(normalize_reasons(normalized.clone()), normalized);
            assert_eq!(normalize_reasons(Vec::new()), Vec::new());
            for reason in reasons {
                assert_eq!(
                    reason.facts.has_unknown(),
                    !reason.facts.unknown_evidence.is_empty()
                );
                let text = reason.explanation_texts();
                for annotation in &reason.annotations {
                    for expected in annotation.texts() {
                        assert!(text.contains(&expected));
                    }
                }
                if reason.code != ReasonCode::RiskThresholdExceeded
                    && !reason.summary.contains("diagnostic")
                {
                    if let Some(program) = &reason.facts.program {
                        if program.starts_with("https://") {
                            for secret in ["alice", "secret", "token=abc"] {
                                assert!(
                                    !reason.summary.contains(secret),
                                    "summary leaked {secret}: {}",
                                    reason.summary
                                );
                            }
                        }
                    }
                }
            }
        },
    );

    let missing = DecisionReason::new(
        ReasonCode::RiskThresholdExceeded,
        DecisionFacts::default(),
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(missing.summary, "risk score ? exceeds maximum allowed ?");
    let script_reason = DecisionReason::new(
        ReasonCode::ExecuteForbid,
        DecisionFacts::default(),
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(script_reason.summary, "`<script>` denied by Cedar forbid");
}

#[test]
fn property_forbid_and_annotations_preserve_generated_reason_core() {
    let conditions = [
        "context.program == \"rm\"",
        "context.effective_program == \"curl\"",
        "context.tags.contains(\"network\")",
        "context.has_unknown",
        "context.has_file_delete",
        "context.affected_paths.contains(\"/etc/passwd\")",
        "context.remote_hosts.contains(\"prod\")",
        "context.intents.contains(\"read_files\")",
        "false",
    ];
    run_property(
        "property_forbid_and_annotations_preserve_generated_reason_core",
        0xab_a1_0e_03,
        250,
        |rng| {
            let script = gen_script(rng);
            let condition = *rng.pick(&conditions);
            (
                script,
                condition.to_string(),
                rng.pick(&["Deleting files is blocked", "Network access is denied"])
                    .to_string(),
                rng.pick(&["Use an approved archive step", "Ask the operator"])
                    .to_string(),
                rng.pick(&["See runbook", "Retry after approval"])
                    .to_string(),
            )
        },
        |(script, condition, reason, explanation, advice)| {
            let permit_bare = annotated_rule("permit", "execute", None, None, None, None, None);
            let forbid_bare =
                annotated_rule("forbid", "execute", None, None, None, None, Some(condition));
            let bare = format!("{permit_bare}{forbid_bare}");

            let permit_annotated_no_id = annotated_rule(
                "permit",
                "execute",
                None,
                Some("Baseline permit"),
                None,
                None,
                None,
            );
            let forbid_annotated_no_id = annotated_rule(
                "forbid",
                "execute",
                None,
                Some(reason),
                Some(explanation),
                Some(advice),
                Some(condition),
            );
            let annotated_no_id = format!("{permit_annotated_no_id}{forbid_annotated_no_id}");

            let permit_annotated_id = annotated_rule(
                "permit",
                "execute",
                Some("allow-policy"),
                Some("Baseline permit"),
                None,
                None,
                None,
            );
            let forbid_annotated_id = annotated_rule(
                "forbid",
                "execute",
                Some("deny-policy"),
                Some(reason),
                Some(explanation),
                Some(advice),
                Some(condition),
            );
            let annotated_id = format!("{permit_annotated_id}{forbid_annotated_id}");

            let bare_engine = Abalone::from_cedar_policy(&bare).unwrap();
            let no_id_engine = Abalone::from_cedar_policy(&annotated_no_id).unwrap();
            let id_engine = Abalone::from_cedar_policy(&annotated_id).unwrap();

            let bare_result = bare_engine
                .evaluate_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated script should parse");
            let no_id_result = no_id_engine
                .evaluate_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated script should parse");
            let id_result = id_engine
                .evaluate_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated script should parse");
            assert_eq!(bare_result.allowed, no_id_result.allowed);
            assert_eq!(bare_result.allowed, id_result.allowed);

            let core = |reason: &DecisionReason| {
                (reason.code, reason.facts.clone(), reason.summary.clone())
            };
            let bare_reasons = &bare_result.reasons;
            let no_id_reasons = &no_id_result.reasons;
            let id_reasons = &id_result.reasons;
            if bare_result.allowed {
                assert!(bare_reasons.is_empty());
                assert!(no_id_reasons.is_empty());
                assert!(id_reasons.is_empty());
                if !bare_result.intent_ir.intents.is_empty() {
                    assert_eq!(bare_result.policy_ids.len(), 1);
                    assert_eq!(
                        no_id_result.policy_ids, bare_result.policy_ids,
                        "non-id annotations must not alter matched permit IDs"
                    );
                    assert!(no_id_result
                        .explanations
                        .contains(&"Baseline permit".to_string()));
                    assert!(id_result.policy_ids.contains(&"allow-policy".to_string()));
                    assert!(id_result
                        .explanations
                        .contains(&"Baseline permit".to_string()));
                } else {
                    assert!(bare_result.policy_ids.is_empty());
                    assert!(no_id_result.policy_ids.is_empty());
                    assert!(id_result.policy_ids.is_empty());
                }
            } else {
                assert_eq!(bare_reasons.len(), no_id_reasons.len());
                assert_eq!(bare_reasons.len(), id_reasons.len());
                for ((bare_reason, no_id_reason), id_reason) in
                    bare_reasons.iter().zip(no_id_reasons).zip(id_reasons)
                {
                    assert_eq!(core(bare_reason), core(no_id_reason));
                    assert_eq!(core(bare_reason), core(id_reason));
                    assert_eq!(
                        bare_reason.matched_policy_ids, no_id_reason.matched_policy_ids,
                        "non-id annotations must not alter matched policy IDs"
                    );
                    assert!(bare_reason.annotations.is_empty());
                    assert!(!no_id_reason.annotations.is_empty());
                    assert_eq!(
                        no_id_reason.explanation_texts(),
                        vec![reason.clone(), explanation.clone(), advice.clone()]
                    );
                    assert_eq!(
                        id_reason.matched_policy_ids,
                        vec!["deny-policy".to_string()]
                    );
                    assert_eq!(no_id_reason.matched_policy_ids.len(), 1);
                    assert_eq!(
                        no_id_reason.matched_policy_ids,
                        bare_reason.matched_policy_ids
                    );
                    assert_eq!(bare_reason.code, ReasonCode::ExecuteForbid);
                    assert_eq!(no_id_reason.code, ReasonCode::ExecuteForbid);
                    assert_eq!(id_reason.code, ReasonCode::ExecuteForbid);
                }
            }

            assert_decision_invariants(
                &ValidationSpec::from_policy(bare),
                &script.script,
                script.dialect,
                script.hints,
            );
            assert_decision_invariants(
                &ValidationSpec::from_policy(annotated_id),
                &script.script,
                script.dialect,
                script.hints,
            );
        },
    );
}

#[derive(Debug, Clone, Copy)]
struct SyntaxFragment {
    dialect: ShellDialect,
    script: &'static str,
    expected: &'static [&'static str],
}

const SYNTAX_FRAGMENTS: &[SyntaxFragment] = &[
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "ls -la",
        expected: &[],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "ls | cat",
        expected: &["has_pipe"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "ls |& cat",
        expected: &["has_pipe"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "true && false",
        expected: &["has_and_or"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "true || false",
        expected: &["has_and_or"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "if true; then echo hi; fi",
        expected: &["has_if"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "if true; then echo hi; else echo bye; fi",
        expected: &["has_if"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "for x in a b; do echo \"$x\"; done",
        expected: &["has_loop", "has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "for x in $ITEMS; do :; done",
        expected: &["has_loop", "has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "while false; do :; done",
        expected: &["has_loop"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "until true; do :; done",
        expected: &["has_loop"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "for (( i=0; i<3; i++ )); do echo hi; done",
        expected: &["has_loop", "has_arithmetic"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Zsh,
        script: "repeat 3 do echo hi; done",
        expected: &["has_loop"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Zsh,
        script: "repeat $COUNT do echo hi; done",
        expected: &["has_loop", "has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "select pick in a b; do echo \"$pick\"; done",
        expected: &["has_loop", "has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "case $V in a) echo hi;; esac",
        expected: &["has_case", "has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "f() { echo hi; }",
        expected: &["has_function", "has_brace_group"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "function f { echo hi; }",
        expected: &["has_function", "has_brace_group"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "((x += 1))",
        expected: &["has_arithmetic"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "((1 + 2))",
        expected: &["has_arithmetic"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "[[ -f x ]]",
        expected: &["has_extended_test"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "cat <(echo ps)",
        expected: &["has_process_sub", "has_command_sub"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "cat <<EOF\nhi\nEOF",
        expected: &["has_heredoc", "has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "cat <<< hi",
        expected: &["has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "cat > out",
        expected: &["has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "cat > out 2>&1",
        expected: &["has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "( echo sub )",
        expected: &["has_subshell"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "{ echo brace; }",
        expected: &["has_brace_group"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "( cat ) <<EOF\nhi\nEOF",
        expected: &["has_subshell", "has_heredoc", "has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "{ cat; } <<EOF\nhi\nEOF",
        expected: &["has_brace_group", "has_heredoc", "has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo bg &",
        expected: &["has_background"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "! echo neg",
        expected: &["has_negation"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo $V",
        expected: &["has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo ${V:-$(echo default)}",
        expected: &["has_variable", "has_command_sub"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo ${V:-$W}",
        expected: &["has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo ${V:=x}",
        expected: &["has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo ${V:?x}",
        expected: &["has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo ${V:+x}",
        expected: &["has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo $(echo hi)",
        expected: &["has_command_sub"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo $((1 + 2))",
        expected: &["has_arithmetic"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo $((x + 1))",
        expected: &["has_arithmetic"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "trap 'echo hi' EXIT",
        expected: &[],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "trap 'echo hi > out' EXIT",
        expected: &["has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "trap \"$CMD\" EXIT",
        expected: &["has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "coproc echo hi",
        expected: &["has_background"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "coproc worker { echo hi; }",
        expected: &["has_background", "has_brace_group"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "cat <<EOF\n$V\nEOF",
        expected: &["has_heredoc", "has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "for x; do echo hi; done",
        expected: &["has_loop"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "(( $x += 1 ))",
        expected: &["has_arithmetic", "has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo $(( $x + 1 ))",
        expected: &["has_arithmetic", "has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "FOO=bar trap 'echo cleanup' EXIT >log",
        expected: &["has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "FOO=$BAR trap 'echo cleanup' EXIT >log",
        expected: &["has_redirect", "has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "trap 'echo cleanup' EXIT 2>/dev/null",
        expected: &["has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "2>/dev/null trap 'echo cleanup' EXIT",
        expected: &["has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "trap 'echo cleanup' EXIT <<EOF\nhi\nEOF",
        expected: &["has_heredoc", "has_redirect"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "trap - EXIT",
        expected: &[],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "trap '' INT",
        expected: &[],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "trap -p EXIT",
        expected: &[],
    },
];

const COMBINABLE_SYNTAX_FRAGMENTS: &[SyntaxFragment] = &[
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "ls -la",
        expected: &[],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "ls | cat",
        expected: &["has_pipe"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "true && false",
        expected: &["has_and_or"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo $V",
        expected: &["has_variable"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "echo $(id)",
        expected: &["has_command_sub"],
    },
    SyntaxFragment {
        dialect: ShellDialect::Bash,
        script: "cat > out",
        expected: &["has_redirect"],
    },
];

#[test]
fn property_syntax_policy_reasons_match_shell_features() {
    let deny_all_syntax = "forbid(principal, action == Abalone::Action::\"syntax\", resource);\npermit(principal, action == Abalone::Action::\"execute\", resource);\n";
    let deny_all_engine = Abalone::from_cedar_policy(deny_all_syntax).unwrap();
    let require_permit_policy = ValidationSpec::from_policy(
        "permit(principal, action == Abalone::Action::\"execute\", resource);\n",
    )
    .with_require_syntax_permit(true);
    let require_engine = spec_engine(&require_permit_policy);
    let syntax_permit_policy = ValidationSpec::from_policy(
        "permit(principal, action == Abalone::Action::\"syntax\", resource);\npermit(principal, action == Abalone::Action::\"execute\", resource);\n",
    )
    .with_require_syntax_permit(true);
    let syntax_permit_engine = spec_engine(&syntax_permit_policy);

    let feature_engines: Vec<(&str, Abalone)> = SYNTAX_FEATURES
        .iter()
        .map(|feature| {
            let policy = format!(
                "{}{}",
                annotated_rule(
                    "permit",
                    "syntax",
                    Some("allow-syntax"),
                    None,
                    None,
                    None,
                    None
                ),
                annotated_rule(
                    "permit",
                    "execute",
                    Some("allow-exec"),
                    None,
                    None,
                    None,
                    None
                )
            ) + &annotated_rule(
                "forbid",
                "syntax",
                Some(&format!("deny-{feature}")),
                Some("Syntax feature is blocked"),
                None,
                None,
                Some(&format!("context.{feature}")),
            );
            (*feature, Abalone::from_cedar_policy(policy).unwrap())
        })
        .collect();

    for (fragment_index, fragment) in SYNTAX_FRAGMENTS.iter().enumerate() {
        let parsed = parse_script(fragment.script, fragment.dialect).unwrap_or_else(|error| {
            panic!("syntax fragment {fragment:?} failed to parse: {error}")
        });
        assert!(
            !parsed.statements.is_empty(),
            "syntax fragment must have statements: {fragment:?}"
        );
        let expected: Vec<&str> = SYNTAX_FEATURES
            .iter()
            .copied()
            .filter(|feature| fragment.expected.contains(feature))
            .collect();
        let result = deny_all_engine
            .check(fragment.script, fragment.dialect)
            .expect("fragment should parse");
        assert!(!result.allowed, "deny-all syntax should deny {fragment:?}");
        let reason = result
            .reasons
            .iter()
            .find(|reason| reason.code == ReasonCode::SyntaxForbid)
            .unwrap_or_else(|| panic!("missing syntax reason for {fragment:?}: {result:?}"));
        let syntax = reason
            .facts
            .syntax
            .as_ref()
            .unwrap_or_else(|| panic!("missing syntax facts for {fragment:?}"));
        assert_eq!(syntax.dialect, fragment.dialect);
        assert_eq!(
            syntax.active_features(),
            expected,
            "syntax fragment #{fragment_index} {fragment:?} active features"
        );
        assert_eq!(
            result
                .violations
                .iter()
                .filter(|violation| violation.rule == "cedar_syntax_deny")
                .count(),
            1
        );

        let missing = require_engine
            .check(fragment.script, fragment.dialect)
            .unwrap();
        assert!(
            !missing.allowed,
            "missing syntax permit should deny {fragment:?}"
        );
        assert!(missing
            .reasons
            .iter()
            .all(|reason| reason.code == ReasonCode::SyntaxNoMatchingPermit));
        let missing_reason = &missing.reasons[0];
        assert_eq!(
            missing_reason
                .facts
                .syntax
                .as_ref()
                .unwrap()
                .active_features(),
            expected
        );

        let allowed = syntax_permit_engine
            .check(fragment.script, fragment.dialect)
            .unwrap();
        assert!(
            allowed.allowed,
            "syntax permit should allow {fragment:?}: {allowed:?}"
        );

        for (feature, engine) in &feature_engines {
            let result = engine.check(fragment.script, fragment.dialect).unwrap();
            let is_active = fragment.expected.contains(feature);
            assert_eq!(
                result.allowed, !is_active,
                "feature {feature} mismatch on fragment {fragment:?}: {result:?}"
            );
            if is_active {
                let reason = result
                    .reasons
                    .iter()
                    .find(|reason| reason.code == ReasonCode::SyntaxForbid)
                    .unwrap_or_else(|| panic!("missing deny for {feature} on {fragment:?}"));
                assert_eq!(reason.matched_policy_ids, vec![format!("deny-{feature}")]);
                assert_eq!(
                    reason.facts.syntax.as_ref().unwrap().active_features(),
                    expected
                );
                assert_eq!(
                    reason.annotations,
                    vec![AuthorAnnotations {
                        reason: Some("Syntax feature is blocked".to_string()),
                        explanation: None,
                        advice: None,
                    }]
                );
            } else {
                assert!(result.reasons.is_empty());
            }
        }
        assert_decision_invariants(
            &ValidationSpec::from_policy(deny_all_syntax),
            fragment.script,
            fragment.dialect,
            IntentHints::default(),
        );
        assert_decision_invariants(
            &require_permit_policy,
            fragment.script,
            fragment.dialect,
            IntentHints::default(),
        );
    }

    // Generated combinations of simple shell constructs must agree with the
    // union of their known syntax features.
    run_property(
        "property_syntax_policy_reasons_match_shell_features",
        0xab_a1_0e_04,
        120,
        |rng| {
            let count = 1 + rng.below(3);
            let mut parts = Vec::new();
            let mut expected: Vec<&'static str> = Vec::new();
            for _ in 0..count {
                let fragment = rng.pick(COMBINABLE_SYNTAX_FRAGMENTS);
                parts.push(fragment.script);
                for feature in fragment.expected {
                    if !expected.contains(feature) {
                        expected.push(*feature);
                    }
                }
            }
            let separator = *rng.pick(&["; ", " && ", " || ", " | "]);
            if parts.len() > 1 {
                if separator == " | " && !expected.contains(&"has_pipe") {
                    expected.push("has_pipe");
                }
                if matches!(separator, " && " | " || ") && !expected.contains(&"has_and_or") {
                    expected.push("has_and_or");
                }
            }
            let mut script = parts.join(separator);
            if rng.chance(1, 4) {
                script = format!("( {script} )");
                expected.push("has_subshell");
            }
            if rng.chance(1, 4) {
                script = format!("{{ {script}; }}");
                expected.push("has_brace_group");
            }
            let canonical: Vec<&str> = SYNTAX_FEATURES
                .iter()
                .copied()
                .filter(|feature| expected.contains(feature))
                .collect();
            (script, canonical)
        },
        |(script, expected)| {
            let result = deny_all_engine
                .check(script, ShellDialect::Bash)
                .unwrap_or_else(|error| {
                    panic!("combined script failed parse: {script:?}: {error}")
                });
            assert!(!result.allowed, "{script:?}");
            let reason = result
                .reasons
                .iter()
                .find(|reason| reason.code == ReasonCode::SyntaxForbid)
                .unwrap_or_else(|| panic!("missing syntax reason: {script:?}: {result:?}"));
            let actual = reason.facts.syntax.as_ref().unwrap().active_features();
            assert_eq!(
                &actual, expected,
                "combined syntax features mismatch for {script:?}"
            );
            assert_decision_invariants(
                &ValidationSpec::from_policy(deny_all_syntax),
                script,
                ShellDialect::Bash,
                IntentHints::default(),
            );
        },
    );
}

#[derive(Debug, Clone, Copy)]
enum BoolField {
    HasNetwork,
    HasDns,
    HasNetworkSend,
    HasNetworkReceive,
    HasNetworkListen,
    HasPortBind,
    HasFileWrite,
    HasFileDelete,
    HasUnknown,
    HasPipe,
    HasConditional,
    HasRedirect,
    HasWriteRedirect,
    HasVariable,
    HasCommandSub,
    InSubshell,
    InBackground,
}

impl BoolField {
    const ALL: [BoolField; 17] = [
        BoolField::HasNetwork,
        BoolField::HasDns,
        BoolField::HasNetworkSend,
        BoolField::HasNetworkReceive,
        BoolField::HasNetworkListen,
        BoolField::HasPortBind,
        BoolField::HasFileWrite,
        BoolField::HasFileDelete,
        BoolField::HasUnknown,
        BoolField::HasPipe,
        BoolField::HasConditional,
        BoolField::HasRedirect,
        BoolField::HasWriteRedirect,
        BoolField::HasVariable,
        BoolField::HasCommandSub,
        BoolField::InSubshell,
        BoolField::InBackground,
    ];

    fn name(self) -> &'static str {
        match self {
            BoolField::HasNetwork => "has_network",
            BoolField::HasDns => "has_dns",
            BoolField::HasNetworkSend => "has_network_send",
            BoolField::HasNetworkReceive => "has_network_receive",
            BoolField::HasNetworkListen => "has_network_listen",
            BoolField::HasPortBind => "has_port_bind",
            BoolField::HasFileWrite => "has_file_write",
            BoolField::HasFileDelete => "has_file_delete",
            BoolField::HasUnknown => "has_unknown",
            BoolField::HasPipe => "has_pipe",
            BoolField::HasConditional => "has_conditional",
            BoolField::HasRedirect => "has_redirect",
            BoolField::HasWriteRedirect => "has_write_redirect",
            BoolField::HasVariable => "has_variable",
            BoolField::HasCommandSub => "has_command_sub",
            BoolField::InSubshell => "in_subshell",
            BoolField::InBackground => "in_background",
        }
    }

    fn eval(self, intent: &CommandIntent, program: &IntentProgram) -> bool {
        match self {
            BoolField::HasNetwork => intent.has_network_effect(),
            BoolField::HasDns => intent.has_dns_resolve(),
            BoolField::HasNetworkSend => intent.has_network_send(),
            BoolField::HasNetworkReceive => intent.has_network_receive(),
            BoolField::HasNetworkListen => intent.has_network_listen(),
            BoolField::HasPortBind => intent.has_port_bind(),
            BoolField::HasFileWrite => intent.has_file_write(),
            BoolField::HasFileDelete => intent.has_file_delete(),
            BoolField::HasUnknown => intent.has_unknown(),
            BoolField::HasPipe => intent.in_pipeline || program.has_pipes,
            BoolField::HasConditional => intent.in_conditional || program.has_conditionals,
            BoolField::HasRedirect => !intent.redirects.is_empty(),
            BoolField::HasWriteRedirect => {
                intent.redirects.iter().any(|redirect| redirect.is_write)
            }
            BoolField::HasVariable => intent.has_variable || !intent.variables_used.is_empty(),
            BoolField::HasCommandSub => intent.has_command_sub,
            BoolField::InSubshell => intent.in_subshell,
            BoolField::InBackground => intent.in_background,
        }
    }
}

#[derive(Debug, Clone)]
enum Predicate {
    ProgramEq(String),
    EffectiveProgramEq(String),
    DelegatedProgramEq(String),
    PrimaryIntentEq(String),
    IntentContains(String),
    TagContains(String),
    VerbContains(String),
    FamilyEq(String),
    FlavorEq(String),
    EnvFlavorEq(String),
    EffectContains(String),
    PathContains(String),
    PortContains(u16),
    NetworkTargetContains(String),
    NetworkOperationContains(String),
    DomainContains(String),
    IpContains(String),
    RawOperandContains(String),
    FlagContains(String),
    ArgContains(String),
    ArgCountEq(usize),
    VariableContains(String),
    EnvKeyContains(String),
    RedirectTargetContains(String),
    RiskScoreGte(u8),
    RiskScoreEq(u8),
    BoolIs(BoolField, bool),
    And(Box<Predicate>, Box<Predicate>),
    Or(Box<Predicate>, Box<Predicate>),
}

fn choose_value(rng: &mut Rng, actual: &[String], fake: &str) -> String {
    if !actual.is_empty() && rng.chance(1, 2) {
        rng.pick(actual).clone()
    } else {
        fake.to_string()
    }
}

fn choose_str(rng: &mut Rng, actual: &str, fake: &str) -> String {
    if rng.chance(1, 2) {
        actual.to_string()
    } else {
        fake.to_string()
    }
}

fn gen_predicate(rng: &mut Rng, program: &IntentProgram, risk: &RiskScore) -> Predicate {
    let intent = rng.pick(&program.intents);
    let tags: Vec<String> = intent.tag_names().into_iter().map(str::to_string).collect();
    let intents: Vec<String> = intent
        .intent_names()
        .into_iter()
        .map(str::to_string)
        .collect();
    let verbs: Vec<String> = intent
        .verbs()
        .into_iter()
        .map(|v| v.as_str().to_string())
        .collect();
    let effects: Vec<String> = intent
        .effect_categories()
        .into_iter()
        .map(str::to_string)
        .collect();
    let paths = intent.affected_paths();
    let ports = intent.affected_ports();
    let targets = intent.network_targets();
    let operations: Vec<String> = intent
        .network_operations()
        .into_iter()
        .map(|op| op.as_str().to_string())
        .collect();
    let domains = intent.network_domains();
    let ips = intent.network_ip_addresses();
    let raw_operands = intent.network_raw_operands();
    let flags = intent.flags.clone();
    let args = intent.positional_args.clone();
    let variables = intent.variables_used.clone();
    let env_keys = intent.env_keys.clone();
    let redirect_targets: Vec<String> = intent
        .redirects
        .iter()
        .map(|redirect| redirect.target.clone())
        .collect();
    let delegated = intent.delegated_program.clone().unwrap_or_default();
    let simple = match rng.below(30) {
        0 => Predicate::ProgramEq(choose_str(rng, &intent.program, "not-the-program")),
        1 => Predicate::EffectiveProgramEq(choose_str(
            rng,
            intent.effective_program(),
            "not-the-program",
        )),
        2 => Predicate::DelegatedProgramEq(choose_str(rng, &delegated, "not-delegated")),
        3 => Predicate::PrimaryIntentEq(choose_str(
            rng,
            intent.primary_intent_name(),
            "unknown_intent",
        )),
        4 => Predicate::IntentContains(choose_value(rng, &intents, "not_an_intent")),
        5 => Predicate::TagContains(choose_value(rng, &tags, "not_a_tag")),
        6 => Predicate::VerbContains(choose_value(rng, &verbs, "not_a_verb")),
        7 => Predicate::FamilyEq(choose_str(rng, intent.family.as_str(), "not-a-family")),
        8 => Predicate::FlavorEq(choose_str(rng, intent.flavor.as_str(), "not-a-flavor")),
        9 => Predicate::EnvFlavorEq(choose_str(
            rng,
            program.hints.flavor.as_str(),
            "not-a-flavor",
        )),
        10 => Predicate::EffectContains(choose_value(rng, &effects, "__missing_effect__")),
        11 => Predicate::PathContains(choose_value(rng, &paths, "/nonexistent/property/path")),
        12 => {
            let value = if !ports.is_empty() && rng.chance(1, 2) {
                *rng.pick(&ports)
            } else {
                *rng.pick(&[0u16, 22, 443, 8080])
            };
            Predicate::PortContains(value)
        }
        13 => Predicate::NetworkTargetContains(choose_value(
            rng,
            &targets,
            "https://unmatched.invalid/",
        )),
        14 => Predicate::NetworkOperationContains(choose_value(rng, &operations, "__missing_op__")),
        15 => Predicate::DomainContains(choose_value(rng, &domains, "unmatched.invalid")),
        16 => Predicate::IpContains(choose_value(rng, &ips, "203.0.113.254")),
        17 => Predicate::RawOperandContains(choose_value(rng, &raw_operands, "__missing_raw__")),
        18 => Predicate::FlagContains(choose_value(rng, &flags, "--missing-flag")),
        19 => Predicate::ArgContains(choose_value(rng, &args, "/nonexistent/argument")),
        20 => {
            let value = if rng.chance(1, 2) {
                args.len()
            } else {
                rng.below(6)
            };
            Predicate::ArgCountEq(value)
        }
        21 => Predicate::VariableContains(choose_value(rng, &variables, "MISSING_VAR")),
        22 => Predicate::EnvKeyContains(choose_value(rng, &env_keys, "MISSING_ENV")),
        23 => Predicate::RedirectTargetContains(choose_value(
            rng,
            &redirect_targets,
            "/nonexistent/redirect",
        )),
        24 => {
            let threshold = if rng.chance(1, 2) {
                risk.score()
            } else {
                rng.below(100) as u8
            };
            Predicate::RiskScoreGte(threshold)
        }
        25 => Predicate::RiskScoreEq(risk.score()),
        26..=29 => {
            let field = *rng.pick(&BoolField::ALL);
            let expected = rng.chance(1, 2);
            Predicate::BoolIs(field, expected)
        }
        _ => unreachable!(),
    };

    if rng.chance(1, 4) {
        let left = simple;
        let right = gen_simple_predicate(rng, intent, risk);
        if rng.chance(1, 2) {
            Predicate::And(Box::new(left), Box::new(right))
        } else {
            Predicate::Or(Box::new(left), Box::new(right))
        }
    } else {
        simple
    }
}

fn gen_simple_predicate(rng: &mut Rng, intent: &CommandIntent, risk: &RiskScore) -> Predicate {
    // Reuse gen_predicate's single-intent generation with a temporary program
    // wrapper is not possible because IntentProgram is not Clone-cheap; instead
    // pick one simple field directly.
    match rng.below(12) {
        0 => Predicate::ProgramEq(choose_str(rng, &intent.program, "not-the-program")),
        1 => Predicate::EffectiveProgramEq(choose_str(
            rng,
            intent.effective_program(),
            "not-the-program",
        )),
        2 => Predicate::DelegatedProgramEq(choose_str(
            rng,
            intent.delegated_program.as_deref().unwrap_or_default(),
            "not-delegated",
        )),
        3 => Predicate::IntentContains(choose_value(
            rng,
            &intent
                .intent_names()
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>(),
            "not_an_intent",
        )),
        4 => Predicate::TagContains(choose_value(
            rng,
            &intent
                .tag_names()
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>(),
            "not_a_tag",
        )),
        5 => Predicate::EffectContains(choose_value(
            rng,
            &intent
                .effect_categories()
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>(),
            "__missing_effect__",
        )),
        6 => Predicate::PathContains(choose_value(
            rng,
            &intent.affected_paths(),
            "/nonexistent/property/path",
        )),
        7 => Predicate::RiskScoreGte(if rng.chance(1, 2) {
            risk.score()
        } else {
            rng.below(100) as u8
        }),
        8 => Predicate::BoolIs(*rng.pick(&BoolField::ALL), rng.chance(1, 2)),
        9 => Predicate::ArgCountEq(if rng.chance(1, 2) {
            intent.positional_args.len()
        } else {
            rng.below(6)
        }),
        10 => Predicate::DomainContains(choose_value(
            rng,
            &intent.network_domains(),
            "unmatched.invalid",
        )),
        _ => Predicate::PortContains(if !intent.affected_ports().is_empty() && rng.chance(1, 2) {
            *rng.pick(&intent.affected_ports())
        } else {
            *rng.pick(&[0u16, 22, 443, 8080])
        }),
    }
}

impl Predicate {
    fn cedar(&self) -> String {
        match self {
            Predicate::ProgramEq(value) => {
                format!("context.program == {}", cedar_str(value))
            }
            Predicate::EffectiveProgramEq(value) => {
                format!("context.effective_program == {}", cedar_str(value))
            }
            Predicate::DelegatedProgramEq(value) => {
                format!("context.delegated_program == {}", cedar_str(value))
            }
            Predicate::PrimaryIntentEq(value) => {
                format!("context.intent == {}", cedar_str(value))
            }
            Predicate::IntentContains(value) => {
                format!("context.intents.contains({})", cedar_str(value))
            }
            Predicate::TagContains(value) => {
                format!("context.tags.contains({})", cedar_str(value))
            }
            Predicate::VerbContains(value) => {
                format!("context.verbs.contains({})", cedar_str(value))
            }
            Predicate::FamilyEq(value) => format!("context.family == {}", cedar_str(value)),
            Predicate::FlavorEq(value) => format!("context.flavor == {}", cedar_str(value)),
            Predicate::EnvFlavorEq(value) => {
                format!("context.environment_flavor == {}", cedar_str(value))
            }
            Predicate::EffectContains(value) => {
                format!("context.effects.contains({})", cedar_str(value))
            }
            Predicate::PathContains(value) => {
                format!("context.affected_paths.contains({})", cedar_str(value))
            }
            Predicate::PortContains(value) => {
                format!("context.affected_ports.contains({value})")
            }
            Predicate::NetworkTargetContains(value) => {
                format!("context.network_targets.contains({})", cedar_str(value))
            }
            Predicate::NetworkOperationContains(value) => {
                format!("context.network_operations.contains({})", cedar_str(value))
            }
            Predicate::DomainContains(value) => {
                format!("context.domains.contains({})", cedar_str(value))
            }
            Predicate::IpContains(value) => {
                format!("context.ip_addresses.contains({})", cedar_str(value))
            }
            Predicate::RawOperandContains(value) => {
                format!(
                    "context.network_raw_operands.contains({})",
                    cedar_str(value)
                )
            }
            Predicate::FlagContains(value) => {
                format!("context.flags.contains({})", cedar_str(value))
            }
            Predicate::ArgContains(value) => {
                format!("context.args.contains({})", cedar_str(value))
            }
            Predicate::ArgCountEq(value) => format!("context.arg_count == {value}"),
            Predicate::VariableContains(value) => {
                format!("context.variables.contains({})", cedar_str(value))
            }
            Predicate::EnvKeyContains(value) => {
                format!("context.env_keys.contains({})", cedar_str(value))
            }
            Predicate::RedirectTargetContains(value) => {
                format!("context.redirect_targets.contains({})", cedar_str(value))
            }
            Predicate::RiskScoreGte(value) => format!("context.risk_score >= {value}"),
            Predicate::RiskScoreEq(value) => format!("context.risk_score == {value}"),
            Predicate::BoolIs(field, expected) => {
                if *expected {
                    format!("context.{}", field.name())
                } else {
                    format!("!context.{}", field.name())
                }
            }
            Predicate::And(left, right) => format!("({}) && ({})", left.cedar(), right.cedar()),
            Predicate::Or(left, right) => format!("({}) || ({})", left.cedar(), right.cedar()),
        }
    }

    fn eval(&self, intent: &CommandIntent, program: &IntentProgram, risk: &RiskScore) -> bool {
        match self {
            Predicate::ProgramEq(value) => &intent.program == value,
            Predicate::EffectiveProgramEq(value) => intent.effective_program() == value,
            Predicate::DelegatedProgramEq(value) => {
                intent.delegated_program.as_deref().unwrap_or_default() == value
            }
            Predicate::PrimaryIntentEq(value) => intent.primary_intent_name() == value,
            Predicate::IntentContains(value) => intent.intent_names().contains(&value.as_str()),
            Predicate::TagContains(value) => intent.tag_names().contains(&value.as_str()),
            Predicate::VerbContains(value) => {
                intent.verbs().iter().any(|verb| verb.as_str() == value)
            }
            Predicate::FamilyEq(value) => intent.family.as_str() == value,
            Predicate::FlavorEq(value) => intent.flavor.as_str() == value,
            Predicate::EnvFlavorEq(value) => program.hints.flavor.as_str() == value,
            Predicate::EffectContains(value) => intent
                .effect_categories()
                .iter()
                .any(|effect| *effect == value),
            Predicate::PathContains(value) => intent.affected_paths().contains(value),
            Predicate::PortContains(value) => intent.affected_ports().contains(value),
            Predicate::NetworkTargetContains(value) => intent.network_targets().contains(value),
            Predicate::NetworkOperationContains(value) => intent
                .network_operations()
                .iter()
                .any(|op| op.as_str() == value),
            Predicate::DomainContains(value) => intent.network_domains().contains(value),
            Predicate::IpContains(value) => intent.network_ip_addresses().contains(value),
            Predicate::RawOperandContains(value) => intent.network_raw_operands().contains(value),
            Predicate::FlagContains(value) => intent.flags.contains(value),
            Predicate::ArgContains(value) => intent.positional_args.contains(value),
            Predicate::ArgCountEq(value) => intent.positional_args.len() == *value,
            Predicate::VariableContains(value) => intent.variables_used.contains(value),
            Predicate::EnvKeyContains(value) => intent.env_keys.contains(value),
            Predicate::RedirectTargetContains(value) => intent
                .redirects
                .iter()
                .any(|redirect| &redirect.target == value),
            Predicate::RiskScoreGte(value) => risk.score() >= *value,
            Predicate::RiskScoreEq(value) => risk.score() == *value,
            Predicate::BoolIs(field, expected) => field.eval(intent, program) == *expected,
            Predicate::And(left, right) => {
                left.eval(intent, program, risk) && right.eval(intent, program, risk)
            }
            Predicate::Or(left, right) => {
                left.eval(intent, program, risk) || right.eval(intent, program, risk)
            }
        }
    }
}

#[test]
fn property_execute_context_fields_match_lowered_command_facts() {
    run_property(
        "property_execute_context_fields_match_lowered_command_facts",
        0xab_a1_0e_05,
        350,
        |rng| loop {
            let script = gen_script(rng);
            let syntax = parse_script(&script.script, script.dialect).unwrap_or_else(|error| {
                panic!(
                    "generated script failed parse: {:?}: {error}",
                    script.script
                )
            });
            let program = lower_to_intent_with_hints(&syntax, script.dialect, script.hints);
            if program.intents.is_empty() {
                continue;
            }
            let risk = score_intent_program(&program);
            let predicate = gen_predicate(rng, &program, &risk);
            return (script, predicate);
        },
        |(script, predicate)| {
            let syntax = parse_script(&script.script, script.dialect).unwrap();
            let program = lower_to_intent_with_hints(&syntax, script.dialect, script.hints);
            let risk = score_intent_program(&program);
            let policy = format!(
                "{}{}",
                annotated_rule(
                    "permit",
                    "execute",
                    Some("allow-all"),
                    None,
                    None,
                    None,
                    None
                ),
                annotated_rule(
                    "forbid",
                    "execute",
                    Some("deny-predicate"),
                    Some("Matched generated context predicate"),
                    None,
                    None,
                    Some(&predicate.cedar()),
                )
            );
            let engine = Abalone::from_cedar_policy(&policy).unwrap();
            let evaluation = engine
                .evaluate_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated script should parse");
            assert_eq!(evaluation.commands.len(), program.intents.len());
            let mut any_denied = false;
            for (command_index, (command, intent)) in
                evaluation.commands.iter().zip(&program.intents).enumerate()
            {
                let expected_denied = predicate.eval(intent, &program, &risk);
                assert_eq!(
                    command.allowed,
                    !expected_denied,
                    "predicate {} mismatch for `{}`: {command:?}",
                    predicate.cedar(),
                    script.script
                );
                if expected_denied {
                    any_denied = true;
                    let reason = command
                        .reasons
                        .first()
                        .unwrap_or_else(|| panic!("missing deny reason for {command:?}"));
                    assert_eq!(reason.code, ReasonCode::ExecuteForbid);
                    assert_eq!(
                        reason.facts,
                        DecisionFacts::for_command_in_program(
                            intent,
                            &evaluation.intent_ir,
                            command_index,
                        )
                    );
                    assert_eq!(
                        reason.matched_policy_ids,
                        vec!["deny-predicate".to_string()]
                    );
                } else {
                    assert!(command.reasons.is_empty());
                }
            }
            assert_eq!(evaluation.allowed, !any_denied);
            assert_decision_invariants(
                &ValidationSpec::from_policy(policy),
                &script.script,
                script.dialect,
                script.hints,
            );
        },
    );
}

fn risk_only_script(rng: &mut Rng) -> GeneratedScript {
    let count = 1 + rng.below(3);
    let mut parts = Vec::new();
    for _ in 0..count {
        parts.push(*rng.pick(ATOMIC_SCRIPTS));
    }
    let script = parts.join(*rng.pick(&["; ", " && ", " || "]));
    GeneratedScript {
        script,
        dialect: ShellDialect::Bash,
        hints: IntentHints::new().with_flavor(*rng.pick(&[
            EnvironmentFlavor::Auto,
            EnvironmentFlavor::Gnu,
            EnvironmentFlavor::Bsd,
            EnvironmentFlavor::BusyBox,
        ])),
    }
}

#[test]
fn property_risk_threshold_boundary_and_fact_invariants() {
    let policy = "permit(principal, action == Abalone::Action::\"execute\", resource);\n";
    run_property(
        "property_risk_threshold_boundary_and_fact_invariants",
        0xab_a1_0e_06,
        220,
        |rng| {
            let script = risk_only_script(rng);
            let threshold = rng.below(100) as u8;
            (script, threshold)
        },
        |(script, threshold)| {
            let spec = ValidationSpec::from_policy(policy).with_max_risk_score(*threshold);
            assert_decision_invariants(&spec, &script.script, script.dialect, script.hints);
            let engine = spec_engine(&spec);
            let score = engine
                .score_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated risk script should parse")
                .score();
            let result = engine
                .check_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated risk script should parse");
            let risk_reasons: Vec<&DecisionReason> = result
                .reasons
                .iter()
                .filter(|reason| reason.code == ReasonCode::RiskThresholdExceeded)
                .collect();
            if score > *threshold {
                assert!(!result.allowed);
                assert_eq!(risk_reasons.len(), 1);
                let reason = risk_reasons[0];
                assert_eq!(reason.facts.risk_score, Some(score));
                assert_eq!(reason.facts.risk_threshold, Some(*threshold));
                assert_eq!(
                    reason.summary,
                    format!("risk score {score} exceeds maximum allowed {threshold}")
                );
                assert!(reason.matched_policy_ids.is_empty());
                assert!(reason.annotations.is_empty());
                assert!(reason.facts.program.is_none());
                assert!(result
                    .violations
                    .iter()
                    .any(|violation| violation.rule == "risk_threshold"));
            } else {
                assert!(result.allowed, "score {score} <= {threshold}: {result:?}");
                assert!(risk_reasons.is_empty());
                assert!(result.violations.is_empty());
            }
        },
    );

    // Threshold value is clamped to the documented 0..=99 risk range.
    let clamped = ValidationSpec::from_policy(policy).with_max_risk_score(u8::MAX);
    assert_eq!(clamped.max_risk_score, Some(99));
    let clamped_engine = spec_engine(&clamped);
    let high_risk = clamped_engine
        .score("sudo rm -rf /", ShellDialect::Bash)
        .unwrap()
        .score();
    assert!(high_risk > 0);
    let at_boundary = ValidationSpec::from_policy(policy).with_max_risk_score(high_risk);
    let boundary_result = spec_engine(&at_boundary)
        .check("sudo rm -rf /", ShellDialect::Bash)
        .unwrap();
    assert!(boundary_result.allowed);
    assert!(boundary_result.reasons.is_empty());
    if high_risk > 0 {
        let below = ValidationSpec::from_policy(policy).with_max_risk_score(high_risk - 1);
        let below_result = spec_engine(&below)
            .check("sudo rm -rf /", ShellDialect::Bash)
            .unwrap();
        assert!(!below_result.allowed);
        assert_eq!(below_result.reasons.len(), 1);
        assert_eq!(
            below_result.reasons[0].code,
            ReasonCode::RiskThresholdExceeded
        );
        assert_eq!(below_result.reasons[0].facts.risk_score, Some(high_risk));
        assert_eq!(
            below_result.reasons[0].facts.risk_threshold,
            Some(high_risk - 1)
        );
    }
}

const EXEC_DIAGNOSTIC_POLICY: &str = r#"
@id("diag-exec")
permit(principal, action == Abalone::Action::"execute", resource) when {
    context.nonexistent_exec_attribute == 1
};
"#;

const SYNTAX_DIAGNOSTIC_POLICY: &str = r#"
@id("diag-syntax")
permit(principal, action == Abalone::Action::"syntax", resource) when {
    context.nonexistent_syntax_attribute == 1
};
@id("allow-exec")
permit(principal, action == Abalone::Action::"execute", resource);
"#;

const COMBINED_DIAGNOSTIC_POLICY: &str = r#"
@id("diag-syntax")
permit(principal, action == Abalone::Action::"syntax", resource) when {
    context.nonexistent_syntax_attribute == 1
};
@id("allow-exec")
permit(principal, action == Abalone::Action::"execute", resource);
@id("diag-exec")
permit(principal, action == Abalone::Action::"execute", resource) when {
    context.nonexistent_exec_attribute == 1
};
"#;

fn assert_execute_diagnostics(script: &GeneratedScript, policy: &str) {
    let spec = ValidationSpec::from_policy(policy);
    assert_decision_invariants(&spec, &script.script, script.dialect, script.hints);
    let engine = spec_engine(&spec);
    let evaluation = engine
        .evaluate_with_hints(&script.script, script.dialect, script.hints)
        .expect("generated diagnostic script should parse");
    assert!(!evaluation.allowed);
    assert!(!evaluation.commands.is_empty());
    for (command, intent) in evaluation
        .commands
        .iter()
        .zip(&evaluation.intent_ir.intents)
    {
        assert!(!command.allowed);
        let reason = &command.reasons[0];
        assert_eq!(reason.code, ReasonCode::ExecuteEvaluationDiagnostic);
        assert_eq!(
            reason.facts.program.as_deref(),
            Some(intent.program.as_str())
        );
        assert_eq!(reason.facts.intents, intent.intents);
        let diagnostic = reason
            .facts
            .evaluation_diagnostic
            .as_deref()
            .expect("evaluation diagnostic fact");
        assert!(
            diagnostic.contains("nonexistent_exec_attribute"),
            "{diagnostic}"
        );
        assert!(
            !reason.summary.contains("nonexistent_exec_attribute"),
            "raw diagnostic leaked into summary: {}",
            reason.summary
        );
        assert_eq!(
            reason.summary,
            format!("`{}` denied by Cedar evaluation diagnostic", intent.program)
        );
        assert!(reason.matched_policy_ids.is_empty());
        assert!(reason.annotations.is_empty());
        assert_eq!(command.violation.as_ref().unwrap().rule, "cedar_evaluation");
    }
    assert!(evaluation
        .reasons
        .iter()
        .all(|reason| reason.code == ReasonCode::ExecuteEvaluationDiagnostic));
    assert!(evaluation.syntax_violations.is_empty());
}

fn assert_syntax_diagnostics(script: &GeneratedScript, policy: &str, expect_execute_diag: bool) {
    let spec = ValidationSpec::from_policy(policy);
    assert_decision_invariants(&spec, &script.script, script.dialect, script.hints);
    let engine = spec_engine(&spec);
    let evaluation = engine
        .evaluate_with_hints(&script.script, script.dialect, script.hints)
        .expect("generated diagnostic script should parse");
    assert!(!evaluation.allowed);
    assert_eq!(evaluation.syntax_violations.len(), 1);
    let violation = &evaluation.syntax_violations[0];
    assert_eq!(violation.rule, "cedar_syntax_evaluation");
    let reason = violation
        .reason
        .as_deref()
        .expect("syntax diagnostic reason");
    assert_eq!(reason.code, ReasonCode::SyntaxEvaluationDiagnostic);
    assert_eq!(reason.category(), ReasonCategory::CedarEvaluationDiagnostic);
    assert_eq!(reason.facts.program, None);
    assert!(reason.facts.syntax.is_some());
    let diagnostic = reason
        .facts
        .evaluation_diagnostic
        .as_deref()
        .expect("syntax diagnostic fact");
    assert!(
        diagnostic.contains("nonexistent_syntax_attribute"),
        "{diagnostic}"
    );
    assert!(
        !reason.summary.contains("nonexistent_syntax_attribute"),
        "raw diagnostic leaked into summary: {}",
        reason.summary
    );
    assert_eq!(
        reason.summary,
        "`<script>` syntax denied by Cedar evaluation diagnostic"
    );
    assert!(reason.matched_policy_ids.is_empty());
    assert!(reason.annotations.is_empty());
    assert!(evaluation.reasons.iter().all(|reason| {
        matches!(
            reason.code,
            ReasonCode::SyntaxEvaluationDiagnostic | ReasonCode::ExecuteEvaluationDiagnostic
        )
    }));
    assert!(evaluation
        .reasons
        .iter()
        .any(|reason| reason.code == ReasonCode::SyntaxEvaluationDiagnostic));
    if expect_execute_diag && !evaluation.intent_ir.intents.is_empty() {
        assert!(evaluation
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::ExecuteEvaluationDiagnostic));
        assert!(evaluation.commands.iter().all(|command| !command.allowed));
    } else {
        assert!(evaluation.commands.iter().all(|command| command.allowed));
        if !expect_execute_diag {
            assert!(evaluation
                .reasons
                .iter()
                .all(|reason| reason.code == ReasonCode::SyntaxEvaluationDiagnostic));
        }
    }
}

#[test]
fn property_diagnostics_and_errors_remain_outside_reason_model() {
    run_property(
        "property_diagnostics_and_errors_remain_outside_reason_model",
        0xab_a1_0e_07,
        160,
        gen_script,
        |script| {
            assert_execute_diagnostics(script, EXEC_DIAGNOSTIC_POLICY);
            assert_syntax_diagnostics(script, SYNTAX_DIAGNOSTIC_POLICY, false);
            assert_syntax_diagnostics(script, COMBINED_DIAGNOSTIC_POLICY, true);
        },
    );

    let engine = Abalone::from_cedar_policy(
        "permit(principal, action == Abalone::Action::\"execute\", resource);\n",
    )
    .unwrap();
    let malformed_scripts = [
        "",
        ";",
        "if true; then",
        "echo 'unterminated",
        "echo \"unterminated",
        "cat <<EOF\nbody",
        "echo $(echo",
        "echo |",
        "&&",
        "fi",
        "for x in",
        "echo )",
        "case x in",
        "{ echo hi;",
        "echo ${V",
    ];
    for script in malformed_scripts {
        let check_error = engine
            .check(script, ShellDialect::Bash)
            .expect_err("malformed script must fail to parse");
        let evaluate_error = engine
            .evaluate(script, ShellDialect::Bash)
            .expect_err("malformed script must fail to parse");
        assert!(
            matches!(check_error, AbaloneError::Parse(_)),
            "{script:?}: {check_error:?}"
        );
        assert!(
            matches!(evaluate_error, AbaloneError::Parse(_)),
            "{script:?}: {evaluate_error:?}"
        );
        assert_eq!(check_error, evaluate_error);
    }

    // Pre-decision Cedar request/resource failures remain AbaloneError::CedarSpec,
    // never structured policy denial reasons.
    for script in ["\"foo\nbar\" arg", "\"foo\tbar\" arg", "$'foo\\nbar' arg"] {
        for result in [
            engine.check(script, ShellDialect::Bash).map(|_| ()),
            engine.evaluate(script, ShellDialect::Bash).map(|_| ()),
        ] {
            let error = result.expect_err("invalid command entity must remain a Cedar spec error");
            match error {
                AbaloneError::CedarSpec(message) => {
                    assert!(message.contains("cedar_resource"), "{message}");
                    assert!(message.contains("invalid command entity"), "{message}");
                }
                other => panic!("unexpected error for {script:?}: {other:?}"),
            }
        }
    }

    for invalid_policy in [
        "not a cedar policy",
        "permit(",
        "forbid(principal);",
        "permit(principal, action, resource); forbid(",
    ] {
        let error = Abalone::from_cedar_policy(invalid_policy)
            .expect_err("invalid policy must remain a specification error");
        assert!(
            matches!(error, AbaloneError::CedarSpec(_)),
            "{invalid_policy:?}: {error:?}"
        );
    }
    for spec in [
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_schema("not a schema"),
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_entities_json("{not json}"),
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_principal("not a uid"),
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_entities_json(r#"{"entities":[]}"#)
            .with_schema("not a schema"),
    ] {
        let error = Abalone::new(spec).expect_err("invalid spec must be CedarSpec");
        assert!(matches!(error, AbaloneError::CedarSpec(_)), "{error:?}");
    }
}

fn nested_ssh(levels: usize) -> String {
    let mut script = "cat /etc/passwd".to_string();
    for index in 0..levels {
        script = format!("ssh user@host{index} {script}");
    }
    script
}

#[derive(Debug, Clone, Copy)]
struct SshOptionSpec {
    text: &'static str,
    unknown_direct: bool,
    unknown_remote: bool,
    suppress_remote: bool,
    hosts_prod: bool,
    hosts_prod_example: bool,
}

const SSH_OPTION_SPECS: &[SshOptionSpec] = &[
    SshOptionSpec {
        text: "",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o HostName=prod",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: false,
        hosts_prod: true,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o HostName=staging",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o HostName=pro%h",
        unknown_direct: true,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o HostName=\"$HOST\"",
        unknown_direct: true,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o SessionType=none",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: true,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o SessionType=default",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o SessionType=none -o SessionType=default",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: true,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o \"$OPT\"",
        unknown_direct: true,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o \"$OPT\" -oSessionType=none",
        unknown_direct: true,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o 'SessionType=none extra'",
        unknown_direct: false,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o 'SessionType=\"none'",
        unknown_direct: false,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-i\"$HOME/.ssh/id_ed25519\"",
        unknown_direct: false,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-i \"-${PROFILE}.pem\"",
        unknown_direct: false,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-J bastion.example",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-L 8080:internal.example:80",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-N",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: true,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-G",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: true,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-T",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-l alice",
        unknown_direct: false,
        unknown_remote: false,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshOptionSpec {
        text: "-o '==SessionType=none'",
        unknown_direct: false,
        unknown_remote: true,
        suppress_remote: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
];

#[derive(Debug, Clone, Copy)]
struct SshDestinationSpec {
    text: &'static str,
    unknown: bool,
    hosts_prod: bool,
    hosts_prod_example: bool,
}

const SSH_DESTINATION_SPECS: &[SshDestinationSpec] = &[
    SshDestinationSpec {
        text: "prod",
        unknown: false,
        hosts_prod: true,
        hosts_prod_example: false,
    },
    SshDestinationSpec {
        text: "staging",
        unknown: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshDestinationSpec {
        text: "dev",
        unknown: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshDestinationSpec {
        text: "prod.example",
        unknown: false,
        hosts_prod: false,
        hosts_prod_example: true,
    },
    SshDestinationSpec {
        text: "prod_db",
        unknown: true,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshDestinationSpec {
        text: "team/user@prod",
        unknown: false,
        hosts_prod: true,
        hosts_prod_example: false,
    },
    SshDestinationSpec {
        text: "ssh://user@prod:2222",
        unknown: false,
        hosts_prod: true,
        hosts_prod_example: false,
    },
    SshDestinationSpec {
        text: "prod.",
        unknown: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshDestinationSpec {
        text: "[::1]",
        unknown: false,
        hosts_prod: false,
        hosts_prod_example: false,
    },
    SshDestinationSpec {
        text: "$HOST",
        unknown: true,
        hosts_prod: false,
        hosts_prod_example: false,
    },
];

#[derive(Debug, Clone, Copy)]
struct SshRemoteSpec {
    text: &'static str,
    unknown_direct: bool,
    unknown_remote: bool,
    empty: bool,
    touches_passwd: Option<bool>,
}

const SSH_REMOTE_SPECS: &[SshRemoteSpec] = &[
    SshRemoteSpec {
        text: "",
        unknown_direct: false,
        unknown_remote: false,
        empty: true,
        touches_passwd: Some(false),
    },
    SshRemoteSpec {
        text: "cat /etc/passwd",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(true),
    },
    SshRemoteSpec {
        text: "'cat /etc/passwd'",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(true),
    },
    SshRemoteSpec {
        text: "\"cat /etc/passwd | grep root\"",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(true),
    },
    SshRemoteSpec {
        text: "'echo root:x:0:0 > /etc/passwd'",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(true),
    },
    SshRemoteSpec {
        text: "cat /etc/hosts",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(false),
    },
    SshRemoteSpec {
        text: "ls -la",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(false),
    },
    SshRemoteSpec {
        text: "''",
        unknown_direct: false,
        unknown_remote: false,
        empty: true,
        touches_passwd: Some(false),
    },
    SshRemoteSpec {
        text: "'echo \"unterminated'",
        unknown_direct: false,
        unknown_remote: true,
        empty: false,
        touches_passwd: None,
    },
    SshRemoteSpec {
        text: "\"$CMD /etc/passwd\"",
        unknown_direct: true,
        unknown_remote: true,
        empty: false,
        touches_passwd: None,
    },
    SshRemoteSpec {
        text: "'curl https://prod.example/ && cat /etc/passwd'",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(true),
    },
    SshRemoteSpec {
        text: "ssh user@prod cat /etc/passwd",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(true),
    },
    SshRemoteSpec {
        text: "ssh user@prod 'cat /etc/passwd'",
        unknown_direct: false,
        unknown_remote: false,
        empty: false,
        touches_passwd: Some(true),
    },
];

#[derive(Debug, Clone)]
struct GeneratedSsh {
    script: String,
    expected_unknown: bool,
    expected_hosts_prod: Option<bool>,
    expected_hosts_prod_example: Option<bool>,
    expected_passwd_path: Option<bool>,
    expected_host_path: Option<bool>,
    expected_domain_path: Option<bool>,
}

fn gen_ssh_script(rng: &mut Rng) -> GeneratedSsh {
    let prefix = *rng.pick(&["", "env ", "/usr/bin/", "env /usr/bin/"]);
    let option = rng.pick(SSH_OPTION_SPECS);
    let destination = rng.pick(SSH_DESTINATION_SPECS);
    let remote = rng.pick(SSH_REMOTE_SPECS);
    let script = format!(
        "{prefix}ssh {} {} {}",
        option.text, destination.text, remote.text
    )
    .trim_end()
    .to_string();
    let transport_active = !option.suppress_remote && !remote.empty;
    let remote_unknown = transport_active && (option.unknown_remote || remote.unknown_remote);
    let expected_unknown =
        destination.unknown || option.unknown_direct || remote.unknown_direct || remote_unknown;
    let hosts_prod = transport_active && (destination.hosts_prod || option.hosts_prod);
    let hosts_prod_example =
        transport_active && (destination.hosts_prod_example || option.hosts_prod_example);
    let passwd_path = if option.suppress_remote || remote.empty {
        Some(false)
    } else {
        remote.touches_passwd
    };
    let expected_hosts_prod = Some(hosts_prod);
    let expected_hosts_prod_example = Some(hosts_prod_example);
    let expected_passwd_path = passwd_path;
    let expected_host_path = passwd_path.map(|touches| hosts_prod && touches);
    let expected_domain_path = passwd_path.map(|touches| hosts_prod_example && touches);
    GeneratedSsh {
        script,
        expected_unknown,
        expected_hosts_prod,
        expected_hosts_prod_example,
        expected_passwd_path,
        expected_host_path,
        expected_domain_path,
    }
}

#[test]
fn property_ssh_remote_command_policy_matches_confirmed_facts() {
    let host_path_policy = format!(
        "{}{}",
        annotated_rule("permit", "execute", Some("allow-all"), None, None, None, None),
        annotated_rule(
            "forbid",
            "execute",
            Some("deny-prod-passwd"),
            Some("Remote access to /etc/passwd on prod is blocked"),
            Some("Use an approved host"),
            Some("Ask the operator"),
            Some(
                "context.effective_program == \"ssh\" && context.remote_hosts.contains(\"prod\") && context.affected_paths.contains(\"/etc/passwd\")"
            )
        )
    );
    let unknown_policy = format!(
        "{}{}",
        annotated_rule(
            "permit",
            "execute",
            Some("allow-all"),
            None,
            None,
            None,
            None
        ),
        annotated_rule(
            "forbid",
            "execute",
            Some("deny-unknown"),
            Some("Unknown SSH remote analysis is blocked"),
            None,
            None,
            Some("context.has_unknown")
        )
    );
    let domain_policy = format!(
        "{}{}",
        annotated_rule("permit", "execute", Some("allow-all"), None, None, None, None),
        annotated_rule(
            "forbid",
            "execute",
            Some("deny-domain"),
            Some("Remote host domain should not be used as transport host"),
            None,
            None,
            Some(
                "context.remote_hosts.contains(\"prod.example\") && context.affected_paths.contains(\"/etc/passwd\")"
            )
        )
    );
    let host_spec = ValidationSpec::from_policy(&host_path_policy);
    let unknown_spec = ValidationSpec::from_policy(&unknown_policy);
    let domain_spec = ValidationSpec::from_policy(&domain_policy);
    let host_engine = spec_engine(&host_spec);
    let unknown_engine = spec_engine(&unknown_spec);
    let domain_engine = spec_engine(&domain_spec);

    run_property(
        "property_ssh_remote_command_policy_matches_confirmed_facts",
        0xab_a1_0e_08,
        260,
        gen_ssh_script,
        |generated| {
            let dialect = ShellDialect::Bash;
            let hints = IntentHints::default();
            let script = &generated.script;
            let syntax = parse_script(script, dialect).unwrap_or_else(|error| {
                panic!("generated SSH script failed parse: {script:?}: {error}")
            });
            let program = lower_to_intent_with_hints(&syntax, dialect, hints);
            assert_eq!(
                program.intents.len(),
                1,
                "expected one transport command for {script:?}: {program:?}"
            );
            let intent = &program.intents[0];
            // Independent expectations from generator metadata, not from the
            // lowered fields consumed by Cedar.
            assert_eq!(
                intent.has_unknown(),
                generated.expected_unknown,
                "unknown evidence mismatch for {script:?}"
            );
            if let Some(expected) = generated.expected_hosts_prod {
                assert_eq!(
                    intent.remote_hosts.contains(&"prod".to_string()),
                    expected,
                    "remote_hosts prod mismatch for {script:?}: {:?}",
                    intent.remote_hosts
                );
            }
            if let Some(expected) = generated.expected_hosts_prod_example {
                assert_eq!(
                    intent.remote_hosts.contains(&"prod.example".to_string()),
                    expected,
                    "remote_hosts prod.example mismatch for {script:?}: {:?}",
                    intent.remote_hosts
                );
            }
            if let Some(expected) = generated.expected_passwd_path {
                assert_eq!(
                    intent.affected_paths().contains(&"/etc/passwd".to_string()),
                    expected,
                    "affected passwd path mismatch for {script:?}: {:?}",
                    intent.affected_paths()
                );
            }

            let cases = [
                (
                    &host_spec,
                    &host_engine,
                    generated.expected_host_path,
                    "deny-prod-passwd",
                    vec![AuthorAnnotations {
                        reason: Some("Remote access to /etc/passwd on prod is blocked".to_string()),
                        explanation: Some("Use an approved host".to_string()),
                        advice: Some("Ask the operator".to_string()),
                    }],
                ),
                (
                    &unknown_spec,
                    &unknown_engine,
                    Some(generated.expected_unknown),
                    "deny-unknown",
                    vec![AuthorAnnotations {
                        reason: Some("Unknown SSH remote analysis is blocked".to_string()),
                        explanation: None,
                        advice: None,
                    }],
                ),
                (
                    &domain_spec,
                    &domain_engine,
                    generated.expected_domain_path,
                    "deny-domain",
                    vec![AuthorAnnotations {
                        reason: Some(
                            "Remote host domain should not be used as transport host".to_string(),
                        ),
                        explanation: None,
                        advice: None,
                    }],
                ),
            ];
            assert_decision_invariants(&host_spec, script, dialect, hints);
            assert_decision_invariants(&unknown_spec, script, dialect, hints);
            assert_decision_invariants(&domain_spec, script, dialect, hints);
            for (spec, engine, expected_denied, expected_id, expected_annotations) in cases {
                let Some(expected_denied) = expected_denied else {
                    continue;
                };
                let evaluation = engine
                    .evaluate_with_hints(script, dialect, hints)
                    .expect("generated SSH script should parse");
                assert_eq!(evaluation.commands.len(), 1, "{script:?}");
                let command = &evaluation.commands[0];
                assert_eq!(
                    command.allowed, !expected_denied,
                    "SSH policy mismatch for script {script:?} ({expected_id})"
                );
                assert_eq!(
                    evaluation.allowed, !expected_denied,
                    "overall SSH policy mismatch for script {script:?} ({expected_id})"
                );
                if expected_denied {
                    let reason = &command.reasons[0];
                    assert_eq!(reason.code, ReasonCode::ExecuteForbid);
                    assert_eq!(reason.matched_policy_ids, vec![expected_id.to_string()]);
                    assert_eq!(reason.annotations, expected_annotations);
                    let mut expected_texts = Vec::new();
                    for annotation in &expected_annotations {
                        for text in annotation.texts() {
                            if !expected_texts.contains(&text) {
                                expected_texts.push(text);
                            }
                        }
                    }
                    assert_eq!(reason.explanation_texts(), expected_texts);
                    assert_eq!(command.violation.as_ref().unwrap().rule, "cedar_deny");
                    assert_eq!(spec.max_risk_score, None);
                } else {
                    assert!(command.reasons.is_empty());
                    assert!(command.violation.is_none());
                }
            }

            // The domain policy must not treat a domain observed inside a remote
            // command as the SSH transport host (SshPolicy.hostCondition_ignores_mergedDomains).
            let remote = "ssh user@dev \"curl https://prod.example/ && cat /etc/passwd\"";
            let syntax = parse_script(remote, dialect).unwrap();
            let program = lower_to_intent_with_hints(&syntax, dialect, hints);
            assert_eq!(program.intents.len(), 1);
            assert_eq!(program.intents[0].remote_hosts, vec!["dev".to_string()]);
            assert!(program.intents[0]
                .network_domains()
                .contains(&"prod.example".to_string()));
            let result = domain_engine.check(remote, dialect).unwrap();
            assert!(
                result.allowed,
                "remote network domain must not satisfy the SSH host condition: {result:?}"
            );
        },
    );

    // Nested SSH commands: eight levels are analyzed; nine hit the documented
    // nesting limit and fail closed through Unknown.
    for levels in 1..=10 {
        let script = nested_ssh(levels);
        let syntax = parse_script(&script, ShellDialect::Bash).expect("nested SSH parses");
        let program =
            lower_to_intent_with_hints(&syntax, ShellDialect::Bash, IntentHints::default());
        assert_eq!(program.intents.len(), 1, "levels={levels}: {script:?}");
        let intent = &program.intents[0];
        let expected_unknown = levels > 8;
        assert_eq!(intent.has_unknown(), expected_unknown, "levels={levels}");
        if !expected_unknown {
            assert!(
                intent.affected_paths().contains(&"/etc/passwd".to_string()),
                "levels={levels}: {:?}",
                intent.affected_paths()
            );
            assert!(
                unknown_engine
                    .check(&script, ShellDialect::Bash)
                    .unwrap()
                    .allowed
            );
        } else {
            assert!(
                !unknown_engine
                    .check(&script, ShellDialect::Bash)
                    .unwrap()
                    .allowed
            );
        }
        assert!(
            host_engine
                .check(&script, ShellDialect::Bash)
                .unwrap()
                .allowed
        );
    }
}

#[test]
fn property_validator_convenience_methods_agree_with_facade() {
    use abalone_policy::cedar_engine::CedarValidator;

    run_property(
        "property_validator_convenience_methods_agree_with_facade",
        0xab_a1_0e_09,
        140,
        |rng| {
            let script = gen_script(rng);
            let spec = gen_spec(rng).spec;
            (script, spec)
        },
        |(script, spec)| {
            let engine = spec_engine(spec);
            let validator = CedarValidator::new(spec).expect("generated spec compiles");
            let syntax_ir =
                parse_script(&script.script, script.dialect).expect("generated script parses");
            let intent_ir = lower_to_intent_with_hints(&syntax_ir, script.dialect, script.hints);
            let risk = score_intent_program(&intent_ir);

            let checked = engine
                .check_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated script parses");
            let evaluation = engine
                .evaluate_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated script parses");

            let syntax_only = validator.evaluate_syntax_only(&syntax_ir, script.dialect);
            let (syntax_violations, syntax_ids, syntax_explanations) =
                validator.evaluate_syntax_feedback(&syntax_ir, script.dialect);
            assert_eq!(syntax_only, syntax_violations);
            assert_eq!(syntax_only, evaluation.syntax_violations);
            assert_eq!(syntax_violations, evaluation.syntax_violations);
            let _ = (syntax_ids, syntax_explanations);

            let mut expected_violations = evaluation.syntax_violations.clone();
            for command in &evaluation.commands {
                if let Some(violation) = &command.violation {
                    expected_violations.push(violation.clone());
                }
            }
            match validator.evaluate(&syntax_ir, &intent_ir, &risk) {
                Ok(()) => assert!(expected_violations.is_empty()),
                Err(violations) => assert_eq!(violations, expected_violations),
            }
            let (feedback_violations, feedback_ids, feedback_explanations) =
                validator.evaluate_with_feedback(&syntax_ir, &intent_ir, &risk);
            assert_eq!(feedback_violations, expected_violations);
            assert_eq!(feedback_ids, checked.policy_ids);
            assert_eq!(feedback_explanations, checked.explanations);

            assert_eq!(evaluation.commands.len(), intent_ir.intents.len());
            for (command, intent) in evaluation.commands.iter().zip(&intent_ir.intents) {
                let single = validator.evaluate_single_command(intent, &intent_ir, &risk);
                let feedback =
                    validator.evaluate_single_command_feedback(intent, &intent_ir, &risk);
                match (single, feedback) {
                    (Ok(()), Ok((ids, explanations))) => {
                        assert!(command.allowed);
                        assert_eq!(command.policy_ids, ids);
                        assert_eq!(command.explanations, explanations);
                        assert!(command.violation.is_none());
                    }
                    (Err(violation), Err(feedback_violation)) => {
                        assert!(!command.allowed);
                        assert_eq!(violation, feedback_violation);
                        assert_eq!(command.violation.as_ref(), Some(&violation));
                        assert_eq!(command.policy_ids, violation.policy_ids);
                        assert_eq!(command.explanations, violation.explanations);
                        assert_eq!(feedback_violation.policy_ids, violation.policy_ids);
                        assert_eq!(feedback_violation.explanations, violation.explanations);
                    }
                    (single, feedback) => {
                        panic!("single-command methods disagreed: {single:?} vs {feedback:?}")
                    }
                }
            }
            assert_eq!(checked.allowed, evaluation.allowed);
            assert_eq!(checked.reasons, evaluation.reasons);
        },
    );
}

#[test]
fn property_multiple_rules_and_annotations_are_deterministic() {
    run_property(
        "property_multiple_rules_and_annotations_are_deterministic",
        0xab_a1_0e_0a,
        180,
        |rng| {
            let script = risk_only_script(rng);
            let condition = *rng.pick(&[
                "context.program == \"rm\"",
                "context.tags.contains(\"file_operations\")",
                "context.has_file_delete",
                "context.has_network",
                "context.has_unknown",
                "context.effective_program == \"curl\"",
            ]);
            let use_two_forbids = rng.chance(1, 2);
            (script, condition.to_string(), use_two_forbids)
        },
        |(script, condition, use_two_forbids)| {
            let mut policy = String::new();
            policy.push_str(&annotated_rule(
                "permit",
                "execute",
                Some("allow-all"),
                Some("Baseline allow"),
                Some("Allowed by baseline"),
                Some("Read the policy guide"),
                None,
            ));
            policy.push_str(&annotated_rule(
                "permit",
                "execute",
                Some("allow-conditional"),
                Some("Second allow"),
                None,
                None,
                Some("context.has_pipe || context.has_redirect"),
            ));
            policy.push_str(&annotated_rule(
                "forbid",
                "execute",
                Some("deny-conditional"),
                Some("Conditional deny"),
                Some("Condition matched"),
                Some("Choose another command"),
                Some(condition),
            ));
            if *use_two_forbids {
                policy.push_str(&annotated_rule(
                    "forbid",
                    "execute",
                    Some("deny-second"),
                    Some("Second conditional deny"),
                    Some("Second condition matched"),
                    None,
                    Some(condition),
                ));
            }
            let spec = ValidationSpec::from_policy(&policy);
            assert_decision_invariants(&spec, &script.script, script.dialect, script.hints);
            let engine = spec_engine(&spec);
            let evaluation = engine
                .evaluate_with_hints(&script.script, script.dialect, script.hints)
                .expect("generated script should parse");
            for command in &evaluation.commands {
                if !command.allowed {
                    let reason = &command.reasons[0];
                    assert_eq!(reason.code, ReasonCode::ExecuteForbid);
                    assert!(reason
                        .matched_policy_ids
                        .contains(&"deny-conditional".to_string()));
                    if *use_two_forbids {
                        assert!(
                            reason
                                .matched_policy_ids
                                .contains(&"deny-second".to_string()),
                            "{:?}",
                            reason.matched_policy_ids
                        );
                        assert!(reason.annotations.contains(&AuthorAnnotations {
                            reason: Some("Conditional deny".to_string()),
                            explanation: Some("Condition matched".to_string()),
                            advice: Some("Choose another command".to_string()),
                        }));
                        assert!(reason.annotations.contains(&AuthorAnnotations {
                            reason: Some("Second conditional deny".to_string()),
                            explanation: Some("Second condition matched".to_string()),
                            advice: None,
                        }));
                    } else {
                        assert_eq!(
                            reason.matched_policy_ids,
                            vec!["deny-conditional".to_string()]
                        );
                    }
                    let texts = reason.explanation_texts();
                    assert_eq!(
                        texts.len(),
                        texts
                            .iter()
                            .collect::<std::collections::BTreeSet<_>>()
                            .len()
                    );
                    assert!(texts.contains(&"Conditional deny".to_string()));
                    assert!(!reason.summary.contains("Conditional deny"));
                } else {
                    assert!(command.reasons.is_empty());
                    assert!(command.policy_ids.contains(&"allow-all".to_string()));
                    assert!(command.explanations.contains(&"Baseline allow".to_string()));
                    assert!(command
                        .explanations
                        .contains(&"Allowed by baseline".to_string()));
                    assert!(command
                        .explanations
                        .contains(&"Read the policy guide".to_string()));
                    if command
                        .policy_ids
                        .contains(&"allow-conditional".to_string())
                    {
                        assert!(command.explanations.contains(&"Second allow".to_string()));
                    }
                    let mut deduped = command.explanations.clone();
                    deduped.sort();
                    deduped.dedup();
                    assert_eq!(command.explanations.len(), deduped.len());
                }
            }
        },
    );
}

#[test]
fn property_schema_and_entity_builder_surfaces_stay_cedar_spec_errors_or_decisions() {
    let policy = r#"permit(principal, action == Abalone::Action::"execute", resource);
"#;
    let empty_context_schema = r#"
namespace Abalone {
  entity Principal;
  entity Command;
  entity Shell;
  action "execute" appliesTo {
    principal: [Principal],
    resource: [Command],
    context: {}
  };
  action "syntax" appliesTo {
    principal: [Principal],
    resource: [Shell],
    context: {}
  };
}
"#;
    let mismatch_spec = ValidationSpec::from_policy(policy)
        .with_schema(empty_context_schema)
        .with_entities_json("[]")
        .with_principal(r#"Abalone::Principal::"harness""#);
    let mismatch_engine =
        Abalone::new(mismatch_spec).expect("empty-context schema itself should parse and load");
    let check_error = mismatch_engine
        .check("ls -la", ShellDialect::Bash)
        .expect_err("empty schema context must reject the supplied syntax context");
    let evaluate_error = mismatch_engine
        .evaluate("ls -la", ShellDialect::Bash)
        .expect_err("empty schema context must reject the supplied syntax context");
    match &check_error {
        AbaloneError::CedarSpec(message) => {
            assert!(message.contains("cedar_syntax_request"), "{message}");
            assert!(message.contains("not valid for"), "{message}");
        }
        other => panic!("expected CedarSpec request error, got {other:?}"),
    }
    assert_eq!(check_error, evaluate_error);

    // A matching schema must validate the complete execute and syntax context
    // and allow the command under the permit-all policy.
    let matching_schema = r#"
namespace Abalone {
  entity Principal;
  entity Command;
  entity Shell;
  action "execute" appliesTo {
    principal: [Principal],
    resource: [Command],
    context: {
      dialect: String,
      program: String,
      effective_program: String,
      delegated_program: String,
      remote_hosts: Set<String>,
      intent: String,
      intents: Set<String>,
      tags: Set<String>,
      verbs: Set<String>,
      family: String,
      flavor: String,
      environment_flavor: String,
      effects: Set<String>,
      affected_paths: Set<String>,
      affected_path_ancestors: Set<String>,
      file_names: Set<String>,
      affected_ports: Set<Long>,
      network_targets: Set<String>,
      network_operations: Set<String>,
      domains: Set<String>,
      ip_addresses: Set<String>,
      network_raw_operands: Set<String>,
      has_network: Bool,
      has_dns: Bool,
      has_network_send: Bool,
      has_network_receive: Bool,
      has_network_listen: Bool,
      has_port_bind: Bool,
      has_file_write: Bool,
      has_block_device_write: Bool,
      has_git_push_rewrite: Bool,
      has_truncate: Bool,
      has_file_delete: Bool,
      has_unknown: Bool,
      flags: Set<String>,
      args: Set<String>,
      arg_count: Long,
      variables: Set<String>,
      env_keys: Set<String>,
      redirect_targets: Set<String>,
      has_pipe: Bool,
      has_conditional: Bool,
      has_redirect: Bool,
      has_write_redirect: Bool,
      has_variable: Bool,
      has_command_sub: Bool,
      in_subshell: Bool,
      in_background: Bool,
      risk_score: Long,
      canonical_operations: Set<String>,
      canonical_operators: Set<String>,
      canonical_unresolved: Bool,
      canonical_incomplete: Bool,
      canonical_matches: Set<{
        operation: String,
        operator: String,
        program: String,
        delegated_program: String
      }>,
      canonical_target_matches: Set<{
        operation: String,
        operator: String,
        target: String
      }>,
      canonical_operation_targets: Set<{
        operation: String,
        target: String
      }>,
      network_request_records: Set<{
        program: String,
        delegated_program: String,
        host: String,
        method: String,
        direction: String,
        url: String,
        url_length: Long,
        unresolved: Bool
      }>,
      network_request_matches: Set<{
        program: String,
        delegated_program: String,
        host: String,
        method: String,
        direction: String
      }>,
      network_payload_records: Set<{
        program: String,
        delegated_program: String,
        host: String,
        method: String,
        direction: String,
        payload: String,
        source: String
      }>,
      network_payload_matches: Set<{
        program: String,
        delegated_program: String,
        payload: String,
        source: String
      }>,
      network_directions: Set<String>,
      network_payloads: Set<String>,
      network_url_lengths: Set<Long>,
      network_max_url_length: Long,
      network_request_count: Long,
      network_incomplete: Bool
    }
  };
  action "syntax" appliesTo {
    principal: [Principal],
    resource: [Shell],
    context: {
      dialect: String,
      statement_count: Long,
      has_pipe: Bool,
      has_and_or: Bool,
      has_if: Bool,
      has_loop: Bool,
      has_case: Bool,
      has_function: Bool,
      has_arithmetic: Bool,
      has_extended_test: Bool,
      has_process_sub: Bool,
      has_heredoc: Bool,
      has_subshell: Bool,
      has_brace_group: Bool,
      has_background: Bool,
      has_negation: Bool,
      has_variable: Bool,
      has_command_sub: Bool,
      has_redirect: Bool
    }
  };
}
"#;
    let matching_spec = ValidationSpec::from_policy(policy)
        .with_schema(matching_schema)
        .with_entities_json("[]")
        .with_principal(r#"Abalone::Principal::"harness""#);
    let matching_engine =
        Abalone::new(matching_spec.clone()).expect("matching schema should parse and load");
    let checked = matching_engine
        .check("ls -la", ShellDialect::Bash)
        .expect("matching schema request should validate");
    let evaluated = matching_engine
        .evaluate("ls -la", ShellDialect::Bash)
        .expect("matching schema request should validate");
    assert!(checked.allowed);
    assert!(checked.violations.is_empty());
    assert!(checked.reasons.is_empty());
    assert_eq!(checked.allowed, evaluated.allowed);
    assert_eq!(checked.reasons, evaluated.reasons);
    assert_decision_invariants(
        &matching_spec,
        "ls -la",
        ShellDialect::Bash,
        IntentHints::default(),
    );

    let no_entities = ValidationSpec::from_policy(policy).with_entities_json("[]");
    let engine = Abalone::new(no_entities).expect("empty entity list should compile");
    assert!(engine.check("ls -la", ShellDialect::Bash).unwrap().allowed);
}

#[test]
fn property_dns_target_facts_preserve_dns_specific_classification() {
    let queries = [
        ("_dmarc.example.org", true),
        ("_sip._tcp.example.org", true),
        ("_domainkey.example.org", true),
        ("example.com", true),
        ("192.0.2.53", false),
        ("2001:db8::53", false),
    ];
    let policy = format!(
        "{}{}",
        annotated_rule(
            "permit",
            "execute",
            Some("allow-all"),
            None,
            None,
            None,
            None
        ),
        annotated_rule(
            "forbid",
            "execute",
            Some("deny-dig"),
            Some("DNS resolution is blocked"),
            None,
            None,
            Some("context.program == \"dig\"")
        )
    );
    let spec = ValidationSpec::from_policy(policy);
    let engine = spec_engine(&spec);
    run_property(
        "property_dns_target_facts_preserve_dns_specific_classification",
        0xab_a1_0e_0b,
        90,
        |rng| {
            let (query, underscore_domain) = *rng.pick(&queries);
            let style = rng.below(3);
            let script = match style {
                0 => format!("dig {query} TXT"),
                1 => format!("dig -q {query}"),
                _ => format!("dig --query={query}"),
            };
            (script, query, underscore_domain)
        },
        |(script, query, domain_expected)| {
            let syntax = parse_script(script, ShellDialect::Bash).expect("dig script should parse");
            let program =
                lower_to_intent_with_hints(&syntax, ShellDialect::Bash, IntentHints::default());
            assert_eq!(program.intents.len(), 1, "{script:?}");
            let intent = &program.intents[0];
            let mut dns_domains = Vec::new();
            let mut dns_ips = Vec::new();
            for kind in &intent.intents {
                if let IntentKind::DnsResolve {
                    domains,
                    ip_addresses,
                    ..
                } = kind
                {
                    dns_domains.extend(domains.iter().cloned());
                    dns_ips.extend(ip_addresses.iter().cloned());
                }
            }
            if *domain_expected {
                assert!(
                    dns_domains.contains(&query.to_string()),
                    "{script:?}: DnsResolve domains {dns_domains:?}"
                );
                assert!(!dns_ips.contains(&query.to_string()));
            } else {
                assert!(
                    dns_ips.contains(&query.to_string()),
                    "{script:?}: DnsResolve ips {dns_ips:?}"
                );
            }
            let evaluation = engine
                .evaluate(script, ShellDialect::Bash)
                .expect("dig script should evaluate");
            assert!(!evaluation.allowed);
            let command = &evaluation.commands[0];
            let reason = &command.reasons[0];
            assert_eq!(reason.code, ReasonCode::ExecuteForbid);
            assert_eq!(reason.matched_policy_ids, vec!["deny-dig".to_string()]);
            assert_eq!(reason.facts.targets.len(), intent.network_targets().len());
            for target in &reason.facts.targets {
                if dns_ips.contains(&target.value) {
                    assert_eq!(
                        target.kind,
                        NetworkTargetKind::IpAddress,
                        "DNS IP target misclassified: {target:?}"
                    );
                } else if dns_domains.contains(&target.value) {
                    assert_eq!(
                        target.kind,
                        NetworkTargetKind::Domain,
                        "DNS domain target misclassified: {target:?}"
                    );
                }
            }
            let expected_kind = if *domain_expected {
                NetworkTargetKind::Domain
            } else {
                NetworkTargetKind::IpAddress
            };
            assert!(
                reason
                    .facts
                    .targets
                    .iter()
                    .any(|target| { target.kind == expected_kind && target.value == *query }),
                "{script:?}: expected {expected_kind:?} target for {query}, got {:?}",
                reason.facts.targets
            );
            assert_decision_invariants(&spec, script, ShellDialect::Bash, IntentHints::default());
        },
    );
}

#[test]
fn property_canonical_graph_invariants_match_lean_canonical_flow() {
    const COMMANDS: &[&str] = &[
        "echo hi",
        "cat file.txt",
        "tee out.txt",
        "rm -f tmp.txt",
        "printf x",
    ];
    const SUFFIXES: &[&str] = &[
        "",
        " | cat",
        " |& cat",
        " > out.txt",
        " >> out.txt",
        " >| out.txt",
        " <> io.txt",
        " 2>&1",
        " 2>&-",
        " <<< hi",
    ];
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let spec = ValidationSpec::from_policy(policy);
    let engine = spec_engine(&spec);
    let correlated_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.canonical_matches.contains({
                operation: "write",
                operator: ">",
                program: "cat",
                delegated_program: ""
            })
        };
    "#;
    let correlated_spec = ValidationSpec::from_policy(correlated_policy);
    let correlated_engine = spec_engine(&correlated_spec);
    run_property(
        "property_canonical_graph_invariants_match_lean_canonical_flow",
        0xab_a1_0e_0c,
        120,
        |rng| {
            let first = format!("{}{}", rng.pick(COMMANDS), rng.pick(SUFFIXES));
            if rng.chance(1, 2) {
                format!("{first}; {}{}", rng.pick(COMMANDS), rng.pick(SUFFIXES))
            } else {
                first
            }
        },
        |script| {
            let syntax = parse_script(script, ShellDialect::Bash)
                .unwrap_or_else(|error| panic!("{script:?}: {error}"));
            let program =
                lower_to_intent_with_hints(&syntax, ShellDialect::Bash, IntentHints::default());
            let repeated =
                lower_to_intent_with_hints(&syntax, ShellDialect::Bash, IntentHints::default());
            assert_eq!(
                program.canonical, repeated.canonical,
                "determinism: {script:?}"
            );

            for (index, occurrence) in program.canonical.occurrences().iter().enumerate() {
                assert_eq!(occurrence.id, index, "{script:?}");
                if let Some(parent) = occurrence.parent {
                    assert!(parent < program.canonical.occurrences().len(), "{script:?}");
                }
            }
            for edge in program.canonical.edges() {
                assert!(
                    edge.source < program.canonical.endpoints().len(),
                    "{script:?}"
                );
                assert!(
                    edge.target < program.canonical.endpoints().len(),
                    "{script:?}"
                );
                assert!(
                    edge.provenance < program.canonical.provenance().len(),
                    "{script:?}"
                );
                let fact = program.canonical.edge_fact(edge);
                assert_eq!(fact.relation, edge.operation.as_str(), "{script:?}");
                assert!(!fact.relation.is_empty(), "{script:?}");
                if edge.operation == CanonicalOperation::Write {
                    assert!(
                        fact.access == "write"
                            || fact.access == "append"
                            || fact.access == "clobber"
                            || fact.access == "read_write",
                        "{script:?}: unexpected write access {fact:?}"
                    );
                }
            }

            let evaluation = engine.evaluate(script, ShellDialect::Bash).unwrap();
            assert_eq!(
                evaluation.commands.len(),
                program.intents.len(),
                "{script:?}"
            );
            let mut correlated_match = false;
            for (command_index, (command, intent)) in
                evaluation.commands.iter().zip(&program.intents).enumerate()
            {
                assert_eq!(command.program, intent.program, "{script:?}");
                let view = program.canonical.command_view(command_index);
                assert_eq!(command.canonical, view, "{script:?}");
                correlated_match |= view.edges.iter().any(|edge| {
                    edge.relation == "write"
                        && edge.operator == ">"
                        && edge.program == "cat"
                        && edge.delegated_program.is_empty()
                });
                let facts = DecisionFacts::for_command_in_program(intent, &program, command_index);
                assert_eq!(facts.canonical_edges, Some(view.edges), "{script:?}");
                assert_eq!(facts.provenance, Some(view.provenance), "{script:?}");
                if command.canonical.operations.iter().any(|op| op == "write") {
                    assert!(
                        command
                            .canonical
                            .edges
                            .iter()
                            .any(|edge| edge.relation == "write"),
                        "{script:?}"
                    );
                }
            }
            let correlated = correlated_engine.check(script, ShellDialect::Bash).unwrap();
            assert_eq!(
                correlated.allowed, !correlated_match,
                "correlated canonical match policy mismatch for {script:?}"
            );

            // Incomplete/possible routes always surface through the same
            // policy-visible flag as `context.canonical_incomplete`.
            if program.canonical.incomplete {
                assert!(program
                    .intents
                    .iter()
                    .enumerate()
                    .all(|(index, _)| program.canonical.command_view(index).incomplete));
            }
        },
    );
}

#[test]
fn property_canonical_budget_overflow_is_policy_visible_unknown() {
    run_property(
        "property_canonical_budget_overflow_is_policy_visible_unknown",
        0xab_a1_0e_0d,
        1,
        |_| vec![":"; 21_200].join(" | "),
        |script| {
            let syntax = parse_script(script, ShellDialect::Sh).expect("pipeline parses");
            let program =
                lower_to_intent_with_hints(&syntax, ShellDialect::Sh, IntentHints::default());
            assert_eq!(program.canonical.occurrences().len(), 21_200);
            assert!(program.canonical.incomplete);
            assert!(program.intents.iter().any(|intent| {
                intent.effects.iter().any(|effect| {
                    matches!(
                        effect,
                        abalone::Effect::Unknown { reason }
                            if reason.contains("canonical dataflow evidence")
                    )
                })
            }));
        },
    );
}
