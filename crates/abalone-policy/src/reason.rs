//! Structured decision reasons shared by check and evaluation results.
//!
//! This module mirrors the Lean model in `lean/AbaloneProofs/DecisionReasons.lean`.
//! Generated reason codes, categories, structured facts, and deterministically
//! determined matched policy IDs are kept separate from author-supplied Cedar
//! annotations (`@reason`, `@explanation`, `@advice`).  `DecisionReason`
//! summaries are derived only from generated codes and facts.

use std::fmt;

use abalone_intent::intent::{CommandIntent, Effect, IntentKind};
use abalone_intent::{
    classify_network_target, display_program_label, CommandTag, NetworkTargetKind,
};

/// Generated decision-reason codes.
///
/// Each code distinguishes the failing check rather than the rendered Cedar
/// violation rule alone.  For compatibility, `ValidationViolation.rule`
/// remains `cedar_deny` for both execute forbids and execute missing-permit
/// denials, while the structured reason code distinguishes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonCode {
    /// Execute check denied by a matching Cedar `forbid`.
    ExecuteForbid,
    /// Execute check default-denied with no matching `permit`.
    ExecuteNoMatchingPermit,
    /// Execute check failed closed on a Cedar evaluation diagnostic.
    ExecuteEvaluationDiagnostic,
    /// Script risk exceeded the configured `max_risk_score`.
    RiskThresholdExceeded,
    /// Syntax check denied by a matching Cedar `forbid`.
    SyntaxForbid,
    /// Syntax check denied because `require_syntax_permit` was enabled and no
    /// `permit` matched.
    SyntaxNoMatchingPermit,
    /// Syntax check failed closed on a Cedar evaluation diagnostic.
    SyntaxEvaluationDiagnostic,
}

impl ReasonCode {
    /// All generated reason codes in canonical rank order.
    pub const ALL: [ReasonCode; 7] = [
        ReasonCode::SyntaxForbid,
        ReasonCode::SyntaxNoMatchingPermit,
        ReasonCode::SyntaxEvaluationDiagnostic,
        ReasonCode::ExecuteForbid,
        ReasonCode::ExecuteNoMatchingPermit,
        ReasonCode::ExecuteEvaluationDiagnostic,
        ReasonCode::RiskThresholdExceeded,
    ];

    /// Stable machine-readable code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReasonCode::ExecuteForbid => "cedar_deny",
            ReasonCode::ExecuteNoMatchingPermit => "cedar_no_matching_permit",
            ReasonCode::ExecuteEvaluationDiagnostic => "cedar_evaluation",
            ReasonCode::RiskThresholdExceeded => "risk_threshold",
            ReasonCode::SyntaxForbid => "cedar_syntax_deny",
            ReasonCode::SyntaxNoMatchingPermit => "cedar_syntax_no_matching_permit",
            ReasonCode::SyntaxEvaluationDiagnostic => "cedar_syntax_evaluation",
        }
    }

    /// Deterministic human-facing category for this generated code.
    #[must_use]
    pub const fn category(self) -> ReasonCategory {
        match self {
            ReasonCode::ExecuteForbid => ReasonCategory::CedarForbid,
            ReasonCode::ExecuteNoMatchingPermit => ReasonCategory::NoMatchingPermit,
            ReasonCode::ExecuteEvaluationDiagnostic => ReasonCategory::CedarEvaluationDiagnostic,
            ReasonCode::RiskThresholdExceeded => ReasonCategory::RiskThresholdExceeded,
            ReasonCode::SyntaxForbid | ReasonCode::SyntaxNoMatchingPermit => {
                ReasonCategory::SyntaxPolicyViolation
            }
            ReasonCode::SyntaxEvaluationDiagnostic => ReasonCategory::CedarEvaluationDiagnostic,
        }
    }

    /// Deterministic ordering rank: syntax checks, execute checks, then risk.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            ReasonCode::SyntaxForbid => 0,
            ReasonCode::SyntaxNoMatchingPermit => 1,
            ReasonCode::SyntaxEvaluationDiagnostic => 2,
            ReasonCode::ExecuteForbid => 3,
            ReasonCode::ExecuteNoMatchingPermit => 4,
            ReasonCode::ExecuteEvaluationDiagnostic => 5,
            ReasonCode::RiskThresholdExceeded => 6,
        }
    }

    /// Short deterministic description used in generated summaries.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            ReasonCode::ExecuteForbid => "denied by Cedar forbid",
            ReasonCode::ExecuteNoMatchingPermit => "denied (no matching permit policy)",
            ReasonCode::ExecuteEvaluationDiagnostic => "denied by Cedar evaluation diagnostic",
            ReasonCode::RiskThresholdExceeded => "denied (risk threshold exceeded)",
            ReasonCode::SyntaxForbid => "syntax denied by Cedar policy",
            ReasonCode::SyntaxNoMatchingPermit => "syntax denied (no matching permit policy)",
            ReasonCode::SyntaxEvaluationDiagnostic => {
                "syntax denied by Cedar evaluation diagnostic"
            }
        }
    }
}

impl fmt::Display for ReasonCode {
    // Render the stable code string.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Human-facing category classification for generated reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonCategory {
    /// Execute check denied by a matching Cedar `forbid`.
    CedarForbid,
    /// Execute check denied because no `permit` matched.
    NoMatchingPermit,
    /// Cedar policy evaluation diagnostic for syntax or execute.
    CedarEvaluationDiagnostic,
    /// Configured risk threshold exceeded.
    RiskThresholdExceeded,
    /// Syntax policy check denied by forbid or a missing required permit.
    SyntaxPolicyViolation,
}

impl ReasonCategory {
    /// Stable machine-readable category string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReasonCategory::CedarForbid => "cedar_forbid",
            ReasonCategory::NoMatchingPermit => "no_matching_permit",
            ReasonCategory::CedarEvaluationDiagnostic => "cedar_evaluation_diagnostic",
            ReasonCategory::RiskThresholdExceeded => "risk_threshold_exceeded",
            ReasonCategory::SyntaxPolicyViolation => "syntax_policy_violation",
        }
    }
}

impl fmt::Display for ReasonCategory {
    // Render the stable category string.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Future canonical dataflow edge fact (issue #7 extension point).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalEdgeFact {
    pub source: String,
    pub relation: String,
    pub target: String,
}

/// Provenance fact (issue #7 extension point).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceFact {
    pub origin: String,
    pub detail: String,
}

/// A classified network target fact retained for structured reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkTarget {
    pub kind: NetworkTargetKind,
    pub value: String,
}

/// Structured facts relevant to a failing check.
///
/// Raw fields intentionally retain the same values exposed by the existing IR
/// and Cedar context contracts, including raw network targets; generated
/// summaries avoid embedding raw target/path details.  `canonical_edges` and
/// `provenance` are reserved extension points for issue #7 and are currently
/// absent (`None`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecisionFacts {
    pub program: Option<String>,
    pub delegated_program: Option<String>,
    pub intents: Vec<IntentKind>,
    pub tags: Vec<CommandTag>,
    pub effects: Vec<String>,
    pub affected_paths: Vec<String>,
    pub targets: Vec<NetworkTarget>,
    pub affected_ports: Vec<u16>,
    pub domains: Vec<String>,
    pub unknown_evidence: Vec<String>,
    pub canonical_edges: Option<Vec<CanonicalEdgeFact>>,
    pub provenance: Option<Vec<ProvenanceFact>>,
    pub risk_score: Option<u8>,
    pub risk_threshold: Option<u8>,
    pub evaluation_diagnostic: Option<String>,
}

impl DecisionFacts {
    /// Derive structured command facts from a lowered [`CommandIntent`].
    #[must_use]
    pub fn for_command(intent: &CommandIntent) -> Self {
        let effects = intent
            .effect_categories()
            .into_iter()
            .map(str::to_string)
            .collect();
        let affected_paths = intent.affected_paths();
        let targets = intent
            .network_targets()
            .into_iter()
            .map(|value| NetworkTarget {
                kind: classify_network_target(&value),
                value,
            })
            .collect();
        let affected_ports = intent.affected_ports();
        let domains = intent.network_domains();
        let unknown_evidence = dedup_preserving_order(
            intent
                .effects
                .iter()
                .filter_map(|effect| match effect {
                    Effect::Unknown { reason } => Some(reason.clone()),
                    _ => None,
                })
                .collect(),
        );
        Self {
            program: Some(intent.program.clone()),
            delegated_program: intent.delegated_program.clone(),
            intents: intent.intents.clone(),
            tags: intent.tags().iter().collect(),
            effects,
            affected_paths,
            targets,
            affected_ports,
            domains,
            unknown_evidence,
            canonical_edges: None,
            provenance: None,
            risk_score: None,
            risk_threshold: None,
            evaluation_diagnostic: None,
        }
    }

    /// Whether the facts carry unknown-analysis evidence (supporting context,
    /// not a reason code by itself).
    #[must_use]
    pub fn has_unknown(&self) -> bool {
        !self.unknown_evidence.is_empty()
    }
}

/// Author-supplied Cedar explanation annotations on a matched policy.
///
/// These are stored separately from generated codes, facts, summaries, and
/// deterministically determined matched policy IDs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthorAnnotations {
    pub reason: Option<String>,
    pub explanation: Option<String>,
    pub advice: Option<String>,
}

impl AuthorAnnotations {
    /// Ordered non-empty author texts: `@reason`, `@explanation`, then `@advice`.
    #[must_use]
    pub fn texts(&self) -> Vec<String> {
        [
            self.reason.as_ref(),
            self.explanation.as_ref(),
            self.advice.as_ref(),
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect()
    }

    /// Whether any author explanation text is present.
    #[must_use]
    pub fn has_text(&self) -> bool {
        self.reason.is_some() || self.explanation.is_some() || self.advice.is_some()
    }
}

/// A structured decision reason for one actual failed check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionReason {
    /// Generated code for the failing check.
    pub code: ReasonCode,
    /// Structured facts relevant to the check.
    pub facts: DecisionFacts,
    /// Summary derived only from the generated code and structured facts.
    pub summary: String,
    /// Deterministically determined matched policy IDs (forbid policies only
    /// for forbid reasons; empty for missing-permit, diagnostic, and risk).
    pub matched_policy_ids: Vec<String>,
    /// Author-supplied annotations from matched policies, stored separately
    /// from the generated reason core.
    pub annotations: Vec<AuthorAnnotations>,
}

impl DecisionReason {
    /// Construct a reason whose summary is derived from `code` and `facts`.
    #[must_use]
    pub fn new(
        code: ReasonCode,
        facts: DecisionFacts,
        matched_policy_ids: Vec<String>,
        annotations: Vec<AuthorAnnotations>,
    ) -> Self {
        let summary = build_summary(code, &facts);
        Self {
            code,
            facts,
            summary,
            matched_policy_ids: dedup_preserving_order(matched_policy_ids),
            annotations: dedup_preserving_order(annotations),
        }
    }

    /// Human-facing category derived from the generated code.
    #[must_use]
    pub const fn category(&self) -> ReasonCategory {
        self.code.category()
    }

    /// Ordered author explanation texts attached to this reason.
    #[must_use]
    pub fn explanation_texts(&self) -> Vec<String> {
        let mut texts = Vec::new();
        for annotations in &self.annotations {
            for text in annotations.texts() {
                if !texts.contains(&text) {
                    texts.push(text);
                }
            }
        }
        texts
    }
}

/// Build the deterministic generated summary for `code` from `facts` only.
///
/// Raw targets, paths, ports, domains, and unknown evidence are intentionally
/// not embedded in summaries; program labels use the existing bounded display
/// helper.  Author annotations never alter the generated summary.
#[must_use]
pub fn build_summary(code: ReasonCode, facts: &DecisionFacts) -> String {
    match code {
        ReasonCode::RiskThresholdExceeded => {
            let score = facts
                .risk_score
                .map_or_else(|| "?".to_string(), |value| value.to_string());
            let threshold = facts
                .risk_threshold
                .map_or_else(|| "?".to_string(), |value| value.to_string());
            format!("risk score {score} exceeds maximum allowed {threshold}")
        }
        _ => {
            let program = facts.program.as_deref().map_or_else(
                || "<script>".to_string(),
                |program| display_program_label(program).into_owned(),
            );
            let describe = code.describe();
            match &facts.evaluation_diagnostic {
                Some(diagnostic) => format!("`{program}` {describe}: {diagnostic}"),
                None => format!("`{program}` {describe}"),
            }
        }
    }
}

/// Collect reasons deterministically: stable sort by generated-code rank, then
/// order-preserving deduplication.
#[must_use]
pub fn normalize_reasons(mut reasons: Vec<DecisionReason>) -> Vec<DecisionReason> {
    // `sort_by_key` is stable, preserving relative order among equal ranks.
    reasons.sort_by_key(|reason| reason.code.rank());
    let mut normalized: Vec<DecisionReason> = Vec::with_capacity(reasons.len());
    for reason in reasons {
        if !normalized.contains(&reason) {
            normalized.push(reason);
        }
    }
    normalized
}

fn dedup_preserving_order<T: PartialEq>(values: Vec<T>) -> Vec<T> {
    let mut deduped = Vec::with_capacity(values.len());
    for value in values {
        if !deduped.contains(&value) {
            deduped.push(value);
        }
    }
    deduped
}
