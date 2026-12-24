//! Structured decision reasons shared by check and evaluation results.
//!
//! This module mirrors the Lean model in `lean/AbaloneProofs/DecisionReasons.lean`.
//! Generated reason codes, categories, structured facts, and deterministically
//! determined matched policy IDs are kept separate from author-supplied Cedar
//! annotations (`@reason`, `@explanation`, `@advice`).  `DecisionReason`
//! summaries are derived only from generated codes and facts.

use std::collections::HashSet;
use std::fmt;
use std::hash::Hash;

use abalone_intent::intent::{
    CanonicalCommandView, CommandIntent, Effect, IntentKind, IntentProgram,
};
pub use abalone_intent::intent::{CanonicalEdgeFact, ProvenanceFact};
use abalone_intent::{
    classify_network_target, sanitize_program_label, CommandTag, NetworkTargetKind,
};
use abalone_syntax::ir::ShellDialect;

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

/// A classified network target fact retained for structured reasons.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetworkTarget {
    pub kind: NetworkTargetKind,
    pub value: String,
}

/// Structured Layer 1 syntax facts for syntax-policy reasons.
///
/// Mirrors the syntax features exposed to Cedar `Action::"syntax"` checks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SyntaxFacts {
    pub dialect: ShellDialect,
    pub statement_count: usize,
    pub has_pipe: bool,
    pub has_and_or: bool,
    pub has_if: bool,
    pub has_loop: bool,
    pub has_case: bool,
    pub has_function: bool,
    pub has_arithmetic: bool,
    pub has_extended_test: bool,
    pub has_process_sub: bool,
    pub has_heredoc: bool,
    pub has_subshell: bool,
    pub has_brace_group: bool,
    pub has_background: bool,
    pub has_negation: bool,
    pub has_variable: bool,
    pub has_command_sub: bool,
    pub has_redirect: bool,
}

impl SyntaxFacts {
    /// Active syntax feature names in Cedar syntax-context order.
    #[must_use]
    pub fn active_features(&self) -> Vec<&'static str> {
        let mut active = Vec::new();
        for (enabled, name) in [
            (self.has_pipe, "has_pipe"),
            (self.has_and_or, "has_and_or"),
            (self.has_if, "has_if"),
            (self.has_loop, "has_loop"),
            (self.has_case, "has_case"),
            (self.has_function, "has_function"),
            (self.has_arithmetic, "has_arithmetic"),
            (self.has_extended_test, "has_extended_test"),
            (self.has_process_sub, "has_process_sub"),
            (self.has_heredoc, "has_heredoc"),
            (self.has_subshell, "has_subshell"),
            (self.has_brace_group, "has_brace_group"),
            (self.has_background, "has_background"),
            (self.has_negation, "has_negation"),
            (self.has_variable, "has_variable"),
            (self.has_command_sub, "has_command_sub"),
            (self.has_redirect, "has_redirect"),
        ] {
            if enabled {
                active.push(name);
            }
        }
        active
    }
}

/// Structured facts relevant to a failing check.
///
/// Raw fields intentionally retain the same values exposed by the existing IR
/// and Cedar context contracts, including raw network targets and raw Cedar
/// evaluation diagnostics; generated summaries avoid embedding raw details.
/// `syntax` carries structured Layer 1 syntax facts for syntax reasons.
/// `canonical_edges` and `provenance` carry the command's canonical dataflow
/// facts for execute reasons and are `None` for syntax/risk reasons or when
/// facts are built without an [`IntentProgram`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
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
    pub syntax: Option<SyntaxFacts>,
}

impl DecisionFacts {
    /// Derive structured command facts from a lowered [`CommandIntent`]
    /// without per-command canonical graph facts.
    #[must_use]
    pub fn for_command(intent: &CommandIntent) -> Self {
        Self::for_command_with_canonical(intent, None)
    }

    /// Derive structured command facts including the command's canonical
    /// read/write/stream edge facts and provenance from `program`.
    #[must_use]
    pub fn for_command_in_program(
        intent: &CommandIntent,
        program: &IntentProgram,
        command_index: usize,
    ) -> Self {
        let view = program.canonical.command_view(command_index);
        Self::for_command_with_canonical(intent, Some(view))
    }

    /// Derive structured facts reusing an already-materialized canonical view.
    #[must_use]
    pub(crate) fn for_command_with_view(
        intent: &CommandIntent,
        view: &CanonicalCommandView,
    ) -> Self {
        let mut facts = Self::for_command_with_canonical(intent, None);
        facts.canonical_edges = Some(view.edges.clone());
        facts.provenance = Some(view.provenance.clone());
        facts
    }

    fn for_command_with_canonical(
        intent: &CommandIntent,
        canonical: Option<CanonicalCommandView>,
    ) -> Self {
        let effects = intent
            .effect_categories()
            .into_iter()
            .map(str::to_string)
            .collect();
        let affected_paths = intent.affected_paths();
        // Preserve DNS-specific classification from `DnsResolve` intents.
        // Owner names such as `_dmarc.example.org` are valid DNS query
        // domains, but the generic raw-target classifier treats them as host
        // aliases.  Lookup the explicit DNS domains/IPs first, then fall back
        // to generic classification for other raw network targets.
        let mut dns_domains: HashSet<&str> = HashSet::new();
        let mut dns_ips: HashSet<&str> = HashSet::new();
        for kind in &intent.intents {
            if let IntentKind::DnsResolve {
                domains,
                ip_addresses,
                ..
            } = kind
            {
                for domain in domains {
                    dns_domains.insert(domain.as_str());
                }
                for ip in ip_addresses {
                    dns_ips.insert(ip.as_str());
                }
            }
        }
        let targets = intent
            .network_targets()
            .into_iter()
            .map(|value| {
                let kind = if dns_ips.contains(value.as_str()) {
                    NetworkTargetKind::IpAddress
                } else if dns_domains.contains(value.as_str()) {
                    NetworkTargetKind::Domain
                } else {
                    classify_network_target(&value)
                };
                NetworkTarget { kind, value }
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
        let (canonical_edges, provenance) = match canonical {
            Some(view) => (Some(view.edges), Some(view.provenance)),
            None => (None, None),
        };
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
            canonical_edges,
            provenance,
            risk_score: None,
            risk_threshold: None,
            evaluation_diagnostic: None,
            syntax: None,
        }
    }

    /// Approximate retained bytes of canonical edge/provenance facts, used to
    /// charge independently retained reason copies against one aggregate view
    /// materialization budget.
    #[must_use]
    pub fn canonical_retained_bytes(&self) -> usize {
        let edges = self.canonical_edges.as_ref().map_or(0, |edges| {
            edges
                .iter()
                .map(CanonicalEdgeFact::retained_bytes)
                .sum::<usize>()
        });
        let provenance = self.provenance.as_ref().map_or(0, |facts| {
            facts
                .iter()
                .map(ProvenanceFact::retained_bytes)
                .sum::<usize>()
        });
        edges.saturating_add(provenance)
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
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
/// Raw targets, paths, ports, domains, unknown evidence, and raw Cedar
/// evaluation diagnostic text are intentionally not embedded in summaries.
/// Program labels are sanitized for URL/credential display and bounded via
/// [`sanitize_program_label`]; raw values remain in `DecisionFacts`.  Author
/// annotations never alter the generated summary.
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
            let program = facts
                .program
                .as_deref()
                .map_or_else(|| "<script>".to_string(), sanitize_program_label);
            format!("`{program}` {}", code.describe())
        }
    }
}

/// Collect reasons deterministically: stable sort by generated-code rank, then
/// order-preserving deduplication with hash-backed membership.
#[must_use]
pub fn normalize_reasons(mut reasons: Vec<DecisionReason>) -> Vec<DecisionReason> {
    // `sort_by_key` is stable, preserving relative order among equal ranks.
    reasons.sort_by_key(|reason| reason.code.rank());
    let keep = {
        let mut seen: HashSet<&DecisionReason> = HashSet::with_capacity(reasons.len());
        reasons
            .iter()
            .map(|reason| seen.insert(reason))
            .collect::<Vec<_>>()
    };
    let mut normalized = Vec::with_capacity(reasons.len());
    for (reason, keep) in reasons.into_iter().zip(keep) {
        if keep {
            normalized.push(reason);
        }
    }
    normalized
}

fn dedup_preserving_order<T: Clone + Eq + Hash>(values: Vec<T>) -> Vec<T> {
    let mut seen = HashSet::with_capacity(values.len());
    let mut deduped = Vec::with_capacity(values.len());
    for value in values {
        if seen.insert(value.clone()) {
            deduped.push(value);
        }
    }
    deduped
}
