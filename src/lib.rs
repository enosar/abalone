//! # abalone
//!
//! **Alpha notice:** `abalone` is currently in early alpha and **cannot be relied upon for
//! security yet**.
//!
//! `abalone` is a multi-instance Rust library for coding harnesses that:
//! 1. Parses `sh`, `bash`, `zsh`, `ash`, `ksh`, `mksh`, and `dash` scripts (with an environment/generic dialect
//!    hint) into **Layer 1 Syntax IR** ([`IrProgram`]).
//! 2. Lowers Syntax IR into **Layer 2 Intent IR** ([`IntentProgram`]), resolving built-ins,
//!    GNU/BSD coreutils, BusyBox applets, and external tools into standardized intents,
//!    effects, and normalized network targets.
//! 3. Scores command risk on a deterministic `0..=99` scale ([`RiskScore`]).
//! 4. Validates syntax and Intent IR against a Cedar policy specification ([`ValidationSpec`]).
//!
//! It is a static safety checker only: it determines whether a command is safe to execute
//! and does not generate, escape, assemble, or execute shell commands.
//!
//! The implementation is split into workspace sub-crates (`abalone-syntax`,
//! `abalone-intent`, `abalone-scorer`, `abalone-policy`) with this crate providing the
//! stable facade and [`Abalone`] API.

pub mod cedar_engine {
    //! Cedar policy validation types and structured decision reasons.

    pub use abalone_policy::{
        normalize_reasons, AuthorAnnotations, CanonicalEdgeFact, DecisionFacts, DecisionReason,
        NetworkTarget, ProvenanceFact, ReasonCategory, ReasonCode, SyntaxFacts, ValidationSpec,
    };
}
pub mod error;

pub use abalone_intent::{catalog, coreutils, intent};
pub use abalone_scorer as scorer;
pub use abalone_syntax::{ir, parser};

use abalone_policy::CedarValidator;

pub use abalone_intent::catalog::CommandTagSet;
pub use abalone_intent::{
    classify_network_target, CommandTag, EnvironmentFlavor, IntentHints, IntentVerb,
    NetworkOperation, NetworkTargetKind,
};
pub use coreutils::{classify_command, CommandProfile, CoreutilFamily};
pub use error::{AbaloneError, ParseError, ValidationViolation};
pub use intent::{
    build_history_analysis, lower_to_intent, lower_to_intent_with_hints,
    network_request_model_inventory, CanonicalAccessMode, CanonicalCertainty, CanonicalCommandView,
    CanonicalEdge, CanonicalEdgeFact, CanonicalEndpoint, CanonicalEndpointKind, CanonicalGraph,
    CanonicalMatchRecord, CanonicalOccurrence, CanonicalOccurrenceKind, CanonicalOperation,
    CanonicalOutputAccess, CanonicalProjection, CanonicalProjectionReport, CanonicalProvenance,
    CanonicalTargetMatchRecord, CanonicalViewBudget, CommandHistoryFacts, CommandIntent, Effect,
    EndpointId, HistoryAnalysis, HistoryEdgeFact, HistoryNetworkRequestMatch, IntentKind,
    IntentProgram, NetworkPayloadCategory, NetworkRequestDirection, NetworkRequestOccurrence,
    OccurrenceId, PriorCommandInput, PriorPathState, ProvenanceFact, ProvenanceId, RedirectIntent,
};
pub use ir::{
    DynamicExpression, DynamicKind, EnvAssignment, IrCase, IrCaseArm, IrCommand, IrFor, IrFunction,
    IrIf, IrList, IrListOp, IrLoop, IrPipeline, IrPipelineElement, IrPipelineOp, IrProgram,
    IrRedirect, IrRepeat, IrStatement, IrTrap, IrWord, IrWordPart, RedirectKind, ShellDialect,
    SourceSpan, TrapAction, VarExpansion, VarModifier, IR_VERSION,
};
pub use parser::parse_script;
pub use scorer::{
    score_intent_program, RiskAxes, RiskAxis, RiskEvidence, RiskFactor, RiskLevel, RiskScore,
};

pub use cedar_engine::{
    normalize_reasons, AuthorAnnotations, DecisionFacts, DecisionReason, NetworkTarget,
    ReasonCategory, ReasonCode, SyntaxFacts, ValidationSpec,
};

/// Result of checking a shell command against an [`Abalone`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub allowed: bool,
    pub risk: RiskScore,
    pub intent_ir: IntentProgram,
    pub violations: Vec<ValidationViolation>,
    /// Structured generated reasons for actual failed checks, deterministically
    /// ordered and deduplicated. Empty when `allowed` is true.
    pub reasons: Vec<DecisionReason>,
    /// Human-friendly IDs of matched Cedar policies (`@id` annotation or
    /// generated Cedar policy id).
    pub policy_ids: Vec<String>,
    /// Author-supplied `@reason`/`@explanation`/`@advice` annotations from
    /// matched Cedar policies.
    pub explanations: Vec<String>,
    /// Optional symbolic history analysis when caller supplied prior commands.
    pub history: Option<HistoryAnalysis>,
}

/// Per-command evaluation showing what actions/effects a command will take and
/// whether Cedar allows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandEvaluation {
    pub program: String,
    pub family: CoreutilFamily,
    pub intents: Vec<IntentKind>,
    pub flavor: EnvironmentFlavor,
    pub tags: Vec<String>,
    pub effects: Vec<Effect>,
    pub actions: Vec<String>,
    pub affected_paths: Vec<String>,
    pub affected_ports: Vec<u16>,
    pub network_targets: Vec<String>,
    /// Ordered network request occurrences for this command.
    pub network_requests: Vec<NetworkRequestOccurrence>,
    /// Canonical read/write/stream facts and provenance for this command.
    pub canonical: CanonicalCommandView,
    /// Optional symbolic history facts for this command.
    pub history: Option<CommandHistoryFacts>,
    pub allowed: bool,
    pub violation: Option<ValidationViolation>,
    /// Structured generated reasons for this command's failed check. Empty
    /// when the command is allowed.
    pub reasons: Vec<DecisionReason>,
    /// Matched policy IDs for this command's Cedar decision.
    pub policy_ids: Vec<String>,
    /// Author-supplied explanations for this command's Cedar decision.
    pub explanations: Vec<String>,
}

/// Full evaluation of a script/command returned by [`Abalone::evaluate`], detailing
/// every command's actions, effects, risk score, and Cedar policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEvaluation {
    pub allowed: bool,
    pub dialect: ShellDialect,
    pub hints: IntentHints,
    pub risk: RiskScore,
    pub commands: Vec<CommandEvaluation>,
    pub all_actions: Vec<String>,
    pub syntax_violations: Vec<ValidationViolation>,
    /// Structured generated reasons aggregated across syntax, command, and
    /// risk-threshold checks, deterministically ordered and deduplicated.
    /// Empty when `allowed` is true.
    pub reasons: Vec<DecisionReason>,
    pub intent_ir: IntentProgram,
    /// Matched policy IDs aggregated across syntax and command decisions.
    pub policy_ids: Vec<String>,
    /// Author-supplied explanations aggregated across syntax and command decisions.
    pub explanations: Vec<String>,
    /// Optional symbolic history analysis when caller supplied prior commands.
    pub history: Option<HistoryAnalysis>,
}

/// A configurable, multi-instance Cedar-backed shell safety-check engine.
pub struct Abalone {
    validator: CedarValidator,
}

impl std::fmt::Debug for Abalone {
    // Format Abalone engine summary without exposing internal Cedar policy tables.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Abalone")
            .field("max_risk_score", &self.validator.max_risk_score())
            .finish_non_exhaustive()
    }
}

impl Abalone {
    /// Instantiate a new `Abalone` engine from a [`ValidationSpec`].
    ///
    /// Multiple independent instances may be created with different specs.
    pub fn new(spec: ValidationSpec) -> Result<Self, AbaloneError> {
        let validator = CedarValidator::new(&spec)?;
        Ok(Self { validator })
    }

    /// Convenience constructor from a Cedar policy string.
    pub fn from_cedar_policy(policy_src: impl Into<String>) -> Result<Self, AbaloneError> {
        Self::new(ValidationSpec::from_policy(policy_src))
    }

    /// Parse `script` into Syntax IR and Intent IR, score it (0–99), and evaluate
    /// whether it is safe to run under this instance's Cedar [`ValidationSpec`].
    pub fn check(&self, script: &str, dialect: ShellDialect) -> Result<CheckResult, AbaloneError> {
        self.check_with_hints(script, dialect, IntentHints::default())
    }

    /// Check `script` using explicit Layer 1/Layer 2 hints.
    pub fn check_with_hints(
        &self,
        script: &str,
        dialect: ShellDialect,
        hints: IntentHints,
    ) -> Result<CheckResult, AbaloneError> {
        self.check_with_hints_and_history_option(script, dialect, hints, None)
    }

    /// Check `script` with an explicit prior-command history. Passing an empty
    /// slice is an explicitly empty history; [`Self::check`] omits history
    /// entirely and leaves all history context fields absent.
    pub fn check_with_history(
        &self,
        script: &str,
        dialect: ShellDialect,
        history: &[String],
    ) -> Result<CheckResult, AbaloneError> {
        self.check_with_hints_and_history_option(
            script,
            dialect,
            IntentHints::default(),
            Some(history),
        )
    }

    /// Check `script` with explicit hints and prior-command history.
    pub fn check_with_hints_and_history(
        &self,
        script: &str,
        dialect: ShellDialect,
        hints: IntentHints,
        history: &[String],
    ) -> Result<CheckResult, AbaloneError> {
        self.check_with_hints_and_history_option(script, dialect, hints, Some(history))
    }

    fn check_with_hints_and_history_option(
        &self,
        script: &str,
        dialect: ShellDialect,
        hints: IntentHints,
        history: Option<&[String]>,
    ) -> Result<CheckResult, AbaloneError> {
        let syntax_ir = parse_script(script, dialect)?;
        let mut intent_ir = lower_to_intent_with_hints(&syntax_ir, dialect, hints);
        if let Some(history) = history {
            let prior = self.prior_history_inputs(history, dialect, hints);
            let mut analysis = build_history_analysis(&prior, &intent_ir);
            analysis.prior_command_count = history.len();
            intent_ir.history = Some(analysis);
        }
        let risk = score_intent_program(&intent_ir);

        let mut view_budget = CanonicalViewBudget::evaluation();
        let (mut violations, policy_ids, explanations) = self
            .validator
            .evaluate_with_feedback_budgeted(&syntax_ir, &intent_ir, &risk, &mut view_budget);
        reject_predecision_violation(&violations)?;

        if let Some(max) = self.validator.max_risk_score() {
            if risk.score() > max {
                violations.push(risk_threshold_violation(&risk, max));
            }
        }
        let retained_reason_bytes = violations
            .iter()
            .filter_map(|violation| violation.reason.as_ref())
            .map(|reason| reason.facts.canonical_retained_bytes())
            .sum::<usize>();
        if retained_reason_bytes > 0 && !view_budget.charge_bytes(retained_reason_bytes) {
            return Err(AbaloneError::CedarSpec(
                "canonical retained reason materialization budget exceeded".to_string(),
            ));
        }
        let reasons = normalize_reasons(
            violations
                .iter()
                .filter_map(|violation| violation.reason.as_deref().cloned())
                .collect(),
        );

        let history_snapshot = intent_ir.history.clone();
        Ok(CheckResult {
            allowed: violations.is_empty(),
            risk,
            intent_ir,
            violations,
            reasons,
            policy_ids,
            explanations,
            history: history_snapshot,
        })
    }

    /// Score `script` on a `0..=99` risk scale without enforcing Cedar policies.
    pub fn score(&self, script: &str, dialect: ShellDialect) -> Result<RiskScore, AbaloneError> {
        self.score_with_hints(script, dialect, IntentHints::default())
    }

    /// Score `script` using explicit Layer 1/Layer 2 hints.
    pub fn score_with_hints(
        &self,
        script: &str,
        dialect: ShellDialect,
        hints: IntentHints,
    ) -> Result<RiskScore, AbaloneError> {
        let syntax_ir = parse_script(script, dialect)?;
        let intent_ir = lower_to_intent_with_hints(&syntax_ir, dialect, hints);
        Ok(score_intent_program(&intent_ir))
    }

    /// Evaluate `script` and return a detailed [`ScriptEvaluation`] showing each
    /// command's annotated actions, effects (files, ports, network, etc.), risk score,
    /// and per-command Cedar policy decision.
    pub fn evaluate(
        &self,
        script: &str,
        dialect: ShellDialect,
    ) -> Result<ScriptEvaluation, AbaloneError> {
        self.evaluate_with_hints(script, dialect, IntentHints::default())
    }

    /// Evaluate `script` using explicit Layer 1/Layer 2 hints.
    pub fn evaluate_with_hints(
        &self,
        script: &str,
        dialect: ShellDialect,
        hints: IntentHints,
    ) -> Result<ScriptEvaluation, AbaloneError> {
        self.evaluate_with_hints_and_history_option(script, dialect, hints, None)
    }

    /// Evaluate `script` with an explicit prior-command history.
    pub fn evaluate_with_history(
        &self,
        script: &str,
        dialect: ShellDialect,
        history: &[String],
    ) -> Result<ScriptEvaluation, AbaloneError> {
        self.evaluate_with_hints_and_history_option(
            script,
            dialect,
            IntentHints::default(),
            Some(history),
        )
    }

    /// Evaluate `script` with explicit hints and prior-command history.
    pub fn evaluate_with_hints_and_history(
        &self,
        script: &str,
        dialect: ShellDialect,
        hints: IntentHints,
        history: &[String],
    ) -> Result<ScriptEvaluation, AbaloneError> {
        self.evaluate_with_hints_and_history_option(script, dialect, hints, Some(history))
    }

    fn evaluate_with_hints_and_history_option(
        &self,
        script: &str,
        dialect: ShellDialect,
        hints: IntentHints,
        history: Option<&[String]>,
    ) -> Result<ScriptEvaluation, AbaloneError> {
        let syntax_ir = parse_script(script, dialect)?;
        let mut intent_ir = lower_to_intent_with_hints(&syntax_ir, dialect, hints);
        if let Some(history) = history {
            let prior = self.prior_history_inputs(history, dialect, hints);
            let mut analysis = build_history_analysis(&prior, &intent_ir);
            analysis.prior_command_count = history.len();
            intent_ir.history = Some(analysis);
        }
        let risk = score_intent_program(&intent_ir);

        let (syntax_violations, mut policy_ids, mut explanations) =
            self.validator.evaluate_syntax_feedback(&syntax_ir, dialect);
        reject_predecision_violation(&syntax_violations)?;
        let mut commands = Vec::with_capacity(intent_ir.intents.len());
        let mut view_budget = CanonicalViewBudget::evaluation();
        let mut all_actions = Vec::new();
        let mut any_cmd_denied = false;
        let mut reasons: Vec<DecisionReason> = syntax_violations
            .iter()
            .filter_map(|violation| violation.reason.as_deref().cloned())
            .collect();

        for (command_index, intent) in intent_ir.intents.iter().enumerate() {
            let actions = intent.describe_actions();
            let program_label = abalone_intent::display_program_label(&intent.program);
            for a in &actions {
                all_actions.push(format!("{program_label}: {a}"));
            }
            let (evaluated_view, evaluation_result) = self
                .validator
                .evaluate_single_command_feedback_budgeted_at_with_view(
                    command_index,
                    intent,
                    &intent_ir,
                    &risk,
                    &mut view_budget,
                );
            let canonical = match evaluated_view {
                Some(view) => {
                    if view.view_budget_exhausted {
                        return Err(AbaloneError::CedarSpec(
                            "canonical command view aggregate materialization budget exceeded"
                                .to_string(),
                        ));
                    }
                    if !view_budget.charge_view(&view) {
                        return Err(AbaloneError::CedarSpec(
                            "canonical command view aggregate materialization budget exceeded"
                                .to_string(),
                        ));
                    }
                    view
                }
                None => {
                    if let Err(violation) = &evaluation_result {
                        reject_predecision_violation(std::slice::from_ref(violation))?;
                    }
                    let canonical = intent_ir
                        .canonical
                        .command_view_budgeted(command_index, &mut view_budget);
                    if canonical.view_budget_exhausted {
                        return Err(AbaloneError::CedarSpec(
                            "canonical command view aggregate materialization budget exceeded"
                                .to_string(),
                        ));
                    }
                    canonical
                }
            };
            let (violation, cmd_policy_ids, cmd_explanations, cmd_reasons) = match evaluation_result
            {
                Ok((ids, exps)) => (None, ids, exps, Vec::new()),
                Err(violation) => {
                    reject_predecision_violation(std::slice::from_ref(&violation))?;
                    let ids = violation.policy_ids.clone();
                    let exps = violation.explanations.clone();
                    let retained_bytes = violation
                        .reason
                        .as_ref()
                        .map_or(0, |reason| reason.facts.canonical_retained_bytes());
                    if retained_bytes > 0 && !view_budget.charge_bytes(retained_bytes) {
                        return Err(AbaloneError::CedarSpec(
                            "canonical retained reason materialization budget exceeded".to_string(),
                        ));
                    }
                    let cmd_reasons = normalize_reasons(
                        violation.reason.as_deref().cloned().into_iter().collect(),
                    );
                    (Some(violation), ids, exps, cmd_reasons)
                }
            };
            let cmd_allowed = violation.is_none();
            extend_unique(&mut policy_ids, &cmd_policy_ids);
            extend_unique(&mut explanations, &cmd_explanations);
            if !cmd_allowed {
                any_cmd_denied = true;
            }
            let retained_reason_bytes = cmd_reasons
                .iter()
                .map(|reason| reason.facts.canonical_retained_bytes())
                .sum::<usize>();
            if retained_reason_bytes > 0 && !view_budget.charge_bytes(retained_reason_bytes) {
                return Err(AbaloneError::CedarSpec(
                    "canonical retained reason materialization budget exceeded".to_string(),
                ));
            }
            reasons.extend(cmd_reasons.iter().cloned());
            commands.push(CommandEvaluation {
                program: intent.program.clone(),
                family: intent.family,
                intents: intent.intents.clone(),
                flavor: intent.flavor,
                tags: intent.tag_names().into_iter().map(str::to_string).collect(),
                effects: intent.effects.clone(),
                actions,
                affected_paths: intent.affected_paths(),
                affected_ports: intent.affected_ports(),
                network_targets: intent.network_targets(),
                network_requests: intent_ir
                    .network_requests
                    .iter()
                    .filter(|request| request.command_index == command_index)
                    .cloned()
                    .collect(),
                canonical,
                history: intent_ir
                    .history
                    .as_ref()
                    .and_then(|analysis| analysis.current_commands.get(command_index).cloned()),
                allowed: cmd_allowed,
                violation,
                reasons: cmd_reasons,
                policy_ids: cmd_policy_ids,
                explanations: cmd_explanations,
            });
        }

        for violation in &syntax_violations {
            extend_unique(&mut policy_ids, &violation.policy_ids);
            extend_unique(&mut explanations, &violation.explanations);
        }

        let mut risk_ok = true;
        if let Some(max) = self.validator.max_risk_score() {
            if risk.score() > max {
                risk_ok = false;
                reasons.push(risk_threshold_reason(&risk, max));
            }
        }
        let reasons = normalize_reasons(reasons);

        let history_snapshot = intent_ir.history.clone();
        Ok(ScriptEvaluation {
            allowed: syntax_violations.is_empty() && !any_cmd_denied && risk_ok,
            dialect,
            hints,
            risk,
            commands,
            all_actions,
            syntax_violations,
            reasons,
            intent_ir,
            policy_ids,
            explanations,
            history: history_snapshot,
        })
    }

    fn prior_history_inputs(
        &self,
        history: &[String],
        dialect: ShellDialect,
        hints: IntentHints,
    ) -> Vec<PriorCommandInput> {
        const MAX_HISTORY_INPUTS: usize = 4_096;
        const MAX_HISTORY_INPUT_BYTES: usize = 4 * 1024 * 1024;
        let mut inputs = Vec::with_capacity(history.len().min(MAX_HISTORY_INPUTS));
        let mut admitted_bytes = 0usize;
        let mut truncated = false;
        for (index, raw) in history.iter().enumerate() {
            if index >= MAX_HISTORY_INPUTS
                || admitted_bytes.saturating_add(raw.len()) > MAX_HISTORY_INPUT_BYTES
            {
                truncated = true;
                break;
            }
            admitted_bytes = admitted_bytes.saturating_add(raw.len());
            match parse_script(raw, dialect) {
                Ok(syntax_ir) => {
                    let intent_ir = lower_to_intent_with_hints(&syntax_ir, dialect, hints);
                    let risk = score_intent_program(&intent_ir);
                    let mut view_budget = CanonicalViewBudget::evaluation();
                    let (violations, _, _) = self.validator.evaluate_with_feedback_budgeted(
                        &syntax_ir,
                        &intent_ir,
                        &risk,
                        &mut view_budget,
                    );
                    let risk_denied = self
                        .validator
                        .max_risk_score()
                        .is_some_and(|max| risk.score() > max);
                    inputs.push(PriorCommandInput {
                        program: Some(intent_ir),
                        denied: !violations.is_empty() || risk_denied,
                        malformed: false,
                        incomplete: false,
                    });
                }
                Err(_) => inputs.push(PriorCommandInput::malformed_input()),
            }
        }
        if truncated {
            inputs.push(PriorCommandInput {
                program: None,
                denied: false,
                malformed: false,
                incomplete: true,
            });
        }
        inputs
    }
}

// Pre-decision Cedar request/context/resource failures are API or
// specification errors rather than policy decision reasons.
fn reject_predecision_violation(violations: &[ValidationViolation]) -> Result<(), AbaloneError> {
    if let Some(violation) = violations.iter().find(|v| v.reason.is_none()) {
        return Err(AbaloneError::CedarSpec(format!(
            "{}: {}",
            violation.rule, violation.detail
        )));
    }
    Ok(())
}

fn risk_threshold_reason(risk: &RiskScore, max: u8) -> DecisionReason {
    let facts = DecisionFacts {
        risk_score: Some(risk.score()),
        risk_threshold: Some(max),
        ..DecisionFacts::default()
    };
    DecisionReason::new(
        ReasonCode::RiskThresholdExceeded,
        facts,
        Vec::new(),
        Vec::new(),
    )
}

fn risk_threshold_violation(risk: &RiskScore, max: u8) -> ValidationViolation {
    let reason = risk_threshold_reason(risk, max);
    ValidationViolation::new("risk_threshold", reason.summary.clone()).with_reason(reason)
}

fn extend_unique(target: &mut Vec<String>, values: &[String]) {
    for value in values {
        if !target.contains(value) {
            target.push(value.clone());
        }
    }
}
