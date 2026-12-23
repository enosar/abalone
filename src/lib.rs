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
    //! Cedar policy validation types.

    pub use abalone_policy::ValidationSpec;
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
    lower_to_intent, lower_to_intent_with_hints, CommandIntent, Effect, IntentKind, IntentProgram,
    RedirectIntent,
};
pub use ir::{
    DynamicExpression, DynamicKind, EnvAssignment, IrCase, IrCaseArm, IrCommand, IrFor, IrFunction,
    IrIf, IrList, IrListOp, IrLoop, IrPipeline, IrPipelineElement, IrProgram, IrRedirect, IrRepeat,
    IrStatement, IrTrap, IrWord, IrWordPart, RedirectKind, ShellDialect, SourceSpan, TrapAction,
    VarExpansion, VarModifier, IR_VERSION,
};
pub use parser::parse_script;
pub use scorer::{score_intent_program, RiskFactor, RiskLevel, RiskScore};

pub use cedar_engine::ValidationSpec;

/// Result of checking a shell command against an [`Abalone`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub allowed: bool,
    pub risk: RiskScore,
    pub intent_ir: IntentProgram,
    pub violations: Vec<ValidationViolation>,
    /// Human-friendly IDs of matched Cedar policies (`@id` annotation or
    /// generated Cedar policy id).
    pub policy_ids: Vec<String>,
    /// Author-supplied `@reason`/`@explanation`/`@advice` annotations from
    /// matched Cedar policies.
    pub explanations: Vec<String>,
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
    pub allowed: bool,
    pub violation: Option<ValidationViolation>,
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
    pub intent_ir: IntentProgram,
    /// Matched policy IDs aggregated across syntax and command decisions.
    pub policy_ids: Vec<String>,
    /// Author-supplied explanations aggregated across syntax and command decisions.
    pub explanations: Vec<String>,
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
        let syntax_ir = parse_script(script, dialect)?;
        let intent_ir = lower_to_intent_with_hints(&syntax_ir, dialect, hints);
        let risk = score_intent_program(&intent_ir);

        let (mut violations, policy_ids, explanations) = self
            .validator
            .evaluate_with_feedback(&syntax_ir, &intent_ir, &risk);

        if let Some(max) = self.validator.max_risk_score() {
            if risk.score() > max {
                violations.push(ValidationViolation::new(
                    "risk_threshold",
                    format!(
                        "risk score {} exceeds maximum allowed {}",
                        risk.score(),
                        max
                    ),
                ));
            }
        }

        Ok(CheckResult {
            allowed: violations.is_empty(),
            risk,
            intent_ir,
            violations,
            policy_ids,
            explanations,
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
        let syntax_ir = parse_script(script, dialect)?;
        let intent_ir = lower_to_intent_with_hints(&syntax_ir, dialect, hints);
        let risk = score_intent_program(&intent_ir);

        let (syntax_violations, mut policy_ids, mut explanations) =
            self.validator.evaluate_syntax_feedback(&syntax_ir, dialect);
        let mut commands = Vec::with_capacity(intent_ir.intents.len());
        let mut all_actions = Vec::new();
        let mut any_cmd_denied = false;

        for intent in &intent_ir.intents {
            let actions = intent.describe_actions();
            let program_label = abalone_intent::display_program_label(&intent.program);
            for a in &actions {
                all_actions.push(format!("{program_label}: {a}"));
            }
            let (violation, cmd_policy_ids, cmd_explanations) = match self
                .validator
                .evaluate_single_command_feedback(intent, &intent_ir, &risk)
            {
                Ok((ids, exps)) => (None, ids, exps),
                Err(violation) => {
                    let ids = violation.policy_ids.clone();
                    let exps = violation.explanations.clone();
                    (Some(violation), ids, exps)
                }
            };
            let cmd_allowed = violation.is_none();
            extend_unique(&mut policy_ids, &cmd_policy_ids);
            extend_unique(&mut explanations, &cmd_explanations);
            if !cmd_allowed {
                any_cmd_denied = true;
            }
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
                allowed: cmd_allowed,
                violation,
                policy_ids: cmd_policy_ids,
                explanations: cmd_explanations,
            });
        }

        for violation in &syntax_violations {
            extend_unique(&mut policy_ids, &violation.policy_ids);
            extend_unique(&mut explanations, &violation.explanations);
        }

        let risk_ok = self
            .validator
            .max_risk_score()
            .is_none_or(|max| risk.score() <= max);

        Ok(ScriptEvaluation {
            allowed: syntax_violations.is_empty() && !any_cmd_denied && risk_ok,
            dialect,
            hints,
            risk,
            commands,
            all_actions,
            syntax_violations,
            intent_ir,
            policy_ids,
            explanations,
        })
    }
}

fn extend_unique(target: &mut Vec<String>, values: &[String]) {
    for value in values {
        if !target.contains(value) {
            target.push(value.clone());
        }
    }
}
