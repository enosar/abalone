//! # abalone
//!
//! **Alpha notice:** `abalone` is currently in early alpha and **cannot be relied upon for
//! security yet**.
//!
//! `abalone` is a multi-instance Rust library for coding harnesses that:
//! 1. Parses `sh`, `bash`, and `zsh` scripts into **Layer 1 Syntax IR** ([`IrProgram`]).
//! 2. Lowers Syntax IR into **Layer 2 Intent IR** ([`IntentProgram`]), classifying GNU/BSD
//!    coreutils, flags, redirections, variables, conditionals, and pipes.
//! 3. Scores command risk on a deterministic `0..=99` scale ([`RiskScore`]).
//! 4. Validates Layer 2 Intent IR against a Cedar policy specification ([`ValidationSpec`]).
//! 5. Assembles a dialect-escaped approved command ([`ApprovedCommand`]).

pub mod agent;
pub mod auth;
pub mod catalog;
pub mod cedar_engine;
pub mod contracts;
pub mod coreutils;
pub mod digest;
pub mod error;
pub mod escape;
pub mod intent;
pub mod ir;
pub mod parser;
pub mod planner;
pub mod registry;
pub mod remote;
pub mod runtime;
pub mod scorer;

pub use agent::{
    AgentError, AgentExecutionResponse, AgentSession, ArtifactStore, OutputFilter, OutputLimits,
    Summarizer,
};
pub use auth::{AuthorizationReceipt, ExecutionIdentity, PlanAuthorizer, ABALONE_CEDAR_SCHEMA};
pub use cedar_engine::ValidationSpec;
pub use contracts::{
    evaluate_preconditions, verify_execution, ArtifactRef, AssertionResult, ContractRule,
    ExecutionEvidence, ObservedEffect, OperationContract, OutcomeStatus, Postcondition,
    PreExecutionSnapshot, Precondition, RetryClassification,
};
pub use coreutils::{classify_command, CommandProfile, CoreutilFamily};
pub use error::{AbaloneError, ParseError, ValidationViolation};
pub use escape::{assemble_program, escape_word};
pub use intent::{
    lower_to_intent, CommandIntent, Effect, IntentKind, IntentProgram, RedirectIntent,
};
pub use ir::{
    DynamicExpression, DynamicKind, EnvAssignment, IrCase, IrCaseArm, IrCommand, IrFor, IrFunction,
    IrIf, IrList, IrListOp, IrLoop, IrPipeline, IrPipelineElement, IrProgram, IrRedirect,
    IrStatement, IrWord, IrWordPart, RedirectKind, ShellDialect, SourceSpan, VarExpansion,
    VarModifier, IR_VERSION,
};
pub use parser::parse_script;
pub use planner::{
    build_execution_plan, Capability, ExecutableIdentity, ExecutionPlan, PlannedCommand,
    PlannedPipeline, PlannedRedirect, PlannedStep, PlannerConfig, StaticAnalysis,
};
pub use registry::{
    ArgType, CanonicalOp, EffectKind, ExitCodeMeaning, FlagSpec, IdempotencyClass, OperandRole,
    OperandSpec, PlatformHint, PlatformOs, ResolvedCommandSemantics, UtilityImpl, UtilityRegistry,
    UtilitySpec, REGISTRY_VERSION,
};
pub use remote::{
    serialize_plan_for_remote, GuaranteeLevel, RemoteGuaranteeReport, RemoteTarget,
    RemoteTransport, RequiredGuarantees, SerializedRemoteCommand, SshTransport,
};
pub use runtime::{execute_plan, RawExecutionResult, RuntimeConfig, RuntimeLimits};
pub use scorer::{score_intent_program, RiskFactor, RiskLevel, RiskScore};

use cedar_engine::CedarValidator;

/// Result of checking a shell command against an [`Abalone`] instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub allowed: bool,
    pub risk: RiskScore,
    pub intent_ir: IntentProgram,
    pub violations: Vec<ValidationViolation>,
}

/// An approved, dialect-escaped command produced by [`Abalone::generate_safe_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedCommand {
    pub command: String,
    pub dialect: ShellDialect,
    pub risk: RiskScore,
    pub intent_ir: IntentProgram,
}

/// Per-command evaluation showing what actions/effects a command will take and
/// whether Cedar allows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandEvaluation {
    pub program: String,
    pub family: CoreutilFamily,
    pub intent: IntentKind,
    pub effects: Vec<Effect>,
    pub actions: Vec<String>,
    pub affected_paths: Vec<String>,
    pub affected_ports: Vec<u16>,
    pub network_targets: Vec<String>,
    pub allowed: bool,
    pub violation: Option<ValidationViolation>,
}

/// Full evaluation of a script/command returned by [`Abalone::evaluate`], detailing
/// every command's actions, effects, risk score, and Cedar policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEvaluation {
    pub allowed: bool,
    pub dialect: ShellDialect,
    pub risk: RiskScore,
    pub commands: Vec<CommandEvaluation>,
    pub all_actions: Vec<String>,
    pub syntax_violations: Vec<ValidationViolation>,
    pub intent_ir: IntentProgram,
}

/// A configurable, multi-instance Cedar-backed shell validation and assembly engine.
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
        let syntax_ir = parse_script(script, dialect)?;
        let intent_ir = lower_to_intent(&syntax_ir, dialect);
        let risk = score_intent_program(&intent_ir);

        let mut violations = match self.validator.evaluate(&syntax_ir, &intent_ir, &risk) {
            Ok(()) => Vec::new(),
            Err(vs) => vs,
        };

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
        })
    }

    /// Score `script` on a `0..=99` risk scale without enforcing Cedar policies.
    pub fn score(&self, script: &str, dialect: ShellDialect) -> Result<RiskScore, AbaloneError> {
        let syntax_ir = parse_script(script, dialect)?;
        let intent_ir = lower_to_intent(&syntax_ir, dialect);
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
        let syntax_ir = parse_script(script, dialect)?;
        let intent_ir = lower_to_intent(&syntax_ir, dialect);
        let risk = score_intent_program(&intent_ir);

        let syntax_violations = self.validator.evaluate_syntax_only(&syntax_ir, dialect);
        let mut commands = Vec::with_capacity(intent_ir.intents.len());
        let mut all_actions = Vec::new();
        let mut any_cmd_denied = false;

        for intent in &intent_ir.intents {
            let actions = intent.describe_actions();
            for a in &actions {
                all_actions.push(format!("{}: {}", intent.program, a));
            }
            let violation = self
                .validator
                .evaluate_single_command(intent, &intent_ir, &risk)
                .err();
            let cmd_allowed = violation.is_none();
            if !cmd_allowed {
                any_cmd_denied = true;
            }
            commands.push(CommandEvaluation {
                program: intent.program.clone(),
                family: intent.family,
                intent: intent.kind.clone(),
                effects: intent.effects.clone(),
                actions,
                affected_paths: intent.affected_paths(),
                affected_ports: intent.affected_ports(),
                network_targets: intent.network_targets(),
                allowed: cmd_allowed,
                violation,
            });
        }

        let risk_ok = self
            .validator
            .max_risk_score()
            .is_none_or(|max| risk.score() <= max);

        Ok(ScriptEvaluation {
            allowed: syntax_violations.is_empty() && !any_cmd_denied && risk_ok,
            dialect,
            risk,
            commands,
            all_actions,
            syntax_violations,
            intent_ir,
        })
    }

    /// Parse, validate against Cedar + risk threshold, and assemble a safe escaped
    /// command for `dialect`.
    pub fn generate_safe_command(
        &self,
        script: &str,
        dialect: ShellDialect,
    ) -> Result<ApprovedCommand, AbaloneError> {
        let syntax_ir = parse_script(script, dialect)?;
        let intent_ir = lower_to_intent(&syntax_ir, dialect);
        let risk = score_intent_program(&intent_ir);

        self.validator
            .evaluate(&syntax_ir, &intent_ir, &risk)
            .map_err(AbaloneError::Validation)?;

        if let Some(max) = self.validator.max_risk_score() {
            if risk.score() > max {
                return Err(AbaloneError::RiskThresholdExceeded {
                    score: risk.score(),
                    max_allowed: max,
                });
            }
        }

        let command = assemble_program(&syntax_ir, dialect)?;
        Ok(ApprovedCommand {
            command,
            dialect,
            risk,
            intent_ir,
        })
    }
}
