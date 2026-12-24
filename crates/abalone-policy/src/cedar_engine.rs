use std::collections::HashSet;
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request, Response,
    RestrictedExpression, Schema,
};

use abalone_intent::intent::{
    CanonicalCommandView, CanonicalViewBudget, CommandIntent, Effect, IntentProgram,
};
use abalone_scorer::RiskScore;
use abalone_syntax::ir::{
    IrListOp, IrPipelineElement, IrProgram, IrStatement, IrWord, ShellDialect,
};

use crate::error::{PolicyError, ValidationViolation};
use crate::reason::{AuthorAnnotations, DecisionFacts, DecisionReason, ReasonCode, SyntaxFacts};

/// Cedar-based validation specification for an `abalone` `Abalone` instance.
#[derive(Debug, Clone)]
pub struct ValidationSpec {
    /// Cedar policy set text (e.g. `permit(...) when { ... };` / `forbid(...);`).
    pub policy_src: String,
    /// Optional Cedar schema text.
    pub schema_src: Option<String>,
    /// Optional Cedar entities JSON.
    pub entities_json: Option<String>,
    /// Cedar principal EntityUid string (defaults to `Abalone::Principal::"harness"`).
    pub principal: String,
    /// Optional maximum allowed risk score (`0..=99`).
    pub max_risk_score: Option<u8>,
    /// When `true`, `Abalone::Action::"syntax"` also requires an explicit `permit`
    /// policy (otherwise `forbid` policies on `Action::"syntax"` still block syntax,
    /// while `execute`-only policies continue to work).
    pub require_syntax_permit: bool,
}

impl ValidationSpec {
    /// Create a [`ValidationSpec`] from a Cedar policy source string.
    #[must_use]
    pub fn from_policy(policy_src: impl Into<String>) -> Self {
        Self {
            policy_src: policy_src.into(),
            schema_src: None,
            entities_json: None,
            principal: r#"Abalone::Principal::"harness""#.to_string(),
            max_risk_score: None,
            require_syntax_permit: false,
        }
    }

    /// Set a maximum allowed risk score (`0..=99`) on this spec.
    #[must_use]
    pub fn with_max_risk_score(mut self, max: u8) -> Self {
        self.max_risk_score = Some(max.min(99));
        self
    }

    /// Require an explicit `permit` policy for `Abalone::Action::"syntax"`.
    #[must_use]
    pub fn with_require_syntax_permit(mut self, require: bool) -> Self {
        self.require_syntax_permit = require;
        self
    }

    /// Override the Cedar principal EntityUid string.
    #[must_use]
    pub fn with_principal(mut self, principal: impl Into<String>) -> Self {
        self.principal = principal.into();
        self
    }

    /// Attach a Cedar schema used for entity loading and request construction.
    ///
    /// The policy set is parsed without Cedar policy type validation against
    /// this schema; policy/schema consistency is the caller's responsibility.
    #[must_use]
    pub fn with_schema(mut self, schema_src: impl Into<String>) -> Self {
        self.schema_src = Some(schema_src.into());
        self
    }

    /// Attach Cedar entities JSON to the evaluation store.
    #[must_use]
    pub fn with_entities_json(mut self, entities_json: impl Into<String>) -> Self {
        self.entities_json = Some(entities_json.into());
        self
    }
}

/// Compiled Cedar policy validator shared with the `abalone` facade.
///
/// The `evaluate*` methods perform Cedar policy checks only; the facade applies
/// the configured `max_risk_score` threshold when producing combined decisions.
pub struct CedarValidator {
    policy_set: PolicySet,
    schema: Option<Schema>,
    entities: Entities,
    principal: EntityUid,
    authorizer: Authorizer,
    max_risk_score: Option<u8>,
    require_syntax_permit: bool,
}

#[derive(Debug, Clone, Default)]
struct PolicyFeedback {
    policy_ids: Vec<String>,
    annotations: Vec<AuthorAnnotations>,
}

impl PolicyFeedback {
    /// Flatten author annotation texts in `@reason`, `@explanation`, `@advice`
    /// order, preserving first-seen order across matched policies.
    fn explanations(&self) -> Vec<String> {
        let mut explanations = Vec::new();
        for annotations in &self.annotations {
            for text in annotations.texts() {
                if !explanations.contains(&text) {
                    explanations.push(text);
                }
            }
        }
        explanations
    }
}

impl CedarValidator {
    /// Compile a [`ValidationSpec`] into a Cedar policy set, schema, and entity store.
    pub fn new(spec: &ValidationSpec) -> Result<Self, PolicyError> {
        let policy_set = PolicySet::from_str(&spec.policy_src)
            .map_err(|e| PolicyError::new(format!("invalid Cedar policy: {e}")))?;

        let schema = match &spec.schema_src {
            Some(src) => Some(
                Schema::from_cedarschema_str(src)
                    .map_err(|e| PolicyError::new(format!("invalid Cedar schema: {e}")))?
                    .0,
            ),
            None => None,
        };

        let entities = match &spec.entities_json {
            Some(json) => Entities::from_json_str(json, schema.as_ref())
                .map_err(|e| PolicyError::new(format!("invalid Cedar entities JSON: {e}")))?,
            None => Entities::empty(),
        };

        let principal = EntityUid::from_str(&spec.principal).map_err(|e| {
            PolicyError::new(format!("invalid principal `{}`: {e}", spec.principal))
        })?;

        Ok(Self {
            policy_set,
            schema,
            entities,
            principal,
            authorizer: Authorizer::new(),
            max_risk_score: spec.max_risk_score,
            require_syntax_permit: spec.require_syntax_permit,
        })
    }

    /// Return the configured maximum risk score threshold, if any.
    pub fn max_risk_score(&self) -> Option<u8> {
        self.max_risk_score
    }

    /// Extract human-friendly matched policy IDs and structured author
    /// annotations.
    ///
    /// Policy IDs prefer `@id("...")` and fall back to Cedar's generated
    /// `policyN` ID. Author annotations are kept separate and collect
    /// `@reason`, `@explanation`, then `@advice` in that order.
    fn policy_feedback(&self, response: &Response) -> PolicyFeedback {
        let reason_ids: HashSet<String> = response
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        let mut policy_ids = Vec::new();
        let mut annotations = Vec::new();
        let mut seen_raw = HashSet::new();

        for policy in self.policy_set.policies() {
            let raw_id = policy.id().to_string();
            if !reason_ids.contains(&raw_id) {
                continue;
            }
            seen_raw.insert(raw_id.clone());
            let label = policy
                .annotation("id")
                .filter(|id| !id.is_empty())
                .map_or_else(|| raw_id.clone(), ToString::to_string);
            if !policy_ids.contains(&label) {
                policy_ids.push(label);
            }
            let annotation = AuthorAnnotations {
                reason: policy
                    .annotation("reason")
                    .filter(|text| !text.is_empty())
                    .map(ToString::to_string),
                explanation: policy
                    .annotation("explanation")
                    .filter(|text| !text.is_empty())
                    .map(ToString::to_string),
                advice: policy
                    .annotation("advice")
                    .filter(|text| !text.is_empty())
                    .map(ToString::to_string),
            };
            if annotation.has_text() && !annotations.contains(&annotation) {
                annotations.push(annotation);
            }
        }

        let mut remaining: Vec<String> = reason_ids
            .into_iter()
            .filter(|id| !seen_raw.contains(id))
            .collect();
        remaining.sort();
        for raw_id in remaining {
            if !policy_ids.contains(&raw_id) {
                policy_ids.push(raw_id);
            }
        }

        PolicyFeedback {
            policy_ids,
            annotations,
        }
    }

    /// Evaluate Cedar `Action::"execute"` for a single lowered [`CommandIntent`].
    pub fn evaluate_single_command(
        &self,
        intent: &CommandIntent,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
    ) -> Result<(), ValidationViolation> {
        self.evaluate_single_command_feedback(intent, intent_prog, risk)
            .map(|_| ())
    }

    /// Evaluate Cedar `Action::"execute"` for one command and return matched
    /// policy IDs plus author-supplied explanations for the decision.
    pub fn evaluate_single_command_feedback(
        &self,
        intent: &CommandIntent,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
    ) -> Result<(Vec<String>, Vec<String>), ValidationViolation> {
        let command_index = single_command_index(intent, intent_prog)?;
        let mut view_budget = CanonicalViewBudget::evaluation();
        self.evaluate_single_command_feedback_at_with_view(
            command_index,
            intent,
            intent_prog,
            risk,
            &mut view_budget,
        )
        .1
    }

    /// Evaluate one command while charging a shared aggregate canonical-view
    /// materialization budget; used by facade evaluation to bound retained
    /// per-command views and reasons.
    pub fn evaluate_single_command_feedback_budgeted(
        &self,
        intent: &CommandIntent,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
        view_budget: &mut CanonicalViewBudget,
    ) -> Result<(Vec<String>, Vec<String>), ValidationViolation> {
        self.evaluate_single_command_feedback_budgeted_with_view(
            intent,
            intent_prog,
            risk,
            view_budget,
        )
        .1
    }

    /// Evaluate execute feedback and return the materialized canonical view for
    /// callers that retain it, avoiding a second membership traversal.
    #[allow(clippy::type_complexity)]
    pub fn evaluate_single_command_feedback_budgeted_with_view(
        &self,
        intent: &CommandIntent,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
        view_budget: &mut CanonicalViewBudget,
    ) -> (
        Option<CanonicalCommandView>,
        Result<(Vec<String>, Vec<String>), ValidationViolation>,
    ) {
        let command_index = match single_command_index(intent, intent_prog) {
            Ok(index) => index,
            Err(error) => return (None, Err(error)),
        };
        self.evaluate_single_command_feedback_at_with_view(
            command_index,
            intent,
            intent_prog,
            risk,
            view_budget,
        )
    }

    #[allow(clippy::type_complexity)]
    pub fn evaluate_single_command_feedback_budgeted_at_with_view(
        &self,
        command_index: usize,
        intent: &CommandIntent,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
        view_budget: &mut CanonicalViewBudget,
    ) -> (
        Option<CanonicalCommandView>,
        Result<(Vec<String>, Vec<String>), ValidationViolation>,
    ) {
        let Some(candidate) = intent_prog.intents.get(command_index) else {
            return (
                None,
                Err(ValidationViolation::new(
                    "cedar_command_index",
                    format!("command intent index {command_index} is out of range"),
                )),
            );
        };
        if !std::ptr::eq(candidate, intent) {
            return (
                None,
                Err(ValidationViolation::new(
                    "cedar_command_index",
                    "indexed command intent reference does not match the intent program",
                )),
            );
        }
        self.evaluate_single_command_feedback_at_with_view(
            command_index,
            intent,
            intent_prog,
            risk,
            view_budget,
        )
    }

    #[allow(clippy::type_complexity)]
    fn evaluate_single_command_feedback_at_with_view(
        &self,
        command_index: usize,
        intent: &CommandIntent,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
        view_budget: &mut CanonicalViewBudget,
    ) -> (
        Option<CanonicalCommandView>,
        Result<(Vec<String>, Vec<String>), ValidationViolation>,
    ) {
        let action_execute =
            EntityUid::from_str(r#"Abalone::Action::"execute""#).expect("valid static action uid");
        let escaped_prog = intent.program.replace('\\', "\\\\").replace('"', "\\\"");
        let resource_str = format!(r#"Abalone::Command::"{escaped_prog}""#);
        let resource = match EntityUid::from_str(&resource_str) {
            Ok(resource) => resource,
            Err(error) => {
                return (
                    None,
                    Err(ValidationViolation::new(
                        "cedar_resource",
                        format!("invalid command entity `{}`: {error}", intent.program),
                    )),
                );
            }
        };
        let canonical_view = intent_prog
            .canonical
            .command_view_budgeted(command_index, view_budget);
        let result = (|| -> Result<(Vec<String>, Vec<String>), ValidationViolation> {
            let context =
                build_command_context(command_index, intent, intent_prog, risk, &canonical_view)
                    .map_err(|e| ValidationViolation::new("cedar_context", e))?;

            let request = Request::new(
                self.principal.clone(),
                action_execute,
                resource,
                context,
                self.schema.as_ref(),
            )
            .map_err(|e| {
                ValidationViolation::new(
                    "cedar_request",
                    format!("failed to construct Cedar request: {e}"),
                )
            })?;

            let response =
                self.authorizer
                    .is_authorized(&request, &self.policy_set, &self.entities);

            let errors: Vec<String> = response
                .diagnostics()
                .errors()
                .map(|e| e.to_string())
                .collect();
            if !errors.is_empty() {
                let diagnostic = errors.join("; ");
                if !view_budget.charge_view(&canonical_view) {
                    return Err(ValidationViolation::new(
                        "cedar_context",
                        "canonical reason-fact materialization budget exceeded",
                    ));
                }
                let mut facts = DecisionFacts::for_command_with_view(intent, &canonical_view);
                facts.evaluation_diagnostic = Some(diagnostic.clone());
                let reason = DecisionReason::new(
                    ReasonCode::ExecuteEvaluationDiagnostic,
                    facts,
                    Vec::new(),
                    Vec::new(),
                );
                return Err(ValidationViolation::new(
                    "cedar_evaluation",
                    format!(
                    "command `{}` (intent: {}) had Cedar policy evaluation errors: {diagnostic}",
                    intent.program,
                    intent.primary_intent_name(),
                ),
                )
                .with_reason(reason));
            }

            let feedback = self.policy_feedback(&response);
            let policy_ids = feedback.policy_ids.clone();
            let explanations = feedback.explanations();

            if response.decision() != Decision::Allow {
                if !view_budget.charge_view(&canonical_view) {
                    return Err(ValidationViolation::new(
                        "cedar_context",
                        "canonical reason-fact materialization budget exceeded",
                    ));
                }
                let facts = DecisionFacts::for_command_with_view(intent, &canonical_view);
                let reason = if !policy_ids.is_empty() {
                    DecisionReason::new(
                        ReasonCode::ExecuteForbid,
                        facts,
                        policy_ids.clone(),
                        feedback.annotations.clone(),
                    )
                } else {
                    DecisionReason::new(
                        ReasonCode::ExecuteNoMatchingPermit,
                        facts,
                        Vec::new(),
                        Vec::new(),
                    )
                };
                let detail = if !policy_ids.is_empty() {
                    let mut detail = format!(
                        "command `{}` (intent: {}) denied by Cedar policy {}",
                        intent.program,
                        intent.primary_intent_name(),
                        policy_ids.join(", ")
                    );
                    if !explanations.is_empty() {
                        detail.push_str(": ");
                        detail.push_str(&explanations.join("; "));
                    }
                    detail
                } else {
                    format!(
                        "command `{}` (intent: {}) denied (no matching permit policy)",
                        intent.program,
                        intent.primary_intent_name()
                    )
                };

                return Err(ValidationViolation::new("cedar_deny", detail)
                    .with_policy_feedback(policy_ids, explanations)
                    .with_reason(reason));
            }

            Ok((policy_ids, explanations))
        })();
        (Some(canonical_view), result)
    }

    /// Evaluate Cedar `Action::"syntax"` on Layer 1 Syntax IR and return any violations.
    pub fn evaluate_syntax_only(
        &self,
        syntax_ir: &IrProgram,
        dialect: ShellDialect,
    ) -> Vec<ValidationViolation> {
        let (violations, _, _) = self.evaluate_syntax_feedback(syntax_ir, dialect);
        violations
    }

    /// Evaluate Cedar `Action::"syntax"` and return violations plus matched
    /// policy IDs and author-supplied explanations for the syntax decision.
    pub fn evaluate_syntax_feedback(
        &self,
        syntax_ir: &IrProgram,
        dialect: ShellDialect,
    ) -> (Vec<ValidationViolation>, Vec<String>, Vec<String>) {
        let mut violations = Vec::new();
        let (policy_ids, explanations) = self.evaluate_syntax(syntax_ir, dialect, &mut violations);
        (violations, policy_ids, explanations)
    }

    /// Evaluate Cedar against both Layer 1 Syntax IR and every command in Layer 2 Intent IR.
    pub fn evaluate(
        &self,
        syntax_ir: &IrProgram,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
    ) -> Result<(), Vec<ValidationViolation>> {
        let (violations, _, _) = self.evaluate_with_feedback(syntax_ir, intent_prog, risk);
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }

    /// Evaluate Cedar against Syntax IR and every command, returning violations
    /// together with matched policy IDs and author-supplied explanations.
    pub fn evaluate_with_feedback(
        &self,
        syntax_ir: &IrProgram,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
    ) -> (Vec<ValidationViolation>, Vec<String>, Vec<String>) {
        let mut view_budget = CanonicalViewBudget::evaluation();
        self.evaluate_with_feedback_budgeted(syntax_ir, intent_prog, risk, &mut view_budget)
    }

    /// Budgeted form of [`Self::evaluate_with_feedback`] sharing one aggregate
    /// canonical-view/reason-fact materialization budget with callers.
    pub fn evaluate_with_feedback_budgeted(
        &self,
        syntax_ir: &IrProgram,
        intent_prog: &IntentProgram,
        risk: &RiskScore,
        view_budget: &mut CanonicalViewBudget,
    ) -> (Vec<ValidationViolation>, Vec<String>, Vec<String>) {
        let mut violations = Vec::new();
        let mut policy_ids = Vec::new();
        let mut explanations = Vec::new();

        // Layer 1: Evaluate Cedar against core shell Syntax IR (`Action::"syntax"`).
        let (syntax_ids, syntax_explanations) =
            self.evaluate_syntax(syntax_ir, intent_prog.dialect, &mut violations);
        merge_unique(&mut policy_ids, syntax_ids);
        merge_unique(&mut explanations, syntax_explanations);

        for (command_index, intent) in intent_prog.intents.iter().enumerate() {
            match self
                .evaluate_single_command_feedback_at_with_view(
                    command_index,
                    intent,
                    intent_prog,
                    risk,
                    view_budget,
                )
                .1
            {
                Ok((ids, exps)) => {
                    merge_unique(&mut policy_ids, ids);
                    merge_unique(&mut explanations, exps);
                }
                Err(violation) => {
                    merge_unique(&mut policy_ids, violation.policy_ids.clone());
                    merge_unique(&mut explanations, violation.explanations.clone());
                    violations.push(violation);
                }
            }
        }

        (violations, policy_ids, explanations)
    }
}

fn single_command_index(
    intent: &CommandIntent,
    intent_prog: &IntentProgram,
) -> Result<usize, ValidationViolation> {
    let pointer_matches: Vec<usize> = intent_prog
        .intents
        .iter()
        .enumerate()
        .filter_map(|(index, candidate)| std::ptr::eq(candidate, intent).then_some(index))
        .collect();
    match pointer_matches.as_slice() {
        [index] => return Ok(*index),
        [] => {}
        _ => {
            return Err(ValidationViolation::new(
                "cedar_command_index",
                "command intent reference appears multiple times in the intent program",
            ));
        }
    }
    let structural_matches: Vec<usize> = intent_prog
        .intents
        .iter()
        .enumerate()
        .filter_map(|(index, candidate)| (candidate == intent).then_some(index))
        .collect();
    match structural_matches.as_slice() {
        [index] => Ok(*index),
        [] => Err(ValidationViolation::new(
            "cedar_command_index",
            "command intent is not present in the intent program",
        )),
        _ => Err(ValidationViolation::new(
            "cedar_command_index",
            "command intent is ambiguous in the intent program; pass the exact program intent reference",
        )),
    }
}

fn merge_unique(target: &mut Vec<String>, values: Vec<String>) {
    for value in values {
        if !target.contains(&value) {
            target.push(value);
        }
    }
}

// Build the Cedar Context record for a Layer 2 `CommandIntent` execute request.
fn normalize_policy_path(path: &str) -> String {
    if path.is_empty() || path.contains('$') || path.contains("://") {
        return path.to_string();
    }
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }
    if absolute {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn is_block_device_path(path: &str) -> bool {
    let raw = path.strip_prefix("of=").unwrap_or(path);
    let normalized = normalize_policy_path(raw);
    let Some(rest) = normalized.strip_prefix("/dev/") else {
        return false;
    };
    let first = rest.split('/').next().unwrap_or(rest);
    !matches!(
        first,
        "null"
            | "zero"
            | "full"
            | "random"
            | "urandom"
            | "tty"
            | "console"
            | "stdin"
            | "stdout"
            | "stderr"
            | "fd"
            | "pts"
            | "shm"
            | "mqueue"
            | "log"
            | "ptmx"
    ) && !first.starts_with("tty")
        && !first.starts_with("fd")
}

fn has_block_device_write(intent: &CommandIntent) -> bool {
    intent.effects.iter().any(|effect| match effect {
        Effect::FileWrite { paths, .. } => paths.iter().any(|path| is_block_device_path(path)),
        _ => false,
    }) || intent.intents.iter().any(|kind| match kind {
        abalone_intent::IntentKind::WriteFiles { targets, .. } => {
            targets.iter().any(|path| is_block_device_path(path))
        }
        _ => false,
    })
}

fn has_git_push_rewrite(intent: &CommandIntent) -> bool {
    let base = |name: &str| name.rsplit('/').next().unwrap_or(name).to_string();
    let is_git = base(&intent.program) == "git"
        || intent
            .delegated_program
            .as_deref()
            .is_some_and(|name| base(name) == "git");
    if !is_git {
        return false;
    }
    let Some(push_index) = intent.positional_args.iter().position(|arg| arg == "push") else {
        return false;
    };
    let force_flag = intent.flags.iter().any(|flag| {
        matches!(
            flag.as_str(),
            "--force"
                | "-f"
                | "--force-with-lease"
                | "--force-if-includes"
                | "--mirror"
                | "--delete"
                | "--delete-branch"
                | "-d"
        ) || flag.starts_with("--force-with-lease=")
    });
    if force_flag {
        return true;
    }
    let mut seen_remote = false;
    for arg in intent.positional_args.iter().skip(push_index + 1) {
        if arg.starts_with('-') {
            continue;
        }
        if !seen_remote {
            seen_remote = true;
            continue;
        }
        if arg.starts_with('+')
            || arg.starts_with(':')
            || (arg.contains(':') && !arg.contains("://"))
        {
            return true;
        }
    }
    false
}

fn has_truncate_write(intent: &CommandIntent) -> bool {
    let program = intent.effective_program();
    if program == "truncate" {
        return true;
    }
    if program == "tee"
        && !intent
            .flags
            .iter()
            .any(|flag| matches!(flag.as_str(), "-a" | "--append"))
    {
        return true;
    }
    intent.redirects.iter().any(|redirect| {
        matches!(
            redirect.kind,
            abalone_syntax::ir::RedirectKind::StdoutTruncate
                | abalone_syntax::ir::RedirectKind::StdoutClobber
                | abalone_syntax::ir::RedirectKind::ReadWrite
                | abalone_syntax::ir::RedirectKind::StdoutStderrTruncate
        )
    })
}

const MAX_AFFECTED_PATH_ANCESTORS: usize = 16_384;
const MAX_AFFECTED_PATH_ANCESTOR_BYTES: usize = 1_048_576;
const MAX_AFFECTED_FILE_NAMES: usize = 16_384;
const MAX_AFFECTED_FILE_NAME_BYTES: usize = 1_048_576;

fn path_slice_len(parts: &[&str], absolute: bool) -> usize {
    if parts.is_empty() {
        return 1;
    }
    let parts_len = parts.iter().map(|part| part.len()).sum::<usize>();
    let separators = parts.len().saturating_sub(1);
    parts_len
        .saturating_add(separators)
        .saturating_add(if absolute { 1 } else { 0 })
}

fn affected_path_ancestors(paths: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut retained_bytes = 0usize;
    for path in paths {
        if path.is_empty()
            || path == "unknown.invalid/unresolved-path"
            || path.contains('$')
            || path == "-"
        {
            continue;
        }
        let absolute = path.starts_with('/');
        let mut parts: Vec<&str> = path
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        loop {
            let candidate_len = path_slice_len(&parts, absolute);
            if out.len() >= MAX_AFFECTED_PATH_ANCESTORS
                || retained_bytes
                    .saturating_add(candidate_len)
                    .saturating_add(32)
                    > MAX_AFFECTED_PATH_ANCESTOR_BYTES
            {
                return Err("affected_path_ancestors materialization budget exceeded".to_string());
            }
            let candidate = if absolute {
                if parts.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", parts.join("/"))
                }
            } else if parts.is_empty() {
                ".".to_string()
            } else {
                parts.join("/")
            };
            if seen.insert(candidate.clone()) {
                retained_bytes = retained_bytes
                    .saturating_add(candidate.len())
                    .saturating_add(32);
                out.push(candidate);
            }
            if parts.is_empty() {
                break;
            }
            parts.pop();
            if !absolute && parts.is_empty() {
                if seen.insert(".".to_string()) {
                    retained_bytes = retained_bytes.saturating_add(33);
                    out.push(".".to_string());
                }
                break;
            }
        }
    }
    Ok(out)
}

fn affected_file_names(paths: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut retained_bytes = 0usize;
    for path in paths {
        if path.is_empty()
            || path == "/"
            || path == "unknown.invalid/unresolved-path"
            || path.contains('$')
        {
            continue;
        }
        if let Some(name) = path.rsplit('/').next() {
            if !name.is_empty() && name != "." && name != ".." {
                if out.len() >= MAX_AFFECTED_FILE_NAMES
                    || retained_bytes.saturating_add(name.len()).saturating_add(32)
                        > MAX_AFFECTED_FILE_NAME_BYTES
                {
                    return Err("file_names materialization budget exceeded".to_string());
                }
                if seen.insert(name.to_string()) {
                    retained_bytes = retained_bytes.saturating_add(name.len()).saturating_add(32);
                    out.push(name.to_string());
                }
            }
        }
    }
    Ok(out)
}

fn build_command_context(
    command_index: usize,
    intent: &CommandIntent,
    prog: &IntentProgram,
    risk: &RiskScore,
    canonical_view: &CanonicalCommandView,
) -> Result<Context, String> {
    if canonical_view.view_budget_exhausted {
        return Err("canonical command view aggregate materialization budget exceeded".to_string());
    }
    if canonical_view.match_records_incomplete {
        return Err(
            "canonical correlated match records exceeded the bounded materialization budget"
                .to_string(),
        );
    }
    let canonical_operations_expr = RestrictedExpression::new_set(
        canonical_view
            .operations
            .iter()
            .map(|operation| RestrictedExpression::new_string(operation.clone())),
    );
    let canonical_operators_expr = RestrictedExpression::new_set(
        canonical_view
            .operators
            .iter()
            .map(|operator| RestrictedExpression::new_string(operator.clone())),
    );
    let mut canonical_match_records = Vec::with_capacity(canonical_view.match_records.len());
    let mut canonical_target_records =
        Vec::with_capacity(canonical_view.target_match_records.len());
    let mut canonical_operation_target_records =
        Vec::with_capacity(canonical_view.operation_target_records.len());
    for record in &canonical_view.match_records {
        canonical_match_records.push(
            RestrictedExpression::new_record([
                (
                    "operation".to_string(),
                    RestrictedExpression::new_string(record.operation.to_string()),
                ),
                (
                    "operator".to_string(),
                    RestrictedExpression::new_string(record.operator.to_string()),
                ),
                (
                    "program".to_string(),
                    RestrictedExpression::new_string(record.program.to_string()),
                ),
                (
                    "delegated_program".to_string(),
                    RestrictedExpression::new_string(record.delegated_program.to_string()),
                ),
            ])
            .map_err(|e| format!("canonical match record error: {e}"))?,
        );
    }
    for record in &canonical_view.target_match_records {
        canonical_target_records.push(
            RestrictedExpression::new_record([
                (
                    "operation".to_string(),
                    RestrictedExpression::new_string(record.operation.to_string()),
                ),
                (
                    "operator".to_string(),
                    RestrictedExpression::new_string(record.operator.to_string()),
                ),
                (
                    "target".to_string(),
                    RestrictedExpression::new_string(record.target.to_string()),
                ),
            ])
            .map_err(|e| format!("canonical target record error: {e}"))?,
        );
    }
    for record in &canonical_view.operation_target_records {
        canonical_operation_target_records.push(
            RestrictedExpression::new_record([
                (
                    "operation".to_string(),
                    RestrictedExpression::new_string(record.operation.to_string()),
                ),
                (
                    "target".to_string(),
                    RestrictedExpression::new_string(record.target.to_string()),
                ),
            ])
            .map_err(|e| format!("canonical operation-target record error: {e}"))?,
        );
    }
    let canonical_matches_expr = RestrictedExpression::new_set(canonical_match_records);
    let canonical_target_matches_expr = RestrictedExpression::new_set(canonical_target_records);
    let canonical_operation_targets_expr =
        RestrictedExpression::new_set(canonical_operation_target_records);
    let command_requests: Vec<_> = prog
        .network_requests
        .iter()
        .filter(|request| request.command_index == command_index)
        .collect();
    let mut request_records = Vec::with_capacity(command_requests.len());
    let mut request_matches = Vec::new();
    let mut payload_records = Vec::new();
    let mut payload_matches = Vec::new();
    let mut network_directions = Vec::new();
    let mut network_payloads = Vec::new();
    let mut network_url_lengths = Vec::new();
    let mut seen_directions = HashSet::new();
    let mut seen_payloads = HashSet::new();
    let mut seen_url_lengths = HashSet::new();
    let mut max_url_length = 0i64;
    let mut network_projection_bytes = 0usize;
    let mut network_incomplete = false;
    for request in &command_requests {
        if seen_directions.insert(request.direction.as_str().to_string()) {
            network_directions.push(request.direction.as_str().to_string());
        }
        if let Some(length) = request.url_bytes {
            let length = i64::try_from(length).unwrap_or(i64::MAX);
            if seen_url_lengths.insert(length) {
                network_url_lengths.push(length);
            }
            max_url_length = max_url_length.max(length);
        }
        request_records.push(
            RestrictedExpression::new_record([
                (
                    "program".to_string(),
                    RestrictedExpression::new_string(request.program.clone()),
                ),
                (
                    "delegated_program".to_string(),
                    RestrictedExpression::new_string(request.delegated_program.clone()),
                ),
                (
                    "host".to_string(),
                    RestrictedExpression::new_string(request.host.clone()),
                ),
                (
                    "method".to_string(),
                    RestrictedExpression::new_string(request.method.clone()),
                ),
                (
                    "direction".to_string(),
                    RestrictedExpression::new_string(request.direction.as_str().to_string()),
                ),
                (
                    "url".to_string(),
                    RestrictedExpression::new_string(request.raw_url.clone()),
                ),
                (
                    "url_length".to_string(),
                    RestrictedExpression::new_long(
                        request
                            .url_bytes
                            .map(|length| i64::try_from(length).unwrap_or(i64::MAX))
                            .unwrap_or(-1),
                    ),
                ),
                (
                    "unresolved".to_string(),
                    RestrictedExpression::new_bool(request.unresolved),
                ),
            ])
            .map_err(|e| format!("network request record error: {e}"))?,
        );
        request_matches.push(
            RestrictedExpression::new_record([
                (
                    "program".to_string(),
                    RestrictedExpression::new_string(request.program.clone()),
                ),
                (
                    "delegated_program".to_string(),
                    RestrictedExpression::new_string(request.delegated_program.clone()),
                ),
                (
                    "host".to_string(),
                    RestrictedExpression::new_string(request.host.clone()),
                ),
                (
                    "method".to_string(),
                    RestrictedExpression::new_string(request.method.clone()),
                ),
                (
                    "direction".to_string(),
                    RestrictedExpression::new_string(request.direction.as_str().to_string()),
                ),
            ])
            .map_err(|e| format!("network request match record error: {e}"))?,
        );
        for link in &request.payload_links {
            let link_bytes = request.program.len()
                + request.delegated_program.len()
                + request.host.len()
                + request.method.len()
                + link.source.len()
                + 256;
            if network_projection_bytes.saturating_add(link_bytes) > 2 * 1024 * 1024 {
                network_incomplete = true;
                break;
            }
            network_projection_bytes = network_projection_bytes.saturating_add(link_bytes);
            let payload = link.category;
            if seen_payloads.insert(payload.as_str().to_string()) {
                network_payloads.push(payload.as_str().to_string());
            }
            let source = link.source.as_str();
            payload_records.push(
                RestrictedExpression::new_record([
                    (
                        "program".to_string(),
                        RestrictedExpression::new_string(request.program.clone()),
                    ),
                    (
                        "delegated_program".to_string(),
                        RestrictedExpression::new_string(request.delegated_program.clone()),
                    ),
                    (
                        "host".to_string(),
                        RestrictedExpression::new_string(request.host.clone()),
                    ),
                    (
                        "method".to_string(),
                        RestrictedExpression::new_string(request.method.clone()),
                    ),
                    (
                        "direction".to_string(),
                        RestrictedExpression::new_string(request.direction.as_str().to_string()),
                    ),
                    (
                        "payload".to_string(),
                        RestrictedExpression::new_string(payload.as_str().to_string()),
                    ),
                    (
                        "source".to_string(),
                        RestrictedExpression::new_string(source.to_string()),
                    ),
                ])
                .map_err(|e| format!("network payload record error: {e}"))?,
            );
            payload_matches.push(
                RestrictedExpression::new_record([
                    (
                        "program".to_string(),
                        RestrictedExpression::new_string(request.program.clone()),
                    ),
                    (
                        "delegated_program".to_string(),
                        RestrictedExpression::new_string(request.delegated_program.clone()),
                    ),
                    (
                        "payload".to_string(),
                        RestrictedExpression::new_string(payload.as_str().to_string()),
                    ),
                    (
                        "source".to_string(),
                        RestrictedExpression::new_string(source.to_string()),
                    ),
                ])
                .map_err(|e| format!("network payload match record error: {e}"))?,
            );
        }
    }
    let network_request_records_expr = RestrictedExpression::new_set(request_records);
    let network_request_matches_expr = RestrictedExpression::new_set(request_matches);
    let network_payload_records_expr = RestrictedExpression::new_set(payload_records);
    let network_payload_matches_expr = RestrictedExpression::new_set(payload_matches);
    let network_directions_expr = RestrictedExpression::new_set(
        network_directions
            .into_iter()
            .map(RestrictedExpression::new_string),
    );
    let network_payloads_expr = RestrictedExpression::new_set(
        network_payloads
            .into_iter()
            .map(RestrictedExpression::new_string),
    );
    let network_url_lengths_expr = RestrictedExpression::new_set(
        network_url_lengths
            .into_iter()
            .map(RestrictedExpression::new_long),
    );
    let remote_hosts_expr = RestrictedExpression::new_set(
        intent
            .remote_hosts
            .iter()
            .map(|host| RestrictedExpression::new_string(host.clone())),
    );
    let flags_expr = RestrictedExpression::new_set(
        intent
            .flags
            .iter()
            .map(|f| RestrictedExpression::new_string(f.clone())),
    );
    let args_expr = RestrictedExpression::new_set(
        intent
            .positional_args
            .iter()
            .map(|a| RestrictedExpression::new_string(a.clone())),
    );
    let vars_expr = RestrictedExpression::new_set(
        intent
            .variables_used
            .iter()
            .map(|v| RestrictedExpression::new_string(v.clone())),
    );
    let env_expr = RestrictedExpression::new_set(
        intent
            .env_keys
            .iter()
            .map(|k| RestrictedExpression::new_string(k.clone())),
    );
    let redirect_targets_expr = RestrictedExpression::new_set(
        intent
            .redirects
            .iter()
            .map(|r| RestrictedExpression::new_string(r.target.clone())),
    );
    let effects_expr = RestrictedExpression::new_set(
        intent
            .effect_categories()
            .into_iter()
            .map(|c| RestrictedExpression::new_string(c.to_string())),
    );
    let affected_paths = intent.affected_paths();
    let affected_paths_expr = RestrictedExpression::new_set(
        affected_paths
            .iter()
            .cloned()
            .map(RestrictedExpression::new_string),
    );
    let affected_path_ancestors = affected_path_ancestors(&affected_paths)?;
    let affected_path_ancestors_expr = RestrictedExpression::new_set(
        affected_path_ancestors
            .into_iter()
            .map(RestrictedExpression::new_string),
    );
    let file_names = affected_file_names(&affected_paths)?;
    let file_names_expr =
        RestrictedExpression::new_set(file_names.into_iter().map(RestrictedExpression::new_string));
    let affected_ports_expr = RestrictedExpression::new_set(
        intent
            .affected_ports()
            .into_iter()
            .map(|p| RestrictedExpression::new_long(i64::from(p))),
    );
    let network_targets_expr = RestrictedExpression::new_set(
        intent
            .network_targets()
            .into_iter()
            .map(RestrictedExpression::new_string),
    );
    let intents_expr = RestrictedExpression::new_set(
        intent
            .intent_names()
            .into_iter()
            .map(|name| RestrictedExpression::new_string(name.to_string())),
    );
    let tags_expr = RestrictedExpression::new_set(
        intent
            .tags()
            .names()
            .into_iter()
            .map(|name| RestrictedExpression::new_string(name.to_string())),
    );
    let verbs_expr = RestrictedExpression::new_set(
        intent
            .verbs()
            .into_iter()
            .map(|verb| RestrictedExpression::new_string(verb.as_str().to_string())),
    );
    let network_operations_expr = RestrictedExpression::new_set(
        intent
            .network_operations()
            .into_iter()
            .map(|op| RestrictedExpression::new_string(op.as_str().to_string())),
    );
    let domains_expr = RestrictedExpression::new_set(
        intent
            .network_domains()
            .into_iter()
            .map(RestrictedExpression::new_string),
    );
    let ip_addresses_expr = RestrictedExpression::new_set(
        intent
            .network_ip_addresses()
            .into_iter()
            .map(RestrictedExpression::new_string),
    );
    let network_raw_operands_expr = RestrictedExpression::new_set(
        intent
            .network_raw_operands()
            .into_iter()
            .map(RestrictedExpression::new_string),
    );
    let has_file_write = intent
        .effects
        .iter()
        .any(|e| matches!(e, Effect::FileWrite { .. }));
    let has_file_delete = intent
        .effects
        .iter()
        .any(|e| matches!(e, Effect::FileDelete { .. }));
    let has_block_device_write = has_block_device_write(intent);
    let has_git_push_rewrite = has_git_push_rewrite(intent);
    let has_truncate = has_truncate_write(intent);

    let mut pairs = vec![
        (
            "dialect".to_string(),
            RestrictedExpression::new_string(prog.dialect.as_str().to_string()),
        ),
        (
            "program".to_string(),
            RestrictedExpression::new_string(intent.program.clone()),
        ),
        (
            "effective_program".to_string(),
            RestrictedExpression::new_string(intent.effective_program().to_string()),
        ),
        (
            "delegated_program".to_string(),
            RestrictedExpression::new_string(intent.delegated_program.clone().unwrap_or_default()),
        ),
        ("remote_hosts".to_string(), remote_hosts_expr),
        (
            "intent".to_string(),
            RestrictedExpression::new_string(intent.primary_intent_name().to_string()),
        ),
        ("intents".to_string(), intents_expr),
        ("tags".to_string(), tags_expr),
        ("verbs".to_string(), verbs_expr),
        (
            "family".to_string(),
            RestrictedExpression::new_string(intent.family.as_str().to_string()),
        ),
        (
            "flavor".to_string(),
            RestrictedExpression::new_string(intent.flavor.as_str().to_string()),
        ),
        (
            "environment_flavor".to_string(),
            RestrictedExpression::new_string(prog.hints.flavor.as_str().to_string()),
        ),
        ("effects".to_string(), effects_expr),
        ("affected_paths".to_string(), affected_paths_expr),
        (
            "affected_path_ancestors".to_string(),
            affected_path_ancestors_expr,
        ),
        ("file_names".to_string(), file_names_expr),
        ("affected_ports".to_string(), affected_ports_expr),
        ("network_targets".to_string(), network_targets_expr),
        ("network_operations".to_string(), network_operations_expr),
        ("domains".to_string(), domains_expr),
        ("ip_addresses".to_string(), ip_addresses_expr),
        (
            "network_raw_operands".to_string(),
            network_raw_operands_expr,
        ),
        (
            "has_network".to_string(),
            RestrictedExpression::new_bool(intent.has_network_effect()),
        ),
        (
            "has_dns".to_string(),
            RestrictedExpression::new_bool(intent.has_dns_resolve()),
        ),
        (
            "has_network_send".to_string(),
            RestrictedExpression::new_bool(intent.has_network_send()),
        ),
        (
            "has_network_receive".to_string(),
            RestrictedExpression::new_bool(intent.has_network_receive()),
        ),
        (
            "has_network_listen".to_string(),
            RestrictedExpression::new_bool(intent.has_network_listen()),
        ),
        (
            "has_port_bind".to_string(),
            RestrictedExpression::new_bool(intent.has_port_bind()),
        ),
        (
            "has_file_write".to_string(),
            RestrictedExpression::new_bool(has_file_write),
        ),
        (
            "has_file_delete".to_string(),
            RestrictedExpression::new_bool(has_file_delete),
        ),
        (
            "has_block_device_write".to_string(),
            RestrictedExpression::new_bool(has_block_device_write),
        ),
        (
            "has_git_push_rewrite".to_string(),
            RestrictedExpression::new_bool(has_git_push_rewrite),
        ),
        (
            "has_truncate".to_string(),
            RestrictedExpression::new_bool(has_truncate),
        ),
        (
            "has_unknown".to_string(),
            RestrictedExpression::new_bool(intent.has_unknown()),
        ),
        ("flags".to_string(), flags_expr),
        ("args".to_string(), args_expr),
        (
            "arg_count".to_string(),
            RestrictedExpression::new_long(intent.positional_args.len() as i64),
        ),
        ("variables".to_string(), vars_expr),
        ("env_keys".to_string(), env_expr),
        ("redirect_targets".to_string(), redirect_targets_expr),
        (
            "has_pipe".to_string(),
            RestrictedExpression::new_bool(intent.in_pipeline || prog.has_pipes),
        ),
        (
            "has_conditional".to_string(),
            RestrictedExpression::new_bool(intent.in_conditional || prog.has_conditionals),
        ),
        (
            "has_redirect".to_string(),
            RestrictedExpression::new_bool(!intent.redirects.is_empty()),
        ),
        (
            "has_write_redirect".to_string(),
            RestrictedExpression::new_bool(intent.redirects.iter().any(|r| r.is_write)),
        ),
        (
            "has_variable".to_string(),
            RestrictedExpression::new_bool(
                intent.has_variable || !intent.variables_used.is_empty(),
            ),
        ),
        (
            "has_command_sub".to_string(),
            RestrictedExpression::new_bool(intent.has_command_sub),
        ),
        (
            "in_subshell".to_string(),
            RestrictedExpression::new_bool(intent.in_subshell),
        ),
        (
            "in_background".to_string(),
            RestrictedExpression::new_bool(intent.in_background),
        ),
        (
            "risk_score".to_string(),
            RestrictedExpression::new_long(i64::from(risk.score())),
        ),
        (
            "canonical_operations".to_string(),
            canonical_operations_expr,
        ),
        ("canonical_operators".to_string(), canonical_operators_expr),
        (
            "canonical_unresolved".to_string(),
            RestrictedExpression::new_bool(canonical_view.unresolved),
        ),
        (
            "canonical_incomplete".to_string(),
            RestrictedExpression::new_bool(canonical_view.incomplete),
        ),
        ("canonical_matches".to_string(), canonical_matches_expr),
        (
            "canonical_target_matches".to_string(),
            canonical_target_matches_expr,
        ),
        (
            "canonical_operation_targets".to_string(),
            canonical_operation_targets_expr,
        ),
        (
            "network_request_records".to_string(),
            network_request_records_expr,
        ),
        (
            "network_request_matches".to_string(),
            network_request_matches_expr,
        ),
        (
            "network_payload_records".to_string(),
            network_payload_records_expr,
        ),
        (
            "network_payload_matches".to_string(),
            network_payload_matches_expr,
        ),
        ("network_directions".to_string(), network_directions_expr),
        ("network_payloads".to_string(), network_payloads_expr),
        ("network_url_lengths".to_string(), network_url_lengths_expr),
        (
            "network_max_url_length".to_string(),
            RestrictedExpression::new_long(max_url_length),
        ),
        (
            "network_request_count".to_string(),
            RestrictedExpression::new_long(command_requests.len() as i64),
        ),
        (
            "network_incomplete".to_string(),
            RestrictedExpression::new_bool(network_incomplete),
        ),
    ];
    if let Some(history) = prog.history.as_ref() {
        let empty_facts = abalone_intent::intent::CommandHistoryFacts::default();
        let facts = history
            .current_commands
            .get(command_index)
            .unwrap_or(&empty_facts);
        let mut history_facts: Vec<String> = Vec::new();
        let mut history_edges = Vec::new();
        for edge in &facts.edges {
            if !history_facts
                .iter()
                .any(|existing| existing == &edge.relation)
            {
                history_facts.push(edge.relation.clone());
            }
            history_edges.push(
                RestrictedExpression::new_record([
                    (
                        "relation".to_string(),
                        RestrictedExpression::new_string(edge.relation.clone()),
                    ),
                    (
                        "target".to_string(),
                        RestrictedExpression::new_string(edge.target.clone()),
                    ),
                    (
                        "raw_target".to_string(),
                        RestrictedExpression::new_string(edge.raw_target.clone()),
                    ),
                    (
                        "provenance".to_string(),
                        RestrictedExpression::new_string(edge.provenance.join(",")),
                    ),
                    (
                        "program".to_string(),
                        RestrictedExpression::new_string(edge.program.clone()),
                    ),
                    (
                        "delegated_program".to_string(),
                        RestrictedExpression::new_string(edge.delegated_program.clone()),
                    ),
                    (
                        "source_url".to_string(),
                        RestrictedExpression::new_string(
                            edge.source_url.clone().unwrap_or_default(),
                        ),
                    ),
                    (
                        "untrusted_prior".to_string(),
                        RestrictedExpression::new_bool(edge.untrusted_prior),
                    ),
                ])
                .map_err(|e| format!("history edge record error: {e}"))?,
            );
        }
        let state_record = |state: &abalone_intent::intent::PriorPathState| {
            RestrictedExpression::new_record([
                (
                    "path".to_string(),
                    RestrictedExpression::new_string(state.path.clone()),
                ),
                (
                    "raw_path".to_string(),
                    RestrictedExpression::new_string(state.raw_path.clone()),
                ),
                (
                    "provenance".to_string(),
                    RestrictedExpression::new_string(state.provenance.join(",")),
                ),
                (
                    "program".to_string(),
                    RestrictedExpression::new_string(state.program.clone()),
                ),
                (
                    "delegated_program".to_string(),
                    RestrictedExpression::new_string(state.delegated_program.clone()),
                ),
                (
                    "source_url".to_string(),
                    RestrictedExpression::new_string(state.source_url.clone().unwrap_or_default()),
                ),
                (
                    "executable".to_string(),
                    RestrictedExpression::new_bool(state.executable),
                ),
                (
                    "uncertain".to_string(),
                    RestrictedExpression::new_bool(state.uncertain),
                ),
                (
                    "untrusted_prior".to_string(),
                    RestrictedExpression::new_bool(state.untrusted_prior),
                ),
                (
                    "written_by_prior_command".to_string(),
                    RestrictedExpression::new_bool(state.written_by_prior_command),
                ),
            ])
        };
        const MAX_CONTEXT_HISTORY_STATES: usize = 4_096;
        let truncated = history.prior_states.len() > MAX_CONTEXT_HISTORY_STATES
            || facts.touched_states.len() > MAX_CONTEXT_HISTORY_STATES;
        let mut prior_state_records = Vec::new();
        for state in history.prior_states.iter().take(MAX_CONTEXT_HISTORY_STATES) {
            prior_state_records
                .push(state_record(state).map_err(|e| format!("history prior state error: {e}"))?);
        }
        let mut current_state_records = Vec::new();
        for state in facts.touched_states.iter().take(MAX_CONTEXT_HISTORY_STATES) {
            current_state_records.push(
                state_record(state).map_err(|e| format!("history current state error: {e}"))?,
            );
        }
        let mut request_matches = Vec::new();
        for request in &facts.request_matches {
            request_matches.push(
                RestrictedExpression::new_record([
                    (
                        "program".to_string(),
                        RestrictedExpression::new_string(request.program.clone()),
                    ),
                    (
                        "outer_program".to_string(),
                        RestrictedExpression::new_string(request.outer_program.clone()),
                    ),
                    (
                        "delegated_program".to_string(),
                        RestrictedExpression::new_string(request.delegated_program.clone()),
                    ),
                    (
                        "host".to_string(),
                        RestrictedExpression::new_string(request.host.clone()),
                    ),
                    (
                        "method".to_string(),
                        RestrictedExpression::new_string(request.method.clone()),
                    ),
                    (
                        "direction".to_string(),
                        RestrictedExpression::new_string(request.direction.clone()),
                    ),
                    (
                        "matching_requests".to_string(),
                        RestrictedExpression::new_long(request.matching_requests as i64),
                    ),
                    (
                        "matching_run".to_string(),
                        RestrictedExpression::new_long(request.matching_run as i64),
                    ),
                ])
                .map_err(|e| format!("history request match error: {e}"))?,
            );
        }
        if truncated {
            // Context-level state cap makes incompleteness policy-visible.
            // The flag below includes this local truncation.
        }
        pairs.push((
            "history_present".to_string(),
            RestrictedExpression::new_bool(true),
        ));
        pairs.push((
            "history_untrusted_prior".to_string(),
            RestrictedExpression::new_bool(true),
        ));
        pairs.push((
            "history_prior_command_count".to_string(),
            RestrictedExpression::new_long(history.prior_command_count as i64),
        ));
        pairs.push((
            "history_malformed".to_string(),
            RestrictedExpression::new_bool(history.prior_malformed),
        ));
        pairs.push((
            "history_denied".to_string(),
            RestrictedExpression::new_bool(history.prior_denied),
        ));
        pairs.push((
            "history_unknown".to_string(),
            RestrictedExpression::new_bool(history.prior_unknown),
        ));
        pairs.push((
            "history_incomplete".to_string(),
            RestrictedExpression::new_bool(history.incomplete || truncated),
        ));
        pairs.push((
            "history_facts".to_string(),
            RestrictedExpression::new_set(
                history_facts
                    .into_iter()
                    .map(RestrictedExpression::new_string),
            ),
        ));
        pairs.push((
            "history_edges".to_string(),
            RestrictedExpression::new_set(history_edges),
        ));
        pairs.push((
            "history_prior_states".to_string(),
            RestrictedExpression::new_set(prior_state_records),
        ));
        pairs.push((
            "history_current_states".to_string(),
            RestrictedExpression::new_set(current_state_records),
        ));
        pairs.push((
            "history_request_matches".to_string(),
            RestrictedExpression::new_set(request_matches),
        ));
        if let Some(matching_requests) = facts.matching_requests {
            pairs.push((
                "history_matching_requests".to_string(),
                RestrictedExpression::new_long(matching_requests as i64),
            ));
        }
        if let Some(matching_run) = facts.matching_run {
            pairs.push((
                "history_matching_run".to_string(),
                RestrictedExpression::new_long(matching_run as i64),
            ));
        }
    }

    Context::from_pairs(pairs).map_err(|e| format!("context error: {e}"))
}

#[derive(Default)]
struct SyntaxFeatures {
    has_pipe: bool,
    has_and_or: bool,
    has_if: bool,
    has_loop: bool,
    has_case: bool,
    has_function: bool,
    has_arithmetic: bool,
    has_extended_test: bool,
    has_subshell: bool,
    has_brace_group: bool,
    has_background: bool,
    has_negation: bool,
    has_variable: bool,
    has_command_sub: bool,
    has_process_sub: bool,
    has_redirect: bool,
    has_heredoc: bool,
}

impl SyntaxFeatures {
    // Extract Layer 1 syntax feature flags from an `IrProgram`.
    fn from_program(prog: &IrProgram) -> Self {
        let mut f = Self::default();
        f.visit_program(prog);
        f
    }

    // Convert collected syntax features into structured decision facts.
    fn to_facts(&self, dialect: ShellDialect, statement_count: usize) -> SyntaxFacts {
        SyntaxFacts {
            dialect,
            statement_count,
            has_pipe: self.has_pipe,
            has_and_or: self.has_and_or,
            has_if: self.has_if,
            has_loop: self.has_loop,
            has_case: self.has_case,
            has_function: self.has_function,
            has_arithmetic: self.has_arithmetic,
            has_extended_test: self.has_extended_test,
            has_process_sub: self.has_process_sub,
            has_heredoc: self.has_heredoc,
            has_subshell: self.has_subshell,
            has_brace_group: self.has_brace_group,
            has_background: self.has_background,
            has_negation: self.has_negation,
            has_variable: self.has_variable,
            has_command_sub: self.has_command_sub,
            has_redirect: self.has_redirect,
        }
    }

    // Walk all statements in a program to collect syntax features.
    fn visit_program(&mut self, prog: &IrProgram) {
        for s in &prog.statements {
            self.visit_statement(s);
        }
    }

    // Walk a single IR statement and record its structural syntax features.
    fn visit_statement(&mut self, stmt: &IrStatement) {
        match stmt {
            IrStatement::List(list) => {
                self.visit_pipeline(&list.first);
                for (op, pl) in &list.rest {
                    match op {
                        IrListOp::And | IrListOp::Or => self.has_and_or = true,
                        IrListOp::Background => self.has_background = true,
                        IrListOp::Seq => {}
                    }
                    self.visit_pipeline(pl);
                }
            }
            IrStatement::If(ir_if) => {
                self.has_if = true;
                for (c, b) in &ir_if.branches {
                    self.visit_program(c);
                    self.visit_program(b);
                }
                if let Some(e) = &ir_if.else_branch {
                    self.visit_program(e);
                }
            }
            IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
                self.has_loop = true;
                if let Some(items) = &ir_for.items {
                    for w in items {
                        self.visit_word(w);
                    }
                }
                self.visit_program(&ir_for.body);
            }
            IrStatement::ArithmeticFor {
                init,
                cond,
                step,
                body,
            } => {
                self.has_loop = true;
                self.has_arithmetic = true;
                if [init, cond, step].iter().any(|expr| {
                    !abalone_syntax::ir::arithmetic_expression_variables(expr).is_empty()
                }) {
                    self.has_variable = true;
                }
                self.visit_program(body);
            }
            IrStatement::Repeat(rep) => {
                self.has_loop = true;
                self.visit_word(&rep.count);
                self.visit_program(&rep.body);
            }
            IrStatement::While(lp) | IrStatement::Until(lp) => {
                self.has_loop = true;
                self.visit_program(&lp.condition);
                self.visit_program(&lp.body);
            }
            IrStatement::Case(ir_case) => {
                self.has_case = true;
                self.visit_word(&ir_case.word);
                for arm in &ir_case.arms {
                    for pattern in &arm.patterns {
                        self.visit_word(pattern);
                    }
                    self.visit_program(&arm.body);
                }
            }
            IrStatement::Function(func) => {
                self.has_function = true;
                self.visit_statement(&func.body);
            }
            IrStatement::Coproc { body, .. } => {
                self.has_background = true;
                self.visit_statement(body);
            }
            IrStatement::Trap(trap) => {
                for assignment in &trap.env_assignments {
                    self.visit_word(&assignment.value);
                }
                match &trap.action {
                    abalone_syntax::ir::TrapAction::Handler(prog) => self.visit_program(prog),
                    abalone_syntax::ir::TrapAction::Dynamic(w) => self.visit_word(w),
                    abalone_syntax::ir::TrapAction::Reset
                    | abalone_syntax::ir::TrapAction::Ignore
                    | abalone_syntax::ir::TrapAction::List => {}
                }
                if !trap.redirects.is_empty() {
                    self.has_redirect = true;
                }
                for r in &trap.redirects {
                    if matches!(
                        r.kind,
                        abalone_syntax::ir::RedirectKind::HereDoc
                            | abalone_syntax::ir::RedirectKind::HereDocStrip
                    ) {
                        self.has_heredoc = true;
                    }
                    self.visit_word(&r.target);
                }
            }
            IrStatement::Arithmetic(expr) => {
                self.has_arithmetic = true;
                if !abalone_syntax::ir::arithmetic_expression_variables(expr).is_empty() {
                    self.has_variable = true;
                }
            }
            IrStatement::ExtendedTest(words) => {
                self.has_extended_test = true;
                for w in words {
                    self.visit_word(w);
                }
            }
            IrStatement::Subshell(p) => {
                self.has_subshell = true;
                self.visit_program(p);
            }
            IrStatement::BraceGroup(p) => {
                self.has_brace_group = true;
                self.visit_program(p);
            }
        }
    }

    // Walk a pipeline and record pipe, negation, and redirect features.
    fn visit_pipeline(&mut self, pl: &abalone_syntax::ir::IrPipeline) {
        if pl.negated {
            self.has_negation = true;
        }
        if pl.elements.len() > 1 {
            self.has_pipe = true;
        }
        for elem in &pl.elements {
            match elem {
                IrPipelineElement::Command(cmd) => {
                    if !cmd.redirects.is_empty() {
                        self.has_redirect = true;
                    }
                    if let Some(prog) = &cmd.program {
                        self.visit_word(prog);
                    }
                    for a in &cmd.args {
                        self.visit_word(a);
                    }
                    for e in &cmd.env_assignments {
                        self.visit_word(&e.value);
                    }
                    for r in &cmd.redirects {
                        if matches!(
                            r.kind,
                            abalone_syntax::ir::RedirectKind::HereDoc
                                | abalone_syntax::ir::RedirectKind::HereDocStrip
                        ) {
                            self.has_heredoc = true;
                        }
                        self.visit_word(&r.target);
                    }
                }
                IrPipelineElement::Compound { stmt, redirects } => {
                    if !redirects.is_empty() {
                        self.has_redirect = true;
                    }
                    for r in redirects {
                        if matches!(
                            r.kind,
                            abalone_syntax::ir::RedirectKind::HereDoc
                                | abalone_syntax::ir::RedirectKind::HereDocStrip
                        ) {
                            self.has_heredoc = true;
                        }
                        self.visit_word(&r.target);
                    }
                    self.visit_statement(stmt);
                }
            }
        }
    }

    // Inspect a word (and any nested quoted/substituted parts) for syntax features.
    fn visit_word(&mut self, w: &IrWord) {
        for part in &w.parts {
            self.visit_word_part(part);
        }
    }

    // Recursively visit a word part, including embedded substitution programs.
    fn visit_word_part(&mut self, part: &abalone_syntax::ir::IrWordPart) {
        use abalone_syntax::ir::{IrWordPart, VarModifier};
        match part {
            IrWordPart::Variable(v) => {
                self.has_variable = true;
                if let Some(modifier) = &v.modifier {
                    let parts = match modifier {
                        VarModifier::Default(parts)
                        | VarModifier::Assign(parts)
                        | VarModifier::Error(parts)
                        | VarModifier::Alt(parts) => parts,
                    };
                    for p in parts {
                        self.visit_word_part(p);
                    }
                }
            }
            IrWordPart::Arithmetic(expr) => {
                self.has_arithmetic = true;
                if !abalone_syntax::ir::arithmetic_expression_variables(expr).is_empty() {
                    self.has_variable = true;
                }
            }
            IrWordPart::CommandSub(program) => {
                self.has_command_sub = true;
                self.visit_program(program);
            }
            IrWordPart::ProcessSub { program, .. } => {
                self.has_command_sub = true;
                self.has_process_sub = true;
                self.visit_program(program);
            }
            IrWordPart::DoubleQuoted(parts) => {
                for p in parts {
                    self.visit_word_part(p);
                }
            }
            IrWordPart::Literal(_) | IrWordPart::SingleQuoted(_) | IrWordPart::AnsiCQuoted(_) => {}
        }
    }
}

impl CedarValidator {
    // Evaluate Cedar `Action::"syntax"` against Layer 1 SyntaxFeatures.
    fn evaluate_syntax(
        &self,
        syntax_ir: &IrProgram,
        dialect: ShellDialect,
        violations: &mut Vec<ValidationViolation>,
    ) -> (Vec<String>, Vec<String>) {
        let features = SyntaxFeatures::from_program(syntax_ir);
        let syntax_facts = features.to_facts(dialect, syntax_ir.statements.len());
        let action_syntax =
            EntityUid::from_str(r#"Abalone::Action::"syntax""#).expect("valid static action uid");
        let resource = EntityUid::from_str(&format!(r#"Abalone::Shell::"{}""#, dialect.as_str()))
            .expect("valid static shell uid");

        let pairs = vec![
            (
                "dialect".to_string(),
                RestrictedExpression::new_string(dialect.as_str().to_string()),
            ),
            (
                "statement_count".to_string(),
                RestrictedExpression::new_long(syntax_ir.statements.len() as i64),
            ),
            (
                "has_pipe".to_string(),
                RestrictedExpression::new_bool(features.has_pipe),
            ),
            (
                "has_and_or".to_string(),
                RestrictedExpression::new_bool(features.has_and_or),
            ),
            (
                "has_if".to_string(),
                RestrictedExpression::new_bool(features.has_if),
            ),
            (
                "has_loop".to_string(),
                RestrictedExpression::new_bool(features.has_loop),
            ),
            (
                "has_case".to_string(),
                RestrictedExpression::new_bool(features.has_case),
            ),
            (
                "has_function".to_string(),
                RestrictedExpression::new_bool(features.has_function),
            ),
            (
                "has_arithmetic".to_string(),
                RestrictedExpression::new_bool(features.has_arithmetic),
            ),
            (
                "has_extended_test".to_string(),
                RestrictedExpression::new_bool(features.has_extended_test),
            ),
            (
                "has_process_sub".to_string(),
                RestrictedExpression::new_bool(features.has_process_sub),
            ),
            (
                "has_heredoc".to_string(),
                RestrictedExpression::new_bool(features.has_heredoc),
            ),
            (
                "has_subshell".to_string(),
                RestrictedExpression::new_bool(features.has_subshell),
            ),
            (
                "has_brace_group".to_string(),
                RestrictedExpression::new_bool(features.has_brace_group),
            ),
            (
                "has_background".to_string(),
                RestrictedExpression::new_bool(features.has_background),
            ),
            (
                "has_negation".to_string(),
                RestrictedExpression::new_bool(features.has_negation),
            ),
            (
                "has_variable".to_string(),
                RestrictedExpression::new_bool(features.has_variable),
            ),
            (
                "has_command_sub".to_string(),
                RestrictedExpression::new_bool(features.has_command_sub),
            ),
            (
                "has_redirect".to_string(),
                RestrictedExpression::new_bool(features.has_redirect),
            ),
        ];

        let context = match Context::from_pairs(pairs) {
            Ok(c) => c,
            Err(e) => {
                violations.push(ValidationViolation::new(
                    "cedar_syntax_context",
                    format!("syntax context error: {e}"),
                ));
                return (Vec::new(), Vec::new());
            }
        };

        let request = match Request::new(
            self.principal.clone(),
            action_syntax,
            resource,
            context,
            self.schema.as_ref(),
        ) {
            Ok(r) => r,
            Err(e) => {
                violations.push(ValidationViolation::new(
                    "cedar_syntax_request",
                    format!("syntax request error: {e}"),
                ));
                return (Vec::new(), Vec::new());
            }
        };

        let response = self
            .authorizer
            .is_authorized(&request, &self.policy_set, &self.entities);

        let errors: Vec<String> = response
            .diagnostics()
            .errors()
            .map(|e| e.to_string())
            .collect();
        if !errors.is_empty() {
            let diagnostic = errors.join("; ");
            let facts = DecisionFacts {
                evaluation_diagnostic: Some(diagnostic.clone()),
                syntax: Some(syntax_facts.clone()),
                ..DecisionFacts::default()
            };
            let reason = DecisionReason::new(
                ReasonCode::SyntaxEvaluationDiagnostic,
                facts,
                Vec::new(),
                Vec::new(),
            );
            violations.push(
                ValidationViolation::new(
                    "cedar_syntax_evaluation",
                    format!("Cedar syntax policy evaluation errors: {diagnostic}"),
                )
                .with_reason(reason),
            );
            return (Vec::new(), Vec::new());
        }

        let feedback = self.policy_feedback(&response);
        let policy_ids = feedback.policy_ids.clone();
        let explanations = feedback.explanations();

        if response.decision() != Decision::Allow {
            // Always fail if an explicit forbid policy matched, or if require_syntax_permit is true.
            if !policy_ids.is_empty() || self.require_syntax_permit {
                let facts = DecisionFacts {
                    syntax: Some(syntax_facts.clone()),
                    ..DecisionFacts::default()
                };
                let reason = if !policy_ids.is_empty() {
                    DecisionReason::new(
                        ReasonCode::SyntaxForbid,
                        facts,
                        policy_ids.clone(),
                        feedback.annotations.clone(),
                    )
                } else {
                    DecisionReason::new(
                        ReasonCode::SyntaxNoMatchingPermit,
                        facts,
                        Vec::new(),
                        Vec::new(),
                    )
                };
                let detail = if !policy_ids.is_empty() {
                    let mut detail = format!(
                        "shell syntax blocked by Cedar policy {}",
                        policy_ids.join(", ")
                    );
                    if !explanations.is_empty() {
                        detail.push_str(": ");
                        detail.push_str(&explanations.join("; "));
                    }
                    detail
                } else {
                    "shell syntax denied (no matching permit policy for Action::\"syntax\")"
                        .to_string()
                };
                violations.push(
                    ValidationViolation::new("cedar_syntax_deny", detail)
                        .with_policy_feedback(policy_ids.clone(), explanations.clone())
                        .with_reason(reason),
                );
            }
            return (policy_ids, explanations);
        }

        (policy_ids, explanations)
    }
}
