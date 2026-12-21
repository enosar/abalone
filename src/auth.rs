use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityUid, PolicySet, Request,
    RestrictedExpression, Schema,
};
use serde::{Deserialize, Serialize};

use crate::digest::sha256_hex;
use crate::error::{AbaloneError, ValidationViolation};
use crate::planner::{Capability, ExecutionPlan, PlannedCommand};

/// Typed Cedar schema for Abalone principals, resources, actions, and contexts.
pub const ABALONE_CEDAR_SCHEMA: &str = r#"
namespace Abalone {
    entity User;
    entity Agent;
    entity Session;
    entity Workspace;
    entity Principal = {
        user: String,
        agent: String,
        session: String,
        workspace: String
    };
    entity Command;
    entity Executable;
    entity Path;
    entity NetworkTarget;
    entity Plan = {
        digest: String,
        step_count: Long
    };

    action "syntax" appliesTo {
        principal: [Principal],
        resource: [Command],
        context: {
            dialect: String,
            has_subshell: Bool,
            has_background: Bool
        }
    };

    action "execute" appliesTo {
        principal: [Principal],
        resource: [Command],
        context: {
            program: String,
            resolved_path: String,
            known_utility: Bool,
            irreversible: Bool,
            has_network: Bool,
            has_file_write: Bool,
            has_file_delete: Bool,
            read_paths: Set<String>,
            write_paths: Set<String>,
            delete_paths: Set<String>,
            network_targets: Set<String>,
            capabilities: Set<String>,
            user: String,
            agent: String,
            session: String,
            workspace: String
        }
    };

    action "plan_execute" appliesTo {
        principal: [Principal],
        resource: [Plan],
        context: {
            plan_digest: String,
            step_count: Long,
            has_unknown_executables: Bool,
            irreversible_count: Long,
            read_paths: Set<String>,
            write_paths: Set<String>,
            delete_paths: Set<String>,
            network_targets: Set<String>,
            capabilities: Set<String>,
            user: String,
            agent: String,
            session: String,
            workspace: String
        }
    };
}
"#;

/// Identity tuple for an execution request (user, agent, session, workspace).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionIdentity {
    pub user: String,
    pub agent: String,
    pub session: String,
    pub workspace: String,
}

impl Default for ExecutionIdentity {
    fn default() -> Self {
        Self {
            user: "default-user".to_string(),
            agent: "default-agent".to_string(),
            session: "default-session".to_string(),
            workspace: "/workspace".to_string(),
        }
    }
}

/// Cryptographically bound authorization receipt for an immutable [`ExecutionPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationReceipt {
    pub plan_digest: String,
    pub identity: ExecutionIdentity,
    pub allowed: bool,
    pub diagnostics: Vec<String>,
    pub authorized_capabilities: BTreeSet<Capability>,
    pub issued_at_ms: u128,
    pub receipt_digest: String,
}

impl AuthorizationReceipt {
    /// Verify that this receipt is intact, grants authorization, and matches `plan`.
    pub fn verify_for_plan(&self, plan: &ExecutionPlan) -> Result<(), AbaloneError> {
        plan.verify_integrity()?;
        let expected_receipt_digest = compute_receipt_digest(
            &self.plan_digest,
            &self.identity,
            self.allowed,
            self.issued_at_ms,
        );
        if self.receipt_digest != expected_receipt_digest {
            return Err(AbaloneError::Validation(vec![ValidationViolation::new(
                "receipt_tampered",
                "authorization receipt digest verification failed",
            )]));
        }
        if !self.allowed {
            return Err(AbaloneError::Validation(vec![ValidationViolation::new(
                "authorization_denied",
                format!("plan was denied: {}", self.diagnostics.join("; ")),
            )]));
        }
        if self.plan_digest != plan.canonical_digest {
            return Err(AbaloneError::Validation(vec![ValidationViolation::new(
                "plan_modified_after_auth",
                format!(
                    "plan digest `{}` does not match authorized digest `{}`",
                    plan.canonical_digest, self.plan_digest
                ),
            )]));
        }
        Ok(())
    }
}

/// Cedar-based plan authorizer supporting typed schema, composed effects, and default-deny.
pub struct PlanAuthorizer {
    policy_set: PolicySet,
    schema: Schema,
    authorizer: Authorizer,
}

impl PlanAuthorizer {
    /// Compile a Cedar policy set against [`ABALONE_CEDAR_SCHEMA`].
    pub fn new(policy_src: &str) -> Result<Self, AbaloneError> {
        let policy_set = PolicySet::from_str(policy_src)
            .map_err(|e| AbaloneError::CedarSpec(format!("invalid Cedar policy: {e}")))?;
        let (schema, _) = Schema::from_cedarschema_str(ABALONE_CEDAR_SCHEMA)
            .map_err(|e| AbaloneError::CedarSpec(format!("invalid internal Cedar schema: {e}")))?;
        Ok(Self {
            policy_set,
            schema,
            authorizer: Authorizer::new(),
        })
    }

    /// Authorize an [`ExecutionPlan`] for `identity`, evaluating both individual
    /// operations (`Action::"execute"`) and composed plan effects (`Action::"plan_execute"`).
    /// Default-deny: every command AND the composed plan must be explicitly permitted
    /// and not forbidden.
    pub fn authorize_plan(
        &self,
        plan: &ExecutionPlan,
        identity: &ExecutionIdentity,
    ) -> Result<AuthorizationReceipt, AbaloneError> {
        plan.verify_integrity()?;

        let principal_uid = EntityUid::from_str(&format!(
            r#"Abalone::Principal::"{}""#,
            escape_cedar_id(&identity.agent)
        ))
        .map_err(|e| AbaloneError::CedarSpec(format!("invalid principal: {e}")))?;

        let plan_uid = EntityUid::from_str(&format!(
            r#"Abalone::Plan::"{}""#,
            escape_cedar_id(&plan.canonical_digest)
        ))
        .map_err(|e| AbaloneError::CedarSpec(format!("invalid plan entity: {e}")))?;

        let mut entity_list = Vec::new();
        let principal_entity = Entity::new(
            principal_uid.clone(),
            [
                (
                    "user".into(),
                    RestrictedExpression::new_string(identity.user.clone()),
                ),
                (
                    "agent".into(),
                    RestrictedExpression::new_string(identity.agent.clone()),
                ),
                (
                    "session".into(),
                    RestrictedExpression::new_string(identity.session.clone()),
                ),
                (
                    "workspace".into(),
                    RestrictedExpression::new_string(identity.workspace.clone()),
                ),
            ]
            .into_iter()
            .collect(),
            std::collections::HashSet::new(),
        )
        .map_err(|e| AbaloneError::CedarSpec(format!("principal entity error: {e}")))?;
        entity_list.push(principal_entity);

        let plan_entity = Entity::new(
            plan_uid.clone(),
            [
                (
                    "digest".into(),
                    RestrictedExpression::new_string(plan.canonical_digest.clone()),
                ),
                (
                    "step_count".into(),
                    RestrictedExpression::new_long(plan.steps.len() as i64),
                ),
            ]
            .into_iter()
            .collect(),
            std::collections::HashSet::new(),
        )
        .map_err(|e| AbaloneError::CedarSpec(format!("plan entity error: {e}")))?;
        entity_list.push(plan_entity);

        let entities = Entities::from_entities(entity_list, Some(&self.schema))
            .map_err(|e| AbaloneError::CedarSpec(format!("entities error: {e}")))?;

        let mut diagnostics = Vec::new();
        let mut all_allowed = true;

        // 1. Evaluate each individual command in the plan.
        let action_execute =
            EntityUid::from_str(r#"Abalone::Action::"execute""#).expect("valid action");
        for step in &plan.steps {
            for cmd in &step.pipeline.commands {
                let cmd_uid = EntityUid::from_str(&format!(
                    r#"Abalone::Command::"{}""#,
                    escape_cedar_id(&cmd.executable.requested)
                ))
                .map_err(|e| AbaloneError::CedarSpec(format!("command entity error: {e}")))?;
                let ctx = build_cmd_ctx(cmd, plan, identity)?;
                let req = Request::new(
                    principal_uid.clone(),
                    action_execute.clone(),
                    cmd_uid,
                    ctx,
                    Some(&self.schema),
                )
                .map_err(|e| AbaloneError::CedarSpec(format!("request error: {e}")))?;
                let resp = self
                    .authorizer
                    .is_authorized(&req, &self.policy_set, &entities);
                if resp.decision() != Decision::Allow {
                    all_allowed = false;
                    let reasons: Vec<String> =
                        resp.diagnostics().reason().map(|r| r.to_string()).collect();
                    diagnostics.push(format!(
                        "command `{}` denied (policies: {})",
                        cmd.executable.requested,
                        if reasons.is_empty() {
                            "no matching permit".to_string()
                        } else {
                            reasons.join(", ")
                        }
                    ));
                }
            }
        }

        // 2. Evaluate composed plan effects (`Action::"plan_execute"`).
        let action_plan =
            EntityUid::from_str(r#"Abalone::Action::"plan_execute""#).expect("valid action");
        let plan_ctx = build_plan_ctx(plan, identity)?;
        let plan_req = Request::new(
            principal_uid,
            action_plan,
            plan_uid,
            plan_ctx,
            Some(&self.schema),
        )
        .map_err(|e| AbaloneError::CedarSpec(format!("plan request error: {e}")))?;
        let plan_resp = self
            .authorizer
            .is_authorized(&plan_req, &self.policy_set, &entities);
        if plan_resp.decision() != Decision::Allow {
            all_allowed = false;
            let reasons: Vec<String> = plan_resp
                .diagnostics()
                .reason()
                .map(|r| r.to_string())
                .collect();
            diagnostics.push(format!(
                "composed plan denied (policies: {})",
                if reasons.is_empty() {
                    "no matching permit".to_string()
                } else {
                    reasons.join(", ")
                }
            ));
        } else {
            for r in plan_resp.diagnostics().reason() {
                diagnostics.push(format!("permitted by {r}"));
            }
        }

        let issued_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let receipt_digest =
            compute_receipt_digest(&plan.canonical_digest, identity, all_allowed, issued_at_ms);

        Ok(AuthorizationReceipt {
            plan_digest: plan.canonical_digest.clone(),
            identity: identity.clone(),
            allowed: all_allowed,
            diagnostics,
            authorized_capabilities: if all_allowed {
                plan.analysis.capabilities.clone()
            } else {
                BTreeSet::new()
            },
            issued_at_ms,
            receipt_digest,
        })
    }
}

fn build_cmd_ctx(
    cmd: &PlannedCommand,
    plan: &ExecutionPlan,
    identity: &ExecutionIdentity,
) -> Result<Context, AbaloneError> {
    let resolved = cmd
        .executable
        .resolved_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let read_paths: Vec<RestrictedExpression> = plan
        .analysis
        .read_set
        .iter()
        .map(|p| RestrictedExpression::new_string(p.to_string_lossy().into_owned()))
        .collect();
    let write_paths: Vec<RestrictedExpression> = plan
        .analysis
        .write_set
        .iter()
        .map(|p| RestrictedExpression::new_string(p.to_string_lossy().into_owned()))
        .collect();
    let delete_paths: Vec<RestrictedExpression> = plan
        .analysis
        .delete_set
        .iter()
        .map(|p| RestrictedExpression::new_string(p.to_string_lossy().into_owned()))
        .collect();
    let net_targets: Vec<RestrictedExpression> = plan
        .analysis
        .network_targets
        .iter()
        .map(|s| RestrictedExpression::new_string(s.clone()))
        .collect();
    let caps: Vec<RestrictedExpression> = plan
        .analysis
        .capabilities
        .iter()
        .map(|c| RestrictedExpression::new_string(format!("{c:?}")))
        .collect();

    let has_network = cmd
        .semantics
        .effects
        .contains(&crate::registry::EffectKind::Network);
    let has_file_write = cmd
        .semantics
        .effects
        .contains(&crate::registry::EffectKind::FileWrite);
    let has_file_delete = cmd
        .semantics
        .effects
        .contains(&crate::registry::EffectKind::FileDelete);

    Context::from_pairs([
        (
            "program".into(),
            RestrictedExpression::new_string(cmd.executable.requested.clone()),
        ),
        (
            "resolved_path".into(),
            RestrictedExpression::new_string(resolved),
        ),
        (
            "known_utility".into(),
            RestrictedExpression::new_bool(cmd.semantics.known_utility),
        ),
        (
            "irreversible".into(),
            RestrictedExpression::new_bool(cmd.semantics.irreversible),
        ),
        (
            "has_network".into(),
            RestrictedExpression::new_bool(has_network),
        ),
        (
            "has_file_write".into(),
            RestrictedExpression::new_bool(has_file_write),
        ),
        (
            "has_file_delete".into(),
            RestrictedExpression::new_bool(has_file_delete),
        ),
        (
            "read_paths".into(),
            RestrictedExpression::new_set(read_paths),
        ),
        (
            "write_paths".into(),
            RestrictedExpression::new_set(write_paths),
        ),
        (
            "delete_paths".into(),
            RestrictedExpression::new_set(delete_paths),
        ),
        (
            "network_targets".into(),
            RestrictedExpression::new_set(net_targets),
        ),
        ("capabilities".into(), RestrictedExpression::new_set(caps)),
        (
            "user".into(),
            RestrictedExpression::new_string(identity.user.clone()),
        ),
        (
            "agent".into(),
            RestrictedExpression::new_string(identity.agent.clone()),
        ),
        (
            "session".into(),
            RestrictedExpression::new_string(identity.session.clone()),
        ),
        (
            "workspace".into(),
            RestrictedExpression::new_string(identity.workspace.clone()),
        ),
    ])
    .map_err(|e| AbaloneError::CedarSpec(format!("command context error: {e}")))
}

fn build_plan_ctx(
    plan: &ExecutionPlan,
    identity: &ExecutionIdentity,
) -> Result<Context, AbaloneError> {
    let read_paths: Vec<RestrictedExpression> = plan
        .analysis
        .read_set
        .iter()
        .map(|p| RestrictedExpression::new_string(p.to_string_lossy().into_owned()))
        .collect();
    let write_paths: Vec<RestrictedExpression> = plan
        .analysis
        .write_set
        .iter()
        .map(|p| RestrictedExpression::new_string(p.to_string_lossy().into_owned()))
        .collect();
    let delete_paths: Vec<RestrictedExpression> = plan
        .analysis
        .delete_set
        .iter()
        .map(|p| RestrictedExpression::new_string(p.to_string_lossy().into_owned()))
        .collect();
    let net_targets: Vec<RestrictedExpression> = plan
        .analysis
        .network_targets
        .iter()
        .map(|s| RestrictedExpression::new_string(s.clone()))
        .collect();
    let caps: Vec<RestrictedExpression> = plan
        .analysis
        .capabilities
        .iter()
        .map(|c| RestrictedExpression::new_string(format!("{c:?}")))
        .collect();

    Context::from_pairs([
        (
            "plan_digest".into(),
            RestrictedExpression::new_string(plan.canonical_digest.clone()),
        ),
        (
            "step_count".into(),
            RestrictedExpression::new_long(plan.steps.len() as i64),
        ),
        (
            "has_unknown_executables".into(),
            RestrictedExpression::new_bool(plan.analysis.has_unknown_executables),
        ),
        (
            "irreversible_count".into(),
            RestrictedExpression::new_long(plan.analysis.irreversible_ops.len() as i64),
        ),
        (
            "read_paths".into(),
            RestrictedExpression::new_set(read_paths),
        ),
        (
            "write_paths".into(),
            RestrictedExpression::new_set(write_paths),
        ),
        (
            "delete_paths".into(),
            RestrictedExpression::new_set(delete_paths),
        ),
        (
            "network_targets".into(),
            RestrictedExpression::new_set(net_targets),
        ),
        ("capabilities".into(), RestrictedExpression::new_set(caps)),
        (
            "user".into(),
            RestrictedExpression::new_string(identity.user.clone()),
        ),
        (
            "agent".into(),
            RestrictedExpression::new_string(identity.agent.clone()),
        ),
        (
            "session".into(),
            RestrictedExpression::new_string(identity.session.clone()),
        ),
        (
            "workspace".into(),
            RestrictedExpression::new_string(identity.workspace.clone()),
        ),
    ])
    .map_err(|e| AbaloneError::CedarSpec(format!("plan context error: {e}")))
}

fn escape_cedar_id(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn compute_receipt_digest(
    plan_digest: &str,
    identity: &ExecutionIdentity,
    allowed: bool,
    issued_at_ms: u128,
) -> String {
    let payload = format!(
        "{plan_digest}:{}:{}:{}:{}:{allowed}:{issued_at_ms}",
        identity.user, identity.agent, identity.session, identity.workspace
    );
    sha256_hex(payload.as_bytes())
}
