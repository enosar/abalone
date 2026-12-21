use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::auth::AuthorizationReceipt;
use crate::digest::sha256_hex;
use crate::planner::ExecutionPlan;
use crate::registry::{CanonicalOp, IdempotencyClass};
use crate::runtime::RawExecutionResult;

/// Machine-evaluable precondition checked before execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Precondition {
    PathExists(PathBuf),
    PathNotExists(PathBuf),
    PathIsDir(PathBuf),
    PathIsFile(PathBuf),
    PathWithinWorkspace { path: PathBuf, workspace: PathBuf },
}

/// Machine-evaluable postcondition verified after execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Postcondition {
    ExitCodeIn(Vec<i32>),
    PathExists(PathBuf),
    PathNotExists(PathBuf),
    PathModifiedAfterStart(PathBuf),
    FileNonEmpty(PathBuf),
    StdoutNotEmpty,
    StdoutContains(String),
}

/// A typed rule with mandatory flag. Mandatory rules cannot be weakened by agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractRule<T> {
    pub rule: T,
    pub mandatory: bool,
    pub description: String,
}

/// Contract attached to an [`ExecutionPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationContract {
    pub plan_digest: String,
    pub preconditions: Vec<ContractRule<Precondition>>,
    pub postconditions: Vec<ContractRule<Postcondition>>,
    pub idempotency: IdempotencyClass,
}

impl OperationContract {
    /// Automatically derive mandatory preconditions and postconditions from `plan`.
    #[must_use]
    pub fn derive_mandatory(plan: &ExecutionPlan, workspace: &std::path::Path) -> Self {
        let mut preconditions = Vec::new();
        let mut postconditions = Vec::new();

        for r in &plan.analysis.read_set {
            preconditions.push(ContractRule {
                rule: Precondition::PathWithinWorkspace {
                    path: r.clone(),
                    workspace: workspace.to_path_buf(),
                },
                mandatory: true,
                description: format!("read path `{}` must stay within workspace", r.display()),
            });
        }
        for w in &plan.analysis.write_set {
            preconditions.push(ContractRule {
                rule: Precondition::PathWithinWorkspace {
                    path: w.clone(),
                    workspace: workspace.to_path_buf(),
                },
                mandatory: true,
                description: format!("write path `{}` must stay within workspace", w.display()),
            });
        }
        for d in &plan.analysis.delete_set {
            preconditions.push(ContractRule {
                rule: Precondition::PathWithinWorkspace {
                    path: d.clone(),
                    workspace: workspace.to_path_buf(),
                },
                mandatory: true,
                description: format!("delete path `{}` must stay within workspace", d.display()),
            });
        }

        // Derive command-specific mandatory postconditions
        let mut allowed_exit_codes: Vec<i32> = vec![0];
        if let Some(last_step) = plan.steps.last() {
            if let Some(last_cmd) = last_step.pipeline.commands.last() {
                allowed_exit_codes = last_cmd
                    .semantics
                    .exit_codes
                    .iter()
                    .filter(|e| e.is_success)
                    .map(|e| e.code)
                    .collect();
                if allowed_exit_codes.is_empty() {
                    allowed_exit_codes.push(0);
                }
                match &last_cmd.semantics.canonical_op {
                    CanonicalOp::WriteFile { .. } | CanonicalOp::MakeDir { .. } => {
                        for w in &plan.analysis.write_set {
                            postconditions.push(ContractRule {
                                rule: Postcondition::PathExists(w.clone()),
                                mandatory: true,
                                description: format!(
                                    "expected written path `{}` to exist",
                                    w.display()
                                ),
                            });
                        }
                    }
                    CanonicalOp::RemoveFile { .. } => {
                        for d in &plan.analysis.delete_set {
                            postconditions.push(ContractRule {
                                rule: Postcondition::PathNotExists(d.clone()),
                                mandatory: true,
                                description: format!(
                                    "expected deleted path `{}` to be absent",
                                    d.display()
                                ),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }

        postconditions.push(ContractRule {
            rule: Postcondition::ExitCodeIn(allowed_exit_codes.clone()),
            mandatory: true,
            description: format!("final exit code must be in {allowed_exit_codes:?}"),
        });

        Self {
            plan_digest: plan.canonical_digest.clone(),
            preconditions,
            postconditions,
            idempotency: plan.analysis.idempotency,
        }
    }

    /// Attach additional agent-supplied postconditions.
    ///
    /// Agents CANNOT remove, disable, or weaken mandatory rules; this method only
    /// appends non-mandatory assertions.
    #[must_use]
    pub fn with_agent_assertions(mut self, assertions: Vec<Postcondition>) -> Self {
        for a in assertions {
            self.postconditions.push(ContractRule {
                rule: a.clone(),
                mandatory: false,
                description: format!("agent assertion: {a:?}"),
            });
        }
        self
    }
}

/// Snapshot taken immediately before execution to detect stale evidence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreExecutionSnapshot {
    pub started_at: SystemTime,
    pub path_mtimes: BTreeMap<PathBuf, Option<SystemTime>>,
}

impl PreExecutionSnapshot {
    /// Capture filesystem metadata before running `plan`.
    #[must_use]
    pub fn capture(plan: &ExecutionPlan) -> Self {
        let mut path_mtimes = BTreeMap::new();
        for p in plan
            .analysis
            .write_set
            .iter()
            .chain(plan.analysis.delete_set.iter())
        {
            let mtime = std::fs::metadata(p).ok().and_then(|m| m.modified().ok());
            path_mtimes.insert(p.clone(), mtime);
        }
        Self {
            started_at: SystemTime::now(),
            path_mtimes,
        }
    }
}

/// Distinct execution outcome classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutcomeStatus {
    /// All mandatory postconditions (and agent assertions) verified.
    Success,
    /// Process terminated or a mandatory postcondition failed cleanly.
    Failed,
    /// Plan was rejected before execution (parse, static analysis, or Cedar deny).
    Rejected,
    /// Timeout, signal, unknown executable, or stale evidence; state is uncertain.
    Indeterminate,
}

/// Retry & reconciliation guidance for an outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetryClassification {
    SafeToRetry,
    RequiresReconciliation { reason: String },
    DoNotRetry { reason: String },
}

/// Individual assertion evaluation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionResult {
    pub description: String,
    pub mandatory: bool,
    pub passed: bool,
    pub stale: bool,
    pub detail: String,
}

/// Observed filesystem or process effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEffect {
    pub kind: String,
    pub target: String,
    pub detail: String,
}

/// Reference to raw output stored in an artifact store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub id: String,
    pub byte_len: usize,
    pub sha256: String,
}

/// Tamper-evident, independently inspectable execution evidence.
///
/// Agents and LLM summarizers cannot modify or override this record without
/// invalidating `evidence_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEvidence {
    pub plan_digest: String,
    pub receipt_digest: String,
    pub outcome: OutcomeStatus,
    pub exit_codes: Vec<Option<i32>>,
    pub final_exit_code: Option<i32>,
    pub precondition_results: Vec<AssertionResult>,
    pub postcondition_results: Vec<AssertionResult>,
    pub observed_effects: Vec<ObservedEffect>,
    pub retry_classification: RetryClassification,
    pub stdout_artifact: Option<ArtifactRef>,
    pub stderr_artifact: Option<ArtifactRef>,
    pub diagnostics: Vec<String>,
    pub verified_at_ms: u128,
    pub evidence_digest: String,
}

impl ExecutionEvidence {
    /// Verify that this [`ExecutionEvidence`] has not been tampered with.
    #[must_use]
    pub fn verify_integrity(&self) -> bool {
        let mut clone = self.clone();
        clone.evidence_digest.clear();
        let json = serde_json::to_string(&clone).expect("evidence serialization is infallible");
        sha256_hex(json.as_bytes()) == self.evidence_digest
    }

    fn seal(&mut self) {
        self.evidence_digest.clear();
        let json = serde_json::to_string(self).expect("evidence serialization is infallible");
        self.evidence_digest = sha256_hex(json.as_bytes());
    }
}

/// Evaluate preconditions before execution.
#[must_use]
pub fn evaluate_preconditions(contract: &OperationContract) -> Vec<AssertionResult> {
    contract
        .preconditions
        .iter()
        .map(|rule| {
            let (passed, detail) = match &rule.rule {
                Precondition::PathExists(p) => (p.exists(), format!("exists={}", p.exists())),
                Precondition::PathNotExists(p) => (!p.exists(), format!("exists={}", p.exists())),
                Precondition::PathIsDir(p) => (p.is_dir(), format!("is_dir={}", p.is_dir())),
                Precondition::PathIsFile(p) => (p.is_file(), format!("is_file={}", p.is_file())),
                Precondition::PathWithinWorkspace { path, workspace } => {
                    let ws = workspace
                        .canonicalize()
                        .unwrap_or_else(|_| workspace.clone());
                    let ok = path.starts_with(&ws) || path.starts_with(workspace);
                    (ok, format!("within_workspace={ok}"))
                }
            };
            AssertionResult {
                description: rule.description.clone(),
                mandatory: rule.mandatory,
                passed,
                stale: false,
                detail,
            }
        })
        .collect()
}

/// Verify postconditions against [`RawExecutionResult`] and [`PreExecutionSnapshot`],
/// producing sealed [`ExecutionEvidence`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_execution(
    plan: &ExecutionPlan,
    receipt: &AuthorizationReceipt,
    contract: &OperationContract,
    snapshot: &PreExecutionSnapshot,
    raw: &RawExecutionResult,
    precondition_results: Vec<AssertionResult>,
    stdout_artifact: Option<ArtifactRef>,
    stderr_artifact: Option<ArtifactRef>,
) -> ExecutionEvidence {
    let mut postcondition_results = Vec::with_capacity(contract.postconditions.len());
    let mut any_mandatory_failed = false;
    let mut any_agent_failed = false;
    let mut any_stale = false;
    let mut diagnostics = Vec::new();

    for rule in &contract.postconditions {
        let mut stale = false;
        let (passed, detail) = match &rule.rule {
            Postcondition::ExitCodeIn(codes) => match raw.final_exit_code {
                Some(c) => (codes.contains(&c), format!("exit_code={c}")),
                None => (false, "no exit code (signal/timeout/cancel)".to_string()),
            },
            Postcondition::PathExists(p) => (p.exists(), format!("exists={}", p.exists())),
            Postcondition::PathNotExists(p) => (!p.exists(), format!("exists={}", p.exists())),
            Postcondition::PathModifiedAfterStart(p) => {
                match std::fs::metadata(p).and_then(|m| m.modified()) {
                    Ok(mtime) => {
                        if mtime < snapshot.started_at {
                            stale = true;
                            any_stale = true;
                            (
                                false,
                                format!(
                                    "stale: mtime on `{}` predates execution start",
                                    p.display()
                                ),
                            )
                        } else {
                            (true, "modified after execution start".to_string())
                        }
                    }
                    Err(e) => (false, format!("stat failed: {e}")),
                }
            }
            Postcondition::FileNonEmpty(p) => match std::fs::metadata(p) {
                Ok(m) => (m.len() > 0, format!("size={}", m.len())),
                Err(e) => (false, format!("stat failed: {e}")),
            },
            Postcondition::StdoutNotEmpty => (
                !raw.stdout.is_empty(),
                format!("stdout_bytes={}", raw.stdout.len()),
            ),
            Postcondition::StdoutContains(needle) => {
                let s = String::from_utf8_lossy(&raw.stdout);
                let ok = s.contains(needle);
                (ok, format!("contains({needle:?})={ok}"))
            }
        };

        if !passed {
            if rule.mandatory {
                any_mandatory_failed = true;
            } else {
                any_agent_failed = true;
            }
        }

        postcondition_results.push(AssertionResult {
            description: rule.description.clone(),
            mandatory: rule.mandatory,
            passed,
            stale,
            detail,
        });
    }

    let mut observed_effects = Vec::new();
    for w in &plan.analysis.write_set {
        if w.exists() {
            observed_effects.push(ObservedEffect {
                kind: "file_present_after_write".to_string(),
                target: w.to_string_lossy().into_owned(),
                detail: "verified on disk".to_string(),
            });
        }
    }

    // Core Invariant: Verification — never classify as Success unless all mandatory
    // postconditions pass, no timeout/cancel, and no unknown indeterminate state.
    let outcome = if raw.timed_out
        || raw.cancelled
        || any_stale
        || plan.analysis.has_unknown_executables && raw.final_exit_code.is_none()
    {
        if raw.timed_out {
            diagnostics.push("execution timed out; state may be partially applied".to_string());
        }
        if raw.cancelled {
            diagnostics.push("execution cancelled; state may be partially applied".to_string());
        }
        if any_stale {
            diagnostics.push("stale verification evidence detected".to_string());
        }
        OutcomeStatus::Indeterminate
    } else if any_mandatory_failed || any_agent_failed {
        OutcomeStatus::Failed
    } else {
        OutcomeStatus::Success
    };

    let retry_classification = match outcome {
        OutcomeStatus::Success => RetryClassification::SafeToRetry,
        OutcomeStatus::Indeterminate => RetryClassification::RequiresReconciliation {
            reason: "operation outcome is indeterminate; inspect workspace state before retrying"
                .to_string(),
        },
        OutcomeStatus::Failed | OutcomeStatus::Rejected => match contract.idempotency {
            IdempotencyClass::Idempotent => RetryClassification::SafeToRetry,
            IdempotencyClass::Conditional => RetryClassification::RequiresReconciliation {
                reason: "conditional idempotency; verify preconditions before retry".to_string(),
            },
            IdempotencyClass::NonIdempotent => RetryClassification::DoNotRetry {
                reason: "non-idempotent operation failed; automatic retry unsafe".to_string(),
            },
        },
    };

    let verified_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    let mut evidence = ExecutionEvidence {
        plan_digest: plan.canonical_digest.clone(),
        receipt_digest: receipt.receipt_digest.clone(),
        outcome,
        exit_codes: raw.pipeline_exit_codes.clone(),
        final_exit_code: raw.final_exit_code,
        precondition_results,
        postcondition_results,
        observed_effects,
        retry_classification,
        stdout_artifact,
        stderr_artifact,
        diagnostics,
        verified_at_ms,
        evidence_digest: String::new(),
    };
    evidence.seal();
    evidence
}
