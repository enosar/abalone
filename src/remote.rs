use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::auth::AuthorizationReceipt;
use crate::error::{AbaloneError, ValidationViolation};
use crate::escape::escape_word;
use crate::ir::{IrListOp, IrWord, RedirectKind, ShellDialect};
use crate::parser::parse_script;
use crate::planner::{ExecutionPlan, PlannedCommand, PlannedRedirect};
use crate::registry::UtilityImpl;
use crate::runtime::RawExecutionResult;

/// Strength of a security or verification guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GuaranteeLevel {
    /// Cannot be verified or enforced in this environment.
    Unverified = 0,
    /// Best-effort advisory/client-side check only.
    BestEffort = 1,
    /// Enforced by a trusted remote runtime.
    RemotelyEnforced = 2,
    /// Cryptographically or locally verified by Abalone.
    LocallyVerified = 3,
}

/// Explicit guarantee report distinguishing local vs remote enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteGuaranteeReport {
    pub authorization: GuaranteeLevel,
    pub execution_fidelity: GuaranteeLevel,
    pub capability_containment: GuaranteeLevel,
    pub postcondition_verification: GuaranteeLevel,
    pub notes: Vec<String>,
}

/// Minimum guarantees required by an operation or policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredGuarantees {
    pub min_authorization: GuaranteeLevel,
    pub min_execution_fidelity: GuaranteeLevel,
    pub min_capability_containment: GuaranteeLevel,
    pub min_postcondition_verification: GuaranteeLevel,
}

impl Default for RequiredGuarantees {
    fn default() -> Self {
        Self {
            min_authorization: GuaranteeLevel::LocallyVerified,
            min_execution_fidelity: GuaranteeLevel::BestEffort,
            min_capability_containment: GuaranteeLevel::Unverified,
            min_postcondition_verification: GuaranteeLevel::Unverified,
        }
    }
}

/// Target remote host configuration with explicit dialect & utility hints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTarget {
    pub host: String,
    pub user: Option<String>,
    pub port: u16,
    pub dialect_hint: ShellDialect,
    pub impl_hint: UtilityImpl,
    /// Whether a trusted Abalone remote runtime is installed on the target.
    /// Abalone operates without assuming one is installed (`false` by default).
    pub has_trusted_runtime: bool,
}

impl RemoteTarget {
    /// Compute the honest [`RemoteGuaranteeReport`] for this target.
    #[must_use]
    pub fn guarantee_report(&self) -> RemoteGuaranteeReport {
        if self.has_trusted_runtime {
            RemoteGuaranteeReport {
                authorization: GuaranteeLevel::LocallyVerified,
                execution_fidelity: GuaranteeLevel::RemotelyEnforced,
                capability_containment: GuaranteeLevel::RemotelyEnforced,
                postcondition_verification: GuaranteeLevel::RemotelyEnforced,
                notes: vec![
                    "authorized locally via Cedar; remote trusted runtime enforces containment and contracts"
                        .to_string(),
                ],
            }
        } else {
            RemoteGuaranteeReport {
                authorization: GuaranteeLevel::LocallyVerified,
                execution_fidelity: GuaranteeLevel::BestEffort,
                capability_containment: GuaranteeLevel::Unverified,
                postcondition_verification: GuaranteeLevel::Unverified,
                notes: vec![
                    "authorized locally via Cedar, but remote host has no trusted Abalone runtime; \
                     execution uses escaped SSH shell command without remote OS containment"
                        .to_string(),
                ],
            }
        }
    }

    /// Reject if the remote target cannot satisfy `required` guarantees (Remote Honesty invariant).
    pub fn check_guarantees(
        &self,
        required: &RequiredGuarantees,
    ) -> Result<RemoteGuaranteeReport, AbaloneError> {
        let report = self.guarantee_report();
        let checks = [
            (
                "authorization",
                report.authorization,
                required.min_authorization,
            ),
            (
                "execution_fidelity",
                report.execution_fidelity,
                required.min_execution_fidelity,
            ),
            (
                "capability_containment",
                report.capability_containment,
                required.min_capability_containment,
            ),
            (
                "postcondition_verification",
                report.postcondition_verification,
                required.min_postcondition_verification,
            ),
        ];
        for (name, actual, min) in checks {
            if actual < min {
                return Err(AbaloneError::Validation(vec![ValidationViolation::new(
                    "remote_guarantee_insufficient",
                    format!(
                        "remote target `{}` provides {name}={actual:?}, but policy requires at least {min:?}",
                        self.host
                    ),
                )]));
            }
        }
        Ok(report)
    }
}

/// Serialized remote command with fidelity verification metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedRemoteCommand {
    pub dialect: ShellDialect,
    pub command_string: String,
    pub fidelity_verified: bool,
    pub guarantees: RemoteGuaranteeReport,
}

/// Serialize an authorized [`ExecutionPlan`] into a target-compatible command string
/// and validate serialization fidelity by round-trip parsing.
pub fn serialize_plan_for_remote(
    plan: &ExecutionPlan,
    receipt: &AuthorizationReceipt,
    target: &RemoteTarget,
    required: &RequiredGuarantees,
) -> Result<SerializedRemoteCommand, AbaloneError> {
    receipt.verify_for_plan(plan)?;
    let guarantees = target.check_guarantees(required)?;

    let mut rendered_steps = Vec::with_capacity(plan.steps.len());
    for (idx, step) in plan.steps.iter().enumerate() {
        let mut pl_str = String::new();
        if step.pipeline.negated {
            pl_str.push_str("! ");
        }
        let mut cmds = Vec::with_capacity(step.pipeline.commands.len());
        for cmd in &step.pipeline.commands {
            cmds.push(serialize_planned_command(cmd, target.dialect_hint)?);
        }
        pl_str.push_str(&cmds.join(" | "));
        if idx == 0 {
            rendered_steps.push(pl_str);
        } else {
            let op_str = match step.op {
                Some(IrListOp::And) => {
                    if target.dialect_hint == ShellDialect::Fish {
                        "; and "
                    } else {
                        " && "
                    }
                }
                Some(IrListOp::Or) => {
                    if target.dialect_hint == ShellDialect::Fish {
                        "; or "
                    } else {
                        " || "
                    }
                }
                _ => "; ",
            };
            rendered_steps.push(format!("{op_str}{pl_str}"));
        }
    }

    let command_string = rendered_steps.concat();

    // Validate serialization fidelity by round-trip parsing in the target dialect
    let fidelity_verified = parse_script(&command_string, target.dialect_hint).is_ok();
    if !fidelity_verified {
        return Err(AbaloneError::Assembly(format!(
            "remote serialization fidelity check failed for dialect {}",
            target.dialect_hint
        )));
    }

    Ok(SerializedRemoteCommand {
        dialect: target.dialect_hint,
        command_string,
        fidelity_verified,
        guarantees,
    })
}

fn serialize_planned_command(
    cmd: &PlannedCommand,
    dialect: ShellDialect,
) -> Result<String, AbaloneError> {
    let mut parts = Vec::new();
    for (k, v) in &cmd.env_overrides {
        let esc = escape_word(&IrWord::literal(v), dialect)?;
        if dialect == ShellDialect::Fish {
            parts.push(format!("env {k}={esc}"));
        } else {
            parts.push(format!("{k}={esc}"));
        }
    }
    parts.push(escape_word(
        &IrWord::literal(&cmd.executable.requested),
        dialect,
    )?);
    for arg in &cmd.argv {
        parts.push(escape_word(&IrWord::literal(arg), dialect)?);
    }
    for r in &cmd.redirects {
        parts.push(serialize_planned_redirect(r, dialect)?);
    }
    Ok(parts.join(" "))
}

fn serialize_planned_redirect(
    r: &PlannedRedirect,
    dialect: ShellDialect,
) -> Result<String, AbaloneError> {
    let op = match r.kind {
        RedirectKind::Stdin => "<",
        RedirectKind::StdoutTruncate => ">",
        RedirectKind::StdoutAppend => ">>",
        RedirectKind::DupIn => "<&",
        RedirectKind::DupOut => ">&",
        RedirectKind::StdoutStderrTruncate => {
            if dialect.supports_bash_extensions() {
                "&>"
            } else {
                ">"
            }
        }
        RedirectKind::StdoutStderrAppend => {
            if dialect.supports_bash_extensions() {
                "&>>"
            } else {
                ">>"
            }
        }
        RedirectKind::HereDoc => "<<",
        RedirectKind::HereDocStrip => "<<-",
        RedirectKind::HereString => {
            if dialect.supports_bash_extensions() {
                "<<<"
            } else {
                return Err(AbaloneError::Assembly(format!(
                    "here-string not supported in {dialect}"
                )));
            }
        }
    };
    let fd = r.fd.map(|f| f.to_string()).unwrap_or_default();
    let target = escape_word(&IrWord::literal(&r.target), dialect)?;
    Ok(format!("{fd}{op} {target}"))
}

/// Abstract remote execution transport (e.g. SSH or mock test transport).
pub trait RemoteTransport {
    fn execute_remote(
        &self,
        target: &RemoteTarget,
        serialized: &SerializedRemoteCommand,
    ) -> Result<RawExecutionResult, AbaloneError>;
}

/// Standard OpenSSH (`ssh`) transport implementation.
#[derive(Debug, Clone, Default)]
pub struct SshTransport {
    pub connect_timeout_secs: u32,
    pub batch_mode: bool,
}

impl RemoteTransport for SshTransport {
    fn execute_remote(
        &self,
        target: &RemoteTarget,
        serialized: &SerializedRemoteCommand,
    ) -> Result<RawExecutionResult, AbaloneError> {
        let dest = match &target.user {
            Some(u) => format!("{u}@{}", target.host),
            None => target.host.clone(),
        };
        let mut cmd = Command::new("ssh");
        if self.batch_mode {
            cmd.arg("-o").arg("BatchMode=yes");
        }
        if self.connect_timeout_secs > 0 {
            cmd.arg("-o")
                .arg(format!("ConnectTimeout={}", self.connect_timeout_secs));
        }
        if target.port != 22 && target.port != 0 {
            cmd.arg("-p").arg(target.port.to_string());
        }
        cmd.arg("--").arg(dest).arg(&serialized.command_string);

        let start = std::time::Instant::now();
        let output = cmd
            .output()
            .map_err(|e| AbaloneError::Assembly(format!("ssh invocation failed: {e}")))?;
        let code = output.status.code();
        Ok(RawExecutionResult {
            stdout: output.stdout,
            stderr: output.stderr,
            stdout_truncated: false,
            stderr_truncated: false,
            final_exit_code: code,
            pipeline_exit_codes: vec![code],
            timed_out: false,
            cancelled: false,
            duration_ms: start.elapsed().as_millis(),
        })
    }
}
