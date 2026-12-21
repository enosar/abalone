use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::auth::{ExecutionIdentity, PlanAuthorizer};
use crate::contracts::{
    evaluate_preconditions, verify_execution, ArtifactRef, ExecutionEvidence, OperationContract,
    OutcomeStatus, Postcondition, PreExecutionSnapshot,
};
use crate::digest::sha256_hex;
use crate::error::AbaloneError;
use crate::ir::{IrProgram, ShellDialect, SourceSpan};
use crate::parser::parse_script;
use crate::planner::{build_execution_plan, ExecutionPlan, PlannerConfig};
use crate::registry::{PlatformHint, UtilityRegistry};
use crate::runtime::{execute_plan, RuntimeConfig};

/// Configurable output limits for agent tool responses to minimize token overhead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputLimits {
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
    pub max_lines: usize,
}

impl Default for OutputLimits {
    fn default() -> Self {
        Self {
            max_stdout_bytes: 4096,
            max_stderr_bytes: 2048,
            max_lines: 100,
        }
    }
}

/// Deterministic output filter applied to preview output (raw output remains in [`ArtifactStore`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputFilter {
    None,
    Head(usize),
    Tail(usize),
    Contains(String),
    DeduplicateLines,
}

impl OutputFilter {
    /// Apply this deterministic filter and [`OutputLimits`] to raw bytes.
    #[must_use]
    pub fn apply(&self, raw: &[u8], max_bytes: usize, max_lines: usize) -> String {
        let text = String::from_utf8_lossy(raw);
        let lines: Vec<&str> = text.lines().collect();
        let filtered: Vec<&str> = match self {
            OutputFilter::None => lines,
            OutputFilter::Head(n) => lines.into_iter().take(*n).collect(),
            OutputFilter::Tail(n) => {
                let skip = lines.len().saturating_sub(*n);
                lines.into_iter().skip(skip).collect()
            }
            OutputFilter::Contains(pat) => lines
                .into_iter()
                .filter(|l| l.contains(pat.as_str()))
                .collect(),
            OutputFilter::DeduplicateLines => {
                let mut seen = std::collections::BTreeSet::new();
                lines.into_iter().filter(|l| seen.insert(*l)).collect()
            }
        };

        let mut out = String::new();
        for (idx, line) in filtered.into_iter().take(max_lines).enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            if out.len() + line.len() > max_bytes {
                let avail = max_bytes.saturating_sub(out.len());
                let end = line.floor_char_boundary(avail);
                out.push_str(&line[..end]);
                break;
            }
            out.push_str(line);
        }
        out
    }
}

/// In-memory artifact store preserving full raw stdout/stderr bytes.
#[derive(Debug, Clone, Default)]
pub struct ArtifactStore {
    items: BTreeMap<String, Vec<u8>>,
}

impl ArtifactStore {
    /// Store raw bytes and return an immutable [`ArtifactRef`].
    pub fn put(&mut self, prefix: &str, data: Vec<u8>) -> ArtifactRef {
        let hash = sha256_hex(&data);
        let id = format!("{prefix}-{}", &hash[..16]);
        let byte_len = data.len();
        self.items.insert(id.clone(), data);
        ArtifactRef {
            id,
            byte_len,
            sha256: hash,
        }
    }

    /// Retrieve raw artifact bytes by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&[u8]> {
        self.items.get(id).map(Vec::as_slice)
    }
}

/// Machine-readable error with suggested corrections for AI agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentError {
    pub code: String,
    pub message: String,
    pub span: Option<SourceSpan>,
    pub suggested_fixes: Vec<String>,
}

impl From<AbaloneError> for AgentError {
    fn from(err: AbaloneError) -> Self {
        match &err {
            AbaloneError::Parse(pe) => {
                let mut fixes = Vec::new();
                if pe.message.contains("Fish") {
                    fixes.push("Use Fish syntax (`; and`, `; or`, `(...)`) or switch dialect to `Sh`/`Bash`.".to_string());
                } else if pe.message.contains("POSIX sh") {
                    fixes.push(
                        "Remove Bash/Zsh extensions or target `ShellDialect::Bash`.".to_string(),
                    );
                }
                AgentError {
                    code: "PARSE_ERROR".to_string(),
                    message: pe.message.clone(),
                    span: pe.span,
                    suggested_fixes: fixes,
                }
            }
            AbaloneError::Validation(vs) => {
                let fixes = vs
                    .iter()
                    .map(|v| format!("Address rule `{}`: {}", v.rule, v.detail))
                    .collect();
                AgentError {
                    code: "POLICY_OR_PLAN_REJECTED".to_string(),
                    message: err.to_string(),
                    span: None,
                    suggested_fixes: fixes,
                }
            }
            _ => AgentError {
                code: "EXECUTION_ERROR".to_string(),
                message: err.to_string(),
                span: None,
                suggested_fixes: Vec::new(),
            },
        }
    }
}

/// Optional LLM-based summarizer trait.
///
/// Summaries are strictly advisory and CANNOT modify or override [`ExecutionEvidence`].
pub trait Summarizer {
    fn summarize(
        &self,
        evidence: &ExecutionEvidence,
        stdout_preview: &str,
        stderr_preview: &str,
    ) -> String;
}

/// Structured tool response returned to an AI agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentExecutionResponse {
    pub outcome: OutcomeStatus,
    pub evidence: ExecutionEvidence,
    pub stdout_preview: String,
    pub stderr_preview: String,
    /// Optional advisory summary; never overrides `evidence`.
    pub summary: Option<String>,
}

/// Persistent execution session for AI agents.
pub struct AgentSession {
    pub identity: ExecutionIdentity,
    pub workspace: PathBuf,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub platform_hint: PlatformHint,
    pub output_limits: OutputLimits,
    pub registry: UtilityRegistry,
    pub authorizer: PlanAuthorizer,
    pub runtime_config: RuntimeConfig,
    pub artifacts: ArtifactStore,
    pub history: Vec<ExecutionEvidence>,
}

impl AgentSession {
    /// Create a new persistent [`AgentSession`].
    pub fn new(
        identity: ExecutionIdentity,
        workspace: PathBuf,
        policy_src: &str,
    ) -> Result<Self, AbaloneError> {
        let authorizer = PlanAuthorizer::new(policy_src)?;
        let mut runtime_config = RuntimeConfig {
            workspace_root: workspace.clone(),
            ..RuntimeConfig::default()
        };
        runtime_config
            .allowed_env
            .insert("HOME".to_string(), workspace.to_string_lossy().into_owned());
        Ok(Self {
            identity,
            workspace: workspace.clone(),
            cwd: workspace,
            env: BTreeMap::new(),
            platform_hint: PlatformHint::default(),
            output_limits: OutputLimits::default(),
            registry: UtilityRegistry::new(),
            authorizer,
            runtime_config,
            artifacts: ArtifactStore::default(),
            history: Vec::new(),
        })
    }

    /// Execute a raw shell command string in `dialect` with optional agent assertions,
    /// deterministic output filter, and optional summarizer.
    pub fn exec_shell(
        &mut self,
        script: &str,
        dialect: ShellDialect,
        agent_assertions: Vec<Postcondition>,
        filter: &OutputFilter,
        summarizer: Option<&dyn Summarizer>,
    ) -> Result<AgentExecutionResponse, AgentError> {
        let ir = parse_script(script, dialect).map_err(AbaloneError::Parse)?;
        self.exec_ir(&ir, dialect, agent_assertions, filter, summarizer)
    }

    /// Execute a structured [`IrProgram`] directly without re-parsing shell syntax.
    pub fn exec_ir(
        &mut self,
        ir: &IrProgram,
        dialect: ShellDialect,
        agent_assertions: Vec<Postcondition>,
        filter: &OutputFilter,
        summarizer: Option<&dyn Summarizer>,
    ) -> Result<AgentExecutionResponse, AgentError> {
        let planner_cfg = PlannerConfig {
            working_dir: self.cwd.clone(),
            env_vars: self.env.clone(),
            platform_hint: self.platform_hint.clone(),
            fail_on_unresolved: true,
            require_resolved_executables: true,
        };
        let plan: ExecutionPlan = build_execution_plan(ir, dialect, &self.registry, &planner_cfg)
            .map_err(AgentError::from)?;

        let receipt = self
            .authorizer
            .authorize_plan(&plan, &self.identity)
            .map_err(AgentError::from)?;
        receipt.verify_for_plan(&plan).map_err(AgentError::from)?;

        let contract = OperationContract::derive_mandatory(&plan, &self.workspace)
            .with_agent_assertions(agent_assertions);

        let pre_results = evaluate_preconditions(&contract);
        if pre_results.iter().any(|r| r.mandatory && !r.passed) {
            return Err(AgentError {
                code: "PRECONDITION_FAILED".to_string(),
                message: "one or more mandatory preconditions failed".to_string(),
                span: None,
                suggested_fixes: pre_results
                    .iter()
                    .filter(|r| !r.passed)
                    .map(|r| format!("{}: {}", r.description, r.detail))
                    .collect(),
            });
        }

        let snapshot = PreExecutionSnapshot::capture(&plan);
        let raw = execute_plan(&plan, &receipt, &self.runtime_config).map_err(AgentError::from)?;

        let stdout_ref = if raw.stdout.is_empty() {
            None
        } else {
            Some(self.artifacts.put("stdout", raw.stdout.clone()))
        };
        let stderr_ref = if raw.stderr.is_empty() {
            None
        } else {
            Some(self.artifacts.put("stderr", raw.stderr.clone()))
        };

        let evidence = verify_execution(
            &plan,
            &receipt,
            &contract,
            &snapshot,
            &raw,
            pre_results,
            stdout_ref,
            stderr_ref,
        );

        let stdout_preview = filter.apply(
            &raw.stdout,
            self.output_limits.max_stdout_bytes,
            self.output_limits.max_lines,
        );
        let stderr_preview = filter.apply(
            &raw.stderr,
            self.output_limits.max_stderr_bytes,
            self.output_limits.max_lines,
        );

        let summary = summarizer.map(|s| s.summarize(&evidence, &stdout_preview, &stderr_preview));
        let outcome = evidence.outcome;
        self.history.push(evidence.clone());

        Ok(AgentExecutionResponse {
            outcome,
            evidence,
            stdout_preview,
            stderr_preview,
            summary,
        })
    }
}
