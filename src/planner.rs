use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::digest::sha256_hex;
use crate::error::AbaloneError;
use crate::ir::{
    DynamicExpression, IrCommand, IrListOp, IrPipeline, IrPipelineElement, IrProgram, IrStatement,
    IrWord, RedirectKind, ShellDialect, IR_VERSION,
};
use crate::registry::{
    EffectKind, IdempotencyClass, PlatformHint, ResolvedCommandSemantics, UtilityRegistry,
};

/// Capabilities required by an execution plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Capability {
    FsRead,
    FsWrite,
    FsDelete,
    NetClient,
    NetBind,
    ProcessExec,
    ProcessSignal,
    EnvRead,
    EnvWrite,
    Privilege,
}

/// Resolved identity of an executable binary or shell builtin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableIdentity {
    pub requested: String,
    pub resolved_path: Option<PathBuf>,
    pub is_builtin: bool,
}

/// A planned I/O redirection with resolved target path or FD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedRedirect {
    pub fd: Option<u32>,
    pub kind: RedirectKind,
    pub target: String,
    pub resolved_path: Option<PathBuf>,
    pub here_doc_body: Option<String>,
}

/// A single planned command invocation with structured `argv` and pinned executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedCommand {
    pub executable: ExecutableIdentity,
    pub argv: Vec<String>,
    pub env_overrides: BTreeMap<String, String>,
    pub redirects: Vec<PlannedRedirect>,
    pub semantics: ResolvedCommandSemantics,
}

/// A planned pipeline of one or more commands connected by pipes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedPipeline {
    pub negated: bool,
    pub commands: Vec<PlannedCommand>,
}

/// A step in an immutable [`ExecutionPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedStep {
    pub op: Option<IrListOp>,
    pub pipeline: PlannedPipeline,
}

/// Results of static analysis over an [`IrProgram`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticAnalysis {
    pub read_set: BTreeSet<PathBuf>,
    pub write_set: BTreeSet<PathBuf>,
    pub delete_set: BTreeSet<PathBuf>,
    pub network_targets: BTreeSet<String>,
    pub capabilities: BTreeSet<Capability>,
    pub irreversible_ops: Vec<String>,
    pub unresolved_expressions: Vec<DynamicExpression>,
    pub has_unknown_executables: bool,
    pub idempotency: IdempotencyClass,
}

/// Configuration for planning and static analysis.
#[derive(Debug, Clone)]
pub struct PlannerConfig {
    pub working_dir: PathBuf,
    pub env_vars: BTreeMap<String, String>,
    pub platform_hint: PlatformHint,
    /// When `true` (default, fail-closed), reject unresolved dynamic expressions
    /// such as dynamic command names, command substitutions, or unset variables.
    pub fail_on_unresolved: bool,
    /// When `true`, require every non-builtin executable to resolve on `PATH`.
    pub require_resolved_executables: bool,
}

impl Default for PlannerConfig {
    fn default() -> Self {
        Self {
            working_dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
            env_vars: BTreeMap::new(),
            platform_hint: PlatformHint::default(),
            fail_on_unresolved: true,
            require_resolved_executables: false,
        }
    }
}

/// Immutable, versioned, integrity-protected execution plan derived from [`IrProgram`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPlan {
    pub plan_version: u32,
    pub dialect: ShellDialect,
    pub working_dir: PathBuf,
    pub steps: Vec<PlannedStep>,
    pub analysis: StaticAnalysis,
    pub canonical_digest: String,
}

#[derive(Serialize)]
struct PlanDigestPayload<'a> {
    plan_version: u32,
    dialect: ShellDialect,
    working_dir: &'a PathBuf,
    steps: &'a [PlannedStep],
    analysis: &'a StaticAnalysis,
}

impl ExecutionPlan {
    /// Compute the canonical SHA-256 digest of the plan's contents.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let payload = PlanDigestPayload {
            plan_version: self.plan_version,
            dialect: self.dialect,
            working_dir: &self.working_dir,
            steps: &self.steps,
            analysis: &self.analysis,
        };
        let json =
            serde_json::to_string(&payload).expect("plan payload serialization is infallible");
        sha256_hex(json.as_bytes())
    }

    /// Verify that the plan has not been modified since its digest was computed.
    pub fn verify_integrity(&self) -> Result<(), AbaloneError> {
        let expected = self.compute_digest();
        if self.canonical_digest != expected {
            return Err(AbaloneError::Validation(vec![
                crate::error::ValidationViolation::new(
                    "plan_integrity",
                    format!(
                        "execution plan digest mismatch: expected {expected}, found {}",
                        self.canonical_digest
                    ),
                ),
            ]));
        }
        Ok(())
    }

    /// Apply safe, semantics-preserving optimizations (e.g. eliminating redundant
    /// no-op `true` / `:` steps in `&&` chains) and return a **new** [`ExecutionPlan`]
    /// with an updated digest. The returned plan MUST be reauthorized before execution.
    #[must_use]
    pub fn optimize(&self) -> Self {
        let mut optimized_steps: Vec<PlannedStep> = Vec::with_capacity(self.steps.len());
        for step in &self.steps {
            let is_noop_true = !step.pipeline.negated
                && step.pipeline.commands.len() == 1
                && step.pipeline.commands[0].executable.requested == "true"
                && step.pipeline.commands[0].redirects.is_empty();
            if is_noop_true && !optimized_steps.is_empty() && step.op == Some(IrListOp::And) {
                continue;
            }
            optimized_steps.push(step.clone());
        }
        if optimized_steps.is_empty() {
            optimized_steps = self.steps.clone();
        }
        let mut new_plan = Self {
            plan_version: self.plan_version,
            dialect: self.dialect,
            working_dir: self.working_dir.clone(),
            steps: optimized_steps,
            analysis: self.analysis.clone(),
            canonical_digest: String::new(),
        };
        new_plan.canonical_digest = new_plan.compute_digest();
        new_plan
    }
}

/// Analyze and lower an [`IrProgram`] into an immutable [`ExecutionPlan`].
pub fn build_execution_plan(
    program: &IrProgram,
    dialect: ShellDialect,
    registry: &UtilityRegistry,
    config: &PlannerConfig,
) -> Result<ExecutionPlan, AbaloneError> {
    let unresolved = program.collect_dynamic_expressions();
    if config.fail_on_unresolved {
        for expr in &unresolved {
            let resolvable_var = match &expr.kind {
                crate::ir::DynamicKind::VariableExpansion { name, has_modifier } => {
                    !*has_modifier && config.env_vars.contains_key(name)
                }
                _ => false,
            };
            if !resolvable_var {
                return Err(AbaloneError::Validation(vec![
                    crate::error::ValidationViolation::new(
                        "unresolved_expression",
                        format!(
                            "fail-closed: dynamically unresolved expression {:?} in `{}`",
                            expr.kind, expr.role
                        ),
                    ),
                ]));
            }
        }
    }

    let mut steps = Vec::new();
    let mut read_set = BTreeSet::new();
    let mut write_set = BTreeSet::new();
    let mut delete_set = BTreeSet::new();
    let mut network_targets = BTreeSet::new();
    let mut capabilities = BTreeSet::new();
    let mut irreversible_ops = Vec::new();
    let mut has_unknown_executables = false;
    let mut overall_idempotency = IdempotencyClass::Idempotent;

    for stmt in &program.statements {
        collect_steps_from_stmt(
            stmt,
            registry,
            config,
            &mut steps,
            &mut read_set,
            &mut write_set,
            &mut delete_set,
            &mut network_targets,
            &mut capabilities,
            &mut irreversible_ops,
            &mut has_unknown_executables,
            &mut overall_idempotency,
        )?;
    }

    let analysis = StaticAnalysis {
        read_set,
        write_set,
        delete_set,
        network_targets,
        capabilities,
        irreversible_ops,
        unresolved_expressions: unresolved,
        has_unknown_executables,
        idempotency: overall_idempotency,
    };

    let mut plan = ExecutionPlan {
        plan_version: IR_VERSION,
        dialect,
        working_dir: config.working_dir.clone(),
        steps,
        analysis,
        canonical_digest: String::new(),
    };
    plan.canonical_digest = plan.compute_digest();
    Ok(plan)
}

#[allow(clippy::too_many_arguments)]
fn collect_steps_from_stmt(
    stmt: &IrStatement,
    registry: &UtilityRegistry,
    config: &PlannerConfig,
    steps: &mut Vec<PlannedStep>,
    read_set: &mut BTreeSet<PathBuf>,
    write_set: &mut BTreeSet<PathBuf>,
    delete_set: &mut BTreeSet<PathBuf>,
    network_targets: &mut BTreeSet<String>,
    capabilities: &mut BTreeSet<Capability>,
    irreversible_ops: &mut Vec<String>,
    has_unknown_executables: &mut bool,
    overall_idempotency: &mut IdempotencyClass,
) -> Result<(), AbaloneError> {
    match stmt {
        IrStatement::List(list) => {
            let first = plan_pipeline(
                &list.first,
                registry,
                config,
                read_set,
                write_set,
                delete_set,
                network_targets,
                capabilities,
                irreversible_ops,
                has_unknown_executables,
                overall_idempotency,
            )?;
            steps.push(PlannedStep {
                op: None,
                pipeline: first,
            });
            for (op, pl) in &list.rest {
                if *op == IrListOp::Background {
                    return Err(AbaloneError::Validation(vec![
                        crate::error::ValidationViolation::new(
                            "unsupported_background",
                            "background `&` execution is rejected by the deterministic planner",
                        ),
                    ]));
                }
                let planned = plan_pipeline(
                    pl,
                    registry,
                    config,
                    read_set,
                    write_set,
                    delete_set,
                    network_targets,
                    capabilities,
                    irreversible_ops,
                    has_unknown_executables,
                    overall_idempotency,
                )?;
                steps.push(PlannedStep {
                    op: Some(*op),
                    pipeline: planned,
                });
            }
            Ok(())
        }
        other => Err(AbaloneError::Validation(vec![
            crate::error::ValidationViolation::new(
                "unsupported_control_flow",
                format!(
                    "compound statement `{}` cannot be lowered to a flat deterministic ExecutionPlan",
                    stmt_kind_name(other)
                ),
            ),
        ])),
    }
}

fn stmt_kind_name(stmt: &IrStatement) -> &'static str {
    match stmt {
        IrStatement::List(_) => "list",
        IrStatement::If(_) => "if",
        IrStatement::For(_) => "for",
        IrStatement::While(_) => "while",
        IrStatement::Until(_) => "until",
        IrStatement::Case(_) => "case",
        IrStatement::Function(_) => "function",
        IrStatement::Arithmetic(_) => "arithmetic",
        IrStatement::ExtendedTest(_) => "extended_test",
        IrStatement::Subshell(_) => "subshell",
        IrStatement::BraceGroup(_) => "brace_group",
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_pipeline(
    pl: &IrPipeline,
    registry: &UtilityRegistry,
    config: &PlannerConfig,
    read_set: &mut BTreeSet<PathBuf>,
    write_set: &mut BTreeSet<PathBuf>,
    delete_set: &mut BTreeSet<PathBuf>,
    network_targets: &mut BTreeSet<String>,
    capabilities: &mut BTreeSet<Capability>,
    irreversible_ops: &mut Vec<String>,
    has_unknown_executables: &mut bool,
    overall_idempotency: &mut IdempotencyClass,
) -> Result<PlannedPipeline, AbaloneError> {
    let mut commands = Vec::with_capacity(pl.elements.len());
    for el in &pl.elements {
        match el {
            IrPipelineElement::Command(cmd) => {
                commands.push(plan_command(
                    cmd,
                    registry,
                    config,
                    read_set,
                    write_set,
                    delete_set,
                    network_targets,
                    capabilities,
                    irreversible_ops,
                    has_unknown_executables,
                    overall_idempotency,
                )?);
            }
            IrPipelineElement::Compound { .. } => {
                return Err(AbaloneError::Validation(vec![
                    crate::error::ValidationViolation::new(
                        "unsupported_compound_pipeline",
                        "compound statements inside pipelines are not supported in ExecutionPlan",
                    ),
                ]));
            }
        }
    }
    Ok(PlannedPipeline {
        negated: pl.negated,
        commands,
    })
}

#[allow(clippy::too_many_arguments)]
fn plan_command(
    cmd: &IrCommand,
    registry: &UtilityRegistry,
    config: &PlannerConfig,
    read_set: &mut BTreeSet<PathBuf>,
    write_set: &mut BTreeSet<PathBuf>,
    delete_set: &mut BTreeSet<PathBuf>,
    network_targets: &mut BTreeSet<String>,
    capabilities: &mut BTreeSet<Capability>,
    irreversible_ops: &mut Vec<String>,
    has_unknown_executables: &mut bool,
    overall_idempotency: &mut IdempotencyClass,
) -> Result<PlannedCommand, AbaloneError> {
    let Some(prog_word) = &cmd.program else {
        return Err(AbaloneError::Validation(vec![
            crate::error::ValidationViolation::new(
                "missing_program",
                "standalone environment assignments without a command are not executable",
            ),
        ]));
    };

    let prog_name = resolve_word(prog_word, &config.env_vars)?;
    let mut argv = Vec::with_capacity(cmd.args.len());
    for a in &cmd.args {
        argv.push(resolve_word(a, &config.env_vars)?);
    }

    let semantics = registry
        .resolve_command(&prog_name, &argv, &config.platform_hint)
        .map_err(|msg| {
            AbaloneError::Validation(vec![crate::error::ValidationViolation::new(
                "invalid_arguments",
                msg,
            )])
        })?;

    if !semantics.known_utility {
        *has_unknown_executables = true;
    }
    if semantics.irreversible {
        irreversible_ops.push(prog_name.clone());
    }
    *overall_idempotency = combine_idempotency(*overall_idempotency, semantics.idempotency);

    let is_builtin = matches!(prog_name.as_str(), "true" | "false" | ":");
    let resolved_path = if is_builtin {
        None
    } else {
        resolve_executable_path(&prog_name, &config.env_vars)
    };
    if config.require_resolved_executables && !is_builtin && resolved_path.is_none() {
        return Err(AbaloneError::Validation(vec![
            crate::error::ValidationViolation::new(
                "unresolved_executable",
                format!("executable `{prog_name}` could not be resolved on PATH"),
            ),
        ]));
    }

    let mut env_overrides = BTreeMap::new();
    for env in &cmd.env_assignments {
        env_overrides.insert(env.key.clone(), resolve_word(&env.value, &config.env_vars)?);
        capabilities.insert(Capability::EnvWrite);
    }

    capabilities.insert(Capability::ProcessExec);
    for eff in &semantics.effects {
        match eff {
            EffectKind::FileRead | EffectKind::FileMetadata | EffectKind::SystemRead => {
                capabilities.insert(Capability::FsRead);
            }
            EffectKind::FileWrite => {
                capabilities.insert(Capability::FsWrite);
            }
            EffectKind::FileDelete => {
                capabilities.insert(Capability::FsDelete);
            }
            EffectKind::Network => {
                capabilities.insert(Capability::NetClient);
            }
            EffectKind::PortBind => {
                capabilities.insert(Capability::NetBind);
            }
            EffectKind::ProcessSignal => {
                capabilities.insert(Capability::ProcessSignal);
            }
            EffectKind::PrivilegeChange => {
                capabilities.insert(Capability::Privilege);
            }
            EffectKind::EnvMutation => {
                capabilities.insert(Capability::EnvWrite);
            }
            EffectKind::ProcessExec => {
                capabilities.insert(Capability::ProcessExec);
            }
        }
    }

    for inp in &semantics.input_args {
        if semantics.effects.contains(&EffectKind::Network)
            && (inp.starts_with("http://") || inp.starts_with("https://"))
        {
            network_targets.insert(inp.clone());
        } else if semantics.effects.contains(&EffectKind::FileDelete) {
            delete_set.insert(resolve_path(&config.working_dir, inp));
        } else if semantics.effects.contains(&EffectKind::FileRead)
            || semantics.effects.contains(&EffectKind::FileMetadata)
        {
            read_set.insert(resolve_path(&config.working_dir, inp));
        }
    }
    for out in &semantics.output_args {
        if semantics.effects.contains(&EffectKind::FileDelete) {
            delete_set.insert(resolve_path(&config.working_dir, out));
        } else {
            write_set.insert(resolve_path(&config.working_dir, out));
        }
    }

    let mut redirects = Vec::with_capacity(cmd.redirects.len());
    for r in &cmd.redirects {
        let target = resolve_word(&r.target, &config.env_vars)?;
        let is_fd_dup = matches!(r.kind, RedirectKind::DupIn | RedirectKind::DupOut);
        let is_heredoc = matches!(
            r.kind,
            RedirectKind::HereDoc | RedirectKind::HereDocStrip | RedirectKind::HereString
        );
        let resolved = if is_fd_dup || is_heredoc {
            None
        } else {
            let p = resolve_path(&config.working_dir, &target);
            match r.kind {
                RedirectKind::Stdin => {
                    capabilities.insert(Capability::FsRead);
                    read_set.insert(p.clone());
                }
                RedirectKind::StdoutTruncate
                | RedirectKind::StdoutAppend
                | RedirectKind::StdoutStderrTruncate
                | RedirectKind::StdoutStderrAppend => {
                    capabilities.insert(Capability::FsWrite);
                    write_set.insert(p.clone());
                }
                _ => {}
            }
            Some(p)
        };
        redirects.push(PlannedRedirect {
            fd: r.fd,
            kind: r.kind,
            target,
            resolved_path: resolved,
            here_doc_body: r.here_doc_body.clone(),
        });
    }

    Ok(PlannedCommand {
        executable: ExecutableIdentity {
            requested: prog_name,
            resolved_path,
            is_builtin,
        },
        argv,
        env_overrides,
        redirects,
        semantics,
    })
}

fn resolve_word(
    word: &IrWord,
    env_vars: &BTreeMap<String, String>,
) -> Result<String, AbaloneError> {
    if word.is_fully_static() {
        return Ok(word.display_text());
    }
    let mut out = String::new();
    for part in &word.parts {
        resolve_part(part, env_vars, &mut out)?;
    }
    Ok(out)
}

fn resolve_part(
    part: &crate::ir::IrWordPart,
    env_vars: &BTreeMap<String, String>,
    out: &mut String,
) -> Result<(), AbaloneError> {
    match part {
        crate::ir::IrWordPart::Literal(s)
        | crate::ir::IrWordPart::SingleQuoted(s)
        | crate::ir::IrWordPart::AnsiCQuoted(s) => out.push_str(s),
        crate::ir::IrWordPart::DoubleQuoted(parts) => {
            for p in parts {
                resolve_part(p, env_vars, out)?;
            }
        }
        crate::ir::IrWordPart::Variable(v) => {
            if let Some(val) = env_vars.get(&v.name) {
                out.push_str(val);
            } else {
                return Err(AbaloneError::Validation(vec![
                    crate::error::ValidationViolation::new(
                        "unresolved_variable",
                        format!("variable `${}` is not bound in planner environment", v.name),
                    ),
                ]));
            }
        }
        other => {
            return Err(AbaloneError::Validation(vec![
                crate::error::ValidationViolation::new(
                    "unresolved_expression",
                    format!("cannot statically resolve `{other:?}`"),
                ),
            ]));
        }
    }
    Ok(())
}

fn resolve_path(cwd: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    };
    normalize_lexical(&joined)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut stack = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(stack.last(), Some(Component::RootDir) | None) {
                    stack.pop();
                }
            }
            c => stack.push(c),
        }
    }
    stack.iter().collect()
}

fn resolve_executable_path(program: &str, env_vars: &BTreeMap<String, String>) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.components().count() > 1 {
        return p.canonicalize().ok();
    }
    let path_var = env_vars
        .get("PATH")
        .cloned()
        .or_else(|| std::env::var("PATH").ok())
        .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_string());
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(program);
        if cand.is_file() {
            return cand.canonicalize().ok().or(Some(cand));
        }
    }
    None
}

fn combine_idempotency(a: IdempotencyClass, b: IdempotencyClass) -> IdempotencyClass {
    match (a, b) {
        (IdempotencyClass::NonIdempotent, _) | (_, IdempotencyClass::NonIdempotent) => {
            IdempotencyClass::NonIdempotent
        }
        (IdempotencyClass::Conditional, _) | (_, IdempotencyClass::Conditional) => {
            IdempotencyClass::Conditional
        }
        _ => IdempotencyClass::Idempotent,
    }
}
