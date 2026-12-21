use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::auth::AuthorizationReceipt;
use crate::error::{AbaloneError, ValidationViolation};
use crate::ir::{IrListOp, RedirectKind};
use crate::planner::{ExecutionPlan, PlannedCommand, PlannedPipeline};

/// OS-level resource limits enforced on spawned processes via `setrlimit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeLimits {
    /// Maximum CPU time in seconds (`RLIMIT_CPU`).
    pub max_cpu_secs: Option<u64>,
    /// Maximum output file size in bytes (`RLIMIT_FSIZE`).
    pub max_file_size_bytes: Option<u64>,
    /// Maximum open file descriptors (`RLIMIT_NOFILE`).
    pub max_open_files: Option<u64>,
    /// Maximum virtual address space in bytes (`RLIMIT_AS`).
    pub max_memory_bytes: Option<u64>,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_cpu_secs: Some(30),
            max_file_size_bytes: Some(64 * 1024 * 1024),
            max_open_files: Some(256),
            max_memory_bytes: None,
        }
    }
}

/// Configuration for the local execution runtime.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// Workspace root for symlink/path containment checks on redirections.
    pub workspace_root: PathBuf,
    /// When `true`, redirections outside `workspace_root` are rejected.
    pub enforce_workspace_containment: bool,
    /// Wall-clock timeout for the entire plan execution.
    pub timeout: Duration,
    /// Maximum bytes captured from stdout/stderr per execution.
    pub max_capture_bytes: usize,
    /// Safe base environment variables passed to child processes (after `env_clear()`).
    pub allowed_env: BTreeMap<String, String>,
    /// OS-level resource limits.
    pub limits: RuntimeLimits,
    /// Optional cancellation flag checked during execution.
    pub cancel_flag: Option<Arc<AtomicBool>>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        let mut allowed_env = BTreeMap::new();
        allowed_env.insert(
            "PATH".to_string(),
            "/usr/local/bin:/usr/bin:/bin".to_string(),
        );
        allowed_env.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
        Self {
            workspace_root: std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
            enforce_workspace_containment: true,
            timeout: Duration::from_secs(30),
            max_capture_bytes: 1024 * 1024,
            allowed_env,
            limits: RuntimeLimits::default(),
            cancel_flag: None,
        }
    }
}

/// Raw execution result from the runtime before contract verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawExecutionResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    /// Exit code of the final pipeline/step (`None` if terminated by signal/timeout).
    pub final_exit_code: Option<i32>,
    /// Individual exit codes for every stage in the last executed pipeline.
    pub pipeline_exit_codes: Vec<Option<i32>>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u128,
}

/// Execute an authorized [`ExecutionPlan`] directly via OS process/FD APIs.
///
/// Enforces:
/// - Plan integrity & cryptographic [`AuthorizationReceipt`] binding.
/// - Direct `exec` with structured `argv` (never `sh -c`).
/// - Controlled filesystem APIs with `O_NOFOLLOW` & workspace containment for redirections.
/// - Clean environment (`env_clear()` + allowlist + plan overrides).
/// - `PR_SET_NO_NEW_PRIVS`, `setpgid(0, 0)`, `setrlimit`, timeout, and process-group reaping.
pub fn execute_plan(
    plan: &ExecutionPlan,
    receipt: &AuthorizationReceipt,
    config: &RuntimeConfig,
) -> Result<RawExecutionResult, AbaloneError> {
    // Core Invariants: Authorization & Execution Fidelity
    receipt.verify_for_plan(plan)?;

    let start = Instant::now();
    let mut combined_stdout = Vec::new();
    let mut combined_stderr = Vec::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let mut last_exit: Option<i32> = Some(0);
    let mut last_pipeline_codes: Vec<Option<i32>> = Vec::new();
    let mut timed_out = false;
    let mut cancelled = false;

    for step in &plan.steps {
        let should_run = match step.op {
            None | Some(IrListOp::Seq) => true,
            Some(IrListOp::And) => last_exit == Some(0),
            Some(IrListOp::Or) => last_exit != Some(0),
            Some(IrListOp::Background) => {
                return Err(AbaloneError::Validation(vec![ValidationViolation::new(
                    "unsupported_background",
                    "background execution is not permitted",
                )]));
            }
        };

        if !should_run {
            continue;
        }

        let remaining = config.timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            timed_out = true;
            break;
        }

        let pl_res = execute_pipeline(&step.pipeline, &plan.working_dir, config, remaining)?;
        append_capped(
            &mut combined_stdout,
            &pl_res.stdout,
            config.max_capture_bytes,
            &mut stdout_truncated,
        );
        append_capped(
            &mut combined_stderr,
            &pl_res.stderr,
            config.max_capture_bytes,
            &mut stderr_truncated,
        );
        last_exit = pl_res.final_exit_code;
        last_pipeline_codes = pl_res.pipeline_exit_codes;
        if pl_res.timed_out {
            timed_out = true;
            break;
        }
        if pl_res.cancelled {
            cancelled = true;
            break;
        }
    }

    Ok(RawExecutionResult {
        stdout: combined_stdout,
        stderr: combined_stderr,
        stdout_truncated,
        stderr_truncated,
        final_exit_code: last_exit,
        pipeline_exit_codes: last_pipeline_codes,
        timed_out,
        cancelled,
        duration_ms: start.elapsed().as_millis(),
    })
}

fn execute_pipeline(
    pipeline: &PlannedPipeline,
    working_dir: &Path,
    config: &RuntimeConfig,
    timeout: Duration,
) -> Result<RawExecutionResult, AbaloneError> {
    let start = Instant::now();
    if pipeline.commands.is_empty() {
        return Ok(RawExecutionResult {
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            final_exit_code: Some(0),
            pipeline_exit_codes: Vec::new(),
            timed_out: false,
            cancelled: false,
            duration_ms: 0,
        });
    }

    // Handle single builtin `true` / `false` / `:` without spawning
    if pipeline.commands.len() == 1 && pipeline.commands[0].executable.is_builtin {
        let code = match pipeline.commands[0].executable.requested.as_str() {
            "false" => 1,
            _ => 0,
        };
        let final_code = if pipeline.negated {
            if code == 0 {
                1
            } else {
                0
            }
        } else {
            code
        };
        return Ok(RawExecutionResult {
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            final_exit_code: Some(final_code),
            pipeline_exit_codes: vec![Some(code)],
            timed_out: false,
            cancelled: false,
            duration_ms: 0,
        });
    }

    let n = pipeline.commands.len();
    let mut children: Vec<Child> = Vec::with_capacity(n);
    let mut prev_stdout: Option<std::process::ChildStdout> = None;
    let mut stderr_handles = Vec::with_capacity(n);

    for (idx, pcmd) in pipeline.commands.iter().enumerate() {
        let is_last = idx + 1 == n;
        let stdin_cfg = if let Some(prev) = prev_stdout.take() {
            Stdio::from(prev)
        } else {
            resolve_stdin_stdio(pcmd, config)?
        };
        let stdout_cfg = if is_last {
            resolve_stdout_stdio(pcmd, config, true)?
        } else {
            Stdio::piped()
        };
        let stderr_cfg = resolve_stderr_stdio(pcmd, config)?;

        let exe_path = resolve_pinned_executable(pcmd)?;
        let mut cmd = Command::new(&exe_path);
        cmd.args(&pcmd.argv)
            .current_dir(working_dir)
            .env_clear()
            .envs(&config.allowed_env)
            .envs(&pcmd.env_overrides)
            .stdin(stdin_cfg)
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);

        let limits = config.limits.clone();
        // SAFETY: pre_exec runs in the forked child before execve; only async-signal-safe
        // libc calls (`setpgid`, `prctl`, `setrlimit`) are invoked.
        unsafe {
            cmd.pre_exec(move || {
                // Place each child in its own process group so we can kill the tree cleanly.
                let _ = libc::setpgid(0, 0);
                // Prevent gaining privileges via setuid/setgid binaries.
                let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                apply_rlimits(&limits);
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(|e| {
            AbaloneError::Assembly(format!("failed to spawn `{}`: {e}", exe_path.display()))
        })?;

        if !is_last {
            prev_stdout = child.stdout.take();
        }
        if let Some(err) = child.stderr.take() {
            stderr_handles.push(err);
        }
        children.push(child);
    }

    // Take last child's stdout handle if piped
    let last_stdout = children.last_mut().and_then(|c| c.stdout.take());

    // Poll children with timeout and cancellation support
    let mut timed_out = false;
    let mut cancelled = false;
    let mut statuses: Vec<Option<std::process::ExitStatus>> = vec![None; children.len()];

    loop {
        if config
            .cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
        {
            cancelled = true;
            kill_process_groups(&children);
            break;
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            kill_process_groups(&children);
            break;
        }

        let mut all_done = true;
        for (i, child) in children.iter_mut().enumerate() {
            if statuses[i].is_none() {
                match child.try_wait() {
                    Ok(Some(st)) => statuses[i] = Some(st),
                    Ok(None) => all_done = false,
                    Err(_) => all_done = false,
                }
            }
        }
        if all_done {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // Reap all remaining children to prevent zombies
    for (i, child) in children.iter_mut().enumerate() {
        if statuses[i].is_none() {
            if let Ok(st) = child.wait() {
                statuses[i] = Some(st);
            }
        }
    }

    let mut stdout_buf = Vec::new();
    let mut stdout_truncated = false;
    if let Some(mut out) = last_stdout {
        let _ = read_capped(
            &mut out,
            &mut stdout_buf,
            config.max_capture_bytes,
            &mut stdout_truncated,
        );
    }

    let mut stderr_buf = Vec::new();
    let mut stderr_truncated = false;
    for mut err in stderr_handles {
        let mut part = Vec::new();
        let mut trunc = false;
        let _ = read_capped(&mut err, &mut part, config.max_capture_bytes, &mut trunc);
        append_capped(
            &mut stderr_buf,
            &part,
            config.max_capture_bytes,
            &mut stderr_truncated,
        );
        stderr_truncated |= trunc;
    }

    let pipeline_exit_codes: Vec<Option<i32>> = statuses
        .iter()
        .map(|s| s.and_then(|st| st.code().or_else(|| st.signal().map(|sig| 128 + sig))))
        .collect();

    let raw_last = pipeline_exit_codes.last().copied().flatten();
    let final_exit_code = if timed_out || cancelled {
        None
    } else if pipeline.negated {
        raw_last.map(|c| if c == 0 { 1 } else { 0 })
    } else {
        raw_last
    };

    Ok(RawExecutionResult {
        stdout: stdout_buf,
        stderr: stderr_buf,
        stdout_truncated,
        stderr_truncated,
        final_exit_code,
        pipeline_exit_codes,
        timed_out,
        cancelled,
        duration_ms: start.elapsed().as_millis(),
    })
}

fn kill_process_groups(children: &[Child]) {
    for child in children {
        let pid = child.id() as libc::pid_t;
        // Negative pid targets the entire process group created via setpgid(0, 0).
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
            let _ = libc::kill(pid, libc::SIGKILL);
        }
    }
}

fn apply_rlimits(limits: &RuntimeLimits) {
    unsafe {
        if let Some(cpu) = limits.max_cpu_secs {
            let r = libc::rlimit {
                rlim_cur: cpu,
                rlim_max: cpu,
            };
            let _ = libc::setrlimit(libc::RLIMIT_CPU, &r);
        }
        if let Some(fsize) = limits.max_file_size_bytes {
            let r = libc::rlimit {
                rlim_cur: fsize,
                rlim_max: fsize,
            };
            let _ = libc::setrlimit(libc::RLIMIT_FSIZE, &r);
        }
        if let Some(nofile) = limits.max_open_files {
            let r = libc::rlimit {
                rlim_cur: nofile,
                rlim_max: nofile,
            };
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
        if let Some(mem) = limits.max_memory_bytes {
            let r = libc::rlimit {
                rlim_cur: mem,
                rlim_max: mem,
            };
            let _ = libc::setrlimit(libc::RLIMIT_AS, &r);
        }
    }
}

fn resolve_pinned_executable(cmd: &PlannedCommand) -> Result<PathBuf, AbaloneError> {
    if let Some(p) = &cmd.executable.resolved_path {
        if p.is_file() {
            return Ok(p.clone());
        }
        return Err(AbaloneError::Validation(vec![ValidationViolation::new(
            "pinned_executable_missing",
            format!("pinned executable `{}` is no longer present", p.display()),
        )]));
    }
    Err(AbaloneError::Validation(vec![ValidationViolation::new(
        "unpinned_executable",
        format!(
            "executable `{}` has no pinned path",
            cmd.executable.requested
        ),
    )]))
}

fn resolve_stdin_stdio(
    cmd: &PlannedCommand,
    config: &RuntimeConfig,
) -> Result<Stdio, AbaloneError> {
    for r in &cmd.redirects {
        if r.kind == RedirectKind::Stdin {
            if let Some(path) = &r.resolved_path {
                let file = open_safe_nofollow(path, false, false, config)?;
                return Ok(Stdio::from(file));
            }
        }
    }
    Ok(Stdio::null())
}

fn resolve_stdout_stdio(
    cmd: &PlannedCommand,
    config: &RuntimeConfig,
    piped_fallback: bool,
) -> Result<Stdio, AbaloneError> {
    for r in &cmd.redirects {
        match r.kind {
            RedirectKind::StdoutTruncate | RedirectKind::StdoutStderrTruncate => {
                if let Some(path) = &r.resolved_path {
                    let file = open_safe_nofollow(path, true, false, config)?;
                    return Ok(Stdio::from(file));
                }
            }
            RedirectKind::StdoutAppend | RedirectKind::StdoutStderrAppend => {
                if let Some(path) = &r.resolved_path {
                    let file = open_safe_nofollow(path, true, true, config)?;
                    return Ok(Stdio::from(file));
                }
            }
            _ => {}
        }
    }
    Ok(if piped_fallback {
        Stdio::piped()
    } else {
        Stdio::null()
    })
}

fn resolve_stderr_stdio(
    cmd: &PlannedCommand,
    config: &RuntimeConfig,
) -> Result<Stdio, AbaloneError> {
    for r in &cmd.redirects {
        if r.fd == Some(2)
            && matches!(
                r.kind,
                RedirectKind::StdoutTruncate | RedirectKind::StdoutAppend
            )
        {
            if let Some(path) = &r.resolved_path {
                let append = r.kind == RedirectKind::StdoutAppend;
                let file = open_safe_nofollow(path, true, append, config)?;
                return Ok(Stdio::from(file));
            }
        }
    }
    Ok(Stdio::piped())
}

/// Open a redirection target safely using `O_NOFOLLOW` and workspace containment checks
/// to mitigate symlink escapes and TOCTOU races.
fn open_safe_nofollow(
    path: &Path,
    write: bool,
    append: bool,
    config: &RuntimeConfig,
) -> Result<File, AbaloneError> {
    if config.enforce_workspace_containment {
        let ws = config
            .workspace_root
            .canonicalize()
            .unwrap_or_else(|_| config.workspace_root.clone());
        let parent = path.parent().ok_or_else(|| {
            AbaloneError::Validation(vec![ValidationViolation::new(
                "invalid_redirect_path",
                format!("redirection `{}` has no parent directory", path.display()),
            )])
        })?;
        let canon_parent = parent.canonicalize().map_err(|e| {
            AbaloneError::Validation(vec![ValidationViolation::new(
                "redirect_parent_missing",
                format!("cannot canonicalize `{}`: {e}", parent.display()),
            )])
        })?;
        if !canon_parent.starts_with(&ws) {
            return Err(AbaloneError::Validation(vec![ValidationViolation::new(
                "workspace_escape",
                format!(
                    "redirection `{}` escapes workspace `{}`",
                    path.display(),
                    ws.display()
                ),
            )]));
        }
    }

    let mut opts = OpenOptions::new();
    opts.custom_flags(libc::O_NOFOLLOW);
    if write {
        opts.write(true).create(true);
        if append {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
    } else {
        opts.read(true);
    }

    opts.open(path).map_err(|e| {
        AbaloneError::Validation(vec![ValidationViolation::new(
            "redirect_open_failed",
            format!("safe open of `{}` failed (O_NOFOLLOW): {e}", path.display()),
        )])
    })
}

fn read_capped(
    reader: &mut dyn Read,
    out: &mut Vec<u8>,
    max_bytes: usize,
    truncated: &mut bool,
) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        append_capped(out, &buf[..n], max_bytes, truncated);
    }
    Ok(())
}

fn append_capped(dst: &mut Vec<u8>, src: &[u8], max_bytes: usize, truncated: &mut bool) {
    if dst.len() >= max_bytes {
        if !src.is_empty() {
            *truncated = true;
        }
        return;
    }
    let avail = max_bytes - dst.len();
    if src.len() > avail {
        dst.extend_from_slice(&src[..avail]);
        *truncated = true;
    } else {
        dst.extend_from_slice(src);
    }
}
