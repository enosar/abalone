//! Native execution of trusted, in-tree fixtures. Resource limits are not a sandbox.
use super::model::{Case, NativeReport, Profile, Result};
use std::path::Path;

pub fn run(
    cases: &[Case],
    profile: Profile,
    scratch_parent: &Path,
    vm_acknowledged: bool,
) -> Result<NativeReport> {
    #[cfg(target_os = "macos")]
    {
        darwin::run(cases, profile, scratch_parent, vm_acknowledged)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cases, profile, scratch_parent, vm_acknowledged);
        Err("native execution requires macOS inside your explicitly acknowledged disposable VM; use list/check on Linux (no files or commands were created)".into())
    }
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::super::{corpus, model::*};
    use abalone::{parse_script, ShellDialect};
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::fs::{self, DirBuilder, File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    use std::path::{Component, Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const MAX_CASES: usize = 512;
    const MAX_ASSERTIONS: usize = 64;
    const MAX_SCRIPT: usize = 65536;
    const MAX_PATH: usize = 1024;
    const MAX_TOTAL_SCRIPT: usize = 8 * 1024 * 1024;
    const SYSTEM_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
    const SIGKILL: i32 = 9;
    extern "C" {
        fn getuid() -> u32;
        fn geteuid() -> u32;
        fn kill(pid: i32, signal: i32) -> i32;
        fn fcntl(fd: i32, command: i32, ...) -> i32;
        fn umask(mask: u16) -> u16;
    }

    struct Runner {
        root: PathBuf,
        bootstrap: PathBuf,
        logs: PathBuf,
        home: PathBuf,
        tmp: PathBuf,
        developer_dir: Option<PathBuf>,
        sequence: usize,
    }

    fn io_error(context: &str, error: std::io::Error) -> String {
        format!("{context}: {error}")
    }

    fn private_dir(path: &Path) -> Result<()> {
        DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|e| io_error(&format!("create private directory {}", path.display()), e))?;
        let metadata =
            fs::symlink_metadata(path).map_err(|e| io_error("inspect private directory", e))?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.mode() & 0o777 != 0o700
        {
            return Err(format!(
                "refusing non-private or symlink directory {}",
                path.display()
            ));
        }
        Ok(())
    }

    fn private_file(path: &Path) -> Result<File> {
        OpenOptions::new()
            .write(true)
            .read(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| io_error(&format!("create private file {}", path.display()), e))
    }

    fn executable(path: &Path) -> Result<()> {
        if !path.is_absolute() {
            return Err(format!("tool path is not absolute: {}", path.display()));
        }
        let metadata = fs::metadata(path)
            .map_err(|e| io_error(&format!("required executable {}", path.display()), e))?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
            return Err(format!(
                "required executable unavailable: {}",
                path.display()
            ));
        }
        Ok(())
    }

    fn single_line(value: &str, label: &str) -> Result<String> {
        let line = value.trim_end_matches('\n');
        if line.is_empty() || line.len() > 4096 || line.chars().any(|c| c.is_control()) {
            return Err(format!(
                "invalid {label}: expected a nonempty bounded single line"
            ));
        }
        Ok(line.to_owned())
    }

    fn developer_path(path: &Path) -> Result<PathBuf> {
        let text = path.to_str().ok_or("DEVELOPER_DIR must be UTF-8")?;
        if text.len() > MAX_PATH || text.chars().any(|c| c.is_control()) || !path.is_absolute() {
            return Err("DEVELOPER_DIR must be a bounded absolute directory".into());
        }
        let actual = path
            .canonicalize()
            .map_err(|e| io_error("resolve DEVELOPER_DIR", e))?;
        if !actual.is_dir() {
            return Err("DEVELOPER_DIR is not a directory".into());
        }
        Ok(actual)
    }

    fn relative(path: &str) -> Result<()> {
        if path.is_empty() || path.len() > MAX_PATH || path.as_bytes().contains(&0) {
            return Err("fixture path is empty or exceeds its bound".into());
        }
        if Path::new(path)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(format!(
                "fixture path must contain only relative normal components: {path:?}"
            ));
        }
        Ok(())
    }

    fn script_ok(script: &str, dialect: ShellDialect, label: &str) -> Result<()> {
        if script.len() > MAX_SCRIPT || script.as_bytes().contains(&0) {
            return Err(format!("{label} exceeds script bounds"));
        }
        parse_script(script, dialect)
            .map_err(|e| format!("refusing unexpectedly unparsable {label}: {e}"))?;
        Ok(())
    }

    fn validate(cases: &[Case], profile: Profile) -> Result<()> {
        if cases.len() > MAX_CASES {
            return Err(format!("case limit is {MAX_CASES}"));
        }
        let mut ids = BTreeSet::new();
        let mut total = 0usize;
        let mut total_assertions = 0usize;
        for case in cases {
            if case.id.is_empty()
                || case.id.len() > 128
                || !case
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || !ids.insert(&case.id)
            {
                return Err("fixture IDs must be unique bounded identifiers".into());
            }
            if case.kind != CaseKind::Runtime {
                continue;
            }
            if case.profile == Profile::Xcode && profile != Profile::Xcode {
                return Err(format!("{} requires the Xcode profile", case.id));
            }
            let dialect = match case.shell.as_str() {
                "/bin/sh" => ShellDialect::Sh,
                "/bin/bash" => ShellDialect::Bash,
                "/bin/zsh" => ShellDialect::Zsh,
                _ => return Err(format!("{} has a non-allowlisted shell", case.id)),
            };
            if dialect != case.dialect {
                return Err(format!("{} shell/dialect mismatch", case.id));
            }
            if case.timeout_seconds == 0 || case.timeout_seconds > 180 {
                return Err(format!("{} timeout must be 1..180 seconds", case.id));
            }
            if case.assertions.is_empty() || case.assertions.len() > MAX_ASSERTIONS {
                return Err(format!(
                    "{} requires 1..{MAX_ASSERTIONS} functional assertions",
                    case.id
                ));
            }
            if case.expected.intents.is_empty()
                && case.expected.effects.is_empty()
                && case.expected.paths.is_empty()
                && !case.expected.require_unknown
            {
                return Err(format!(
                    "{} has no independently authored static expectation",
                    case.id
                ));
            }
            script_ok(&case.setup, dialect, &format!("{} setup", case.id))?;
            script_ok(&case.script, dialect, &case.id)?;
            total += case.setup.len() + case.script.len();
            for assertion in &case.assertions {
                match assertion {
                    Assertion::FileEquals { path, bytes } => {
                        relative(path)?;
                        if bytes.len() > MAX_CAPTURE_BYTES as usize {
                            return Err("file oracle exceeds byte bound".into());
                        }
                        total += bytes.len();
                    }
                    Assertion::FileAbsent { path }
                    | Assertion::FileMode { path, .. }
                    | Assertion::FileSize { path, .. }
                    | Assertion::AllocatedLessThan { path, .. } => relative(path)?,
                    Assertion::SymlinkTarget { path, target } => {
                        relative(path)?;
                        if target.len() > MAX_PATH || target.as_bytes().contains(&0) {
                            return Err("symlink target exceeds bound".into());
                        }
                    }
                    Assertion::DifferentInodes { left, right } => {
                        relative(left)?;
                        relative(right)?;
                    }
                    Assertion::StdoutEquals { value } | Assertion::StdoutContains { value } => {
                        if value.is_empty() || value.len() > MAX_CAPTURE_BYTES as usize {
                            return Err("stdout oracle must be nonempty and bounded".into());
                        }
                        total += value.len();
                    }
                    Assertion::Command {
                        script,
                        stdout,
                        contains,
                        ..
                    } => {
                        script_ok(script, dialect, &format!("{} assertion", case.id))?;
                        total += script.len();
                        if stdout
                            .as_ref()
                            .is_some_and(|s| s.is_empty() || s.len() > MAX_CAPTURE_BYTES as usize)
                            || contains.len() > MAX_ASSERTIONS
                            || contains
                                .iter()
                                .any(|s| s.is_empty() || s.len() > MAX_CAPTURE_BYTES as usize)
                            || (stdout.is_none() && contains.is_empty())
                        {
                            return Err(
                                "command assertion needs nonempty bounded functional output oracle"
                                    .into(),
                            );
                        }
                        total += stdout.as_ref().map_or(0, String::len)
                            + contains.iter().map(String::len).sum::<usize>();
                    }
                }
            }
            total_assertions += case.assertions.len();
            if total > MAX_TOTAL_SCRIPT || total_assertions > 4096 {
                return Err("aggregate fixture bound exceeded".into());
            }
        }
        Ok(())
    }

    fn kill_group(child: &mut Child) {
        // Every child is a fresh process-group leader, including preflight commands.
        unsafe {
            kill(-(child.id() as i32), SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    fn capture(file: &mut File) -> Result<String> {
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_error("rewind command log", e))?;
        let mut bytes = Vec::new();
        file.take(MAX_CAPTURE_BYTES)
            .read_to_end(&mut bytes)
            .map_err(|e| io_error("read bounded command log", e))?;
        // Report text uses UTF-8 replacement; the capped .stdout/.stderr logs retain
        // exact bytes. MAX_CAPTURE_BYTES always applies to source bytes, not JSON.
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn nonblocking(pipe: &impl AsRawFd) -> Result<()> {
        // Darwin fcntl.h: F_GETFL=3, F_SETFL=4, O_NONBLOCK=0x0004.
        let flags = unsafe { fcntl(pipe.as_raw_fd(), 3) };
        if flags < 0 || unsafe { fcntl(pipe.as_raw_fd(), 4, flags | 0x0004) } < 0 {
            return Err(io_error(
                "make capture pipe nonblocking",
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    fn drain(pipe: &mut impl Read, file: &mut File, captured: &mut u64) -> Result<bool> {
        let mut buffer = [0u8; 8192];
        // A finite loop prevents producer starvation of timeout/child-status checks.
        for _ in 0..128 {
            match pipe.read(&mut buffer) {
                Ok(0) => return Ok(false),
                Ok(count) => {
                    let keep = count.min((MAX_CAPTURE_BYTES - *captured) as usize);
                    file.write_all(&buffer[..keep])
                        .map_err(|e| io_error("write bounded command log", e))?;
                    *captured += keep as u64;
                    if keep != count {
                        return Ok(true);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error("drain nonblocking command output", e)),
            }
        }
        Ok(false)
    }

    impl Runner {
        fn command(
            &mut self,
            program: &Path,
            args: &[OsString],
            cwd: &Path,
            home: &Path,
            tmp: &Path,
            timeout: u64,
        ) -> Result<CommandResult> {
            self.sequence += 1;
            let prefix = format!("{:05}", self.sequence);
            let mut stdout = private_file(&self.logs.join(format!("{prefix}.stdout")))?;
            let mut stderr = private_file(&self.logs.join(format!("{prefix}.stderr")))?;
            let mut command = Command::new(program);
            command
                .args(args)
                .current_dir(cwd)
                .env_clear()
                .env("PATH", SYSTEM_PATH)
                .env("HOME", home)
                .env("TMPDIR", tmp)
                .env("LC_ALL", "C")
                .env("TZ", "UTC")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0);
            if let Some(path) = &self.developer_dir {
                command.env("DEVELOPER_DIR", path);
            }
            unsafe {
                command.pre_exec(|| {
                    umask(0o077);
                    // Only permissions are changed in the child. RLIMIT_FSIZE would also
                    // block the sparse-file fixtures, so streams are capped by the parent.
                    Ok(())
                });
            }
            let started = Instant::now();
            let mut child = match command.spawn() {
                Ok(child) => child,
                Err(e) => {
                    return Ok(CommandResult {
                        exit: None,
                        timed_out: false,
                        output_limited: false,
                        stdout: String::new(),
                        stderr: format!("spawn {}: {e}", program.display()),
                    })
                }
            };
            let mut out_pipe = match child.stdout.take() {
                Some(pipe) => pipe,
                None => {
                    kill_group(&mut child);
                    return Err("stdout capture pipe missing".into());
                }
            };
            let mut err_pipe = match child.stderr.take() {
                Some(pipe) => pipe,
                None => {
                    kill_group(&mut child);
                    return Err("stderr capture pipe missing".into());
                }
            };
            if let Err(error) = nonblocking(&out_pipe).and_then(|()| nonblocking(&err_pipe)) {
                kill_group(&mut child);
                return Err(error);
            }
            let mut out_bytes = 0;
            let mut err_bytes = 0;
            let mut timed_out = false;
            let mut output_limited = false;
            let status = loop {
                let drained =
                    drain(&mut out_pipe, &mut stdout, &mut out_bytes).and_then(|out_limit| {
                        drain(&mut err_pipe, &mut stderr, &mut err_bytes)
                            .map(|err_limit| out_limit || err_limit)
                    });
                match drained {
                    Ok(true) => {
                        output_limited = true;
                        kill_group(&mut child);
                        break child.try_wait().ok().flatten();
                    }
                    Err(e) => {
                        kill_group(&mut child);
                        return Err(e);
                    }
                    Ok(false) => {}
                }
                if started.elapsed() >= Duration::from_secs(timeout.min(180)) {
                    timed_out = true;
                    kill_group(&mut child);
                    break child.try_wait().ok().flatten();
                }
                match child.try_wait() {
                    Ok(Some(status)) => {
                        // Kill remaining group members even on ordinary exit. Never wait
                        // for pipe EOF: a descendant may have escaped the process group.
                        kill_group(&mut child);
                        break Some(status);
                    }
                    Ok(None) => thread::sleep(Duration::from_millis(10)),
                    Err(e) => {
                        kill_group(&mut child);
                        return Err(io_error("wait for bounded command", e));
                    }
                }
            };
            output_limited |= drain(&mut out_pipe, &mut stdout, &mut out_bytes)?;
            output_limited |= drain(&mut err_pipe, &mut stderr, &mut err_bytes)?;
            Ok(CommandResult {
                exit: status.and_then(|s| s.code()),
                timed_out,
                output_limited,
                stdout: capture(&mut stdout)?,
                stderr: capture(&mut stderr)?,
            })
        }

        fn preflight(&mut self, program: &str, args: &[&str]) -> Result<CommandResult> {
            executable(Path::new(program))?;
            let cwd = self.bootstrap.clone();
            let home = self.home.clone();
            let tmp = self.tmp.clone();
            let args: Vec<_> = args.iter().map(OsString::from).collect();
            let result = self.command(Path::new(program), &args, &cwd, &home, &tmp, 180)?;
            if !result.succeeded(0) {
                return Err(format!("preflight {program} {args:?} failed: {result:?}"));
            }
            Ok(result)
        }

        fn line(&mut self, program: &str, args: &[&str], label: &str) -> Result<String> {
            single_line(&self.preflight(program, args)?.stdout, label)
        }

        fn shell(
            &mut self,
            case: &Case,
            script: &str,
            cwd: &Path,
            home: &Path,
            tmp: &Path,
        ) -> Result<CommandResult> {
            let mut args = Vec::new();
            match case.shell.as_str() {
                "/bin/zsh" => args.push(OsString::from("-f")),
                "/bin/bash" => {
                    args.push(OsString::from("--noprofile"));
                    args.push(OsString::from("--norc"));
                }
                _ => {}
            }
            args.push(OsString::from("-c"));
            args.push(OsString::from(script));
            self.command(
                Path::new(&case.shell),
                &args,
                cwd,
                home,
                tmp,
                case.timeout_seconds,
            )
        }
    }

    // No assertion follows a symlink outside (or inside) the case. SymlinkTarget alone
    // permits a final symlink, and uses read_link rather than dereferencing it.
    fn assertion_path(
        cwd: &Path,
        relative_path: &str,
        allow_leaf_symlink: bool,
        allow_absent: bool,
    ) -> Result<PathBuf> {
        relative(relative_path)?;
        let base =
            fs::symlink_metadata(cwd).map_err(|e| io_error("inspect case working directory", e))?;
        if !base.is_dir()
            || base.file_type().is_symlink()
            || cwd
                .canonicalize()
                .map_err(|e| io_error("resolve case working directory", e))?
                != cwd
        {
            return Err(
                "case working directory or one of its parents was replaced by a symlink".into(),
            );
        }
        let mut components = Path::new(relative_path).components().peekable();
        let mut path = cwd.to_path_buf();
        while let Some(component) = components.next() {
            path.push(component.as_os_str());
            let last = components.peek().is_none();
            match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() && !(last && allow_leaf_symlink) {
                        return Err(format!("refusing symlink traversal at {}", path.display()));
                    }
                    if !last && !metadata.is_dir() {
                        return Err(format!(
                            "assertion parent is not a directory: {}",
                            path.display()
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_absent => {
                    return Ok(path)
                }
                Err(e) => {
                    return Err(io_error(
                        &format!("inspect assertion path {}", path.display()),
                        e,
                    ))
                }
            }
        }
        Ok(path)
    }

    fn file_metadata(cwd: &Path, path: &str) -> Result<(PathBuf, fs::Metadata)> {
        let path = assertion_path(cwd, path, false, false)?;
        let metadata =
            fs::symlink_metadata(&path).map_err(|e| io_error("inspect assertion file", e))?;
        if !metadata.is_file() {
            return Err("assertion requires a regular file".into());
        }
        Ok((path, metadata))
    }

    fn result(passed: bool, actual: String) -> Result<AssertionResult> {
        Ok(AssertionResult { passed, actual })
    }

    struct AssertionContext<'a> {
        cwd: &'a Path,
        home: &'a Path,
        tmp: &'a Path,
        probe: &'a str,
    }

    fn assertion(
        runner: &mut Runner,
        case: &Case,
        assertion: &Assertion,
        command: &CommandResult,
        context: &AssertionContext<'_>,
    ) -> Result<AssertionResult> {
        let (cwd, home, tmp, probe) = (context.cwd, context.home, context.tmp, context.probe);
        match assertion {
            Assertion::FileEquals { path, bytes } => {
                let (path, metadata) = file_metadata(cwd, path)?;
                if metadata.len() > MAX_CAPTURE_BYTES {
                    return result(
                        false,
                        format!("file size {} exceeds bounded byte oracle", metadata.len()),
                    );
                }
                let mut actual = Vec::new();
                File::open(path)
                    .map_err(|e| io_error("open byte assertion", e))?
                    .take(MAX_CAPTURE_BYTES + 1)
                    .read_to_end(&mut actual)
                    .map_err(|e| io_error("read byte assertion", e))?;
                result(
                    actual == *bytes,
                    format!(
                        "bytes={} prefix={:?}",
                        actual.len(),
                        &actual[..actual.len().min(4096)]
                    ),
                )
            }
            Assertion::FileAbsent { path } => {
                let path = assertion_path(cwd, path, true, true)?;
                match fs::symlink_metadata(path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        result(true, "absent (lstat)".into())
                    }
                    Err(e) => Err(io_error("lstat absence assertion", e)),
                    Ok(metadata) => result(false, format!("present: mode={:o}", metadata.mode())),
                }
            }
            Assertion::FileMode { path, mode } => {
                let (_, metadata) = file_metadata(cwd, path)?;
                let actual = metadata.mode() & 0o7777;
                result(actual == *mode, format!("mode={actual:04o}"))
            }
            Assertion::SymlinkTarget { path, target } => {
                let path = assertion_path(cwd, path, true, false)?;
                let actual =
                    fs::read_link(path).map_err(|e| io_error("read symlink assertion", e))?;
                result(
                    actual.as_os_str() == std::ffi::OsStr::new(target),
                    format!("target={actual:?}"),
                )
            }
            Assertion::DifferentInodes { left, right } => {
                let (_, left) = file_metadata(cwd, left)?;
                let (_, right) = file_metadata(cwd, right)?;
                result(
                    (left.dev(), left.ino()) != (right.dev(), right.ino()),
                    format!(
                        "left=({}, {}) right=({}, {})",
                        left.dev(),
                        left.ino(),
                        right.dev(),
                        right.ino()
                    ),
                )
            }
            Assertion::FileSize { path, bytes } => {
                let (_, metadata) = file_metadata(cwd, path)?;
                result(metadata.len() == *bytes, format!("size={}", metadata.len()))
            }
            Assertion::AllocatedLessThan { path, bytes } => {
                let (_, metadata) = file_metadata(cwd, path)?;
                let allocated = metadata
                    .blocks()
                    .checked_mul(512)
                    .ok_or("allocated byte count overflow")?;
                result(
                    allocated < *bytes,
                    format!(
                        "blocks={} allocated_bytes={allocated} logical_bytes={}",
                        metadata.blocks(),
                        metadata.len()
                    ),
                )
            }
            Assertion::StdoutEquals { value } => result(
                command.stdout == *value && !command.output_limited,
                format!("stdout={:?}", command.stdout),
            ),
            Assertion::StdoutContains { value } => result(
                command.stdout.contains(value) && !command.output_limited,
                format!("stdout={:?}", command.stdout),
            ),
            Assertion::Command {
                script,
                expected_exit,
                stdout,
                contains,
            } => {
                let rendered = render(script, probe);
                script_ok(&rendered, case.dialect, "rendered assertion")?;
                let actual = runner.shell(case, &rendered, cwd, home, tmp)?;
                let passed = actual.succeeded(*expected_exit)
                    && stdout.as_ref().is_none_or(|s| actual.stdout == *s)
                    && contains.iter().all(|s| actual.stdout.contains(s));
                result(passed, format!("{actual:?}"))
            }
        }
    }

    fn skipped(reason: &str) -> CommandResult {
        CommandResult {
            exit: None,
            timed_out: false,
            output_limited: false,
            stdout: String::new(),
            stderr: format!("not executed: {reason}"),
        }
    }

    fn inside_run(
        runner: &mut Runner,
        cases: &[Case],
        profile: Profile,
        uid: u32,
    ) -> Result<NativeReport> {
        let mut metadata = BTreeMap::new();
        metadata.insert("os".into(), "Darwin".into());
        metadata.insert("vm_acknowledged".into(), "true".into());
        metadata.insert("uid".into(), uid.to_string());
        metadata.insert(
            "os_version".into(),
            runner.line("/usr/bin/sw_vers", &["-productVersion"], "OS version")?,
        );
        metadata.insert(
            "os_build".into(),
            runner.line("/usr/bin/sw_vers", &["-buildVersion"], "OS build")?,
        );
        metadata.insert(
            "arch".into(),
            runner.line("/usr/bin/uname", &["-m"], "architecture")?,
        );
        let selected = match &runner.developer_dir {
            Some(path) => path.clone(),
            None => developer_path(Path::new(&runner.line(
                "/usr/bin/xcode-select",
                &["-p"],
                "developer selection",
            )?))?,
        };
        runner.developer_dir = Some(selected.clone());
        metadata.insert(
            "developer_dir".into(),
            selected.to_string_lossy().into_owned(),
        );
        let sdk = runner.line(
            "/usr/bin/xcrun",
            &["--sdk", "macosx", "--show-sdk-path"],
            "SDK path",
        )?;
        if !Path::new(&sdk).is_absolute() || !Path::new(&sdk).is_dir() {
            return Err("xcrun returned an unavailable macOS SDK".into());
        }
        metadata.insert("sdk_path".into(), sdk);
        metadata.insert(
            "sdk_version".into(),
            runner.line(
                "/usr/bin/xcrun",
                &["--sdk", "macosx", "--show-sdk-version"],
                "SDK version",
            )?,
        );
        if profile == Profile::Xcode {
            if !selected.ends_with("Contents/Developer")
                || selected
                    .parent()
                    .and_then(Path::parent)
                    .and_then(Path::extension)
                    != Some(std::ffi::OsStr::new("app"))
            {
                return Err("Xcode profile requires an active full .app/Contents/Developer selection (CLT alone is insufficient)".into());
            }
            let xcodebuild = runner.line(
                "/usr/bin/xcrun",
                &["--find", "xcodebuild"],
                "xcodebuild path",
            )?;
            executable(Path::new(&xcodebuild))?;
            let version = runner.preflight(&xcodebuild, &["-version"])?;
            if !version.stdout.starts_with("Xcode ") {
                return Err("full Xcode did not provide a real xcodebuild version".into());
            }
            metadata.insert("xcode_version".into(), version.stdout.trim_end().into());
        }
        let tools = corpus::tools();
        let requested: BTreeSet<_> = cases
            .iter()
            .filter(|case| case.kind == CaseKind::Runtime)
            .map(|case| case.tool.as_str())
            .collect();
        for name in &requested {
            if *name == "apfs-probe" {
                continue;
            }
            let tool = tools
                .iter()
                .find(|tool| tool.name == *name)
                .ok_or_else(|| format!("fixture requests uninventoried tool {name}"))?;
            if tool.profile == Profile::Xcode && profile != Profile::Xcode {
                return Err(format!("tool {name} requires full Xcode"));
            }
            let path = match &tool.location {
                ToolLocation::System(path) => path.clone(),
                ToolLocation::Xcrun(name) => runner.line(
                    "/usr/bin/xcrun",
                    &["--sdk", "macosx", "--find", name],
                    "tool resolution",
                )?,
            };
            executable(Path::new(&path))?;
            metadata.insert(format!("tool.{name}"), path);
        }
        for case in cases.iter().filter(|case| case.kind == CaseKind::Runtime) {
            executable(Path::new(&case.shell))?;
        }
        let source = runner.bootstrap.join("apfs.c");
        private_file(&source)?
            .write_all(APFS_PROBE.as_bytes())
            .map_err(|e| io_error("write APFS probe", e))?;
        let helper = runner.bootstrap.join("apfs-probe");
        let source_text = source.to_str().ok_or("run root must be UTF-8")?;
        let helper_text = helper.to_str().ok_or("run root must be UTF-8")?;
        runner.preflight(
            "/usr/bin/xcrun",
            &[
                "--sdk",
                "macosx",
                "clang",
                "-Wall",
                "-Wextra",
                "-Werror",
                source_text,
                "-o",
                helper_text,
            ],
        )?;
        executable(&helper)?;
        metadata.insert("apfs_probe".into(), helper_text.to_owned());
        if requested.contains("apfs-probe") {
            metadata.insert("tool.apfs-probe".into(), helper_text.to_owned());
        }
        let root_text = runner
            .root
            .to_str()
            .ok_or("run root must be UTF-8")?
            .to_owned();
        let filesystem = runner.line(helper_text, &["filesystem", &root_text], "filesystem")?;
        if filesystem != "apfs" {
            return Err(format!("scratch run root must already be on APFS, found {filesystem}; no disk formatting or volume changes were attempted"));
        }
        metadata.insert("filesystem".into(), filesystem);
        let mut executions = Vec::new();
        for (index, case) in cases
            .iter()
            .filter(|case| case.kind == CaseKind::Runtime)
            .enumerate()
        {
            let case_root = runner.root.join(format!("case-{index:04}-{}", case.id));
            private_dir(&case_root)?;
            let cwd = case_root.join("work");
            let home = case_root.join("home");
            let tmp = case_root.join("tmp");
            for path in [&cwd, &home, &tmp] {
                private_dir(path)?;
            }
            let setup_script = render(&case.setup, helper_text);
            let case_script = render(&case.script, helper_text);
            // Rendering is deliberately restricted to one quoted helper path. Check again
            // before setup, so a parser disagreement cannot execute even the setup stage.
            script_ok(&setup_script, case.dialect, "rendered setup")?;
            script_ok(&case_script, case.dialect, "rendered fixture")?;
            for check in &case.assertions {
                if let Assertion::Command { script, .. } = check {
                    script_ok(
                        &render(script, helper_text),
                        case.dialect,
                        "rendered postcondition",
                    )?;
                }
            }
            let setup = runner
                .shell(case, &setup_script, &cwd, &home, &tmp)
                .unwrap_or_else(|e| CommandResult {
                    exit: None,
                    timed_out: false,
                    output_limited: false,
                    stdout: String::new(),
                    stderr: format!("setup infrastructure failure (logs retained): {e}"),
                });
            let command = if setup.succeeded(0) {
                runner
                    .shell(case, &case_script, &cwd, &home, &tmp)
                    .unwrap_or_else(|e| CommandResult {
                        exit: None,
                        timed_out: false,
                        output_limited: false,
                        stdout: String::new(),
                        stderr: format!("case infrastructure failure (logs retained): {e}"),
                    })
            } else {
                skipped("setup failed")
            };
            let context = AssertionContext {
                cwd: &cwd,
                home: &home,
                tmp: &tmp,
                probe: helper_text,
            };
            let assertions = case.assertions.iter().map(|check| {
                if !setup.succeeded(0) || command.exit.is_none() || command.timed_out || command.output_limited {
                    AssertionResult { passed: false, actual: "not evaluated: setup/case failed to complete within resource bounds".into() }
                } else {
                    assertion(runner, case, check, &command, &context)
                        .unwrap_or_else(|e| AssertionResult { passed: false, actual: e })
                }
            }).collect();
            executions.push(Execution {
                case_id: case.id.clone(),
                setup,
                command,
                assertions,
            });
        }
        Ok(NativeReport {
            metadata,
            work_root: root_text,
            executions,
        })
    }

    pub(super) fn run(
        cases: &[Case],
        profile: Profile,
        scratch_parent: &Path,
        vm_acknowledged: bool,
    ) -> Result<NativeReport> {
        if !vm_acknowledged {
            return Err("native execution requires --disposable-vm; acknowledgment does not prove VM isolation".into());
        }
        let (uid, euid) = unsafe { (getuid(), geteuid()) };
        if uid == 0 || euid == 0 || uid != euid {
            return Err("native harness requires an ordinary non-root user with matching real/effective UID; do not use sudo".into());
        }
        validate(cases, profile)?;
        let developer_dir = std::env::var_os("DEVELOPER_DIR")
            .map(|value| developer_path(Path::new(&value)))
            .transpose()?;
        let original = fs::symlink_metadata(scratch_parent)
            .map_err(|e| io_error("inspect scratch parent", e))?;
        if original.file_type().is_symlink() || !original.is_dir() {
            return Err("scratch parent must be an existing directory, not a symlink".into());
        }
        let parent = scratch_parent
            .canonicalize()
            .map_err(|e| io_error("canonicalize scratch parent", e))?;
        if parent.as_os_str().len() > MAX_PATH || parent.to_str().is_none() {
            return Err("scratch parent must be bounded UTF-8".into());
        }
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system time precedes Unix epoch")?
            .as_nanos();
        let mut root = None;
        for attempt in 0..128 {
            let candidate = parent.join(format!(
                "abalone-macos-{}-{stamp}-{attempt}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    root = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io_error("atomically create private run root", e)),
            }
        }
        let root = root.ok_or("could not allocate a unique private run root")?;
        let checked = fs::symlink_metadata(&root).map_err(|e| io_error("inspect run root", e))?;
        if checked.file_type().is_symlink()
            || !checked.is_dir()
            || checked.uid() != uid
            || checked.mode() & 0o777 != 0o700
        {
            return Err(format!("refusing unsafe run root {}", root.display()));
        }
        let mut runner = Runner {
            bootstrap: root.join("bootstrap"),
            logs: root.join("logs"),
            home: root.join("home"),
            tmp: root.join("tmp"),
            root,
            developer_dir,
            sequence: 0,
        };
        let outcome = (|| {
            for path in [&runner.bootstrap, &runner.logs, &runner.home, &runner.tmp] {
                private_dir(path)?;
            }
            inside_run(&mut runner, cases, profile, uid)
        })();
        outcome.map_err(|e| format!("{e}; native evidence retained at {}", runner.root.display()))
    }
}
