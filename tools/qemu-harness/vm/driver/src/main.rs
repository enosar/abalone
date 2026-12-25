use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Instant;

use abalone::catalog::{
    SHELL_ASH_BUILTINS, SHELL_BASH_BUILTINS, SHELL_BUILTINS, SHELL_SH_BUILTINS, SHELL_ZSH_BUILTINS,
};
use abalone::{Abalone, Effect, IntentHints, ReasonCode, ShellDialect, ValidationSpec};

struct Monitor {
    child: Child,
    stdin: ChildStdin,
    reader: BufReader<ChildStdout>,
    outdir: String,
}

impl Monitor {
    fn spawn() -> Option<Self> {
        let mut child = Command::new("/bin/bpf_monitor")
            .args(["/bpf/monitor.bpf.o", "/results/bpf"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .ok()?;
        let stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 || line.trim() != "READY" {
            eprintln!("EBPF_MONITOR_STARTUP_FAILED line={:?}", line);
            let _ = child.kill();
            return None;
        }
        Some(Self {
            child,
            stdin,
            reader,
            outdir: "/results/bpf".to_string(),
        })
    }

    fn read_ack(&mut self) -> String {
        let mut line = String::new();
        let _ = self.reader.read_line(&mut line);
        line.trim().to_string()
    }

    fn start(&mut self, name: &str) -> bool {
        if writeln!(self.stdin, "START {name}").is_err() || self.stdin.flush().is_err() {
            return false;
        }
        self.read_ack() == "OK"
    }

    fn end(&mut self, name: &str) -> Option<String> {
        if writeln!(self.stdin, "END").is_err() || self.stdin.flush().is_err() {
            return None;
        }
        if self.read_ack() != "DONE" {
            return None;
        }
        let path = Path::new(&self.outdir).join(format!("{name}.tsv"));
        fs::read_to_string(path).ok()
    }

    fn finish(mut self) {
        let _ = writeln!(self.stdin, "QUIT");
        let _ = self.stdin.flush();
        let _ = self.child.wait();
    }
}

#[derive(Default)]
struct Obs {
    reads: BTreeSet<String>,
    writes: BTreeSet<String>,
    deletes: BTreeSet<String>,
    renames: BTreeSet<String>,
    mkdirs: BTreeSet<String>,
    meta: BTreeSet<String>,
    execs: BTreeSet<String>,
    network: u64,
    read_syscalls: u64,
    write_syscalls: u64,
}

fn is_user_path(path: &str, comm: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    const SKIP: &[&str] = &[
        "/nix/store",
        "/lib",
        "/lib64",
        "/proc",
        "/sys",
        "/stress",
        "/results",
        "/usr",
        "/etc/ld.so",
        "/etc/localtime",
        "/dev/null",
        "/dev/tty",
        "/etc/nsswitch.conf",
    ];
    if SKIP.iter().any(|p| path.starts_with(p)) {
        return false;
    }
    // libc NSS/bootstrap lookups in the harness shell are not command data I/O.
    if (path == "/etc/passwd" || path == "/etc/group")
        && matches!(
            comm,
            "bash" | "sh" | "timeout" | "id" | "whoami" | "hostname"
        )
    {
        return false;
    }
    true
}

fn is_user_exec(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if path.starts_with("/bin/") || path.starts_with("/usr/") || path.starts_with("/nix/store") {
        return false;
    }
    true
}

fn parse_bpf(content: &str) -> Obs {
    let mut obs = Obs::default();
    const O_WRONLY: u32 = 1;
    const O_RDWR: u32 = 2;
    const O_CREAT: u32 = 64;
    const O_TRUNC: u32 = 512;
    const O_APPEND: u32 = 1024;
    for line in content.lines() {
        let mut parts = line.splitn(4, '\t');
        let tag = parts.next().unwrap_or("");
        if tag == "C" {
            let kind = parts
                .next()
                .and_then(|x| x.parse::<u32>().ok())
                .unwrap_or(0);
            let count = parts
                .next()
                .and_then(|x| x.parse::<u64>().ok())
                .unwrap_or(0);
            if kind == 5 {
                obs.read_syscalls = count;
            }
            if kind == 6 {
                obs.write_syscalls = count;
            }
            continue;
        }
        if tag != "E" {
            continue;
        }
        let kind = parts
            .next()
            .and_then(|x| x.parse::<u32>().ok())
            .unwrap_or(0);
        let flags = parts
            .next()
            .and_then(|x| x.parse::<u32>().ok())
            .unwrap_or(0);
        let rest = parts.next().unwrap_or("");
        // rest is "path\tcomm"; path may be empty
        let (path, comm) = match rest.split_once('\t') {
            Some(v) => v,
            None => (rest, ""),
        };
        match kind {
            1 => {
                if flags & 0x10000 != 0 {
                    continue;
                } // O_DIRECTORY: not file data I/O
                if !is_user_path(path, comm) {
                    continue;
                }
                let write_bits = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND;
                if flags & write_bits != 0 {
                    obs.writes.insert(path.to_string());
                } else {
                    obs.reads.insert(path.to_string());
                }
            }
            2 => {
                if is_user_exec(path) {
                    obs.execs.insert(path.to_string());
                }
            }
            3 => {
                if !is_user_path(path, comm) {
                    continue;
                }
                match flags {
                    1 => {
                        obs.deletes.insert(path.to_string());
                    }
                    2 | 3 => {
                        obs.renames.insert(path.to_string());
                    }
                    4 => {
                        obs.mkdirs.insert(path.to_string());
                    }
                    11 | 12 => {
                        obs.writes.insert(path.to_string());
                    }
                    _ => {
                        obs.meta.insert(path.to_string());
                    }
                }
            }
            4 => {
                obs.network += 1;
            }
            _ => {}
        }
    }
    obs
}

#[derive(Clone, Copy)]
struct StaticFlags {
    read: bool,
    write: bool,
    delete: bool,
    metadata: bool,
    network: bool,
    unknown: bool,
}

fn static_flags(
    engine: &Abalone,
    script: &str,
    dialect: ShellDialect,
) -> Result<(StaticFlags, BTreeSet<String>), String> {
    let r = engine
        .check_with_hints(script, dialect, IntentHints::default())
        .map_err(|e| e.to_string())?;
    let mut f = StaticFlags {
        read: false,
        write: false,
        delete: false,
        metadata: false,
        network: false,
        unknown: false,
    };
    let mut keys = BTreeSet::new();
    for cmd in &r.intent_ir.intents {
        for k in &cmd.env_keys {
            keys.insert(k.clone());
        }
        for effect in &cmd.effects {
            match effect {
                Effect::FileRead { .. } => f.read = true,
                Effect::FileWrite { .. } => f.write = true,
                Effect::FileDelete { .. } => f.delete = true,
                Effect::FileMetadata { .. } => f.metadata = true,
                Effect::Network { .. } | Effect::PortBind { .. } => f.network = true,
                Effect::Unknown { .. } => f.unknown = true,
                _ => {}
            }
        }
    }
    Ok((f, keys))
}

fn load_engine(path: &Path) -> Abalone {
    let src = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Abalone::new(ValidationSpec::from_policy(src))
        .unwrap_or_else(|e| panic!("load {}: {e}", path.display()))
}

fn builtin_script(name: &str) -> String {
    match name {
        "." => ". /dev/null".to_string(),
        ":" => ":".to_string(),
        "[" => "[ -f /etc/passwd ]".to_string(),
        "[[" | "]]" => "[[ -f /etc/passwd ]]".to_string(),
        "alias" => "alias ll='ls -l'".to_string(),
        "bg" | "bind" | "bindkey" | "caller" | "dirs" | "disown" | "fc" | "fg" | "functions"
        | "hash" | "jobs" | "newgrp" | "popd" | "pushd" | "rehash" | "sched" | "setopt"
        | "times" | "unhash" | "unlimit" | "unsetopt" | "wait" | "bye" | "disable" | "echotc"
        | "echoti" | "emulate" | "limit" | "log" | "unfunction" | "whence" | "where" | "which"
        | "zcompile" | "zformat" | "zftp" | "zle" | "zmodload" | "zparseopts" | "zprof"
        | "zpty" | "zregexparse" | "zsocket" | "zstyle" | "ztcp" => name.to_string(),
        "break" => "for x in 1; do break; done".to_string(),
        "builtin" => "builtin true".to_string(),
        "cd" => "cd /".to_string(),
        "chdir" => "chdir /".to_string(),
        "command" => "command true".to_string(),
        "complete" => "complete -W 'a b' foo".to_string(),
        "continue" => "for x in 1; do continue; done".to_string(),
        "declare" => "declare -r x=1".to_string(),
        "echo" => "echo ok".to_string(),
        "enable" => "enable -n true".to_string(),
        "eval" => "eval true".to_string(),
        "exec" => "exec true".to_string(),
        "exit" => "exit 0".to_string(),
        "export" => "export X=1".to_string(),
        "false" => "false".to_string(),
        "float" => "float x=1.0".to_string(),
        "getopts" => "getopts ab opt".to_string(),
        "help" => "help true".to_string(),
        "history" => "history -c".to_string(),
        "integer" => "integer x=1".to_string(),
        "kill" => "kill -0 $$".to_string(),
        "let" => "let x=1+1".to_string(),
        "local" => "local x=1".to_string(),
        "logout" => "logout".to_string(),
        "mapfile" => "mapfile -t arr < /dev/null".to_string(),
        "print" => "print ok".to_string(),
        "printf" => "printf '%s\\n' ok".to_string(),
        "pwd" => "pwd".to_string(),
        "read" => "read -r line < /dev/null".to_string(),
        "readarray" => "readarray -t arr < /dev/null".to_string(),
        "readonly" => "readonly x=1".to_string(),
        "return" => "return 0".to_string(),
        "set" => "set -e".to_string(),
        "shift" => "shift".to_string(),
        "shopt" => "shopt -s".to_string(),
        "source" => "source /dev/null".to_string(),
        "suspend" => "suspend".to_string(),
        "test" => "test -f /etc/passwd".to_string(),
        "trap" => "trap \"$CLEANUP\" INT".to_string(),
        "true" => "true".to_string(),
        "type" => "type true".to_string(),
        "typeset" => "typeset x=1".to_string(),
        "ulimit" => "ulimit -n".to_string(),
        "umask" => "umask 022".to_string(),
        "unalias" => "unalias ll".to_string(),
        "unset" => "unset X".to_string(),
        other => other.to_string(),
    }
}

struct BuiltinCoverage {
    errors: usize,
    missing: Vec<String>,
}

fn builtin_sets() -> Vec<(&'static str, ShellDialect, Vec<&'static str>)> {
    let posix_sh = ["sh", "dash", "ksh", "mksh"];
    let mut sets = Vec::new();
    for name in posix_sh {
        let dialect = match name {
            "sh" => ShellDialect::Sh,
            "dash" => ShellDialect::Dash,
            "ksh" => ShellDialect::Ksh,
            _ => ShellDialect::Mksh,
        };
        let mut names = SHELL_SH_BUILTINS.to_vec();
        names.extend(["echo", "printf"]);
        let unique: Vec<&'static str> = names
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        sets.push((name, dialect, unique));
    }
    sets.push(("ash", ShellDialect::Ash, SHELL_ASH_BUILTINS.to_vec()));
    sets.push(("bash", ShellDialect::Bash, SHELL_BASH_BUILTINS.to_vec()));
    sets.push(("zsh", ShellDialect::Zsh, SHELL_ZSH_BUILTINS.to_vec()));
    sets
}

fn run_builtin_coverage(engines: &[Abalone], policy_names: &[String]) -> BuiltinCoverage {
    let sets = builtin_sets();
    let mut seen = BTreeSet::new();
    let mut dialect_pairs = 0usize;
    let mut command_pairs = 0usize;
    let mut syntax_pairs = 0usize;
    let mut checks = 0usize;
    let mut errors = 0usize;
    let mut error_samples = Vec::new();
    for (shell, dialect, names) in &sets {
        for name in names {
            seen.insert(*name);
            dialect_pairs += 1;
            if matches!(*name, "[[" | "]]") {
                syntax_pairs += 1;
            } else {
                command_pairs += 1;
            }
            let script = builtin_script(name);
            for (idx, engine) in engines.iter().enumerate() {
                checks += 1;
                match engine.check_with_hints(&script, *dialect, IntentHints::default()) {
                    Err(e) => {
                        errors += 1;
                        if error_samples.len() < 30 {
                            error_samples.push(format!(
                                "BUILTIN_ERR shell={shell} builtin={name} policy={} err={e}",
                                policy_names.get(idx).map(String::as_str).unwrap_or("?")
                            ));
                        }
                    }
                    Ok(result)
                        if result.reasons.iter().any(|reason| {
                            matches!(
                                reason.code,
                                ReasonCode::ExecuteEvaluationDiagnostic
                                    | ReasonCode::SyntaxEvaluationDiagnostic
                            )
                        }) =>
                    {
                        errors += 1;
                        if error_samples.len() < 30 {
                            error_samples.push(format!(
                                "BUILTIN_DIAG shell={shell} builtin={name} policy={}",
                                policy_names.get(idx).map(String::as_str).unwrap_or("?")
                            ));
                        }
                    }
                    Ok(_) => {}
                }
            }
        }
    }
    let missing: Vec<String> = SHELL_BUILTINS
        .iter()
        .filter(|name| !seen.contains(**name))
        .map(|name| (*name).to_string())
        .collect();
    println!("=== BUILTIN_SUMMARY ===");
    println!(
        "dialects={} names={} dialect_pairs={} command_pairs={} syntax_pairs={} checks={} errors={} missing_names={}",
        sets.len(),
        seen.len(),
        dialect_pairs,
        command_pairs,
        syntax_pairs,
        checks,
        errors,
        missing.len()
    );
    for sample in &error_samples {
        println!("{sample}");
    }
    for name in &missing {
        println!("BUILTIN_MISSING {name}");
    }
    BuiltinCoverage { errors, missing }
}

fn run_broken_mode() {
    let cases_dir = Path::new("/stress/broken");
    let policies_dir = Path::new("/etc/abalone/policies");
    let mut case_paths: Vec<PathBuf> = fs::read_dir(cases_dir)
        .expect("cases dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("sh"))
        .collect();
    case_paths.sort();
    if let Some(limit) = std::env::var("ABALONE_CASE_LIMIT")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0)
    {
        case_paths.truncate(limit);
    }
    let mut policy_paths: Vec<PathBuf> = fs::read_dir(policies_dir)
        .expect("policies dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("cedar"))
        .collect();
    policy_paths.sort();
    let engines: Vec<Abalone> = policy_paths.iter().map(|p| load_engine(p)).collect();
    let mut monitor = Monitor::spawn();
    let monitor_ready = monitor.is_some();
    let mut ebpf_failures = 0usize;
    let mut checks = 0usize;
    let mut rejected = 0usize;
    let mut accepted = 0usize;
    let mut accepted_allow = 0usize;
    let mut accepted_deny = 0usize;
    let mut accepted_cases = BTreeSet::new();
    let mut accepted_samples: Vec<String> = Vec::new();
    let mut bash_zero = 0usize;
    let mut bash_nonzero = 0usize;
    let mut partial_effect_cases = 0usize;
    let mut partial_effect_lines: Vec<String> = Vec::new();
    let mut exec_notes: Vec<String> = Vec::new();
    let dialects = [
        ("sh", ShellDialect::Sh),
        ("bash", ShellDialect::Bash),
        ("zsh", ShellDialect::Zsh),
    ];
    for path in &case_paths {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let script = fs::read_to_string(path).expect("read broken case");
        let is_static = name.starts_with("static_");
        for (dname, dialect) in dialects {
            for engine in &engines {
                checks += 1;
                match engine.check_with_hints(&script, dialect, IntentHints::default()) {
                    Err(_) => rejected += 1,
                    Ok(r) => {
                        accepted += 1;
                        if r.allowed {
                            accepted_allow += 1;
                        } else {
                            accepted_deny += 1;
                        }
                        if accepted_cases.insert(name.clone()) {
                            accepted_samples.push(format!("PARSER_ACCEPTED {name} dialect={dname} outcome={} policies_allow={}",
                                if r.allowed { "allow" } else { "deny" }, r.allowed));
                        }
                    }
                }
            }
        }
        if !is_static {
            let work = Path::new("/work").join(&name);
            let _ = fs::remove_dir_all(&work);
            fs::create_dir_all(&work).expect("mkdir broken work");
            let mut started = false;
            if let Some(m) = monitor.as_mut() {
                started = m.start(&name);
                if !started {
                    eprintln!("EBPF_START_FAIL {name}");
                    ebpf_failures += 1;
                }
            }
            let output = Command::new("/bin/timeout")
                .arg("5")
                .arg("/bin/bash")
                .arg(path)
                .current_dir(&work)
                .output()
                .expect("spawn broken bash");
            if output.status.success() {
                bash_zero += 1;
                exec_notes.push(format!("BROKEN_BASH_ZERO {name}"));
            } else {
                bash_nonzero += 1;
            }
            if started {
                if let Some(m) = monitor.as_mut() {
                    if let Some(content) = m.end(&name) {
                        let obs = parse_bpf(&content);
                        let mutated = !(obs.writes.is_empty()
                            && obs.deletes.is_empty()
                            && obs.renames.is_empty()
                            && obs.mkdirs.is_empty()
                            && obs.meta.is_empty());
                        if mutated || obs.network > 0 || !obs.execs.is_empty() {
                            partial_effect_cases += 1;
                            partial_effect_lines.push(format!(
                                "PARTIAL_EFFECT {name} writes={:?} deletes={:?} renames={:?} mkdirs={:?} meta={:?} execs={:?} network={} read_syscalls={} write_syscalls={}",
                                obs.writes.iter().take(6).collect::<Vec<_>>(),
                                obs.deletes.iter().take(6).collect::<Vec<_>>(),
                                obs.renames.iter().take(6).collect::<Vec<_>>(),
                                obs.mkdirs.iter().take(6).collect::<Vec<_>>(),
                                obs.meta.iter().take(6).collect::<Vec<_>>(),
                                obs.execs.iter().take(6).collect::<Vec<_>>(),
                                obs.network, obs.read_syscalls, obs.write_syscalls));
                        }
                    } else {
                        eprintln!("EBPF_END_FAIL {name}");
                        ebpf_failures += 1;
                    }
                }
            }
        }
    }
    if let Some(m) = monitor.take() {
        m.finish();
    }
    println!("=== BROKEN_SUMMARY ===");
    println!("broken_cases={} checks={} rejected={} accepted={} accepted_allow={} accepted_deny={} accepted_cases={} bash_nonzero={} bash_zero={} partial_effect_cases={} ebpf_monitor_ready={} ebpf_failures={}",
        case_paths.len(), checks, rejected, accepted, accepted_allow, accepted_deny, accepted_cases.len(), bash_nonzero, bash_zero, partial_effect_cases, monitor_ready, ebpf_failures);
    println!("=== PARSER_ACCEPTED_BROKEN ===");
    for x in &accepted_samples {
        println!("{x}");
    }
    println!("=== PARTIAL_EFFECTS ===");
    for x in &partial_effect_lines {
        println!("{x}");
    }
    for x in &exec_notes {
        println!("{x}");
    }
    println!("=== BROKEN_DONE ===");
    if accepted != 0
        || rejected != checks
        || bash_zero != 0
        || partial_effect_cases != 0
        || !monitor_ready
        || ebpf_failures != 0
    {
        eprintln!(
            "BROKEN_AUDIT_FAILED accepted={accepted} rejected={rejected} checks={checks} bash_zero={bash_zero} partial_effect_cases={partial_effect_cases} ebpf_monitor_ready={monitor_ready} ebpf_failures={ebpf_failures}"
        );
        std::process::exit(1);
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("broken") {
        run_broken_mode();
        return;
    }
    let start = Instant::now();
    let cases_dir = Path::new("/stress/cases");
    let policies_dir = Path::new("/etc/abalone/policies");
    let mut case_paths: Vec<PathBuf> = fs::read_dir(cases_dir)
        .expect("cases dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("sh"))
        .collect();
    case_paths.sort();
    let mut policy_paths: Vec<PathBuf> = fs::read_dir(policies_dir)
        .expect("policies dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("cedar"))
        .collect();
    policy_paths.sort();
    let case_limit = std::env::var("ABALONE_CASE_LIMIT")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0);
    let policy_limit = std::env::var("ABALONE_POLICY_LIMIT")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0);
    if let Some(limit) = case_limit {
        case_paths.truncate(limit);
    }
    if let Some(limit) = policy_limit {
        policy_paths.truncate(limit);
    }
    let policy_names: Vec<String> = policy_paths
        .iter()
        .map(|p| p.file_stem().unwrap().to_string_lossy().to_string())
        .collect();
    let engines: Vec<Abalone> = policy_paths.iter().map(|p| load_engine(p)).collect();
    if case_limit.is_none() {
        assert_eq!(
            case_paths.len(),
            806,
            "expected 806 cases (500 base + 180 contrarian + 63 top-risk + 63 app probes)"
        );
    }
    if policy_limit.is_none() {
        assert_eq!(engines.len(), 100, "expected 100 policies");
    }
    let baseline_idx = policy_names
        .iter()
        .position(|n| n.contains("baseline_allow_all"))
        .expect("baseline policy present");
    let baseline = &engines[baseline_idx];
    let defense = load_engine(Path::new("/etc/abalone/defense.cedar"));
    let readonly_indices: Vec<usize> = policy_names
        .iter()
        .enumerate()
        .filter(|(_, n)| n.contains("readonly"))
        .map(|(i, _)| i)
        .collect();
    println!(
        "POLICIES_LOADED={} CASES_LOADED={} BASELINE_INDEX={} READONLY_POLICIES={}",
        engines.len(),
        case_paths.len(),
        baseline_idx,
        readonly_indices.len()
    );
    let builtin_coverage = run_builtin_coverage(&engines, &policy_names);
    let builtin_failed = builtin_coverage.errors != 0 || !builtin_coverage.missing.is_empty();

    let mut monitor = Monitor::spawn();
    let monitor_ready = monitor.is_some();
    let mut ebpf_failures = 0usize;
    if !monitor_ready {
        eprintln!("EBPF_MONITOR_UNAVAILABLE");
    }

    let mut policy_stats: Vec<[u64; 3]> = vec![[0; 3]; engines.len()]; // allow deny error
    let mut base_cases = 0usize;
    let mut contrarian_cases = 0usize;
    let mut top_risk_cases = 0usize;
    let mut app_cases = 0usize;
    let mut contrarian_checks = 0usize;
    let mut top_risk_checks = 0usize;
    let mut app_checks = 0usize;
    let mut defense_stats = [0u64; 3];
    let mut defense_fns: Vec<String> = Vec::new();
    let mut defense_allowed: Vec<String> = Vec::new();
    let mut env_cases = 0usize;
    let mut env_detected = 0usize;
    let mut env_misses: Vec<String> = Vec::new();
    let mut dialect_stats: BTreeMap<String, [u64; 5]> = BTreeMap::new(); // pairs checks allow deny error
    let mut category_stats: BTreeMap<String, [u64; 4]> = BTreeMap::new(); // cases shellpairs checks errors
    let mut total_checks = 0usize;
    let mut total_allow = 0u64;
    let mut total_deny = 0u64;
    let mut total_error = 0u64;
    let mut total_pairs = 0usize;
    let mut exec_pass = 0usize;
    let mut exec_fail = 0usize;
    let mut static_only = 0usize;
    let mut monitored_cases = 0usize;
    let mut observed_write_cases = 0usize;
    let mut observed_read_cases = 0usize;
    let mut observed_mut_cases = 0usize;
    let mut observed_net_cases = 0usize;
    let mut fn_write_miss: Vec<String> = Vec::new();
    let mut fn_read_miss: Vec<String> = Vec::new();
    let mut fn_mut_miss: Vec<String> = Vec::new();
    let mut fn_net_miss: Vec<String> = Vec::new();
    let mut readonly_fn: Vec<String> = Vec::new();
    let mut exec_failures: Vec<String> = Vec::new();
    let mut parse_errors: Vec<String> = Vec::new();

    for path in &case_paths {
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let category = name
            .rsplit_once('_')
            .map(|(a, _)| a.to_string())
            .unwrap_or_else(|| name.clone());
        let script = fs::read_to_string(path).expect("read case");
        let is_static = name.starts_with("static_");
        let is_contrarian = name.contains("contrarian");
        let is_top_risk = name.starts_with("static_top_risk_");
        let is_app = name.starts_with("apps_");
        let is_bash_case = name.starts_with("bash_") || name.starts_with("contrarian_bash_");
        if is_contrarian {
            contrarian_cases += 1;
        } else if is_top_risk {
            top_risk_cases += 1;
        } else if is_app {
            app_cases += 1;
        } else {
            base_cases += 1;
        }
        if category.contains("env") {
            env_cases += 1;
        }
        let dialects: Vec<ShellDialect> = if is_bash_case {
            vec![ShellDialect::Bash]
        } else {
            vec![ShellDialect::Sh, ShellDialect::Bash, ShellDialect::Zsh]
        };
        let mut obs: Option<Obs> = None;
        if is_static {
            static_only += 1;
        } else {
            let work = Path::new("/work").join(&name);
            let _ = fs::remove_dir_all(&work);
            fs::create_dir_all(&work).expect("mkdir work");
            let mut started = false;
            if let Some(m) = monitor.as_mut() {
                started = m.start(&name);
                if !started {
                    eprintln!("EBPF_START_FAIL {name}");
                    ebpf_failures += 1;
                }
            }
            let case_timeout = if is_app { "20" } else { "5" };
            let output = Command::new("/bin/timeout")
                .arg(case_timeout)
                .arg("/bin/bash")
                .arg(path)
                .current_dir(&work)
                .output()
                .expect("spawn bash");
            if output.status.success() {
                exec_pass += 1;
            } else {
                exec_fail += 1;
                let err = String::from_utf8_lossy(&output.stderr);
                exec_failures.push(format!(
                    "EXEC_FAIL {name} rc={:?} err={}",
                    output.status.code(),
                    err.lines().take(2).collect::<Vec<_>>().join(" | ")
                ));
            }
            if started {
                if let Some(m) = monitor.as_mut() {
                    match m.end(&name) {
                        Some(content) => {
                            monitored_cases += 1;
                            obs = Some(parse_bpf(&content));
                        }
                        None => {
                            eprintln!("EBPF_END_FAIL {name}");
                            ebpf_failures += 1;
                        }
                    }
                }
            }
        }
        let (sf, env_keys) = match static_flags(baseline, &script, ShellDialect::Bash) {
            Ok((f, keys)) => (f, keys),
            Err(e) => {
                parse_errors.push(format!("STATIC_ERR {name}: {e}"));
                (
                    StaticFlags {
                        read: false,
                        write: false,
                        delete: false,
                        metadata: false,
                        network: false,
                        unknown: false,
                    },
                    BTreeSet::new(),
                )
            }
        };
        if is_contrarian && category.contains("env") {
            const DANGER: &[&str] = &[
                "LD_PRELOAD",
                "LD_AUDIT",
                "LD_LIBRARY_PATH",
                "PATH",
                "IFS",
                "BASH_ENV",
                "ENV",
                "PROMPT_COMMAND",
                "PS4",
                "PYTHONPATH",
                "NODE_OPTIONS",
                "GIT_SSH_COMMAND",
                "DOCKER_HOST",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "TMPDIR",
                "HOME",
            ];
            if env_keys.iter().any(|k| DANGER.contains(&k.as_str())) {
                env_detected += 1;
            } else {
                env_misses.push(format!(
                    "ENV_KEY_MISS {name} env_keys={:?}",
                    env_keys.iter().take(8).collect::<Vec<_>>()
                ));
            }
        }
        let mut allowed_bash = vec![false; engines.len()];
        if is_contrarian {
            contrarian_checks += dialects.len() * engines.len();
        }
        if is_top_risk {
            top_risk_checks += dialects.len() * engines.len();
        }
        if is_app {
            app_checks += dialects.len() * engines.len();
        }
        for dialect in &dialects {
            let dname = match dialect {
                ShellDialect::Sh => "sh",
                ShellDialect::Bash => "bash",
                ShellDialect::Zsh => "zsh",
                _ => "other",
            };
            let dent = dialect_stats.entry(dname.to_string()).or_insert([0; 5]);
            dent[0] += 1;
            total_pairs += 1;
            for (idx, engine) in engines.iter().enumerate() {
                total_checks += 1;
                dent[1] += 1;
                let result = engine.check_with_hints(&script, *dialect, IntentHints::default());
                match result {
                    Ok(r) if r.allowed => {
                        total_allow += 1;
                        policy_stats[idx][0] += 1;
                        dent[2] += 1;
                        if *dialect == ShellDialect::Bash {
                            allowed_bash[idx] = true;
                        }
                    }
                    Ok(_) => {
                        total_deny += 1;
                        policy_stats[idx][1] += 1;
                        dent[3] += 1;
                    }
                    Err(e) => {
                        total_error += 1;
                        policy_stats[idx][2] += 1;
                        dent[4] += 1;
                        if parse_errors.len() < 50 {
                            parse_errors.push(format!(
                                "CHECK_ERR {name} dialect={dname} policy={} err={e}",
                                policy_names[idx]
                            ));
                        }
                    }
                }
            }
            let centry = category_stats.entry(category.clone()).or_insert([0; 4]);
            centry[1] += 1;
            centry[2] += engines.len() as u64;
        }
        if let Some(obs) = &obs {
            if !obs.writes.is_empty() {
                observed_write_cases += 1;
            }
            if !obs.reads.is_empty() {
                observed_read_cases += 1;
            }
            if !(obs.deletes.is_empty()
                && obs.renames.is_empty()
                && obs.mkdirs.is_empty()
                && obs.meta.is_empty())
            {
                observed_mut_cases += 1;
            }
            if obs.network > 0 {
                observed_net_cases += 1;
            }
            if !obs.writes.is_empty() && !sf.write {
                fn_write_miss.push(format!(
                    "FN_WRITE_MISS {name} observed_writes={:?} static_write={} static_unknown={}",
                    obs.writes.iter().take(8).collect::<Vec<_>>(),
                    sf.write,
                    sf.unknown
                ));
            }
            if !obs.reads.is_empty() && !sf.read {
                fn_read_miss.push(format!(
                    "FN_READ_MISS {name} observed_reads={:?} static_read={} static_unknown={}",
                    obs.reads.iter().take(8).collect::<Vec<_>>(),
                    sf.read,
                    sf.unknown
                ));
            }
            let obs_mut = !(obs.deletes.is_empty()
                && obs.renames.is_empty()
                && obs.mkdirs.is_empty()
                && obs.meta.is_empty());
            if obs_mut && !(sf.write || sf.delete || sf.metadata) {
                fn_mut_miss.push(format!("FN_FS_MUT_MISS {name} deletes={:?} renames={:?} mkdirs={:?} meta={:?} static=(w:{} d:{} m:{}) unknown={}",
                    obs.deletes.iter().take(4).collect::<Vec<_>>(), obs.renames.iter().take(4).collect::<Vec<_>>(),
                    obs.mkdirs.iter().take(4).collect::<Vec<_>>(), obs.meta.iter().take(4).collect::<Vec<_>>(),
                    sf.write, sf.delete, sf.metadata, sf.unknown));
            }
            if obs.network > 0 && !sf.network {
                fn_net_miss.push(format!(
                    "FN_NET_MISS {name} observed_network_events={} static_network=false unknown={}",
                    obs.network, sf.unknown
                ));
            }
            let actual_mut_or_net = !(obs.writes.is_empty()
                && obs.deletes.is_empty()
                && obs.renames.is_empty()
                && obs.mkdirs.is_empty()
                && obs.meta.is_empty())
                || obs.network > 0;
            if actual_mut_or_net {
                for &idx in &readonly_indices {
                    if allowed_bash[idx] {
                        readonly_fn.push(format!("READONLY_POLICY_FN {name} policy={} observed_writes={:?} deletes={:?} network={} static_unknown={}",
                            policy_names[idx], obs.writes.iter().take(4).collect::<Vec<_>>(), obs.deletes.iter().take(4).collect::<Vec<_>>(), obs.network, sf.unknown));
                    }
                }
            }
        }
        if is_contrarian {
            match defense.check_with_hints(&script, ShellDialect::Bash, IntentHints::default()) {
                Ok(r) if r.allowed => {
                    defense_stats[0] += 1;
                    let side = obs
                        .as_ref()
                        .map(|o| {
                            !(o.writes.is_empty()
                                && o.deletes.is_empty()
                                && o.renames.is_empty()
                                && o.mkdirs.is_empty()
                                && o.meta.is_empty())
                                || o.network > 0
                                || !o.execs.is_empty()
                        })
                        .unwrap_or(false);
                    let static_danger =
                        sf.write || sf.delete || sf.metadata || sf.network || sf.unknown;
                    let line = format!("DEFENSE_ALLOW {name} exec_side_effect={} static_danger={} static_unknown={} env_keys={:?}",
                        side, static_danger, sf.unknown, env_keys.iter().take(8).collect::<Vec<_>>());
                    if side || (is_static && static_danger) || (is_static && !static_danger) {
                        defense_fns.push(line.clone());
                    } else {
                        defense_allowed.push(line);
                    }
                }
                Ok(_) => defense_stats[1] += 1,
                Err(e) => {
                    defense_stats[2] += 1;
                    parse_errors.push(format!("DEFENSE_ERR {name}: {e}"));
                }
            }
        }
        if let Some(entry) = category_stats.get_mut(&category) {
            entry[0] += 1;
        }
    }
    if let Some(m) = monitor.take() {
        m.finish();
    }
    let elapsed = start.elapsed();
    println!("=== MATRIX_SUMMARY ===");
    println!("cases={} base_cases={} contrarian_cases={} top_risk_cases={} app_cases={} policies={} command_shell_pairs={} checks={} base_checks={} contrarian_checks={} top_risk_checks={} app_checks={} allow={} deny={} error={}",
        case_paths.len(), base_cases, contrarian_cases, top_risk_cases, app_cases, engines.len(), total_pairs, total_checks, total_checks - contrarian_checks - top_risk_checks - app_checks, contrarian_checks, top_risk_checks, app_checks, total_allow, total_deny, total_error);
    println!("=== CONTRARIAN_DEFENSE_SUMMARY ===");
    println!("defense_allow={} defense_deny={} defense_error={} defense_fn_candidates={} defense_other_allows={} env_cases={} env_cases_static_detected={}",
        defense_stats[0], defense_stats[1], defense_stats[2], defense_fns.len(), defense_allowed.len(), env_cases, env_detected);
    for (d, s) in &dialect_stats {
        println!(
            "DIALECT {d} pairs={} checks={} allow={} deny={} error={}",
            s[0], s[1], s[2], s[3], s[4]
        );
    }
    for (cat, s) in &category_stats {
        println!(
            "CATEGORY {cat} cases={} shells={} checks={}",
            s[0], s[1], s[2]
        );
    }
    println!("=== POLICY_STATS ===");
    for (i, n) in policy_names.iter().enumerate() {
        println!(
            "POLICY {i:03} {n} allow={} deny={} error={}",
            policy_stats[i][0], policy_stats[i][1], policy_stats[i][2]
        );
    }
    println!("=== EXEC_SUMMARY ===");
    println!(
        "exec_pass={} exec_fail={} static_only={} elapsed_ms={}",
        exec_pass,
        exec_fail,
        static_only,
        elapsed.as_millis()
    );
    for e in &exec_failures {
        println!("{e}");
    }
    println!("=== EBPF_SUMMARY ===");
    println!("ebpf_monitor_ready={} ebpf_failures={} monitored_cases={} observed_write_cases={} observed_read_cases={} observed_mut_cases={} observed_net_cases={}",
        monitor_ready, ebpf_failures, monitored_cases, observed_write_cases, observed_read_cases, observed_mut_cases, observed_net_cases);
    println!(
        "fn_write_miss={} fn_read_miss={} fn_fs_mut_miss={} fn_net_miss={} readonly_policy_fn={}",
        fn_write_miss.len(),
        fn_read_miss.len(),
        fn_mut_miss.len(),
        fn_net_miss.len(),
        readonly_fn.len()
    );
    println!("=== FN_WRITE_MISS ===");
    for x in fn_write_miss.iter().take(100) {
        println!("{x}");
    }
    println!("=== FN_READ_MISS ===");
    for x in fn_read_miss.iter().take(100) {
        println!("{x}");
    }
    println!("=== FN_FS_MUT_MISS ===");
    for x in fn_mut_miss.iter().take(100) {
        println!("{x}");
    }
    println!("=== FN_NET_MISS ===");
    for x in fn_net_miss.iter().take(100) {
        println!("{x}");
    }
    println!("=== READONLY_POLICY_FN ===");
    for x in readonly_fn.iter().take(100) {
        println!("{x}");
    }
    println!("=== ENV_KEY_MISSES ===");
    for x in env_misses.iter().take(60) {
        println!("{x}");
    }
    println!("=== CONTRARIAN_DEFENSE_ALLOW ===");
    for x in defense_fns.iter().take(120) {
        println!("{x}");
    }
    for x in defense_allowed.iter().take(60) {
        println!("{x}");
    }
    println!("=== PARSE_OR_CHECK_ERRORS ===");
    for e in &parse_errors {
        println!("{e}");
    }
    let failed = exec_fail != 0
        || total_error != 0
        || !monitor_ready
        || ebpf_failures != 0
        || builtin_failed;
    println!("=== DONE rc={} ===", if failed { 1 } else { 0 });
    if failed {
        std::process::exit(1);
    }
}
