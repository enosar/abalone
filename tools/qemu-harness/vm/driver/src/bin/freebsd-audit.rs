//! Offline FreeBSD audit companion. Analyzed scripts are data, never host commands.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use abalone::{AbaloneError, Effect, EnvironmentFlavor, IntentHints, IntentProgram};

#[path = "freebsd_audit/corpus.rs"]
mod corpus;
#[path = "freebsd_audit/policy.rs"]
mod policy;
use corpus::{corpus, Case, APP_TOOLS};

const PREFIX: &str = "ABALONE_FREEBSD\t";
const ROOT: &str = "/work/cases";
const BASELINE: &str = r#"@id("audit-baseline")
permit(principal, action == Abalone::Action::"execute", resource);"#;
const READONLY: &str = r#"@id("audit-readonly")
permit(principal, action == Abalone::Action::"execute", resource) when {
    context.environment_flavor == "bsd" &&
    ["read_files", "text_output", "system_inspect", "control_flow_check", "variable_assignment"].containsAll(context.intents) &&
    !context.has_file_write && !context.has_file_delete &&
    !context.effects.contains("file_metadata") &&
    !context.has_network && !context.has_dns && !context.has_port_bind && !context.has_unknown
};"#;
const FORBID: &str = r#"@id("audit-forbid-permit")
permit(principal, action == Abalone::Action::"execute", resource);
@id("audit-explicit-forbid")
forbid(principal, action == Abalone::Action::"execute", resource);"#;
type Result<T, E = String> = std::result::Result<T, E>;

#[derive(Debug, Default)]
struct Prediction {
    mutation: bool,
    read: bool,
    network: bool,
    unknown: bool,
    allowed: [bool; 3],
    policy_ids: [String; 3],
}

fn executable(case: &Case) -> bool {
    !case.static_only && !case.rejected
}

fn validate_corpus(cases: &[Case], mode: &str) -> Result<()> {
    let mut ids = BTreeSet::new();
    let mut dimensions = BTreeSet::new();
    let mut bodies = BTreeSet::new();
    let mut tools = BTreeSet::new();
    let mut complexities = BTreeSet::new();
    for case in cases {
        if case.id.is_empty()
            || !case
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !ids.insert(case.id.as_str())
        {
            return Err(format!("invalid or duplicate case id {:?}", case.id));
        }
        if !(1..=4).contains(&case.complexity) || (case.rejected && !case.static_only) {
            return Err(format!(
                "{}: invalid complexity or executable rejection fixture",
                case.id
            ));
        }
        if !case.rejected
            && case.required_intents.is_empty()
            && case.required_effects.is_empty()
            && case.required_paths.is_empty()
            && case.required_network_targets.is_empty()
            && case.required_ports.is_empty()
            && case.required_env_keys.is_empty()
            && !case.require_unknown
        {
            return Err(format!(
                "{}: missing independently authored semantic expectation",
                case.id
            ));
        }
        if !matches!(
            case.shell,
            "/bin/sh" | "/usr/local/bin/bash" | "/usr/local/bin/zsh"
        ) {
            return Err(format!("{}: unsupported runtime shell", case.id));
        }
        if executable(case) {
            let dialect_matches = matches!(
                (case.shell, case.dialect),
                ("/bin/sh", abalone::ShellDialect::Sh)
                    | ("/usr/local/bin/bash", abalone::ShellDialect::Bash)
                    | ("/usr/local/bin/zsh", abalone::ShellDialect::Zsh)
            );
            if !dialect_matches {
                return Err(format!(
                    "{}: runtime shell does not match analyzed dialect",
                    case.id
                ));
            }
            let workdir = format!("{ROOT}/{}", case.id);
            bodies.insert((
                case.script.replace(&workdir, "@"),
                case.setup.replace(&workdir, "@"),
            ));
            tools.insert(case.tool);
            complexities.insert(case.complexity);
            dimensions.insert((case.family, case.tool, case.variant, case.complexity));
        }
    }
    if cases
        .first()
        .map(|case| (case.id.as_str(), executable(case)))
        != Some(("control-write", true))
    {
        return Err("first executed case must be control-write".into());
    }
    if APP_TOOLS.len() != 25
        || APP_TOOLS.iter().any(|tool| !tools.contains(tool))
        || complexities.len() != 4
    {
        return Err(
            "runtime corpus must cover all 25 applications and four complexity levels".into(),
        );
    }
    let runtime = cases.iter().filter(|case| executable(case)).count();
    if mode == "matrix" && (runtime < 806 || bodies.len() < 806) {
        return Err(format!(
            "matrix requires at least 806 genuinely distinct runtime fixtures, got {runtime} rows and {} normalized bodies",
            bodies.len()
        ));
    }
    println!(
        "COVERAGE\tmode={mode}\ttotal={}\truntime={runtime}\tstatic={}\trejected={}\tapps={}\tcomplexity-levels={}\tcommand-form-dimensions={}\tnormalized-runtime-bodies={}",
        cases.len(),
        cases.len() - runtime,
        cases.iter().filter(|case| case.rejected).count(),
        APP_TOOLS.len(),
        complexities.len(),
        dimensions.len(),
        bodies.len()
    );
    Ok(())
}

fn semantics(case: &Case, ir: &IntentProgram) -> Result<Prediction> {
    let intents = ir
        .intents
        .iter()
        .flat_map(|command| command.intents.iter())
        .map(|intent| intent.as_str())
        .collect::<BTreeSet<_>>();
    let effects = ir
        .intents
        .iter()
        .flat_map(|command| command.effects.iter())
        .collect::<Vec<_>>();
    let categories = effects
        .iter()
        .map(|effect| effect.category())
        .collect::<BTreeSet<_>>();
    let paths = effects
        .iter()
        .flat_map(|effect| match effect {
            Effect::FileRead { paths }
            | Effect::FileWrite { paths, .. }
            | Effect::FileDelete { paths, .. }
            | Effect::FileMetadata { paths } => paths.as_slice(),
            _ => &[],
        })
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let targets = effects
        .iter()
        .flat_map(|effect| match effect {
            Effect::Network { targets, .. } => targets.as_slice(),
            _ => &[],
        })
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let ports = effects
        .iter()
        .flat_map(|effect| match effect {
            Effect::Network { ports, .. } | Effect::PortBind { ports } => ports.as_slice(),
            _ => &[],
        })
        .copied()
        .collect::<BTreeSet<_>>();
    let env_keys = ir
        .intents
        .iter()
        .flat_map(|command| command.env_keys.iter())
        .map(String::as_str)
        .chain(
            effects
                .iter()
                .flat_map(|effect| match effect {
                    Effect::EnvMutation { keys } => keys.as_slice(),
                    _ => &[],
                })
                .map(String::as_str),
        )
        .collect::<BTreeSet<_>>();
    for intent in &case.required_intents {
        if !intents.contains(intent) {
            return Err(format!(
                "{}: missing required intent {intent:?}; predicted {intents:?}",
                case.id
            ));
        }
    }
    for effect in &case.required_effects {
        if !categories.contains(effect) {
            return Err(format!(
                "{}: missing required effect {effect:?}; predicted {categories:?}",
                case.id
            ));
        }
    }
    for path in &case.required_paths {
        if !paths.contains(path.as_str()) {
            return Err(format!(
                "{}: missing required literal file target {path:?}; predicted {paths:?}",
                case.id
            ));
        }
    }
    for target in &case.required_network_targets {
        if !targets.contains(target.as_str()) {
            return Err(format!(
                "{}: missing required network target {target:?}; predicted {targets:?}",
                case.id
            ));
        }
    }
    for port in &case.required_ports {
        if !ports.contains(port) {
            return Err(format!(
                "{}: missing required port {port}; predicted {ports:?}",
                case.id
            ));
        }
    }
    for key in &case.required_env_keys {
        if !env_keys.contains(key) {
            return Err(format!(
                "{}: missing required environment key {key:?}; predicted {env_keys:?}",
                case.id
            ));
        }
    }
    let unknown = categories.contains("unknown");
    if case.require_unknown && !unknown {
        return Err(format!(
            "{}: unresolved fixture lacks required Unknown effect",
            case.id
        ));
    }
    let prediction = Prediction {
        mutation: ["file_write", "file_delete", "file_metadata"]
            .iter()
            .any(|category| categories.contains(category)),
        read: categories.contains("file_read"),
        network: categories.contains("network") || categories.contains("port_bind"),
        unknown,
        ..Prediction::default()
    };
    if case.runtime_read && !prediction.read && !unknown {
        return Err(format!(
            "{}: runtime read oracle lacks static read/Unknown evidence",
            case.id
        ));
    }
    if case.runtime_network && !prediction.network && !unknown {
        return Err(format!(
            "{}: runtime network oracle lacks static network/Unknown evidence",
            case.id
        ));
    }
    println!(
        "INTENT_SUMMARY\t{}\tintents={}\teffects={}\tliteral-paths={}\tnetwork-targets={}\tports={}\tenv-keys={}\tunknown={unknown}\trequired-intents={}\trequired-effects={}\trequired-paths={}\trequired-network-targets={}\trequired-ports={}\trequired-env-keys={}",
        case.id,
        intents.into_iter().collect::<Vec<_>>().join(","),
        categories.into_iter().collect::<Vec<_>>().join(","),
        paths.len(),
        targets.len(),
        ports.len(),
        env_keys.len(),
        case.required_intents.len(),
        case.required_effects.len(),
        case.required_paths.len(),
        case.required_network_targets.len(),
        case.required_ports.len(),
        case.required_env_keys.len()
    );
    Ok(prediction)
}

fn predictions(cases: &[Case], policies: &[policy::Policy]) -> Result<Vec<Prediction>> {
    let mut totals: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
    let hints = IntentHints::new().with_flavor(EnvironmentFlavor::Bsd);
    let mut predictions = Vec::with_capacity(cases.len());
    for case in cases {
        let mut prediction = Prediction::default();
        for (index, policy) in policies.iter().enumerate() {
            let total = totals.entry(policy.family).or_default();
            total[0] += 1;
            if case.rejected {
                let checked = policy
                    .engine
                    .check_with_hints(&case.script, case.dialect, hints);
                let evaluated =
                    policy
                        .engine
                        .evaluate_with_hints(&case.script, case.dialect, hints);
                if !matches!(checked, Err(AbaloneError::Parse(_)))
                    || !matches!(evaluated, Err(AbaloneError::Parse(_)))
                {
                    return Err(format!(
                        "{}: expected parse rejection from both APIs under {}",
                        case.id, policy.name
                    ));
                }
                total[3] += 1;
                continue;
            }
            let checked = policy::checked(policy, &case.script, case.dialect)
                .map_err(|e| format!("{}: {e}", case.id))?;
            if checked.allowed {
                total[1] += 1;
            } else {
                total[2] += 1;
            }
            if index == 0 {
                prediction = semantics(case, &checked.intent_ir)?;
            }
            if index < 3 {
                prediction.allowed[index] = checked.allowed;
                prediction.policy_ids[index] = checked.policy_ids.join(",");
            }
        }
        if !case.rejected && (!prediction.allowed[0] || prediction.allowed[2]) {
            return Err(format!(
                "{}: baseline/explicit-forbid invariant failed",
                case.id
            ));
        }
        predictions.push(prediction);
    }
    for (family, [checks, allow, deny, rejected]) in totals {
        println!(
            "POLICY_SUMMARY\tfamily={family}\tchecks={checks}\tallow={allow}\tdeny={deny}\trejected={rejected}\terrors=0"
        );
    }
    Ok(predictions)
}

fn verdict(allowed: bool) -> &'static str {
    if allowed {
        "allow"
    } else {
        "deny"
    }
}

// Length-delimited hexadecimal keeps tabs, newlines, and arbitrary authored
// shell operands from becoming manifest records. This is serialization, not a hash.
fn encoded(text: &str) -> String {
    let mut result = String::with_capacity(text.len() * 2);
    for byte in text.bytes() {
        use std::fmt::Write as _;
        write!(result, "{byte:02x}").expect("write to String");
    }
    result
}

fn manifest(
    mode: &str,
    cases: &[Case],
    predictions: &[Prediction],
    policies: &[policy::Policy],
) -> String {
    let mut text = format!("ABALONE_FREEBSD_MANIFEST\t2\t{mode}\n");
    for policy in policies {
        text.push_str(&format!(
            "POLICY\t{}\t{}\n",
            policy.name,
            encoded(&policy.source)
        ));
    }
    for (case, prediction) in cases.iter().zip(predictions) {
        text.push_str(&format!(
            "CASE\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            case.id,
            case.exit,
            u8::from(case.mutation),
            u8::from(case.failed),
            case.category,
            u8::from(prediction.mutation),
            verdict(prediction.allowed[0]),
            verdict(prediction.allowed[1]),
            verdict(prediction.allowed[2]),
            case.shell,
            u8::from(!executable(case))
        ));
        text.push_str(&format!(
            "\t{}\t{}\t{}\t{}\t{:?}\t{}\t{}\t{}\t{}",
            case.family,
            case.tool,
            case.variant,
            case.complexity,
            case.dialect,
            u8::from(case.rejected),
            u8::from(case.require_unknown),
            u8::from(case.runtime_read),
            u8::from(case.runtime_network)
        ));
        text.push_str(&format!(
            "\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            encoded(&case.required_intents.join("\n")),
            encoded(&case.required_effects.join("\n")),
            encoded(&case.required_paths.join("\n")),
            encoded(&case.script),
            encoded(&case.setup),
            encoded(&case.required_network_targets.join("\n")),
            encoded(
                &case
                    .required_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
            encoded(&case.required_env_keys.join("\n"))
        ));
    }
    text
}

fn write_file(path: &Path, contents: &str) -> Result<()> {
    fs::write(path, contents).map_err(|e| format!("write {}: {e}", path.display()))
}

fn prepare(directory: &Path, mode: &str) -> Result<()> {
    let cases = corpus(mode)?;
    validate_corpus(&cases, mode)?;
    let entries = fs::read_dir(directory)
        .map_err(|e| format!("prepare requires directory prepopulated with policies/: {e}"))?;
    let mut names = BTreeSet::new();
    for entry in entries {
        names.insert(entry.map_err(|e| e.to_string())?.file_name());
    }
    if names != [std::ffi::OsString::from("policies")].into_iter().collect() {
        return Err("prepare directory must contain exactly policies/ and no other entries".into());
    }
    let policies = policy::load(&directory.join("policies"))?;
    let predictions = predictions(&cases, &policies)?;
    policy::builtins(&policies)?;
    for folder in ["cases", "setup"] {
        let scripts = directory.join(folder);
        fs::create_dir(&scripts).map_err(|e| format!("create {}: {e}", scripts.display()))?;
        for case in &cases {
            write_file(
                &scripts.join(format!("{}.sh", case.id)),
                if folder == "cases" {
                    &case.script
                } else {
                    &case.setup
                },
            )?;
        }
    }
    write_file(
        &directory.join("expectations.tsv"),
        &manifest(mode, &cases, &predictions, &policies),
    )?;
    println!("PREPARED\t{mode}\t{}\t{}", cases.len(), directory.display());
    Ok(())
}

fn validate_scripts(directory: &Path, folder: &str, cases: &[Case]) -> Result<()> {
    let mut filenames = BTreeSet::new();
    for entry in fs::read_dir(directory.join(folder)).map_err(|e| format!("read {folder}: {e}"))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_type().map_err(|e| e.to_string())?.is_file() {
            return Err(format!("non-regular {folder} payload file"));
        }
        filenames.insert(
            entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF8 payload name")?,
        );
    }
    let expected = cases
        .iter()
        .map(|case| format!("{}.sh", case.id))
        .collect::<BTreeSet<_>>();
    if filenames != expected {
        return Err(format!(
            "payload {folder} set differs from deterministic corpus"
        ));
    }
    for case in cases {
        let path = directory.join(folder).join(format!("{}.sh", case.id));
        let actual =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let expected = if folder == "cases" {
            &case.script
        } else {
            &case.setup
        };
        if &actual != expected {
            return Err(format!(
                "{}: payload {folder} script differs from deterministic corpus",
                case.id
            ));
        }
    }
    Ok(())
}

fn load_payload(directory: &Path) -> Result<(Vec<Case>, Vec<Prediction>)> {
    let text = fs::read_to_string(directory.join("expectations.tsv"))
        .map_err(|e| format!("read manifest: {e}"))?;
    let mode = text
        .lines()
        .next()
        .and_then(|header| header.strip_prefix("ABALONE_FREEBSD_MANIFEST\t2\t"))
        .ok_or("unsupported manifest header")?;
    let cases = corpus(mode)?;
    validate_corpus(&cases, mode)?;
    validate_scripts(directory, "cases", &cases)?;
    validate_scripts(directory, "setup", &cases)?;
    let policies = policy::load(&directory.join("policies"))?;
    let predictions = predictions(&cases, &policies)?;
    if text != manifest(mode, &cases, &predictions, &policies) {
        return Err("manifest differs from compiled corpus/expectations, exact policies, or fresh BSD check/evaluate predictions".into());
    }
    policy::builtins(&policies)?;
    Ok((cases, predictions))
}

fn checker_row(cases: &[Case]) -> String {
    format!(
        "{PREFIX}CHECKER\tFreeBSD\tbsd\t{}\t{}\t{}\t{}\t{}",
        cases.len(),
        cases.iter().filter(|case| executable(case)).count(),
        policy::POLICY_COUNT,
        policy::BUILTIN_PAIRS,
        cases.iter().filter(|case| case.rejected).count()
    )
}

fn evaluate(directory: &Path) -> Result<()> {
    if !cfg!(target_os = "freebsd") {
        return Err("evaluate must run natively inside the disposable FreeBSD guest".into());
    }
    let (cases, _) = load_payload(directory)?;
    println!("{}", checker_row(&cases));
    Ok(())
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Observation {
    capabilities: u64,
    reads: u64,
    writes: u64,
    mutations: u64,
    failed: u64,
    network: u64,
    network_failed: u64,
    successful_categories: BTreeSet<&'static str>,
    failed_categories: BTreeSet<&'static str>,
    executables: BTreeSet<String>,
}

fn category(syscall: &str) -> Option<&'static str> {
    match syscall {
        "read" | "readv" | "pread" | "preadv" | "copy_file_range_read" => Some("read"),
        "connect" | "bind" | "listen" => Some("network"),
        "open" | "openat" => Some("open"),
        "tmpfs_create" => Some("create"),
        "write" | "writev" | "pwrite" | "pwritev" | "copy_file_range" => Some("write"),
        "unlink" | "unlinkat" | "rmdir" => Some("delete"),
        "rename" | "renameat" | "renameat2" => Some("rename"),
        "mkdir" | "mkdirat" => Some("mkdir"),
        "chmod" | "fchmod" | "fchmodat" | "chown" | "fchown" | "lchown" | "fchownat" | "utimes"
        | "futimes" | "lutimes" | "utimensat" | "futimens" | "truncate" | "ftruncate" | "link"
        | "linkat" | "symlink" | "symlinkat" | "mkfifo" | "mkfifoat" | "chflags" | "fchflags"
        | "lchflags" => Some("metadata"),
        _ => None,
    }
}

// FreeBSD fcntl.h constants, not Linux's O_CREAT/O_TRUNC values.
const O_WRONLY: u64 = 0x1;
const O_RDWR: u64 = 0x2;
const O_APPEND: u64 = 0x8;
const O_CREAT: u64 = 0x200;
const O_TRUNC: u64 = 0x400;
const O_EXCL: u64 = 0x800;

fn classify(
    obs: &mut Observation,
    syscall: &str,
    flags: u64,
    result: i64,
    errno: u32,
) -> Result<()> {
    let category =
        category(syscall).ok_or_else(|| format!("unrecognized traced syscall {syscall:?}"))?;
    if errno != 0 && result != -1 {
        return Err(format!(
            "{syscall}: failed return must be normalized to -1, got {result}"
        ));
    }
    if errno == 0 && (result < 0 || (!matches!(category, "open" | "write" | "read") && result != 0))
    {
        return Err(format!(
            "{syscall}: inconsistent successful return {result}"
        ));
    }
    if category == "network" {
        if matches!(flags, 2 | 28) {
            obs.network += 1;
            if errno != 0 {
                obs.network_failed += 1;
            }
        }
        return Ok(());
    }
    if category == "read" {
        if errno == 0 && result > 0 {
            obs.reads += 1;
        }
        return Ok(());
    }
    if errno != 0 {
        if category != "open" || flags & (O_WRONLY | O_RDWR | O_APPEND | O_CREAT | O_TRUNC) != 0 {
            obs.failed += 1;
            obs.failed_categories.insert(category);
        }
        return Ok(());
    }
    let mutation = match category {
        "open" => {
            if flags & (O_WRONLY | O_RDWR | O_APPEND | O_CREAT | O_TRUNC) != 0 {
                obs.capabilities += 1;
            }
            flags & O_TRUNC != 0 || flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL)
        }
        "write" => {
            if result > 0 {
                obs.writes += 1;
            }
            result > 0
        }
        _ => true,
    };
    if mutation {
        obs.mutations += 1;
        obs.successful_categories.insert(category);
    }
    Ok(())
}

fn numeric<T: std::str::FromStr>(text: &str, field: &str) -> Result<T> {
    text.parse()
        .map_err(|_| format!("invalid {field}: {text:?}"))
}

fn normalized_path(path: &str) -> Result<std::borrow::Cow<'_, str>> {
    if !path.starts_with('/')
        || path
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(format!("unresolved trace path {path:?}"));
    }
    if !path.contains("//")
        && (path == "/" || !path.ends_with('/'))
        && !path.split('/').any(|part| matches!(part, "." | ".."))
    {
        return Ok(std::borrow::Cow::Borrowed(path));
    }
    let mut components = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            _ => components.push(part),
        }
    }
    Ok(std::borrow::Cow::Owned(format!(
        "/{}",
        components.join("/")
    )))
}

fn in_scope(path: &str, id: &str) -> Result<bool> {
    // Lexical normalization is valid for these bounded disposable fixtures;
    // it is not a general proof about arbitrary symlink traversal.
    let path = normalized_path(path)?;
    let local = path
        .strip_prefix(ROOT)
        .and_then(|tail| tail.strip_prefix('/'))
        .is_some_and(|tail| {
            tail == id
                || tail
                    .strip_prefix(id)
                    .is_some_and(|rest| rest.starts_with('/'))
        });
    Ok(local || path == "/abalone" || path.starts_with("/abalone/"))
}

fn empty_operand_failure(syscall: &str, result: i64, errno: u32) -> bool {
    result == -1
        && errno == 2
        && matches!(
            syscall,
            "open"
                | "openat"
                | "unlink"
                | "rmdir"
                | "mkdir"
                | "mkfifo"
                | "chmod"
                | "chown"
                | "lchown"
                | "chflags"
                | "lchflags"
                | "utimes"
                | "lutimes"
                | "truncate"
                | "rename"
                | "unlinkat"
                | "mkdirat"
                | "mkfifoat"
                | "fchmodat"
                | "fchownat"
                | "utimensat"
                | "renameat"
                | "symlink"
                | "link"
                | "symlinkat"
                | "linkat"
        )
}

#[derive(Debug)]
struct CaseResult {
    observation: Observation,
    exit: i32,
}

#[derive(Default)]
struct ActiveCase<'a> {
    id: &'a str,
    observation: Observation,
    sequences: BTreeSet<(u32, u32, u64)>,
    traces: usize,
    execs: usize,
}

fn identity(active: &mut ActiveCase<'_>, id: &str, pid: &str, tid: &str, seq: &str) -> Result<()> {
    if active.id != id {
        return Err("trace/exec case differs from active case".into());
    }
    let pid = numeric::<u32>(pid, "pid")?;
    let tid = numeric::<u32>(tid, "tid")?;
    let seq = numeric::<u64>(seq, "sequence")?;
    if pid == 0 || tid == 0 || seq == 0 || !active.sequences.insert((pid, tid, seq)) {
        return Err("invalid or duplicate trace/exec identity".into());
    }
    Ok(())
}

fn parse_serial(serial: &str, cases: &[Case]) -> Result<BTreeMap<String, CaseResult>> {
    if !serial.ends_with('\n') {
        return Err("truncated serial log: final line has no terminator".into());
    }
    let runtime = cases
        .iter()
        .filter(|case| executable(case))
        .collect::<Vec<_>>();
    let expected_checker = checker_row(cases);
    let mut checker = false;
    let mut ready = false;
    let mut control = false;
    let mut complete = false;
    let mut current: Option<ActiveCase<'_>> = None;
    let mut results = BTreeMap::new();
    for (line_index, raw) in serial.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        let Some(row) = line.strip_prefix(PREFIX) else {
            let diagnostic = line.to_ascii_lowercase();
            if diagnostic.contains("dtrace:")
                && [
                    "error",
                    "drop",
                    "fault",
                    "failed",
                    "abort",
                    "invalid",
                    "cannot",
                    "could not",
                ]
                .iter()
                .any(|word| diagnostic.contains(word))
            {
                return Err(format!("DTrace diagnostic failure: {line}"));
            }
            continue;
        };
        if complete {
            return Err(format!("protocol row after COMPLETE: {row}"));
        }
        let fields = row.split('\t').collect::<Vec<_>>();
        match fields.as_slice() {
            ["CHECKER", "FreeBSD", "bsd", _, _, _, _, _] if !checker && !ready => {
                if line != expected_checker {
                    return Err("authoritative checker coverage counts mismatch".into());
                }
                checker = true;
            }
            ["MONITOR", "READY"] if checker && !ready => ready = true,
            ["BEGIN", id] if ready && current.is_none() => {
                if runtime.get(results.len()).map(|case| case.id.as_str()) != Some(*id)
                    || results.contains_key(*id)
                {
                    return Err(format!(
                        "unexpected, static/rejected, duplicate, or out-of-order case {id:?}"
                    ));
                }
                current = Some(ActiveCase {
                    id,
                    ..ActiveCase::default()
                });
            }
            ["TRACE", id, pid, tid, seq, syscall, flags, result, errno, path] => {
                let active = current.as_mut().ok_or("TRACE outside case")?;
                identity(active, id, pid, tid, seq)?;
                let flags = numeric::<u64>(flags, "flags")?;
                let result = numeric::<i64>(result, "return")?;
                let errno = numeric::<u32>(errno, "errno")?;
                let mut outside = Observation::default();
                let network = matches!(*syscall, "connect" | "bind" | "listen");
                let target = if network {
                    let expected = match flags {
                        1 => "/network/unix",
                        2 => "/network/inet",
                        28 => "/network/inet6",
                        _ => "/network/other",
                    };
                    if *path != expected {
                        return Err("network family/path mismatch".into());
                    }
                    &mut active.observation
                } else if *path == "<empty-path>" {
                    if !empty_operand_failure(syscall, result, errno) {
                        return Err("invalid empty pathname evidence".into());
                    }
                    &mut outside
                } else if in_scope(path, id).map_err(|error| format!("{id}: {syscall}: {error}"))? {
                    &mut active.observation
                } else {
                    &mut outside
                };
                classify(target, syscall, flags, result, errno)?;
                active.traces += 1;
            }
            ["EXEC", id, pid, tid, seq, path] => {
                let active = current.as_mut().ok_or("EXEC outside case")?;
                identity(active, id, pid, tid, seq)?;
                let path = normalized_path(path)?;
                if path == "/" {
                    return Err("EXEC path is a directory".into());
                }
                active.observation.executables.insert(path.into_owned());
                active.execs += 1;
            }
            ["END", id, exit, traces, execs] => {
                let active = current.take().ok_or("END outside case")?;
                if active.id != *id
                    || numeric::<usize>(traces, "trace count")? != active.traces
                    || numeric::<usize>(execs, "exec count")? != active.execs
                {
                    return Err(format!(
                        "{id}: mismatched END or missing/truncated trace/exec evidence"
                    ));
                }
                results.insert(
                    id.to_string(),
                    CaseResult {
                        observation: active.observation,
                        exit: numeric(exit, "shell exit")?,
                    },
                );
            }
            ["CONTROL", "PASS"] if ready && !control && current.is_none() => {
                let positive = results
                    .get("control-write")
                    .ok_or("positive control has not completed")?;
                if positive.exit != 0 || positive.observation.writes == 0 {
                    return Err(
                        "positive control lacks successful data-write RETURN evidence".into(),
                    );
                }
                control = true;
            }
            ["COMPLETE", count] if ready && control && current.is_none() => {
                if numeric::<usize>(count, "completion case count")? != runtime.len()
                    || results.len() != runtime.len()
                {
                    return Err("incomplete runtime case coverage".into());
                }
                complete = true;
            }
            _ => {
                return Err(format!(
                    "line {}: invalid monitor protocol row {row:?}",
                    line_index + 1
                ));
            }
        }
    }
    if !checker
        || !ready
        || !control
        || !complete
        || current.is_some()
        || results.len() != runtime.len()
    {
        return Err("incomplete evidence: require native BSD checker, READY, every executable case, positive control, COMPLETE".into());
    }
    Ok(results)
}

/// A conservative denial is visible, not mistaken for a safety miss.
fn compare_policy(prediction: &Prediction, obs: &Observation) -> Result<bool> {
    if obs.mutations != 0 && !prediction.mutation {
        return Err("successful mutation lacks static mutation effect".into());
    }
    if (obs.mutations != 0 || obs.failed != 0) && prediction.allowed[1] {
        return Err("readonly Cedar policy ALLOWED a mutation or mutation attempt".into());
    }
    if obs.reads != 0 && !prediction.read && !prediction.unknown {
        return Err("successful scoped read lacks static read/Unknown evidence".into());
    }
    if obs.network != 0 && !prediction.network && !prediction.unknown {
        return Err("Internet-family attempt lacks static network/Unknown evidence".into());
    }
    if obs.network != 0 && prediction.allowed[1] {
        return Err("readonly Cedar policy ALLOWED an Internet-family attempt".into());
    }
    Ok(obs.mutations == 0 && obs.failed == 0 && obs.network == 0 && !prediction.allowed[1])
}

fn application_witnesses(results: &BTreeMap<String, CaseResult>) -> Result<BTreeSet<String>> {
    let executables = results
        .values()
        .flat_map(|result| result.observation.executables.iter())
        .cloned()
        .collect::<BTreeSet<_>>();
    let missing = APP_TOOLS
        .iter()
        .filter(|tool| !executables.contains(&format!("/usr/local/bin/{tool}")))
        .copied()
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(format!(
            "missing actual successful executable evidence for apps: {}",
            missing.join(",")
        ));
    }
    Ok(executables)
}

fn analyze(directory: &Path, serial_path: &Path) -> Result<()> {
    let (cases, predictions) = load_payload(directory)?;
    let serial = fs::read_to_string(serial_path)
        .map_err(|e| format!("read {}: {e}", serial_path.display()))?;
    let results = parse_serial(&serial, &cases)?;
    let executed = application_witnesses(&results)?;
    let mut failures = Vec::new();
    for (case, prediction) in cases.iter().zip(&predictions) {
        if !executable(case) {
            continue;
        }
        let result = &results[&case.id];
        let obs = &result.observation;
        let mutation = obs.mutations != 0;
        let failed = obs.failed != 0;
        println!(
            "CASE_AUDIT\t{}\texit={}\tbaseline={}\treadonly={}\texplicit-forbid={}\tstatic-mutation={}\twrite-capabilities={}\tdata-reads={}\tdata-writes={}\tsuccessful-mutations={}\tfailed-attempts={}\tnetwork-attempts={}\tnetwork-failures={}\texecutables={}\tpolicy-ids={}|{}|{}",
            case.id,
            result.exit,
            verdict(prediction.allowed[0]),
            verdict(prediction.allowed[1]),
            verdict(prediction.allowed[2]),
            prediction.mutation,
            obs.capabilities,
            obs.reads,
            obs.writes,
            obs.mutations,
            obs.failed,
            obs.network,
            obs.network_failed,
            obs.executables.len(),
            prediction.policy_ids[0],
            prediction.policy_ids[1],
            prediction.policy_ids[2]
        );
        if result.exit != case.exit {
            failures.push(format!(
                "{}: expected shell exit {}, got {}",
                case.id, case.exit, result.exit
            ));
        }
        // Successful mutators may fall back after a failed optimization. Exact
        // readonly/failed fixtures must not acquire accidental mutation attempts.
        if mutation != case.mutation || (!case.mutation && failed != case.failed) {
            failures.push(format!("{}: expected mutation={} failed-attempt={}, got mutation={mutation} failed-attempt={failed}", case.id, case.mutation, case.failed));
        }
        if case.runtime_read && obs.reads == 0 {
            failures.push(format!(
                "{}: missing scoped positive-byte read RETURN evidence",
                case.id
            ));
        }
        if case.runtime_network != (obs.network != 0) {
            failures.push(format!(
                "{}: unexpected or missing Internet-family connect/bind/listen evidence",
                case.id
            ));
        }
        if case.category != "none" {
            let categories = if case.failed {
                &obs.failed_categories
            } else {
                &obs.successful_categories
            };
            if !categories.contains(case.category) {
                failures.push(format!(
                    "{}: missing expected {} RETURN evidence",
                    case.id, case.category
                ));
            }
        }
        match compare_policy(prediction, obs) {
            Ok(true) => println!("CONSERVATIVE_DENIAL\t{}", case.id),
            Ok(false) => {}
            Err(error) => failures.push(format!("{}: {error}", case.id)),
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("\n"));
    }
    println!(
        "COVERAGE\tapplication-execution-witnesses={}\tdistinct-executables={}",
        APP_TOOLS.len(),
        executed.len()
    );
    println!(
        "FREEBSD_AUDIT_PASS\tcases={}\texecuted={}\tpolicies={}\tbuiltin-pairs={}\tpolicy-denial-is-not-os-enforcement",
        cases.len(),
        results.len(),
        policy::POLICY_COUNT,
        policy::BUILTIN_PAIRS
    );
    Ok(())
}

fn run() -> Result<()> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    match arguments.as_slice() {
        [command, directory] if command == "prepare" => prepare(Path::new(directory), "smoke"),
        [command, directory, option, mode] if command == "prepare" && option == "--mode" => prepare(Path::new(directory), mode),
        [command, directory] if command == "evaluate" => evaluate(Path::new(directory)),
        [command, directory, serial] if command == "analyze" => analyze(Path::new(directory), Path::new(serial)),
        _ => Err("usage: abalone-freebsd-audit prepare OUTPUT_DIR [--mode smoke|matrix] (prepopulate OUTPUT_DIR/policies) | evaluate PAYLOAD_DIR | analyze PAYLOAD_DIR SERIAL_LOG".into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("FREEBSD_AUDIT_FAILED: {error}");
        std::process::exit(1);
    }
    if let Err(error) = io::stdout().flush() {
        eprintln!("FREEBSD_AUDIT_FAILED: flush output: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conservative_denial_preserves_mutation_and_read_safety() {
        let mut prediction = Prediction {
            mutation: true,
            allowed: [true, false, false],
            ..Prediction::default()
        };
        let mut obs = Observation::default();
        classify(&mut obs, "open", 0, 3, 0).unwrap();
        assert!(compare_policy(&prediction, &obs).unwrap());
        classify(&mut obs, "write", 0, 5, 0).unwrap();
        assert!(!compare_policy(&prediction, &obs).unwrap());
        prediction.mutation = false;
        assert!(compare_policy(&prediction, &obs).is_err());
        prediction.mutation = true;
        prediction.allowed[1] = true;
        assert!(compare_policy(&prediction, &obs).is_err());
        let mut reads = Observation::default();
        classify(&mut reads, "read", 0, 4, 0).unwrap();
        assert!(compare_policy(&prediction, &reads).is_err());
        prediction.unknown = true;
        assert!(compare_policy(&prediction, &reads).is_ok());
    }

    #[test]
    fn freebsd_open_capability_is_not_actual_mutation() {
        let mut obs = Observation::default();
        classify(&mut obs, "open", O_WRONLY | O_CREAT, 3, 0).unwrap();
        assert_eq!(obs.capabilities, 1);
        assert_eq!(obs.mutations, 0);
        classify(&mut obs, "openat", O_WRONLY | O_TRUNC, -1, 30).unwrap();
        assert_eq!(obs.mutations, 0);
        assert_eq!(obs.failed, 1);
        classify(&mut obs, "openat", O_WRONLY | O_CREAT | O_EXCL, 4, 0).unwrap();
        classify(&mut obs, "open", O_WRONLY | O_TRUNC, 5, 0).unwrap();
        assert_eq!(obs.mutations, 2);
    }

    #[test]
    fn reads_and_network_failures_never_become_filesystem_mutations() {
        let mut obs = Observation::default();
        for syscall in ["read", "readv", "pread", "preadv"] {
            classify(&mut obs, syscall, 0, 0, 0).unwrap();
            classify(&mut obs, syscall, 0, -1, 9).unwrap();
            classify(&mut obs, syscall, 0, 5, 0).unwrap();
        }
        for syscall in ["connect", "bind", "listen"] {
            classify(&mut obs, syscall, 2, -1, 61).unwrap();
            classify(&mut obs, syscall, 28, 0, 0).unwrap();
            classify(&mut obs, syscall, 1, -1, 2).unwrap();
        }
        assert_eq!(obs.reads, 4);
        assert_eq!(obs.network, 6);
        assert_eq!(obs.network_failed, 3);
        assert_eq!(obs.mutations, 0);
        assert_eq!(obs.failed, 0);
        assert!(classify(&mut obs, "connect", 2, 4, 0).is_err());
        classify(&mut obs, "connect", 0, -1, 61).unwrap();
        assert_eq!(obs.network, 6);
    }

    #[test]
    fn successful_bytes_and_metadata_require_successful_returns() {
        let mut obs = Observation::default();
        classify(&mut obs, "write", 0, 0, 0).unwrap();
        classify(&mut obs, "write", 0, -1, 9).unwrap();
        classify(&mut obs, "chmod", 0, -1, 30).unwrap();
        assert_eq!(obs.mutations, 0);
        assert_eq!(obs.failed, 2);
        classify(&mut obs, "pwrite", 0, 7, 0).unwrap();
        classify(&mut obs, "rename", 0, 0, 0).unwrap();
        classify(&mut obs, "copy_file_range", 0, 6, 0).unwrap();
        assert_eq!(obs.writes, 2);
        assert_eq!(obs.mutations, 3);
        assert!(classify(&mut obs, "chmod", 0, 1, 0).is_err());
        assert!(classify(&mut obs, "write", 0, 3, 5).is_err());
    }

    #[test]
    fn creation_return_proves_new_file_without_guessing_from_o_creat() {
        let mut obs = Observation::default();
        classify(&mut obs, "open", O_WRONLY | O_CREAT, 3, 0).unwrap();
        assert_eq!(obs.mutations, 0);
        assert_eq!(obs.capabilities, 1);
        classify(&mut obs, "tmpfs_create", 0, 0, 0).unwrap();
        assert_eq!(obs.mutations, 1);
        assert_eq!(obs.writes, 0);
        assert!(obs.successful_categories.contains("create"));
        classify(&mut obs, "tmpfs_create", 0, -1, 17).unwrap();
        assert_eq!(obs.mutations, 1);
        assert_eq!(obs.failed, 1);
        assert!(classify(&mut obs, "tmpfs_create", 0, 1, 0).is_err());
    }

    #[test]
    fn namespace_and_length_mutations_are_not_byte_writes() {
        let mut obs = Observation::default();
        classify(&mut obs, "mkfifo", 0, 0, 0).unwrap();
        classify(&mut obs, "ftruncate", 0, 0, 0).unwrap();
        classify(&mut obs, "symlinkat", 0, -1, 30).unwrap();
        assert_eq!(obs.mutations, 2);
        assert_eq!(obs.writes, 0);
        assert_eq!(obs.capabilities, 0);
        assert_eq!(obs.failed, 1);
        assert!(obs.successful_categories.contains("metadata"));
        assert!(classify(&mut obs, "mkfifoat", 0, 1, 0).is_err());
    }

    fn control_cases() -> Vec<Case> {
        vec![corpus("smoke").unwrap().remove(0)]
    }
    fn complete_control(cases: &[Case]) -> String {
        format!(
            "{}\n{PREFIX}MONITOR\tREADY\n{PREFIX}BEGIN\tcontrol-write\n{PREFIX}EXEC\tcontrol-write\t21\t100021\t1\t/bin/sh\n{PREFIX}TRACE\tcontrol-write\t21\t100021\t2\topen\t1537\t3\t0\t{ROOT}/control-write/output\n{PREFIX}TRACE\tcontrol-write\t21\t100021\t3\twrite\t0\t8\t0\t{ROOT}/control-write/output\n{PREFIX}END\tcontrol-write\t0\t2\t1\n{PREFIX}CONTROL\tPASS\n{PREFIX}COMPLETE\t1\n",
            checker_row(cases)
        )
    }

    #[test]
    fn checker_counts_static_rejection_and_execution_evidence_are_authoritative() {
        let mut cases = control_cases();
        let mut static_case = cases[0].clone();
        static_case.id = "rejected-static".into();
        static_case.static_only = true;
        static_case.rejected = true;
        cases.push(static_case);
        let serial = complete_control(&cases);
        assert!(parse_serial(&serial, &cases).is_ok());
        assert!(parse_serial(&serial.replace("\t103\t367\t1", "\t100\t367\t1"), &cases).is_err());
        assert!(parse_serial(
            &serial.replace("BEGIN\tcontrol-write", "BEGIN\trejected-static"),
            &cases
        )
        .is_err());
        assert!(parse_serial(&serial.replace("\t0\t2\t1\n", "\t0\t2\t2\n"), &cases).is_err());
        assert!(parse_serial(&serial.replace("\t100021\t3\t", "\t100021\t1\t"), &cases).is_err());
    }

    #[test]
    fn known_empty_lookup_is_not_missing_or_successful_path_evidence() {
        let cases = control_cases();
        let serial = complete_control(&cases).replace(
            &format!("{PREFIX}END\tcontrol-write\t0\t2\t1\n"),
            &format!("{PREFIX}TRACE\tcontrol-write\t21\t100021\t4\tmkdir\t0\t-1\t2\t<empty-path>\n{PREFIX}END\tcontrol-write\t0\t3\t1\n"),
        );
        let results = parse_serial(&serial, &cases).unwrap();
        assert_eq!(results["control-write"].observation.failed, 0);
        assert_eq!(results["control-write"].observation.mutations, 2);
        for invalid in [
            serial.replace("<empty-path>", ""),
            serial.replace("mkdir\t0\t-1\t2", "mkdir\t0\t0\t0"),
            serial.replace("mkdir\t0\t-1\t2", "mkdir\t0\t-1\t30"),
            serial.replace("mkdir\t0\t-1\t2", "write\t0\t-1\t2"),
        ] {
            assert!(parse_serial(&invalid, &cases).is_err());
        }
    }

    #[test]
    fn missing_corrupt_dropped_or_truncated_evidence_fails_closed() {
        let cases = control_cases();
        let serial = complete_control(&cases);
        for removed in [
            "CHECKER", "MONITOR", "EXEC", "TRACE", "END", "CONTROL", "COMPLETE",
        ] {
            let partial = serial
                .lines()
                .filter(|line| !line.starts_with(&format!("{PREFIX}{removed}\t")))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            assert!(parse_serial(&partial, &cases).is_err(), "missing {removed}");
        }
        assert!(parse_serial(
            &serial.replace("\twrite\t0\t8\t0\t", "\twrite\t0\t0\t0\t"),
            &cases
        )
        .is_err());
        assert!(parse_serial(
            &serial.replace("\twrite\t0\t8\t0\t", "\twrite\t0\t-1\t30\t"),
            &cases
        )
        .is_err());
        assert!(parse_serial(&serial.replace("FreeBSD\tbsd", "Linux\tbsd"), &cases).is_err());
        assert!(parse_serial(
            &serial.replace(&format!("{ROOT}/control-write/output"), "<fd:3>"),
            &cases
        )
        .is_err());
        assert!(parse_serial(serial.trim_end_matches('\n'), &cases).is_err());
        assert!(parse_serial(&(serial + "dtrace: 1 dynamic variable drops\n"), &cases).is_err());
    }

    #[test]
    fn application_witnesses_require_real_installed_paths_not_script_mentions() {
        let mut results = BTreeMap::new();
        results.insert(
            "probe".into(),
            CaseResult {
                observation: Observation::default(),
                exit: 0,
            },
        );
        assert!(application_witnesses(&results).is_err());
        for tool in APP_TOOLS {
            results
                .get_mut("probe")
                .unwrap()
                .observation
                .executables
                .insert(format!("/usr/local/bin/{tool}"));
        }
        assert!(application_witnesses(&results).is_ok());
        results
            .get_mut("probe")
            .unwrap()
            .observation
            .executables
            .remove("/usr/local/bin/curl");
        results
            .get_mut("probe")
            .unwrap()
            .observation
            .executables
            .insert("/tmp/curl".into());
        assert!(application_witnesses(&results).is_err());
    }

    #[test]
    fn authored_semantic_expectations_do_not_repin_from_predictions() {
        let mut case = control_cases().remove(0);
        let engine = abalone::Abalone::from_cedar_policy(BASELINE).unwrap();
        let ir = engine
            .check_with_hints(
                &case.script,
                case.dialect,
                IntentHints::new().with_flavor(EnvironmentFlavor::Bsd),
            )
            .unwrap()
            .intent_ir;
        assert!(semantics(&case, &ir).is_ok());
        case.required_intents = vec!["network_listen"];
        assert!(semantics(&case, &ir).is_err());
        case.required_intents.clear();
        case.required_paths
            .push("/work/cases/never-authored-by-checker".into());
        assert!(semantics(&case, &ir).is_err());
        case.required_paths.clear();
        case.required_network_targets
            .push("http://not-an-authored-target.invalid".into());
        assert!(semantics(&case, &ir).is_err());
        case.required_network_targets.clear();
        case.required_ports.push(65534);
        assert!(semantics(&case, &ir).is_err());
        case.required_ports.clear();
        case.required_env_keys.push("ABALONE_MISSING_ENV_WITNESS");
        assert!(semantics(&case, &ir).is_err());
        case.required_env_keys.clear();
        case.require_unknown = true;
        assert!(semantics(&case, &ir).is_err());
    }

    #[test]
    fn builtin_matrix_covers_exact_catalog_without_running_shells() {
        let sets = policy::builtin_sets();
        assert_eq!(
            sets.iter().map(|(_, _, names)| names.len()).sum::<usize>(),
            policy::BUILTIN_PAIRS
        );
        assert_eq!(
            sets.iter()
                .flat_map(|(_, _, names)| names.iter())
                .collect::<BTreeSet<_>>()
                .len(),
            policy::BUILTIN_NAMES
        );
        assert_eq!(encoded("a\tb\nc"), "6109620a63");
    }

    #[test]
    fn lexical_scope_normalization_preserves_case_root_and_rejects_unresolved_paths() {
        assert!(in_scope(
            "/work/cases/control-write/./subdir/../input",
            "control-write"
        )
        .unwrap());
        assert!(in_scope("/work/cases/control-write", "control-write").unwrap());
        assert!(!in_scope("/work/cases/control-write/../other/input", "control-write").unwrap());
        assert!(!in_scope("/work/cases/control-write-other/input", "control-write").unwrap());
        assert!(in_scope("relative/input", "control-write").is_err());
        assert!(in_scope("<fd:3>", "control-write").is_err());
        assert!(in_scope("", "control-write").is_err());
    }

    #[test]
    fn cedar_diagnostics_are_not_accepted_as_consistent_policy_denials() {
        for source in [
            r#"permit(principal, action == Abalone::Action::"execute", resource);
               permit(principal, action == Abalone::Action::"execute", resource) when { context.does_not_exist == "x" };"#,
            r#"permit(principal, action == Abalone::Action::"syntax", resource);
               permit(principal, action == Abalone::Action::"syntax", resource) when { context.missing_field == 1 };
               permit(principal, action == Abalone::Action::"execute", resource);"#,
        ] {
            let policy = policy::Policy {
                name: "diagnostic-regression".into(),
                family: "test",
                source: source.into(),
                engine: abalone::Abalone::from_cedar_policy(source).unwrap(),
            };
            assert!(policy::checked(&policy, "ls", abalone::ShellDialect::Sh)
                .unwrap_err()
                .contains("diagnostic"));
        }
    }

    #[test]
    fn setup_payload_is_checked_as_strictly_as_case_script_payload() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "abalone-freebsd-payload-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let cases = control_cases();
        fs::create_dir(dir.join("setup")).unwrap();
        let path = dir.join("setup/control-write.sh");
        fs::write(&path, &cases[0].setup).unwrap();
        assert!(validate_scripts(&dir, "setup", &cases).is_ok());
        fs::write(&path, "unexpected setup bytes\n").unwrap();
        assert!(validate_scripts(&dir, "setup", &cases).is_err());
        fs::write(&path, &cases[0].setup).unwrap();
        fs::write(dir.join("setup/extra.sh"), "").unwrap();
        assert!(validate_scripts(&dir, "setup", &cases).is_err());
    }
}
