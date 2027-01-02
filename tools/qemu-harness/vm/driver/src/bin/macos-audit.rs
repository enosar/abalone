//! Native macOS functional harness. Linux commands analyze fixture strings only.
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use abalone::{Abalone, AbaloneError, Effect, EnvironmentFlavor, IntentHints, ShellDialect};
use serde::Serialize;

#[path = "macos_audit/corpus.rs"]
mod corpus;
#[path = "macos_audit/model.rs"]
mod model;
#[path = "macos_audit/native.rs"]
mod native;
use model::*;

const VIRTUAL_PROBE: &str = "/abalone-macos/bootstrap/apfs-probe";
const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;
const POLICIES: [&str; 3] = [
    r#"permit(principal, action == Abalone::Action::"execute", resource);"#,
    r#"permit(principal, action == Abalone::Action::"execute", resource) when {
        context.environment_flavor == "bsd" &&
        ["read_files", "text_output", "system_inspect", "control_flow_check", "variable_assignment"].containsAll(context.intents) &&
        !context.has_file_write && !context.has_file_delete &&
        !context.effects.contains("file_metadata") && !context.has_network &&
        !context.has_dns && !context.has_port_bind && !context.has_unknown
    };"#,
    r#"permit(principal, action == Abalone::Action::"execute", resource);
       forbid(principal, action == Abalone::Action::"execute", resource);"#,
];

fn relative(path: &str) -> bool {
    !path.is_empty()
        && Path::new(path)
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
}

fn validate_corpus(cases: &[Case]) -> Result<()> {
    if cases.is_empty() || cases.len() > 256 {
        return Err("fixture inventory must contain 1..=256 selected cases".into());
    }
    let tools = corpus::tools();
    let mut ids = BTreeSet::new();
    let mut bodies = BTreeSet::new();
    for case in cases {
        if case.id.is_empty()
            || !case
                .id
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            || !ids.insert(&case.id)
        {
            return Err(format!(
                "invalid or duplicate fixture identity {:?}",
                case.id
            ));
        }
        if case.script.is_empty()
            || case.script.len() > 16_384
            || case.setup.len() > 65_536
            || case.script.contains('\0')
            || case.setup.contains('\0')
            || !(1..=180).contains(&case.timeout_seconds)
        {
            return Err(format!("{}: script or time budget is invalid", case.id));
        }
        if !matches!(
            (case.shell.as_str(), case.dialect),
            ("/bin/sh", ShellDialect::Sh)
                | ("/bin/bash", ShellDialect::Bash)
                | ("/bin/zsh", ShellDialect::Zsh)
        ) {
            return Err(format!(
                "{}: native shell and analyzed dialect disagree",
                case.id
            ));
        }
        if case.tool != "apfs-probe"
            && !tools.iter().any(|tool| {
                tool.name == case.tool
                    && (tool.profile == Profile::Clt || case.profile == Profile::Xcode)
            })
        {
            return Err(format!("{}: undeclared tool {}", case.id, case.tool));
        }
        if case.kind != CaseKind::Reject
            && case.expected.intents.is_empty()
            && case.expected.effects.is_empty()
            && case.expected.paths.is_empty()
            && !case.expected.require_unknown
        {
            return Err(format!("{}: missing authored static expectation", case.id));
        }
        if case.kind == CaseKind::Runtime {
            if case.assertions.is_empty()
                || case.assertions.len() > 32
                || !bodies.insert((&case.shell, &case.script, &case.setup))
            {
                return Err(format!(
                    "{}: runtime fixture needs distinct behavior and bounded functional assertions",
                    case.id
                ));
            }
            abalone::parse_script(&case.setup, case.dialect).map_err(|error| {
                format!("{}: setup is not supported by the parser: {error}", case.id)
            })?;
            for assertion in &case.assertions {
                if let Assertion::Command { script, .. } = assertion {
                    abalone::parse_script(script, case.dialect).map_err(|error| {
                        format!(
                            "{}: postcondition is not supported by the parser: {error}",
                            case.id
                        )
                    })?;
                }
            }
            if matches!(
                case.tool.as_str(),
                "diskutil"
                    | "tmutil"
                    | "bless"
                    | "csrutil"
                    | "security"
                    | "sudo"
                    | "hdiutil"
                    | "installer"
                    | "softwareupdate"
                    | "launchctl"
            ) {
                return Err(format!(
                    "{}: administrative fixture must be analysis-only",
                    case.id
                ));
            }
        } else if !case.assertions.is_empty() {
            return Err(format!(
                "{}: non-runtime fixture must not claim native assertions",
                case.id
            ));
        }
        for assertion in &case.assertions {
            let safe = match assertion {
                Assertion::FileEquals { path, .. }
                | Assertion::FileAbsent { path }
                | Assertion::FileMode { path, .. }
                | Assertion::FileSize { path, .. }
                | Assertion::AllocatedLessThan { path, .. }
                | Assertion::SymlinkTarget { path, .. } => relative(path),
                Assertion::DifferentInodes { left, right } => relative(left) && relative(right),
                _ => true,
            };
            if !safe {
                return Err(format!("{}: assertion escapes fixture directory", case.id));
            }
        }
    }
    Ok(())
}

fn selected_cases(profile: Profile, mode: Mode) -> Result<Vec<Case>> {
    let cases: Vec<_> = corpus::corpus()
        .into_iter()
        .filter(|case| selected(case, profile, mode))
        .collect();
    validate_corpus(&cases)?;
    Ok(cases)
}

fn analyze(cases: &[Case], probe: &str) -> Result<Vec<Analysis>> {
    let engines: Vec<_> = POLICIES
        .iter()
        .map(|policy| Abalone::from_cedar_policy(*policy).map_err(|e| e.to_string()))
        .collect::<Result<_>>()?;
    let hints = IntentHints::new().with_flavor(EnvironmentFlavor::Bsd);
    let mut rows = Vec::with_capacity(cases.len());
    for case in cases {
        let script = render(&case.script, probe);
        let mut row = Analysis {
            case_id: case.id.clone(),
            script: script.clone(),
            parsed: false,
            intents: Vec::new(),
            effects: Vec::new(),
            paths: Vec::new(),
            unknown: false,
            allowed: [false; 3],
            risk: None,
            findings: Vec::new(),
        };
        for (index, engine) in engines.iter().enumerate() {
            let checked = engine.check_with_hints(&script, case.dialect, hints);
            let evaluated = engine.evaluate_with_hints(&script, case.dialect, hints);
            if case.kind == CaseKind::Reject {
                if !matches!(checked, Err(AbaloneError::Parse(_)))
                    || !matches!(evaluated, Err(AbaloneError::Parse(_)))
                {
                    row.findings.push(format!(
                        "policy {index}: expected parser rejection from both APIs"
                    ));
                }
                continue;
            }
            let (checked, evaluated) = match (checked, evaluated) {
                (Ok(checked), Ok(evaluated)) => (checked, evaluated),
                (a, b) => {
                    row.findings.push(format!(
                        "policy {index}: unexpected checker error: {a:?}; {b:?}"
                    ));
                    continue;
                }
            };
            if checked.allowed != evaluated.allowed
                || checked.intent_ir != evaluated.intent_ir
                || checked.risk != evaluated.risk
            {
                row.findings
                    .push(format!("policy {index}: check/evaluate disagree"));
            }
            if checked.violations.iter().any(|v| {
                matches!(
                    v.rule.as_str(),
                    "cedar_evaluation"
                        | "cedar_context"
                        | "cedar_request"
                        | "cedar_resource"
                        | "cedar_syntax_evaluation"
                        | "cedar_syntax_context"
                        | "cedar_syntax_request"
                )
            }) {
                row.findings.push(format!(
                    "policy {index}: Cedar evaluation/context diagnostic"
                ));
            }
            row.allowed[index] = checked.allowed;
            if index == 0 {
                row.parsed = true;
                row.risk = Some(checked.risk.score());
                row.intents = checked
                    .intent_ir
                    .intents
                    .iter()
                    .flat_map(|command| command.intents.iter())
                    .map(|intent| intent.as_str().to_string())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let effects: Vec<_> = checked
                    .intent_ir
                    .intents
                    .iter()
                    .flat_map(|command| command.effects.iter())
                    .collect();
                row.effects = effects
                    .iter()
                    .map(|effect| effect.category().to_string())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                row.paths = effects
                    .iter()
                    .flat_map(|effect| match effect {
                        Effect::FileRead { paths }
                        | Effect::FileWrite { paths, .. }
                        | Effect::FileDelete { paths, .. }
                        | Effect::FileMetadata { paths } => paths.as_slice(),
                        _ => &[],
                    })
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                row.unknown = row.effects.iter().any(|effect| effect == "unknown");
            }
        }
        if case.kind != CaseKind::Reject {
            for (expected, observed, label) in [
                (&case.expected.intents, &row.intents, "intent"),
                (&case.expected.effects, &row.effects, "effect"),
                (&case.expected.paths, &row.paths, "path"),
            ] {
                for item in expected {
                    if !observed.contains(item) {
                        row.findings
                            .push(format!("missing authored {label}: {item}"));
                    }
                }
            }
            if case.expected.require_unknown && !row.unknown {
                row.findings
                    .push("required Unknown evidence is absent".into());
            }
            if !row.allowed[0] || row.allowed[2] {
                row.findings
                    .push("baseline/forbid policy invariant failed".into());
            }
            if row.allowed[1]
                && (row.unknown
                    || row.effects.iter().any(|effect| {
                        matches!(
                            effect.as_str(),
                            "file_write"
                                | "file_delete"
                                | "file_metadata"
                                | "network"
                                | "port_bind"
                        )
                    }))
            {
                row.findings
                    .push("read-only policy permitted mutation/network/Unknown evidence".into());
            }
        }
        rows.push(row);
    }
    Ok(rows)
}

fn verify_report(report: &Report, require_native: bool) -> Result<()> {
    if report.schema_version != SCHEMA_VERSION {
        return Err("unsupported report schema".into());
    }
    if report.probe_source != APFS_PROBE {
        return Err("report APFS probe source differs from the compiled corpus".into());
    }
    let expected_cases = selected_cases(report.profile, report.mode)?;
    if report.cases != expected_cases {
        return Err("report fixture identity/content differs from the compiled corpus".into());
    }
    let probe = report
        .native
        .as_ref()
        .and_then(|native| native.metadata.get("apfs_probe"))
        .map(String::as_str)
        .unwrap_or(VIRTUAL_PROBE);
    if report.analyses != analyze(&expected_cases, probe)? {
        return Err("report static evidence does not match independent re-analysis".into());
    }
    if report.analyses.iter().any(|row| !row.findings.is_empty()) {
        return Err("static expectation or policy findings are present".into());
    }
    let Some(native) = &report.native else {
        return if require_native {
            Err("static-only report cannot establish native macOS verification".into())
        } else {
            Ok(())
        };
    };
    for (key, expected) in [
        ("os", "Darwin"),
        ("filesystem", "apfs"),
        ("vm_acknowledged", "true"),
    ] {
        if native.metadata.get(key).map(String::as_str) != Some(expected) {
            return Err(format!("missing or invalid native {key} evidence"));
        }
    }
    if !native
        .metadata
        .get("uid")
        .and_then(|uid| uid.parse::<u32>().ok())
        .is_some_and(|uid| uid != 0)
    {
        return Err("missing unprivileged uid evidence".into());
    }
    if !Path::new(&native.work_root).is_absolute()
        || !Path::new(probe).starts_with(&native.work_root)
        || !Path::new(probe).is_absolute()
    {
        return Err("native probe/root provenance is invalid".into());
    }
    for key in [
        "developer_dir",
        "sdk_path",
        "sdk_version",
        "os_version",
        "os_build",
        "arch",
    ] {
        if native.metadata.get(key).is_none_or(String::is_empty) {
            return Err(format!("missing native {key} provenance"));
        }
    }
    for key in ["developer_dir", "sdk_path"] {
        if !native
            .metadata
            .get(key)
            .is_some_and(|path| Path::new(path).is_absolute())
        {
            return Err(format!("native {key} must be absolute"));
        }
    }
    if report.profile == Profile::Xcode
        && (!native.metadata["developer_dir"].ends_with(".app/Contents/Developer")
            || native
                .metadata
                .get("xcode_version")
                .is_none_or(String::is_empty))
    {
        return Err("full-Xcode report lacks application/toolchain evidence".into());
    }
    let exercised: BTreeSet<_> = report
        .cases
        .iter()
        .filter(|case| case.kind == CaseKind::Runtime)
        .map(|case| case.tool.as_str())
        .collect();
    for tool in corpus::tools().iter().filter(|tool| {
        exercised.contains(tool.name.as_str())
            && (tool.profile == Profile::Clt || report.profile == Profile::Xcode)
    }) {
        let key = format!("tool.{}", tool.name);
        if !native
            .metadata
            .get(&key)
            .is_some_and(|path| Path::new(path).is_absolute())
        {
            return Err(format!("missing native tool identity: {}", tool.name));
        }
    }
    let runtime: Vec<_> = report
        .cases
        .iter()
        .filter(|case| case.kind == CaseKind::Runtime)
        .collect();
    if runtime.is_empty() || runtime.len() != native.executions.len() {
        return Err("native execution inventory is incomplete".into());
    }
    for (case, execution) in runtime.iter().zip(&native.executions) {
        if execution.case_id != case.id
            || !execution.setup.succeeded(0)
            || !execution.command.succeeded(case.expected_exit)
            || execution.assertions.len() != case.assertions.len()
            || execution.assertions.is_empty()
            || execution
                .assertions
                .iter()
                .any(|assertion| !assertion.passed)
        {
            return Err(format!(
                "{}: failed, missing, reordered, timed-out or output-limited native evidence",
                case.id
            ));
        }
        for command in [&execution.setup, &execution.command] {
            if command.stdout.len() as u64 > 3 * MAX_CAPTURE_BYTES
                || command.stderr.len() as u64 > 3 * MAX_CAPTURE_BYTES
            {
                return Err("native capture exceeds report budget".into());
            }
        }
    }
    Ok(())
}

fn output<T: Serialize>(path: Option<&Path>, value: &T) -> Result<()> {
    if let Some(path) = path {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        serde_json::to_writer_pretty(&file, value).map_err(|e| e.to_string())?;
        (&file).write_all(b"\n").map_err(|e| e.to_string())?;
    } else {
        let stdout = std::io::stdout();
        let mut locked = stdout.lock();
        serde_json::to_writer_pretty(&mut locked, value).map_err(|e| e.to_string())?;
        locked.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn read_report(path: &Path) -> Result<Report> {
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("report must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_REPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_REPORT_BYTES {
        return Err("report exceeds 64 MiB budget".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid report: {e}"))
}

fn usage() -> &'static str {
    "Usage: abalone-macos-audit <list|check|run|verify-report> [options]\n\
     --profile clt|xcode      Standalone CLT or full-Xcode inventory (default clt)\n\
     --mode smoke|matrix     Bounded smoke subset or all authored cases (default smoke)\n\
     --out FILE              New JSON report/inventory file (never overwritten)\n\
     --report FILE           Native JSON report for offline verify-report\n\
     --scratch-parent DIR    Existing native scratch parent (default OS temp dir)\n\
     --disposable-vm         Explicit caller attestation required by run\n\
     list/check never execute fixture or setup commands. run requires unprivileged Darwin, APFS and Apple tools.\n"
}

fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or_else(|| usage().to_string())?;
    if command == "--help" || command == "-h" {
        print!("{}", usage());
        return Ok(());
    }
    let mut profile = Profile::Clt;
    let mut mode = Mode::Smoke;
    let mut out = None;
    let mut report_path = None;
    let mut scratch_parent = std::env::temp_dir();
    let mut acknowledged = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--disposable-vm" => acknowledged = true,
            "--profile" => {
                profile = match args.next().as_deref() {
                    Some("clt") => Profile::Clt,
                    Some("xcode") => Profile::Xcode,
                    _ => return Err("profile must be clt or xcode".into()),
                }
            }
            "--mode" => {
                mode = match args.next().as_deref() {
                    Some("smoke") => Mode::Smoke,
                    Some("matrix") => Mode::Matrix,
                    _ => return Err("mode must be smoke or matrix".into()),
                }
            }
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out requires FILE")?)),
            "--report" => {
                report_path = Some(PathBuf::from(args.next().ok_or("--report requires FILE")?))
            }
            "--scratch-parent" => {
                scratch_parent = PathBuf::from(args.next().ok_or("--scratch-parent requires DIR")?)
            }
            _ => return Err(format!("unknown option {arg}\n{}", usage())),
        }
    }
    if command == "verify-report" {
        let report = read_report(
            report_path
                .as_deref()
                .ok_or("verify-report requires --report FILE")?,
        )?;
        verify_report(&report, true)?;
        println!(
            "MACOS_NATIVE_REPORT_PASS cases={} native=true",
            report.cases.len()
        );
        return Ok(());
    }
    if !matches!(command.as_str(), "list" | "check" | "run") {
        return Err(usage().into());
    }
    let cases = selected_cases(profile, mode)?;
    if command == "list" {
        #[derive(Serialize)]
        struct Inventory {
            profile: Profile,
            mode: Mode,
            tools: Vec<Tool>,
            cases: Vec<Case>,
        }
        let tools = corpus::tools()
            .into_iter()
            .filter(|tool| tool.profile == Profile::Clt || profile == Profile::Xcode)
            .collect();
        return output(
            out.as_deref(),
            &Inventory {
                profile,
                mode,
                tools,
                cases,
            },
        );
    }
    let native = if command == "run" {
        Some(native::run(&cases, profile, &scratch_parent, acknowledged)?)
    } else {
        None
    };
    let probe = native
        .as_ref()
        .and_then(|native| native.metadata.get("apfs_probe"))
        .map(String::as_str)
        .unwrap_or(VIRTUAL_PROBE);
    let analyses = analyze(&cases, probe)?;
    let report = Report {
        schema_version: SCHEMA_VERSION,
        probe_source: APFS_PROBE.into(),
        profile,
        mode,
        cases,
        analyses,
        native,
    };
    output(out.as_deref(), &report)?;
    for row in report
        .analyses
        .iter()
        .filter(|row| !row.findings.is_empty())
    {
        eprintln!(
            "STATIC_FINDING {}: {}",
            row.case_id,
            row.findings.join("; ")
        );
    }
    verify_report(&report, command == "run")?;
    eprintln!(
        "MACOS_HARNESS_PASS cases={} runtime-fixtures={} unknown-cases={} native={}",
        report.cases.len(),
        report
            .cases
            .iter()
            .filter(|case| case.kind == CaseKind::Runtime)
            .count(),
        report.analyses.iter().filter(|row| row.unknown).count(),
        report.native.is_some()
    );
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("abalone-macos-audit: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "macos_audit/tests.rs"]
mod tests;
