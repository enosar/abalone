use super::*;
use std::collections::BTreeMap;

fn native_fixture_report() -> Report {
    // Synthetic report data exercises verifier rejection boundaries, not macOS execution.
    let profile = Profile::Clt;
    let mode = Mode::Smoke;
    let cases = selected_cases(profile, mode).unwrap();
    let probe = "/private/tmp/abalone-unit/bootstrap/apfs-probe";
    let analyses = analyze(&cases, probe).unwrap();
    let mut metadata: BTreeMap<String, String> = [
        ("os", "Darwin"),
        ("filesystem", "apfs"),
        ("vm_acknowledged", "true"),
        ("uid", "501"),
        ("developer_dir", "/Library/Developer/CommandLineTools"),
        (
            "sdk_path",
            "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk",
        ),
        ("sdk_version", "unit-fixture"),
        ("os_version", "unit-fixture"),
        ("os_build", "unit-fixture"),
        ("arch", "arm64"),
        ("apfs_probe", probe),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value.into()))
    .collect();
    for tool in corpus::tools()
        .into_iter()
        .filter(|tool| tool.profile == Profile::Clt)
    {
        let path = match tool.location {
            ToolLocation::System(path) => path,
            ToolLocation::Xcrun(name) => {
                format!("/Library/Developer/CommandLineTools/usr/bin/{name}")
            }
        };
        metadata.insert(format!("tool.{}", tool.name), path);
    }
    let success = || CommandResult {
        exit: Some(0),
        timed_out: false,
        output_limited: false,
        stdout: String::new(),
        stderr: String::new(),
    };
    let executions = cases
        .iter()
        .filter(|case| case.kind == CaseKind::Runtime)
        .map(|case| Execution {
            case_id: case.id.clone(),
            setup: success(),
            command: CommandResult {
                exit: Some(case.expected_exit),
                ..success()
            },
            assertions: case
                .assertions
                .iter()
                .map(|_| AssertionResult {
                    passed: true,
                    actual: "synthetic verifier fixture".into(),
                })
                .collect(),
        })
        .collect();
    Report {
        schema_version: SCHEMA_VERSION,
        probe_source: APFS_PROBE.into(),
        profile,
        mode,
        cases,
        analyses,
        native: Some(NativeReport {
            metadata,
            work_root: "/private/tmp/abalone-unit".into(),
            executions,
        }),
    }
}

#[test]
fn authored_mac_fixture_contracts_match_bsd_hint_and_both_facade_apis() {
    for profile in [Profile::Clt, Profile::Xcode] {
        for mode in [Mode::Smoke, Mode::Matrix] {
            let cases = selected_cases(profile, mode).unwrap();
            let analyses = analyze(&cases, VIRTUAL_PROBE).unwrap();
            for row in analyses {
                assert!(
                    row.findings.is_empty(),
                    "{}: {:?}",
                    row.case_id,
                    row.findings
                );
            }
        }
    }
}

#[test]
fn unsafe_fixture_paths_shells_and_administrative_runtime_are_rejected() {
    let source = selected_cases(Profile::Clt, Mode::Smoke)
        .unwrap()
        .into_iter()
        .find(|case| case.kind == CaseKind::Runtime)
        .unwrap();
    for path in ["/etc/passwd", "../escape", "nested/../../escape"] {
        let mut case = source.clone();
        case.assertions = vec![Assertion::FileEquals {
            path: path.into(),
            bytes: b"not a host read".to_vec(),
        }];
        assert!(validate_corpus(&[case]).is_err(), "{path}");
    }
    let mut mismatch = source.clone();
    mismatch.shell = "/bin/zsh".into();
    mismatch.dialect = ShellDialect::Sh;
    assert!(validate_corpus(&[mismatch]).is_err());
    let mut admin = source;
    admin.tool = "diskutil".into();
    assert!(validate_corpus(&[admin]).is_err());
}

#[test]
fn static_analysis_cannot_be_promoted_to_native_verification() {
    let mut report = native_fixture_report();
    report.native = None;
    report.analyses = analyze(&report.cases, VIRTUAL_PROBE).unwrap();
    assert!(verify_report(&report, false).is_ok());
    assert!(verify_report(&report, true).is_err());
}

#[test]
fn report_rejects_missing_reordered_and_altered_fixture_evidence() {
    let report = native_fixture_report();
    assert!(verify_report(&report, true).is_ok());
    let mut truncated = report.clone();
    truncated.native.as_mut().unwrap().executions.pop();
    assert!(verify_report(&truncated, true).is_err());
    let mut reordered = report.clone();
    reordered.native.as_mut().unwrap().executions.swap(0, 1);
    assert!(verify_report(&reordered, true).is_err());
    let mut edited = report.clone();
    edited.cases[0].script.push_str("; printf forged");
    assert!(verify_report(&edited, true).is_err());
    let mut stale_probe = report.clone();
    stale_probe
        .probe_source
        .push_str("\n/* different probe */\n");
    assert!(verify_report(&stale_probe, true).is_err());
    let mut static_evidence = report;
    static_evidence.analyses[0].risk = Some(99);
    assert!(verify_report(&static_evidence, true).is_err());
}

#[test]
fn native_pass_requires_actual_exit_and_all_nonempty_functional_assertions() {
    let report = native_fixture_report();
    let mut wrong_exit = report.clone();
    wrong_exit.native.as_mut().unwrap().executions[0]
        .command
        .exit = Some(77);
    assert!(verify_report(&wrong_exit, true).is_err());
    let mut timeout = report.clone();
    timeout.native.as_mut().unwrap().executions[0]
        .command
        .timed_out = true;
    assert!(verify_report(&timeout, true).is_err());
    let mut output_limit = report.clone();
    output_limit.native.as_mut().unwrap().executions[0]
        .command
        .output_limited = true;
    assert!(verify_report(&output_limit, true).is_err());
    let mut wrong_bytes = report.clone();
    wrong_bytes.native.as_mut().unwrap().executions[0].assertions[0].passed = false;
    assert!(verify_report(&wrong_bytes, true).is_err());
    let mut missing_assertion = report;
    missing_assertion.native.as_mut().unwrap().executions[0]
        .assertions
        .clear();
    assert!(verify_report(&missing_assertion, true).is_err());
}

#[test]
fn native_report_cannot_hide_wrong_platform_root_sdk_or_tool_inventory() {
    let report = native_fixture_report();
    for (key, value) in [
        ("os", "Linux"),
        ("filesystem", "hfs"),
        ("uid", "0"),
        ("vm_acknowledged", "false"),
        ("sdk_path", ""),
    ] {
        let mut changed = report.clone();
        changed
            .native
            .as_mut()
            .unwrap()
            .metadata
            .insert(key.into(), value.into());
        assert!(verify_report(&changed, true).is_err(), "{key}");
    }
    let mut missing_tools = report;
    missing_tools
        .native
        .as_mut()
        .unwrap()
        .metadata
        .retain(|key, _| !key.starts_with("tool."));
    assert!(verify_report(&missing_tools, true).is_err());
}
