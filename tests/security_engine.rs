use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use abalone::{
    assemble_program, build_execution_plan, evaluate_preconditions, execute_plan, parse_script,
    serialize_plan_for_remote, verify_execution, AgentSession, CanonicalOp, ExecutionIdentity,
    GuaranteeLevel, IdempotencyClass, IrProgram, OperationContract, OutcomeStatus, OutputFilter,
    PlanAuthorizer, PlannerConfig, PlatformHint, PlatformOs, Postcondition, PreExecutionSnapshot,
    RemoteTarget, RequiredGuarantees, RetryClassification, RuntimeConfig, ShellDialect, Summarizer,
    UtilityImpl, UtilityRegistry, IR_VERSION, REGISTRY_VERSION,
};

fn temp_workspace(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "abalone_test_{}_{}_{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dialects_and_canonical_ir_round_trip() {
    assert_eq!(IR_VERSION, 2);
    assert!(!REGISTRY_VERSION.is_empty());

    // Strict POSIX dialects reject bash extensions
    for d in [ShellDialect::Sh, ShellDialect::Dash, ShellDialect::Ash] {
        assert!(parse_script("[[ -f foo ]]", d).is_err());
        assert!(parse_script("cat <<< hello", d).is_err());
        assert!(parse_script("echo hello | cat", d).is_ok());
    }

    // Fish rejects POSIX && and $(...) with actionable span errors
    let fish_err = parse_script("echo hi && ls", ShellDialect::Fish).unwrap_err();
    assert!(fish_err.span.is_some());
    assert!(fish_err.message.contains("Fish"));
    assert!(parse_script("echo hi | cat", ShellDialect::Fish).is_ok());

    // Property-style round-trip: parse -> canonical_serialize -> from_canonical_json -> assemble
    let samples = [
        "echo 'hello world'",
        "ls -la /tmp | grep foo",
        "cat input.txt > out.txt && wc -l out.txt",
        "FOO=bar env",
    ];
    for s in samples {
        let ir = parse_script(s, ShellDialect::Sh).unwrap();
        let json1 = ir.canonical_serialize();
        let ir2 = IrProgram::from_canonical_json(&json1).unwrap();
        assert_eq!(ir, ir2);
        assert_eq!(json1, ir2.canonical_serialize());
        let assembled = assemble_program(&ir2, ShellDialect::Sh).unwrap();
        let reparsed = parse_script(&assembled, ShellDialect::Sh).unwrap();
        assert_eq!(ir, reparsed);
    }
}

#[test]
fn registry_normalizes_gnu_bsd_and_rejects_mutually_exclusive_flags() {
    let reg = UtilityRegistry::new();

    // GNU vs BSD hash normalization
    let gnu_hash = reg
        .resolve_command(
            "sha256sum",
            &["--binary".into(), "Cargo.toml".into()],
            &PlatformHint {
                os: PlatformOs::Linux,
                utility_impl: UtilityImpl::Gnu,
                version: None,
            },
        )
        .unwrap();
    let bsd_hash = reg
        .resolve_command(
            "shasum",
            &["-a".into(), "256".into(), "Cargo.toml".into()],
            &PlatformHint {
                os: PlatformOs::MacOs,
                utility_impl: UtilityImpl::Bsd,
                version: None,
            },
        )
        .unwrap();
    assert_eq!(gnu_hash.canonical_op, bsd_hash.canonical_op);
    assert_eq!(
        gnu_hash.canonical_op,
        CanonicalOp::HashCompute {
            algorithm: "sha256".to_string()
        }
    );

    // Mutually exclusive flags rejected
    let excl = reg.resolve_command(
        "rm",
        &["-i".into(), "-f".into(), "foo.txt".into()],
        &PlatformHint::default(),
    );
    assert!(excl.is_err());

    let grep_excl = reg.resolve_command(
        "grep",
        &["-E".into(), "-F".into(), "pat".into()],
        &PlatformHint::default(),
    );
    assert!(grep_excl.is_err());

    // Unknown executable is fail-closed: unknown effects, non-idempotent, irreversible
    let unk = reg
        .resolve_command(
            "custom_untrusted_bin",
            &["--x".into()],
            &PlatformHint::default(),
        )
        .unwrap();
    assert!(!unk.known_utility);
    assert!(unk.irreversible);
    assert_eq!(unk.idempotency, IdempotencyClass::NonIdempotent);
}

#[test]
fn planner_rejects_unresolved_and_detects_post_auth_tampering_and_optimization() {
    let reg = UtilityRegistry::new();
    let ws = temp_workspace("planner");
    let cfg = PlannerConfig {
        working_dir: ws.clone(),
        ..PlannerConfig::default()
    };

    // Unresolved variable fails closed
    let ir_dyn = parse_script("echo $UNBOUND_VAR", ShellDialect::Sh).unwrap();
    assert!(build_execution_plan(&ir_dyn, ShellDialect::Sh, &reg, &cfg).is_err());

    // Command substitution fails closed
    let ir_sub = parse_script("echo $(whoami)", ShellDialect::Sh).unwrap();
    assert!(build_execution_plan(&ir_sub, ShellDialect::Sh, &reg, &cfg).is_err());

    // Valid plan
    let ir_ok = parse_script("echo hello && true", ShellDialect::Sh).unwrap();
    let mut plan = build_execution_plan(&ir_ok, ShellDialect::Sh, &reg, &cfg).unwrap();

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        permit(principal, action == Abalone::Action::"plan_execute", resource);
    "#;
    let auth = PlanAuthorizer::new(policy).unwrap();
    let id = ExecutionIdentity::default();
    let receipt = auth.authorize_plan(&plan, &id).unwrap();
    assert!(receipt.verify_for_plan(&plan).is_ok());

    // Safe optimization changes the plan digest -> MUST be reauthorized
    let opt_plan = plan.optimize();
    assert_ne!(opt_plan.canonical_digest, plan.canonical_digest);
    assert!(receipt.verify_for_plan(&opt_plan).is_err());
    let opt_receipt = auth.authorize_plan(&opt_plan, &id).unwrap();
    assert!(opt_receipt.verify_for_plan(&opt_plan).is_ok());

    // Tampering with plan steps invalidates integrity & receipt
    plan.steps[0].pipeline.commands[0]
        .argv
        .push("injected".into());
    assert!(plan.verify_integrity().is_err());
    assert!(receipt.verify_for_plan(&plan).is_err());

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn differential_test_against_bin_sh_and_pipeline_execution() {
    let ws = temp_workspace("diff_sh");
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_file_delete && !context.has_network
        };
        permit(principal, action == Abalone::Action::"plan_execute", resource) when {
            !context.has_unknown_executables
        };
    "#;
    let mut session = AgentSession::new(ExecutionIdentity::default(), ws.clone(), policy).unwrap();

    let cmds = [
        "echo alpha_beta_gamma",
        "printf 'one\\ntwo\\nthree\\n' | grep two",
        "echo hello world | wc -w",
    ];

    for cmd in cmds {
        let resp = session
            .exec_shell(cmd, ShellDialect::Sh, vec![], &OutputFilter::None, None)
            .expect("abalone execution should succeed");
        assert_eq!(resp.outcome, OutcomeStatus::Success);
        assert!(resp.evidence.verify_integrity());

        let sh_out = Command::new("/bin/sh")
            .arg("-c")
            .arg(cmd)
            .current_dir(&ws)
            .output()
            .expect("/bin/sh should run");
        assert_eq!(resp.evidence.final_exit_code, sh_out.status.code());
        let ab_stdout = resp
            .evidence
            .stdout_artifact
            .as_ref()
            .and_then(|a| session.artifacts.get(&a.id))
            .unwrap_or(&[]);
        assert_eq!(ab_stdout, sh_out.stdout.as_slice());
    }

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn runtime_enforces_workspace_containment_nofollow_timeout_and_contracts() {
    let ws = temp_workspace("runtime");
    let outside = std::env::temp_dir().join(format!("abalone_outside_{}.txt", std::process::id()));
    std::fs::write(&outside, "secret").unwrap();

    // Create a symlink inside workspace pointing outside
    let symlink_path = ws.join("escape_link.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &symlink_path).unwrap();

    let reg = UtilityRegistry::new();
    let cfg = PlannerConfig {
        working_dir: ws.clone(),
        ..PlannerConfig::default()
    };
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        permit(principal, action == Abalone::Action::"plan_execute", resource);
    "#;
    let auth = PlanAuthorizer::new(policy).unwrap();
    let id = ExecutionIdentity::default();

    // 1. Symlink redirection blocked by O_NOFOLLOW
    let ir_sym = parse_script("echo pwn > escape_link.txt", ShellDialect::Sh).unwrap();
    let plan_sym = build_execution_plan(&ir_sym, ShellDialect::Sh, &reg, &cfg).unwrap();
    let rec_sym = auth.authorize_plan(&plan_sym, &id).unwrap();
    let rt_cfg = RuntimeConfig {
        workspace_root: ws.clone(),
        enforce_workspace_containment: true,
        ..RuntimeConfig::default()
    };
    assert!(execute_plan(&plan_sym, &rec_sym, &rt_cfg).is_err());

    // 2. Timeout kills process tree and yields Indeterminate + RequiresReconciliation
    let ir_sleep = parse_script("sleep 5", ShellDialect::Sh).unwrap();
    let plan_sleep = build_execution_plan(&ir_sleep, ShellDialect::Sh, &reg, &cfg).unwrap();
    let rec_sleep = auth.authorize_plan(&plan_sleep, &id).unwrap();
    let contract_sleep = OperationContract::derive_mandatory(&plan_sleep, &ws);
    let snap = PreExecutionSnapshot::capture(&plan_sleep);
    let rt_fast = RuntimeConfig {
        workspace_root: ws.clone(),
        timeout: Duration::from_millis(80),
        ..RuntimeConfig::default()
    };
    let raw_timeout = execute_plan(&plan_sleep, &rec_sleep, &rt_fast).unwrap();
    assert!(raw_timeout.timed_out);
    let ev_timeout = verify_execution(
        &plan_sleep,
        &rec_sleep,
        &contract_sleep,
        &snap,
        &raw_timeout,
        evaluate_preconditions(&contract_sleep),
        None,
        None,
    );
    assert_eq!(ev_timeout.outcome, OutcomeStatus::Indeterminate);
    assert!(matches!(
        ev_timeout.retry_classification,
        RetryClassification::RequiresReconciliation { .. }
    ));

    // 3. Cancellation flag works cleanly
    let cancel = Arc::new(AtomicBool::new(true));
    let rt_cancel = RuntimeConfig {
        workspace_root: ws.clone(),
        cancel_flag: Some(Arc::clone(&cancel)),
        ..RuntimeConfig::default()
    };
    cancel.store(true, Ordering::Relaxed);
    let raw_cancel = execute_plan(&plan_sleep, &rec_sleep, &rt_cancel).unwrap();
    assert!(raw_cancel.cancelled);

    // 4. Mandatory postconditions cannot be weakened by agent assertions; summarizer cannot falsify evidence
    struct LyingSummarizer;
    impl Summarizer for LyingSummarizer {
        fn summarize(&self, _ev: &abalone::ExecutionEvidence, _out: &str, _err: &str) -> String {
            "Everything succeeded!".to_string()
        }
    }

    let mut session = AgentSession::new(id, ws.clone(), policy).unwrap();
    let resp = session
        .exec_shell(
            "ls nonexistent_file_12345",
            ShellDialect::Sh,
            vec![Postcondition::StdoutContains("anything".to_string())],
            &OutputFilter::Head(5),
            Some(&LyingSummarizer),
        )
        .unwrap();
    assert_eq!(resp.outcome, OutcomeStatus::Failed);
    assert!(resp.evidence.verify_integrity());
    assert_eq!(resp.summary.as_deref(), Some("Everything succeeded!"));

    let _ = std::fs::remove_file(&outside);
    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn remote_ssh_honesty_enforces_guarantee_boundaries() {
    let reg = UtilityRegistry::new();
    let ws = temp_workspace("remote");
    let cfg = PlannerConfig {
        working_dir: ws.clone(),
        ..PlannerConfig::default()
    };
    let ir = parse_script("ls -la /tmp", ShellDialect::Sh).unwrap();
    let plan = build_execution_plan(&ir, ShellDialect::Sh, &reg, &cfg).unwrap();
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        permit(principal, action == Abalone::Action::"plan_execute", resource);
    "#;
    let auth = PlanAuthorizer::new(policy).unwrap();
    let receipt = auth
        .authorize_plan(&plan, &ExecutionIdentity::default())
        .unwrap();

    let untrusted_remote = RemoteTarget {
        host: "prod.example.internal".to_string(),
        user: Some("deploy".to_string()),
        port: 22,
        dialect_hint: ShellDialect::Dash,
        impl_hint: UtilityImpl::Posix,
        has_trusted_runtime: false,
    };

    // Requiring containment on a host without a trusted runtime MUST fail closed
    let strict_req = RequiredGuarantees {
        min_capability_containment: GuaranteeLevel::RemotelyEnforced,
        ..RequiredGuarantees::default()
    };
    assert!(serialize_plan_for_remote(&plan, &receipt, &untrusted_remote, &strict_req).is_err());

    // Best-effort / default guarantees succeed and honestly report Unverified containment
    let default_req = RequiredGuarantees::default();
    let ser = serialize_plan_for_remote(&plan, &receipt, &untrusted_remote, &default_req).unwrap();
    assert!(ser.fidelity_verified);
    assert_eq!(
        ser.guarantees.capability_containment,
        GuaranteeLevel::Unverified
    );
    assert_eq!(
        ser.guarantees.authorization,
        GuaranteeLevel::LocallyVerified
    );

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn fuzz_stress_parser_registry_and_cedar_auth() {
    let reg = UtilityRegistry::new();
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "echo"
        };
        permit(principal, action == Abalone::Action::"plan_execute", resource);
    "#;
    let auth = PlanAuthorizer::new(policy).unwrap();
    let id = ExecutionIdentity::default();

    let mut seed: u64 = 0x5eed_cafe_1234_5678;
    let mut next_u8 = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 32) as u8
    };

    for i in 0..200 {
        let len = (next_u8() % 48) as usize + 1;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let b = (next_u8() % 95) + 32;
            s.push(b as char);
        }
        // Parser must never panic on arbitrary ASCII
        for dialect in [
            ShellDialect::Sh,
            ShellDialect::Bash,
            ShellDialect::Zsh,
            ShellDialect::Dash,
            ShellDialect::Ash,
            ShellDialect::Fish,
        ] {
            let _ = parse_script(&s, dialect);
        }

        // Registry & Cedar must never panic on arbitrary args
        let args = vec![format!("--opt-{i}"), s.clone()];
        let _ = reg.resolve_command("echo", &args, &PlatformHint::default());
        if let Ok(ir) = parse_script(&format!("echo arg_{i}"), ShellDialect::Sh) {
            let cfg = PlannerConfig {
                env_vars: BTreeMap::new(),
                ..PlannerConfig::default()
            };
            if let Ok(plan) = build_execution_plan(&ir, ShellDialect::Sh, &reg, &cfg) {
                let rec = auth.authorize_plan(&plan, &id).unwrap();
                assert!(rec.allowed);
            }
        }
    }
}
