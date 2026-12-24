use abalone::catalog::{
    lookup_catalog_entry, lookup_catalog_entry_with_flavor, BSD_COREUTILS, BUSYBOX_APPLETS,
    GNU_COREUTILS, SHELL_ASH_BUILTINS, SHELL_BASH_BUILTINS, SHELL_BUILTINS, SHELL_SH_BUILTINS,
    SHELL_ZSH_BUILTINS, TOP_250_COMMANDS,
};
use abalone::{
    classify_network_target, lower_to_intent, lower_to_intent_with_hints, parse_script, Abalone,
    CommandTag, CoreutilFamily, EnvironmentFlavor, IntentHints, IntentKind, IntentVerb, IrProgram,
    IrStatement, NetworkOperation, NetworkTargetKind, ShellDialect, ValidationSpec, IR_VERSION,
};

#[test]
fn multiple_instances_enforce_independent_cedar_specs() {
    let readonly_policy = r#"
        permit(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            ["read_files", "text_output", "system_inspect"].contains(context.intent)
        };
    "#;

    let mutating_policy = r#"
        permit(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            ["read_files", "write_files", "text_output"].contains(context.intent)
        };
        forbid(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            context.intent == "delete_files"
        };
    "#;

    let readonly = Abalone::from_cedar_policy(readonly_policy).expect("valid cedar");
    let mutating = Abalone::from_cedar_policy(mutating_policy).expect("valid cedar");

    // `touch foo.txt` is write_files: denied by readonly, allowed by mutating
    assert!(
        !readonly
            .check("touch foo.txt", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        mutating
            .check("touch foo.txt", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // `rm -rf /tmp/x` is delete_files: denied by both
    assert!(
        !readonly
            .check("rm -rf /tmp/x", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
    assert!(
        !mutating
            .check("rm -rf /tmp/x", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
}

#[test]
fn parses_two_ir_layers_for_gnu_bsd_coreutils_and_flags() {
    let syntax = parse_script("sha256sum --binary -z file.txt | md5", ShellDialect::Bash)
        .expect("parse should succeed");
    let intent = lower_to_intent(&syntax, ShellDialect::Bash);

    assert!(intent.has_pipes);
    assert_eq!(intent.intents.len(), 2);

    assert_eq!(intent.intents[0].program, "sha256sum");
    assert_eq!(intent.intents[0].family, CoreutilFamily::GnuCoreutils);
    assert!(intent.intents[0].flags.contains(&"--binary".to_string()));
    assert!(intent.intents[0].flags.contains(&"-z".to_string()));
    assert!(intent.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ReadFiles { .. })));

    assert_eq!(intent.intents[1].program, "md5");
    assert_eq!(intent.intents[1].family, CoreutilFamily::BsdCoreutils);
    assert!(intent.intents[1]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ReadFiles { .. })));
}

#[test]
fn parses_conditionals_variables_pipes_and_redirections() {
    let script = r#"
        if [ -f "$HOME/test.txt" ]; then
            cat "${HOME}/test.txt" 2>&1 | grep -i "hello world" > out.log
        else
            echo "missing" && uname -a
        fi
    "#;

    let policy = r#"
        permit(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            ["control_flow_check", "read_files", "write_files", "text_output", "system_inspect"].contains(context.intent)
        };
    "#;

    let engine = Abalone::from_cedar_policy(policy).expect("valid cedar");
    let result = engine
        .check(script, ShellDialect::Zsh)
        .expect("should check");

    assert!(result.allowed);
    assert!(result.violations.is_empty());
    assert!(result.intent_ir.has_conditionals);
    assert!(result.intent_ir.has_pipes);
}

#[test]
fn risk_scoring_bounded_0_to_99_and_enforces_threshold() {
    let policy = r#"
        permit(
            principal,
            action == Abalone::Action::"execute",
            resource
        );
    "#;
    let spec = ValidationSpec::from_policy(policy).with_max_risk_score(30);
    let engine = Abalone::new(spec).expect("valid spec");

    let low = engine.score("ls -la", ShellDialect::Sh).unwrap();
    assert!(low.score() <= 30, "expected low risk, got {}", low.score());

    let high = engine
        .score("sudo rm -rf /tmp/$(whoami)", ShellDialect::Bash)
        .unwrap();
    assert!(high.score() <= 99);
    assert!(
        high.score() > 50,
        "expected high risk, got {}",
        high.score()
    );

    let denied = engine
        .check("sudo rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap();
    assert!(!denied.allowed);
    assert!(denied.violations.iter().any(|v| v.rule == "risk_threshold"));
}

#[test]
fn acceptance_read_only_policy_checks_command_safety() {
    let policy = r#"
        permit(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            ["read_files", "text_output", "system_inspect"].contains(context.intent)
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy).with_max_risk_score(49))
        .expect("valid spec");

    let allowed = engine
        .check("ls -la | grep Cargo", ShellDialect::Bash)
        .unwrap();
    assert!(allowed.allowed);
    assert!(allowed.violations.is_empty());

    let delete = engine.check("rm -rf /tmp/x", ShellDialect::Bash).unwrap();
    assert!(!delete.allowed);
    assert!(!delete.violations.is_empty());

    let write = engine.check("touch foo.txt", ShellDialect::Sh).unwrap();
    assert!(!write.allowed);
    assert!(!write.violations.is_empty());
}

#[test]
fn cedar_detects_find_exec_as_arbitrary_exec_intent() {
    let policy = r#"
        permit(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            context.intent == "read_files"
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // Plain `find` is read_files -> allowed
    assert!(
        engine
            .check("find . -name '*.rs'", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // `find -exec` lowers to arbitrary_exec -> denied by Cedar
    let res = engine
        .check("find . -exec rm {} ;", ShellDialect::Sh)
        .unwrap();
    assert!(!res.allowed);
    assert!(res.intent_ir.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })));
}

#[test]
fn annotates_file_network_and_port_effects_for_cedar() {
    let policy = r#"
        permit(
            principal,
            action == Abalone::Action::"execute",
            resource
        );
        forbid(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            context.has_network && context.affected_ports.contains(22)
        };
        forbid(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            context.has_port_bind && context.affected_ports.contains(8080)
        };
        forbid(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            context.effects.contains("file_write") && context.affected_paths.contains("/etc/passwd")
        };
    "#;

    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // `ssh user@prod` defaults to port 22 + network -> blocked
    let ssh_res = engine
        .check("ssh user@prod uname -a", ShellDialect::Bash)
        .unwrap();
    assert!(!ssh_res.allowed);
    assert!(ssh_res.intent_ir.intents[0].has_network_effect());
    assert!(ssh_res.intent_ir.intents[0].affected_ports().contains(&22));
    assert!(ssh_res.intent_ir.intents[0]
        .network_targets()
        .contains(&"user@prod".to_string()));

    // `nc -l -p 8080` binds port 8080 -> blocked
    let nc_res = engine.check("nc -l -p 8080", ShellDialect::Sh).unwrap();
    assert!(!nc_res.allowed);
    assert!(nc_res.intent_ir.intents[0].has_port_bind());
    assert!(nc_res.intent_ir.intents[0].affected_ports().contains(&8080));

    // `echo x > /etc/passwd` has file_write on /etc/passwd -> blocked
    let write_res = engine
        .check("echo x > /etc/passwd", ShellDialect::Sh)
        .unwrap();
    assert!(!write_res.allowed);
    assert!(write_res.intent_ir.intents[0]
        .effect_categories()
        .contains(&"file_write"));
    assert!(write_res.intent_ir.intents[0]
        .affected_paths()
        .contains(&"/etc/passwd".to_string()));

    // `curl https://example.com:8443/api` -> allowed (port 8443, not 22)
    let curl_res = engine
        .check("curl https://example.com:8443/api", ShellDialect::Bash)
        .unwrap();
    assert!(curl_res.allowed);
    assert!(curl_res.intent_ir.intents[0]
        .affected_ports()
        .contains(&8443));
}

#[test]
fn evaluate_reports_per_command_actions_and_decisions() {
    let policy = r#"
        permit(
            principal,
            action == Abalone::Action::"execute",
            resource
        ) when {
            !context.has_file_delete
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    let eval = engine
        .evaluate(
            "cat src/lib.rs | grep Abalone > matches.txt && rm -rf /tmp/old",
            ShellDialect::Bash,
        )
        .unwrap();

    assert!(!eval.allowed);
    assert_eq!(eval.commands.len(), 3);

    // 1. cat: allowed, reads src/lib.rs
    assert!(eval.commands[0].allowed);
    assert!(eval.commands[0]
        .actions
        .iter()
        .any(|a| a.contains("read file(s): src/lib.rs")));

    // 2. grep: allowed, writes matches.txt via redirect
    assert!(eval.commands[1].allowed);
    assert!(eval.commands[1]
        .actions
        .iter()
        .any(|a| a.contains("write file(s): matches.txt")));

    // 3. rm: denied, recursive delete of /tmp/old
    assert!(!eval.commands[2].allowed);
    assert!(eval.commands[2].violation.is_some());
    assert!(eval.commands[2]
        .actions
        .iter()
        .any(|a| a.contains("delete file(s) (recursive): /tmp/old")));
    assert!(!eval.all_actions.is_empty());
}

#[test]
fn parses_and_evaluates_comprehensive_sh_bash_zsh_syntax() {
    let script = r#"
        for f in a.txt b.txt; do
            cat "$f"
        done
        while [[ -f flag.txt && -r flag.txt ]]; do
            (( count += 1 ))
            echo $((1 + 2)) $'hello\nworld'
        done
        until false; do
            echo ok
        done
        case "$MODE" in
            dev | test) echo testing ;;
            *) echo prod ;;
        esac
        my_fn() {
            diff <(sort left.txt) <(sort right.txt)
        }
        cat <<EOF
hello heredoc
EOF
    "#;

    let permissive = Abalone::from_cedar_policy(
        r#"permit(principal, action == Abalone::Action::"execute", resource);"#,
    )
    .unwrap();

    let eval = permissive.evaluate(script, ShellDialect::Bash).unwrap();
    assert!(eval.allowed);
    assert!(eval.commands.iter().any(|c| c.program == "cat"));
    assert!(eval.commands.iter().any(|c| c.program == "diff"));
    assert!(eval.commands.iter().any(|c| c.program == "sort"));

    // Verify Cedar Action::"syntax" can block loops, process_sub, and heredocs
    let block_syntax = Abalone::from_cedar_policy(
        r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_loop || context.has_process_sub || context.has_heredoc
        };
        "#,
    )
    .unwrap();
    let denied = block_syntax.evaluate(script, ShellDialect::Bash).unwrap();
    assert!(!denied.allowed);
    assert!(!denied.syntax_violations.is_empty());
}

#[test]
fn dialects_and_canonical_ir_round_trip() {
    assert_eq!(IR_VERSION, 3);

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

    // Property-style round-trip: parse -> canonical_serialize -> from_canonical_json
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
    }
}

#[test]
fn parser_and_checker_never_panic_on_arbitrary_ascii() {
    let permissive = Abalone::from_cedar_policy(
        r#"permit(principal, action == Abalone::Action::"execute", resource);"#,
    )
    .unwrap();

    let mut seed: u64 = 0x5eed_cafe_1234_5678;
    let mut next_u8 = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (seed >> 32) as u8
    };

    for _ in 0..200 {
        let len = (next_u8() % 48) as usize + 1;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let b = (next_u8() % 95) + 32;
            s.push(b as char);
        }
        for dialect in [
            ShellDialect::Sh,
            ShellDialect::Bash,
            ShellDialect::Zsh,
            ShellDialect::Dash,
            ShellDialect::Ash,
            ShellDialect::Fish,
        ] {
            // Neither parsing nor checking may panic on arbitrary ASCII input.
            let _ = parse_script(&s, dialect);
            let _ = permissive.check(&s, dialect);
        }
    }
}

#[test]
fn standardized_file_and_network_intents_attach_argument_meaning() {
    let lower = |script: &str, dialect: ShellDialect| {
        let syntax = parse_script(script, dialect).unwrap();
        lower_to_intent(&syntax, dialect)
    };

    let cp = lower("cp src.txt dst.txt", ShellDialect::Sh);
    let cp_cmd = &cp.intents[0];
    assert!(matches!(
        cp_cmd.intents.first(),
        Some(IntentKind::WriteFiles { .. })
    ));
    assert!(cp_cmd.intents.iter().any(|kind| matches!(
        kind,
        IntentKind::ReadFiles { targets } if targets.contains(&"src.txt".to_string())
    )));
    assert!(cp_cmd.intents.iter().any(|kind| matches!(
        kind,
        IntentKind::WriteFiles { targets, .. } if targets.contains(&"dst.txt".to_string())
    )));

    let chmod = lower("chmod 600 file.txt", ShellDialect::Sh);
    let chmod_kind = &chmod.intents[0].intents[0];
    assert!(matches!(
        chmod_kind,
        IntentKind::ModifyFiles { targets, .. } if targets.contains(&"file.txt".to_string())
    ));
    assert_eq!(chmod_kind.verb(), IntentVerb::Modify);
    assert_eq!(chmod_kind.as_str(), "modify_files");

    let dig = lower("dig example.com MX @9.9.9.9", ShellDialect::Sh);
    let dig_cmd = &dig.intents[0];
    assert!(matches!(dig_cmd.intents[0], IntentKind::DnsResolve { .. }));
    assert!(dig_cmd
        .network_domains()
        .contains(&"example.com".to_string()));
    assert!(!dig_cmd.network_domains().contains(&"MX".to_string()));
    assert!(dig_cmd
        .network_ip_addresses()
        .contains(&"9.9.9.9".to_string()));
    assert!(dig_cmd
        .network_operations()
        .contains(&NetworkOperation::Resolve));
    assert!(dig_cmd.affected_ports().contains(&53));

    let curl = lower("curl https://api.example.com:8443/path", ShellDialect::Bash);
    let curl_cmd = &curl.intents[0];
    assert!(curl_cmd.has_network_send());
    assert!(curl_cmd.has_network_receive());
    assert!(curl_cmd
        .network_domains()
        .contains(&"api.example.com".to_string()));
    assert!(curl_cmd.affected_ports().contains(&8443));

    let ip_curl = lower("curl http://192.0.2.10:8080/x", ShellDialect::Bash);
    assert!(ip_curl.intents[0]
        .network_ip_addresses()
        .contains(&"192.0.2.10".to_string()));
    assert!(ip_curl.intents[0].affected_ports().contains(&8080));

    let ssh = lower("ssh user@prod uname -a", ShellDialect::Bash);
    assert!(ssh.intents[0]
        .network_targets()
        .contains(&"user@prod".to_string()));
    assert!(ssh.intents[0]
        .network_domains()
        .contains(&"prod".to_string()));
    assert!(ssh.intents[0].affected_ports().contains(&22));
    assert!(ssh.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })));

    let ping = lower("ping 2001:db8::1", ShellDialect::Bash);
    assert!(ping.intents[0]
        .network_ip_addresses()
        .contains(&"2001:db8::1".to_string()));
    assert!(ping.intents[0].has_network_send());
    assert!(ping.intents[0].has_network_receive());

    let nc = lower("nc -l -p 8080", ShellDialect::Sh);
    assert!(nc.intents[0].has_network_listen());
    assert!(nc.intents[0].has_port_bind());
    assert!(nc.intents[0].affected_ports().contains(&8080));

    let tcpdump = lower("tcpdump -i eth0", ShellDialect::Sh);
    assert!(tcpdump.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::NetworkReceive { .. })));
    assert!(tcpdump.intents[0].has_network_receive());

    let git_status = lower("git status", ShellDialect::Sh);
    assert!(git_status.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ReadFiles { .. })));
    let git_clone = lower("git clone https://example.com/repo.git", ShellDialect::Sh);
    assert!(git_clone.intents[0].has_network_send());
    assert!(git_clone.intents[0]
        .network_domains()
        .contains(&"example.com".to_string()));
    assert!(git_clone.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::WriteFiles { .. })));
    assert!(git_clone.intents[0].has_file_write());

    let sed = lower("sed -i 's/a/b/' file.txt", ShellDialect::Sh);
    assert!(sed.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::WriteFiles { .. })));

    let redirect = lower("echo hi > out.txt", ShellDialect::Sh);
    assert_eq!(redirect.intents[0].primary_intent_name(), "write_files");
    assert!(redirect.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::TextOutput)));

    assert_eq!(
        classify_network_target("https://example.com/x"),
        NetworkTargetKind::Url
    );
    assert_eq!(
        classify_network_target("192.0.2.1"),
        NetworkTargetKind::IpAddress
    );
    assert_eq!(
        classify_network_target("example.com"),
        NetworkTargetKind::Domain
    );
}

#[test]
fn environment_flavor_hints_select_catalog_flavor_and_reach_cedar_context() {
    let gnu = lookup_catalog_entry_with_flavor("ls", EnvironmentFlavor::Gnu).unwrap();
    let bsd = lookup_catalog_entry_with_flavor("ls", EnvironmentFlavor::Bsd).unwrap();
    let busy = lookup_catalog_entry_with_flavor("ls", EnvironmentFlavor::BusyBox).unwrap();
    assert_eq!(gnu.flavor, EnvironmentFlavor::Gnu);
    assert_eq!(bsd.flavor, EnvironmentFlavor::Bsd);
    assert_eq!(busy.flavor, EnvironmentFlavor::BusyBox);
    assert_eq!(gnu.family, CoreutilFamily::SharedCoreutils);

    let syntax = parse_script("ls -la", ShellDialect::Bash).unwrap();
    let default = lower_to_intent(&syntax, ShellDialect::Bash);
    assert_eq!(default.hints.flavor, EnvironmentFlavor::Auto);
    assert_eq!(default.intents[0].flavor, EnvironmentFlavor::Gnu);

    let hints = IntentHints::new().with_flavor(EnvironmentFlavor::Bsd);
    let bsd_ir = lower_to_intent_with_hints(&syntax, ShellDialect::Bash, hints);
    assert_eq!(bsd_ir.hints.flavor, EnvironmentFlavor::Bsd);
    assert_eq!(bsd_ir.intents[0].flavor, EnvironmentFlavor::Bsd);

    let busy_ir = lower_to_intent_with_hints(
        &syntax,
        ShellDialect::Bash,
        IntentHints::new().with_flavor(EnvironmentFlavor::BusyBox),
    );
    assert_eq!(busy_ir.intents[0].flavor, EnvironmentFlavor::BusyBox);
    assert_eq!(busy_ir.intents[0].family, CoreutilFamily::SharedCoreutils);

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.intent == "read_files" &&
            context.flavor == "bsd" &&
            context.environment_flavor == "bsd"
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    assert!(
        engine
            .check_with_hints(
                "ls -la",
                ShellDialect::Bash,
                IntentHints::new().with_flavor(EnvironmentFlavor::Bsd)
            )
            .unwrap()
            .allowed
    );
    assert!(
        !engine
            .check_with_hints(
                "ls -la",
                ShellDialect::Bash,
                IntentHints::new().with_flavor(EnvironmentFlavor::Gnu)
            )
            .unwrap()
            .allowed
    );
}

#[test]
fn catalog_inventories_cover_coreutils_busybox_builtins_and_top250() {
    assert_eq!(GNU_COREUTILS.len(), 107);
    assert_eq!(BSD_COREUTILS.len(), 321);
    assert_eq!(BUSYBOX_APPLETS.len(), 309);
    assert_eq!(SHELL_BUILTINS.len(), 119);
    assert_eq!(TOP_250_COMMANDS.len(), 250);

    for name in GNU_COREUTILS
        .iter()
        .chain(BSD_COREUTILS.iter())
        .chain(BUSYBOX_APPLETS.iter())
        .chain(SHELL_BUILTINS.iter())
        .chain(TOP_250_COMMANDS.iter())
    {
        let entry = lookup_catalog_entry(name)
            .unwrap_or_else(|| panic!("catalog missing source command `{name}`"));
        assert!(!entry.intents.is_empty(), "no intents for `{name}`");
        assert!(
            !entry.common_flags.is_empty(),
            "no common flags for `{name}`"
        );
    }

    assert!(GNU_COREUTILS.contains(&"sha256sum"));
    assert!(BSD_COREUTILS.contains(&"chflags"));
    assert!(BUSYBOX_APPLETS.contains(&"ash"));
    assert!(SHELL_SH_BUILTINS.contains(&"trap"));
    assert!(SHELL_BASH_BUILTINS.contains(&"mapfile"));
    assert!(SHELL_ZSH_BUILTINS.contains(&"print"));
    assert!(SHELL_ASH_BUILTINS.contains(&"local"));
    assert!(TOP_250_COMMANDS.contains(&"nc"));
    assert!(TOP_250_COMMANDS.contains(&"git"));
    assert!(TOP_250_COMMANDS.contains(&"tcpdump"));

    assert_eq!(
        lookup_catalog_entry("nc").unwrap().family,
        CoreutilFamily::BsdCoreutils
    );
    assert_eq!(
        lookup_catalog_entry("ash").unwrap().family,
        CoreutilFamily::BusyBox
    );
    assert_eq!(
        lookup_catalog_entry("git").unwrap().family,
        CoreutilFamily::External
    );
    assert_eq!(
        lookup_catalog_entry("echo").unwrap().family,
        CoreutilFamily::ShellBuiltin
    );
}

fn statement_contains(program: &IrProgram, predicate: &dyn Fn(&IrStatement) -> bool) -> bool {
    program
        .statements
        .iter()
        .any(|stmt| statement_contains_single(stmt, predicate))
}

fn statement_contains_single(stmt: &IrStatement, predicate: &dyn Fn(&IrStatement) -> bool) -> bool {
    if predicate(stmt) {
        return true;
    }
    match stmt {
        IrStatement::List(list) => {
            pipeline_contains(&list.first, predicate)
                || list
                    .rest
                    .iter()
                    .any(|(_, pipeline)| pipeline_contains(pipeline, predicate))
        }
        IrStatement::If(ir_if) => {
            ir_if.branches.iter().any(|(cond, body)| {
                statement_contains(cond, predicate) || statement_contains(body, predicate)
            }) || ir_if
                .else_branch
                .as_ref()
                .is_some_and(|body| statement_contains(body, predicate))
        }
        IrStatement::For(ir_for) | IrStatement::Select(ir_for) => {
            statement_contains(&ir_for.body, predicate)
        }
        IrStatement::ArithmeticFor { body, .. } => statement_contains(body, predicate),
        IrStatement::While(lp) | IrStatement::Until(lp) => {
            statement_contains(&lp.condition, predicate) || statement_contains(&lp.body, predicate)
        }
        IrStatement::Repeat(rep) => statement_contains(&rep.body, predicate),
        IrStatement::Case(ir_case) => ir_case
            .arms
            .iter()
            .any(|arm| statement_contains(&arm.body, predicate)),
        IrStatement::Function(func) => statement_contains_single(&func.body, predicate),
        IrStatement::Coproc { body, .. } => statement_contains_single(body, predicate),
        IrStatement::Trap(trap) => match &trap.action {
            abalone::TrapAction::Handler(prog) => statement_contains(prog, predicate),
            abalone::TrapAction::Dynamic(_)
            | abalone::TrapAction::Reset
            | abalone::TrapAction::Ignore
            | abalone::TrapAction::List => false,
        },
        IrStatement::Subshell(prog) | IrStatement::BraceGroup(prog) => {
            statement_contains(prog, predicate)
        }
        IrStatement::Arithmetic(_) | IrStatement::ExtendedTest(_) => false,
    }
}

fn pipeline_contains(
    pipeline: &abalone::IrPipeline,
    predicate: &dyn Fn(&IrStatement) -> bool,
) -> bool {
    pipeline.elements.iter().any(|element| match element {
        abalone::IrPipelineElement::Compound { stmt, .. } => {
            statement_contains_single(stmt, predicate)
        }
        abalone::IrPipelineElement::Command(_) => false,
    })
}

#[test]
fn layer1_parses_full_syntax_tree_for_sh_bash_zsh_and_ash() {
    let base_script = r#"
        NAME=world
        greet() { echo "hello $NAME"; }
        if [ -n "$NAME" ]; then cat "$NAME"; elif false; then :; else echo no; fi
        for item in a b; do echo "$item"; done
        while false; do :; done
        until true; do :; done
        case "$NAME" in world) echo hi ;; *) echo no ;; esac
        (echo sub)
        { echo brace; }
        echo "$(uname)" `hostname`
        cat <<EOF
hello
EOF
    "#;

    for dialect in [
        ShellDialect::Sh,
        ShellDialect::Bash,
        ShellDialect::Zsh,
        ShellDialect::Ash,
        ShellDialect::Dash,
    ] {
        let ir = parse_script(base_script, dialect)
            .unwrap_or_else(|err| panic!("{dialect} failed to parse: {err}"));
        assert!(!ir.statements.is_empty(), "{dialect} produced empty IR");
        assert!(
            statement_contains(&ir, &|stmt| matches!(stmt, IrStatement::Function(_))),
            "{dialect} missing function statement"
        );
        assert!(
            statement_contains(&ir, &|stmt| matches!(stmt, IrStatement::If(_))),
            "{dialect} missing if statement"
        );
        assert!(
            statement_contains(&ir, &|stmt| matches!(stmt, IrStatement::For(_))),
            "{dialect} missing for statement"
        );
        assert!(
            statement_contains(&ir, &|stmt| matches!(stmt, IrStatement::While(_))),
            "{dialect} missing while statement"
        );
        assert!(
            statement_contains(&ir, &|stmt| matches!(stmt, IrStatement::Until(_))),
            "{dialect} missing until statement"
        );
        assert!(
            statement_contains(&ir, &|stmt| matches!(stmt, IrStatement::Case(_))),
            "{dialect} missing case statement"
        );
        assert!(
            statement_contains(&ir, &|stmt| matches!(stmt, IrStatement::Subshell(_))),
            "{dialect} missing subshell statement"
        );
        assert!(
            statement_contains(&ir, &|stmt| matches!(stmt, IrStatement::BraceGroup(_))),
            "{dialect} missing brace group"
        );
        let json = ir.canonical_serialize();
        let roundtrip = IrProgram::from_canonical_json(&json).unwrap();
        assert_eq!(ir, roundtrip);
    }

    // Bash/Zsh-only extensions and Zsh-only repeat loops.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        let ext = "function f() { [[ -f x ]] && (( count += 1 )); }\n\
                   select pick in a b; do echo \"$pick\"; done\n\
                   cat <<< hi\n\
                   cat <(printf hi)";
        let ir = parse_script(ext, dialect).unwrap();
        assert!(statement_contains(&ir, &|stmt| matches!(
            stmt,
            IrStatement::Function(_)
        )));
        assert!(statement_contains(&ir, &|stmt| matches!(
            stmt,
            IrStatement::Select(_)
        )));
        if dialect == ShellDialect::Bash {
            assert!(parse_script("repeat 3 do echo hi; done", dialect).is_err());
        }
    }

    for dialect in [ShellDialect::Sh, ShellDialect::Ash, ShellDialect::Dash] {
        for unsupported in [
            "function f { echo hi; }",
            "[[ -f x ]]",
            "cat <<< hi",
            "cat <(echo hi)",
            "select x in a b; do echo \"$x\"; done",
            "repeat 3 do echo hi; done",
        ] {
            assert!(
                parse_script(unsupported, dialect).is_err(),
                "{dialect} should reject `{unsupported}`"
            );
        }
        // In POSIX shells `(( ... ))` is two nested subshells, not an arithmetic command.
        let nested = parse_script("(( x += 1 ))", dialect).unwrap();
        assert!(!statement_contains(&nested, &|stmt| matches!(
            stmt,
            IrStatement::Arithmetic(_)
        )));
        assert!(statement_contains(&nested, &|stmt| matches!(
            stmt,
            IrStatement::Subshell(_)
        )));
    }

    let repeat = parse_script("repeat 3 do echo hi; done", ShellDialect::Zsh).unwrap();
    assert!(statement_contains(&repeat, &|stmt| matches!(
        stmt,
        IrStatement::Repeat(_)
    )));
    assert!(parse_script("repeat 3 do echo hi; done", ShellDialect::Bash).is_err());
}

#[test]
fn shell_dialect_supports_flavor_feature_matrix() {
    for dialect in [ShellDialect::Sh, ShellDialect::Ash, ShellDialect::Dash] {
        assert!(dialect.supports_posix_functions());
        assert!(dialect.supports_variables());
        assert!(dialect.supports_conditionals());
        assert!(dialect.supports_loops());
        assert!(!dialect.supports_function_keyword());
        assert!(!dialect.supports_extended_test());
        assert!(!dialect.supports_arithmetic_commands());
        assert!(!dialect.supports_process_substitution());
        assert!(!dialect.supports_here_strings());
        assert!(!dialect.supports_select());
        assert!(!dialect.supports_repeat());
    }
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        assert!(dialect.supports_posix_functions());
        assert!(dialect.supports_variables());
        assert!(dialect.supports_conditionals());
        assert!(dialect.supports_loops());
        assert!(dialect.supports_function_keyword());
        assert!(dialect.supports_extended_test());
        assert!(dialect.supports_arithmetic_commands());
        assert!(dialect.supports_process_substitution());
        assert!(dialect.supports_here_strings());
        assert!(dialect.supports_select());
    }
    assert!(!ShellDialect::Bash.supports_repeat());
    assert!(ShellDialect::Zsh.supports_repeat());
}

#[test]
fn command_tags_reach_intents_evaluation_and_cedar_denylist() {
    let lower = |script: &str, dialect: ShellDialect| {
        let syntax = parse_script(script, dialect).unwrap();
        lower_to_intent(&syntax, dialect)
    };

    let base64 = lower("base64 file.bin", ShellDialect::Sh);
    assert!(base64.intents[0].tags().contains(CommandTag::Encoding));
    assert!(base64.intents[0]
        .tags()
        .contains(CommandTag::FileOperations));
    assert!(!base64.intents[0].tags().contains(CommandTag::Cryptography));

    let openssl = lower(
        "openssl enc -base64 -in input.bin -out output.txt",
        ShellDialect::Sh,
    );
    assert!(openssl.intents[0].tags().contains(CommandTag::Cryptography));
    assert!(openssl.intents[0].tags().contains(CommandTag::Encoding));
    assert!(!openssl.intents[0].tags().contains(CommandTag::Network));

    let shell = lower("bash -c true", ShellDialect::Sh);
    assert!(shell.intents[0]
        .tag_names()
        .contains(&"programming_language_shells"));
    assert!(shell.intents[0].tag_names().contains(&"shell_builtins"));
    let ash = lower("ash -c true", ShellDialect::Sh);
    assert!(ash.intents[0]
        .tags()
        .contains(CommandTag::ProgrammingLanguageShells));

    let busybox_encoding = lower("busybox uuencode file.bin", ShellDialect::Sh);
    assert_eq!(
        busybox_encoding.intents[0].delegated_program.as_deref(),
        Some("uuencode")
    );
    assert!(busybox_encoding.intents[0]
        .tags()
        .contains(CommandTag::Encoding));

    let busybox_base64 = lower("busybox base64 file.bin", ShellDialect::Sh);
    assert_eq!(
        busybox_base64.intents[0].delegated_program.as_deref(),
        Some("base64")
    );
    assert!(busybox_base64.intents[0]
        .tags()
        .contains(CommandTag::Encoding));
    let busybox_base32 = lower("busybox base32 file.bin", ShellDialect::Sh);
    assert_eq!(
        busybox_base32.intents[0].delegated_program.as_deref(),
        Some("base32")
    );
    assert!(busybox_base32.intents[0]
        .tags()
        .contains(CommandTag::Encoding));

    let nested_wrapper = lower("env busybox uuencode file.bin", ShellDialect::Sh);
    assert_eq!(
        nested_wrapper.intents[0].delegated_program.as_deref(),
        Some("uuencode")
    );
    assert!(nested_wrapper.intents[0]
        .tags()
        .contains(CommandTag::SystemAdministration));
    assert!(nested_wrapper.intents[0]
        .tags()
        .contains(CommandTag::Encoding));

    let unknown_applet = lower(
        "busybox definitely-not-an-applet file.bin",
        ShellDialect::Sh,
    );
    assert_eq!(unknown_applet.intents[0].delegated_program, None);
    assert!(unknown_applet.intents[0].has_unknown());
    assert!(!unknown_applet.intents[0]
        .tags()
        .contains(CommandTag::Encoding));

    // Unknown BusyBox applets do not inherit modeled catalog behavior for the same name.
    let unknown_nested = lower("env busybox git status", ShellDialect::Sh);
    assert_eq!(
        unknown_nested.intents[0].delegated_program.as_deref(),
        Some("busybox")
    );
    assert!(unknown_nested.intents[0].has_unknown());
    assert!(!unknown_nested.intents[0]
        .tags()
        .contains(CommandTag::VersionControl));

    let unknown_git = lower("busybox git status", ShellDialect::Sh);
    assert!(unknown_git.intents[0].has_unknown());
    assert!(!unknown_git.intents[0]
        .tags()
        .contains(CommandTag::VersionControl));
    assert!(!unknown_git.intents[0]
        .tags()
        .contains(CommandTag::FileOperations));
    assert!(unknown_git.intents[0]
        .positional_args
        .contains(&"git".to_string()));
    assert!(unknown_git.intents[0]
        .positional_args
        .contains(&"status".to_string()));

    let unknown_redirect = lower("busybox nonexistent > out.txt", ShellDialect::Sh);
    assert!(unknown_redirect.intents[0].has_unknown());
    assert!(unknown_redirect.intents[0].has_file_write());
    assert!(unknown_redirect.intents[0]
        .affected_paths()
        .contains(&"out.txt".to_string()));

    // Repeated BusyBox dispatcher operands are consumed iteratively.
    let repeated_busybox = lower("busybox busybox base64 file.bin", ShellDialect::Sh);
    assert_eq!(
        repeated_busybox.intents[0].delegated_program.as_deref(),
        Some("base64")
    );
    assert!(repeated_busybox.intents[0]
        .tags()
        .contains(CommandTag::Encoding));
    let nested_repeated_busybox = lower("env busybox busybox base64 file.bin", ShellDialect::Sh);
    assert_eq!(
        nested_repeated_busybox.intents[0]
            .delegated_program
            .as_deref(),
        Some("base64")
    );
    assert!(nested_repeated_busybox.intents[0]
        .tags()
        .contains(CommandTag::SystemAdministration));
    assert!(nested_repeated_busybox.intents[0]
        .tags()
        .contains(CommandTag::Encoding));

    // Installer mode preserves the original flags/destination and models its write.
    let installer = lower("busybox --install -s /tmp/install", ShellDialect::Sh);
    assert_eq!(installer.intents[0].delegated_program, None);
    assert_eq!(installer.intents[0].primary_intent_name(), "write_files");
    assert!(installer.intents[0]
        .flags
        .contains(&"--install".to_string()));
    assert!(installer.intents[0]
        .positional_args
        .contains(&"/tmp/install".to_string()));
    assert!(installer.intents[0].has_file_write());
    assert!(installer.intents[0]
        .affected_paths()
        .contains(&"/tmp/install".to_string()));

    let installer_default = lower("busybox --install -s", ShellDialect::Sh);
    assert_eq!(
        installer_default.intents[0].primary_intent_name(),
        "write_files"
    );
    assert!(installer_default.intents[0].has_file_write());
    assert!(installer_default.intents[0].has_unknown());
    assert!(installer_default.intents[0]
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));

    let env_installer = lower("env busybox --install -s /tmp/install", ShellDialect::Sh);
    assert_eq!(
        env_installer.intents[0].delegated_program.as_deref(),
        Some("busybox")
    );
    assert_eq!(
        env_installer.intents[0].primary_intent_name(),
        "write_files"
    );
    assert!(!env_installer.intents[0]
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })));
    assert!(env_installer.intents[0].has_file_write());
    assert!(env_installer.intents[0]
        .affected_paths()
        .contains(&"/tmp/install".to_string()));
    assert!(env_installer.intents[0]
        .flags
        .contains(&"--install".to_string()));

    let dash_installer = lower("busybox --install -tools", ShellDialect::Sh);
    assert!(dash_installer.intents[0].has_file_write());
    assert!(dash_installer.intents[0]
        .affected_paths()
        .contains(&"-tools".to_string()));

    let delegated_install_flag = lower("busybox echo --install /tmp/install", ShellDialect::Sh);
    assert_eq!(
        delegated_install_flag.intents[0]
            .delegated_program
            .as_deref(),
        Some("echo")
    );
    assert!(!delegated_install_flag.intents[0].has_file_write());

    let qualified_echo = lower("/bin/echo hi", ShellDialect::Sh);
    assert_eq!(qualified_echo.intents[0].family, CoreutilFamily::External);
    assert!(!qualified_echo.intents[0]
        .tags()
        .contains(CommandTag::ShellBuiltins));
    assert!(qualified_echo.intents[0]
        .tags()
        .contains(CommandTag::Utilities));
    let bash_print = lower("print hi", ShellDialect::Bash);
    assert_eq!(bash_print.intents[0].family, CoreutilFamily::External);
    assert!(!bash_print.intents[0]
        .tags()
        .contains(CommandTag::ShellBuiltins));
    assert!(bash_print.intents[0].tags().contains(CommandTag::Utilities));
    let zsh_print = lower("print hi", ShellDialect::Zsh);
    assert_eq!(zsh_print.intents[0].family, CoreutilFamily::ShellBuiltin);
    assert!(zsh_print.intents[0]
        .tags()
        .contains(CommandTag::ShellBuiltins));
    let bash_which = lower("which ls", ShellDialect::Bash);
    assert_eq!(bash_which.intents[0].family, CoreutilFamily::External);
    assert!(bash_which.intents[0].tags().contains(CommandTag::Utilities));
    assert!(!bash_which.intents[0]
        .tags()
        .contains(CommandTag::ShellBuiltins));
    let qualified_which = lower("/usr/bin/which ls", ShellDialect::Sh);
    assert_eq!(qualified_which.intents[0].family, CoreutilFamily::External);
    assert!(qualified_which.intents[0]
        .tags()
        .contains(CommandTag::Utilities));

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.tags.contains("cryptography")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    assert!(
        engine
            .check("base64 file.bin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !engine
            .check(
                "openssl enc -base64 -in input.bin -out output.txt",
                ShellDialect::Sh
            )
            .unwrap()
            .allowed
    );
    let eval = engine
        .evaluate(
            "openssl enc -base64 -in input.bin -out output.txt",
            ShellDialect::Sh,
        )
        .unwrap();
    assert!(!eval.allowed);
    assert!(eval.commands[0].tags.contains(&"cryptography".to_string()));
    assert!(eval.commands[0].tags.contains(&"encoding".to_string()));

    let encoding_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.tags.contains("encoding")
        };
    "#;
    let encoding_engine = Abalone::from_cedar_policy(encoding_policy).unwrap();
    assert!(
        !encoding_engine
            .check("base64 file.bin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !encoding_engine
            .check("busybox uuencode file.bin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !encoding_engine
            .check("busybox base64 file.bin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !encoding_engine
            .check(
                "env openssl enc -base64 -in input.bin -out output.txt",
                ShellDialect::Sh
            )
            .unwrap()
            .allowed
    );
    assert!(
        encoding_engine
            .check("echo encoding", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    let system_admin_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.tags.contains("system_administration")
        };
    "#;
    let system_admin_engine = Abalone::from_cedar_policy(system_admin_policy).unwrap();
    assert!(
        !system_admin_engine
            .check("env busybox uuencode file.bin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        system_admin_engine
            .check("base64 file.bin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    let tag_permit_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.tags.contains("encoding")
        };
    "#;
    let tag_permit_engine = Abalone::from_cedar_policy(tag_permit_policy).unwrap();
    assert!(
        tag_permit_engine
            .check("base64 file.bin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !tag_permit_engine
            .check("ls -la", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
}
