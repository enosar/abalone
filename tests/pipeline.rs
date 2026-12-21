use abalone::{
    lower_to_intent, parse_script, Abalone, AbaloneError, CoreutilFamily, IntentKind, ShellDialect,
    ValidationSpec,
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
    assert!(matches!(
        intent.intents[0].kind,
        IntentKind::ReadFiles { .. }
    ));

    assert_eq!(intent.intents[1].program, "md5");
    assert_eq!(intent.intents[1].family, CoreutilFamily::BsdCoreutils);
    assert!(matches!(
        intent.intents[1].kind,
        IntentKind::ReadFiles { .. }
    ));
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
    let approved = engine
        .generate_safe_command(script, ShellDialect::Zsh)
        .expect("should approve and assemble");

    assert!(approved.intent_ir.has_conditionals);
    assert!(approved.intent_ir.has_pipes);
    assert!(approved.command.starts_with("if "));
    assert!(approved.command.contains("grep -i 'hello world' > out.log"));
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

    let err = engine
        .generate_safe_command("sudo rm -rf /tmp/x", ShellDialect::Bash)
        .unwrap_err();
    assert!(matches!(err, AbaloneError::RiskThresholdExceeded { .. }));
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
    assert!(matches!(
        res.intent_ir.intents[0].kind,
        IntentKind::ArbitraryExec { .. }
    ));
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

    let approved = permissive
        .generate_safe_command(script, ShellDialect::Zsh)
        .unwrap();
    assert!(approved.command.contains("for f in a.txt b.txt; do"));
    assert!(approved.command.contains("case \"$MODE\" in"));
    assert!(approved.command.contains("my_fn() {"));
    assert!(approved.command.contains("<(sort left.txt)"));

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
