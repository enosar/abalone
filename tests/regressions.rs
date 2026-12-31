use abalone::catalog::lookup_catalog_entry;
use abalone::{
    classify_network_target, lower_to_intent, parse_script, score_intent_program, Abalone,
    DynamicKind, Effect, IntentKind, NetworkTargetKind, ShellDialect, ValidationSpec,
};

fn lower(script: &str, dialect: ShellDialect) -> abalone::IntentProgram {
    let syntax = parse_script(script, dialect).unwrap();
    lower_to_intent(&syntax, dialect)
}

#[test]
fn parser_hardening_and_structural_parameter_modifiers() {
    for bad in [
        "[[ -n x ; ]]",
        "[[ foo ; bar ]]",
        "repeat \"$COUNT\" do echo hi; done",
        "repeat $COUNT do echo hi; done",
    ] {
        assert!(
            parse_script(bad, ShellDialect::Bash).is_err(),
            "expected Bash parse error for {bad:?}"
        );
    }
    for bad in [
        "repeat \"$COUNT\" do echo hi; done",
        "repeat $COUNT do echo hi; done",
    ] {
        assert!(
            parse_script(bad, ShellDialect::Sh).is_err(),
            "expected POSIX parse error for {bad:?}"
        );
    }
    assert!(parse_script("repeat \"$COUNT\" do echo hi; done", ShellDialect::Zsh).is_ok());

    let modified = parse_script("echo ${VAR:-$(rm /tmp/x)}", ShellDialect::Bash).unwrap();
    let dynamic = modified.collect_dynamic_expressions();
    assert!(dynamic
        .iter()
        .any(|d| matches!(d.kind, DynamicKind::CommandSubstitution)));
    let lowered = lower_to_intent(&modified, ShellDialect::Bash);
    assert!(lowered.intents.iter().any(|intent| {
        intent.program == "rm"
            && intent
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::DeleteFiles { .. }))
    }));

    let deny_delete = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("delete_files")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(deny_delete)).unwrap();
    assert!(
        !engine
            .check("echo ${VAR:-$(rm /tmp/x)}", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
    assert!(
        engine
            .check("echo ${VAR:-fallback}", ShellDialect::Bash)
            .unwrap()
            .allowed
    );

    let forbid_sub = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_command_sub
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(forbid_sub)).unwrap();
    assert!(
        !engine
            .check("echo ${VAR:-$(echo hi)}", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
    assert!(
        engine
            .check("echo ${VAR:-fallback}", ShellDialect::Bash)
            .unwrap()
            .allowed
    );

    let function_if = lower(
        "function f if ! touch marker; then echo ok; fi; f",
        ShellDialect::Bash,
    );
    assert!(
        function_if
            .intents
            .iter()
            .all(|intent| intent.program != "!"),
        "bang must not lower as a command: {function_if:?}"
    );
    let touch = function_if
        .intents
        .iter()
        .find(|intent| intent.program == "touch")
        .expect("nested touch command should lower");
    assert_eq!(touch.positional_args, vec!["marker".to_string()]);
    assert!(touch.has_file_write());
    assert!(touch.effects.iter().any(|effect| matches!(
        effect,
        Effect::FileWrite { paths, .. } if paths.contains(&"marker".to_string())
    )));
    assert!(touch.affected_paths().contains(&"marker".to_string()));
}

#[test]
fn wrapper_delegation_and_redirect_semantics() {
    let env_u = lower("env -u echo rm /tmp/x", ShellDialect::Sh);
    assert_eq!(env_u.intents[0].primary_intent_name(), "delete_files");
    assert!(env_u.intents[0].env_keys.is_empty());
    assert!(!env_u.intents[0]
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::EnvMutation { .. })));

    let env_sed = lower("env -- sed -i 's/a/b/' file.txt", ShellDialect::Sh);
    assert!(env_sed.intents[0].has_file_write());
    assert!(env_sed.intents[0].flags.contains(&"-i".to_string()));

    let env_assigned = lower("env FOO=1 rm /tmp/x", ShellDialect::Sh);
    let cmd = &env_assigned.intents[0];
    assert!(cmd.has_file_delete());
    assert_eq!(cmd.env_keys, vec!["FOO"]);
    assert!(cmd
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::VariableAssignment)));
    let env_keys: Vec<&String> = cmd
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::EnvMutation { keys } => Some(keys.iter()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(env_keys, vec!["FOO"]);

    let env_split = lower("env -S \"rm -rf /tmp/x\"", ShellDialect::Sh);
    assert!(env_split.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })));

    let direct = score_intent_program(&lower("rm -rf /tmp/x", ShellDialect::Sh));
    let wrapped = score_intent_program(&lower("busybox rm -rf /tmp/x", ShellDialect::Sh));
    assert_eq!(wrapped.score(), direct.score());
    assert_eq!(wrapped.score(), 99);

    let combined = lower("echo hi >& out.txt", ShellDialect::Bash);
    let cmd = &combined.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"out.txt".to_string()));
    let dup = lower("echo hi 2>&1", ShellDialect::Bash);
    assert!(!dup.intents[0].has_file_write());
    let close = lower("echo hi >&-", ShellDialect::Bash);
    assert!(!close.intents[0].has_file_write());

    let read_only = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            ["read_files"].containsAll(context.intents)
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(read_only)).unwrap();
    let redirect_only_read = engine
        .check("{ cat; } < in.txt", ShellDialect::Bash)
        .unwrap();
    assert!(
        redirect_only_read.allowed,
        "{:?}",
        redirect_only_read.violations
    );
    let lowered = lower("{ cat; } < in.txt", ShellDialect::Bash);
    let synthetic = lowered
        .intents
        .iter()
        .find(|intent| intent.program == ":redirect")
        .unwrap();
    assert_eq!(synthetic.family, abalone::CoreutilFamily::ShellBuiltin);
    assert!(synthetic
        .intents
        .iter()
        .all(|kind| matches!(kind, IntentKind::ReadFiles { .. })));

    let case_sub = lower("case x in $(rm /tmp/x)) echo ok;; esac", ShellDialect::Bash);
    assert!(case_sub.intents.iter().any(|intent| {
        intent.program == "rm"
            && intent
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::DeleteFiles { .. }))
    }));
    let no_delete = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("delete_files")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_delete)).unwrap();
    assert!(
        !engine
            .check("case x in $(rm /tmp/x)) echo ok;; esac", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
}

#[test]
fn git_network_options_and_catalog_classification() {
    let git_show = lower("git remote show origin", ShellDialect::Sh);
    assert!(git_show.intents[0].has_network_effect());
    let git_show_offline = lower("git remote show -n origin", ShellDialect::Sh);
    assert!(!git_show_offline.intents[0].has_network_effect());

    let git_add_fetch = lower(
        "git remote add -f origin https://example.com/repo.git",
        ShellDialect::Sh,
    );
    assert!(git_add_fetch.intents[0].has_network_effect());
    assert!(git_add_fetch.intents[0].has_file_write());
    assert!(git_add_fetch.intents[0]
        .network_domains()
        .contains(&"example.com".to_string()));

    let git_diff_out = lower("git diff --output=/tmp/result", ShellDialect::Sh);
    assert!(git_diff_out.intents[0].has_file_write());
    assert!(git_diff_out.intents[0]
        .affected_paths()
        .contains(&"/tmp/result".to_string()));

    let git_credentialed = lower(
        "git clone https://user:password@example.com/repo.git?token=secret",
        ShellDialect::Sh,
    );
    let cmd = &git_credentialed.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let eval = engine
        .evaluate(
            "git clone https://user:password@example.com/repo.git?token=secret",
            ShellDialect::Sh,
        )
        .unwrap();
    let actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!actions.contains("user:password"));
    assert!(!actions.contains("token=secret"));

    let url_opt = lower("curl --url https://blocked.example/file", ShellDialect::Sh);
    assert!(url_opt.intents[0]
        .network_domains()
        .contains(&"blocked.example".to_string()));
    let url_opt_eq = lower("curl --url=https://blocked.example/file", ShellDialect::Sh);
    assert!(url_opt_eq.intents[0]
        .network_domains()
        .contains(&"blocked.example".to_string()));

    let dig_q = lower("dig -q blocked.example", ShellDialect::Sh);
    assert!(dig_q.intents[0]
        .network_domains()
        .contains(&"blocked.example".to_string()));
    let dig_x = lower("dig -x 192.0.2.1", ShellDialect::Sh);
    assert!(dig_x.intents[0]
        .network_ip_addresses()
        .contains(&"192.0.2.1".to_string()));

    let duplicate = lower("curl -o blocked.example blocked.example", ShellDialect::Sh);
    assert!(duplicate.intents[0].has_file_write());
    assert!(duplicate.intents[0]
        .network_domains()
        .contains(&"blocked.example".to_string()));

    let cluster_o = lower(
        "curl -sLo out.txt https://example.com/file",
        ShellDialect::Sh,
    );
    assert!(cluster_o.intents[0].has_file_write());
    assert!(cluster_o.intents[0]
        .affected_paths()
        .contains(&"out.txt".to_string()));
    let cluster_o_remote = lower("curl -sLO https://example.com/file.txt", ShellDialect::Sh);
    assert!(cluster_o_remote.intents[0].has_file_write());
    assert!(cluster_o_remote.intents[0]
        .affected_paths()
        .contains(&"file.txt".to_string()));

    let sort_out = lower("sort -o out.txt input.txt", ShellDialect::Sh);
    assert!(sort_out.intents[0].has_file_write());
    assert!(sort_out.intents[0]
        .affected_paths()
        .contains(&"out.txt".to_string()));
    let shuf_out = lower("shuf --output=out.txt input.txt", ShellDialect::Sh);
    assert!(shuf_out.intents[0].has_file_write());
    let uniq_out = lower("uniq input.txt out.txt", ShellDialect::Sh);
    assert!(uniq_out.intents[0].has_file_write());
    assert!(uniq_out.intents[0]
        .affected_paths()
        .contains(&"out.txt".to_string()));

    for (script, dialect) in [
        ("add-shell /etc/shells", ShellDialect::Sh),
        ("remove-shell /etc/shells", ShellDialect::Sh),
    ] {
        assert!(lower(script, dialect).intents[0].has_file_write());
    }
    for (script, dialect) in [
        ("pscan blocked.example", ShellDialect::Sh),
        ("ztcp blocked.example", ShellDialect::Zsh),
        ("certbot --standalone", ShellDialect::Sh),
        ("apt-get update", ShellDialect::Sh),
    ] {
        assert!(lower(script, dialect).intents[0].has_network_effect());
    }

    let ssh_bind = lower(
        "ssh -L 127.0.0.1:8080:internal.example:80 bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_bind.intents[0];
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&80) && ports.contains(&22) && !ports.contains(&8080)
    )));
    assert!(cmd
        .network_domains()
        .contains(&"internal.example".to_string()));
    assert!(cmd
        .network_domains()
        .contains(&"bastion.example".to_string()));

    for script in [
        "docker run -p 127.0.0.1:8080:80 nginx",
        "docker run --publish=8080:80 nginx",
    ] {
        let docker = lower(script, ShellDialect::Sh);
        let cmd = &docker.intents[0];
        assert!(cmd.has_network_listen(), "{script}");
        assert!(cmd.effects.iter().any(|effect| matches!(
            effect,
            Effect::PortBind { ports } if ports == &vec![8080]
        )));
        assert!(cmd.effects.iter().any(|effect| matches!(
            effect,
            Effect::Network { ports, .. } if ports == &vec![80]
        )));
    }

    let socat = lower("socat TCP-LISTEN:8080 TCP:example.com:80", ShellDialect::Sh);
    assert_eq!(socat.intents[0].network_domains(), vec!["example.com"]);
    assert!(socat.intents[0].effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(socat.intents[0].effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports == &vec![80]
    )));

    for script in ["nmap blocked.example", "ssh-keyscan blocked.example"] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(
            lowered.intents[0]
                .network_domains()
                .contains(&"blocked.example".to_string()),
            "{script}"
        );
    }
    let curl_bare = lower("curl example.com/path", ShellDialect::Sh);
    assert!(curl_bare.intents[0].affected_ports().contains(&80));

    assert_eq!(lookup_catalog_entry("mkfs.minix").unwrap().base_risk, 85);
    assert_eq!(lookup_catalog_entry("mkfs.vfat").unwrap().base_risk, 85);
}

#[test]
fn final_review_parser_wrappers_redirects_and_cedar_fixes() {
    // UTF-8 modifier error positions are safely rebased and never split a scalar.
    let err = parse_script("echo ${X:-é'}", ShellDialect::Bash).unwrap_err();
    if let Some(span) = err.span {
        assert!("echo ${X:-é'}".is_char_boundary(span.start));
        assert!("echo ${X:-é'}".is_char_boundary(span.end));
    }
    if let Some(pos) = err.position {
        assert!("echo ${X:-é'}".is_char_boundary(pos));
    }

    // Outer modifier operator is recognized immediately after the parameter name,
    // and POSIX non-colon operators expose nested changes.
    let nested = lower("echo ${X:+$(rm /tmp/a)${Y:-fallback}}", ShellDialect::Bash);
    assert!(nested.intents.iter().any(|intent| intent.program == "rm"
        && intent
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::DeleteFiles { .. }))));
    let non_colon = lower("echo ${VAR-$(rm /tmp/b)}", ShellDialect::Bash);
    assert!(non_colon.intents.iter().any(|intent| intent.program == "rm"
        && intent
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::DeleteFiles { .. }))));

    // Assignments after `--` are consumed, nested and attached -S are arbitrary exec,
    // busybox-mediated env assignments preserve VariableAssignment, and credentials
    // from env assignments do not enter risk reasons.
    let env_dd = lower("env -- KEY=marker printf ok", ShellDialect::Sh);
    let cmd = &env_dd.intents[0];
    assert_eq!(cmd.env_keys, vec!["KEY"]);
    assert!(cmd
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::VariableAssignment)));
    assert!(!score_intent_program(&env_dd)
        .factors
        .iter()
        .any(|factor| factor.reason.contains("marker")));

    let env_after_dd = lower("env -- FOO=1 rm /tmp/x", ShellDialect::Sh);
    assert!(env_after_dd.intents[0].has_file_delete());
    assert_eq!(env_after_dd.intents[0].env_keys, vec!["FOO"]);

    for script in [
        "env -S'rm -rf /'",
        "env env -S \"rm -rf /\"",
        "busybox env -S \"rm -rf /\"",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            cmd.intents
        );
        assert!(score_intent_program(&lowered).score() >= 50, "{script}");
    }

    let busybox_env = lower("busybox env FOO=1 printf ok", ShellDialect::Sh);
    assert_eq!(busybox_env.intents[0].env_keys, vec!["FOO"]);
    assert!(busybox_env.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::VariableAssignment)));

    // Cedar context exposes delegated program identity explicitly.
    let delegated_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.program == "env" && context.delegated_program == "rm"
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(delegated_policy)).unwrap();
    assert!(
        engine
            .check("env rm /tmp/x", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !engine
            .check("env printf ok", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(!engine.check("rm /tmp/x", ShellDialect::Sh).unwrap().allowed);

    // Literal executable named :redirect is not privileged as synthetic.
    let literal_redirect = lower("./:redirect < in.txt", ShellDialect::Sh);
    let cmd = &literal_redirect.intents[0];
    assert_eq!(cmd.family, abalone::CoreutilFamily::External);
    assert!(cmd
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ExternalCommand)));
    assert!(score_intent_program(&literal_redirect).score() >= 40);
    let read_only = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            ["read_files"].containsAll(context.intents)
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(read_only)).unwrap();
    assert!(
        !engine
            .check("./:redirect < in.txt", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    for script in ["{ cat; } 2>&1", "{ cat; } >&-"] {
        let lowered = lower(script, ShellDialect::Bash);
        assert!(lowered
            .intents
            .iter()
            .all(|intent| intent.program != ":redirect"));
        assert!(lowered.intents.iter().all(|intent| !intent
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::ExternalCommand))));
    }
    let closed_stdout = Abalone::new(ValidationSpec::from_policy(read_only)).unwrap();
    assert!(
        closed_stdout
            .check("{ cat; } 2>&1", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
}

#[test]
fn final_review_download_options_network_and_catalog_fixes() {
    // Download target derivation never treats credential option values as paths.
    let credentials = ["alice", "secret.example"].join(":");
    let credential_script = format!(
        "curl {} {credentials} -O https://example.com/file.txt",
        "-u"
    );
    let curl_cred = lower(&credential_script, ShellDialect::Sh);
    let cmd = &curl_cred.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"file.txt".to_string()));
    assert!(!cmd.affected_paths().contains(&credentials));
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let eval = engine
        .evaluate(&credential_script, ShellDialect::Sh)
        .unwrap();
    let actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!actions.contains("alice"));
    assert!(!actions.contains("secret.example"));

    let curl_url_remote = lower("curl --url=https://example.com/file -O", ShellDialect::Sh);
    assert!(curl_url_remote.intents[0].has_file_write());
    let pass_script = format!("curl {} {credentials} -O example.com", "-u");
    let curl_pass_remote = lower(&pass_script, ShellDialect::Sh);
    assert!(!curl_pass_remote.intents[0]
        .affected_paths()
        .contains(&credentials));

    // Clustered sort/shuf output options are recognized.
    let sort_cluster = lower("sort -ro out.txt input.txt", ShellDialect::Sh);
    assert!(sort_cluster.intents[0].has_file_write());
    assert!(sort_cluster.intents[0]
        .affected_paths()
        .contains(&"out.txt".to_string()));
    let shuf_cluster = lower("shuf -ro out.txt input.txt", ShellDialect::Sh);
    assert!(shuf_cluster.intents[0].has_file_write());
    assert!(shuf_cluster.intents[0]
        .affected_paths()
        .contains(&"out.txt".to_string()));

    // Boolean -p on wget/scp must not consume the following destination.
    let wget_page = lower("wget -p https://blocked.example/file", ShellDialect::Sh);
    assert!(wget_page.intents[0]
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(wget_page.intents[0].affected_ports().contains(&443));
    let scp_preserve = lower("scp -p file.txt user@host.example:/tmp/", ShellDialect::Sh);
    assert!(scp_preserve.intents[0]
        .network_domains()
        .contains(&"host.example".to_string()));

    // --url without scheme retains host/domain and default port.
    let url_bare = lower("curl --url=blocked.example/path", ShellDialect::Sh);
    assert!(url_bare.intents[0]
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(url_bare.intents[0].affected_ports().contains(&80));
    let bare_ip = lower("curl 192.0.2.10", ShellDialect::Sh);
    assert!(bare_ip.intents[0]
        .network_ip_addresses()
        .contains(&"192.0.2.10".to_string()));
    assert!(bare_ip.intents[0].affected_ports().contains(&80));

    // Socat TCP4-LISTEN and Docker global options still detect bind/remote ports.
    let socat4 = lower(
        "socat TCP4-LISTEN:8080 TCP:blocked.example:443",
        ShellDialect::Sh,
    );
    let cmd = &socat4.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports == &vec![443]
    )));
    let docker_global = lower(
        "docker --host tcp://daemon.example:2375 run -p 127.0.0.1:8080:80 nginx",
        ShellDialect::Sh,
    );
    let cmd = &docker_global.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&80)
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&2375)
    )));

    // Git pathspecs containing @ after -- are local delete targets.
    let git_rm = lower("git rm -- report@2026.txt", ShellDialect::Sh);
    assert!(git_rm.intents[0].has_file_delete());
    assert!(git_rm.intents[0]
        .affected_paths()
        .contains(&"report@2026.txt".to_string()));

    // Catalog: strings/stat read files; setcap modifies metadata with privilege risk.
    let strings = lookup_catalog_entry("strings").unwrap();
    assert!(strings
        .intents
        .iter()
        .any(|intent| matches!(intent, abalone::catalog::CatalogIntent::ReadFiles)));
    let stat = lookup_catalog_entry("stat").unwrap();
    assert!(stat
        .intents
        .iter()
        .any(|intent| matches!(intent, abalone::catalog::CatalogIntent::ReadFiles)));
    let setcap = lookup_catalog_entry("setcap").unwrap();
    assert!(setcap.base_risk >= 50);
    assert!(setcap
        .intents
        .iter()
        .any(|intent| matches!(intent, abalone::catalog::CatalogIntent::ModifyFiles)));
    assert!(setcap
        .intents
        .iter()
        .any(|intent| matches!(intent, abalone::catalog::CatalogIntent::PrivilegeEscalation)));
}

#[test]
fn review3_parser_env_download_and_find_fixes() {
    // Nested substitution errors rebase through modifiers with correct spans.
    let nested_err_input = "echo ${X:-é$(x<<<y)}";
    let err = parse_script(nested_err_input, ShellDialect::Sh).unwrap_err();
    let span = err.span.expect("nested parse error span");
    assert!(nested_err_input.is_char_boundary(span.start));
    assert!(nested_err_input.is_char_boundary(span.end));
    assert!(span.start > "echo ${X:-é".len());
    assert_eq!(span.column as usize, span.start + 1);

    // Multi-digit positional parameter names parse modifiers and expose nested commands.
    let positional_mod = "echo ${10:-$(rm /tmp/x)}";
    let parsed = parse_script(positional_mod, ShellDialect::Bash).unwrap();
    assert!(parsed
        .collect_dynamic_expressions()
        .iter()
        .any(|d| matches!(d.kind, DynamicKind::CommandSubstitution)));
    let lowered = lower(positional_mod, ShellDialect::Bash);
    assert!(lowered.intents.iter().any(|intent| intent.program == "rm"
        && intent
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::DeleteFiles { .. }))));
    assert!(parse_script("echo ${10}", ShellDialect::Bash).is_ok());
    let forbid_sub = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_command_sub
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(forbid_sub)).unwrap();
    assert!(
        !engine
            .check(positional_mod, ShellDialect::Bash)
            .unwrap()
            .allowed
    );

    // Deeply nested modifier expansions are rejected by the parser budget.
    let deep = format!("echo {}{}{}", "${X:-".repeat(100), "v", "}".repeat(100));
    assert!(parse_script(&deep, ShellDialect::Bash).is_err());

    // Clustered env options consume operands correctly and ambiguous clusters are
    // conservatively classified as arbitrary execution.
    let env_cluster = lower("env -iu printf /bin/rm /tmp/x", ShellDialect::Sh);
    let cmd = &env_cluster.intents[0];
    assert_eq!(cmd.delegated_program.as_deref(), Some("rm"));
    assert!(cmd.has_file_delete());
    assert!(cmd.env_keys.is_empty());

    for script in ["env -iS'rm /tmp/x' echo", "env -Z echo"] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            cmd.intents
        );
        assert!(score_intent_program(&lowered).score() >= 50, "{script}");
    }
    let delegated_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.delegated_program == "rm"
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(delegated_policy)).unwrap();
    assert!(
        engine
            .check("env -iu printf /bin/rm /tmp/x", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !engine
            .check("env printf ok", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // Implicit download filenames use parsed URL operands and preserve mixed writes.
    let credentials = ["alice", "secret.example"].join(":");
    let url_credential_script = format!(
        "curl -O --url=https://example.test/file.txt {} {credentials}",
        "-u"
    );
    let curl_url = lower(&url_credential_script, ShellDialect::Sh);
    let cmd = &curl_url.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"file.txt".to_string()));
    assert!(!cmd.affected_paths().contains(&credentials));
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains("alice"));
    assert!(!actions.contains("secret.example"));

    let mixed = lower(
        "curl -o - https://one.example/a -O https://two.example/b.txt",
        ShellDialect::Sh,
    );
    let cmd = &mixed.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"b.txt".to_string()));
    assert!(!cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));

    let numeric_credentials = ["alice", "1234"].join(":");
    let numeric_script = format!("curl {} {} https://example.com", "-u", numeric_credentials);
    let numeric = lower(&numeric_script, ShellDialect::Sh);
    let cmd = &numeric.intents[0];
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(!cmd.affected_ports().contains(&1234));

    // BusyBox-mediated env assignments stay assignment-only in mutation effects.
    let user = ["al", "ice"].concat();
    let secret = ["sec", "ret"].concat();
    let secret_url = format!("https://{user}:{secret}@example.com/file.txt");
    let busybox_env_script = format!("busybox env FOO=1 wget {secret_url}");
    let busybox_env = lower(&busybox_env_script, ShellDialect::Sh);
    let cmd = &busybox_env.intents[0];
    assert_eq!(cmd.env_keys, vec!["FOO"]);
    let env_keys: Vec<&String> = cmd
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::EnvMutation { keys } => Some(keys.iter()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(env_keys, vec!["FOO"]);
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(&user));
    assert!(!actions.contains(&secret));

    // Output option terminators are respected.
    let sort_term = lower("sort -- -o out.txt", ShellDialect::Sh);
    assert!(!sort_term.intents[0].has_file_write());

    // Find predicates remain effective after `--` and include write/exec predicates.
    for script in [
        "find . -- -delete",
        "find . -- -okdir rm",
        "find . -fprintf out.txt %p",
        "find . -- -fprint report.txt",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.intents
                .iter()
                .any(|kind| !matches!(kind, IntentKind::ReadFiles { .. })),
            "{script}: {:?}",
            cmd.intents
        );
    }
    let read_only = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            ["read_files"].containsAll(context.intents)
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(read_only)).unwrap();
    assert!(
        engine
            .check("find . -name '*.txt'", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    for script in [
        "find . -- -delete",
        "find . -- -okdir rm",
        "find . -fprintf out.txt %p",
    ] {
        assert!(
            !engine.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
    }
}

#[test]
fn review3_network_git_catalog_and_redirect_fixes() {
    // Special Bash network redirects are network intents, not file writes.
    let dev_tcp = lower("echo hi > /dev/tcp/blocked.example/443", ShellDialect::Bash);
    let cmd = &dev_tcp.intents[0];
    assert!(cmd.has_network_send());
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&443));
    assert!(!cmd.has_file_write());
    let dev_udp = lower("cat < /dev/udp/192.0.2.1/53", ShellDialect::Bash);
    let cmd = &dev_udp.intents[0];
    assert!(cmd.has_network_receive());
    assert!(cmd
        .network_ip_addresses()
        .contains(&"192.0.2.1".to_string()));
    assert!(cmd.affected_ports().contains(&53));
    let no_network_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_network
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_network_policy)).unwrap();
    for script in [
        "echo hi > /dev/tcp/blocked.example/443",
        "{ echo hi; } > /dev/tcp/blocked.example/80",
    ] {
        assert!(
            !engine.check(script, ShellDialect::Bash).unwrap().allowed,
            "{script}"
        );
    }
    assert!(
        engine
            .check("echo hi > out.txt", ShellDialect::Bash)
            .unwrap()
            .allowed
    );

    // url authority wins over at-signs in paths.
    let path_at = lower(
        "curl blocked.example/path@allowed.example",
        ShellDialect::Sh,
    );
    let cmd = &path_at.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(!cmd
        .network_domains()
        .contains(&"allowed.example".to_string()));
    assert_eq!(
        classify_network_target("[2001:db8::1]:443"),
        NetworkTargetKind::IpAddress
    );

    // Listener bind ports stay separate from destination ports.
    let httpd = lower("httpd -p 8080", ShellDialect::Sh);
    let cmd = &httpd.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().all(|effect| !matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&8080)
    )));

    // Clustered SSH forwarding and Docker publication options are recognized.
    let ssh_cluster = lower(
        "ssh -NL 8080:internal.example:80 bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_cluster.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&80) && ports.contains(&22) && !ports.contains(&8080)
    )));
    assert!(cmd
        .network_domains()
        .contains(&"internal.example".to_string()));
    assert!(cmd
        .network_domains()
        .contains(&"bastion.example".to_string()));

    let docker_cluster = lower("docker run -dp 8080:80 nginx", ShellDialect::Sh);
    let cmd = &docker_cluster.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports == &vec![80]
    )));
    let docker_all = lower("docker run -P nginx", ShellDialect::Sh);
    let cmd = &docker_all.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { listen, .. } if *listen
    )));
    let docker_after_image = lower("docker run nginx -p 9999:80", ShellDialect::Sh);
    assert!(!docker_after_image.intents[0].has_network_listen());

    let socat_udp = lower(
        "socat UDP4-LISTEN:8080 UDP:blocked.example:53",
        ShellDialect::Sh,
    );
    let cmd = &socat_udp.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&53) && !ports.contains(&8080)
    )));

    // Git commands preserve remote-vs-local semantics and redaction.
    let git_ls = lower("git ls-remote -- report.txt", ShellDialect::Sh);
    let cmd = &git_ls.intents[0];
    assert!(!cmd.affected_paths().contains(&"report.txt".to_string()));
    assert!(cmd.intents.iter().all(|kind| !matches!(
        kind,
        IntentKind::ReadFiles { .. } | IntentKind::WriteFiles { .. }
    )));
    let user = ["al", "ice"].concat();
    let secret = ["sec", "ret"].concat();
    let clone_script = format!("git clone https://{user}:{secret}@example.com");
    let clone = lower(&clone_script, ShellDialect::Sh);
    let cmd = &clone.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(&user));
    assert!(!actions.contains(&secret));
    let git_diff_term = lower("git diff -- --output=report", ShellDialect::Sh);
    assert!(!git_diff_term.intents[0].has_file_write());
    let submodule = lower(
        "git submodule add https://blocked.example/repo.git",
        ShellDialect::Sh,
    );
    let cmd = &submodule.intents[0];
    assert!(cmd.has_network_effect());
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));

    let git_rm = lower("git rm -- report@2026.txt", ShellDialect::Sh);
    assert!(git_rm.intents[0]
        .describe_actions()
        .join(" ")
        .contains("report@2026.txt"));

    // Execution-capable and mutating utilities are not read/inspect-only.
    for name in ["awk", "gawk", "enable", "zmodload"] {
        let entry = lookup_catalog_entry(name).unwrap();
        assert!(entry
            .intents
            .iter()
            .any(|intent| matches!(intent, abalone::catalog::CatalogIntent::ArbitraryExec)));
    }
    let sysctl = lookup_catalog_entry("sysctl").unwrap();
    assert!(sysctl
        .intents
        .iter()
        .any(|intent| matches!(intent, abalone::catalog::CatalogIntent::ModifyFiles)));
    assert!(sysctl
        .intents
        .iter()
        .any(|intent| matches!(intent, abalone::catalog::CatalogIntent::PrivilegeEscalation)));
}

#[test]
fn final_review_parser_download_and_settlement_fixes() {
    // Alternate Zsh repeat bodies are depth-bounded.
    let deep_repeat = format!("{}echo hi", "repeat 1 ".repeat(100));
    assert!(parse_script(&deep_repeat, ShellDialect::Zsh).is_err());

    // Modifiers inside double quotes preserve enclosing quote context.
    let quoted_modifier = r#"echo "${X:-'$(touch marker)'}""#;
    let parsed = parse_script(quoted_modifier, ShellDialect::Bash).unwrap();
    assert!(parsed
        .collect_dynamic_expressions()
        .iter()
        .any(|d| matches!(d.kind, DynamicKind::CommandSubstitution)));
    let lowered = lower(quoted_modifier, ShellDialect::Bash);
    assert!(lowered
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));
    let forbid_sub = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_command_sub
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(forbid_sub)).unwrap();
    assert!(
        !engine
            .check(quoted_modifier, ShellDialect::Bash)
            .unwrap()
            .allowed
    );

    // Unsupported dynamic braced forms are rejected instead of hiding substitutions.
    for rejected in [
        "echo ${arr[$(rm /tmp/x)]}",
        "echo ${VAR/$(rm /tmp/x)/replacement}",
    ] {
        assert!(
            parse_script(rejected, ShellDialect::Bash).is_err(),
            "{rejected}"
        );
    }

    // Curl credential-bearing options never enter targets, ports, or action text.
    let token = ["sec", "ret.example"].concat();
    let credentials = ["alice", "secret.example"].join(":");
    let curl_secret_script = format!(
        "curl --oauth2-bearer {token} --proxy-user {credentials} -O https://example.com/file.txt"
    );
    let curl_secret = lower(&curl_secret_script, ShellDialect::Sh);
    let cmd = &curl_secret.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"file.txt".to_string()));
    assert_eq!(cmd.network_domains(), vec!["example.com"]);
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(&token));
    assert!(!actions.contains("alice"));
    assert!(!actions.contains("secret"));

    // Userinfo is isolated to the authority before any path at-sign.
    let path_at_userinfo = lower(
        "curl user@blocked.example/path@allowed.example",
        ShellDialect::Sh,
    );
    let domains = path_at_userinfo.intents[0].network_domains();
    assert!(domains.contains(&"blocked.example".to_string()));
    assert!(!domains.contains(&"allowed.example".to_string()));

    // Option operands are consumed before output switch scanning.
    let dash_operand = lower("curl -A -- -o result https://example.com", ShellDialect::Sh);
    assert!(dash_operand.intents[0].has_file_write());
    assert!(dash_operand.intents[0]
        .affected_paths()
        .contains(&"result".to_string()));
    let crafted = format!("{}{}", "-oalice", ":secret");
    let crafted_script = format!("curl {} '{}' https://example.com", "-u", crafted);
    let crafted_lower = lower(&crafted_script, ShellDialect::Sh);
    assert!(!crafted_lower.intents[0].has_file_write());
    let actions = crafted_lower.intents[0].describe_actions().join(" ");
    assert!(!actions.contains("alice"));
    assert!(!actions.contains("secret"));

    // Bare-host wget transfers still emit writes.
    let bare_wget = lower("wget example.com", ShellDialect::Sh);
    assert!(bare_wget.intents[0].has_file_write());

    // Duplicate and per-transfer curl output modes are preserved.
    let duplicate = lower(
        "curl -o out https://example.com/a.txt -O https://example.com/a.txt",
        ShellDialect::Sh,
    );
    let paths = duplicate.intents[0].affected_paths();
    assert!(paths.contains(&"out".to_string()));
    assert!(paths.contains(&"a.txt".to_string()));

    let single_o = lower(
        "curl -O https://example.com/a.txt https://example.com/b.txt",
        ShellDialect::Sh,
    );
    let paths = single_o.intents[0].affected_paths();
    assert!(paths.contains(&"a.txt".to_string()));
    assert!(!paths.contains(&"b.txt".to_string()));

    let all_o = lower(
        "curl --remote-name-all https://example.com/a.txt https://example.com/b.txt",
        ShellDialect::Sh,
    );
    let paths = all_o.intents[0].affected_paths();
    assert!(paths.contains(&"a.txt".to_string()));
    assert!(paths.contains(&"b.txt".to_string()));

    // Other option operands cannot become ports or listener destinations.
    let wget_prefix = lower("wget -P 1234 https://example.com/file", ShellDialect::Sh);
    assert!(!wget_prefix.intents[0].affected_ports().contains(&1234));
    let httpd_addr = lower("httpd -p 127.0.0.1:8080", ShellDialect::Sh);
    let cmd = &httpd_addr.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().all(|effect| !matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&8080)
    )));
    assert!(!cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("8080")));

    // Clustered SSH transport options and Docker publication edge cases.
    let ssh_port = lower("ssh -Np2222 bastion.example", ShellDialect::Sh);
    assert!(ssh_port.intents[0].affected_ports().contains(&2222));
    assert!(!ssh_port.intents[0].affected_ports().contains(&22));

    for (script, expect_listen) in [
        ("docker container run -p 8080:80 nginx", true),
        ("docker run --runtime runc -p 8080:80 nginx", true),
        ("docker run --publish-all=false nginx", false),
        ("docker run --publish-all=true nginx", true),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert_eq!(
            lowered.intents[0].has_network_listen(),
            expect_listen,
            "{script}"
        );
    }
    let docker_range = lower("docker run -p 8080-8081:80-81 nginx", ShellDialect::Sh);
    let cmd = &docker_range.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080, 8081]
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports == &vec![80, 81]
    )));

    let socat_udp = lower(
        "socat UDP4-LISTEN:8080 UDP4:blocked.example:53",
        ShellDialect::Sh,
    );
    let cmd = &socat_udp.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&53) && !ports.contains(&8080)
    )));
}

#[test]
fn final_review_find_sed_git_and_redirect_settlement() {
    // GNU find `-fprint -` creates a file named "-" and is a write.
    let find_dash = lower("find . -fprint -", ShellDialect::Sh);
    assert!(find_dash.intents[0].has_file_write());
    assert!(find_dash.intents[0]
        .affected_paths()
        .contains(&"-".to_string()));

    // Non-sandboxed GNU sed scripts may execute or write; sandbox keeps reads.
    let sed_exec = lower("sed 's/a/b/e' file.txt", ShellDialect::Sh);
    assert!(sed_exec.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })));
    assert!(sed_exec.intents[0].has_file_write());
    let sed_write = lower("sed -n 'w out.txt' file.txt", ShellDialect::Sh);
    assert!(sed_write.intents[0].has_file_write());
    let sed_sandbox = lower("sed --sandbox 's/a/b/' file.txt", ShellDialect::Sh);
    assert!(sed_sandbox.intents[0]
        .intents
        .iter()
        .all(|kind| matches!(kind, IntentKind::ReadFiles { .. })));
    let read_only = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            ["read_files"].containsAll(context.intents)
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(read_only)).unwrap();
    assert!(
        !engine
            .check("sed 's/a/b/e' file.txt", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !engine
            .check("sed -n 'w out.txt' file.txt", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        engine
            .check("sed --sandbox 's/a/b/' file.txt", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !engine
            .check("find . -fprint -", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    assert!(
        !engine
            .check("git submodule foreach 'touch marker'", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        lower("git submodule foreach 'touch marker'", ShellDialect::Sh).intents[0]
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. }))
    );

    let zpty = lookup_catalog_entry("zpty").unwrap();
    assert!(zpty
        .intents
        .iter()
        .any(|intent| matches!(intent, abalone::catalog::CatalogIntent::ArbitraryExec)));

    // Git clone consumes --filter's operand before repository/destination.
    let clone_filter = lower(
        "git clone --filter blob:none https://example.com/repo.git dst",
        ShellDialect::Sh,
    );
    let paths = clone_filter.intents[0].affected_paths();
    assert!(paths.contains(&"dst".to_string()));
    assert!(!paths.contains(&"blob:none".to_string()));

    // Here-strings and heredoc delimiters are not network redirections.
    let here_string = lower("cat <<< /dev/tcp/example.com/443", ShellDialect::Bash);
    assert!(!here_string.intents[0].has_network_effect());
}

#[test]
fn review5_parser_credentials_and_download_rows() {
    let token = ["sec", "ret.example"].concat();

    // ANSI-C quoting inside ordinary double quotes still exposes substitutions.
    let dq_ansi = r#"echo "$'$(printf x)'""#;
    let parsed = parse_script(dq_ansi, ShellDialect::Bash).unwrap();
    assert!(parsed
        .collect_dynamic_expressions()
        .iter()
        .any(|d| matches!(d.kind, DynamicKind::CommandSubstitution)));
    let lowered = lower(dq_ansi, ShellDialect::Bash);
    assert!(lowered
        .intents
        .iter()
        .any(|intent| intent.program == "printf"));
    let forbid_sub = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_command_sub
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(forbid_sub)).unwrap();
    assert!(!engine.check(dq_ansi, ShellDialect::Bash).unwrap().allowed);

    // Unsupported executable braced syntax is rejected; special PID parameter is kept.
    assert!(parse_script("echo ${ echo hi; }", ShellDialect::Bash).is_err());
    assert!(parse_script("echo ${touch;}", ShellDialect::Bash).is_err());
    assert!(parse_script("echo ${$}", ShellDialect::Bash).is_ok());

    // Dynamic arithmetic expansions and expanding heredocs parse for lowering
    // to mark unresolved; arithmetic commands and quoted heredocs remain valid.
    assert!(parse_script("echo $(( $(touch marker) ))", ShellDialect::Bash).is_ok());
    assert!(parse_script("(( $(touch marker) ))", ShellDialect::Bash).is_err());
    assert!(parse_script("cat <<EOF\n$(touch marker)\nEOF\n", ShellDialect::Bash).is_ok());
    assert!(parse_script("cat <<'EOF'\n$(touch marker)\nEOF\n", ShellDialect::Bash).is_ok());

    // Additional credential options never enter targets, ports, or action text.
    let curl_secret = format!("curl --proxy-pass {token} https://example.com/file.txt");
    let wget_secret = format!("wget --ftp-password {token} ftp://example.com/file.txt");
    let aria_secret = format!("aria2c --rpc-secret {token} https://example.com/file.txt");
    for (script, domain) in [
        (curl_secret, "example.com"),
        (wget_secret, "example.com"),
        (aria_secret, "example.com"),
    ] {
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_domains().contains(&domain.to_string()),
            "{script}"
        );
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains(&token), "{script}: {actions}");
    }

    // Embedded scheme text in paths stays part of the actual authority target.
    let embedded = lower(
        "curl 'blocked.example/file?next=https://allowed.example'",
        ShellDialect::Sh,
    );
    let cmd = &embedded.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(!cmd
        .network_domains()
        .contains(&"allowed.example".to_string()));

    // Unresolved download inputs still conservatively emit writes.
    for script in ["wget -i urls.txt", "aria2c -i urls.txt"] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(lowered.intents[0].has_file_write(), "{script}");
    }
    let wget_var = lower("wget \"$URL\"", ShellDialect::Sh);
    assert!(wget_var.intents[0].has_file_write());

    // Auxiliary curl file outputs emit writes.
    for (script, target) in [
        (
            "curl --dump-header headers.txt https://example.com",
            "headers.txt",
        ),
        (
            "curl --cookie-jar cookies.txt https://example.com",
            "cookies.txt",
        ),
        ("curl -D headers.txt https://example.com", "headers.txt"),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(lowered.intents[0].has_file_write(), "{script}");
        assert!(
            lowered.intents[0]
                .affected_paths()
                .contains(&target.to_string()),
            "{script}"
        );
    }

    // Curl --next resets output pairing.
    let next = lower(
        "curl https://one.example/a.txt --next -O https://two.example/b.txt",
        ShellDialect::Sh,
    );
    let paths = next.intents[0].affected_paths();
    assert!(paths.contains(&"b.txt".to_string()));
    assert!(!paths.contains(&"a.txt".to_string()));

    // Scheme-less user-qualified URLs use HTTP default and authority-only descriptions.
    let user_url = lower(
        "curl user@blocked.example/path@allowed.example",
        ShellDialect::Sh,
    );
    let cmd = &user_url.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&80));
    assert!(!cmd.affected_ports().contains(&443));
    let actions = cmd.describe_actions().join(" ");
    assert!(actions.contains("blocked.example"), "{actions}");
    assert!(!actions.contains("allowed.example"), "{actions}");

    // Semantics of sed sandbox operand, dedup, and auxiliary flags.
    let sed_sandbox_operand = lower(
        "sed -f --sandbox -e 'w out.txt' input.txt",
        ShellDialect::Sh,
    );
    assert!(sed_sandbox_operand.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })));
    let sed_dedup = lower("sed -i 's/a/b/' file.txt", ShellDialect::Sh);
    let write_count = sed_dedup.intents[0]
        .intents
        .iter()
        .filter(|kind| matches!(kind, IntentKind::WriteFiles { .. }))
        .count();
    assert_eq!(write_count, 1);

    // Docker large ranges preserve interiors; health operands do not hide publishing.
    let docker_range = lower("docker run -p 8000-8300:8000-8300 nginx", ShellDialect::Sh);
    assert!(docker_range.intents[0].affected_ports().contains(&8080));
    let docker_health = lower(
        "docker run --health-interval 10s -p 8080:80 nginx",
        ShellDialect::Sh,
    );
    assert!(docker_health.intents[0].has_network_listen());
    let docker_bool = lower("docker run --publish-all=t nginx", ShellDialect::Sh);
    assert!(docker_bool.intents[0].has_network_listen());
    let docker_short_false = lower("docker run -P=false nginx", ShellDialect::Sh);
    assert!(!docker_short_false.intents[0].has_network_listen());
}

#[test]
fn review5_network_git_and_execution_rows() {
    // ncat/socat execution options become arbitrary execution intents.
    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    for script in [
        "ncat --exec /bin/cat example.com 443",
        "socat TCP-LISTEN:8080,fork EXEC:/bin/cat",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert_eq!(cmd.primary_intent_name(), "arbitrary_exec", "{script}");
        assert!(!engine.check(script, ShellDialect::Sh).unwrap().allowed);
    }

    // Clone consumes -u alias and recognizes userless SCP-style remotes.
    let clone_u = lower(
        "git clone -u /usr/bin/upload-pack https://example.com/repo.git dst",
        ShellDialect::Sh,
    );
    let paths = clone_u.intents[0].affected_paths();
    assert!(paths.contains(&"dst".to_string()));
    assert!(!paths.contains(&"/usr/bin/upload-pack".to_string()));
    let scp_style = lower("git clone host.example:repo.git dst", ShellDialect::Sh);
    let cmd = &scp_style.intents[0];
    assert!(cmd.network_domains().contains(&"host.example".to_string()));
    assert!(cmd.affected_ports().contains(&22));

    // Same-port bind and destination ports are both preserved.
    let ssh_same = lower(
        "ssh -L 8080:internal.example:8080 bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_same.intents[0];
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&8080)
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&8080)
    )));
    let socat_same = lower(
        "socat TCP-LISTEN:8080 TCP:blocked.example:8080",
        ShellDialect::Sh,
    );
    let cmd = &socat_same.intents[0];
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&8080)
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&8080)
    )));

    // SSH option operands are not mistaken for forwarding switches.
    for script in [
        "ssh -oLogLevel=DEBUG bastion.example",
        "ssh -o LogLevel=DEBUG bastion.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(!lowered.intents[0].has_network_listen(), "{script}");
    }
}

#[test]
fn review6_parser_credentials_authority_and_download_rows() {
    let token = ["sec", "ret.example"].concat();

    // Lexically unquoted $END delimiter expands; backslash-quoted remains literal;
    // backslash-newline joins dynamic heredoc content.
    assert!(parse_script("cat <<$EOF\n$(touch marker)\n$EOF\n", ShellDialect::Bash).is_ok());
    assert!(parse_script("cat <<\\EOF\n$(touch marker)\nEOF\n", ShellDialect::Bash).is_ok());
    assert!(parse_script("cat <<EOF\n$\\\n(touch marker)\nEOF\n", ShellDialect::Bash).is_ok());

    // Executable braced expansion inside arithmetic is rejected.
    assert!(parse_script("echo $(( ${ printf 1; } ))", ShellDialect::Bash).is_err());
    assert!(parse_script("(( ${ printf 1; } ))", ShellDialect::Bash).is_err());

    // Remaining proxy credential options never enter targets or descriptions.
    let curl_proxy = format!("curl --proxy-tlspassword {token} https://example.com");
    let aria_proxy = format!("aria2c --http-proxy-passwd {token} https://example.com");
    for (script, domain) in [(curl_proxy, "example.com"), (aria_proxy, "example.com")] {
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_domains().contains(&domain.to_string()),
            "{script}"
        );
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains(&token), "{script}: {actions}");
    }

    // GPG and OpenSSL sensitive operands are excluded from file effects.
    let gpg_script = format!("gpg --passphrase {token} --output out.gpg file.txt");
    let gpg = lower(&gpg_script, ShellDialect::Sh);
    let cmd = &gpg.intents[0];
    assert!(cmd.has_file_write());
    assert!(!cmd.affected_paths().contains(&token));
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(&token), "{actions}");

    let openssl_script = format!("openssl -passin pass:{token} -in in.txt -out out.enc");
    let openssl = lower(&openssl_script, ShellDialect::Sh);
    let cmd = &openssl.intents[0];
    assert!(cmd.has_file_write());
    assert!(!cmd.affected_paths().contains(&token));
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(&token), "{actions}");

    // Scheme-less authorities terminate at query markers; scheme defaults are case-insensitive.
    let bare_query = lower(
        "curl 'blocked.example?next=https://allowed.example'",
        ShellDialect::Sh,
    );
    let domains = bare_query.intents[0].network_domains();
    assert!(domains.contains(&"blocked.example".to_string()));
    assert!(!domains.contains(&"allowed.example".to_string()));
    let upper_scheme = lower("curl HTTP://example.com/file", ShellDialect::Sh);
    assert!(upper_scheme.intents[0].affected_ports().contains(&80));
    let upper_url_opt = lower("curl --url=HTTP://example.com/file", ShellDialect::Sh);
    assert!(upper_url_opt.intents[0].affected_ports().contains(&80));

    // Unresolved curl transfer positions and known non-dot filenames.
    let mixed_unresolved = lower(
        "curl -o - \"$URL\" -O https://example.com/b.txt",
        ShellDialect::Sh,
    );
    let paths = mixed_unresolved.intents[0].affected_paths();
    assert!(paths.contains(&"b.txt".to_string()));
    let remote_all_dynamic = lower("curl --remote-name-all \"$URL\"", ShellDialect::Sh);
    assert!(remote_all_dynamic.intents[0].has_file_write());
    let makefile = lower("curl -O https://example.com/Makefile", ShellDialect::Sh);
    assert!(makefile.intents[0]
        .affected_paths()
        .contains(&"Makefile".to_string()));
    let dash_colon = lower(
        "curl https://one.example/a.txt -: -O https://two.example/b.txt",
        ShellDialect::Sh,
    );
    let paths = dash_colon.intents[0].affected_paths();
    assert!(paths.contains(&"b.txt".to_string()));
    assert!(!paths.contains(&"a.txt".to_string()));

    // Attached input-file options and stdin forms remain conservative writes.
    for script in [
        "wget --input-file=urls.txt",
        "wget -iurls.txt",
        "wget -i -",
        "aria2c --input-file=urls.txt",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(lowered.intents[0].has_file_write(), "{script}");
    }
}

#[test]
fn review6_ssh_git_launcher_and_docker_rows() {
    // SSH attached identity operand does not consume the following -L forward.
    let ssh_identity = lower(
        "ssh -iD -L 8080:internal.example:80 bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_identity.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd
        .network_domains()
        .contains(&"internal.example".to_string()));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&80)
    )));

    // Git user@host:repo gets port 22; clone option operands are not flagged as remotes.
    let git_scp_user = lower("git clone git@host.example:repo.git", ShellDialect::Sh);
    let cmd = &git_scp_user.intents[0];
    assert!(cmd.network_domains().contains(&"host.example".to_string()));
    assert!(cmd.affected_ports().contains(&22));
    let git_filter = lower(
        "git clone --filter blob:none https://example.com/repo.git dst",
        ShellDialect::Sh,
    );
    let cmd = &git_filter.intents[0];
    assert!(!cmd.network_domains().contains(&"blob".to_string()));
    assert!(!cmd.affected_ports().contains(&22));

    // Git execution overrides remain arbitrary execution; common launchers
    // preserve their own intent and classify the delegated command.
    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    let git_override = "git -c core.sshCommand=echo clone https://example.com/repo.git";
    assert_eq!(
        lower(git_override, ShellDialect::Sh).intents[0].primary_intent_name(),
        "arbitrary_exec"
    );
    assert!(
        !engine
            .check(git_override, ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    for script in ["nice -n 5 echo ok", "nohup echo ok", "setsid echo ok"] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(
            !lowered.intents[0]
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            lowered.intents[0].intents
        );
        assert!(
            lowered.intents[0]
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::ProcessControl { .. })),
            "{script}: {:?}",
            lowered.intents[0].intents
        );
        assert!(engine.check(script, ShellDialect::Sh).unwrap().allowed);
    }
    assert!(
        engine
            .check("git status", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // Docker short publish equals syntax and detach-keys operand.
    let docker_eq = lower("docker run -p=8080:80 nginx", ShellDialect::Sh);
    let cmd = &docker_eq.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    let docker_eq_single = lower("docker run -p=80 nginx", ShellDialect::Sh);
    assert!(docker_eq_single.intents[0].affected_ports().contains(&80));
    let docker_detach = lower(
        "docker run --detach-keys ctrl-x -p 8080:80 nginx",
        ShellDialect::Sh,
    );
    assert!(docker_detach.intents[0].has_network_listen());

    // Large overlapping ranges keep interiors without quadratic membership scans.
    let large_range = lower(
        "docker run -p 1-65535:1-65535 -p 8000-8300:8000-8300 nginx",
        ShellDialect::Sh,
    );
    let ports = large_range.intents[0].affected_ports();
    assert_eq!(ports.len(), 65535);
    assert!(ports.contains(&8080));
    assert!(ports.contains(&65535));
}

#[test]
fn review7_static_quote_and_continuation_rows() {
    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    for script in [r#"find . $'-\x65xec' echo ok"#, "find . -exe\\\nc echo ok"] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(
            lowered.intents[0]
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })),
            "{script}"
        );
        assert!(
            !engine.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
    }

    let read_only = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            ["read_files"].containsAll(context.intents)
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(read_only)).unwrap();
    let delete_ansi = lower(r#"find . $'-\x64elete'"#, ShellDialect::Sh);
    assert!(delete_ansi.intents[0].has_file_delete());
    assert!(
        !engine
            .check(r#"find . $'-\x64elete'"#, ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    for (script, target) in [
        (
            r#"curl $'--out\x70ut=result' https://example.com"#,
            "result",
        ),
        (
            "curl -O https://example.com/a.txt --remote-na\\\nme-all",
            "a.txt",
        ),
        (r#"curl $'-O' https://example.com/Makefile"#, "Makefile"),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(lowered.intents[0].has_file_write(), "{script}");
        assert!(
            lowered.intents[0]
                .affected_paths()
                .contains(&target.to_string()),
            "{script}: {:?}",
            lowered.intents[0].affected_paths()
        );
    }
}

#[test]
fn review8_parser_network_credentials_and_options_rows() {
    // ANSI-C NUL truncates the word; non-ASCII byte escapes are rejected.
    let nul_word = parse_script(r#"echo $'abc\0def'"#, ShellDialect::Sh).unwrap();
    let json = nul_word.canonical_serialize();
    assert!(json.contains("abc"));
    assert!(!json.contains("def"));
    assert!(parse_script(r#"echo $'a\xffb'"#, ShellDialect::Sh).is_err());
    assert!(parse_script(r#"echo $'a\377b'"#, ShellDialect::Sh).is_err());

    // Line continuations between `$` and command/arithmetic substitutions.
    let continued_sub = parse_script("echo $\\\n(echo hi)", ShellDialect::Sh).unwrap();
    assert!(continued_sub
        .collect_dynamic_expressions()
        .iter()
        .any(|expr| matches!(expr.kind, DynamicKind::CommandSubstitution)));
    let continued_arith = parse_script("echo $\\\n((1 + 2))", ShellDialect::Sh).unwrap();
    assert!(continued_arith
        .collect_dynamic_expressions()
        .iter()
        .any(|expr| matches!(expr.kind, DynamicKind::ArithmeticExpansion { .. })));

    // Heredoc continuations: unquoted delimiter/body and closing delimiter join logically.
    assert!(parse_script("cat <<E\\\nOF\nhi\nEOF\n", ShellDialect::Sh).is_ok());
    assert!(parse_script("cat <<EOF\nhi\nEO\\\nF\n", ShellDialect::Sh).is_ok());
    assert!(parse_script("cat <<'EOF'\na\\\nb\nEOF\n", ShellDialect::Sh).is_ok());
    assert!(parse_script("cat <<EOF\na\\\nb\nEOF\n", ShellDialect::Sh).is_ok());

    // OpenSSL -k/-K password operands do not enter paths or actions.
    for flag in ["-k", "-K"] {
        let secret = ["sec", "ret"].concat();
        let script = format!("openssl enc {flag} {secret} -in in.txt -out out.enc");
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_file_write(), "{script}");
        assert!(!cmd.affected_paths().contains(&secret), "{script}");
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains(&secret), "{script}: {actions}");
    }

    // Launchers preserve wrapper intent while delegated credentials do not
    // leak through actions.
    let token = ["tok", "en.value"].concat();
    let launcher_script = format!("nohup curl -u {token} https://example.com");
    let launcher = lower(&launcher_script, ShellDialect::Sh);
    let cmd = &launcher.intents[0];
    assert!(cmd
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ProcessControl { .. })));
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let eval = engine.evaluate(&launcher_script, ShellDialect::Sh).unwrap();
    let actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!actions.contains(&token), "{actions}");

    // Git option arity: --server-option operands are not remote targets; only clone -u overrides.
    let git_server_opt = lower(
        "git clone --server-option https://blocked.example:8443 https://repo.example/project",
        ShellDialect::Sh,
    );
    let cmd = &git_server_opt.intents[0];
    assert!(!cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(!cmd.affected_ports().contains(&8443));
    assert!(cmd.network_domains().contains(&"repo.example".to_string()));

    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let no_exec_engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    for script in [
        "git status -uno",
        "git push -u origin main",
        "git fetch -u origin",
    ] {
        assert!(
            no_exec_engine
                .check(script, ShellDialect::Sh)
                .unwrap()
                .allowed,
            "{script}"
        );
    }
    for script in [
        "git clone --config core.sshCommand=echo https://example.com/repo.git",
        "git clone -u /tmp/up https://example.com/repo.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert_eq!(
            lowered.intents[0].primary_intent_name(),
            "arbitrary_exec",
            "{script}"
        );
        assert!(
            !no_exec_engine
                .check(script, ShellDialect::Sh)
                .unwrap()
                .allowed,
            "{script}"
        );
    }

    // SSH config forwarding options and listener-only reverse forwards.
    let local_fwd = lower(
        "ssh -o LocalForward=8080:internal.example:80 bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &local_fwd.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&8080)
    )));
    assert!(cmd
        .network_domains()
        .contains(&"internal.example".to_string()));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&80)
    )));
    let dynamic_fwd = lower(
        "ssh -o DynamicForward=1080 bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &dynamic_fwd.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&1080)
    )));
    let remote_fwd = lower(
        "ssh -o 'RemoteForward=9000 local.example:9000' bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &remote_fwd.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&9000)
    )));
    assert!(cmd.network_domains().contains(&"local.example".to_string()));
    let remote_socks = lower(
        "ssh -o RemoteForward=9000 bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &remote_socks.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.has_port_bind());
    assert!(cmd.affected_ports().contains(&9000));

    let reverse_bind = lower("ssh -R 127.0.0.1:8080 bastion.example", ShellDialect::Sh);
    let cmd = &reverse_bind.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(!cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&8080)
    )));

    // Port extraction ignores query ports outside the authority.
    for script in [
        "curl example.com/path?next=other:8443",
        "curl https://example.com/path?next=other:8443",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(
            !lowered.intents[0].affected_ports().contains(&8443),
            "{script}"
        );
    }

    // Docker unresolved and repeated ranges still listen and merge before expansion.
    let docker_unresolved = lower("docker run -p \"$PORTS\" nginx", ShellDialect::Sh);
    assert!(docker_unresolved.intents[0].has_network_listen());
    let repeated = format!("docker run {} nginx", "-p 1-65535:1-65535 ".repeat(8));
    let docker_repeated = lower(&repeated, ShellDialect::Sh);
    let ports = docker_repeated.intents[0].affected_ports();
    assert_eq!(ports.len(), 65535);
    assert!(ports.contains(&1));
    assert!(ports.contains(&65535));

    // Curl connection overrides expose actual endpoints and ports; write-out creates files.
    let connect_to = lower(
        "curl --connect-to example.com:443:blocked.example:8443 https://example.com",
        ShellDialect::Sh,
    );
    let cmd = &connect_to.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    let resolve = lower(
        "curl --resolve allowed.example:443:blocked.example https://allowed.example",
        ShellDialect::Sh,
    );
    let cmd = &resolve.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&443));
    let writeout = lower(
        "curl -w '%output{out.txt}' https://example.com/",
        ShellDialect::Sh,
    );
    assert!(writeout.intents[0].has_file_write());
    assert!(writeout.intents[0]
        .affected_paths()
        .contains(&"out.txt".to_string()));

    // Clustered wget input option remains an unresolved download; filename keeps path @.
    let wget_cluster = lower("wget -qiurls.txt", ShellDialect::Sh);
    assert!(wget_cluster.intents[0].has_file_write());
    let curl_at = lower(
        "curl -O https://example.com/releases/file@v2",
        ShellDialect::Sh,
    );
    let paths = curl_at.intents[0].affected_paths();
    assert!(paths.contains(&"file@v2".to_string()));
    assert!(!paths.contains(&"v2".to_string()));
}

#[test]
fn review8_astra_fix_rows() {
    // Continuations inside arithmetic delimiters stay logical.
    let arith = lower("echo $\\\n((1)\\\n); touch marker; # ))", ShellDialect::Sh);
    assert!(
        arith.intents.iter().any(|intent| intent.program == "touch"),
        "{:?}",
        arith
            .intents
            .iter()
            .map(|intent| &intent.program)
            .collect::<Vec<_>>()
    );

    // Heredoc delimiters undergo quote removal, not parameter display formatting.
    let literal_delim = lower("cat <<${END-x}\n${END-x}\ntouch marker\n", ShellDialect::Sh);
    assert!(
        literal_delim
            .intents
            .iter()
            .any(|intent| intent.program == "touch"),
        "{:?}",
        literal_delim
            .intents
            .iter()
            .map(|intent| &intent.program)
            .collect::<Vec<_>>()
    );
    assert!(parse_script("cat <<$EOF\n$EOF\ntouch marker\n", ShellDialect::Sh).is_ok());

    // Variable identifiers skip continuations between characters.
    let names = parse_script("echo $\\\nSE\\\nCRET", ShellDialect::Sh).unwrap();
    assert!(names.collect_dynamic_expressions().iter().any(|expr| {
        matches!(
            &expr.kind,
            DynamicKind::VariableExpansion { name, .. } if name == "SECRET"
        )
    }));

    // Double-dash OpenSSL credential options and non-clone Git exec overrides.
    let secret = ["sec", "ret"].concat();
    let openssl_dd = format!("openssl enc --k {secret} --K deadbeef -in in.txt -out out.enc");
    let opened = lower(&openssl_dd, ShellDialect::Sh);
    let cmd = &opened.intents[0];
    assert!(cmd.has_file_write());
    assert!(!cmd.affected_paths().contains(&secret));
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(&secret), "{actions}");

    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    for script in [
        "git fetch --upload-pack=/tmp/helper /local/repo",
        "git push --receive-pack=/tmp/helper origin main",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert_eq!(
            lowered.intents[0].primary_intent_name(),
            "arbitrary_exec",
            "{script}"
        );
        assert!(
            !engine.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
    }
    assert!(
        engine
            .check("git fetch -u origin", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        engine
            .check("git push -u origin main", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // Git bundle-uri destinations remain network targets in separated and equals forms.
    for script in [
        "git clone --bundle-uri https://blocked.example:8443/base.bundle https://allowed.example/repo.git",
        "git clone --bundle-uri=https://blocked.example:8443/base.bundle https://allowed.example/repo.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(domains.contains(&"allowed.example".to_string()), "{script}: {domains:?}");
        assert!(domains.contains(&"blocked.example".to_string()), "{script}: {domains:?}");
        assert!(cmd.affected_ports().contains(&8443), "{script}");
        assert!(cmd.affected_paths().contains(&"repo".to_string()), "{script}");
    }

    // Curl write-out append semantics, literal `-`, and output-dir resolution.
    let appended = lower(
        "curl -w '%output{>>/tmp/report}' https://example.com",
        ShellDialect::Sh,
    );
    let cmd = &appended.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"/tmp/report".to_string()), "{paths:?}");
    assert!(!paths.contains(&">>/tmp/report".to_string()), "{paths:?}");
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::FileWrite { paths, append } if paths.contains(&"/tmp/report".to_string()) && *append
    )));
    let dash = lower("curl -w '%output{-}' https://example.com", ShellDialect::Sh);
    assert!(dash.intents[0].affected_paths().contains(&"-".to_string()));

    for script in [
        "curl --output-dir /tmp/restricted -O https://example.com/report",
        "curl --output-dir=/tmp/restricted/ -O https://example.com/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&"/tmp/restricted/report".to_string()),
            "{script}: {paths:?}"
        );
        assert!(
            !paths.contains(&"report".to_string()),
            "{script}: {paths:?}"
        );
    }
}

#[test]
fn review9_round2_fix_rows() {
    // Individual arithmetic parenthesis nesting and continued groupings.
    let nested_arith = lower(
        "echo $(( (\\\n(1) + 2) )); touch marker; # ))",
        ShellDialect::Sh,
    );
    assert!(
        nested_arith
            .intents
            .iter()
            .any(|intent| intent.program == "touch"),
        "{:?}",
        nested_arith
            .intents
            .iter()
            .map(|intent| &intent.program)
            .collect::<Vec<_>>()
    );

    // Locale quoting is dialect-gated for heredoc delimiter quote removal.
    let dash_locale = lower(
        "cat <<$\"true\"\n$true\ntouch marker\ntrue\n",
        ShellDialect::Dash,
    );
    assert!(
        dash_locale
            .intents
            .iter()
            .any(|intent| intent.program == "touch"),
        "{:?}",
        dash_locale
            .intents
            .iter()
            .map(|intent| &intent.program)
            .collect::<Vec<_>>()
    );
    let bash_locale = lower(
        "cat <<$\"true\"\n$true\ntouch marker\ntrue\n",
        ShellDialect::Bash,
    );
    assert!(!bash_locale
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));

    // Numeric-FD heredocs share validation and termination handling.
    assert!(parse_script("cat 0<<EOF\n$(touch marker)\nEOF\n", ShellDialect::Bash).is_ok());
    assert!(parse_script("cat 0<<EOF\nhi\n", ShellDialect::Bash).is_err());
    assert!(parse_script("cat 0<<'EOF'\n$(touch marker)\nEOF\n", ShellDialect::Bash).is_ok());
    assert!(parse_script("cat 0<<-EOF\n\thi\n\tEOF\n", ShellDialect::Bash).is_ok());

    // Continued ANSI-C delimiter and braced variable identifier continuations.
    let continued_delim = lower(
        "cat <<$\\\n'EOF'\nhi\nEOF\ntouch marker\n",
        ShellDialect::Bash,
    );
    assert!(continued_delim
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));
    for script in ["echo ${SE\\\nCRET}", "echo ${SE\\\nCRET:-fallback}"] {
        let parsed = parse_script(script, ShellDialect::Sh).unwrap();
        assert!(
            parsed.collect_dynamic_expressions().iter().any(|expr| {
                matches!(
                    &expr.kind,
                    DynamicKind::VariableExpansion { name, .. } if name == "SECRET"
                )
            }),
            "{script}"
        );
    }

    // OpenSSL password and option-like filename cases remain filtered.
    let marker = ["MARK", "ER"].concat();
    for script in [
        format!("openssl pkcs12 -password pass:{marker} -in cert.p12 -out cert.pem"),
        format!("openssl pkcs12 --password pass:{marker} -in cert.p12 -out cert.pem"),
        format!("openssl enc -aes-256-cbc -out --k --k {marker} -in input.txt"),
    ] {
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(!paths.contains(&marker), "{script}: {paths:?}");
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains(&marker), "{script}: {actions}");
    }

    // Abbreviated and clustered Git overrides plus non-clone push overrides.
    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    for script in [
        "git fetch --upload-p=/tmp/helper /local/repo",
        "git clone -qc core.sshCommand=/tmp/helper git@host.example:repo.git",
        "git clone -qu helper https://repo.example/project.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert_eq!(
            lowered.intents[0].primary_intent_name(),
            "arbitrary_exec",
            "{script}"
        );
        assert!(
            !engine.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
    }
    let clustered_clone = lower(
        "git clone -qu helper https://repo.example/project.git work",
        ShellDialect::Sh,
    );
    let paths = clustered_clone.intents[0].affected_paths();
    assert!(paths.contains(&"work".to_string()), "{paths:?}");
    assert!(!paths.contains(&"helper".to_string()), "{paths:?}");

    // Git push --repo destinations and consumed non-destination option values.
    for script in [
        "git push --repo=https://blocked.example:8443/repo.git",
        "git push --repo https://blocked.example:8443/repo.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_domains()
                .contains(&"blocked.example".to_string()),
            "{script}"
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
    }
    let push_options = lower(
        "git push --push-option=https://blocked.example:8443/x --receive-pack=https://other.example:9443/y origin main",
        ShellDialect::Sh,
    );
    let cmd = &push_options.intents[0];
    assert!(!cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(!cmd.network_domains().contains(&"other.example".to_string()));
    assert!(!cmd.affected_ports().contains(&8443));
    assert!(!cmd.affected_ports().contains(&9443));

    // Git --separate-git-dir writes metadata in separated and equals forms.
    for script in [
        "git clone --separate-git-dir=/restricted/metadata https://example.com/repo.git work",
        "git clone --separate-git-dir /restricted/metadata https://example.com/repo.git work",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&"work".to_string()), "{script}: {paths:?}");
        assert!(
            paths.contains(&"/restricted/metadata".to_string()),
            "{script}: {paths:?}"
        );
    }

    // Curl --url-query is an operand, not a URL or destination endpoint.
    for script in [
        "curl --output-dir /tmp/restricted -O --url-query meta.example:8443/note https://files.example/report",
        "curl --output-dir /tmp/restricted -O --url-query=meta.example:8443/note https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(
            paths.contains(&"/tmp/restricted/report".to_string()),
            "{script}: {paths:?}"
        );
        assert!(
            !paths.contains(&"/tmp/restricted/note".to_string()),
            "{script}: {paths:?}"
        );
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"meta.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(!cmd.affected_ports().contains(&8443), "{script}");
    }

    // Curl last write-out wins; wget --append-output carries append semantics.
    let overwritten = lower(
        "curl -w '%output{unused}' -w '%{http_code}' https://example.com",
        ShellDialect::Sh,
    );
    assert!(!overwritten.intents[0]
        .affected_paths()
        .contains(&"unused".to_string()));
    let wget_append = lower(
        "wget -a report.log -O - https://example.com",
        ShellDialect::Sh,
    );
    assert!(wget_append.intents[0].effects.iter().any(|effect| matches!(
        effect,
        Effect::FileWrite { paths, append } if paths.contains(&"report.log".to_string()) && *append
    )));

    // SSH config transport port, jump host, and Unix-socket reverse bind.
    let ssh_config_port = lower("ssh -o Port=2222 bastion.example", ShellDialect::Sh);
    let cmd = &ssh_config_port.intents[0];
    assert!(cmd.affected_ports().contains(&2222));
    assert!(!cmd.affected_ports().contains(&22));
    let ssh_jump = lower("ssh -J jump.example:2201 bastion.example", ShellDialect::Sh);
    let cmd = &ssh_jump.intents[0];
    assert!(cmd.network_domains().contains(&"jump.example".to_string()));
    assert!(cmd
        .network_domains()
        .contains(&"bastion.example".to_string()));
    assert!(cmd.affected_ports().contains(&2201));
    let ssh_unix = lower(
        "ssh -R 127.0.0.1:9000:/tmp/service.sock bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_unix.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&9000)
    )));
    assert!(!cmd.network_domains().contains(&"9000".to_string()));

    // Docker container config operands are not outbound destinations.
    let docker_cfg = lower(
        "docker run --network app --ip 192.0.2.9 -p 8080:80 image",
        ShellDialect::Sh,
    );
    let cmd = &docker_cfg.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&8080)
    )));
    assert!(!cmd
        .network_ip_addresses()
        .contains(&"192.0.2.9".to_string()));
    assert!(!cmd.network_targets().iter().any(|target| {
        target.contains("192.0.2.9") || target == "app" || target.contains("app:")
    }));
}

#[test]
fn review10_round3_fix_rows() {
    // Continuation/whitespace before heredoc delimiters and quoted empty delimiters.
    for script in [
        "cat <<\\\n EOF\nEOF\ntouch marker\n\n",
        "cat 0<<\\\n EOF\nEOF\ntouch marker\n\n",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(
            lowered
                .intents
                .iter()
                .any(|intent| intent.program == "touch"),
            "{script}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| &intent.program)
                .collect::<Vec<_>>()
        );
    }
    let empty_delim = lower("cat <<\"\"\nhi\n\ntouch marker\n", ShellDialect::Sh);
    assert!(empty_delim
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));

    // OpenSSL -keyout arity keeps credentials out while preserving option-like filenames.
    let marker = ["MARK", "ER"].concat();
    let openssl_script = format!(
        "openssl req -new -newkey rsa:2048 -keyout -passout -passout pass:{marker} -subj /CN=test -out req.pem"
    );
    let opened = lower(&openssl_script, ShellDialect::Sh);
    let cmd = &opened.intents[0];
    let paths = cmd.affected_paths();
    assert!(!paths.contains(&marker), "{paths:?}");
    assert!(paths.contains(&"-passout".to_string()), "{paths:?}");
    assert!(paths.contains(&"req.pem".to_string()), "{paths:?}");
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(&marker), "{actions}");
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let eval = engine.evaluate(&openssl_script, ShellDialect::Sh).unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains(&marker), "{all_actions}");

    // Docker build --pull is Boolean; run configuration operands remain excluded.
    let docker_build = lower(
        "docker build --pull https://build.example:8443/context.tar.gz",
        ShellDialect::Sh,
    );
    let cmd = &docker_build.intents[0];
    assert!(cmd.network_domains().contains(&"build.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    let docker_run = lower(
        "docker run --network app --ip 192.0.2.9 -p 8080:80 image",
        ShellDialect::Sh,
    );
    let cmd = &docker_run.intents[0];
    assert!(cmd.has_network_listen());
    assert!(!cmd
        .network_ip_addresses()
        .contains(&"192.0.2.9".to_string()));

    // Git abbreviated destinations, writes, and consumed option operands.
    for script in [
        "git clone --bundle-ur=https://bundle.example:8443/base.bundle https://repo.example/project.git",
        "git clone --bundle-ur https://bundle.example:8443/base.bundle https://repo.example/project.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(domains.contains(&"bundle.example".to_string()), "{script}: {domains:?}");
        assert!(domains.contains(&"repo.example".to_string()), "{script}: {domains:?}");
        assert!(cmd.affected_ports().contains(&8443), "{script}");
    }
    for script in [
        "git push --rep=https://blocked.example:8443/repo.git",
        "git push --rep https://blocked.example:8443/repo.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_domains()
                .contains(&"blocked.example".to_string()),
            "{script}"
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
    }
    for script in [
        "git clone --separate-git-d=/restricted/meta https://repo.example/project.git work",
        "git clone --separate-git-d /restricted/meta https://repo.example/project.git work",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&"work".to_string()), "{script}: {paths:?}");
        assert!(
            paths.contains(&"/restricted/meta".to_string()),
            "{script}: {paths:?}"
        );
    }
    let clone_config = lower(
        "git clone --conf=core.sshCommand=echo https://repo.example/project.git work",
        ShellDialect::Sh,
    );
    assert_eq!(
        clone_config.intents[0].primary_intent_name(),
        "arbitrary_exec"
    );
    let paths = clone_config.intents[0].affected_paths();
    assert!(paths.contains(&"work".to_string()), "{paths:?}");
    assert!(!paths.contains(&"core.sshCommand=echo".to_string()));

    // SSH unqualified jump hosts get their own default port independently.
    let ssh_jump_default = lower(
        "ssh -p 2222 -J jump.example bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_jump_default.intents[0];
    assert!(cmd.network_domains().contains(&"jump.example".to_string()));
    assert!(cmd.affected_ports().contains(&22));
    assert!(cmd.affected_ports().contains(&2222));
    let ssh_jump_chain = lower(
        "ssh -o Port=2222 -o ProxyJump=jump1.example:2201,jump2.example bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_jump_chain.intents[0];
    for port in [22, 2201, 2222] {
        assert!(
            cmd.affected_ports().contains(&port),
            "{port}: {:?}",
            cmd.affected_ports()
        );
    }

    // Mixed wget input sources emit known and conservative unresolved writes.
    let mixed_wget = lower(
        "wget -qiurls.txt https://files.example/known.txt",
        ShellDialect::Sh,
    );
    let paths = mixed_wget.intents[0].affected_paths();
    assert!(paths.contains(&"known.txt".to_string()), "{paths:?}");
    assert!(
        paths.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{paths:?}"
    );
    let spider_wget = lower(
        "wget --spider -qiurls.txt https://files.example/known.txt",
        ShellDialect::Sh,
    );
    assert!(!spider_wget.intents[0].has_file_write());

    // External curl write-out formats are unresolved; later literal overrides.
    let external = lower("curl -w @format.txt https://example.com", ShellDialect::Sh);
    assert!(external.intents[0]
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));
    let overridden = lower(
        "curl -w @format.txt -w '%{http_code}' https://example.com",
        ShellDialect::Sh,
    );
    assert!(!overridden.intents[0].has_file_write());
    let external_last = lower(
        "curl -w '%{http_code}' -w @- https://example.com",
        ShellDialect::Sh,
    );
    assert!(external_last.intents[0]
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));
}

#[test]
fn review11_round4_fix_rows() {
    // Continued heredoc operators resolve logically; nested subshells fall back from arithmetic.
    let continued_op = lower(
        "cat <<\\\n-EOF\nEOF\ntouch marker\n: <<'-EOF'\n-EOF\n",
        ShellDialect::Sh,
    );
    assert!(continued_op
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));
    let numeric_op = lower("cat 0<<\\\n-EOF\n\tEOF\ntouch marker\n", ShellDialect::Sh);
    assert!(numeric_op
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));
    let nested_shell = lower("(\\\n(true); touch marker); # ))", ShellDialect::Sh);
    assert!(
        nested_shell
            .intents
            .iter()
            .any(|intent| intent.program == "touch"),
        "{:?}",
        nested_shell
            .intents
            .iter()
            .map(|intent| &intent.program)
            .collect::<Vec<_>>()
    );

    // Expanding heredocs reject executable braced forms but keep ordinary parameter forms.
    assert!(parse_script("cat 0<<EOF\n${ touch marker\n}\nEOF\n", ShellDialect::Bash).is_err());
    assert!(parse_script("cat <<EOF\n${VAR:-fallback}\nEOF\n", ShellDialect::Bash).is_ok());

    // Quoted empty delimiters require an actual blank terminator line.
    assert!(parse_script("cat <<''\nhello\n", ShellDialect::Sh).is_err());
    let empty_ok = lower("cat <<''\nhello\n\ntouch marker\n", ShellDialect::Sh);
    assert!(empty_ok
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));

    // OpenSSL x509 boolean arity and HMAC/MAC secrets stay out of files/actions.
    let marker = ["MARK", "ER"].concat();
    for script in [
        format!("openssl x509 -serial -passin pass:{marker} -in cert.pem"),
        format!("openssl x509 -startdate -passin pass:{marker} -in cert.pem"),
        format!("openssl dgst -sha256 -hmac {marker} file.txt"),
        format!("openssl dgst -sha256 --hmac={marker} file.txt"),
        format!("openssl dgst -sha256 -macopt key:{marker} file.txt"),
    ] {
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(!paths.contains(&marker), "{script}: {paths:?}");
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains(&marker), "{script}: {actions}");
    }

    // Shared Git resolver: --serv -- operand consumption, optional-inline arity, two-char abbrev.
    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    let hidden_override = "git clone --serv -- --upload-pack=/tmp/helper /local/repo";
    let lowered = lower(hidden_override, ShellDialect::Sh);
    assert_eq!(lowered.intents[0].primary_intent_name(), "arbitrary_exec");
    assert!(
        !engine
            .check(hidden_override, ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    let optional_clone = lower(
        "git clone --recurse-submodules https://blocked.example:8443/repo.git /restricted/work",
        ShellDialect::Sh,
    );
    let cmd = &optional_clone.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .affected_paths()
        .contains(&"/restricted/work".to_string()));
    for script in [
        "git push --force-with-lease origin main",
        "git pull --rebase origin main",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert_ne!(
            lowered.intents[0].primary_intent_name(),
            "arbitrary_exec",
            "{script}"
        );
    }
    let short_abbrev = lower(
        "git clone --bu=https://blocked.example:8443/base.bundle https://allowed.example/repo.git",
        ShellDialect::Sh,
    );
    let cmd = &short_abbrev.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));

    // Explicit curl proxy/DoH endpoints and request-target arity.
    let proxy_script = "curl --proxy http://user:pass@proxy.example:8080 https://allowed.example/";
    let proxy = lower(proxy_script, ShellDialect::Sh);
    let cmd = &proxy.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"proxy.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"allowed.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&8080));
    let eval = engine.evaluate(proxy_script, ShellDialect::Sh).unwrap();
    let actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!actions.contains("user:pass"), "{actions}");
    let attached_proxy = lower(
        "curl -xhttp://proxy.example:8081 https://allowed.example/",
        ShellDialect::Sh,
    );
    assert!(attached_proxy.intents[0]
        .network_domains()
        .contains(&"proxy.example".to_string()));
    let doh = lower(
        "curl --doh-url https://doh.example/dns-query https://allowed.example/",
        ShellDialect::Sh,
    );
    assert!(doh.intents[0]
        .network_domains()
        .contains(&"doh.example".to_string()));
    let request_target = lower(
        "curl -O --request-target /alternate https://files.example/report",
        ShellDialect::Sh,
    );
    let cmd = &request_target.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"report".to_string()), "{paths:?}");
    assert!(!paths.contains(&"alternate".to_string()), "{paths:?}");
    assert!(cmd.network_domains().contains(&"files.example".to_string()));
    assert!(!cmd.network_domains().contains(&"alternate".to_string()));

    // SSH HostName config endpoint, -W stdio forwarding, and transport port.
    let hostname = lower(
        "ssh -o HostName=actual.example bastion.example",
        ShellDialect::Sh,
    );
    let domains = hostname.intents[0].network_domains();
    assert!(
        domains.contains(&"actual.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"bastion.example".to_string()),
        "{domains:?}"
    );
    let hostname_attached = lower(
        "ssh -oHostName=actual.example -p 2222 bastion.example",
        ShellDialect::Sh,
    );
    assert!(hostname_attached.intents[0]
        .network_domains()
        .contains(&"actual.example".to_string()));
    assert!(hostname_attached.intents[0]
        .affected_ports()
        .contains(&2222));
    for script in [
        "ssh -W internal.example:8443 bastion.example",
        "ssh -Winternal.example:8443 bastion.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let ports = cmd.affected_ports();
        assert!(ports.contains(&8443), "{script}: {ports:?}");
        assert!(ports.contains(&22), "{script}: {ports:?}");
        assert!(cmd
            .network_domains()
            .contains(&"internal.example".to_string()));
    }

    // Docker daemon port + attached -H destination; publication bind stays separate.
    let docker_daemon = lower(
        "docker -Htcp://daemon.example:2375 run -p 127.0.0.1:8080:80 nginx",
        ShellDialect::Sh,
    );
    let cmd = &docker_daemon.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"daemon.example".to_string()));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.affected_ports().contains(&80));
    assert!(cmd.affected_ports().contains(&2375));

    // Aria2 input-file unresolved write survives explicit --out; directory prefixes apply.
    let aria_mixed = lower(
        "aria2c -i urls.txt -o out.bin https://files.example/known.txt",
        ShellDialect::Sh,
    );
    let paths = aria_mixed.intents[0].affected_paths();
    assert!(paths.contains(&"out.bin".to_string()), "{paths:?}");
    assert!(
        paths.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{paths:?}"
    );
    for script in [
        "wget -P /tmp/restricted https://example.com/report",
        "wget -P/tmp/restricted https://example.com/report",
        "wget --directory-prefix=/tmp/restricted https://example.com/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&"/tmp/restricted/report".to_string()),
            "{script}: {paths:?}"
        );
    }
    for script in [
        "aria2c -d /tmp/restricted https://example.com/report",
        "aria2c -d/tmp/restricted https://example.com/report",
        "aria2c --dir=/tmp/restricted https://example.com/report",
        "aria2c -d /tmp/restricted -o report https://example.com/source",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&"/tmp/restricted/report".to_string()),
            "{script}: {paths:?}"
        );
    }
}

#[test]
fn review12_round5_fix_rows() {
    // Quoted parentheses do not confuse arithmetic-vs-subshell detection.
    let quoted_arith = lower("((echo '(('); touch marker) # ))", ShellDialect::Bash);
    assert!(quoted_arith
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));
    // Continued numeric-FD redirects keep following commands.
    let continued_fd = lower("2\\\n>log touch marker\n", ShellDialect::Sh);
    assert!(continued_fd
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));

    // OpenSSL passwd/KDF secrets stay out of paths/actions/effects.
    let marker = ["MARK", "ER"].concat();
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    for script in [
        format!("openssl passwd -6 {marker}"),
        format!("openssl kdf -keylen 32 -kdfopt pass:{marker} -kdfopt salt:salty PBKDF2"),
        format!("openssl kdf -keylen 32 --kdfopt=hexpass:{marker} PBKDF2"),
    ] {
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(!paths.contains(&marker), "{script}: {paths:?}");
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains(&marker), "{script}: {actions}");
        assert!(cmd
            .intents
            .iter()
            .all(|intent| !format!("{intent:?}").contains(&marker)));
        let eval = engine.evaluate(&script, ShellDialect::Sh).unwrap();
        let all_actions = format!(
            "{} {}",
            eval.commands[0].actions.join(" "),
            eval.all_actions.join(" ")
        );
        assert!(!all_actions.contains(&marker), "{script}: {all_actions}");
    }

    // Git remote add clustered fetch; Git global option dispatch and override.
    let remote_fetch = lower(
        "git remote add -ft main origin https://blocked.example/repo.git",
        ShellDialect::Sh,
    );
    let cmd = &remote_fetch.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.has_network_effect());
    let remote_tf = lower(
        "git remote add -tf main origin https://blocked.example/repo.git",
        ShellDialect::Sh,
    );
    assert!(!remote_tf.intents[0].has_network_effect());

    let attr_rm = lower("git --attr-source HEAD rm -- tracked.txt", ShellDialect::Sh);
    let cmd = &attr_rm.intents[0];
    assert!(cmd.has_file_delete());
    assert!(cmd.affected_paths().contains(&"tracked.txt".to_string()));
    assert!(!cmd.affected_paths().contains(&"HEAD".to_string()));

    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let no_exec_engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    let shallow_override = "git --shallow-file /tmp/s fetch --upload-pack=/tmp/helper /local/repo";
    let lowered = lower(shallow_override, ShellDialect::Sh);
    assert_eq!(lowered.intents[0].primary_intent_name(), "arbitrary_exec");
    assert!(
        !no_exec_engine
            .check(shallow_override, ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // HTTPie Boolean output switches do not consume the URL.
    for option in ["--body", "-b", "--form", "-f", "-d"] {
        let script = format!("http {option} https://blocked.example:8443/report");
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_domains()
                .contains(&"blocked.example".to_string()),
            "{script}: {:?}",
            cmd.network_domains()
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
    }

    // Curl option arity, resolver endpoints, proxy defaults, and proxy redaction.
    for script in [
        "curl -O --noproxy localhost https://files.example/report",
        "curl -O --noproxy=localhost https://files.example/report",
        "curl -O --proto '=https' https://files.example/report",
        "curl -O --proto-default https https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
        assert!(
            !paths.contains(&"localhost".to_string())
                && !paths.contains(&"=https".to_string())
                && !paths.contains(&"https".to_string()),
            "{script}: {paths:?}"
        );
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"localhost".to_string()),
            "{script}: {domains:?}"
        );
    }
    let dns_servers = lower(
        "curl --dns-servers 192.0.2.53:5353,192.0.2.54 https://allowed.example/",
        ShellDialect::Sh,
    );
    let cmd = &dns_servers.intents[0];
    assert!(cmd
        .network_ip_addresses()
        .contains(&"192.0.2.53".to_string()));
    assert!(cmd
        .network_ip_addresses()
        .contains(&"192.0.2.54".to_string()));
    assert!(cmd.affected_ports().contains(&5353));
    let http_proxy_default = lower(
        "curl --proxy http://proxy.example https://allowed.example",
        ShellDialect::Sh,
    );
    let cmd = &http_proxy_default.intents[0];
    assert!(cmd.network_domains().contains(&"proxy.example".to_string()));
    assert!(cmd.affected_ports().contains(&1080));
    let https_proxy_default = lower(
        "curl --proxy https://proxy.example http://allowed.example/",
        ShellDialect::Sh,
    );
    let cmd = &https_proxy_default.intents[0];
    assert!(cmd.affected_ports().contains(&443));
    assert!(cmd.affected_ports().contains(&80));

    let aria_proxy_script =
        "aria2c --all-proxy=http://user:pass@proxy.example:8080 https://files.example/report";
    let aria_proxy = lower(aria_proxy_script, ShellDialect::Sh);
    let cmd = &aria_proxy.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"proxy.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"files.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&8080));
    let eval = engine
        .evaluate(aria_proxy_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains("user:pass"), "{all_actions}");

    // SSH stoppage at remote command; Git bare/mirror clone suffix; Docker daemon SSH port.
    let remote_switch = lower("ssh bastion.example echo -p 9999", ShellDialect::Sh);
    let ports = remote_switch.intents[0].affected_ports();
    assert!(ports.contains(&22), "{ports:?}");
    assert!(!ports.contains(&9999), "{ports:?}");
    let option_after_host = lower("ssh bastion.example -p 2222 echo hi", ShellDialect::Sh);
    assert!(option_after_host.intents[0]
        .affected_ports()
        .contains(&2222));
    let remote_option_after_command = lower(
        "ssh bastion.example echo -o Port=2222 -R 127.0.0.1:9000:localhost:90",
        ShellDialect::Sh,
    );
    let cmd = &remote_option_after_command.intents[0];
    assert!(cmd.affected_ports().contains(&22));
    assert!(!cmd.affected_ports().contains(&2222));
    assert!(!cmd.affected_ports().contains(&9000));
    assert!(!cmd.has_network_listen());

    for (script, expected) in [
        (
            "git clone --bare https://example.com/project.git",
            "project.git",
        ),
        (
            "git clone --mirror https://example.com/project.git",
            "project.git",
        ),
        ("git clone https://example.com/project.git", "project"),
        (
            "git clone --bare https://example.com/project.git work",
            "work",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&expected.to_string()), "{script}: {paths:?}");
    }

    let docker_ssh = lower(
        "docker -H ssh://daemon.example run -p 8080:80 nginx",
        ShellDialect::Sh,
    );
    let cmd = &docker_ssh.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"daemon.example".to_string()));
    assert!(cmd.affected_ports().contains(&22));
    assert!(cmd.affected_ports().contains(&80));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    let docker_ssh_port = lower(
        "docker -H ssh://daemon.example:2222 run -p 8080:80 nginx",
        ShellDialect::Sh,
    );
    let ports = docker_ssh_port.intents[0].affected_ports();
    assert!(ports.contains(&2222));
    assert!(!ports.contains(&22));
}

#[test]
fn review13_round6_fix_rows() {
    // Continued negation, multi-digit FD, and braced hexadecimal ANSI-C escapes.
    let negation = lower("!\\\n touch marker\n", ShellDialect::Sh);
    assert!(negation
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));
    let multi_fd = lower("12\\\n>log touch marker\n", ShellDialect::Sh);
    assert!(multi_fd
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));
    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let no_exec_engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    let hex_find = r#"find . $'-\x{65}xec' echo {} \;"#;
    let lowered = lower(hex_find, ShellDialect::Sh);
    assert!(lowered
        .intents
        .iter()
        .any(|intent| intent.primary_intent_name() == "arbitrary_exec"));
    assert!(
        !no_exec_engine
            .check(hex_find, ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // OpenSSL s_client PSK filtering/network endpoints and passwd `--`.
    let marker = ["MARK", "ER"].concat();
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let client_script =
        format!("openssl s_client -connect host.example:443 -psk {marker} -in input.pem");
    let client = lower(&client_script, ShellDialect::Sh);
    let cmd = &client.intents[0];
    let paths = cmd.affected_paths();
    assert!(!paths.contains(&marker), "{paths:?}");
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(&marker), "{actions}");
    assert!(cmd
        .intents
        .iter()
        .all(|intent| !format!("{intent:?}").contains(&marker)));
    assert!(cmd.has_network_effect());
    assert!(cmd.network_domains().contains(&"host.example".to_string()));
    assert!(cmd.affected_ports().contains(&443));
    assert!(cmd.affected_paths().contains(&"input.pem".to_string()));
    let eval = engine.evaluate(&client_script, ShellDialect::Sh).unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains(&marker), "{all_actions}");

    let passwd_script = format!("openssl passwd -6 -- -in={marker}");
    let passwd = lower(&passwd_script, ShellDialect::Sh);
    let cmd = &passwd.intents[0];
    assert!(!cmd.affected_paths().contains(&marker));
    assert!(!cmd.describe_actions().join(" ").contains(&marker));
    let eval = engine.evaluate(&passwd_script, ShellDialect::Sh).unwrap();
    assert!(!eval.all_actions.join(" ").contains(&marker));

    // SSH -B arity keeps real destination; HTTPie Boolean/method/output semantics.
    for script in ["ssh -B eth0 blocked.example", "ssh -Beth0 blocked.example"] {
        let lowered = lower(script, ShellDialect::Sh);
        let domains = lowered.intents[0].network_domains();
        assert!(
            domains.contains(&"blocked.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"eth0".to_string()),
            "{script}: {domains:?}"
        );
    }
    for option in [
        "-H", "--header", "-u", "--user", "-b", "--body", "-f", "--form", "-d",
    ] {
        let script = format!("http {option} https://blocked.example:8443/report");
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_domains()
                .contains(&"blocked.example".to_string()),
            "{script}: {:?}",
            cmd.network_domains()
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
    }
    let http_method = lower("http GET https://files.example/report", ShellDialect::Sh);
    let cmd = &http_method.intents[0];
    assert_eq!(cmd.network_domains(), vec!["files.example".to_string()]);
    assert!(!cmd.affected_ports().contains(&80));
    assert!(cmd.affected_ports().contains(&443));
    let http_output = lower("http -o report https://allowed.example/", ShellDialect::Sh);
    let cmd = &http_output.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"report".to_string()));
    assert_eq!(cmd.network_domains(), vec!["allowed.example".to_string()]);

    // Curl additional arity, proto-default, and mixed DNS resolver defaults.
    for script in [
        "curl -O --trace-config ids https://files.example/report",
        "curl -O --tls13-ciphers TLS_AES_128_GCM_SHA256 https://files.example/report",
        "curl -O --proxy-ciphers TLS_AES_128_GCM_SHA256 --proxy http://proxy.example:8080 https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
        let domains = cmd.network_domains();
        assert!(domains.contains(&"files.example".to_string()), "{script}: {domains:?}");
        assert!(!domains.contains(&"ids".to_string()), "{script}: {domains:?}");
        assert!(
            !domains.contains(&"TLS_AES_128_GCM_SHA256".to_string()),
            "{script}: {domains:?}"
        );
    }
    let proto_default = lower(
        "curl --proto-default https files.example/report",
        ShellDialect::Sh,
    );
    let ports = proto_default.intents[0].affected_ports();
    assert!(ports.contains(&443), "{ports:?}");
    assert!(!ports.contains(&80), "{ports:?}");
    let dns_mixed = lower(
        "curl --dns-servers 192.0.2.53,192.0.2.54:5353 https://allowed.example/",
        ShellDialect::Sh,
    );
    let ports = dns_mixed.intents[0].affected_ports();
    assert!(ports.contains(&53), "{ports:?}");
    assert!(ports.contains(&5353), "{ports:?}");
    assert!(dns_mixed.intents[0]
        .network_ip_addresses()
        .contains(&"192.0.2.53".to_string()));

    // Wget abbreviated credential option stays out of endpoints/actions.
    let wget_secret = "placeholder-secret";
    let wget_abbrev_script = format!("wget --passw {wget_secret} https://files.example/report");
    let wget_abbrev = lower(&wget_abbrev_script, ShellDialect::Sh);
    let cmd = &wget_abbrev.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"files.example".to_string()),
        "{domains:?}"
    );
    assert!(
        !domains.iter().any(|domain| domain.contains(wget_secret)),
        "{domains:?}"
    );
    assert!(!cmd.affected_paths().contains(&wget_secret.to_string()));
    assert!(!cmd.describe_actions().join(" ").contains(wget_secret));
    let wget_output = lower(
        "wget --output-doc=/tmp/result https://files.example/report",
        ShellDialect::Sh,
    );
    assert!(wget_output.intents[0]
        .affected_paths()
        .contains(&"/tmp/result".to_string()));

    // Git userless SCP implicit clone destinations.
    for (script, expected) in [
        ("git clone host.example:project.git", "project"),
        ("git clone --bare host.example:project.git", "project.git"),
        ("git clone --mirror host.example:project.git", "project.git"),
        ("git clone --bare host.example:project.git work", "work"),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&expected.to_string()), "{script}: {paths:?}");
    }

    // Docker TCP daemon default port.
    let docker_tcp = lower(
        "docker -H tcp://daemon.example run -p 8080:80 nginx",
        ShellDialect::Sh,
    );
    let cmd = &docker_tcp.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"daemon.example".to_string()));
    assert!(cmd.affected_ports().contains(&2375));
    assert!(cmd.affected_ports().contains(&80));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
}

#[test]
fn review14_round7_fix_rows() {
    // Braced ANSI-C hex masks to a byte; continued negation before redirect.
    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let no_exec_engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    let masked_find = r#"find . $'-\x{165}xec' echo {} \;"#;
    let lowered = lower(masked_find, ShellDialect::Sh);
    assert!(lowered
        .intents
        .iter()
        .any(|intent| intent.primary_intent_name() == "arbitrary_exec"));
    assert!(
        !no_exec_engine
            .check(masked_find, ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    let neg_redirect = lower("!\\\n>log touch marker\n", ShellDialect::Sh);
    assert!(neg_redirect
        .intents
        .iter()
        .any(|intent| intent.program == "touch"));
    assert!(neg_redirect
        .intents
        .iter()
        .any(|intent| intent.has_file_write()
            && intent.affected_paths().contains(&"log".to_string())));

    // OpenSSL s_client only emits explicit endpoints and filters proxy/pass credentials.
    let secret = "1234-secret";
    for (script, expected_domain, expected_port) in [
        (
            format!("openssl s_client -connect host.example:443 -pass pass:{secret}"),
            "host.example",
            443u16,
        ),
        (
            format!("openssl s_client -connect=blocked.example:8443 -pass pass:{secret}"),
            "blocked.example",
            8443,
        ),
        (
            format!("openssl s_client --connect=blocked.example:8443 --pass={secret}"),
            "blocked.example",
            8443,
        ),
    ] {
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_domains().contains(&expected_domain.to_string()),
            "{script}: {:?}",
            cmd.network_domains()
        );
        assert!(cmd.affected_ports().contains(&expected_port), "{script}");
        assert!(
            !cmd.network_targets()
                .iter()
                .any(|target| target.contains(secret)),
            "{script}: {:?}",
            cmd.network_targets()
        );
        assert!(!cmd.affected_paths().contains(&secret.to_string()));
        assert!(!cmd.describe_actions().join(" ").contains(secret));
    }
    let proxy_pass_script = format!(
        "openssl s_client -proxy proxy.example:8080 -proxy_user alice -proxy_pass pass:{secret} -connect host.example:443"
    );
    let proxy_pass = lower(&proxy_pass_script, ShellDialect::Sh);
    let cmd = &proxy_pass.intents[0];
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains(secret), "{actions}");
    assert!(!cmd.affected_paths().contains(&secret.to_string()));
    assert!(cmd
        .intents
        .iter()
        .all(|intent| !format!("{intent:?}").contains(secret)));
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let eval = engine
        .evaluate(&proxy_pass_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains(secret), "{all_actions}");

    // HTTPie --download unresolved writes and explicit stdout behavior.
    let implicit_dl = lower("http -d https://files.example/report", ShellDialect::Sh);
    let cmd = &implicit_dl.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));
    let explicit_dl = lower(
        "http --download -o report https://files.example/report",
        ShellDialect::Sh,
    );
    let paths = explicit_dl.intents[0].affected_paths();
    assert!(paths.contains(&"report".to_string()), "{paths:?}");
    assert!(
        !paths.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{paths:?}"
    );
    let stdout_dl = lower(
        "http -d -o - https://files.example/report",
        ShellDialect::Sh,
    );
    assert!(!stdout_dl.intents[0].has_file_write());

    // Wget abbreviated directory, password, and input-file handling.
    let wdir = lower(
        "wget --directory-pref=/tmp/restricted https://files.example/report",
        ShellDialect::Sh,
    );
    assert!(wdir.intents[0]
        .affected_paths()
        .contains(&"/tmp/restricted/report".to_string()));
    let wpass = lower(
        "wget --passw -PMARKER https://files.example/report",
        ShellDialect::Sh,
    );
    let cmd = &wpass.intents[0];
    let paths = cmd.affected_paths();
    assert!(!paths.contains(&"MARKER/report".to_string()), "{paths:?}");
    assert!(paths.contains(&"report".to_string()), "{paths:?}");
    assert!(!cmd.describe_actions().join(" ").contains("MARKER"));
    for script in ["wget --input-f=urls.txt", "wget --input-f urls.txt"] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(lowered.intents[0].has_file_write(), "{script}");
        assert!(
            lowered.intents[0]
                .affected_paths()
                .contains(&"unknown.invalid/unresolved-path".to_string()),
            "{script}"
        );
    }

    // Curl per-segment proto-default, extra arity, and scheme defaults.
    let script = "curl --proto-default https first.example/a --next second.example/b";
    {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let ports = cmd.affected_ports();
        assert!(ports.contains(&443), "{script}: {ports:?}");
        assert!(ports.contains(&80), "{script}: {ports:?}");
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"first.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"second.example".to_string()),
            "{script}: {domains:?}"
        );
    }
    for script in [
        "curl -O --curves X25519 https://files.example/report",
        "curl -O --proxy-capath /certs/roots https://files.example/report",
        "curl -O --proxy-tls13-ciphers TLS_AES_128_GCM_SHA256 https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"X25519".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"roots".to_string()),
            "{script}: {domains:?}"
        );
    }
    let ftp = lower("curl ftp://files.example/report", ShellDialect::Sh);
    assert!(ftp.intents[0].affected_ports().contains(&21));
    let ftp_explicit = lower("curl ftp://files.example:2121/report", ShellDialect::Sh);
    assert!(ftp_explicit.intents[0].affected_ports().contains(&2121));
    assert!(!ftp_explicit.intents[0].affected_ports().contains(&21));
    let git_ssh = lower("git clone ssh://host.example/project.git", ShellDialect::Sh);
    assert!(git_ssh.intents[0].affected_ports().contains(&22));
    let git_ssh_explicit = lower(
        "git clone ssh://host.example:2222/project.git",
        ShellDialect::Sh,
    );
    assert!(git_ssh_explicit.intents[0].affected_ports().contains(&2222));
    assert!(!git_ssh_explicit.intents[0].affected_ports().contains(&22));

    // Git SCP path @ and colon-containing local paths.
    for script in [
        "git clone blocked.example:group/project@v2.git",
        "git clone git@blocked.example:group/project@v2.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"blocked.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(cmd.affected_ports().contains(&22), "{script}");
        assert!(
            cmd.affected_paths().contains(&"project@v2".to_string()),
            "{script}: {:?}",
            cmd.affected_paths()
        );
    }
    let git_bare_at = lower(
        "git clone --bare blocked.example:project@v2.git",
        ShellDialect::Sh,
    );
    assert!(git_bare_at.intents[0]
        .affected_paths()
        .contains(&"project@v2.git".to_string()));
    let git_rm_colon = lower("git rm notes:2026", ShellDialect::Sh);
    assert!(git_rm_colon.intents[0].has_file_delete());
    assert!(git_rm_colon.intents[0]
        .affected_paths()
        .contains(&"notes:2026".to_string()));
    let clone_colon = lower(
        "git clone https://example.com/repo.git cache:v1",
        ShellDialect::Sh,
    );
    let paths = clone_colon.intents[0].affected_paths();
    assert!(paths.contains(&"cache:v1".to_string()), "{paths:?}");
    assert!(!paths.contains(&"repo".to_string()), "{paths:?}");

    // HTTPie request-content options stay out of endpoints.
    for script in [
        "http --raw example.com:8443 https://files.example/report",
        "http -p hb https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert_eq!(
            domains,
            vec!["files.example".to_string()],
            "{script}: {domains:?}"
        );
        assert!(cmd.affected_ports().contains(&443), "{script}");
        assert!(!cmd.affected_ports().contains(&8443), "{script}");
    }
}

#[test]
fn review15_round8_fix_rows() {
    // Locale quoting in Bash, non-leading !, NUL heredoc, and multiple heredocs.
    let no_exec = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let no_exec_engine = Abalone::new(ValidationSpec::from_policy(no_exec)).unwrap();
    for script in [
        r#"find . $"-exec" echo {} \;"#,
        "find . $\"\\\n-exec\" echo {} \\;",
    ] {
        let lowered = lower(script, ShellDialect::Bash);
        assert!(
            lowered
                .intents
                .iter()
                .any(|intent| intent.primary_intent_name() == "arbitrary_exec"),
            "{script}: {:?}",
            lowered
                .intents
                .iter()
                .map(|intent| intent.primary_intent_name())
                .collect::<Vec<_>>()
        );
        assert!(
            !no_exec_engine
                .check(script, ShellDialect::Bash)
                .unwrap()
                .allowed
        );
    }
    let bang_arg = lower("printf '%s' !>log", ShellDialect::Sh);
    let cmd = &bang_arg.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"log".to_string()));
    assert!(parse_script("cat <<'EOF'\na\0b\nEOF\n", ShellDialect::Sh).is_err());
    assert!(parse_script("cat <<A <<B\nbodyA\nA\nbodyB\nB\n", ShellDialect::Sh).is_ok());

    // OpenSSL s_client defaults, host/port, positional, and file/credential separation.
    let client_default = lower(
        "openssl s_client -connect blocked.example -in input.pem",
        ShellDialect::Sh,
    );
    let cmd = &client_default.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&4433));
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"input.pem".to_string()), "{paths:?}");
    assert!(!paths.contains(&"blocked.example".to_string()), "{paths:?}");
    assert!(!paths.contains(&"4433".to_string()), "{paths:?}");

    let client_host_port = lower(
        "openssl s_client -host host.example -port 8443 -cert cert.pem -key key.pem",
        ShellDialect::Sh,
    );
    let cmd = &client_host_port.intents[0];
    assert!(cmd.network_domains().contains(&"host.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"cert.pem".to_string()), "{paths:?}");
    assert!(paths.contains(&"key.pem".to_string()), "{paths:?}");
    assert!(!paths.contains(&"host.example".to_string()), "{paths:?}");

    let client_positional = lower(
        "openssl s_client -in input.pem positional.example:9443",
        ShellDialect::Sh,
    );
    let cmd = &client_positional.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"positional.example".to_string()));
    assert!(cmd.affected_ports().contains(&9443));
    assert!(cmd.affected_paths().contains(&"input.pem".to_string()));

    let client_inline = lower(
        "openssl s_client -connect=inline.example:443",
        ShellDialect::Sh,
    );
    assert!(client_inline.intents[0]
        .network_domains()
        .contains(&"inline.example".to_string()));
    assert!(client_inline.intents[0].affected_ports().contains(&443));

    let secret = "proxy-secret-123";
    let proxy_script = format!(
        "openssl s_client -proxy proxy.example:8080 -proxy_user alice -proxy_pass pass:{secret} -connect host.example:443 -in input.pem"
    );
    let proxied = lower(&proxy_script, ShellDialect::Sh);
    let cmd = &proxied.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"proxy.example".to_string()),
        "{domains:?}"
    );
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(cmd.affected_ports().contains(&8080));
    assert!(cmd.affected_ports().contains(&443));
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"input.pem".to_string()), "{paths:?}");
    assert!(!paths.contains(&secret.to_string()), "{paths:?}");
    assert!(!paths.contains(&"alice".to_string()), "{paths:?}");
    let actions = format!(
        "{} {}",
        cmd.describe_actions().join(" "),
        Abalone::from_cedar_policy("permit(principal, action, resource);")
            .unwrap()
            .evaluate(&proxy_script, ShellDialect::Sh)
            .unwrap()
            .all_actions
            .join(" ")
    );
    assert!(!actions.contains(secret), "{actions}");
    assert!(!actions.contains("alice"), "{actions}");

    // HTTPie cert-key-pass stays out of endpoints/actions.
    let cert_pass_script =
        "http --cert cert.pem --cert-key key.pem --cert-key-pass Secret123 https://allowed.example";
    let cert_pass = lower(cert_pass_script, ShellDialect::Sh);
    let cmd = &cert_pass.intents[0];
    assert_eq!(cmd.network_domains(), vec!["allowed.example".to_string()]);
    assert!(!cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("Secret123")));
    assert!(!cmd.describe_actions().join(" ").contains("Secret123"));

    // Git submodule option operands do not displace the source.
    for (script, expected_domain, expected_port) in [
        (
            "git submodule add -b main https://blocked.example/lib.git libs/lib",
            "blocked.example",
            443u16,
        ),
        (
            "git submodule add --name custom blocked.example:repo.git libs/repo",
            "blocked.example",
            22,
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&expected_domain.to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"main".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"custom".to_string()),
            "{script}: {domains:?}"
        );
        assert!(cmd.affected_ports().contains(&expected_port), "{script}");
    }

    // Wget option-looking operands use shared arity and keep real writes.
    for script in [
        "wget --default-page -O- https://files.example/report",
        "wget --reject-regex -O- https://files.example/report",
        "wget --reject-r -O- https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
        assert!(!paths.contains(&"-".to_string()), "{script}: {paths:?}");
    }

    // SSH URI transport port, and Git SCP numeric path must not become a port.
    let ssh_uri = lower("ssh ssh://host.example:2222", ShellDialect::Sh);
    let ports = ssh_uri.intents[0].affected_ports();
    assert!(ports.contains(&2222), "{ports:?}");
    assert!(!ports.contains(&22), "{ports:?}");
    let ssh_uri_default = lower("ssh ssh://host.example", ShellDialect::Sh);
    assert!(ssh_uri_default.intents[0].affected_ports().contains(&22));
    let ssh_uri_override = lower("ssh -p 2200 ssh://host.example:2222", ShellDialect::Sh);
    let ports = ssh_uri_override.intents[0].affected_ports();
    assert!(ports.contains(&2200), "{ports:?}");
    assert!(!ports.contains(&2222), "{ports:?}");

    let scp_numeric = lower("git clone host.example:2026/repo.git", ShellDialect::Sh);
    let cmd = &scp_numeric.intents[0];
    assert!(cmd.network_domains().contains(&"host.example".to_string()));
    let ports = cmd.affected_ports();
    assert!(ports.contains(&22), "{ports:?}");
    assert!(!ports.contains(&2026), "{ports:?}");

    // Curl remaining arity and Docker --dns-opt.
    for script in [
        "curl -O --rate 1/s https://files.example/report",
        "curl -O --proxy-cert-type PEM https://files.example/report",
        "curl -O --proxy-key-type PEM https://files.example/report",
        "curl -O --proxy-pinnedpubkey abc123 https://files.example/report",
        "curl -O --parallel-max 10 https://files.example/report",
        "curl -O --expand-data '%{json}' https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
        let domains = cmd.network_domains();
        assert_eq!(
            domains,
            vec!["files.example".to_string()],
            "{script}: {domains:?}"
        );
    }
    let docker_dns_opt = lower(
        "docker run --dns-opt ndots:1 -p 8080:80 nginx",
        ShellDialect::Sh,
    );
    let cmd = &docker_dns_opt.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.affected_ports().contains(&80));
    assert!(!cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("ndots")));
}

#[test]
fn review16_round9_fix_rows() {
    // Heredoc nested modifier quote context stays fail-closed.
    assert!(parse_script(
        "cat <<${v:-'END'}\n$(touch marker)\n${v:-END}\n",
        ShellDialect::Bash
    )
    .is_err());
    assert!(parse_script(
        "cat <<${v:-'END'}\n$HOME\n${v:-'END'}\n",
        ShellDialect::Bash
    )
    .is_ok());

    // OpenSSL s_client PSK exact options, -port precedence, and msgfile.
    let marker = ["MARK", "ER"].concat();
    let identity_script =
        "openssl s_client -psk_identity customer.example -psk 01234567 -connect host.example:443";
    let identity = lower(identity_script, ShellDialect::Sh);
    let cmd = &identity.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(
        !domains.contains(&"customer.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&443));

    let session = lower(
        "openssl s_client -psk_session session.pem -connect host.example:443",
        ShellDialect::Sh,
    );
    let cmd = &session.intents[0];
    assert!(cmd.affected_paths().contains(&"session.pem".to_string()));
    assert!(cmd.network_domains().contains(&"host.example".to_string()));
    assert!(!cmd.network_domains().contains(&"session.pem".to_string()));

    let explicit_port = lower(
        "openssl s_client -port 8443 -connect blocked.example",
        ShellDialect::Sh,
    );
    let cmd = &explicit_port.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    assert!(!cmd.affected_ports().contains(&4433));

    let msgfile = lower(
        "openssl s_client -msg -msgfile trace.log -connect host.example:443",
        ShellDialect::Sh,
    );
    let cmd = &msgfile.intents[0];
    assert!(cmd.affected_paths().contains(&"trace.log".to_string()));
    assert!(cmd.network_domains().contains(&"host.example".to_string()));
    assert!(!cmd.network_domains().contains(&"trace.log".to_string()));
    assert!(!cmd.network_domains().contains(&marker));

    // Curl expanded destinations and expanded file outputs.
    let expand_url = lower(
        "curl --expand-url https://blocked.example:8443/report",
        ShellDialect::Sh,
    );
    let cmd = &expand_url.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));

    let expand_proxy_script =
        "curl --expand-proxy http://user:pass@proxy.example:8080 https://allowed.example";
    let expand_proxy = lower(expand_proxy_script, ShellDialect::Sh);
    let cmd = &expand_proxy.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"proxy.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"allowed.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&8080));
    let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
        .unwrap()
        .evaluate(expand_proxy_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains("user:pass"), "{all_actions}");

    for (script, expected_path) in [
        (
            "curl --expand-write-out '%output{report.txt}done' https://files.example/",
            "report.txt",
        ),
        (
            "curl --expand-dump-header headers.log --expand-output /dev/null https://files.example/",
            "headers.log",
        ),
        (
            "curl --expand-cookie-jar jar.txt https://files.example/",
            "jar.txt",
        ),
        (
            "curl --expand-output-dir /tmp/dir -O https://files.example/report",
            "/tmp/dir/report",
        ),
        (
            "curl --expand-output out.bin https://files.example/",
            "out.bin",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&expected_path.to_string()),
            "{script}: {paths:?}"
        );
    }
    let expand_external = lower(
        "curl --expand-write-out @format.txt https://files.example/",
        ShellDialect::Sh,
    );
    assert!(expand_external.intents[0]
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));

    // SSH config quote normalization.
    let quoted_ssh = lower(
        "ssh -o 'HostName=\"host.example\"' -o 'Port=\"2222\"' bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &quoted_ssh.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(
        domains.contains(&"bastion.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&2222));

    // Git clone /.git and repeated .git suffix destinations.
    for (script, expected) in [
        ("git clone https://host.example/project/.git", "project"),
        (
            "git clone https://host.example/project.git.git",
            "project.git",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&expected.to_string()), "{script}: {paths:?}");
    }

    // Wget rejected-log writes including spider and abbreviations.
    for script in [
        "wget -r --spider --rejected-log=reject.log https://files.example/",
        "wget -r --spider --rejected-log reject.log https://files.example/",
        "wget -r --spider --rejected-lo=reject.log https://files.example/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&"reject.log".to_string()),
            "{script}: {paths:?}"
        );
    }

    // Bash descriptor move vs explicit fd-1 file redirect.
    let move_only = lower("echo ok >&2-", ShellDialect::Bash);
    let cmd = &move_only.intents[0];
    assert!(!cmd.has_file_write());
    assert!(!cmd.affected_paths().contains(&"2-".to_string()));
    let fd1_file = lower("echo ok 1>&report", ShellDialect::Bash);
    let cmd = &fd1_file.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"report".to_string()));
}

#[test]
fn review16_round10_fix_rows() {
    // Command-substitution heredoc delimiters are rejected fail-closed.
    for script in [
        "cat <<$(echo 'END')\n$(touch marker)\n$(echo END)\n$(echo 'END')\n",
        "cat <<$(printf 'END')\n$(touch marker)\n$(printf END)\n",
        "cat <<`echo 'END'`\n$(touch marker)\n`echo END`\n",
    ] {
        assert!(
            parse_script(script, ShellDialect::Bash).is_err(),
            "{script:?}"
        );
    }

    // Quoted/escaped leading dash redirects are literal filenames.
    for (script, expected) in [
        ("echo ok >&\"-report\"", "-report"),
        ("echo ok >&'-report'", "-report"),
        ("echo ok >&\\-report", "-report"),
        ("echo ok 1>&\"-report\"", "-report"),
    ] {
        let lowered = lower(script, ShellDialect::Bash);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_file_write(), "{script}");
        assert!(
            cmd.affected_paths().contains(&expected.to_string()),
            "{script}: {:?}",
            cmd.affected_paths()
        );
    }

    // SSH quoted forwarding operands and exact transport precedence.
    let ssh_forward = lower(
        "ssh -o 'LocalForward \"8080\" \"db.example:5432\"' bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_forward.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"db.example".to_string()), "{domains:?}");
    assert!(
        domains.contains(&"bastion.example".to_string()),
        "{domains:?}"
    );
    let ports = cmd.affected_ports();
    assert!(ports.contains(&8080), "{ports:?}");
    assert!(ports.contains(&5432), "{ports:?}");
    assert!(ports.contains(&22), "{ports:?}");
    assert!(!domains.iter().any(|d| d.contains('"')), "{domains:?}");

    let ssh_override = lower(
        "ssh -p 2300 -o 'Port=\"2200\"' ssh://host.example:2222",
        ShellDialect::Sh,
    );
    let cmd = &ssh_override.intents[0];
    let ports = cmd.affected_ports();
    assert_eq!(ports, vec![2300], "ports={ports:?}");

    // Curl expanded HTTP/1.0 proxy destination.
    let proxy10 = lower(
        "curl --expand-proxy1.0 http://blocked.example:8080 https://allowed.example",
        ShellDialect::Sh,
    );
    let cmd = &proxy10.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"blocked.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"allowed.example".to_string()),
        "{domains:?}"
    );
    let ports = cmd.affected_ports();
    assert!(ports.contains(&8080), "{ports:?}");
    assert!(ports.contains(&443), "{ports:?}");

    // Docker daemon endpoint scan stops at container image/command.
    let docker_pre = lower(
        "docker --host tcp://daemon.example:2375 run nginx",
        ShellDialect::Sh,
    );
    assert!(docker_pre.intents[0]
        .network_domains()
        .contains(&"daemon.example".to_string()));
    let docker_post = lower(
        "docker run nginx echo --host=tcp://example.invalid:2375",
        ShellDialect::Sh,
    );
    assert!(!docker_post.intents[0]
        .network_domains()
        .contains(&"example.invalid".to_string()));

    // OpenSSL required PSK operands, implicit localhost, bind, CA paths.
    let marker = ["0123456789abcdef"].concat();
    let psk_script =
        format!("openssl s_client -psk_identity -psk -psk {marker} -connect host.example:443");
    let psk = lower(&psk_script, ShellDialect::Sh);
    let cmd = &psk.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(!domains.iter().any(|d| d.contains(&marker)), "{domains:?}");
    assert!(!cmd.affected_paths().iter().any(|p| p.contains(&marker)));
    let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
        .unwrap()
        .evaluate(&psk_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains(&marker), "{all_actions}");

    let default_tls = lower("openssl s_client", ShellDialect::Sh);
    let cmd = &default_tls.intents[0];
    assert!(cmd.network_domains().contains(&"localhost".to_string()));
    assert!(cmd.affected_ports().contains(&4433));
    let default_port = lower("openssl s_client -port 8443", ShellDialect::Sh);
    let cmd = &default_port.intents[0];
    assert!(cmd.network_domains().contains(&"localhost".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    let unix_mode = lower("openssl s_client -unix /tmp/sock", ShellDialect::Sh);
    assert!(!unix_mode.intents[0]
        .network_domains()
        .contains(&"localhost".to_string()));

    let bound = lower(
        "openssl s_client -bind 127.0.0.1:9000 -connect host.example:443",
        ShellDialect::Sh,
    );
    let cmd = &bound.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(!domains.contains(&"127.0.0.1".to_string()), "{domains:?}");
    assert!(!cmd.affected_ports().contains(&9000));

    for (script, expected_path, expected_dir) in [
        (
            "openssl s_client -verifyCAfile trust.pem -connect host.example:443",
            "trust.pem",
            "host.example",
        ),
        (
            "openssl s_client -verifyCApath /etc/ssl/certs -connect host.example:443",
            "/etc/ssl/certs",
            "host.example",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.affected_paths().contains(&expected_path.to_string()));
        let domains = cmd.network_domains();
        assert!(domains.contains(&expected_dir.to_string()), "{domains:?}");
        assert!(!domains.contains(&expected_path.to_string()), "{domains:?}");
    }

    // Git negated bare/mirror modes and explicit destination.
    for (script, expected) in [
        (
            "git clone --bare --no-bare https://host.example/project.git",
            "project",
        ),
        (
            "git clone --no-bare --bare https://host.example/project.git",
            "project.git",
        ),
        (
            "git clone --mirror --no-mirror https://host.example/project.git",
            "project",
        ),
        (
            "git clone --bare https://host.example/project.git target",
            "target",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&expected.to_string()), "{script}: {paths:?}");
    }

    // Wget rejected-log literal dash path vs normal log.
    for script in [
        "wget -r --spider --rejected-log=- https://files.example/",
        "wget -r --spider --rejected-log - https://files.example/",
        "wget -r --spider --rejected-lo=- https://files.example/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_file_write(), "{script}");
        assert!(
            cmd.affected_paths().contains(&"-".to_string()),
            "{script}: {:?}",
            cmd.affected_paths()
        );
    }
}

#[test]
fn review16_round11_fix_rows() {
    // Mixed/nested heredoc delimiter substitutions are rejected fail-closed.
    for script in [
        "cat <<'X'$(echo END)\ntouch marker\nX\n",
        "cat <<${v:-$(echo END)}\n$(touch marker)\n${v:-END}\n",
        "cat <<${v:-`echo END`}\n$(touch marker)\n`echo END`\n",
    ] {
        assert!(
            parse_script(script, ShellDialect::Bash).is_err(),
            "{script:?}"
        );
    }
    // Quoted literal delimiter text remains accepted.
    assert!(parse_script("cat <<'$('\n$HOME\n$(\n", ShellDialect::Bash).is_ok());

    // Missing Docker option operands must not panic.
    for script in [
        "docker run --name",
        "docker run -p",
        "docker run --host",
        "docker run -H",
        "docker run --volume",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(!lowered.intents.is_empty(), "{script}");
    }

    // OpenSSL -writerand is a file path, including leading-dash filename.
    let writerand = lower(
        "openssl s_client -writerand rand.pem -connect host.example:443",
        ShellDialect::Sh,
    );
    let cmd = &writerand.intents[0];
    assert!(cmd.affected_paths().contains(&"rand.pem".to_string()));
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(!domains.contains(&"rand.pem".to_string()), "{domains:?}");

    let marker = ["fedcba9876543210"].concat();
    let writerand_dash_script =
        format!("openssl s_client -writerand -psk -psk {marker} -connect host.example:443");
    let writerand_dash = lower(&writerand_dash_script, ShellDialect::Sh);
    let cmd = &writerand_dash.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(!domains.iter().any(|d| d.contains(&marker)), "{domains:?}");
    assert!(!cmd.affected_paths().iter().any(|p| p.contains(&marker)));
    let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
        .unwrap()
        .evaluate(&writerand_dash_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains(&marker), "{all_actions}");

    // Curl static --variable expansion resolves destinations and writes;
    // unresolved effect-bearing expansions stay visible fail-closed.
    let var_proxy = lower(
        "curl --variable proxy=http://blocked.example:8080 --expand-proxy1.0 '{{proxy}}' https://allowed.example",
        ShellDialect::Sh,
    );
    let cmd = &var_proxy.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"blocked.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"allowed.example".to_string()),
        "{domains:?}"
    );
    let ports = cmd.affected_ports();
    assert!(ports.contains(&8080), "{ports:?}");
    assert!(ports.contains(&443), "{ports:?}");

    let var_write = lower(
        "curl --variable out='%output{secret.txt}' --expand-write-out '{{out}}' https://files.example/",
        ShellDialect::Sh,
    );
    let cmd = &var_write.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"secret.txt".to_string()));

    let unresolved_url = lower("curl --expand-url '{{missing}}'", ShellDialect::Sh);
    let cmd = &unresolved_url.intents[0];
    assert!(
        !cmd.network_targets().is_empty(),
        "unresolved expanded url must remain visible"
    );
    let unresolved_write = lower(
        "curl --expand-write-out '{{missing}}' https://files.example/",
        ShellDialect::Sh,
    );
    let cmd = &unresolved_write.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));

    // SSH repeated port specs keep first obtained value.
    for script in [
        "ssh -o Port=2222 -o Port=2200 host.example",
        "ssh -oPort=2222 -oPort=2200 host.example",
        "ssh -o 'Port=\"2222\"' -o 'Port=\"2200\"' host.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let ports = lowered.intents[0].affected_ports();
        assert!(ports.contains(&2222), "{script}: {ports:?}");
        assert!(!ports.contains(&2200), "{script}: {ports:?}");
    }

    // SSH -E appends a client-side log; remote command -E is excluded.
    let ssh_log = lower("ssh -E session.log host.example", ShellDialect::Sh);
    let cmd = &ssh_log.intents[0];
    assert!(cmd.affected_paths().contains(&"session.log".to_string()));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::FileWrite { paths, append: true } if paths.contains(&"session.log".to_string())
    )));
    let ssh_attached = lower("ssh -Esession.log host.example", ShellDialect::Sh);
    assert!(ssh_attached.intents[0]
        .affected_paths()
        .contains(&"session.log".to_string()));
    let ssh_remote_log = lower("ssh host.example echo -E remote.log", ShellDialect::Sh);
    assert!(!ssh_remote_log.intents[0]
        .affected_paths()
        .contains(&"remote.log".to_string()));
    assert!(!ssh_remote_log.intents[0]
        .effects
        .iter()
        .any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, .. } if paths.contains(&"remote.log".to_string())
        )));
}

#[test]
fn review16_round12_fix_rows() {
    // Continued process substitution inside modifiers is rejected in heredocs.
    assert!(parse_script(
        "cat <<${v:-<\\\n(touch marker)}\nbody\n${v:-END}\n",
        ShellDialect::Bash
    )
    .is_err());

    // ANSI-C control escapes decode and NUL truncates like Bash.
    let find_script = "find . $'-exec\\c@ignored' echo '{}' \\;";
    let lowered = lower(find_script, ShellDialect::Bash);
    assert!(lowered.intents[0].intents.iter().any(|intent| matches!(
        intent,
        IntentKind::ArbitraryExec { runner } if runner == "find -exec"
    )));

    // Curl bounded chained expansion remains fast and visible fail-closed.
    let mut chain = vec![
        "curl".to_string(),
        "--variable".to_string(),
        "x=a".to_string(),
    ];
    for _ in 0..20 {
        chain.push("--expand-variable".to_string());
        chain.push("x={{x}}{{x}}".to_string());
    }
    chain.push("--expand-url".to_string());
    chain.push("https://files.example/{{x}}".to_string());
    let quoted_chain: Vec<String> = chain
        .iter()
        .map(|arg| {
            if arg.contains('{') || arg.contains('*') {
                format!("'{arg}'")
            } else {
                arg.clone()
            }
        })
        .collect();
    let chain_script = quoted_chain.join(" ");
    let bounded = lower(&chain_script, ShellDialect::Sh);
    assert!(!bounded.intents[0].network_targets().is_empty());

    // Curl variables are global across --next and -: segments.
    for separator in ["--next", "-:"] {
        let script = format!(
            "curl --variable url=https://blocked.example:8443 https://allowed.example {separator} --expand-url '{{{{url}}}}'"
        );
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"blocked.example".to_string()),
            "{separator}: {domains:?}"
        );
        assert!(
            domains.contains(&"allowed.example".to_string()),
            "{separator}: {domains:?}"
        );
        let ports = cmd.affected_ports();
        assert!(ports.contains(&8443), "{separator}: {ports:?}");
        assert!(ports.contains(&443), "{separator}: {ports:?}");
    }

    // Unresolved expanded URL preserves known authority and unresolved marker.
    let partial = lower(
        "curl --expand-url 'https://blocked.example:8443/{{missing}}'",
        ShellDialect::Sh,
    );
    let cmd = &partial.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    let targets = cmd.network_targets();
    assert!(
        targets.iter().any(|t| t.contains("blocked.example")),
        "{targets:?}"
    );
    assert!(
        targets
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")),
        "{targets:?}"
    );

    // Dynamic and invalidated curl assignments fail closed.
    let dynamic = lower(
        "curl --variable fmt=\"$FORMAT\" --expand-write-out '{{fmt}}' https://files.example/",
        ShellDialect::Sh,
    );
    let cmd = &dynamic.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));

    let invalidated = lower(
        "curl --variable url=https://blocked.example:8443 --variable 'url@missing' --expand-url '{{url}}' https://allowed.example",
        ShellDialect::Sh,
    );
    let domains = invalidated.intents[0].network_domains();
    assert!(
        !domains.contains(&"blocked.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"allowed.example".to_string()),
        "{domains:?}"
    );

    // OpenSSL requestCAfile/provider-path consume required operands and stay paths.
    let marker = ["0011aabbccdd"].concat();
    let request_ca_script =
        format!("openssl s_client -requestCAfile -psk -psk {marker} -connect host.example:443");
    let request_ca = lower(&request_ca_script, ShellDialect::Sh);
    let cmd = &request_ca.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(!domains.iter().any(|d| d.contains(&marker)), "{domains:?}");
    assert!(!cmd.affected_paths().iter().any(|p| p.contains(&marker)));
    let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
        .unwrap()
        .evaluate(&request_ca_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains(&marker), "{all_actions}");

    let request_ca_path = lower(
        "openssl s_client -requestCAfile trust.pem -connect host.example:443",
        ShellDialect::Sh,
    );
    let cmd = &request_ca_path.intents[0];
    assert!(cmd.affected_paths().contains(&"trust.pem".to_string()));
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(!domains.contains(&"trust.pem".to_string()), "{domains:?}");

    let provider_path = lower(
        "openssl s_client -provider-path /opt/prov -connect host.example:443",
        ShellDialect::Sh,
    );
    let cmd = &provider_path.intents[0];
    assert!(cmd.affected_paths().contains(&"/opt/prov".to_string()));
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(!domains.contains(&"/opt/prov".to_string()), "{domains:?}");

    // Git push recurse-submodules consumes required value.
    for script in [
        "git push --recurse-submodules check https://blocked.example:8443/repo.git",
        "git push --recurse-submodules=check https://blocked.example:8443/repo.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_domains()
                .contains(&"blocked.example".to_string()),
            "{script}: {:?}",
            cmd.network_domains()
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
    }

    // SSH port uses single initially-unset encounter order across forms.
    let config_first = lower("ssh -o Port=2222 -p 2200 host.example", ShellDialect::Sh);
    assert_eq!(config_first.intents[0].affected_ports(), vec![2222]);
    let flag_first = lower("ssh -p 2200 -o Port=2222 host.example", ShellDialect::Sh);
    assert_eq!(flag_first.intents[0].affected_ports(), vec![2200]);
    let attached_config_first = lower("ssh -oPort=2222 -p2200 host.example", ShellDialect::Sh);
    assert_eq!(
        attached_config_first.intents[0].affected_ports(),
        vec![2222]
    );

    // SSH -E last destination wins.
    let ssh_log = lower(
        "ssh -E first.log -E second.log host.example",
        ShellDialect::Sh,
    );
    let cmd = &ssh_log.intents[0];
    assert!(cmd.affected_paths().contains(&"second.log".to_string()));
    assert!(!cmd.affected_paths().contains(&"first.log".to_string()));
    assert!(!cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::FileWrite { paths, .. } if paths.contains(&"first.log".to_string())
    )));

    // Docker run remaining value-taking options preserve publications/listener.
    for script in [
        "docker run --umask 077 -p 8080:80 nginx",
        "docker run --cpu-count 2 -p 8080:80 nginx",
        "docker run --cpu-percent 50 -p 8080:80 nginx",
        "docker run --io-maxbandwidth 1g -p 8080:80 nginx",
        "docker run --io-maxiops 100 -p 8080:80 nginx",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_network_listen(), "{script}");
        let ports = cmd.affected_ports();
        assert!(ports.contains(&8080), "{script}: {ports:?}");
        assert!(ports.contains(&80), "{script}: {ports:?}");
    }
}

#[test]
fn review16_round13_fix_rows() {
    // ANSI-C \c\\ consumes both backslashes (maps to 0x1c).
    let control_path = lower("touch $'\\c\\\\'", ShellDialect::Bash);
    let paths = control_path.intents[0].affected_paths();
    assert!(paths.iter().any(|p| p == "\u{1c}"), "{paths:?}");
    assert!(
        !paths.iter().any(|p| p == "\u{1c}\\"),
        "extra literal backslash leaked: {paths:?}"
    );

    // OpenSSL -xchain_build is a boolean and must not consume -psk.
    let marker = ["a1b2c3d4e5f6"].concat();
    let xchain_script =
        format!("openssl s_client -xchain_build -psk {marker} -connect host.example:443");
    let xchain = lower(&xchain_script, ShellDialect::Sh);
    let cmd = &xchain.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"host.example".to_string()), "{domains:?}");
    assert!(!domains.iter().any(|d| d.contains(&marker)), "{domains:?}");
    assert!(!cmd.affected_paths().iter().any(|p| p.contains(&marker)));
    let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
        .unwrap()
        .evaluate(&xchain_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains(&marker), "{all_actions}");

    // Ranged curl variable assignment invalidates underlying variable.
    let ranged = lower(
        "curl --variable fmt=quiet --variable 'fmt[0-]=%output{report}' --expand-write-out '{{fmt}}' https://files.example/",
        ShellDialect::Sh,
    );
    let cmd = &ranged.intents[0];
    assert!(cmd.has_file_write());
    let paths = cmd.affected_paths();
    assert!(
        paths.contains(&"report".to_string())
            || paths.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{paths:?}"
    );

    // Expanded assignment name invalidates resolved binding, not literal template.
    let expanded_name = lower(
        "curl --variable name=url --variable url=https://allowed.example --expand-variable '{{name}}=https://blocked.example/{{missing}}' --expand-url '{{url}}'",
        ShellDialect::Sh,
    );
    let cmd = &expanded_name.intents[0];
    let domains = cmd.network_domains();
    assert!(
        !domains.contains(&"allowed.example".to_string()),
        "stale binding survived: {domains:?}"
    );
    let targets = cmd.network_targets();
    assert!(
        targets.iter().any(|t| t.contains("blocked.example")
            || t.contains("unresolved")
            || t.contains("unknown.invalid")),
        "{targets:?}"
    );

    // Expansion overflow preserves statically known authority domain and port.
    let mut overflow_script = vec![
        "curl".to_string(),
        "--variable".to_string(),
        "huge=a".to_string(),
    ];
    for _ in 0..20 {
        overflow_script.push("--expand-variable".to_string());
        overflow_script.push("huge={{huge}}{{huge}}".to_string());
    }
    overflow_script.push("--expand-url".to_string());
    overflow_script.push("'https://blocked.example:8443/{{huge}}'".to_string());
    let overflow_joined = overflow_script
        .iter()
        .map(|arg| {
            if arg.contains('{') && !arg.starts_with('\'') {
                format!("'{arg}'")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let overflow = lower(&overflow_joined, ShellDialect::Sh);
    let cmd = &overflow.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    let targets = cmd.network_targets();
    assert!(
        targets
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")),
        "{targets:?}"
    );

    // Global curl variables apply to positional protocol defaults across segments.
    for separator in ["--next", "-:"] {
        let script = format!(
            "curl --variable p=https http://first.example {separator} --expand-proto-default '{{{{p}}}}' second.example"
        );
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"first.example".to_string()),
            "{separator}: {domains:?}"
        );
        assert!(
            domains.contains(&"second.example".to_string()),
            "{separator}: {domains:?}"
        );
        let ports = cmd.affected_ports();
        assert!(ports.contains(&80), "{separator}: {ports:?}");
        assert!(ports.contains(&443), "{separator}: {ports:?}");
    }

    // Output-directory joining respects aggregate path byte budget.
    let large_dir = "d".repeat(65_536);
    let mut output_dir_script = format!("curl --output-dir '{large_dir}' --remote-name-all");
    for index in 0..20 {
        output_dir_script.push_str(&format!(" https://files.example/f{index}"));
    }
    let dir_lowered = lower(&output_dir_script, ShellDialect::Sh);
    let cmd = &dir_lowered.intents[0];
    let paths = cmd.affected_paths();
    assert!(
        paths.contains(&"unknown.invalid/unresolved-path".to_string()),
        "overflow marker missing: {:?}",
        paths.iter().map(|p| p.len()).collect::<Vec<_>>()
    );
    let total_path_bytes: usize = paths.iter().map(String::len).sum();
    assert!(
        total_path_bytes <= 2 * 1024 * 1024,
        "path amplification exceeded budget: {total_path_bytes}"
    );
}

#[test]
fn review16_round14_fix_rows() {
    // Literal ! pattern alternative in case arms.
    assert!(parse_script("case x in x|!) echo ok;; esac", ShellDialect::Bash).is_ok());
    assert!(parse_script("case x in !) echo bang;; esac", ShellDialect::Bash).is_ok());
    assert!(parse_script("! echo ok | cat", ShellDialect::Bash).is_ok());

    // Git clone storage-format options consume required operands.
    for script in [
        "git clone --ref-storage-format files https://blocked.example:8443/project.git",
        "git clone --object-storage-format=files https://blocked.example:8443/project.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"blocked.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"files".to_string()),
            "{script}: {domains:?}"
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
        let paths = cmd.affected_paths();
        assert!(
            paths.contains(&"project".to_string()),
            "{script}: {paths:?}"
        );
        assert!(!paths.contains(&"files".to_string()), "{script}: {paths:?}");
    }

    // Final --proto-default applies to positional URLs in same segment.
    for script in [
        "curl files.example/report --proto-default https",
        "curl files.example/report --expand-proto-default https",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let ports = cmd.affected_ports();
        assert!(ports.contains(&443), "{script}: {ports:?}");
        assert!(!ports.contains(&80), "{script}: {ports:?}");
    }

    // --out-null consumes an output slot without writing.
    let out_null = lower(
        "curl --out-null -O https://files.example/first https://files.example/second",
        ShellDialect::Sh,
    );
    let cmd = &out_null.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"second".to_string()), "{paths:?}");
    assert!(!paths.contains(&"first".to_string()), "{paths:?}");

    // Derived - filename is literal; explicit -o - remains stdout.
    let derived_dash = lower(
        "curl --output-dir downloads -O https://files.example/-",
        ShellDialect::Sh,
    );
    let cmd = &derived_dash.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"downloads/-".to_string()));
    let plain_dash = lower("curl -O https://files.example/-", ShellDialect::Sh);
    let cmd = &plain_dash.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"-".to_string()));
    let explicit_stdout = lower("curl -o - https://files.example/file", ShellDialect::Sh);
    let cmd = &explicit_stdout.intents[0];
    assert!(!cmd.has_file_write());

    // Join budget does not suppress independent outputs after --next.
    let large_dir = "d".repeat(65_536);
    let mut budget_script = format!("curl --output-dir '{large_dir}' --remote-name-all");
    for index in 0..20 {
        budget_script.push_str(&format!(" https://files.example/f{index}"));
    }
    budget_script.push_str(" --next -o report https://files.example/data");
    let budget = lower(&budget_script, ShellDialect::Sh);
    let paths = budget.intents[0].affected_paths();
    assert!(
        paths.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{paths:?}"
    );
    assert!(paths.contains(&"report".to_string()), "{paths:?}");

    // Root output directory preserves leading slash when joined.
    let root_dir = lower(
        "curl --output-dir / -O https://files.example/file",
        ShellDialect::Sh,
    );
    assert!(root_dir.intents[0]
        .affected_paths()
        .contains(&"/file".to_string()));

    // Overflow preserves known authority even when delimiter is in suffix chunk.
    let long_suffix = "x".repeat(70_000);
    let overflow_script = format!(
        "curl --variable host=blocked.example:8443 --expand-url 'https://{{{{host}}}}/{long_suffix}'"
    );
    let overflow = lower(&overflow_script, ShellDialect::Sh);
    let cmd = &overflow.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"blocked.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&8443));
    let targets = cmd.network_targets();
    assert!(
        targets
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")),
        "{targets:?}"
    );
}

#[test]
fn review16_round15_fix_rows() {
    // Numeric dup target followed by adjacent redirect parses.
    assert!(parse_script("echo hi 2>&01>out", ShellDialect::Bash).is_ok());

    // Git clone ref storage format alias abbreviations consume required value.
    for script in [
        "git clone --ref- files https://blocked.example:8443/project.git",
        "git clone --ref-format files https://blocked.example:8443/project.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"blocked.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"files".to_string()),
            "{script}: {domains:?}"
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
        let paths = cmd.affected_paths();
        assert!(
            paths.contains(&"project".to_string()),
            "{script}: {paths:?}"
        );
        assert!(!paths.contains(&"files".to_string()), "{script}: {paths:?}");
    }

    // Scheme-less curl authority preserved on unresolved expansion.
    let schemeless = lower(
        "curl --proto-default https --expand-url 'files.example:8443/{{missing}}'",
        ShellDialect::Sh,
    );
    let cmd = &schemeless.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"files.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&8443));
    let targets = cmd.network_targets();
    assert!(
        targets
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")),
        "{targets:?}"
    );

    // New curl value options consume operands without shifting output slots.
    let keepalive = lower(
        "curl --keepalive-cnt 3 --out-null -O https://files.example/first https://files.example/second",
        ShellDialect::Sh,
    );
    let cmd = &keepalive.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"second".to_string()), "{paths:?}");
    assert!(!paths.contains(&"first".to_string()), "{paths:?}");
    for script in [
        "curl --crlfile revocations.pem --out-null -O https://files.example/first https://files.example/second",
        "curl --proxy-crlfile revocations.pem --out-null -O https://files.example/first https://files.example/second",
        "curl --parallel-max-host 4 --out-null -O https://files.example/first https://files.example/second",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&"second".to_string()),
            "{script}: {paths:?}"
        );
        assert!(!paths.contains(&"first".to_string()), "{script}: {paths:?}");
    }

    // Negated remote-name slots in ordered output pairing.
    let negated = lower(
        "curl --remote-name-all --no-remote-name -O --out-null https://files.example/first https://files.example/second https://files.example/third",
        ShellDialect::Sh,
    );
    let paths = negated.intents[0].affected_paths();
    assert!(paths.contains(&"second".to_string()), "{paths:?}");
    assert!(!paths.contains(&"first".to_string()), "{paths:?}");
    assert!(!paths.contains(&"third".to_string()), "{paths:?}");

    // Unmatched placeholder remains visible without stalling.
    let unclosed = lower(
        "curl --expand-url 'files.example/{{unclosed'",
        ShellDialect::Sh,
    );
    assert!(!unclosed.intents[0].network_targets().is_empty());

    // Wget and aria2c directory joins use aggregate path budget.
    let large_dir = "d".repeat(65_536);
    let mut wget_script = format!("wget -P '{large_dir}'");
    let mut aria_script = format!("aria2c --dir '{large_dir}'");
    for index in 0..20 {
        wget_script.push_str(&format!(" https://files.example/f{index}"));
        aria_script.push_str(&format!(" https://files.example/f{index}"));
    }
    for script in [wget_script, aria_script] {
        let lowered = lower(&script, ShellDialect::Sh);
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&"unknown.invalid/unresolved-path".to_string()),
            "overflow marker missing"
        );
        let total_path_bytes: usize = paths.iter().map(String::len).sum();
        assert!(
            total_path_bytes <= 2 * 1024 * 1024,
            "path amplification exceeded budget: {total_path_bytes}"
        );
    }
}

#[test]
fn review16_round16_fix_rows() {
    // Remaining curl value options preserve output slot pairing.
    let ip_tos = lower(
        "curl --ip-tos CS5 --out-null -O https://files.example/first https://files.example/second",
        ShellDialect::Sh,
    );
    let paths = ip_tos.intents[0].affected_paths();
    assert!(paths.contains(&"second".to_string()), "{paths:?}");
    assert!(!paths.contains(&"first".to_string()), "{paths:?}");

    // --httpsig-key secret marker stays out of endpoints and actions.
    let marker = ["abcdef0123456789"].concat();
    let httpsig_script = format!("curl --httpsig-key {marker} https://files.example/report");
    let httpsig = lower(&httpsig_script, ShellDialect::Sh);
    let cmd = &httpsig.intents[0];
    let domains = cmd.network_domains();
    assert!(!domains.iter().any(|d| d.contains(&marker)), "{domains:?}");
    assert!(!cmd.network_targets().iter().any(|t| t.contains(&marker)));
    assert!(!cmd.affected_paths().iter().any(|p| p.contains(&marker)));
    let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
        .unwrap()
        .evaluate(&httpsig_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains(&marker), "{all_actions}");

    // User-qualified scheme-less authority preserved unresolved and overflow.
    let userinfo = lower(
        "curl --proto-default https --expand-url 'alice@files.example:8443/{{missing}}'",
        ShellDialect::Sh,
    );
    let cmd = &userinfo.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"files.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));

    let long_suffix = "y".repeat(70_000);
    let userinfo_overflow_script = format!(
        "curl --variable h=alice@files.example:8443 --expand-url '{{{{h}}}}/{long_suffix}'"
    );
    let userinfo_overflow = lower(&userinfo_overflow_script, ShellDialect::Sh);
    let cmd = &userinfo_overflow.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"files.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));

    // Malformed %output{ suffix stops scanning and retains preceding output.
    let malformed = format!("%output{{good.txt}}{}", "%output{".repeat(4000));
    let malformed_script = format!("curl --write-out '{malformed}' https://files.example/");
    let malformed_lowered = lower(&malformed_script, ShellDialect::Sh);
    let paths = malformed_lowered.intents[0].affected_paths();
    assert!(paths.contains(&"good.txt".to_string()), "{paths:?}");

    // Git clone object storage filesystem payload adds write target.
    for script in [
        "git clone --object-storage-format files:///tmp/objects https://files.example/project.git",
        "git clone --ref-storage-format files:///tmp/refs https://files.example/project.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(
            paths.contains(&"project".to_string()),
            "{script}: {paths:?}"
        );
        let expected_storage = if script.contains("object-storage") {
            "/tmp/objects"
        } else {
            "/tmp/refs"
        };
        assert!(
            paths.contains(&expected_storage.to_string()),
            "{script}: {paths:?}"
        );
        assert!(cmd.network_domains().contains(&"files.example".to_string()));
    }

    // Curl SSL session cache write target.
    let sessions = lower(
        "curl --ssl-sessions sessions.txt https://example.com",
        ShellDialect::Sh,
    );
    let cmd = &sessions.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"sessions.txt".to_string()));
}

#[test]
fn review16_round17_fix_rows() {
    // Process substitution inside double-quoted modifier stays literal.
    let literal = lower("echo \"${v:-<(echo hello)}\"", ShellDialect::Bash);
    assert_eq!(literal.intents.len(), 1);
    let active = lower("echo \"${v:-$(echo hello)}\"", ShellDialect::Bash);
    assert!(active.intents.len() >= 2);

    // Git clone --naked aliases --bare including negation.
    for (script, expected) in [
        (
            "git clone --naked https://files.example/project.git",
            "project.git",
        ),
        (
            "git clone --naked --no-naked https://files.example/project.git",
            "project",
        ),
        (
            "git clone --no-naked --naked https://files.example/project.git",
            "project.git",
        ),
        (
            "git clone --bare --no-naked https://files.example/project.git",
            "project",
        ),
        (
            "git clone --naked --no-bare https://files.example/project.git",
            "project",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(paths.contains(&expected.to_string()), "{script}: {paths:?}");
        assert!(cmd.network_domains().contains(&"files.example".to_string()));
    }

    // Curl --ipfs-gateway explicit endpoints including expanded value.
    for script in [
        "curl --ipfs-gateway http://gateway.example:8080 ipfs://bafybeigagd5nmnn2iys2f3",
        "curl --variable gw=http://gateway.example:8080 --expand-ipfs-gateway '{{gw}}' ipfs://bafybeigagd5nmnn2iys2f3",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"gateway.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(cmd.affected_ports().contains(&8080), "{script}");
    }

    // Wget password aliases consume and redact values.
    for script in [
        "wget --http-passwd secret.example https://files.example/report",
        "wget --proxy-passwd secret.example https://files.example/report",
        "wget --http-passwd --secret.example https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"secret.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(!cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("secret.example")));
        assert!(cmd.affected_paths().contains(&"report".to_string()));
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains("secret.example"), "{script}: {actions}");
    }

    // Wget --backups optional inline does not consume URL.
    for script in [
        "wget --backups https://files.example/report",
        "wget --backups=3 https://files.example/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.network_domains().contains(&"files.example".to_string()));
        assert!(cmd.affected_paths().contains(&"report".to_string()));
    }

    // Wget spider negation last-wins.
    let spider_off = lower(
        "wget --spider --no-spider https://files.example/report",
        ShellDialect::Sh,
    );
    assert!(spider_off.intents[0].has_file_write());
    assert!(spider_off.intents[0]
        .affected_paths()
        .contains(&"report".to_string()));
    let spider = lower(
        "wget --spider https://files.example/report",
        ShellDialect::Sh,
    );
    assert!(!spider.intents[0].has_file_write());
    let spider_on = lower(
        "wget --no-spider --spider https://files.example/report",
        ShellDialect::Sh,
    );
    assert!(!spider_on.intents[0].has_file_write());
    let spider_eq_off = lower(
        "wget --spider=off https://files.example/report",
        ShellDialect::Sh,
    );
    assert!(spider_eq_off.intents[0].has_file_write());

    // Curl write-out backslash-percent escape leaves following directive visible.
    let escaped = lower(
        "curl -w '\\%%output{report.txt}' https://example.com",
        ShellDialect::Sh,
    );
    let cmd = &escaped.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"report.txt".to_string()));
    let literal_percent = lower("curl -w '%%literal' https://example.com", ShellDialect::Sh);
    assert!(!literal_percent.intents[0].has_file_write());

    // Valid write-out directive deduplication preserves order and scales.
    let mut write_out = String::new();
    for index in 0..5000 {
        write_out.push_str(&format!("%output{{f{index}.txt}}"));
    }
    write_out.push_str("%output{f0.txt}");
    let stress_script = format!("curl -w '{write_out}' https://example.com");
    let stress = lower(&stress_script, ShellDialect::Sh);
    let paths = stress.intents[0].affected_paths();
    assert_eq!(paths.len(), 5000);
    assert_eq!(paths.first().map(String::as_str), Some("f0.txt"));
    assert_eq!(paths.last().map(String::as_str), Some("f4999.txt"));
}

#[test]
fn review16_round18_fix_rows() {
    // Numeric prefix before process substitution is a word, not fd redirect.
    let numeric_ps = lower("printf '%s' 12<(echo hi)", ShellDialect::Bash);
    assert!(
        numeric_ps.intents.len() >= 2,
        "{:?}",
        numeric_ps.intents.len()
    );

    // SSH config unquoted comments stop at #.
    let ssh_comment = lower(
        "ssh -o 'HostName=actual.example # route' alias",
        ShellDialect::Sh,
    );
    let cmd = &ssh_comment.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"actual.example".to_string()),
        "{domains:?}"
    );
    assert!(!domains.iter().any(|d| d.contains("route")));
    assert!(!domains.iter().any(|d| d.contains('#')));

    // Curl --url @file / @- imply remote-name writes and unresolved network.
    for script in ["curl --url @urls.txt", "curl --url @-"] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_file_write(), "{script}");
        assert!(
            cmd.affected_paths()
                .contains(&"unknown.invalid/unresolved-path".to_string()),
            "{script}"
        );
        assert!(
            !cmd.network_targets().is_empty(),
            "{script}: unresolved network evidence missing"
        );
    }

    // Write-out %\ and \% escape pairs leave following directive visible.
    for script in [
        "curl -w '%\\%output{report.txt}' https://example.com",
        "curl -w '\\%%output{report.txt}' https://example.com",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_file_write(), "{script}");
        assert!(
            cmd.affected_paths().contains(&"report.txt".to_string()),
            "{script}: {:?}",
            cmd.affected_paths()
        );
    }

    // Clustered colon short option starts a new transfer.
    let clustered = lower(
        "curl -w '%output{report}' https://a.example -s: -w '%{http_code}' https://b.example",
        ShellDialect::Sh,
    );
    let cmd = &clustered.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"report".to_string()));
    let domains = cmd.network_domains();
    assert!(domains.contains(&"a.example".to_string()), "{domains:?}");
    assert!(domains.contains(&"b.example".to_string()), "{domains:?}");

    // Unresolved userinfo keeps static host/port visible and hides userinfo.
    let userinfo_script =
        "curl --variable u=alice --expand-url 'https://{{u:url}}@files.example:8443/report'";
    let userinfo = lower(userinfo_script, ShellDialect::Sh);
    let cmd = &userinfo.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"files.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
        .unwrap()
        .evaluate(userinfo_script, ShellDialect::Sh)
        .unwrap();
    let all_actions = format!(
        "{} {}",
        eval.commands[0].actions.join(" "),
        eval.all_actions.join(" ")
    );
    assert!(!all_actions.contains("alice"), "{all_actions}");
}

#[test]
fn review16_round19_fix_rows() {
    // SSH config comments containing '=' do not split keyword/value.
    for script in [
        "ssh -o 'HostName actual.example # route=prod' alias",
        "ssh -o 'HostName=actual.example # route=prod' alias",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"actual.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(!domains.iter().any(|d| d.contains("route")), "{domains:?}");
    }
    let forward_comment = lower(
        "ssh -o 'LocalForward 8080 db.example:5432 # route=internal' bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &forward_comment.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"db.example".to_string()), "{domains:?}");
    assert!(
        domains.contains(&"bastion.example".to_string()),
        "{domains:?}"
    );
    let ports = cmd.affected_ports();
    assert!(ports.contains(&8080), "{ports:?}");
    assert!(ports.contains(&5432), "{ports:?}");
    assert!(ports.contains(&22), "{ports:?}");

    // Curl expanded connect-to preserves statically known backend fields.
    for script in [
        "curl --expand-connect-to '{{h:url}}:443:backend.example:8443' https://front.example/",
        "curl --expand-connect-to='{{h:url}}:443:backend.example:8443' https://front.example/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"backend.example".to_string()),
            "{script}: {domains:?}"
        );
        let ports = cmd.affected_ports();
        assert!(ports.contains(&8443), "{script}: {ports:?}");
        assert!(ports.contains(&443), "{script}: {ports:?}");
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    }

    // Aria2c -l log alias writes file, separated and attached.
    for script in [
        "aria2c -l aria.log https://files.example/file",
        "aria2c -laria.log https://files.example/file",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.affected_paths().contains(&"aria.log".to_string()),
            "{script}"
        );
        assert!(cmd.has_file_write());
    }
    let aria_stdout = lower("aria2c -l - https://files.example/file", ShellDialect::Sh);
    assert!(!aria_stdout.intents[0]
        .affected_paths()
        .contains(&"-".to_string()));

    // Curl remote-name state is snapshotted per URL.
    let remote_first = lower(
        "curl --remote-name-all https://files.example/first --no-remote-name-all https://files.example/second",
        ShellDialect::Sh,
    );
    let paths = remote_first.intents[0].affected_paths();
    assert!(paths.contains(&"first".to_string()), "{paths:?}");
    assert!(!paths.contains(&"second".to_string()), "{paths:?}");
    let remote_second = lower(
        "curl --no-remote-name-all https://files.example/first --remote-name-all https://files.example/second",
        ShellDialect::Sh,
    );
    let paths = remote_second.intents[0].affected_paths();
    assert!(paths.contains(&"second".to_string()), "{paths:?}");
    assert!(!paths.contains(&"first".to_string()), "{paths:?}");

    // Curl short cluster terminates at ':' and ignores trailing characters.
    let cluster = lower(
        "curl https://a.example/a -s:o- -O https://b.example/b",
        ShellDialect::Sh,
    );
    let cmd = &cluster.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"b".to_string()), "{paths:?}");
    assert!(!paths.contains(&"o-".to_string()), "{paths:?}");
    let domains = cmd.network_domains();
    assert!(domains.contains(&"a.example".to_string()), "{domains:?}");
    assert!(domains.contains(&"b.example".to_string()), "{domains:?}");

    // Curl --output-dir applies to URL-list remote-name writes.
    let url_list = lower(
        "curl --output-dir downloads --url @urls.txt",
        ShellDialect::Sh,
    );
    let cmd = &url_list.intents[0];
    assert!(cmd.has_file_write());
    assert!(
        cmd.affected_paths()
            .contains(&"unknown.invalid/unresolved-path".to_string()),
        "{:?}",
        cmd.affected_paths()
    );

    // HTTPie sole uppercase positional is a destination, not a method.
    let http_upper = lower("http LOCALHOST", ShellDialect::Sh);
    let domains = http_upper.intents[0].network_domains();
    assert!(domains.contains(&"localhost".to_string()), "{domains:?}");
    let http_method = lower("http GET LOCALHOST", ShellDialect::Sh);
    let domains = http_method.intents[0].network_domains();
    assert!(domains.contains(&"localhost".to_string()), "{domains:?}");
    let http_post = lower("http POST https://files.example/", ShellDialect::Sh);
    let domains = http_post.intents[0].network_domains();
    assert!(
        domains.contains(&"files.example".to_string()),
        "{domains:?}"
    );
    assert!(!domains.contains(&"post".to_string()), "{domains:?}");
}

#[test]
fn review16_round20_fix_rows() {
    // Docker run short -a consumes its attach operand before -p publication.
    for script in [
        "docker run -a stdout -p 8080:80 nginx",
        "docker run -astdout -p 8080:80 nginx",
        "docker run --attach stdout -p 8080:80 nginx",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_network_listen(), "{script}");
        let ports = cmd.affected_ports();
        assert!(ports.contains(&8080), "{script}: {ports:?}");
        assert!(ports.contains(&80), "{script}: {ports:?}");
        assert!(!cmd.network_domains().contains(&"stdout".to_string()));
    }

    // Descriptor close followed by command word runs the following command.
    let close_then_touch = lower(">&-touch true", ShellDialect::Bash);
    let cmd = &close_then_touch.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"true".to_string()), "{paths:?}");
    assert!(!paths.contains(&"-touch".to_string()), "{paths:?}");

    // Curl colon cluster termination applies across endpoint scanners.
    let colon_connect = lower(
        "curl https://first.example -s:o --connect-to second.example:443:backend.example:8443 https://second.example",
        ShellDialect::Sh,
    );
    let cmd = &colon_connect.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"first.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"second.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"backend.example".to_string()),
        "{domains:?}"
    );
    let ports = cmd.affected_ports();
    assert!(ports.contains(&443), "{ports:?}");
    assert!(ports.contains(&8443), "{ports:?}");

    // Unresolved --expand-resolve keeps static IP and port visible.
    for script in [
        "curl --variable h=front.example --expand-resolve '{{h:url}}:443:192.0.2.7' https://front.example",
        "curl --variable h=front.example --expand-resolve='{{h:url}}:443:192.0.2.7' https://front.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_ip_addresses().contains(&"192.0.2.7".to_string()),
            "{script}: {:?}",
            cmd.network_ip_addresses()
        );
        assert!(cmd.affected_ports().contains(&443), "{script}");
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("192.0.2.7")));
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    }
}

#[test]
fn review16_round21_fix_rows() {
    // Whitespace before dash after dup redirect still splits following command.
    for script in [">& -touch true", ">&\t-touch true"] {
        let lowered = lower(script, ShellDialect::Bash);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(paths.contains(&"true".to_string()), "{script}: {paths:?}");
        assert!(
            !paths.contains(&"-touch".to_string()),
            "{script}: {paths:?}"
        );
    }

    // OpenSSL named-service endpoint retains host independently of numeric port.
    let named = lower(
        "openssl s_client -connect example.org:https",
        ShellDialect::Sh,
    );
    let cmd = &named.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"example.org".to_string()), "{domains:?}");
    let targets = cmd.network_targets();
    assert!(
        targets.iter().any(|t| t.contains("example.org")),
        "{targets:?}"
    );
    assert!(!cmd.affected_ports().contains(&443));

    // Curl raw port scanner stops at colon and does not expose credential digits.
    let raw_port = lower(
        "curl https://first.example -s:o --proxy-pass --expand-port=8443 https://second.example",
        ShellDialect::Sh,
    );
    let cmd = &raw_port.intents[0];
    assert!(
        !cmd.affected_ports().contains(&8443),
        "{:?}",
        cmd.affected_ports()
    );
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"first.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"second.example".to_string()),
        "{domains:?}"
    );

    // Unresolved DNS-server port still preserves static resolver IP.
    for script in [
        "curl --variable p=5353 --expand-dns-servers '192.0.2.53:{{p:url}}' https://files.example",
        "curl --variable p=5353 --expand-dns-servers='192.0.2.53:{{p:url}}' https://files.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_ip_addresses()
                .contains(&"192.0.2.53".to_string()),
            "{script}: {:?}",
            cmd.network_ip_addresses()
        );
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("192.0.2.53")));
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    }

    // Independent full-range docker commands obey per-program expansion budget.
    let mut script = String::new();
    for _ in 0..8 {
        script.push_str("docker run -p 1-65535:1-65535 nginx; ");
    }
    let lowered = lower(&script, ShellDialect::Sh);
    assert_eq!(lowered.intents.len(), 8);
    let total_ports: usize = lowered
        .intents
        .iter()
        .map(|intent| intent.affected_ports().len())
        .sum();
    assert!(
        total_ports <= 2 * 65535 + 8 * 512,
        "total ports {total_ports}"
    );
    for intent in &lowered.intents {
        assert!(intent.has_network_listen());
    }
}

#[test]
fn review16_round22_fix_rows() {
    // Zsh treats >& dash/move targets as filenames, not Bash descriptor closes.
    let zsh_dash = lower("echo ok >& -report", ShellDialect::Zsh);
    let cmd = &zsh_dash.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"-report".to_string()));
    let zsh_move = lower("echo ok >&2-", ShellDialect::Zsh);
    let cmd = &zsh_move.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"2-".to_string()));
    let bash_move = lower("echo ok >&2-", ShellDialect::Bash);
    assert!(!bash_move.intents[0].has_file_write());

    // Git fetch submodule options consume required operands.
    for script in [
        "git fetch --submodule-prefix sub/ https://example.org/repo.git",
        "git fetch --submodule-prefix=sub/ https://example.org/repo.git",
        "git fetch --recurse-submodules-default on https://example.org/repo.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"example.org".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            cmd.network_targets().iter().any(|t| t.contains("repo.git")),
            "{script}: {:?}",
            cmd.network_targets()
        );
    }

    // Docker explicit ports survive exhausted range-expansion budget.
    let mut docker_script = String::new();
    docker_script.push_str("docker run -p 10000-50000:10000-50000 nginx; ");
    docker_script.push_str("docker run -p 10000-50000:10000-50000 nginx; ");
    docker_script.push_str("docker run -p 8079:90 -p 8080:91 -p 8081:92 nginx");
    let docker = lower(&docker_script, ShellDialect::Sh);
    let last = docker.intents.last().unwrap();
    let ports = last.affected_ports();
    for expected in [8079, 8080, 8081, 90, 91, 92] {
        assert!(ports.contains(&expected), "missing {expected}: {ports:?}");
    }

    // OpenSSL zero-padded numeric ports canonicalize.
    let padded = "0".repeat(40);
    let openssl_script = format!("openssl s_client -connect example.org:{padded}443");
    let openssl = lower(&openssl_script, ShellDialect::Sh);
    let cmd = &openssl.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"example.org".to_string()), "{domains:?}");
    assert!(cmd.affected_ports().contains(&443));
    let targets = cmd.network_targets();
    assert!(
        targets.iter().any(|t| t.contains("example.org:443")),
        "{targets:?}"
    );
    assert!(!targets.iter().any(|t| t.contains(&padded)), "{targets:?}");

    // Curl URL-list preserves transfer positions for output pairing.
    for script in [
        "curl --url @urls.txt -o - -O https://example.org/report",
        "curl --url=@urls.txt -o - -O https://example.org/report",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let paths = cmd.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
        assert!(
            cmd.network_domains().contains(&"example.org".to_string()),
            "{script}: {:?}",
            cmd.network_domains()
        );
    }

    // DNS resolver static IP survives expansion overflow with unresolved marker.
    let mut dns_script = vec![
        "curl".to_string(),
        "--variable".to_string(),
        "p=a".to_string(),
    ];
    for _ in 0..20 {
        dns_script.push("--expand-variable".to_string());
        dns_script.push("p={{p}}{{p}}".to_string());
    }
    dns_script.push("--expand-dns-servers".to_string());
    dns_script.push("'192.0.2.53:{{p:url}}'".to_string());
    dns_script.push("https://files.example".to_string());
    let dns_joined = dns_script
        .iter()
        .map(|arg| {
            if arg.contains('{') && !arg.starts_with('\'') {
                format!("'{arg}'")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let dns = lower(&dns_joined, ShellDialect::Sh);
    let cmd = &dns.intents[0];
    assert!(
        cmd.network_ip_addresses()
            .contains(&"192.0.2.53".to_string()),
        "{:?}",
        cmd.network_ip_addresses()
    );
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
}

#[test]
fn review16_round23_fix_rows() {
    // Git pull negotiation options consume required operands.
    for script in [
        "git pull --negotiation-restrict HEAD https://example.org/repo.git",
        "git pull --negotiation-restrict=HEAD https://example.org/repo.git",
        "git pull --negotiation-include HEAD https://example.org/repo.git",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"example.org".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            cmd.network_targets().iter().any(|t| t.contains("repo.git")),
            "{script}: {:?}",
            cmd.network_targets()
        );
    }

    // SSH relative socket forward preserves bind port without host confusion.
    let relative_socket = lower(
        "ssh -o 'LocalForward 127.0.0.1:9000 run/service.sock' bastion.example",
        ShellDialect::Sh,
    );
    let cmd = &relative_socket.intents[0];
    let ports = cmd.affected_ports();
    assert!(ports.contains(&9000), "{ports:?}");
    assert!(ports.contains(&22), "{ports:?}");
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"bastion.example".to_string()),
        "{domains:?}"
    );
    assert!(!domains.iter().any(|d| d.contains("service.sock")));

    // OpenSSL portless proxy inherits connect endpoint service.
    let proxy_inherit = lower(
        "openssl s_client -connect api.example:8443 -proxy proxy.example",
        ShellDialect::Sh,
    );
    let cmd = &proxy_inherit.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"api.example".to_string()), "{domains:?}");
    assert!(
        domains.contains(&"proxy.example".to_string()),
        "{domains:?}"
    );
    let ports = cmd.affected_ports();
    assert!(ports.contains(&8443), "{ports:?}");
    assert!(!ports.contains(&4433), "{ports:?}");
    let proxy_explicit = lower(
        "openssl s_client -connect api.example:8443 -proxy proxy.example:9443",
        ShellDialect::Sh,
    );
    assert!(proxy_explicit.intents[0].affected_ports().contains(&9443));

    // OpenSSL mixed numeric/service endpoints preserve encounter order.
    let mixed = lower(
        "openssl s_client -connect a.example:443 -connect b.example:https -connect c.example:8443",
        ShellDialect::Sh,
    );
    let domains = mixed.intents[0].network_domains();
    assert_eq!(
        domains,
        vec![
            "a.example".to_string(),
            "b.example".to_string(),
            "c.example".to_string()
        ]
    );
    let targets = mixed.intents[0].network_targets();
    let expected_targets = ["a.example:443", "b.example:https", "c.example:8443"];
    let positions: Vec<usize> = expected_targets
        .iter()
        .map(|needle| {
            targets
                .iter()
                .position(|target| target == needle)
                .unwrap_or_else(|| panic!("missing {needle}: {targets:?}"))
        })
        .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "{targets:?}"
    );

    // Curl URL-list files are recorded as ReadFiles, excluding stdin.
    for script in [
        "curl --url @urls.txt https://example.org/",
        "curl --url=@urls.txt https://example.org/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let read_targets: Vec<&String> = cmd
            .intents
            .iter()
            .filter_map(|intent| match intent {
                IntentKind::ReadFiles { targets } => Some(targets.iter()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            read_targets.iter().any(|target| *target == "urls.txt"),
            "{script}: {read_targets:?}"
        );
    }
    let stdin_list = lower("curl --url @- https://example.org/", ShellDialect::Sh);
    let stdin_reads: Vec<String> = stdin_list.intents[0]
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ReadFiles { targets } => Some(targets.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(
        !stdin_reads.iter().any(|target| target == "-"),
        "{stdin_reads:?}"
    );
    let relocated = lower(
        "curl --output-dir downloads --url @urls.txt https://example.org/",
        ShellDialect::Sh,
    );
    let relocated_reads: Vec<String> = relocated.intents[0]
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ReadFiles { targets } => Some(targets.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(relocated_reads.iter().any(|target| target == "urls.txt"));
    assert!(!relocated_reads
        .iter()
        .any(|target| target == "downloads/urls.txt"));

    // DNS overflow recovery keeps complete static resolver IP inline and separated.
    for inline in [false, true] {
        let mut dns_args = vec![
            "curl".to_string(),
            "--variable".to_string(),
            "p=a".to_string(),
        ];
        for _ in 0..20 {
            dns_args.push("--expand-variable".to_string());
            dns_args.push("p={{p}}{{p}}".to_string());
        }
        dns_args.push(if inline {
            "--expand-dns-servers='192.0.2.53:{{p:url}}'".to_string()
        } else {
            "--expand-dns-servers".to_string()
        });
        if !inline {
            dns_args.push("'192.0.2.53:{{p:url}}'".to_string());
        }
        dns_args.push("https://files.example".to_string());
        let dns_joined = dns_args
            .iter()
            .map(|arg| {
                if arg.contains('{') && !arg.starts_with('\'') && !arg.starts_with("--expand-") {
                    format!("'{arg}'")
                } else {
                    arg.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let dns = lower(&dns_joined, ShellDialect::Sh);
        let cmd = &dns.intents[0];
        assert!(
            cmd.network_ip_addresses()
                .contains(&"192.0.2.53".to_string()),
            "{dns_joined}: {:?}",
            cmd.network_ip_addresses()
        );
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    }
}

#[test]
fn review16_round24_fix_rows() {
    // Repeat lookahead requires adjacent brace in Zsh, independent brace in Bash.
    assert!(parse_script(
        "repeat() { echo ok; }; repeat 3; { echo done; }",
        ShellDialect::Bash
    )
    .is_ok());
    assert!(parse_script("repeat 3 { echo ok; }", ShellDialect::Zsh).is_ok());

    // Local Git path before colon is not an SCP remote.
    let local_git = lower("git clone team/repo@v1:cache.git", ShellDialect::Sh);
    let cmd = &local_git.intents[0];
    assert!(!cmd.network_domains().contains(&"v1".to_string()));
    assert!(!cmd.affected_ports().contains(&22));
    assert!(
        cmd.network_targets().is_empty(),
        "{:?}",
        cmd.network_targets()
    );

    // Curl accepts three slashes after scheme and preserves destination.
    let triple = lower("curl https:///example.org:8443/report", ShellDialect::Sh);
    let cmd = &triple.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"example.org".to_string()), "{domains:?}");
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("example.org:8443/report")));

    // OpenSSL proxy service inheritance is bounded across many proxies.
    let long_service = "s".repeat(2000);
    let mut proxy_script = format!("openssl s_client -connect api.example:{long_service}");
    for index in 0..100 {
        proxy_script.push_str(&format!(" -proxy proxy{index}.example"));
    }
    let bounded = lower(&proxy_script, ShellDialect::Sh);
    let cmd = &bounded.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"api.example".to_string()), "{domains:?}");
    assert!(
        domains.contains(&"proxy0.example".to_string()),
        "{domains:?}"
    );
    assert!(
        domains.contains(&"proxy99.example".to_string()),
        "{domains:?}"
    );
    let total_target_bytes: usize = cmd.network_targets().iter().map(String::len).sum();
    assert!(
        total_target_bytes < 300_000,
        "endpoint synthesis over budget: {total_target_bytes}"
    );

    // Expanded URL-list operands emit ReadFiles without relocating via output-dir.
    for script in [
        "curl --variable list=@urls.txt --expand-url '{{list}}'",
        "curl --variable list=@urls.txt --expand-url='{{list}}'",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let reads: Vec<&String> = cmd
            .intents
            .iter()
            .filter_map(|intent| match intent {
                IntentKind::ReadFiles { targets } => Some(targets.iter()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            reads.iter().any(|target| *target == "urls.txt"),
            "{script}: {reads:?}"
        );
    }
    let relocated = lower(
        "curl --variable list=@urls.txt --output-dir downloads --expand-url '{{list}}'",
        ShellDialect::Sh,
    );
    let reads: Vec<String> = relocated.intents[0]
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ReadFiles { targets } => Some(targets.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(reads.iter().any(|target| target == "urls.txt"));
    assert!(!reads.iter().any(|target| target == "downloads/urls.txt"));

    // DNS overflow preserves variable-derived IPv4 and bracketed IPv6.
    for (resolver, expected_ip) in [
        ("192.0.2.53", "192.0.2.53"),
        ("[2001:db8::53]", "2001:db8::53"),
    ] {
        let mut args = vec![
            "curl".to_string(),
            "--variable".to_string(),
            format!("resolver={resolver}"),
            "--variable".to_string(),
            "p=a".to_string(),
        ];
        for _ in 0..20 {
            args.push("--expand-variable".to_string());
            args.push("p={{p}}{{p}}".to_string());
        }
        args.push("--expand-dns-servers".to_string());
        args.push("'{{resolver}}:{{p}}'".to_string());
        args.push("https://files.example".to_string());
        let script = args
            .iter()
            .map(|arg| {
                if arg.contains('{') && !arg.starts_with('\'') && !arg.starts_with("--expand-") {
                    format!("'{arg}'")
                } else {
                    arg.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.network_ip_addresses()
                .contains(&expected_ip.to_string()),
            "{resolver}: {:?}",
            cmd.network_ip_addresses()
        );
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    }
}

#[test]
fn review16_round25_fix_rows() {
    // Credentials in one/triple-slash curl URLs are redacted from actions.
    let marker = ["S3CR3TMARKER"].concat();
    for prefix in ["https:///", "https:/", "https://"] {
        let script = format!("curl {prefix}alice:{marker}@example.org/report");
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.network_domains().contains(&"example.org".to_string()));
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("example.org")));
        let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
            .unwrap()
            .evaluate(&script, ShellDialect::Sh)
            .unwrap();
        let all_actions = format!(
            "{} {}",
            eval.commands[0].actions.join(" "),
            eval.all_actions.join(" ")
        );
        assert!(!all_actions.contains("alice"), "{script}: {all_actions}");
        assert!(!all_actions.contains(&marker), "{script}: {all_actions}");
    }

    // Partial/overflow curl URL recovery normalizes single/triple slashes first.
    for script in [
        "curl --expand-url 'https:///example.org:8443/{{missing}}'",
        "curl --expand-url 'https:/example.org:8443/{{missing}}'",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"example.org".to_string()),
            "{script}: {domains:?}"
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    }
    let mut overflow_args = vec![
        "curl".to_string(),
        "--variable".to_string(),
        "huge=a".to_string(),
    ];
    for _ in 0..20 {
        overflow_args.push("--expand-variable".to_string());
        overflow_args.push("huge={{huge}}{{huge}}".to_string());
    }
    overflow_args.push("--expand-url".to_string());
    overflow_args.push("'https:///example.org:8443/{{huge}}'".to_string());
    let overflow_script = overflow_args
        .iter()
        .map(|arg| {
            if arg.contains('{') && !arg.starts_with('\'') && !arg.starts_with("--expand-") {
                format!("'{arg}'")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let overflow = lower(&overflow_script, ShellDialect::Sh);
    let cmd = &overflow.intents[0];
    assert!(cmd.network_domains().contains(&"example.org".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));

    // HTTPS proxy defaults resolve after slash normalization.
    for proxy_url in [
        "https:/proxy.example",
        "https:///proxy.example",
        "https://proxy.example",
    ] {
        let script = format!("curl --proxy {proxy_url} http://origin.example");
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"proxy.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            domains.contains(&"origin.example".to_string()),
            "{script}: {domains:?}"
        );
        let ports = cmd.affected_ports();
        assert!(ports.contains(&443), "{script}: {ports:?}");
        assert!(!ports.contains(&1080), "{script}: {ports:?}");
    }

    // Resolve overflow preserves variable-derived address from expanded prefix.
    let mut resolve_args = vec![
        "curl".to_string(),
        "--variable".to_string(),
        "addr=192.0.2.7".to_string(),
        "--variable".to_string(),
        "p=a".to_string(),
    ];
    for _ in 0..20 {
        resolve_args.push("--expand-variable".to_string());
        resolve_args.push("p={{p}}{{p}}".to_string());
    }
    resolve_args.push("--expand-resolve".to_string());
    resolve_args.push("'front.example:443:{{addr}},{{p}}'".to_string());
    resolve_args.push("https://front.example".to_string());
    let resolve_script = resolve_args
        .iter()
        .map(|arg| {
            if arg.contains('{') && !arg.starts_with('\'') && !arg.starts_with("--expand-") {
                format!("'{arg}'")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let resolve = lower(&resolve_script, ShellDialect::Sh);
    let cmd = &resolve.intents[0];
    assert!(
        cmd.network_ip_addresses()
            .contains(&"192.0.2.7".to_string()),
        "{:?}",
        cmd.network_ip_addresses()
    );
    assert!(cmd.affected_ports().contains(&443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));

    // DNS overflow with oversized literal suffix after variable-derived address.
    let huge_suffix = "a".repeat(70_000);
    let dns_script = format!(
        "curl --variable resolver=192.0.2.53 --expand-dns-servers '{{{{resolver}}}}:5353,{huge_suffix}' https://files.example"
    );
    let dns = lower(&dns_script, ShellDialect::Sh);
    let cmd = &dns.intents[0];
    assert!(
        cmd.network_ip_addresses()
            .contains(&"192.0.2.53".to_string()),
        "{:?}",
        cmd.network_ip_addresses()
    );
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
}

#[test]
fn review16_round34_curl_filename_read_effects_and_overflow_fixes() {
    // Credentialed one/triple-slash curl URLs derive a hostname-only filename.
    for prefix in ["https:/", "https:///"] {
        for suffix in ["", "/"] {
            let script = format!("curl -O {prefix}alice:password@example.org{suffix}");
            let lowered = lower(&script, ShellDialect::Sh);
            let cmd = &lowered.intents[0];
            let paths = cmd.affected_paths();
            assert!(
                paths.contains(&"example.org".to_string()),
                "{script}: {paths:?}"
            );
            assert!(
                paths
                    .iter()
                    .all(|path| !path.contains("alice") && !path.contains("password")),
                "{script}: {paths:?}"
            );
            let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
                .unwrap()
                .evaluate(&script, ShellDialect::Sh)
                .unwrap();
            let actions = format!(
                "{} {}",
                eval.commands[0].actions.join(" "),
                eval.all_actions.join(" ")
            );
            assert!(
                !actions.contains("alice") && !actions.contains("password"),
                "{script}: {actions}"
            );
        }
    }
    let explicit = lower(
        "curl -o report.txt https:/alice:password@example.org/",
        ShellDialect::Sh,
    );
    assert_eq!(
        explicit.intents[0].affected_paths(),
        vec!["report.txt".to_string()]
    );
    let named = lower(
        "curl -O https:///alice:password@example.org/report.txt",
        ShellDialect::Sh,
    );
    assert_eq!(
        named.intents[0].affected_paths(),
        vec!["report.txt".to_string()]
    );

    // An unresolved port keeps the independently validated static URL host.
    let unresolved_port = lower(
        "curl --variable p=8443 --expand-url 'https://blocked.example:{{p:url}}/report'",
        ShellDialect::Sh,
    );
    let cmd = &unresolved_port.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));
    assert!(!cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("blocked.example")));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("unresolved") || target.contains("unknown.invalid")));

    // Curl upload/data file operands become ReadFiles; stdin/literals do not.
    for (script, expected) in [
        (
            "curl --upload-file report.txt https://files.example/",
            "report.txt",
        ),
        (
            "curl --data-binary @body.txt https://files.example/",
            "body.txt",
        ),
        (
            "curl --variable f=body.txt --expand-data-binary '@{{f}}' https://files.example/",
            "body.txt",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let reads: Vec<&String> = cmd
            .intents
            .iter()
            .filter_map(|intent| match intent {
                IntentKind::ReadFiles { targets } => Some(targets.iter()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            reads.iter().any(|target| *target == expected),
            "{script}: {reads:?}"
        );
        assert!(
            cmd.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileRead { paths } if paths.contains(&expected.to_string())
            )),
            "{script}: {:?}",
            cmd.effects
        );
    }
    for script in [
        "curl --upload-file - https://files.example/",
        "curl --data-binary literal https://files.example/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let reads: Vec<String> = lowered.intents[0]
            .intents
            .iter()
            .filter_map(|intent| match intent {
                IntentKind::ReadFiles { targets } => Some(targets.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(reads.is_empty(), "{script}: {reads:?}");
    }

    // Connect-to overflow preserves the resolved backend host and port.
    let padding = "{{pad:trim}}".repeat(1026);
    let connect_value = format!("::{{{{backend}}}}:{padding}");
    let connect_script = format!(
        "curl --variable backend=backend.example:8443 --variable pad=x --expand-connect-to '{connect_value}' https://front.example"
    );
    let connect = lower(&connect_script, ShellDialect::Sh);
    let cmd = &connect.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"backend.example".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("backend.example")));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("unresolved") || target.contains("unknown.invalid")));

    // Repeated overflowed DNS resolver operands remain bounded and deduplicated.
    let padding = "{{missing}}".repeat(1025);
    let operand = format!("192.0.2.53:5353,{padding}");
    let mut dns_script = String::from("curl");
    for _ in 0..16 {
        dns_script.push_str(&format!(" --expand-dns-servers '{operand}'"));
    }
    dns_script.push_str(" https://front.example");
    let dns = lower(&dns_script, ShellDialect::Sh);
    let cmd = &dns.intents[0];
    assert!(cmd
        .network_ip_addresses()
        .contains(&"192.0.2.53".to_string()));
    assert!(cmd.affected_ports().contains(&5353));
    assert!(cmd
        .network_domains()
        .contains(&"unknown.invalid".to_string()));
}

#[test]
fn review16_round26_fix_rows() {
    // Curl implicit -O filename strips credentials for slash variants.
    let marker = ["CURLPASSMARKER"].concat();
    for url in [
        format!("https:/alice:{marker}@example.org"),
        format!("https:///alice:{marker}@example.org/"),
        format!("https://alice:{marker}@example.org/"),
    ] {
        let script = format!("curl -O {url}");
        let lowered = lower(&script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_file_write(), "{script}");
        let paths = cmd.affected_paths();
        assert!(
            paths.contains(&"example.org".to_string()),
            "{script}: {paths:?}"
        );
        assert!(
            !paths
                .iter()
                .any(|path| path.contains("alice") || path.contains(&marker)),
            "{script}: {paths:?}"
        );
        let eval = Abalone::from_cedar_policy("permit(principal, action, resource);")
            .unwrap()
            .evaluate(&script, ShellDialect::Sh)
            .unwrap();
        let all_actions = format!(
            "{} {}",
            eval.commands[0].actions.join(" "),
            eval.all_actions.join(" ")
        );
        assert!(!all_actions.contains("alice"), "{script}: {all_actions}");
        assert!(!all_actions.contains(&marker), "{script}: {all_actions}");
    }

    // Extended test process substitutions lower nested writes for Bash and Zsh.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        let lowered = lower("[[ -e <(touch marker) ]]", dialect);
        let cmd = &lowered.intents[0];
        assert!(cmd.affected_paths().contains(&"marker".to_string()));
    }

    // Static host survives unresolved port with slash variants.
    for script in [
        "curl --variable p=8443 --expand-url 'https://blocked.example:{{p:url}}/report'",
        "curl --variable p=8443 --expand-url 'https:///blocked.example:{{p:url}}/report'",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"blocked.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    }

    // Connect-to overflow recovers resolved backend from expanded prefix.
    let mut connect_args = vec![
        "curl".to_string(),
        "--variable".to_string(),
        "backend=backend.example".to_string(),
        "--variable".to_string(),
        "pad=a".to_string(),
    ];
    for _ in 0..20 {
        connect_args.push("--expand-variable".to_string());
        connect_args.push("pad={{pad}}{{pad}}".to_string());
    }
    connect_args.push("--expand-connect-to".to_string());
    connect_args.push("'::{{backend}}:{{pad}}'".to_string());
    connect_args.push("https://front.example".to_string());
    let connect_script = connect_args
        .iter()
        .map(|arg| {
            if arg.contains('{') && !arg.starts_with('\'') && !arg.starts_with("--expand-") {
                format!("'{arg}'")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let connect = lower(&connect_script, ShellDialect::Sh);
    let cmd = &connect.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"backend.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));

    // Curl upload/data file operands emit ReadFiles, excluding stdin/literals.
    for (script, expected) in [
        (
            "curl --upload-file report.txt https://files.example/",
            "report.txt",
        ),
        ("curl -Treport.txt https://files.example/", "report.txt"),
        (
            "curl --data-binary @body.txt https://files.example/",
            "body.txt",
        ),
        ("curl -d@body.txt https://files.example/", "body.txt"),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let reads: Vec<String> = lowered.intents[0]
            .intents
            .iter()
            .filter_map(|intent| match intent {
                IntentKind::ReadFiles { targets } => Some(targets.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            reads.iter().any(|target| target == expected),
            "{script}: {reads:?}"
        );
    }
    for script in [
        "curl --upload-file - https://files.example/",
        "curl --data-binary @- https://files.example/",
        "curl --data-binary 'literal-only' https://files.example/",
        "curl --data-raw '@not-a-file' https://files.example/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let reads: Vec<String> = lowered.intents[0]
            .intents
            .iter()
            .filter_map(|intent| match intent {
                IntentKind::ReadFiles { targets } => Some(targets.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(
            !reads.iter().any(|target| target == "-"),
            "{script}: {reads:?}"
        );
        assert!(
            !reads.iter().any(|target| target.contains("literal")),
            "{script}: {reads:?}"
        );
        assert!(
            !reads.iter().any(|target| target.contains("not-a-file")),
            "{script}: {reads:?}"
        );
    }
}

#[test]
fn review16_round27_fix_rows() {
    // Comments inside process substitutions do not close the delimiter early.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        let lowered = lower("[[ -e <(true; # )\ntouch marker\n) ]]", dialect);
        let cmd = lowered
            .intents
            .iter()
            .find(|intent| intent.program == "touch")
            .expect("nested touch intent missing");
        assert!(cmd.affected_paths().contains(&"marker".to_string()));
    }

    // Named --data-urlencode file operand, stdin, and literal precedence.
    let named = lower(
        "curl --data-urlencode 'field@report.txt' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&named.intents[0]).contains(&"report.txt".to_string()));
    let named_stdin = lower(
        "curl --data-urlencode 'field@-' https://example.org",
        ShellDialect::Sh,
    );
    assert!(!intent_reads(&named_stdin.intents[0]).contains(&"-".to_string()));
    for script in [
        "curl --data-urlencode 'field=value' https://example.org",
        "curl --data-urlencode '@field=value' https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let reads = intent_reads(&lowered.intents[0]);
        assert!(
            !reads
                .iter()
                .any(|target| target.contains("field") || target.contains("value")),
            "{script}: {reads:?}"
        );
    }

    // Unresolved expanded upload produces conservative unresolved ReadFiles.
    let unresolved_upload = lower(
        "curl --variable f=report.txt --expand-upload-file '{{f:url}}' https://example.org/",
        ShellDialect::Sh,
    );
    let unresolved_reads = intent_reads(&unresolved_upload.intents[0]);
    assert!(
        unresolved_reads.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{unresolved_reads:?}"
    );

    // External write-out format records read and unresolved write; stdin excluded.
    let format = lower("curl -w @format.txt https://example.org", ShellDialect::Sh);
    let cmd = &format.intents[0];
    let reads = intent_reads(cmd);
    assert!(reads.contains(&"format.txt".to_string()), "{reads:?}");
    assert!(cmd.has_file_write());
    assert!(cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));
    let format_stdin = lower("curl -w @- https://example.org", ShellDialect::Sh);
    assert!(!intent_reads(&format_stdin.intents[0]).contains(&"-".to_string()));

    // Upload '-' and '.' both mean stdin, not file reads.
    for script in [
        "curl -T . https://example.org/",
        "curl -T. https://example.org/",
        "curl --upload-file . https://example.org/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let reads = intent_reads(&lowered.intents[0]);
        assert!(
            !reads.iter().any(|target| target == "." || target == "-"),
            "{script}: {reads:?}"
        );
    }

    // Scheme-less expanded URL/proxy host survives unresolved port.
    for script in [
        "curl --variable p=8443 --expand-url 'blocked.example:{{p:url}}'",
        "curl --variable p=8443 --expand-proxy 'blocked.example:{{p:url}}' https://origin.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"blocked.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(cmd
            .network_targets()
            .iter()
            .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));
    }
}

fn intent_reads(command: &abalone::CommandIntent) -> Vec<String> {
    command
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ReadFiles { targets } => Some(targets.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn review16_round28_fix_rows() {
    // Parameter modifier hash inside substitution is literal, not a comment.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh, ShellDialect::Sh] {
        assert!(parse_script("echo $(echo ${v:-a #})", dialect).is_ok());
        assert!(parse_script("echo $(echo ${v:- #})", dialect).is_ok());
    }

    // File-backed curl variable assignment records source file read.
    let body = lower(
        "curl --variable body@report.txt --expand-data-raw '{{body}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&body.intents[0]).contains(&"report.txt".to_string()));
    let body_stdin = lower(
        "curl --variable body@- --expand-data-raw '{{body}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(!intent_reads(&body_stdin.intents[0]).contains(&"-".to_string()));
    let body_literal = lower(
        "curl --variable body=literal --expand-data-raw '{{body}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(!intent_reads(&body_literal.intents[0])
        .iter()
        .any(|target| target.contains("literal") || target.contains("body")));

    // Unresolved expansions conservatively preserve file read/write effects.
    let chained_list = lower(
        "curl --variable list=@urls.txt --expand-url '{{list:trim,trim}}'",
        ShellDialect::Sh,
    );
    let cmd = &chained_list.intents[0];
    assert!(cmd.has_file_write(), "{:?}", cmd.affected_paths());
    assert!(cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));
    assert!(intent_reads(cmd).contains(&"urls.txt".to_string()));

    let chained_list_dir = lower(
        "curl --output-dir downloads --variable list=@urls.txt --expand-url '{{list:trim,trim}}'",
        ShellDialect::Sh,
    );
    let cmd = &chained_list_dir.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));

    let chained_fmt = lower(
        "curl --variable fmt=@format.txt --expand-write-out '{{fmt:trim,trim}}' https://example.org",
        ShellDialect::Sh,
    );
    let cmd = &chained_fmt.intents[0];
    assert!(cmd.has_file_write());
    assert!(intent_reads(cmd)
        .iter()
        .any(|target| target == "format.txt" || target == "."));

    let env_list = lower(
        "curl --variable %LIST --output-dir downloads --expand-url '{{LIST}}'",
        ShellDialect::Sh,
    );
    let cmd = &env_list.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd
        .affected_paths()
        .contains(&"unknown.invalid/unresolved-path".to_string()));
    assert!(intent_reads(cmd).contains(&"unknown.invalid/unresolved-path".to_string()));

    // URL-query and multipart form files emit reads; literal forms excluded.
    let url_query = lower(
        "curl --url-query field@report.txt https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&url_query.intents[0]).contains(&"report.txt".to_string()));
    let url_query_literal = lower(
        "curl --url-query 'field=value' https://example.org",
        ShellDialect::Sh,
    );
    assert!(!intent_reads(&url_query_literal.intents[0])
        .iter()
        .any(|target| target.contains("field") || target.contains("value")));
    let form = lower(
        "curl -F 'field=@report.txt' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&form.intents[0]).contains(&"report.txt".to_string()));
    let form_literal = lower(
        "curl --form-string 'field=@report.txt' https://example.org",
        ShellDialect::Sh,
    );
    assert!(!intent_reads(&form_literal.intents[0]).contains(&"report.txt".to_string()));
    let form_stdin = lower("curl -F 'field=@-' https://example.org", ShellDialect::Sh);
    assert!(!intent_reads(&form_stdin.intents[0]).contains(&"-".to_string()));

    // Ordinary malformed connect-to extra fields are rejected boundedly.
    let malformed_connect = lower(
        "curl --connect-to 'a.example:1:b.example:2:extra' https://origin.example",
        ShellDialect::Sh,
    );
    let domains = malformed_connect.intents[0].network_domains();
    assert!(
        domains.contains(&"origin.example".to_string()),
        "{domains:?}"
    );
    assert!(!domains.iter().any(|d| d.contains("extra")));
    assert!(!domains.contains(&"b.example".to_string()), "{domains:?}");
    assert!(!malformed_connect.intents[0].affected_ports().contains(&2));
}

#[test]
fn review16_round29_fix_rows() {
    // Apostrophes inside double-quoted parameter modifiers stay literal.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh, ShellDialect::Sh] {
        assert!(parse_script("echo \"${v:-don't}\"", dialect).is_ok());
        assert!(parse_script("echo \"${v:-a'b}\"", dialect).is_ok());
    }

    // Multipart comma-separated files and header attributes emit reads.
    let multi_form = lower(
        "curl -F 'files=@first.txt,second.txt' https://example.org",
        ShellDialect::Sh,
    );
    let reads = intent_reads(&multi_form.intents[0]);
    assert!(reads.contains(&"first.txt".to_string()), "{reads:?}");
    assert!(reads.contains(&"second.txt".to_string()), "{reads:?}");
    assert!(!reads
        .iter()
        .any(|target| target.contains("first.txt,second.txt")));
    let header_attr = lower(
        "curl -F 'submit=OK;headers=@headers.txt' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&header_attr.intents[0]).contains(&"headers.txt".to_string()));

    // Expanded variable assignment resolves file source; env defaults conditional.
    let expanded_var = lower(
        "curl --variable spec=body@report.txt --expand-variable '{{spec}}' --expand-data-raw '{{body}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&expanded_var.intents[0]).contains(&"report.txt".to_string()));
    let env_default = lower(
        "curl --variable '%BODY@report.txt' --expand-data-raw '{{BODY}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&env_default.intents[0]).contains(&"report.txt".to_string()));
    let env_plain = lower(
        "curl --variable '%BODY' --expand-data-raw '{{BODY}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(!intent_reads(&env_plain.intents[0]).contains(&"report.txt".to_string()));

    // Header file indirection emits reads; literals and stdin excluded.
    for (script, expected) in [
        ("curl -H @headers.txt https://example.org", "headers.txt"),
        (
            "curl --header @headers.txt https://example.org",
            "headers.txt",
        ),
        (
            "curl --proxy-header @proxy.txt https://example.org",
            "proxy.txt",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(
            intent_reads(&lowered.intents[0]).contains(&expected.to_string()),
            "{script}: {:?}",
            intent_reads(&lowered.intents[0])
        );
    }
    for script in [
        "curl -H 'X-Test: literal' https://example.org",
        "curl -H @- https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let reads = intent_reads(&lowered.intents[0]);
        assert!(
            !reads
                .iter()
                .any(|target| target == "-" || target.contains("X-Test")),
            "{script}: {reads:?}"
        );
    }
}

#[test]
fn review16_round30_fix_rows() {
    // Git pull -r attached optional mode preserves destination and upload-pack override.
    let attached_pull = lower(
        "git pull -rmerges https://repo.example:8443/project.git",
        ShellDialect::Sh,
    );
    let cmd = &attached_pull.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"repo.example".to_string()), "{domains:?}");
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("project.git")));
    let upload_pull = lower(
        "git pull -rmerges --upload-pack=/tmp/helper origin",
        ShellDialect::Sh,
    );
    assert!(upload_pull.intents[0]
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })));

    // Multipart per-file attributes and '<' headers still read all files.
    let mixed_form = lower(
        "curl -F 'files=@first.txt;type=text/plain,second.txt' https://example.org",
        ShellDialect::Sh,
    );
    let reads = intent_reads(&mixed_form.intents[0]);
    assert!(reads.contains(&"first.txt".to_string()), "{reads:?}");
    assert!(reads.contains(&"second.txt".to_string()), "{reads:?}");
    assert!(!reads.iter().any(|target| target.contains("text/plain")));
    let angle_headers = lower(
        "curl -F 'submit=OK;headers=<headers.txt' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&angle_headers.intents[0]).contains(&"headers.txt".to_string()));

    // Unresolved transformed variable assignment preserves conservative read.
    let transformed_var = lower(
        "curl --variable spec=body@report.txt --expand-variable '{{spec:trim,trim}}' --expand-data-raw '{{body}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&transformed_var.intents[0]).contains(&"report.txt".to_string()));

    // Nested command substitution in double-quoted modifier keeps independent quotes.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh, ShellDialect::Sh] {
        let script = "echo \"${v:-$(printf '%s' '}')}\"";
        let ir = parse_script(script, dialect)
            .unwrap_or_else(|err| panic!("{dialect} should parse {script:?}: {err}"));
        let lowered = lower_to_intent(&ir, dialect);
        assert!(lowered
            .intents
            .iter()
            .any(|intent| intent.program == "printf"));
    }

    // Curl scheme URL with empty explicit port retains host and default port.
    let empty_port = lower(
        "curl --doh-url https://dns.example:/dns-query https://origin.example",
        ShellDialect::Sh,
    );
    let cmd = &empty_port.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"dns.example".to_string()), "{domains:?}");
    assert!(
        domains.contains(&"origin.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd.affected_ports().contains(&443));
}

#[test]
fn review16_round31_fix_rows() {
    // Git pull optional attached -S signing key preserves URL and upload-pack override.
    let signed_pull = lower(
        "git pull -Skeys https://repo.example:8443/project.git",
        ShellDialect::Sh,
    );
    let cmd = &signed_pull.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"repo.example".to_string()), "{domains:?}");
    assert!(cmd.affected_ports().contains(&8443));
    let upload_pull = lower(
        "git pull -Skeys --upload-pack=/tmp/helper origin",
        ShellDialect::Sh,
    );
    assert!(upload_pull.intents[0]
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })));

    // Quoted heredoc body inside command substitution is skipped while balancing.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        let script = "echo \"$(cat <<'END'\n${\nEND\n)\"";
        assert!(parse_script(script, dialect).is_ok(), "{dialect}");
    }
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        assert!(parse_script("echo \"$(printf '%s' \")\")\"", dialect).is_ok());
    }

    // Partial URL empty explicit port keeps destination and default port.
    let empty_port = lower(
        "curl --variable p=x --expand-url 'https://repo.example:/{{path:url}}'",
        ShellDialect::Sh,
    );
    let cmd = &empty_port.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"repo.example".to_string()), "{domains:?}");
    assert!(cmd.affected_ports().contains(&443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("unresolved") || t.contains("unknown.invalid")));

    // Supported trim-chain and opaque transformed variable sources preserve reads.
    let composed = lower(
        "curl --variable prefix=body@ --expand-variable '{{prefix:trim,trim}}report.txt' --expand-data-raw '{{body}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&composed.intents[0]).contains(&"report.txt".to_string()));
    let opaque_decode = lower(
        "curl --variable spec=YUBi --expand-variable '{{spec:64dec}}' --expand-data-raw '{{a}}' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&opaque_decode.intents[0])
        .contains(&"unknown.invalid/unresolved-path".to_string()));

    // Multipart unquoted escaped semicolon still delimits attributes and reads.
    let escaped_semicolon = lower(
        "curl -F 'field=OK\\;headers=@headers.txt' https://example.org",
        ShellDialect::Sh,
    );
    assert!(intent_reads(&escaped_semicolon.intents[0]).contains(&"headers.txt".to_string()));

    // Multipart headers @- / <- are literal dash files, not stdin.
    for script in [
        "curl -F 'field=@body.txt;headers=@-' https://example.org",
        "curl -F 'field=@body.txt;headers=<-' https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let reads = intent_reads(&lowered.intents[0]);
        assert!(reads.contains(&"-".to_string()), "{script}: {reads:?}");
        assert!(
            reads.contains(&"body.txt".to_string()),
            "{script}: {reads:?}"
        );
    }

    // Settled trim chains resolve multipart attributes precisely.
    let resolved_form = lower(
        "curl --variable attr=headers=@headers.txt --expand-form 'submit=OK;{{attr:trim,trim}}' https://example.org",
        ShellDialect::Sh,
    );
    let reads = intent_reads(&resolved_form.intents[0]);
    assert!(reads.contains(&"headers.txt".to_string()), "{reads:?}");
}

#[test]
fn astra_invariant_read_evidence_survives_settled_expansions() {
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
            context.effects.contains("file_read")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // Curl chained expansion can introduce the multipart attribute separator
    // and header-file read; both intent IR and Cedar check must retain it.
    for script in [
        "curl --variable 'attr=;headers=@headers.txt' --expand-form 'submit=OK{{attr:trim,trim}}' https://example.org",
        "curl --variable 'attr=headers=@headers.txt' --expand-form 'submit=OK;{{attr:trim,trim}}' https://example.org",
        "curl -F 'submit=OK;headers=@headers.txt' https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::ReadFiles { targets } if targets.contains(&"headers.txt".to_string()))), "{script}: {:?}", cmd.intents);
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(!result.allowed, "{script} should retain read evidence");
        let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert!(eval.commands.iter().any(|command| command.actions.iter().any(|action| action.contains("read file(s): headers.txt"))), "{script}: {:?}", eval.commands);
    }
    let plain = engine
        .check("curl https://example.org", ShellDialect::Sh)
        .unwrap();
    assert!(plain.allowed, "{plain:?}");
    let literal_script = "curl --form-string 'submit=OK;headers=@headers.txt' https://example.org";
    let literal_lower = lower(literal_script, ShellDialect::Sh);
    assert!(!intent_reads(&literal_lower.intents[0]).contains(&"headers.txt".to_string()));
    let literal = engine.check(literal_script, ShellDialect::Sh).unwrap();
    assert!(literal.allowed, "{:?}", literal_lower.intents[0].effects);

    // Substitution comment followed by an empty heredoc must not hide the
    // nested or following commands.
    let script = "echo \"$(cat <<'END' # note\nEND\n)\"; printf ok";
    let lowered = lower(script, ShellDialect::Bash);
    assert!(lowered.intents.iter().any(|intent| intent.program == "cat"));
    assert!(lowered
        .intents
        .iter()
        .any(|intent| intent.program == "printf"));
    let eval = engine.evaluate(script, ShellDialect::Bash).unwrap();
    let cat = eval
        .commands
        .iter()
        .find(|command| command.program == "cat")
        .expect("evaluate should report nested cat command");
    assert_eq!(
        cat.actions,
        vec!["read file(s) / stdin".to_string()],
        "{:?}",
        eval.commands
    );
    let printf = eval
        .commands
        .iter()
        .find(|command| command.program == "printf")
        .expect("evaluate should report following printf command");
    assert_eq!(
        printf.actions,
        vec!["run `printf` (text_output)".to_string()],
        "{:?}",
        eval.commands
    );
}

#[test]
fn review41_curl_final_review_fix_rows() {
    // Unresolved assignment names retain known bindings as conservative reads.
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
            context.effects.contains("file_read")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    for script in [
        "curl --variable spec=body@report.txt --expand-variable 'x{{missing}}=one' --expand-variable '{{spec}}' https://example.org",
        "curl --variable empty= --variable spec=body@report.txt --expand-variable '{{empty}}=one' --expand-variable '{{spec}}' https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let reads = intent_reads(cmd);
        assert!(reads.contains(&"unknown.invalid/unresolved-path".to_string()), "{script}: {reads:?}");
        assert!(
            cmd.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileRead { paths } if paths.contains(&"unknown.invalid/unresolved-path".to_string())
            )),
            "{script}: {:?}",
            cmd.effects
        );
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(!result.allowed, "{script} should retain read evidence");
        let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert!(!eval.allowed, "{script} evaluate should retain read denial");
        assert!(
            eval.commands.iter().any(|command| command
                .actions
                .iter()
                .any(|action| action.contains("read file(s): unknown.invalid/unresolved-path"))),
            "{script}: {:?}",
            eval.commands
        );
    }

    // Suffix-aware overflow recovery keeps file reads for untransformed placeholders.
    let overflow_value = format!("{}{}report.txt", "{{e}}".repeat(1024), "{{prefix}}");
    let overflow_script = format!(
        "curl --variable e= --variable prefix=body@ --expand-variable '{overflow_value}' https://example.org"
    );
    let overflow = lower(&overflow_script, ShellDialect::Sh);
    let cmd = &overflow.intents[0];
    let reads = intent_reads(cmd);
    assert!(
        reads.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{reads:?}"
    );
    assert!(
        cmd.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.contains(&"unknown.invalid/unresolved-path".to_string())
        )),
        "{:?}",
        cmd.effects
    );

    // Plain and chained trim expansions keep the resolved file read.
    for (script, expected) in [
        (
            "curl --variable prefix=body@ --expand-variable '{{prefix}}report.txt' https://example.org",
            "report.txt",
        ),
        (
            "curl --variable prefix=body@ --expand-variable '{{prefix:trim,trim}}report.txt' https://example.org",
            "report.txt",
        ),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let reads = intent_reads(cmd);
        assert!(
            reads.contains(&expected.to_string()),
            "{script}: {reads:?}"
        );
        assert!(
            cmd.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileRead { paths } if paths.contains(&expected.to_string())
            )),
            "{script}: {:?}",
            cmd.effects
        );
    }

    // Curl trims only ASCII whitespace; NBSP remains part of the form file path.
    let nbsp_part = lower(
        r#"curl --variable $'part=@-\u00a0' --expand-form 'f={{part:trim}}' https://example.org"#,
        ShellDialect::Sh,
    );
    let reads = intent_reads(&nbsp_part.intents[0]);
    assert!(reads.contains(&"-\u{00a0}".to_string()), "{reads:?}");
    assert!(!reads.contains(&"-".to_string()), "{reads:?}");

    let ascii_part = lower(
        r#"curl --variable $'part=@report.txt \t\n\r\v\f' --expand-form 'f={{part:trim}}' https://example.org"#,
        ShellDialect::Sh,
    );
    assert!(
        intent_reads(&ascii_part.intents[0]).contains(&"report.txt".to_string()),
        "{:?}",
        intent_reads(&ascii_part.intents[0])
    );
    let ascii_stdin = lower(
        r#"curl --variable $'part=@- \t\n\r\v\f' --expand-form 'f={{part:trim}}' https://example.org"#,
        ShellDialect::Sh,
    );
    assert!(
        intent_reads(&ascii_stdin.intents[0]).is_empty(),
        "{:?}",
        intent_reads(&ascii_stdin.intents[0])
    );
}

#[test]
fn review42_unknown_binding_and_repeated_invalidation() {
    // Overflowing an expanded assignment name may introduce a new binding;
    // later expansion of that name must preserve conservative read evidence.
    let overflow_name = format!("{}spec=body@report.txt", "{{e}}".repeat(1025));
    let overflow_script = format!(
        "curl --variable e= --expand-variable '{overflow_name}' --expand-variable '{{{{spec}}}}' https://example.org"
    );
    let lowered = lower(&overflow_script, ShellDialect::Sh);
    let reads = intent_reads(&lowered.intents[0]);
    assert!(
        reads.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{reads:?}"
    );
    assert!(
        lowered.intents[0]
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::FileRead { paths } if paths.contains(&"unknown.invalid/unresolved-path".to_string()))),
        "{:?}",
        lowered.intents[0].effects
    );
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.effects.contains("file_read") };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    let result = engine.check(&overflow_script, ShellDialect::Sh).unwrap();
    assert!(!result.allowed);
    let eval = engine.evaluate(&overflow_script, ShellDialect::Sh).unwrap();
    assert!(!eval.allowed);
    assert!(eval.commands.iter().any(|command| command
        .actions
        .iter()
        .any(|action| action.contains("read file(s): unknown.invalid/unresolved-path"))));

    // Repeated unresolved assignments over many bindings stay bounded while
    // retaining evidence for previously known bindings.
    let mut repeated = String::from("curl");
    for i in 0..1200 {
        repeated.push_str(&format!(" --variable v{i}=value"));
    }
    for _ in 0..1200 {
        repeated.push_str(" --expand-variable 'x{{missing}}=one'");
    }
    repeated.push_str(" --expand-variable '{{v0}}' https://example.org");
    let lowered = lower(&repeated, ShellDialect::Sh);
    let reads = intent_reads(&lowered.intents[0]);
    assert!(
        reads.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{reads:?}"
    );
}

#[test]
fn review43_interleaved_invalidation_and_rebinding_stays_conservative() {
    // Interleave large-map invalidation with fresh static rebinding and verify
    // evidence for known bindings remains conservative without map-capacity blowup.
    let mut script = String::from("curl");
    for i in 0..1500 {
        script.push_str(&format!(" --variable v{i}=value"));
    }
    for cycle in 0..1500 {
        script.push_str(&format!(
            " --expand-variable 'x{{{{missing}}}}=one' --variable v{cycle}=rebound"
        ));
    }
    script.push_str(" --expand-variable '{{v0}}' https://example.org");
    let lowered = lower(&script, ShellDialect::Sh);
    let reads = intent_reads(&lowered.intents[0]);
    assert!(
        reads.contains(&"unknown.invalid/unresolved-path".to_string()),
        "{reads:?}"
    );
}

#[test]
fn review44_expanded_assignment_range_and_explicit_filename_credentials() {
    // Expanded assignment separator is parsed before ranged-name detection.
    let expanded = lower(
        "curl --variable 'def=spec=body@report[0]' --expand-variable '{{def}}' --expand-variable '{{spec}}' https://example.org",
        ShellDialect::Sh,
    );
    let reads = intent_reads(&expanded.intents[0]);
    assert!(reads.contains(&"report[0]".to_string()), "{reads:?}");

    // Unresolved URL scheme derived remote filename must not leak credentials
    // through paths or human-readable actions.
    let derived = lower(
        "curl -O --variable '%S=s' --expand-url 'http{{S}}://alice:SECRET@example.org/'",
        ShellDialect::Sh,
    );
    let cmd = &derived.intents[0];
    assert!(cmd.has_file_write());
    assert!(!cmd
        .affected_paths()
        .iter()
        .any(|p| p.contains("SECRET") || p.contains("alice")));
    for effect in &cmd.effects {
        let description = effect.describe();
        assert!(
            !description.contains("SECRET") && !description.contains("alice"),
            "{description}"
        );
    }

    // Explicit -o filename with unresolved URL scheme is sanitized in actions.
    let explicit = lower(
        "curl --variable '%S=s' -o 'http{{S}}://alice:SECRET@example.org/' --expand-url 'http{{S}}://example.org/'",
        ShellDialect::Sh,
    );
    let cmd = &explicit.intents[0];
    for effect in &cmd.effects {
        let description = effect.describe();
        assert!(
            !description.contains("SECRET") && !description.contains("alice"),
            "{description}"
        );
    }
}

#[test]
fn review46_template_scheme_credentials_and_bounded_reports() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // Explicit output filenames with unresolved scheme transforms or ordinary
    // single-slash URL forms must redact credentials in both action APIs.
    for script in [
        "curl --variable '%S=s' -o 'http{{S:trim}}://alice:SECRET@example.org/' https://example.org/",
        "curl --variable '%S=s' -o 'http{{S:trim}}:/alice:SECRET@example.org/' https://example.org/",
        "curl -o 'https:/alice:SECRET@example.org/' https://example.org/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        for effect in &cmd.effects {
            let description = effect.describe();
            assert!(!description.contains("SECRET") && !description.contains("alice"), "{script}: {description}");
        }
        let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
        for action in &eval.all_actions {
            assert!(!action.contains("SECRET") && !action.contains("alice"), "{script}: {action}");
        }
    }

    // Repeated program labels in actions and risk factors stay bounded while
    // structured program/effect fields keep full evidence.
    let long_program = "p".repeat(8192);
    let redirects: String = (0..300).map(|i| format!(" > f{i}")).collect();
    let script = format!("{long_program}{redirects}");
    let eval = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    assert_eq!(eval.intent_ir.intents[0].program.len(), 8192);
    assert_eq!(eval.commands[0].program.len(), 8192);
    assert_eq!(eval.intent_ir.intents[0].affected_paths().len(), 300);
    let action_bytes: usize = eval.all_actions.iter().map(String::len).sum();
    assert!(action_bytes < 300_000, "all_actions bytes {action_bytes}");
    let risk_bytes: usize = eval
        .commands
        .iter()
        .flat_map(|command| {
            // Risk factors are evaluated once for the whole program; all_actions
            // already carries the repeated action labels.
            command.actions.iter().map(String::len)
        })
        .sum();
    assert!(risk_bytes < 300_000, "command action bytes {risk_bytes}");

    // Repeated dangerous flags with a long program bound risk reasons too.
    let flag_script = format!("{long_program} {} file0", "-f ".repeat(300));
    let risk = engine.score(&flag_script, ShellDialect::Sh).unwrap();
    let risk_bytes: usize = risk.factors.iter().map(|factor| factor.reason.len()).sum();
    assert!(risk_bytes < 300_000, "risk factor bytes {risk_bytes}");
    assert!(risk.factors.len() > 100);
    assert!(risk.score() <= 99);
}

#[test]
fn review47_url_redaction_and_recovered_destination_evidence() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // Triple-slash template and relocated output-dir URL filenames redact
    // credentials in action APIs while structured paths remain.
    let triple = "curl --variable S=s --expand-output 'http{{S:trim}}:///alice:SECRET@example.org/report' https://example.org";
    let relocated = "curl --output-dir downloads --variable S=s --expand-output 'http{{S:trim}}://alice:SECRET@example.org/report' https://example.org";
    for script in [triple, relocated] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        for effect in &cmd.effects {
            let description = effect.describe();
            assert!(
                !description.contains("SECRET") && !description.contains("alice"),
                "{script}: {description}"
            );
        }
        let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
        for action in &eval.all_actions {
            assert!(
                !action.contains("SECRET") && !action.contains("alice"),
                "{script}: {action}"
            );
        }
    }
    let left_over = lower(
        "curl --output-dir downloads -o 'https://alice:SECRET@example.org/report' https://example.org",
        ShellDialect::Sh,
    );
    assert!(left_over.intents[0]
        .affected_paths()
        .iter()
        .any(|path| path.starts_with("downloads/https://")));
    let left_eval = engine
        .evaluate(
            "curl --output-dir downloads -o 'https://alice:SECRET@example.org/report' https://example.org",
            ShellDialect::Sh,
        )
        .unwrap();
    for action in &left_eval.all_actions {
        assert!(
            !action.contains("SECRET") && !action.contains("alice"),
            "{action}"
        );
    }

    // Scheme-less empty-port host survives before single-slash scheme normalization.
    let scheme_less = lower(
        "curl --proto-default https --expand-url 'repo.example:/archive/{{missing}}'",
        ShellDialect::Sh,
    );
    let cmd = &scheme_less.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"repo.example".to_string()), "{domains:?}");
    assert!(cmd.affected_ports().contains(&443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("unresolved") || target.contains("unknown.invalid")));

    // Recovered resolver hostname remains policy-visible alongside IP/port/marker.
    let resolved = lower(
        "curl --expand-resolve 'front.example:8443:192.0.2.7,{{missing}}' https://allowed.example",
        ShellDialect::Sh,
    );
    let cmd = &resolved.intents[0];
    let domains = cmd.network_domains();
    assert!(
        domains.contains(&"front.example".to_string()),
        "{domains:?}"
    );
    assert!(cmd
        .network_ip_addresses()
        .contains(&"192.0.2.7".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("unresolved") || target.contains("unknown.invalid")));
}

#[test]
fn review47_program_synthesis_budget_bounds_curl_retention() {
    let value = format!("https://example.org/{}", "a".repeat(60_000));
    let expands: String = (0..100)
        .map(|i| format!(" --expand-url '{{{{v}}}}?n={i}'"))
        .collect();
    let one = format!("curl --variable v={value}{expands}");
    let script = std::iter::repeat_n(one.as_str(), 12)
        .collect::<Vec<_>>()
        .join(" ; ");
    assert!(script.len() < 2_000_000, "compact input {}", script.len());
    let lowered = lower(&script, ShellDialect::Sh);
    assert_eq!(lowered.intents.len(), 12);
    assert!(lowered.intents[0]
        .network_targets()
        .iter()
        .any(|target| target.starts_with("https://example.org/") && target.contains("?n=0")));
    let retained_bytes: usize = lowered
        .intents
        .iter()
        .map(|command| format!("{command:?}").len())
        .sum();
    assert!(
        retained_bytes < 30_000_000,
        "retained bytes {retained_bytes}"
    );
    let has_conservative = lowered.intents.iter().any(|command| {
        command
            .network_targets()
            .iter()
            .any(|target| target.contains("unknown.invalid") || target.contains("unresolved"))
            || command.affected_paths().iter().any(|path| path == ".")
    });
    assert!(
        has_conservative,
        "program budget exhaustion must retain conservative evidence"
    );
}

#[test]
fn review48_drive_relocation_transient_resolve_and_budget_scale() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // Directory prefix that itself looks like a single-slash URL still redacts
    // credentials in the embedded URL filename while keeping structured path.
    let script = "curl --output-dir C:/downloads -o 'https://alice:SECRET@example.org/report' https://example.org/";
    let lowered = lower(script, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    assert!(cmd
        .affected_paths()
        .iter()
        .any(|p| p.starts_with("C:/downloads/https://")));
    for effect in &cmd.effects {
        let description = effect.describe();
        assert!(
            !description.contains("SECRET") && !description.contains("alice"),
            "{description}"
        );
    }
    let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
    for action in &eval.all_actions {
        assert!(
            !action.contains("SECRET") && !action.contains("alice"),
            "{action}"
        );
    }

    // Transient `+` resolver entries remain valid for ordinary and expanded specs.
    for script in [
        "curl --resolve +front.example:8443:192.0.2.7 https://allowed.example",
        "curl --expand-resolve '+front.example:8443:192.0.2.7' https://allowed.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"front.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            cmd.network_ip_addresses()
                .contains(&"192.0.2.7".to_string()),
            "{script}"
        );
        assert!(cmd.affected_ports().contains(&8443), "{script}");
    }

    // In-limit variables with distinct destinations resolve initially and
    // degrade conservatively only after the program-wide synthesis budget.
    let value = format!("https://example.org/{}", "a".repeat(60_000));
    let expands: String = (0..100)
        .map(|i| format!(" --expand-url '{{{{v}}}}?i={i}'"))
        .collect();
    let one = format!("curl --variable v={value}{expands}");
    let script = std::iter::repeat_n(one.as_str(), 12)
        .collect::<Vec<_>>()
        .join(" ; ");
    let lowered = lower(&script, ShellDialect::Sh);
    assert_eq!(lowered.intents.len(), 12);
    assert!(lowered.intents[0]
        .network_targets()
        .iter()
        .any(|target| { target.starts_with("https://example.org/") && target.contains("?i=0") }));
    assert!(lowered.intents.iter().skip(1).any(|command| command
        .network_targets()
        .iter()
        .any(|target| target.contains("unknown.invalid") || target.contains("unresolved"))));
    let retained_bytes: usize = lowered
        .intents
        .iter()
        .map(|command| format!("{command:?}").len())
        .sum();
    assert!(
        retained_bytes < 30_000_000,
        "retained bytes {retained_bytes}"
    );
}

#[test]
fn review49_nested_url_redaction_and_wildcard_resolver_ip() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.ip_addresses.contains("192.0.2.7") };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    for script in [
        "curl --output-dir downloads -o 'https:/example.org/report?token=MARKER' https://example.org/",
        "curl -o 'https://alice:SECRET@files.example/https://bob:OTHER@mirror.example/report' https://example.org/",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        for effect in &cmd.effects {
            let description = effect.describe();
            for token in ["SECRET", "alice", "OTHER", "bob", "MARKER"] {
                assert!(!description.contains(token), "{script}: {description}");
            }
        }
        let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
        for action in &eval.all_actions {
            for token in ["SECRET", "alice", "OTHER", "bob", "MARKER"] {
                assert!(!action.contains(token), "{script}: {action}");
            }
        }
    }
    let nested_actions = engine
        .evaluate(
            "curl -o 'https://alice:SECRET@files.example/https://bob:OTHER@mirror.example/report' https://example.org/",
            ShellDialect::Sh,
        )
        .unwrap();
    assert!(nested_actions
        .all_actions
        .iter()
        .any(|action| action.contains("files.example") && action.contains("mirror.example")));

    for script in [
        "curl --resolve '*:443:192.0.2.7' https://example.org",
        "curl --resolve '+*:8443:192.0.2.7' https://example.org",
        "curl --expand-resolve '*:443:192.0.2.7' https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"example.org".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.iter().any(|domain| domain == "*"),
            "{script}: {domains:?}"
        );
        assert!(
            cmd.network_ip_addresses()
                .contains(&"192.0.2.7".to_string()),
            "{script}"
        );
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(!result.allowed, "{script} must expose mapped IP to policy");
    }
}

#[test]
fn review50_placeholder_sanitization_openssl_proxy_and_nested_heredoc() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // OpenSSL s_client keeps implicit localhost:4433 when only a proxy endpoint exists.
    let proxied = lower(
        "openssl s_client -proxy proxy.example:8080",
        ShellDialect::Sh,
    );
    let cmd = &proxied.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"localhost".to_string()), "{domains:?}");
    assert!(
        domains.contains(&"proxy.example".to_string()),
        "{domains:?}"
    );
    let ports = cmd.affected_ports();
    assert!(ports.contains(&4433), "{ports:?}");
    assert!(ports.contains(&8080), "{ports:?}");

    // Unmatched template openers and leading placeholders still redact URL
    // userinfo/query in both action APIs while preserving structured paths.
    for script in [
        "curl -o 'https://files.example/report{{draft?token=SECRET' https://example.org",
        "curl -o '{{proto}}+ssh://user:MARKER@example.org/report?token=TAG' https://example.org",
        "curl --output-dir 'draft{{' -o 'https://user:MARKER@example.org/report?token=TAG' https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        for effect in &cmd.effects {
            let description = effect.describe();
            for token in ["SECRET", "MARKER", "TAG", "token="] {
                assert!(!description.contains(token), "{script}: {description}");
            }
        }
        let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
        for action in &eval.all_actions {
            for token in ["SECRET", "MARKER", "TAG", "token="] {
                assert!(!action.contains(token), "{script}: {action}");
            }
        }
        assert!(!cmd.affected_paths().is_empty());
    }

    // A newline inside a nested substitution must not drain an outer heredoc queue.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        let script = "echo \"$(cat <<EOF $(true\n)\nbody\nEOF\n)\"";
        let parsed = parse_script(script, dialect).unwrap_or_else(|err| panic!("{dialect}: {err}"));
        let lowered = lower_to_intent(&parsed, dialect);
        assert!(lowered.intents.iter().any(|intent| intent.program == "cat"));
        assert!(lowered
            .intents
            .iter()
            .any(|intent| intent.program == "true"));
    }
}

#[test]
fn review51_parser_heredoc_budget_placeholder_boundary_and_trailing_slash_name() {
    // Nested contexts with pending heredocs must stay within parser work budget.
    let mut nested = String::from("echo \"$(cat <<EOF ");
    for _ in 0..200 {
        nested.push_str("$(true ");
    }
    for _ in 0..200 {
        nested.push(')');
    }
    nested.push_str(" <<IN\n)");
    let result = parse_script(&nested, ShellDialect::Bash);
    if let Ok(parsed) = result {
        let _ = lower_to_intent(&parsed, ShellDialect::Bash);
    }

    // Placeholder skipping cannot cross URL boundaries to hide credentials/query.
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    let script = "curl --output-dir 'draft{{' -o 'https://user:MARKER@example.org/report?token=TAG}}' https://example.org";
    let lowered = lower(script, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    assert!(!cmd.affected_paths().is_empty());
    for effect in &cmd.effects {
        let description = effect.describe();
        for token in ["MARKER", "user", "TAG", "token="] {
            assert!(!description.contains(token), "{description}");
        }
    }
    let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
    for action in &eval.all_actions {
        for token in ["MARKER", "user", "TAG", "token="] {
            assert!(!action.contains(token), "{action}");
        }
    }

    // Trailing-slash remote URL uses hostname fallback, not final path segment.
    let trailing = lower("curl -O https://files.example/releases/", ShellDialect::Sh);
    let paths = trailing.intents[0].affected_paths();
    assert!(paths.contains(&"files.example".to_string()), "{paths:?}");
    assert!(!paths.contains(&"releases".to_string()), "{paths:?}");
    let path_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.affected_paths.contains("files.example") };
    "#;
    let path_engine = Abalone::from_cedar_policy(path_policy).unwrap();
    let checked = path_engine
        .check("curl -O https://files.example/releases/", ShellDialect::Sh)
        .unwrap();
    assert!(!checked.allowed);
}

#[test]
fn review52_colon_dir_empty_port_filename_and_overflow_destination() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.affected_paths.contains("files.example") };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // Output directory ending in a colon with an embedded credential-bearing URL.
    for script in [
        "curl --output-dir 'cache:' -o 'https://alice:SECRET@files.example/report' https://example.org",
        "curl --output-dir 'reports:' -o 'https://alice:SECRET@files.example/report' https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(!cmd.affected_paths().is_empty());
        for effect in &cmd.effects {
            let description = effect.describe();
            for token in ["SECRET", "alice"] {
                assert!(!description.contains(token), "{script}: {description}");
            }
        }
        let eval = engine.evaluate(script, ShellDialect::Sh).unwrap();
        for action in &eval.all_actions {
            for token in ["SECRET", "alice"] {
                assert!(!action.contains(token), "{script}: {action}");
            }
        }
    }

    // Empty explicit port in implicit curl filename uses hostname fallback.
    let trailing = lower("curl -O https://files.example:/releases/", ShellDialect::Sh);
    let paths = trailing.intents[0].affected_paths();
    assert!(paths.contains(&"files.example".to_string()), "{paths:?}");
    assert!(!paths.contains(&"files.example:".to_string()), "{paths:?}");
    let checked = engine
        .check("curl -O https://files.example:/releases/", ShellDialect::Sh)
        .unwrap();
    assert!(!checked.allowed);

    // Overflowing scheme-less empty-port URL retains original host, default
    // port, and unresolved marker.
    let huge = "{{e}}".repeat(1025);
    let overflow_script = format!(
        "curl --proto-default https --variable e= --expand-url 'repo.example:/archive/{huge}'"
    );
    let lowered = lower(&overflow_script, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    let domains = cmd.network_domains();
    assert!(domains.contains(&"repo.example".to_string()), "{domains:?}");
    let ports = cmd.affected_ports();
    assert!(ports.contains(&443), "{ports:?}");
    assert!(cmd
        .network_targets()
        .iter()
        .any(|target| target.contains("unresolved") || target.contains("unknown.invalid")));
}

#[test]
fn review53_settled_destinations_ansi_c_and_resolver_placeholder_commas() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.domains.contains("repo.example") };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    let huge = "{{e}}".repeat(1025);
    let scripts = [
        "curl --proto-default https --url 'repo.example:/archive/report'".to_string(),
        "curl --proto-default https --variable path=report --expand-url 'repo.example:/archive/{{path}}'".to_string(),
        "curl --proto-default https --variable e= --expand-url 'repo.example:/archive/{{e}}'".to_string(),
        "curl --proto-default https --expand-url 'repo.example:/archive/{{missing}}'".to_string(),
        format!("curl --proto-default https --variable e= --expand-url 'repo.example:/archive/{huge}'"),
    ];
    for script in &scripts {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"repo.example".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            !domains.contains(&"archive".to_string()),
            "{script}: {domains:?}"
        );
        assert!(
            cmd.affected_ports().contains(&443),
            "{script}: {:?}",
            cmd.affected_ports()
        );
        let checked = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(!checked.allowed, "{script}");
    }

    // ANSI-C escaped apostrophes inside braced modifiers and substitutions.
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        assert!(
            parse_script("echo ${v:-$'can\\'t'}", dialect).is_ok(),
            "{dialect}"
        );
        let parsed = parse_script("echo $(printf '%s' $'it\\'s')", dialect)
            .unwrap_or_else(|err| panic!("{dialect}: {err}"));
        let lowered = lower_to_intent(&parsed, dialect);
        assert!(lowered
            .intents
            .iter()
            .any(|intent| intent.program == "printf"));
    }

    // Placeholder transform commas do not split resolver/DNS address lists.
    let resolved = lower(
        "curl --expand-resolve 'front.example:443:{{missing:trim,trim,trim}},192.0.2.7' https://front.example",
        ShellDialect::Sh,
    );
    let cmd = &resolved.intents[0];
    assert!(
        !cmd.network_domains().contains(&"trim".to_string()),
        "{:?}",
        cmd.network_domains()
    );
    assert!(
        cmd.network_ip_addresses()
            .contains(&"192.0.2.7".to_string()),
        "{:?}",
        cmd.network_ip_addresses()
    );
    let dns = lower(
        "curl --expand-dns-servers '{{missing:trim,trim}},8.8.8.8' https://example.org",
        ShellDialect::Sh,
    );
    let cmd = &dns.intents[0];
    assert!(
        !cmd.network_domains().contains(&"trim".to_string()),
        "{:?}",
        cmd.network_domains()
    );
    assert!(
        !cmd.network_targets().iter().any(|t| t.contains("trim")),
        "{:?}",
        cmd.network_targets()
    );

    // Literal local @ filename after an empty-port authority is preserved in actions.
    let local = lower(
        "curl -o 'https://files.example:/report@local' https://example.org",
        ShellDialect::Sh,
    );
    let action = local.intents[0].describe_actions().join(" ");
    assert!(action.contains("report@local"), "{action}");
    assert!(!action.contains("files.example://local"), "{action}");
}

#[test]
fn review54_overlimit_templates_positional_proxy_and_local_at_display() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.domains.contains("repo.example") };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    // Over-limit template scheme still redacts credentials and query markers.
    let transforms = format!("{},trim", "trim,".repeat(80));
    let script = format!(
        "curl -o 'http{{{{S:{transforms}}}}}://alice:SECRET@files.example/report?token=TAG' https://example.org/"
    );
    let lowered = lower(&script, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    assert!(cmd.affected_paths().iter().any(|p| p.contains("http{{S:")));
    for effect in &cmd.effects {
        let description = effect.describe();
        for token in ["SECRET", "alice", "TAG", "token="] {
            assert!(!description.contains(token), "{description}");
        }
    }
    let eval = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    for action in &eval.all_actions {
        for token in ["SECRET", "alice", "TAG", "token="] {
            assert!(!action.contains(token), "{action}");
        }
    }

    // Positional, `--`, and proxy scheme-less empty-port destinations keep domains.
    for script in [
        "curl --proto-default https repo.example:/archive/report",
        "curl --proto-default https -- repo.example:/archive/report",
        "curl --proxy repo.example:/proxy --url https://origin.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let domains = cmd.network_domains();
        assert!(
            domains.contains(&"repo.example".to_string()),
            "{script}: {domains:?}"
        );
        let checked = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(!checked.allowed, "{script}");
    }

    // Literal @ filenames after empty-port authorities stay intact in display.
    for script in [
        "curl -o 'https://files.example:/report@local' https://example.org",
        "curl -o 'https://localhost:/report@local' https://example.org",
        "curl --proto-default https --url 'repo.example:/report@local' https://example.org",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let actions = format!(
            "{:?}",
            lowered.intents[0]
                .effects
                .iter()
                .map(|e| e.describe())
                .collect::<Vec<_>>()
        );
        assert!(!actions.contains("example://local"), "{script}: {actions}");
        assert!(
            !actions.contains("localhost://local"),
            "{script}: {actions}"
        );
        assert!(
            !actions.contains("repo.example://local"),
            "{script}: {actions}"
        );
    }
}

#[test]
fn review55_unknown_effect_is_policy_visible_and_allows_or_rejects() {
    let deny_unknown = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_unknown || context.effects.contains("unknown") };
    "#;
    let allow_unknown = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let denying = Abalone::from_cedar_policy(deny_unknown).unwrap();
    let allowing = Abalone::from_cedar_policy(allow_unknown).unwrap();

    // Normal analyzed command is not marked unknown.
    let normal = lower("echo hello", ShellDialect::Sh);
    assert!(!normal.intents[0].has_unknown());
    assert!(!normal.intents[0].effect_categories().contains(&"unknown"));
    assert!(
        denying
            .check("echo hello", ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // Unknown external command is explicitly unknown and policy can decide.
    let unknown = lower("mystery-tool --future-mode", ShellDialect::Sh);
    assert!(unknown.intents[0].has_unknown());
    assert!(unknown.intents[0].effect_categories().contains(&"unknown"));
    assert!(unknown.intents[0]
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ExternalCommand)));
    assert!(unknown.intents[0].effects.iter().any(
        |effect| matches!(effect, Effect::Unknown { reason } if reason.contains("mystery-tool"))
    ));
    let denied = denying
        .check("mystery-tool --future-mode", ShellDialect::Sh)
        .unwrap();
    assert!(!denied.allowed);
    let allowed = allowing
        .check("mystery-tool --future-mode", ShellDialect::Sh)
        .unwrap();
    assert!(allowed.allowed);
    let eval = denying
        .evaluate("mystery-tool --future-mode", ShellDialect::Sh)
        .unwrap();
    assert!(!eval.allowed);
    assert!(eval.commands.iter().any(|command| command
        .actions
        .iter()
        .any(|action| action.contains("unknown/unsupported analysis"))));

    // Conservative unresolved expansion is also represented as unknown.
    let unresolved = lower(
        "curl --expand-url 'https://{{missing}}/report' https://example.org",
        ShellDialect::Sh,
    );
    assert!(unresolved.intents[0].has_unknown());

    // Unresolved expanded output and dynamic shell targets are unknown too.
    for script in [
        "curl --variable %OUT --expand-output '{{OUT}}' https://example.org/file",
        "cat \"$FILE\"",
        "echo hello > \"$OUT\"",
        "curl \"$URL\"",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.has_unknown(),
            "{script}: {:?} {:?} {:?}",
            cmd.effects,
            cmd.positional_args,
            cmd.flags
        );
        assert!(
            !denying.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
        assert!(
            allowing.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
    }
}

#[test]
fn review56_sensitive_operands_and_curl_output_uncertainty() {
    let deny_has_unknown = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_unknown };
    "#;
    let deny_unknown_effect = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.effects.contains("unknown") };
    "#;
    let allow = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let deny_has = Abalone::from_cedar_policy(deny_has_unknown).unwrap();
    let deny_effect = Abalone::from_cedar_policy(deny_unknown_effect).unwrap();
    let allow = Abalone::from_cedar_policy(allow).unwrap();

    // ssh-keygen passphrase operands are filtered from paths/effects/actions.
    let keygen = "ssh-keygen -t ed25519 -f key.pem -N PASSMARKER -P OLDMARKER";
    let lowered = lower(keygen, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.iter().any(|path| path == "key.pem"), "{paths:?}");
    assert!(
        paths
            .iter()
            .all(|path| !path.contains("MARKER") && !path.contains("PASSMARKER")),
        "{paths:?}"
    );
    for effect in &cmd.effects {
        let description = effect.describe();
        assert!(
            !description.contains("MARKER") && !description.contains("PASSMARKER"),
            "{description}"
        );
    }
    let eval = allow.evaluate(keygen, ShellDialect::Sh).unwrap();
    for action in &eval.all_actions {
        assert!(
            !action.contains("MARKER") && !action.contains("PASSMARKER"),
            "{action}"
        );
    }

    // Unresolved output directory, auxiliary file, and overflowed output all
    // conservatively become unknown and can be rejected by either predicate.
    let overflow_output = "{{e}}".repeat(1025);
    let scripts = [
        "curl --variable %DIR --expand-output-dir '{{DIR}}' --expand-output out.bin https://example.org".to_string(),
        "curl --variable %JAR --expand-cookie-jar '{{JAR}}' https://example.org".to_string(),
        format!(
            "curl --variable e= --expand-output '{overflow_output}' https://example.org"
        ),
    ];
    for script in &scripts {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_unknown(), "{script}: {:?}", cmd.effects);
        assert!(
            cmd.affected_paths()
                .contains(&"unknown.invalid/unresolved-path".to_string()),
            "{script}: {:?}",
            cmd.affected_paths()
        );
        assert!(
            !deny_has.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
        assert!(
            !deny_effect.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
        assert!(
            allow.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
    }

    // Clustered ssh-keygen passphrase options stay filtered.
    let clustered = "ssh-keygen -qN PASSMARKER -P OLDMARKER -f key.pem";
    let lowered = lower(clustered, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    assert!(
        cmd.affected_paths().iter().any(|path| path == "key.pem"),
        "{:?}",
        cmd.affected_paths()
    );
    assert!(
        cmd.affected_paths()
            .iter()
            .all(|path| !path.contains("MARKER")),
        "{:?}",
        cmd.affected_paths()
    );
    for effect in &cmd.effects {
        let description = effect.describe();
        assert!(!description.contains("MARKER"), "{description}");
    }

    // Dynamic URLs and dynamic proxy endpoints retain known destinations and
    // Unknown evidence, and both Cedar predicates independently reject them.
    let dynamic_url = "curl --url \"https://api.example:8443/$id\" https://origin.example";
    let lowered = lower(dynamic_url, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    assert!(cmd.has_unknown(), "{:?}", cmd.effects);
    assert!(
        cmd.network_domains().contains(&"api.example".to_string()),
        "{:?}",
        cmd.network_domains()
    );
    assert!(
        cmd.affected_ports().contains(&8443),
        "{:?}",
        cmd.affected_ports()
    );
    assert!(
        !deny_has
            .check(dynamic_url, ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !deny_effect
            .check(dynamic_url, ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(allow.check(dynamic_url, ShellDialect::Sh).unwrap().allowed);

    for script in [
        "curl --proxy=\"$PROXY\" https://origin.example",
        "curl -x\"$PROXY\" https://origin.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_unknown(), "{script}: {:?}", cmd.effects);
        assert!(
            cmd.network_domains()
                .contains(&"origin.example".to_string()),
            "{script}: {:?}",
            cmd.network_domains()
        );
        assert!(
            !deny_has.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
        assert!(
            !deny_effect.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
        assert!(
            allow.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
    }
}

#[test]
fn review57_attached_key_dynamic_scheme_and_inline_dynamic_overrides() {
    let deny_has_unknown = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_unknown };
    "#;
    let deny_unknown_effect = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.effects.contains("unknown") };
    "#;
    let allow = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let deny_has = Abalone::from_cedar_policy(deny_has_unknown).unwrap();
    let deny_effect = Abalone::from_cedar_policy(deny_unknown_effect).unwrap();
    let allow = Abalone::from_cedar_policy(allow).unwrap();

    // Attached -f dynamic key path does not hide the following -N passphrase.
    let attached_key = "ssh-keygen -q -f\"$KEY_LOCATION\" -N PASSMARKER";
    let lowered = lower(attached_key, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    assert!(cmd.has_unknown(), "{:?}", cmd.effects);
    assert!(
        cmd.affected_paths()
            .iter()
            .all(|path| !path.contains("PASSMARKER")),
        "{:?}",
        cmd.affected_paths()
    );
    assert!(
        cmd.affected_paths()
            .iter()
            .any(|path| path.contains("$KEY_LOCATION")),
        "{:?}",
        cmd.affected_paths()
    );

    let resident = "ssh-keygen -K -N PASSMARKER -f key.pem";
    let lowered = lower(resident, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    assert!(
        cmd.affected_paths()
            .iter()
            .all(|path| !path.contains("PASSMARKER")),
        "{:?}",
        cmd.affected_paths()
    );
    assert!(
        cmd.affected_paths().iter().any(|path| path == "key.pem"),
        "{:?}",
        cmd.affected_paths()
    );

    // Dynamic-scheme proxy credentials are redacted in both action APIs while
    // Unknown and structured evidence remain.
    let dynamic_scheme =
        "curl -x\"$SCHEME://alice:PASSMARKER@proxy.example:8080\" https://origin.example";
    let lowered = lower(dynamic_scheme, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    assert!(cmd.has_unknown(), "{:?}", cmd.effects);
    for effect in &cmd.effects {
        let description = effect.describe();
        assert!(
            !description.contains("PASSMARKER") && !description.contains("alice"),
            "{description}"
        );
    }
    let eval = allow.evaluate(dynamic_scheme, ShellDialect::Sh).unwrap();
    for action in &eval.all_actions {
        assert!(
            !action.contains("PASSMARKER") && !action.contains("alice"),
            "{action}"
        );
    }
    assert!(
        !deny_has
            .check(dynamic_scheme, ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !deny_effect
            .check(dynamic_scheme, ShellDialect::Sh)
            .unwrap()
            .allowed
    );

    // Dynamic inline resolve/connect-to overrides preserve Unknown evidence.
    for script in [
        "curl --resolve=\"api.example:443:$IP\" https://api.example",
        "curl --connect-to=\"api.example:443:$BACKEND:8443\" https://api.example",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_unknown(), "{script}: {:?}", cmd.effects);
        assert!(
            cmd.network_domains().contains(&"api.example".to_string()),
            "{script}: {:?}",
            cmd.network_domains()
        );
        assert!(
            !deny_has.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
        assert!(
            !deny_effect.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
        assert!(
            allow.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script}"
        );
    }
}

#[test]
fn review58_top250_catalog_intent_classifications() {
    // Vault login token must not become a file target or leak into actions.
    let vault = lower("vault login s.TOKENMARKER", ShellDialect::Sh);
    let cmd = &vault.intents[0];
    assert!(
        cmd.affected_paths().is_empty(),
        "{:?}",
        cmd.affected_paths()
    );
    for effect in &cmd.effects {
        let description = effect.describe();
        assert!(!description.contains("TOKENMARKER"), "{description}");
    }

    // aws-vault exec runs a delegated command and records execution intent.
    let aws = lower("aws-vault exec prod -- echo hi", ShellDialect::Sh);
    let cmd = &aws.intents[0];
    assert!(
        cmd.intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
        "{:?}",
        cmd.intents
    );
    assert!(
        cmd.affected_paths().is_empty(),
        "{:?}",
        cmd.affected_paths()
    );

    // Formatters rewrite file content and therefore expose file writes.
    for script in ["rustfmt src/lib.rs", "black app.py"] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(cmd.has_file_write(), "{script}: {:?}", cmd.effects);
        assert!(
            cmd.affected_paths()
                .iter()
                .any(|path| path == "src/lib.rs" || path == "app.py"),
            "{script}: {:?}",
            cmd.affected_paths()
        );
    }

    // Explicit linter report destinations emit WriteFiles; source remains read.
    for (script, report) in [
        ("flake8 --output-file report.txt src.py", "report.txt"),
        ("flake8 --output-file=report.txt src.py", "report.txt"),
        ("pylint --output report.txt src.py", "report.txt"),
        ("mypy --cache-dir .mypy_cache src.py", ".mypy_cache"),
        ("bandit -o report.txt src.py", "report.txt"),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.intents.iter().any(|intent| matches!(
                intent,
                IntentKind::WriteFiles { targets, .. } if targets.contains(&report.to_string())
            )),
            "{script}: {:?}",
            cmd.intents
        );
        assert!(
            cmd.affected_paths().contains(&"src.py".to_string()),
            "{script}: {:?}",
            cmd.affected_paths()
        );
    }
    let deny_write = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_file_write };
    "#;
    let engine = Abalone::from_cedar_policy(deny_write).unwrap();
    assert!(
        !engine
            .check("flake8 --output-file report.txt src.py", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
}

#[test]
fn review59_top250_sensitive_operands_and_linter_execution_controls() {
    for (script, marker) in [
        (
            "ansible-vault encrypt_string --vault-password-file key.txt SECRET --name password",
            "SECRET",
        ),
        ("poetry config pypi-token.pypi TOKENMARKER", "TOKENMARKER"),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.affected_paths()
                .iter()
                .all(|path| !path.contains(marker)),
            "{script}: {:?}",
            cmd.affected_paths()
        );
        for effect in &cmd.effects {
            let description = effect.describe();
            assert!(!description.contains(marker), "{script}: {description}");
        }
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains(marker), "{script}: {actions}");
    }

    // Pylint initialization hooks execute Python code.
    let hook = lower("pylint --init-hook 'import os' src.py", ShellDialect::Sh);
    let cmd = &hook.intents[0];
    assert!(
        cmd.intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
        "{:?}",
        cmd.intents
    );

    // mypy explicit XML report destination emits WriteFiles.
    let mypy = lower("mypy --junit-xml report.xml src.py", ShellDialect::Sh);
    let cmd = &mypy.intents[0];
    assert!(
        cmd.intents.iter().any(|intent| matches!(
            intent,
            IntentKind::WriteFiles { targets, .. } if targets.contains(&"report.xml".to_string())
        )),
        "{:?}",
        cmd.intents
    );
    assert!(cmd.has_file_write());

    // Checkov -o selects an output format, not a file destination.
    let checkov = lower("checkov -d src -o json", ShellDialect::Sh);
    let cmd = &checkov.intents[0];
    assert!(!cmd.has_file_write(), "{:?}", cmd.effects);
    assert!(
        cmd.intents.iter().all(|intent| !matches!(
            intent,
            IntentKind::WriteFiles { targets, .. } if targets.contains(&"json".to_string())
        )),
        "{:?}",
        cmd.intents
    );
}

#[test]
fn review60_ansible_vault_network_poetry_global_and_mypy_reports() {
    let vault = "ansible-vault encrypt_string --vault-password-file key.txt --output encrypted.yml https://example.org/SECRET --name webhook";
    let lowered = lower(vault, ShellDialect::Sh);
    let cmd = &lowered.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"key.txt".to_string()), "{paths:?}");
    assert!(paths.contains(&"encrypted.yml".to_string()), "{paths:?}");
    assert!(
        paths.iter().all(|path| !path.contains("SECRET")),
        "{paths:?}"
    );
    assert!(
        cmd.network_targets()
            .iter()
            .all(|target| !target.contains("SECRET") && !target.contains("example.org")),
        "{:?}",
        cmd.network_targets()
    );
    let actions = cmd.describe_actions().join(" ");
    assert!(
        !actions.contains("SECRET") && !actions.contains("example.org"),
        "{actions}"
    );

    for script in [
        "poetry -C project config pypi-token.pypi TOKENMARKER",
        "poetry -P project config pypi-token.pypi TOKENMARKER",
        "poetry publish --password TOKENMARKER",
        "poetry publish -p TOKENMARKER",
    ] {
        let poetry = lower(script, ShellDialect::Sh);
        let cmd = &poetry.intents[0];
        assert!(
            cmd.affected_paths()
                .iter()
                .all(|path| !path.contains("TOKENMARKER")),
            "{script}: {:?}",
            cmd.affected_paths()
        );
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains("TOKENMARKER"), "{script}: {actions}");
    }

    let mypy = lower(
        "mypy --linecount-report reports --cobertura-xml-report cov.xml src.py",
        ShellDialect::Sh,
    );
    let cmd = &mypy.intents[0];
    assert!(
        cmd.intents.iter().any(|intent| matches!(
            intent,
            IntentKind::WriteFiles { targets, .. } if targets.contains(&"reports".to_string()) && targets.contains(&"cov.xml".to_string())
        )),
        "{:?}",
        cmd.intents
    );

    // sccache wraps a compiler and therefore records arbitrary execution.
    let sccache = lower("sccache gcc -c example.c", ShellDialect::Sh);
    let cmd = &sccache.intents[0];
    assert!(
        cmd.intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
        "{:?}",
        cmd.intents
    );

    // Inline Ansible Vault output option is preserved.
    let vault_out = lower(
        "ansible-vault decrypt --output=plain.yml encrypted.yml",
        ShellDialect::Sh,
    );
    let cmd = &vault_out.intents[0];
    let paths = cmd.affected_paths();
    assert!(paths.contains(&"plain.yml".to_string()), "{paths:?}");
    assert!(paths.contains(&"encrypted.yml".to_string()), "{paths:?}");

    // mypy/flake8/pylint treat - as a literal report filename.
    for script in [
        "mypy --junit-xml - src.py",
        "flake8 --output-file=- src.py",
        "pylint --output=- src.py",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.intents.iter().any(|intent| matches!(
                intent,
                IntentKind::WriteFiles { targets, .. } if targets.contains(&"-".to_string())
            )),
            "{script}: {:?}",
            cmd.intents
        );
    }

    // uv publish credentials are filtered from files and network analysis.
    for script in [
        "uv publish --token https://example.org/TOKENMARKER",
        "uv publish --password PASSMARKER",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let actions = cmd.describe_actions().join(" ");
        assert!(
            !actions.contains("TOKENMARKER") && !actions.contains("PASSMARKER"),
            "{script}: {actions}"
        );
        assert!(
            !cmd.affected_paths().iter().any(|p| p.contains("MARKER")),
            "{script}: {:?}",
            cmd.affected_paths()
        );
        assert!(
            !cmd.network_targets().iter().any(|t| t.contains("MARKER")),
            "{script}: {:?}",
            cmd.network_targets()
        );
    }

    // Abbreviated pylint initialization hook still records execution.
    let hook_abbrev = lower("pylint --init-h 'import os' src.py", ShellDialect::Sh);
    assert!(hook_abbrev.intents[0]
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })));

    // Pylint reporter file destinations and dash-prefixed Ansible outputs.
    let pylint_reporter = lower(
        "pylint --output-format=json:report.json src.py",
        ShellDialect::Sh,
    );
    assert!(pylint_reporter.intents[0]
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::WriteFiles { targets, .. } if targets.contains(&"report.json".to_string()))));

    let vault_dash = lower(
        "ansible-vault decrypt --output=-plain.yml encrypted.yml",
        ShellDialect::Sh,
    );
    assert!(
        vault_dash.intents[0]
            .affected_paths()
            .contains(&"-plain.yml".to_string()),
        "{:?}",
        vault_dash.intents[0].affected_paths()
    );

    // uv global options/clusters and retain explicit publishing endpoints.
    for script in [
        "uv --directory project publish --token https://example.org/TOKENMARKER",
        "uv publish -vt TOKENMARKER",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains("TOKENMARKER"), "{script}: {actions}");
        assert!(
            !cmd.affected_paths()
                .iter()
                .any(|p| p.contains("TOKENMARKER")),
            "{script}: {:?}",
            cmd.affected_paths()
        );
        assert!(
            !cmd.network_targets()
                .iter()
                .any(|t| t.contains("TOKENMARKER")),
            "{script}: {:?}",
            cmd.network_targets()
        );
    }
    let uv_publish = lower(
        "uv publish --publish-url https://blocked.example/upload --token https://example.org/TOKENMARKER",
        ShellDialect::Sh,
    );
    let cmd = &uv_publish.intents[0];
    assert!(
        cmd.network_domains()
            .contains(&"blocked.example".to_string()),
        "{:?}",
        cmd.network_domains()
    );
    assert!(
        !cmd.network_targets()
            .iter()
            .any(|t| t.contains("TOKENMARKER")),
        "{:?}",
        cmd.network_targets()
    );
    assert!(!cmd.describe_actions().join(" ").contains("TOKENMARKER"));

    let uv_pip = lower("uv pip install -t /opt/packages example", ShellDialect::Sh);
    assert!(
        uv_pip.intents[0]
            .affected_paths()
            .iter()
            .any(|p| p == "/opt/packages"),
        "{:?}",
        uv_pip.intents[0].affected_paths()
    );

    // Pylint reporter literal dash and short -f alias.
    for (script, target) in [
        ("pylint --output-format=json:- src.py", "-"),
        ("pylint -f json:report2.json src.py", "report2.json"),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        assert!(
            lowered.intents[0].intents.iter().any(|intent| matches!(
                intent,
                IntentKind::WriteFiles { targets, .. } if targets.contains(&target.to_string())
            )),
            "{script}: {:?}",
            lowered.intents[0].intents
        );
    }
}

#[test]
fn review61_uv_inline_auth_checkov_npm_and_iac_scanner_writes() {
    let uv_inline = lower(
        "uv --color never publish --publish-url=https://blocked.example/upload --token https://example.org/TOKENMARKER",
        ShellDialect::Sh,
    );
    let cmd = &uv_inline.intents[0];
    assert!(
        cmd.network_domains()
            .contains(&"blocked.example".to_string()),
        "{:?}",
        cmd.network_domains()
    );
    assert!(
        !cmd.network_targets()
            .iter()
            .any(|t| t.contains("TOKENMARKER")),
        "{:?}",
        cmd.network_targets()
    );
    assert!(!cmd.describe_actions().join(" ").contains("TOKENMARKER"));

    let uv_dynamic = lower(
        "uv publish --publish-url=\"$URL\" --token TOKENMARKER",
        ShellDialect::Sh,
    );
    let cmd = &uv_dynamic.intents[0];
    assert!(cmd.has_unknown(), "{:?}", cmd.effects);
    assert!(!cmd.describe_actions().join(" ").contains("TOKENMARKER"));

    for script in [
        "uv auth login registry.example --token TOKENMARKER",
        "uv --color never publish --token TOKENMARKER",
        "checkov --bc-api-key KEYMARKER -d src",
        "npm config set //registry.npmjs.org/:_authToken=TOKENMARKER",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains("MARKER"), "{script}: {actions}");
        assert!(
            !cmd.affected_paths().iter().any(|p| p.contains("MARKER")),
            "{script}: {:?}",
            cmd.affected_paths()
        );
        assert!(
            !cmd.network_targets().iter().any(|t| t.contains("MARKER")),
            "{script}: {:?}",
            cmd.network_targets()
        );
    }

    let uv_static_dynamic = lower(
        "uv publish --publish-url=\"https://blocked.example:8443/$PATH\" --token TOKENMARKER",
        ShellDialect::Sh,
    );
    let cmd = &uv_static_dynamic.intents[0];
    assert!(cmd.has_unknown(), "{:?}", cmd.effects);
    assert!(
        cmd.network_domains()
            .contains(&"blocked.example".to_string()),
        "{:?}",
        cmd.network_domains()
    );
    assert!(
        cmd.effects.iter().any(|effect| matches!(
            effect,
            abalone_intent::Effect::Network { ports, .. } if ports.contains(&8443)
        )),
        "{:?}",
        cmd.effects
    );
    assert!(!cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("TOKENMARKER")));

    for script in [
        "vault kv put secret/creds 'password=pa$$@TOKENMARKER'",
        "cargo login TOKENMARKER",
        "cargo login --registry private TOKENMARKER",
        "cargo +nightly -vZ unstable-options login TOKENMARKER",
        "cargo publish --token TOKENMARKER",
        "pnpm config set //registry.npmjs.org/:_authToken TOKENMARKER",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains("TOKENMARKER"), "{script}: {actions}");
        assert!(
            !cmd.affected_paths()
                .iter()
                .any(|p| p.contains("TOKENMARKER")),
            "{script}: {:?}",
            cmd.affected_paths()
        );
        assert!(
            !cmd.network_targets()
                .iter()
                .any(|t| t.contains("TOKENMARKER")),
            "{script}: {:?}",
            cmd.network_targets()
        );
        assert!(
            !cmd.network_domains()
                .iter()
                .any(|d| d.contains("TOKENMARKER")),
            "{script}: {:?}",
            cmd.network_domains()
        );
    }

    let cargo_test_login = lower(
        "cargo test login --manifest-path /restricted/Cargo.toml",
        ShellDialect::Sh,
    );
    assert!(
        cargo_test_login.intents[0]
            .affected_paths()
            .iter()
            .any(|path| path.contains("/restricted/Cargo.toml")),
        "{:?}",
        cargo_test_login.intents[0].affected_paths()
    );

    let bandit_format = lower("bandit -fjson src.py", ShellDialect::Sh);
    assert!(
        !bandit_format.intents[0]
            .intents
            .iter()
            .any(|intent| matches!(
                intent,
                IntentKind::WriteFiles { targets, .. } if targets.contains(&"n".to_string())
            )),
        "{:?}",
        bandit_format.intents[0].intents
    );

    // Vault command operands containing $ must not enter network actions.
    let vault_value = lower(
        "vault kv put -mount=secret creds 'password=pa$$word'",
        ShellDialect::Sh,
    );
    let cmd = &vault_value.intents[0];
    let vault_actions = cmd.describe_actions().join(" ");
    assert!(!vault_actions.contains("pa$$word"), "{vault_actions}");
    assert!(
        !cmd.network_targets().iter().any(|t| t.contains("pa$$word")),
        "{:?}",
        cmd.network_targets()
    );

    // Both npm token assignment forms and uv auth cluster filter credentials.
    for script in [
        "npm config set //registry.npmjs.org/:_authToken TOKENMARKER",
        "npm config set //registry.npmjs.org/:_authToken=TOKENMARKER",
        "uv auth login registry.example -vt https://example.org/TOKENMARKER",
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        let actions = cmd.describe_actions().join(" ");
        assert!(!actions.contains("TOKENMARKER"), "{script}: {actions}");
        assert!(
            !cmd.affected_paths()
                .iter()
                .any(|p| p.contains("TOKENMARKER")),
            "{script}: {:?}",
            cmd.affected_paths()
        );
        assert!(
            !cmd.network_targets()
                .iter()
                .any(|t| t.contains("TOKENMARKER")),
            "{script}: {:?}",
            cmd.network_targets()
        );
    }

    for (script, target) in [
        ("ansible-lint --fix playbook.yml", "playbook.yml"),
        ("ansible-lint --fix", "unknown.invalid/unresolved-path"),
        (
            "ansible-lint --fix --sarif-file report.sarif",
            "unknown.invalid/unresolved-path",
        ),
        ("ansible-lint --fix -p first.yml second.yml", "first.yml"),
        (
            "ansible-lint --fix -f json",
            "unknown.invalid/unresolved-path",
        ),
        (
            "ansible-lint --fix --skip-list name",
            "unknown.invalid/unresolved-path",
        ),
        (
            "ansible-lint --fix --tags foo",
            "unknown.invalid/unresolved-path",
        ),
        (
            "ansible-lint --fix -t foo",
            "unknown.invalid/unresolved-path",
        ),
        (
            "ansible-lint --fix --warn-list bar",
            "unknown.invalid/unresolved-path",
        ),
        (
            "ansible-lint --fix -w bar",
            "unknown.invalid/unresolved-path",
        ),
        (
            "ansible-lint --fix --enable-list name",
            "unknown.invalid/unresolved-path",
        ),
        (
            "ansible-lint --fix --exclude vendor build",
            "unknown.invalid/unresolved-path",
        ),
        (
            "ansible-lint --generate-ignore playbook.yml",
            ".ansible-lint-ignore",
        ),
        ("bandit -qo report.json src.py", "report.json"),
        ("bandit -i -o report.json src.py", "report.json"),
        ("bandit -xdemo --output=report.json src.py", "report.json"),
        (
            "ansible-lint --sarif-file report.sarif playbook.yml",
            "report.sarif",
        ),
        ("infracost --out-file cost.json", "cost.json"),
    ] {
        let lowered = lower(script, ShellDialect::Sh);
        let cmd = &lowered.intents[0];
        assert!(
            cmd.intents.iter().any(|intent| matches!(
                intent,
                IntentKind::WriteFiles { targets, .. } if targets.contains(&target.to_string())
            )),
            "{script}: {:?}",
            cmd.intents
        );
    }
}

#[test]
fn split_csplit_input_read_intents_and_effects() {
    for name in ["split", "csplit"] {
        let entry = lookup_catalog_entry(name).unwrap();
        assert_eq!(
            entry.intents[0],
            abalone::catalog::CatalogIntent::WriteFiles
        );
        assert!(entry
            .intents
            .contains(&abalone::catalog::CatalogIntent::ReadFiles));
    }

    // The first two rows are the native FreeBSD fixtures that exposed the
    // missing read. Remaining rows vary options without making option values,
    // output prefixes or csplit's patterns into read paths.
    let rows = [
        ("split -l 1 input2 piece", "input2"),
        ("csplit -f piece input2 2", "input2"),
        ("split -l1 input2 piece", "input2"),
        ("split -a 3 -b 16 input2 piece", "input2"),
        ("split -a3 -b16 input2 piece", "input2"),
        ("split -C16 input2 piece", "input2"),
        ("split -n 2 input2 piece", "input2"),
        ("split -p '^break' input2 piece", "input2"),
        ("split -2 input2 piece", "input2"),
        ("split --lines 1 input2 piece", "input2"),
        ("split --lines=1 --suffix-length=3 input2 piece", "input2"),
        ("split --numeric-suffixes=10 input2 piece", "input2"),
        ("split -- -input piece", "-input"),
        ("csplit -fpiece input2 2", "input2"),
        ("csplit input2 -fpiece 2", "input2"),
        ("csplit input2 --prefix=piece 2", "input2"),
        ("csplit -skfpiece input2 '/break/' '{1}'", "input2"),
        ("csplit -n 3 -f piece input2 2", "input2"),
        ("csplit -n3 -b '%03d' -fpiece input2 2", "input2"),
        ("csplit --prefix piece --digits 3 input2 2", "input2"),
        ("csplit --prefix=piece --digits=3 input2 2", "input2"),
        ("csplit --suffix-format='%03d' -fpiece input2 2", "input2"),
        ("csplit -fpiece -- -input 2", "-input"),
        ("env MODE=test split -l1 input2 piece", "input2"),
        ("env MODE=test csplit -fpiece input2 2", "input2"),
        ("busybox split -l 1 input2 piece", "input2"),
        (
            "env MODE=test /bin/busybox split -l1 input2 piece",
            "input2",
        ),
        ("/usr/bin/split -l1 input2 piece", "input2"),
        ("/usr/bin/csplit -fpiece input2 2", "input2"),
        ("env /usr/bin/csplit --prefix=piece input2 2", "input2"),
    ];
    for flavor in [
        abalone::EnvironmentFlavor::Auto,
        abalone::EnvironmentFlavor::Bsd,
    ] {
        let hints = abalone::IntentHints { flavor };
        for (script, input) in rows {
            let syntax = parse_script(script, ShellDialect::Sh).unwrap();
            let lowered = abalone::lower_to_intent_with_hints(&syntax, ShellDialect::Sh, hints);
            let command = &lowered.intents[0];
            assert_eq!(command.primary_intent_name(), "write_files", "{script}");
            let expected = vec![input.to_string()];
            assert_eq!(intent_reads(command), expected, "{flavor}: {script}");
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileRead { paths } if paths == &expected
                )),
                "{flavor}: {script}: {:?}",
                command.effects
            );
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == "piece")
                )),
                "{flavor}: {script}: {:?}",
                command.effects
            );
        }
        for script in ["split", "split -l1 - piece", "csplit -fpiece - 2"] {
            let syntax = parse_script(script, ShellDialect::Sh).unwrap();
            let lowered = abalone::lower_to_intent_with_hints(&syntax, ShellDialect::Sh, hints);
            let command = &lowered.intents[0];
            assert!(intent_reads(command).is_empty(), "{flavor}: {script}");
            assert!(command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::FileRead { paths } if paths.is_empty())));
        }
    }
}

#[test]
fn split_csplit_dynamic_operands_remain_unknown() {
    for flavor in [
        abalone::EnvironmentFlavor::Auto,
        abalone::EnvironmentFlavor::Bsd,
    ] {
        let hints = abalone::IntentHints { flavor };
        for script in [
            "split -l1 \"$INPUT\" piece",
            "csplit -fpiece \"$INPUT\" 2",
            "env MODE=test split -l 1 \"$INPUT\" piece",
            "env /bin/busybox split -l1 \"$INPUT\" piece",
            "split -l1 input2 \"$PREFIX\"",
            "csplit -f \"$PREFIX\" input2 2",
            "csplit -f\"$PREFIX\" input2 2",
            "csplit --prefix=\"$PREFIX\" input2 2",
            "csplit input2 -f\"$PREFIX\" 2",
            "csplit input2 --prefix=\"$PREFIX\" 2",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).unwrap();
            let lowered = abalone::lower_to_intent_with_hints(&syntax, ShellDialect::Sh, hints);
            let command = &lowered.intents[0];
            assert_eq!(command.primary_intent_name(), "write_files", "{script}");
            assert!(
                command
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::FileRead { .. })),
                "{flavor}: {script}: {:?}",
                command.effects
            );
            assert!(
                command
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::Unknown { .. })),
                "{flavor}: {script}: {:?}",
                command.effects
            );
        }
        for script in [
            "split --future-mode value input2 piece",
            "csplit --future-mode value input2 2",
            "split -l",
            "csplit --prefix",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).unwrap();
            let lowered = abalone::lower_to_intent_with_hints(&syntax, ShellDialect::Sh, hints);
            let command = &lowered.intents[0];
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileRead { paths }
                        if paths.iter().any(|path| path == "unknown.invalid/unresolved-path")
                )),
                "{flavor}: {script}: {:?}",
                command.effects
            );
            assert!(command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::Unknown { .. })));
        }
    }
}

#[test]
fn split_csplit_file_read_policies_reach_check_and_evaluate() {
    let permit_read = Abalone::from_cedar_policy(
        r#"
        permit(principal, action == Abalone::Action::"execute", resource)
        when { context.effects.contains("file_read") };
    "#,
    )
    .unwrap();
    let forbid_read = Abalone::from_cedar_policy(
        r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.effects.contains("file_read") };
    "#,
    )
    .unwrap();
    let rows = [
        "split -l 1 input2 piece",
        "csplit -f piece input2 2",
        "split -l1 input2 piece",
        "csplit -fpiece input2 2",
        "csplit --prefix=piece input2 2",
        "env MODE=test split -l1 input2 piece",
        "env MODE=test /usr/bin/csplit -fpiece input2 2",
        "env /bin/busybox split -l1 input2 piece",
        "/usr/bin/split -l1 input2 piece",
        "split -l1 \"$INPUT\" piece",
        "csplit -f\"$PREFIX\" input2 2",
        "csplit input2 -f\"$PREFIX\" 2",
    ];
    for flavor in [
        abalone::EnvironmentFlavor::Auto,
        abalone::EnvironmentFlavor::Bsd,
    ] {
        let hints = abalone::IntentHints { flavor };
        for script in rows {
            for (engine, allowed) in [(&permit_read, true), (&forbid_read, false)] {
                let checked = engine
                    .check_with_hints(script, ShellDialect::Sh, hints)
                    .unwrap();
                assert_eq!(checked.allowed, allowed, "{flavor}: {script}");
                assert!(checked.intent_ir.intents[0]
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::FileRead { .. })));
                let evaluated = engine
                    .evaluate_with_hints(script, ShellDialect::Sh, hints)
                    .unwrap();
                assert_eq!(evaluated.allowed, allowed, "{flavor}: {script}");
                assert_eq!(evaluated.commands[0].allowed, allowed, "{flavor}: {script}");
                assert!(evaluated.commands[0]
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::ReadFiles { .. })));
                assert!(evaluated.commands[0]
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::FileRead { .. })));
            }
        }
        // Non-reading commands distinguish both policies from blanket allow/deny.
        for (engine, allowed) in [(&permit_read, false), (&forbid_read, true)] {
            assert_eq!(
                engine
                    .check_with_hints("mkdir piece", ShellDialect::Sh, hints)
                    .unwrap()
                    .allowed,
                allowed
            );
            assert_eq!(
                engine
                    .evaluate_with_hints("mkdir piece", ShellDialect::Sh, hints)
                    .unwrap()
                    .allowed,
                allowed
            );
        }
    }
}
