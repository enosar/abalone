use abalone::{lower_to_intent, parse_script, Abalone, CommandIntent, IntentKind, ShellDialect};

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Bash)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    let mut intents = lower_to_intent(&syntax, ShellDialect::Bash).intents;
    assert_eq!(intents.len(), 1, "{script}: {intents:?}");
    intents.remove(0)
}

fn check(policy: &str, script: &str) -> bool {
    Abalone::from_cedar_policy(policy)
        .expect("policy should compile")
        .check(script, ShellDialect::Bash)
        .expect("check should run")
        .allowed
}

#[test]
fn issue15_dynamic_bash_forms_parse_and_mark_unknown() {
    for script in [
        "cat <<EOF\n$(date)\nEOF\n",
        "echo $(( $(date +%s) + 240 ))\n",
        "echo \"${l%%$x}\"\n",
        "echo \"${l: -5}\"\n",
        "time (ls | wc -l)\n",
    ] {
        assert!(
            parse_script(script, ShellDialect::Bash).is_ok(),
            "parse failed: {script:?}"
        );
    }
    for script in [
        "cat <<EOF\n$(date)\nEOF\n",
        "echo $(( $(date +%s) + 240 ))\n",
        "echo \"${l%%$x}\"\n",
    ] {
        let syntax = parse_script(script, ShellDialect::Bash).unwrap();
        let lowered = lower_to_intent(&syntax, ShellDialect::Bash);
        assert!(
            lowered.intents.iter().any(CommandIntent::has_unknown),
            "dynamic form must stay policy-visible as unknown: {script:?}"
        );
    }
}

#[test]
fn issue16_literal_dot_systemctl_reads_and_print_only_tools_are_known() {
    for script in [
        "find . -name x",
        "du -sh .",
        "systemctl status foo",
        "systemctl is-active foo",
        "jq -r .a a.json",
        "journalctl -u foo -n 5",
        "git branch -a",
        "git --version",
    ] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
    }
    for script in ["sed -n 1,5p a.txt", "python3 -m json.tool a.json"] {
        let command = lower(script);
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert!(
            !command
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            command.intents
        );
    }
    let restart = lower("systemctl restart foo");
    assert!(
        restart
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::ProcessControl { .. })),
        "{:?}",
        restart.intents
    );
    // `sed -n` with a script that can execute or write remains arbitrary.
    let risky_sed = lower("sed 'e id' a.txt");
    assert!(risky_sed
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })));
}

#[test]
fn issue18_delete_device_push_and_truncate_facts_reach_policy() {
    let strict = include_str!("../examples/policies/01-deny-dangerous-and-unknown.cedar");
    for script in [
        "rsync -a --delete /tmp/empty/ /srv/data/",
        "dd if=/dev/zero of=/dev/sda",
        "cat /tmp/x > /dev/sda",
        "tee /dev/sda < /tmp/x",
        "git push --force",
        "git push origin +main",
        "git push origin :feature",
    ] {
        assert!(!check(strict, script), "{script} must be denied");
    }
    assert!(check(strict, "dd if=/dev/zero of=/dev/null"));
    let rsync = lower("rsync -a --delete /tmp/empty/ /srv/data/");
    assert!(rsync.intents.iter().any(|kind| matches!(
        kind,
        IntentKind::DeleteFiles {
            recursive: true,
            ..
        }
    )));

    let truncate = lower("truncate -s 0 /srv/data/file");
    assert!(truncate
        .effects
        .iter()
        .any(|effect| matches!(effect, abalone::Effect::FileWrite { append: false, .. })));
    let append = lower("echo x >> /srv/data/file");
    assert!(append
        .effects
        .iter()
        .any(|effect| matches!(effect, abalone::Effect::FileWrite { append: true, .. })));
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_truncate };
    "#;
    assert!(!check(policy, "truncate -s 0 /srv/data/file"));
    assert!(check(policy, "echo x >> /srv/data/file"));
}

#[test]
fn issue19_paths_normalize_and_ancestor_and_filename_sets_reach_cedar() {
    for script in [
        "rm -rf /srv/./data",
        "rm -rf /srv//data",
        "rm -rf /srv/x/../data",
    ] {
        let command = lower(script);
        assert!(
            command.affected_paths().contains(&"/srv/data".to_string()),
            "{script}: {:?}",
            command.affected_paths()
        );
    }
    let traversal = lower("rm -rf /srv/x/../data");
    assert!(traversal.has_unknown(), "traversal must stay conservative");

    let ancestor_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.affected_path_ancestors.contains("/srv/data") };
    "#;
    assert!(!check(ancestor_policy, "rm -rf /srv/data/a/b"));
    assert!(check(ancestor_policy, "rm -rf /tmp/other"));

    let file_name_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.file_names.contains(".env") };
    "#;
    assert!(!check(file_name_policy, "cat /home/user/app/.env"));
    assert!(check(file_name_policy, "cat /home/user/app/README.md"));
}

#[test]
fn issue20_common_wrappers_lower_and_expose_inner_commands() {
    for script in [
        "sudo rm -rf /srv/data",
        "timeout 20 rm -rf /srv/data",
        "nohup rm -rf /srv/data",
        "nice -n 10 rm -rf /srv/data",
        "setsid rm -rf /srv/data",
        "time rm -rf /srv/data",
        "command rm -rf /srv/data",
        "watch -n 5 rm -rf /srv/data",
        "flock /tmp/l rm -rf /srv/data",
        "systemd-run --user rm -rf /srv/data",
        "xargs rm -rf /srv/data",
        "docker exec box rm -rf /srv/data",
        "ssh host 'sudo rm -rf /srv/data'",
    ] {
        let command = lower(script);
        assert!(
            command.intents.iter().any(|kind| matches!(
                kind,
                IntentKind::DeleteFiles { targets, recursive: true, .. }
                    if targets.iter().any(|target| target == "/srv/data")
            )),
            "{script}: {:?}",
            command.intents
        );
    }
    let sudo = lower("sudo rm -rf /srv/data");
    assert!(sudo
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::PrivilegeEscalation)));

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.intents.contains("delete_files") };
    "#;
    assert!(!check(policy, "sudo rm -rf /srv/data"));
    assert!(check(policy, "sudo ls /srv/data"));
    assert!(!check(policy, "timeout 20 rm -rf /srv/data"));
}

#[test]
fn review_round_counterexamples_stay_closed_and_precise() {
    let strict = include_str!("../examples/policies/01-deny-dangerous-and-unknown.cedar");
    for script in [
        "dd if=image of=/./dev/sda",
        "python3 -m json.tool input.json /dev/sda",
        "journalctl --vacuum-time=1s",
        "git -c core.pager=helper branch -a",
        "out=of=/dev/sda; dd if=image \"$out\"",
    ] {
        assert!(!check(strict, script), "{script} must be denied");
    }
    assert!(check(strict, "git ls-files -d"));
    let setsid = lower("setsid -f rm ls");
    assert!(
        setsid.intents.iter().any(|kind| matches!(
            kind,
            IntentKind::DeleteFiles { targets, .. } if targets == &vec!["ls".to_string()]
        )),
        "{:?}",
        setsid.intents
    );
    let flock = lower("flock -- ls rm /srv/data");
    assert!(
        flock.intents.iter().any(|kind| matches!(
            kind,
            IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/srv/data".to_string())
        )),
        "{:?}",
        flock.intents
    );
    assert!(lower("git -c core.pager=helper branch -a")
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })));
    let branch_create = lower("git branch feature");
    assert!(
        branch_create
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::WriteFiles { .. })),
        "{:?}",
        branch_create.intents
    );
    let file_names_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.file_names.contains(".env") };
    "#;
    assert!(!check(file_names_policy, "cat unknown.invalid/.env"));
    let truncate_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_truncate };
    "#;
    assert!(check(truncate_policy, "touch existing.txt"));
    assert!(check(truncate_policy, "mkdir directory"));
    assert!(!check(truncate_policy, "truncate -s 0 existing.txt"));
}
