use abalone::catalog::{lookup_catalog_entry, CatalogIntent};
use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, NetworkOperation,
    ShellDialect,
};

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    let mut intents = lower_to_intent(&syntax, ShellDialect::Sh).intents;
    assert_eq!(intents.len(), 1, "{script}: {intents:?}");
    intents.remove(0)
}

fn has_process_exec(command: &CommandIntent) -> bool {
    command
        .intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. }))
        && command
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::ProcessExec { .. }))
}

fn has_git_exec(command: &CommandIntent) -> bool {
    command.intents.iter().any(
        |intent| matches!(intent, IntentKind::ArbitraryExec { runner } if runner.contains("git")),
    ) && command
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::ProcessExec { runner } if runner.contains("git")))
}

fn read_targets(command: &CommandIntent) -> Vec<String> {
    command
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ReadFiles { targets } => Some(targets.iter().cloned()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn has_network_intents(command: &CommandIntent) -> bool {
    command.intents.iter().any(|intent| {
        matches!(
            intent,
            IntentKind::NetworkSend { .. } | IntentKind::NetworkReceive { .. }
        )
    })
}

#[test]
fn supervisor_child_help_and_flags_do_not_cancel_execution_or_port() {
    for script in [
        "tcpsvd 0.0.0.0 8080 /bin/echo --help",
        "udpsvd 0.0.0.0 8080 /bin/echo --help",
        "tcpsvd 0.0.0.0 8080 /bin/echo -h",
        "tcpsvd 0.0.0.0 8080 /bin/prog --flag -v",
        "tcpsvd 0.0.0.0 8080 /bin/prog --port 9999",
        "tcpsvd 0.0.0.0 8080 /bin/prog -c 5",
        "tcpsvd -vE 0.0.0.0 8080 /bin/prog --help",
        "tcpsvd -h -vE 0.0.0.0 8080 /bin/prog --flag",
        "tcpsvd -c 5 0.0.0.0 8080 /bin/prog --help",
        "tcpsvd -C 10:busy -b 10 -u nobody -l host -i /srv -t 5 -T 10 0.0.0.0 8080 /bin/prog --flag",
        "tcpsvd -- 0.0.0.0 8080 /bin/echo --help",
        "busybox tcpsvd 0.0.0.0 8080 /bin/echo --help",
        "busybox udpsvd -vE 0.0.0.0 8080 /bin/prog --help",
        "env tcpsvd 0.0.0.0 8080 /bin/echo --help",
        "env busybox udpsvd -vE 0.0.0.0 8080 /bin/prog --help",
        "/usr/bin/tcpsvd 0.0.0.0 8080 /bin/echo --help",
    ] {
        let command = lower(script);
        assert!(
            has_process_exec(&command),
            "{script}: supervisor program execution was lost: {:?}",
            command.intents
        );
        assert_eq!(
            command.primary_intent_name(),
            "arbitrary_exec",
            "{script}: {:?}",
            command.intents
        );
        assert!(
            command.has_network_listen(),
            "{script}: listener evidence was lost: {:?}",
            command.effects
        );
        assert!(
            command.affected_ports().contains(&8080),
            "{script}: port 8080 was lost: {:?}",
            command.affected_ports()
        );
        assert!(
            command.affected_ports().iter().all(|port| *port != 5 && *port != 9999),
            "{script}: child flag value became a port: {:?}",
            command.affected_ports()
        );
    }
}

#[test]
fn supervisor_help_and_missing_program_forms_keep_network_evidence_without_exec() {
    for script in [
        "tcpsvd",
        "udpsvd",
        "tcpsvd 0.0.0.0 8080",
        "udpsvd -vE 0.0.0.0 8080",
        "tcpsvd -h",
        "tcpsvd -c 5 0.0.0.0 8080",
        "tcpsvd --help",
        "udpsvd --help",
        "tcpsvd --help 0.0.0.0 8080 /bin/prog",
        "udpsvd -vE --help 0.0.0.0 8080 /bin/prog",
        "busybox tcpsvd --help",
        "env tcpsvd --help",
        "env busybox udpsvd --help",
    ] {
        let command = lower(script);
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: non-execution supervisor form reported arbitrary_exec: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: non-execution supervisor form reported process_exec: {:?}",
            command.effects
        );
        assert!(
            command.has_network_listen(),
            "{script}: listener evidence was lost: {:?}",
            command.effects
        );
    }
}

#[test]
fn git_grep_detects_pager_after_numeric_context_clusters() {
    for script in [
        "git grep -1Oless needle",
        "git grep -2Oless needle",
        "git grep -12Oless needle",
        "git grep -n1Oless needle README.md",
        "git grep -1nOless needle README.md",
        "git grep -1Oless -e needle README.md",
        "git grep -C 2 -1Oless needle README.md",
        "git grep -A3 -2Oless needle README.md",
        "git grep -1Ocat needle",
        "git grep -1O needle",
    ] {
        let command = lower(script);
        assert!(
            has_git_exec(&command),
            "{script}: pager execution was not detected: {:?}",
            command.intents
        );
        let targets = read_targets(&command);
        assert!(
            targets.iter().any(|target| target == "needle"),
            "{script}: grep pattern read intent was lost: {targets:?}"
        );
        if script.contains("README.md") {
            assert!(
                targets.iter().any(|target| target == "README.md"),
                "{script}: grep path read intent was lost: {targets:?}"
            );
        }
    }

    for script in [
        "git grep -1 needle README.md",
        "git grep -2 -e needle README.md",
        "git grep -A3 -e needle README.md",
        "git grep -A 3 -e needle README.md",
        "git grep -C 2 -1 needle README.md",
        "git grep -m 2 needle README.md",
    ] {
        let command = lower(script);
        assert!(
            !has_git_exec(&command),
            "{script}: ordinary numeric context requested execution: {:?}",
            command.intents
        );
        let targets = read_targets(&command);
        assert!(
            targets.iter().any(|target| target == "needle"),
            "{script}: grep pattern read intent was lost: {targets:?}"
        );
        assert!(
            targets.iter().any(|target| target == "README.md"),
            "{script}: grep path read intent was lost: {targets:?}"
        );
        assert!(
            targets.iter().all(|target| target != "2" && target != "3"),
            "{script}: context number leaked into read targets: {targets:?}"
        );
    }
}

#[test]
fn network_launchers_emit_execution_alongside_network_and_inspection_evidence() {
    for name in ["proxychains", "torsocks"] {
        let entry = lookup_catalog_entry(name).unwrap_or_else(|| panic!("missing {name} catalog"));
        assert!(
            entry.intents.contains(&CatalogIntent::ArbitraryExec),
            "{name}: catalog entry should declare execution capability"
        );
        assert!(
            entry.network_capable(),
            "{name}: catalog entry should declare network capability"
        );
        assert!(
            entry.intents.contains(&CatalogIntent::SystemInspect),
            "{name}: catalog entry should keep inspection intent"
        );
    }

    for script in [
        "proxychains /bin/sh",
        "proxychains -q /bin/sh",
        "proxychains -f /etc/proxychains.conf /bin/sh",
        "proxychains -f/etc/proxychains.conf curl https://example.com",
        "proxychains --config /etc/proxychains.conf /bin/sh",
        "proxychains -- /bin/sh",
        "torsocks /bin/sh",
        "torsocks -d /bin/sh",
        "torsocks -u alice -p pass -a 127.0.0.1 -P 9050 /bin/sh",
        "torsocks --user=alice --pass=pass --address=127.0.0.1 --port=9050 /bin/sh",
        "torsocks --isolate /bin/sh",
        "torsocks --shell",
        "env proxychains /bin/sh",
        "env torsocks /bin/sh",
        "busybox env proxychains /bin/sh",
        "env busybox env torsocks /bin/sh",
    ] {
        let command = lower(script);
        assert!(
            has_process_exec(&command),
            "{script}: proxy launcher execution was lost: {:?}",
            command.intents
        );
        assert!(
            has_network_intents(&command),
            "{script}: network intent was lost: {:?}",
            command.intents
        );
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::SystemInspect)),
            "{script}: inspection intent was lost: {:?}",
            command.intents
        );
        assert!(
            command.has_network_effect(),
            "{script}: network effect was lost: {:?}",
            command.effects
        );
    }
}

#[test]
fn network_launcher_no_command_help_and_library_forms_do_not_report_execution() {
    for script in [
        "proxychains",
        "proxychains -q",
        "proxychains -f /etc/proxychains.conf",
        "proxychains --help",
        "proxychains -h",
        "proxychains --version",
        "torsocks",
        "torsocks --help",
        "torsocks -h",
        "torsocks --version",
        "torsocks on",
        "torsocks off",
        "torsocks show",
        "torsocks sh",
        "torsocks -q",
        "torsocks -d show",
        "torsocks -u alice -p pass",
        "torsocks --user=alice",
        "env proxychains",
        "env torsocks --help",
        "busybox env torsocks on",
    ] {
        let command = lower(script);
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: non-execution proxy form reported arbitrary_exec: {:?}",
            command.intents
        );
        assert!(
            !command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
            "{script}: non-execution proxy form reported process_exec: {:?}",
            command.effects
        );
        assert!(
            has_network_intents(&command),
            "{script}: proxy network evidence was lost: {:?}",
            command.intents
        );
    }
}

#[test]
fn network_launcher_execution_is_denied_by_arbitrary_exec_policy_and_keeps_network_facts() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();

    let execution_scripts = [
        "proxychains /bin/sh",
        "proxychains -f /etc/proxychains.conf /bin/sh",
        "proxychains -f /etc/proxychains.conf curl https://example.com:8443/report",
        "torsocks /bin/sh",
        "torsocks -P 9050 curl https://example.org",
        "env proxychains /bin/sh",
        "env torsocks /bin/sh",
        "busybox env env torsocks /bin/sh",
    ];
    for script in execution_scripts {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            !result.allowed,
            "{script}: arbitrary_exec policy must deny proxy command execution"
        );
        let command = &result.intent_ir.intents[0];
        assert!(
            has_process_exec(command),
            "{script}: missing execution evidence: {:?}",
            command.intents
        );
        assert!(
            has_network_intents(command),
            "{script}: network evidence was lost: {:?}",
            command.intents
        );
    }

    let proxied =
        lower("proxychains -f /etc/proxychains.conf curl https://example.com:8443/report");
    assert!(
        proxied
            .network_domains()
            .iter()
            .any(|domain| domain == "example.com"),
        "proxied destination domain was lost: {:?}",
        proxied.network_domains()
    );
    assert!(
        proxied.affected_ports().contains(&8443),
        "proxied destination port was lost: {:?}",
        proxied.affected_ports()
    );

    let proxied_ip = lower("torsocks -P 9050 curl http://files.example:8080/report");
    assert!(
        proxied_ip
            .network_domains()
            .iter()
            .any(|domain| domain == "files.example"),
        "torified destination domain was lost: {:?}",
        proxied_ip.network_domains()
    );
    assert!(
        proxied_ip.affected_ports().contains(&8080),
        "torified destination port was lost: {:?}",
        proxied_ip.affected_ports()
    );

    let torsocks_shell = lower("torsocks --shell");
    assert!(
        has_process_exec(&torsocks_shell),
        "torsocks --shell spawns a shell: {:?}",
        torsocks_shell.intents
    );
    assert!(
        has_network_intents(&torsocks_shell),
        "torsocks --shell lost network evidence: {:?}",
        torsocks_shell.intents
    );

    for script in [
        "proxychains",
        "proxychains --help",
        "proxychains -f /etc/proxychains.conf",
        "torsocks",
        "torsocks --help",
        "torsocks on",
        "torsocks show",
        "env proxychains --help",
    ] {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            result.allowed,
            "{script}: non-execution proxy form should satisfy execution policy"
        );
        let command = &result.intent_ir.intents[0];
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "{script}: non-execution proxy form reported arbitrary_exec: {:?}",
            command.intents
        );
    }
}

#[test]
fn git_grep_bare_pager_option_preserves_following_paths() {
    for script in [
        "git grep -e needle -O src/lib.rs",
        "git grep -e needle --open-files-in-pager src/lib.rs",
        "git grep -e needle -Oless src/lib.rs",
        "git grep -e needle --open-files-in-pager=less src/lib.rs",
        "git grep -e needle -1Oless src/lib.rs",
        "git grep -e needle -O -- src/lib.rs",
        "git grep -e needle --open-files-in-pager -- src/lib.rs",
        "git grep -O src/lib.rs",
        "git grep --open-files-in-pager src/lib.rs",
    ] {
        let command = lower(script);
        assert!(
            has_git_exec(&command),
            "{script}: pager execution was not detected: {:?}",
            command.intents
        );
        let targets = read_targets(&command);
        assert!(
            targets.iter().any(|target| target == "src/lib.rs"),
            "{script}: git grep path read intent was lost: {targets:?}"
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path == "src/lib.rs"),
            "{script}: git grep path was lost: {:?}",
            command.affected_paths()
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| path != "less" && path != "-O"),
            "{script}: pager option leaked into affected paths: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn git_grep_attached_pattern_files_are_read_and_excluded_from_positionals() {
    let cases = [
        (
            "git grep -f patterns.txt -- README.md",
            vec!["patterns.txt"],
            vec!["README.md"],
        ),
        (
            "git grep -fpatterns.txt -- README.md",
            vec!["patterns.txt"],
            vec!["README.md"],
        ),
        (
            "git grep -nfpatterns.txt -- README.md",
            vec!["patterns.txt"],
            vec!["README.md"],
        ),
        (
            "git grep -nf patterns.txt -- README.md",
            vec!["patterns.txt"],
            vec!["README.md"],
        ),
        (
            "git grep --file=patterns.txt -- README.md",
            vec!["patterns.txt"],
            vec!["README.md"],
        ),
        (
            "git grep --file patterns.txt -- README.md",
            vec!["patterns.txt"],
            vec!["README.md"],
        ),
        (
            "git grep -f one.txt -f two.txt -- README.md",
            vec!["one.txt", "two.txt"],
            vec!["README.md"],
        ),
        (
            "git grep -fone.txt --file=two.txt -- README.md",
            vec!["one.txt", "two.txt"],
            vec!["README.md"],
        ),
        (
            "git grep -n -fone.txt -f two.txt -- README.md src/lib.rs",
            vec!["one.txt", "two.txt"],
            vec!["README.md", "src/lib.rs"],
        ),
    ];

    for (script, pattern_files, paths) in cases {
        let command = lower(script);
        let targets = read_targets(&command);
        for file in pattern_files {
            assert!(
                targets.iter().any(|target| target == file),
                "{script}: pattern file {file:?} was not a read target: {targets:?}"
            );
            assert!(
                !command.positional_args.iter().any(|arg| arg == file),
                "{script}: pattern file {file:?} leaked into positional args: {:?}",
                command.positional_args
            );
            assert!(
                command.affected_paths().iter().any(|path| path == file),
                "{script}: pattern file {file:?} was not an affected path: {:?}",
                command.affected_paths()
            );
        }
        for path in paths {
            assert!(
                targets.iter().any(|target| target == path),
                "{script}: grep path {path:?} was not a read target: {targets:?}"
            );
            assert!(
                command.positional_args.iter().any(|arg| arg == path),
                "{script}: grep path {path:?} was lost from positional args: {:?}",
                command.positional_args
            );
        }
    }
}

#[test]
fn git_grep_pattern_file_and_pager_scanning_do_not_drop_each_other() {
    let command = lower("git grep -1Oless -fpatterns.txt -e needle -- README.md src/lib.rs");
    assert!(has_git_exec(&command));
    let targets = read_targets(&command);
    for expected in ["patterns.txt", "needle", "README.md", "src/lib.rs"] {
        assert!(
            targets.iter().any(|target| target == expected),
            "missing {expected:?} in {targets:?}"
        );
    }
    assert!(
        !command
            .positional_args
            .iter()
            .any(|arg| arg == "patterns.txt"),
        "pattern file leaked into positional args: {:?}",
        command.positional_args
    );
    assert!(
        command.affected_paths().iter().all(|path| path != "less"),
        "attached pager value leaked into affected paths: {:?}",
        command.affected_paths()
    );
}

#[test]
fn network_launcher_catalog_declares_network_operations() {
    for name in ["proxychains", "torsocks"] {
        let entry = lookup_catalog_entry(name).unwrap();
        assert!(
            entry.network_operations().contains(&NetworkOperation::Send),
            "{name}: missing send operation"
        );
        assert!(
            entry
                .network_operations()
                .contains(&NetworkOperation::Receive),
            "{name}: missing receive operation"
        );
    }
}
