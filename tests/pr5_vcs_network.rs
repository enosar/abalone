use abalone::catalog::lookup_catalog_entry;
use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, NetworkOperation,
    ShellDialect,
};

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    lower_to_intent(&syntax, ShellDialect::Sh)
        .intents
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no command lowered for {script:?}"))
}

fn has_file_read(command: &CommandIntent) -> bool {
    command
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::FileRead { .. }))
}

#[test]
fn remote_vcs_catalog_entries_declare_network_operations() {
    for name in [
        "cvs", "fossil", "git", "git-lfs", "hg", "hub", "jj", "svn", "tea",
    ] {
        let entry = lookup_catalog_entry(name).unwrap_or_else(|| panic!("missing {name}"));
        let operations = entry.network_operations();
        assert!(
            operations.contains(&NetworkOperation::Send),
            "{name} missing network send: {operations:?}"
        );
        assert!(
            operations.contains(&NetworkOperation::Receive),
            "{name} missing network receive: {operations:?}"
        );
    }
}

#[test]
fn remote_vcs_operations_emit_network_intents_effects_and_targets() {
    for (script, url, domain, port) in [
        (
            "hg clone https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "hg clone ssh://example.org/repo",
            "ssh://example.org/repo",
            "example.org",
            22,
        ),
        (
            "svn checkout https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "svn checkout https://example.org:8443/repo",
            "https://example.org:8443/repo",
            "example.org",
            8443,
        ),
        (
            "fossil clone https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "git-lfs clone https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "hub clone https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "tea clone https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "jj git clone https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "jj --color never git fetch https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "jj --color=never git fetch https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
        (
            "jj --config-toml ui.color=never git fetch https://example.org/repo",
            "https://example.org/repo",
            "example.org",
            443,
        ),
    ] {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_network_send(), "{script}");
        assert!(command.has_network_receive(), "{script}");
        assert!(
            command.network_targets().contains(&url.to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            command.network_domains().contains(&domain.to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.affected_ports().contains(&port),
            "{script}: {:?}",
            command.affected_ports()
        );

        let send = command
            .intents
            .iter()
            .find_map(|kind| match kind {
                IntentKind::NetworkSend {
                    targets,
                    domains,
                    ports,
                    ..
                } => Some((targets, domains, ports)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing network_send intent for {script}"));
        assert_eq!(send.0, &[url.to_string()], "{script}");
        assert_eq!(send.1, &[domain.to_string()], "{script}");
        assert_eq!(send.2, &[port], "{script}");
    }

    let cvs = lower("cvs -d :pserver:alice@example.org:/repo checkout module");
    assert!(cvs.has_network_effect(), "{:?}", cvs.effects);
    assert!(cvs.has_network_send());
    assert!(cvs.has_network_receive());
}

#[test]
fn local_vcs_commands_have_no_network_effects() {
    for script in [
        "hg status",
        "hg commit -m local",
        "svn status",
        "git-lfs status",
        "fossil status",
        "hub status",
        "tea --version",
        "jj status",
        "jj log",
        "jj --ignore-working-copy status",
        "jj --color never status",
        "jj --color=never log",
        "jj --color never git init",
        "jj --color never git clone file:///srv/repo",
        "jj --config user.name=test status",
        "jj --config-toml ui.color=never log",
        "jj --repository /srv/repo git init",
        "jj git init",
        "jj git clone file:///srv/repo",
    ] {
        let command = lower(script);
        assert!(
            !command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command.network_operations().is_empty(),
            "{script}: {:?}",
            command.network_operations()
        );
        assert!(
            !command.intents.iter().any(|kind| matches!(
                kind,
                IntentKind::NetworkSend { .. }
                    | IntentKind::NetworkReceive { .. }
                    | IntentKind::DnsResolve { .. }
                    | IntentKind::NetworkListen { .. }
            )),
            "{script}: {:?}",
            command.intents
        );
    }

    let svn_updates = lower("svn status -u");
    assert!(
        svn_updates.has_network_effect(),
        "{:?}",
        svn_updates.effects
    );

    let git_lfs_fetch = lower("git lfs fetch");
    assert!(
        git_lfs_fetch.has_network_effect(),
        "{:?}",
        git_lfs_fetch.effects
    );

    for script in [
        "jj git fetch",
        "jj -R /srv/repo git push",
        "jj --color never git fetch",
        "jj --color=never git push",
        "jj --color never -R /srv/repo git pull",
        "jj -R /srv/repo --color never git sync",
        "jj --repository /srv/repo git fetch",
        "jj --repository=/srv/repo git fetch",
        "jj --config user.name=test git fetch",
        "jj --config-toml ui.color=never git pull",
        "jj --config-file /srv/jj.toml git sync",
        "jj --at-operation abc123 git push",
    ] {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_network_send(), "{script}");
        assert!(command.has_network_receive(), "{script}");
    }
}

#[test]
fn svn_credentials_are_filtered_before_file_and_network_classification() {
    for script in [
        "svn checkout --password TOKENMARKER https://example.org/repo",
        "svn checkout --password=TOKENMARKER https://example.org/repo",
        "svn checkout --username USERMARKER --password TOKENMARKER https://example.org/repo",
        "svn checkout --username=USERMARKER --password=TOKENMARKER https://example.org/repo",
        "svn --password TOKENMARKER checkout https://example.org/repo",
        "svn checkout --config-option servers:global:http-proxy-password=TOKENMARKER https://example.org/repo",
        "svn checkout --config-option=servers:global:http-proxy-password=TOKENMARKER https://example.org/repo",
    ] {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_network_send(), "{script}");
        assert!(command.has_network_receive(), "{script}");
        assert_eq!(
            command.network_targets(),
            vec!["https://example.org/repo".to_string()],
            "{script}"
        );
        let paths = command.affected_paths();
        assert!(
            paths.contains(&"https://example.org/repo".to_string()),
            "{script}: {paths:?}"
        );
        let actions = command.describe_actions().join(" ");
        assert!(actions.contains("example.org"), "{script}: {actions}");
        let intents = format!("{:?}", command.intents);
        let effects = format!("{:?}", command.effects);
        for marker in ["TOKENMARKER", "USERMARKER"] {
            assert!(
                paths.iter().all(|path| !path.contains(marker)),
                "{script}: {paths:?}"
            );
            assert!(
                command
                    .network_targets()
                    .iter()
                    .all(|target| !target.contains(marker)),
                "{script}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .all(|domain| !domain.contains(marker)),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(!actions.contains(marker), "{script}: {actions}");
            assert!(!intents.contains(marker), "{script}: {intents}");
            assert!(!effects.contains(marker), "{script}: {effects}");
        }
    }

    let port_target = lower("svn checkout --password=TOKENMARKER https://example.org:8443/repo");
    assert_eq!(
        port_target.network_targets(),
        vec!["https://example.org:8443/repo".to_string()]
    );
    assert!(port_target.affected_ports().contains(&8443));
    assert!(port_target
        .affected_paths()
        .contains(&"https://example.org:8443/repo".to_string()));

    let local = lower("svn status --password TOKENMARKER");
    assert!(!local.has_network_effect(), "{:?}", local.effects);
    assert!(
        local
            .affected_paths()
            .iter()
            .all(|path| !path.contains("TOKENMARKER")),
        "{:?}",
        local.affected_paths()
    );
    assert!(
        !local.describe_actions().join(" ").contains("TOKENMARKER"),
        "{:?}",
        local.describe_actions()
    );
}

#[test]
fn svn_credentials_after_option_values_are_filtered() {
    for script in [
        "svn commit -m '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit --message '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit -F '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit --file '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit -r '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit --revision '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit -c '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit --change '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit -l '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit --limit '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit -t '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit --transaction '--password' --password TOKENMARKER https://example.org/repo",
        "svn commit -m '--password' --password=TOKENMARKER https://example.org/repo",
        "svn commit -m--password --password TOKENMARKER https://example.org/repo",
        "svn commit --message=--password --password TOKENMARKER https://example.org/repo",
        "svn commit -m -- --password TOKENMARKER https://example.org/repo",
        "svn commit -F --password --password TOKENMARKER https://example.org/repo",
        "svn commit -m -m --password TOKENMARKER https://example.org/repo",
        "svn commit -m '--username' --username USERMARKER --password TOKENMARKER https://example.org/repo",
        "svn --message '--password' --password TOKENMARKER commit https://example.org/repo",
    ] {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_network_send(), "{script}");
        assert!(command.has_network_receive(), "{script}");
        assert_eq!(
            command.network_targets(),
            vec!["https://example.org/repo".to_string()],
            "{script}"
        );
        let paths = command.affected_paths();
        assert!(
            paths.contains(&"https://example.org/repo".to_string()),
            "{script}: {paths:?}"
        );
        let actions = command.describe_actions().join(" ");
        let intents = format!("{:?}", command.intents);
        let effects = format!("{:?}", command.effects);
        for marker in ["TOKENMARKER", "USERMARKER"] {
            assert!(
                paths.iter().all(|path| !path.contains(marker)),
                "{script}: {paths:?}"
            );
            assert!(
                command
                    .network_targets()
                    .iter()
                    .all(|target| !target.contains(marker)),
                "{script}: {:?}",
                command.network_targets()
            );
            assert!(
                !actions.contains(marker),
                "{script}: {actions}"
            );
            assert!(!intents.contains(marker), "{script}: {intents}");
            assert!(!effects.contains(marker), "{script}: {effects}");
        }
    }

    for script in [
        "svn status -m '--password' --password TOKENMARKER",
        "svn status --transaction '--password' --password TOKENMARKER",
    ] {
        let command = lower(script);
        assert!(
            !command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        let paths = command.affected_paths();
        let actions = command.describe_actions().join(" ");
        let intents = format!("{:?}", command.intents);
        let effects = format!("{:?}", command.effects);
        assert!(
            paths.iter().all(|path| !path.contains("TOKENMARKER")),
            "{script}: {paths:?}"
        );
        assert!(!actions.contains("TOKENMARKER"), "{script}: {actions}");
        assert!(!intents.contains("TOKENMARKER"), "{script}: {intents}");
        assert!(!effects.contains("TOKENMARKER"), "{script}: {effects}");
    }
}

#[test]
fn svn_remote_diff_preserves_old_and_new_targets_while_filtering_credentials() {
    let trunk = "https://example.org/trunk";
    let release = "https://example.org/branches/release";
    for script in [
        format!("svn diff --old {trunk} --new {release}"),
        format!("svn diff --old={trunk} --new={release}"),
        format!("svn diff --old {trunk} --new {release} --password TOKENMARKER"),
        format!(
            "svn diff --old={trunk} --new={release} --username USERMARKER --password=TOKENMARKER"
        ),
        format!(
            "svn diff --old {trunk} --new {release} --config-option servers:global:http-proxy-password=TOKENMARKER"
        ),
    ] {
        let command = lower(&script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_network_send(), "{script}");
        assert!(command.has_network_receive(), "{script}");
        let targets = command.network_targets();
        assert_eq!(
            targets,
            vec![trunk.to_string(), release.to_string()],
            "{script}"
        );
        assert_eq!(
            command.network_domains(),
            vec!["example.org".to_string()],
            "{script}"
        );
        assert_eq!(command.affected_ports(), vec![443], "{script}");

        let send = command
            .intents
            .iter()
            .find_map(|kind| match kind {
                IntentKind::NetworkSend {
                    targets,
                    domains,
                    ip_addresses,
                    ports,
                } => Some((
                    targets.clone(),
                    domains.clone(),
                    ip_addresses.clone(),
                    ports.clone(),
                )),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing network_send intent for {script}"));
        assert_eq!(send.0, vec![trunk.to_string(), release.to_string()]);
        assert_eq!(send.1, vec!["example.org".to_string()]);
        assert!(send.2.is_empty(), "{script}: {:?}", send.2);
        assert_eq!(send.3, vec![443]);

        let paths = command.affected_paths();
        for url in [trunk, release] {
            assert!(
                paths.contains(&url.to_string()),
                "{script}: {paths:?}"
            );
        }
        let actions = command.describe_actions().join(" ");
        let intents = format!("{:?}", command.intents);
        let effects = format!("{:?}", command.effects);
        for marker in ["TOKENMARKER", "USERMARKER"] {
            assert!(
                paths.iter().all(|path| !path.contains(marker)),
                "{script}: {paths:?}"
            );
            assert!(
                command
                    .network_targets()
                    .iter()
                    .all(|target| !target.contains(marker)),
                "{script}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .all(|domain| !domain.contains(marker)),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(!actions.contains(marker), "{script}: {actions}");
            assert!(!intents.contains(marker), "{script}: {intents}");
            assert!(!effects.contains(marker), "{script}: {effects}");
        }
    }

    let local = lower("svn diff --old trunk --new branches/release");
    assert!(!local.has_network_effect(), "{:?}", local.effects);
}

#[test]
fn git_push_dynamic_repo_option_is_unknown_without_invented_destinations() {
    let deny_unknown = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource)
        when { context.has_unknown || context.effects.contains("unknown") };
    "#;
    let engine = Abalone::from_cedar_policy(deny_unknown).expect("valid policy");

    for script in [
        r#"git push --repo="$REMOTE""#,
        "git push --repo=$REMOTE",
        r#"git push --repo "$REMOTE""#,
    ] {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_network_send(), "{script}");
        assert!(command.has_network_receive(), "{script}");
        assert!(command.has_unknown(), "{script}: {:?}", command.effects);
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::Unknown { reason } if reason.contains("unresolved network")
            )),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command.network_targets().contains(&"$REMOTE".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            command.network_domains().is_empty(),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.network_ip_addresses().is_empty(),
            "{script}: {:?}",
            command.network_ip_addresses()
        );
        assert!(
            command.affected_ports().is_empty(),
            "{script}: {:?}",
            command.affected_ports()
        );
        assert!(
            !engine.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script} should be rejected by has_unknown policy"
        );
    }

    let url = "https://example.org/repo.git";
    for script in [
        format!("git push --repo={url}"),
        format!("git push --repo {url}"),
    ] {
        let command = lower(&script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_network_send(), "{script}");
        assert!(command.has_network_receive(), "{script}");
        assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
        assert_eq!(command.network_targets(), vec![url.to_string()], "{script}");
        assert_eq!(
            command.network_domains(),
            vec!["example.org".to_string()],
            "{script}"
        );
        assert!(command.affected_ports().contains(&443), "{script}");
        assert!(
            engine.check(&script, ShellDialect::Sh).unwrap().allowed,
            "{script} should be allowed without an unknown result"
        );
    }
}

#[test]
fn network_denying_policy_covers_remote_vcs_but_allows_local_status() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_network
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).expect("valid policy");
    for script in [
        "hg clone https://example.org/repo",
        "svn checkout https://example.org/repo",
        "jj git clone https://example.org/repo",
    ] {
        assert!(
            !engine.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script} should be denied when network is forbidden"
        );
    }
    for script in ["hg status", "svn status", "jj status"] {
        assert!(
            engine.check(script, ShellDialect::Sh).unwrap().allowed,
            "{script} should remain allowed"
        );
    }
}

#[test]
fn scp_numeric_remote_path_is_not_a_transport_port() {
    for (script, remote) in [
        (
            "scp user@files.example:2026/report.txt local.txt",
            "user@files.example:2026/report.txt",
        ),
        (
            "scp files.example:2026/report.txt local.txt",
            "files.example:2026/report.txt",
        ),
        (
            "scp user@files.example:2026 local.txt",
            "user@files.example:2026",
        ),
    ] {
        let command = lower(script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.network_targets().contains(&remote.to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&22), "{script}: {ports:?}");
        assert!(!ports.contains(&2026), "{script}: {ports:?}");
    }

    let explicit = lower("scp -P 2222 user@files.example:2026/report.txt local.txt");
    assert!(
        explicit
            .network_domains()
            .contains(&"files.example".to_string()),
        "{:?}",
        explicit.network_domains()
    );
    let ports = explicit.affected_ports();
    assert!(ports.contains(&2222), "{ports:?}");
    assert!(!ports.contains(&22), "{ports:?}");
    assert!(!ports.contains(&2026), "{ports:?}");

    for (script, expected_port) in [
        (
            "scp scp://files.example:2222/2026/report.txt local.txt",
            2222,
        ),
        ("scp scp://files.example/2026/report.txt local.txt", 22),
    ] {
        let command = lower(script);
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        let ports = command.affected_ports();
        assert!(ports.contains(&expected_port), "{script}: {ports:?}");
        assert!(!ports.contains(&2026), "{script}: {ports:?}");
    }
}

#[test]
fn install_directory_mode_writes_every_operand_without_reading_sources() {
    for script in [
        "install -d first second",
        "install --directory first second",
        "install -dm first second",
        "install -d -- first second",
    ] {
        let command = lower(script);
        assert_eq!(command.primary_intent_name(), "write_files", "{script}");
        let write_intents: Vec<Vec<String>> = command
            .intents
            .iter()
            .filter_map(|kind| match kind {
                IntentKind::WriteFiles { targets, .. } => Some(targets.clone()),
                _ => None,
            })
            .collect();
        let written: Vec<String> = write_intents.iter().flatten().cloned().collect();
        assert!(
            written.contains(&"first".to_string()),
            "{script}: {written:?}"
        );
        assert!(
            written.contains(&"second".to_string()),
            "{script}: {written:?}"
        );
        let affected = command.affected_paths();
        assert!(
            affected.contains(&"first".to_string()),
            "{script}: {affected:?}"
        );
        assert!(
            affected.contains(&"second".to_string()),
            "{script}: {affected:?}"
        );
        assert!(!has_file_read(&command), "{script}: {:?}", command.effects);
        assert!(
            !command
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::ReadFiles { .. })),
            "{script}: {:?}",
            command.intents
        );
    }

    let single = lower("install -d only");
    assert_eq!(single.primary_intent_name(), "write_files");
    assert_eq!(single.affected_paths(), vec!["only".to_string()]);
    assert!(!has_file_read(&single));

    let transfer = lower("install src.bin /usr/local/bin/dst");
    assert_eq!(transfer.primary_intent_name(), "write_files");
    assert!(has_file_read(&transfer));
    let paths = transfer.affected_paths();
    assert!(paths.contains(&"src.bin".to_string()), "{paths:?}");
    assert!(
        paths.contains(&"/usr/local/bin/dst".to_string()),
        "{paths:?}"
    );

    let multi = lower("install src1 src2 destdir");
    assert_eq!(multi.primary_intent_name(), "write_files");
    assert!(has_file_read(&multi));
    let paths = multi.affected_paths();
    assert!(paths.contains(&"src1".to_string()), "{paths:?}");
    assert!(paths.contains(&"src2".to_string()), "{paths:?}");
    assert!(paths.contains(&"destdir".to_string()), "{paths:?}");
}
