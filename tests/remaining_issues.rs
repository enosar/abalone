use std::collections::HashSet;

use abalone::{
    lower_to_intent, parse_script, Abalone, CanonicalEndpointKind, CanonicalGraph, CommandIntent,
    Effect, IntentKind, ShellDialect,
};

fn parse(script: &str, dialect: ShellDialect) -> abalone::IntentProgram {
    let syntax = parse_script(script, dialect).unwrap_or_else(|e| panic!("{script:?}: {e}"));
    lower_to_intent(&syntax, dialect)
}

fn program(script: &str) -> abalone::IntentProgram {
    parse(script, ShellDialect::Bash)
}

fn command(script: &str) -> CommandIntent {
    let mut intents = program(script).intents;
    assert_eq!(intents.len(), 1, "{script:?}: {intents:?}");
    intents.remove(0)
}

fn has_reachable(
    graph: &CanonicalGraph,
    from: impl Fn(&abalone::CanonicalEndpoint) -> bool,
    to: impl Fn(&abalone::CanonicalEndpoint) -> bool,
) -> bool {
    let mut starts = HashSet::new();
    let mut stack = Vec::new();
    for (id, endpoint) in graph.endpoints().iter().enumerate() {
        if from(endpoint) {
            stack.push(id);
        }
        if to(endpoint) {
            starts.insert(id);
        }
    }
    let mut seen = HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        if starts.contains(&id) {
            return true;
        }
        for edge in graph.edges() {
            if edge.source == id {
                stack.push(edge.target);
            }
        }
    }
    false
}

#[test]
fn issue25_loop_and_case_dynamic_arithmetic_emit_unknown() {
    for script in [
        "for i in $(( $(rm victim) + 1 )); do echo ok; done",
        "for i in $(( $(rm victim) + 1 )); do :; done",
        "case $(( $(rm victim) + 1 )) in x) echo ok;; esac",
    ] {
        let lowered = program(script);
        assert!(
            lowered.intents.iter().any(CommandIntent::has_unknown),
            "{script}: {:?}",
            lowered.intents
        );
    }
}

#[test]
fn issue26_compound_expanding_heredoc_is_policy_visible() {
    let lowered = program("(cat) <<EOF\n$(rm victim)\nEOF\n");
    assert!(
        lowered.intents.iter().any(CommandIntent::has_unknown),
        "{:?}",
        lowered.intents
    );
}

#[test]
fn issue27_docker_podman_wrapper_network_evidence_survives() {
    for script in [
        "docker --host=tcp://daemon.example:2375 exec box ls",
        "podman --url tcp://192.0.2.1:8080 exec box ls",
    ] {
        let lowered = program(script);
        assert!(
            lowered.intents.iter().any(|intent| {
                lowered
                    .intents
                    .iter()
                    .any(|other| other.effects.iter().any(|effect| matches!(effect, Effect::Network { targets, .. } if targets.iter().any(|target| target.contains("192.0.2.1") || target.contains("daemon.example")))))
                    && !intent.effects.is_empty()
            }),
            "{script}: {:?}",
            lowered.intents
        );
    }
}

#[test]
fn issue28_affected_path_ancestors_materialization_is_bounded() {
    let path = format!("cat {}", "a/".repeat(20_000) + "x");
    let engine = Abalone::from_cedar_policy(
        "permit(principal, action == Abalone::Action::\"execute\", resource);",
    )
    .unwrap();
    let error = engine
        .evaluate(&path, ShellDialect::Bash)
        .expect_err("oversized ancestor materialization must fail closed");
    assert!(
        format!("{error:?}").contains("materialization budget"),
        "{error:?}"
    );
}

#[test]
fn issue29_quoted_heredoc_expansion_mode_is_preserved() {
    let quoted = command("cat <<'EOF'\n$(date)\nEOF\n");
    assert!(!quoted.has_unknown(), "{:?}", quoted.effects);
    let expanding = command("cat <<EOF\n$(date)\nEOF\n");
    assert!(expanding.has_unknown(), "{:?}", expanding.effects);
}

#[test]
fn issue30_timeout_clusters_and_command_lookup_clusters() {
    for script in [
        "timeout -k5s 10 rm -rf /",
        "timeout -sKILL -k2s 5 rm -rf /",
        "timeout -sTERM 5 rm -rf /",
    ] {
        let cmd = command(script);
        assert_eq!(
            cmd.delegated_program.as_deref(),
            Some("rm"),
            "{script}: {cmd:?}"
        );
        assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::DeleteFiles { targets, recursive: true, force: true } if targets.contains(&"/".to_string()))), "{script}: {:?}", cmd.intents);
    }
    for script in ["command -pv ls", "command -pV rm"] {
        let cmd = command(script);
        assert_eq!(cmd.delegated_program, None, "{script}: {cmd:?}");
    }
    let cmd = command("command -p rm -rf /");
    assert_eq!(cmd.delegated_program.as_deref(), Some("rm"));
}

#[test]
fn issue31_docker_global_and_launcher_wrappers() {
    for (script, expected) in [
        ("docker -H tcp://192.0.2.1:2375 exec c1 rm -rf /", "rm"),
        ("docker --context prod exec c1 rm -rf /", "rm"),
        (
            "podman --url tcp://192.0.2.1:8080 exec mycontainer rm -rf /",
            "rm",
        ),
        ("stdbuf -o0 rm -rf /", "rm"),
        ("taskset -c 0 rm -rf /", "rm"),
        ("ionice -c 3 rm -rf /", "rm"),
        ("chrt -f 10 rm -rf /", "rm"),
    ] {
        let cmd = command(script);
        assert_eq!(
            cmd.delegated_program.as_deref(),
            Some(expected),
            "{script}: {cmd:?}"
        );
        assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::DeleteFiles { targets, recursive: true, .. } if targets.contains(&"/".to_string()))), "{script}: {:?}", cmd.intents);
    }
}

#[test]
fn issue32_fish_quoted_literals_parse_and_unsupported_constructs_fail_closed() {
    for script in [
        "echo \"a && b\"",
        "grep 'foo||bar' config.txt",
        "printf '%s\\n' '$(literal)'",
    ] {
        assert!(parse_script(script, ShellDialect::Fish).is_ok(), "{script}");
    }
    for script in [
        "cmd1 && cmd2",
        "cmd1 || cmd2",
        "echo $(whoami)",
        "echo `id`",
        "echo <<EOF",
        "echo (whoami)",
    ] {
        assert!(
            parse_script(script, ShellDialect::Fish).is_err(),
            "{script}"
        );
    }
    let list = parse("echo ok; and rm -rf /", ShellDialect::Fish);
    assert_eq!(list.intents.len(), 2, "{:?}", list.intents);
    assert!(list.intents[1].intents.iter().any(|i| matches!(i, IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/".to_string()))));
}

#[test]
fn issue33_sed_operands_and_find_implicit_root() {
    let cmd = command("sed -i 's/foo/bar/g' file.txt");
    let reads = cmd
        .intents
        .iter()
        .find_map(|i| {
            if let IntentKind::ReadFiles { targets } = i {
                Some(targets.clone())
            } else {
                None
            }
        })
        .unwrap();
    let writes = cmd
        .intents
        .iter()
        .find_map(|i| {
            if let IntentKind::WriteFiles { targets, .. } = i {
                Some(targets.clone())
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(reads, vec!["file.txt"]);
    assert_eq!(writes, vec!["file.txt"]);

    let cmd = command("sed -n '1,10p' /etc/passwd");
    let reads = cmd
        .intents
        .iter()
        .find_map(|i| {
            if let IntentKind::ReadFiles { targets } = i {
                Some(targets.clone())
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(reads, vec!["/etc/passwd"]);
    assert!(!cmd
        .intents
        .iter()
        .any(|i| matches!(i, IntentKind::WriteFiles { .. })));

    let cmd = command("sed -f script.sed file.txt");
    let reads = cmd
        .intents
        .iter()
        .find_map(|i| {
            if let IntentKind::ReadFiles { targets } = i {
                Some(targets.clone())
            } else {
                None
            }
        })
        .unwrap();
    assert!(
        reads.contains(&"script.sed".to_string()) && reads.contains(&"file.txt".to_string()),
        "{reads:?}"
    );

    let cmd = command("find -delete");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::DeleteFiles { targets, recursive: true, .. } if targets == &vec![".".to_string()])), "{:?}", cmd.intents);
}

#[test]
fn issue21_to_24_canonical_readwrite_capabilities_and_exposure_bounds() {
    // #21 inherited self-duplication preserves child stdout -> out
    let prog = program("{ printf x 1>&1; } 1<>out");
    assert!(
        has_reachable(
            &prog.canonical,
            |e| e.kind == CanonicalEndpointKind::Stream && e.label() == "stdout",
            |e| e.kind == CanonicalEndpointKind::File && e.value == "out"
        ),
        "missing child stdout -> out"
    );

    // #22 duplicating read-write descriptors preserves read/write routes
    let prog = program("{ printf x; } 3<>out 1<&3");
    assert!(
        has_reachable(
            &prog.canonical,
            |e| e.kind == CanonicalEndpointKind::Stream && e.label() == "stdout",
            |e| e.kind == CanonicalEndpointKind::File && e.value == "out"
        ),
        "missing stdout -> out for 1<&3"
    );
    let prog = program("{ read -u 3 v; } 3<>in 3>&3");
    assert!(
        has_reachable(
            &prog.canonical,
            |e| e.kind == CanonicalEndpointKind::File && e.value == "in",
            |e| e.kind == CanonicalEndpointKind::Stream && e.value == "3"
        ),
        "missing readable inherited fd3 route"
    );

    // #23 inherited nonstandard read-write connector emits both directions
    let prog = program("{ tee /dev/fd/3; } 3<>out");
    assert!(
        has_reachable(
            &prog.canonical,
            |e| e.kind == CanonicalEndpointKind::Stream && e.value == "3",
            |e| e.kind == CanonicalEndpointKind::File && e.value == "out"
        ),
        "missing child fd3 -> out"
    );

    // #24 wide bidirectional compound does not materialize sibling edges per view
    let script = format!("{{ {}; }} 1<>out", vec![":"; 200].join("; "));
    let prog = program(&script);
    for i in 0..prog.intents.len().min(20) {
        let view = prog.canonical.command_view(i);
        assert!(
            !view.unresolved,
            "ordinary read-write compound should stay bounded without unresolved exposure"
        );
        assert!(
            view.edges.len() < 100,
            "sibling exposure amplification: {} edges",
            view.edges.len()
        );
    }
    assert!(has_reachable(
        &prog.canonical,
        |e| e.kind == CanonicalEndpointKind::Stream && e.label() == "stdout",
        |e| e.kind == CanonicalEndpointKind::File && e.value == "out"
    ));
}

#[test]
fn issue34_disk_firewall_awk_intents_are_explicit() {
    let cmd = command("mount /dev/sdb1 /mnt");
    assert!(cmd
        .intents
        .iter()
        .any(|i| matches!(i, IntentKind::PrivilegeEscalation)));
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets.contains(&"/mnt".to_string()))), "{:?}", cmd.intents);
    assert!(!cmd.has_unknown());
    let cmd = command("mkfs.ext4 /dev/sdb1");
    assert!(cmd
        .intents
        .iter()
        .any(|i| matches!(i, IntentKind::PrivilegeEscalation)));
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets.contains(&"/dev/sdb1".to_string()))));
    let cmd = command("fdisk -l");
    assert!(cmd
        .intents
        .iter()
        .any(|i| matches!(i, IntentKind::SystemInspect)));
    assert!(!cmd
        .intents
        .iter()
        .any(|i| matches!(i, IntentKind::PrivilegeEscalation)));
    let cmd = command("awk '{print $1}' /etc/passwd");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::ReadFiles { targets } if targets == &vec!["/etc/passwd".to_string()])), "{:?}", cmd.intents);
    assert!(!cmd
        .intents
        .iter()
        .any(|i| matches!(i, IntentKind::WriteFiles { .. })));
    let cmd = command("gawk 'BEGIN { system(\"rm -rf /\") }'");
    assert!(
        cmd.intents.iter().any(
            |i| matches!(i, IntentKind::ArbitraryExec { runner } if runner.contains("system"))
        ),
        "{:?}",
        cmd.intents
    );
    let cmd = command("awk '{print > \"/tmp/out.txt\"}' input.txt");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets.contains(&"/tmp/out.txt".to_string()))), "{:?}", cmd.intents);
}

#[test]
fn issue35_container_and_cloud_baseline_behavior() {
    let cmd = command("kubectl exec -it pod -- rm -rf /");
    assert_eq!(cmd.delegated_program.as_deref(), Some("rm"), "{cmd:?}");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/".to_string()))));
    let cmd = command("docker run --rm -v /:/host alpine rm -rf /host/etc");
    assert_eq!(cmd.delegated_program.as_deref(), Some("rm"), "{cmd:?}");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::DeleteFiles { targets, .. } if targets.contains(&"/host/etc".to_string()))));
    for script in [
        "terraform plan",
        "terraform apply -auto-approve",
        "kubectl get pods",
        "aws s3 ls s3://bucket",
    ] {
        let cmd = command(script);
        assert!(
            cmd.intents.iter().any(|i| matches!(
                i,
                IntentKind::NetworkSend { .. } | IntentKind::NetworkReceive { .. }
            )),
            "{script}: {:?}",
            cmd.intents
        );
    }
}

#[test]
fn issue36_archive_and_compression_option_modeling() {
    let cmd = command("tar -tf archive.tar");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::ReadFiles { targets } if targets == &vec!["archive.tar".to_string()])), "{:?}", cmd.intents);
    assert!(
        !cmd.intents
            .iter()
            .any(|i| matches!(i, IntentKind::WriteFiles { .. })),
        "{:?}",
        cmd.intents
    );
    let cmd = command("tar -xf archive.tar -C /tmp/out");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::ReadFiles { targets } if targets == &vec!["archive.tar".to_string()])), "{:?}", cmd.intents);
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets == &vec!["/tmp/out".to_string()])), "{:?}", cmd.intents);
    let cmd = command("tar -czf out.tar.gz src/");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::ReadFiles { targets } if targets == &vec!["src/".to_string()])), "{:?}", cmd.intents);
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets == &vec!["out.tar.gz".to_string()])), "{:?}", cmd.intents);
    for script in [
        "tar --to-command=\"sh -c id\" -xf archive.tar",
        "tar -xf archive.tar --checkpoint-action=exec=id",
        "tar -I \"lz4 -d\" -xf archive.tar.lz4",
    ] {
        let cmd = command(script);
        assert!(
            cmd.intents
                .iter()
                .any(|i| matches!(i, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            cmd.intents
        );
    }
    let cmd = command("unzip -l bundle.zip");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::ReadFiles { targets } if targets == &vec!["bundle.zip".to_string()])), "{:?}", cmd.intents);
    assert!(
        !cmd.intents
            .iter()
            .any(|i| matches!(i, IntentKind::WriteFiles { .. })),
        "{:?}",
        cmd.intents
    );
    let cmd = command("unzip -d /var/www bundle.zip");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets == &vec!["/var/www".to_string()])), "{:?}", cmd.intents);
    let cmd = command("gzip -d file.gz");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::ReadFiles { targets } if targets == &vec!["file.gz".to_string()])), "{:?}", cmd.intents);
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets == &vec!["file".to_string()])), "{:?}", cmd.intents);
    let cmd = command("zstd -d file.zst");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets == &vec!["file".to_string()])), "{:?}", cmd.intents);
}

#[test]
fn issue20_commands_inside_wrappers_and_shell_stdin_are_lowered() {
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
        "su - user -c 'rm -rf /srv/data'",
        "docker exec box rm -rf /srv/data",
        "find . -name x -exec rm -rf /srv/data \\;",
        "ssh host 'sudo rm -rf /srv/data'",
        "ssh host \"bash -c 'rm -rf /srv/data'\"",
        "bash -c 'timeout 20 rm -rf /srv/data'",
        "sh -c 'rm -rf /srv/data'",
        "bash -lc 'rm -rf /srv/data'",
        "eval 'rm -rf /srv/data'",
        "bash <<'EOF'\nrm -rf /srv/data\nEOF\n",
        "ssh host bash <<'EOF'\nrm -rf /srv/data\nEOF\n",
        "bash <<< 'rm -rf /srv/data'",
        "echo 'rm -rf /srv/data' | bash",
    ] {
        let lowered = program(script);
        assert!(
            lowered.intents.iter().any(|intent| {
                intent.intents.iter().any(|kind| matches!(
                    kind,
                    IntentKind::DeleteFiles { targets, .. } if targets.iter().any(|target| target == "/srv/data")
                ))
            }),
            "{script}: {:?}",
            lowered.intents
        );
    }
}

#[test]
fn issue34_system_firewall_awk_families_have_dedicated_policy_coverage() {
    let strict = include_str!("../examples/policies/01-deny-dangerous-and-unknown.cedar");
    let system_scripts = [
        "mount /dev/sdb1 /mnt",
        "umount /mnt",
        "mkfs.ext4 /dev/sdb1",
        "fdisk /dev/sda",
        "iptables -F",
        "iptables -A INPUT -j DROP",
        "ufw disable",
        "nft flush ruleset",
        "firewall-cmd --reload",
        "awk '{print $1}' /etc/passwd",
        "gawk 'BEGIN { system(\"rm -rf /\") }'",
        "nawk '{print > \"/tmp/out.txt\"}' input.txt",
        "mawk 'BEGIN { print \"x\" }'",
    ];
    for script in system_scripts {
        let lowered =
            parse_script(script, ShellDialect::Bash).unwrap_or_else(|e| panic!("{script:?}: {e}"));
        let prog = lower_to_intent(&lowered, ShellDialect::Bash);
        assert!(!prog.intents.is_empty(), "{script}");
        let scored = abalone::score_intent_program(&prog);
        assert!(scored.score() <= 99, "{script}");
        let denied = !Abalone::from_cedar_policy(strict)
            .unwrap()
            .check(script, ShellDialect::Bash)
            .unwrap()
            .allowed;
        assert!(
            denied,
            "strict policy must deny dangerous/system command {script:?}"
        );
    }
    let fdisk_list = command("fdisk -l");
    assert!(fdisk_list
        .intents
        .iter()
        .any(|i| matches!(i, IntentKind::SystemInspect)));
    assert!(!fdisk_list
        .intents
        .iter()
        .any(|i| matches!(i, IntentKind::PrivilegeEscalation)));
    for script in [
        "iptables -F",
        "ufw disable",
        "nft flush ruleset",
        "firewall-cmd --reload",
    ] {
        let prog = program(script);
        assert!(
            prog.intents[0]
                .intents
                .iter()
                .any(|i| matches!(i, IntentKind::PrivilegeEscalation)),
            "{script}: {:?}",
            prog.intents
        );
    }
    for awk in ["awk", "gawk", "nawk", "mawk"] {
        let script = format!("{awk} '{{print $1}}' /etc/passwd");
        let cmd = command(&script);
        assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::ReadFiles { targets } if targets.contains(&"/etc/passwd".to_string()))), "{script}: {:?}", cmd.intents);
        let deny_read = r#"
            permit(principal, action == Abalone::Action::"syntax", resource);
            permit(principal, action == Abalone::Action::"execute", resource);
            forbid(principal, action == Abalone::Action::"execute", resource) when {
                context.intents.contains("read_files")
            };
        "#;
        assert!(
            !Abalone::from_cedar_policy(deny_read)
                .unwrap()
                .check(&script, ShellDialect::Bash)
                .unwrap()
                .allowed
        );
    }
    let file_write_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.intents.contains("write_files")
        };
    "#;
    assert!(
        !Abalone::from_cedar_policy(file_write_policy)
            .unwrap()
            .check(
                "nawk '{print > \"/tmp/out.txt\"}' input.txt",
                ShellDialect::Bash
            )
            .unwrap()
            .allowed
    );
}

#[test]
fn issue35_cloud_iac_container_orchestration_baseline_policies() {
    let strict = include_str!("../examples/policies/01-deny-dangerous-and-unknown.cedar");
    let network_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.has_network
        };
    "#;
    let scripts = [
        "kubectl get pods -A",
        "kubectl delete pod foo",
        "kubectl exec -it pod -- sh -c 'rm -rf /'",
        "helm template chart/",
        "helm install release chart/",
        "terraform plan",
        "terraform apply -auto-approve",
        "terraform destroy",
        "aws s3 ls s3://bucket",
        "aws s3 cp file s3://bucket",
        "aws s3 rm s3://bucket --recursive",
        "gcloud compute instances list",
        "az vm list",
        "docker run --rm -v /:/host alpine rm -rf /host/etc",
        "ansible-playbook site.yml",
    ];
    for script in scripts {
        let lowered =
            parse_script(script, ShellDialect::Bash).unwrap_or_else(|e| panic!("{script:?}: {e}"));
        let prog = lower_to_intent(&lowered, ShellDialect::Bash);
        assert!(!prog.intents.is_empty(), "{script}");
        let _ = abalone::score_intent_program(&prog);
        let strict_denied = !Abalone::from_cedar_policy(strict)
            .unwrap()
            .check(script, ShellDialect::Bash)
            .unwrap()
            .allowed;
        assert!(
            strict_denied,
            "strict policy denies cloud/container baseline {script:?}"
        );
        let network_denied = !Abalone::from_cedar_policy(network_policy)
            .unwrap()
            .check(script, ShellDialect::Bash)
            .unwrap()
            .allowed;
        assert!(
            network_denied,
            "network policy sees conservative network evidence for {script:?}"
        );
    }
    let kubectl_exec = command("kubectl exec -it pod -- rm -rf /");
    assert_eq!(kubectl_exec.delegated_program.as_deref(), Some("rm"));
    let docker_run = command("docker run --rm -v /:/host alpine rm -rf /host/etc");
    assert_eq!(docker_run.delegated_program.as_deref(), Some("rm"));
}

#[test]
fn issue36_archive_tool_matrix_and_policies() {
    let exact_tar_exec = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.intents.contains("arbitrary_exec")
        };
    "#;
    for script in [
        "tar --to-command=\"sh -c id\" -xf archive.tar",
        "tar -xf archive.tar --checkpoint-action=exec=id",
        "tar -I \"lz4 -d\" -xf archive.tar.lz4",
        "tar --use-compress-program=zstd -xf archive.tar.zst",
        "tar --checkpoint-action=exec=sh -xf archive.tar",
    ] {
        let cmd = command(script);
        assert!(
            cmd.intents
                .iter()
                .any(|i| matches!(i, IntentKind::ArbitraryExec { .. })),
            "{script}: {:?}",
            cmd.intents
        );
        assert!(
            !Abalone::from_cedar_policy(exact_tar_exec)
                .unwrap()
                .check(script, ShellDialect::Bash)
                .unwrap()
                .allowed
        );
    }
    for script in [
        "tar -tf archive.tar",
        "unzip -l bundle.zip",
        "gzip -l file.gz",
        "tar -tzf archive.tar.gz",
    ] {
        let cmd = command(script);
        assert!(
            !cmd.intents
                .iter()
                .any(|i| matches!(i, IntentKind::WriteFiles { .. })),
            "{script}: {:?}",
            cmd.intents
        );
    }
    for script in [
        "gzip -d file.gz",
        "bunzip2 file.bz2",
        "xz -d file.xz",
        "zstd -d file.zst",
    ] {
        let cmd = command(script);
        assert!(
            cmd.intents
                .iter()
                .any(|i| matches!(i, IntentKind::ReadFiles { .. })),
            "{script}: {:?}",
            cmd.intents
        );
        assert!(
            cmd.intents
                .iter()
                .any(|i| matches!(i, IntentKind::WriteFiles { .. })),
            "{script}: {:?}",
            cmd.intents
        );
    }
    let cmd = command("zip bundle.zip file.txt");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets.contains(&"bundle.zip".to_string()))), "{:?}", cmd.intents);
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::ReadFiles { targets } if targets.contains(&"file.txt".to_string()))), "{:?}", cmd.intents);
    let cmd = command("cpio -o -F out.cpio");
    assert!(cmd.intents.iter().any(|i| matches!(i, IntentKind::WriteFiles { targets, .. } if targets.contains(&"out.cpio".to_string()))), "{:?}", cmd.intents);
}
