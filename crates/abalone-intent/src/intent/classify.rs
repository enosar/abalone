use super::*;

pub(super) fn network_intent_payload(
    operation: NetworkOperation,
    analysis: &NetworkAnalysis,
) -> IntentKind {
    match operation {
        NetworkOperation::Send => IntentKind::NetworkSend {
            targets: analysis.targets.clone(),
            domains: analysis.domains.clone(),
            ip_addresses: analysis.ip_addresses.clone(),
            ports: analysis.ports.clone(),
        },
        NetworkOperation::Receive => IntentKind::NetworkReceive {
            targets: analysis.targets.clone(),
            domains: analysis.domains.clone(),
            ip_addresses: analysis.ip_addresses.clone(),
            ports: analysis.ports.clone(),
        },
        NetworkOperation::Resolve => IntentKind::DnsResolve {
            domains: analysis.domains.clone(),
            ip_addresses: analysis.ip_addresses.clone(),
            ports: analysis.ports.clone(),
        },
        NetworkOperation::Listen => IntentKind::NetworkListen {
            ports: analysis.bind_ports.clone(),
        },
    }
}

pub(super) fn network_intents_for_catalog(
    catalog_intents: &[CatalogIntent],
    analysis: &NetworkAnalysis,
) -> Vec<IntentKind> {
    let mut intents = Vec::new();
    for catalog_intent in catalog_intents {
        if let Some(operation) = catalog_intent.network_operation() {
            if analysis.operations.contains(&operation) {
                let intent = network_intent_payload(operation, analysis);
                push_unique(&mut intents, intent);
            }
        }
    }
    if analysis.listen
        && !intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::NetworkListen { .. }))
    {
        push_unique(
            &mut intents,
            network_intent_payload(NetworkOperation::Listen, analysis),
        );
    }
    intents
}

pub(super) fn classify_intents(
    name: &str,
    flags: &[String],
    positional: &[String],
    raw_args: &[String],
    redirects: &[RedirectIntent],
    entry: Option<&CatalogEntry>,
) -> Vec<IntentKind> {
    let catalog_intents = entry.map(|e| e.intents).unwrap_or(&[]);
    let default_port = entry.and_then(|e| e.default_port);

    // `env` without a delegated command (or with `-S` split-string) is handled here;
    // delegated wrapper commands are resolved iteratively before classification.
    if name == "env" {
        let parsed = parse_env_raw(raw_args);
        if parsed.has_split {
            return apply_redirect_intents(
                vec![IntentKind::ArbitraryExec {
                    runner: "env -S".to_string(),
                }],
                redirects,
            );
        }
        if parsed.ambiguous {
            return apply_redirect_intents(
                vec![IntentKind::ArbitraryExec {
                    runner: "env".to_string(),
                }],
                redirects,
            );
        }
        if parsed.command.is_none() && !parsed.keys.is_empty() {
            return apply_redirect_intents(
                vec![IntentKind::SystemInspect, IntentKind::VariableAssignment],
                redirects,
            );
        }
    }

    // Command-specific dynamic intent overrides.
    if name == "find" {
        let mut intents = Vec::new();
        let has_predicate = |predicates: &[&str]| {
            raw_args
                .iter()
                .any(|arg| predicates.contains(&arg.as_str()))
        };
        if has_predicate(&["-exec", "-execdir", "-ok", "-okdir"]) {
            intents.push(IntentKind::ArbitraryExec {
                runner: "find -exec".to_string(),
            });
        }
        if has_predicate(&["-delete"]) {
            intents.push(IntentKind::DeleteFiles {
                targets: positional.to_vec(),
                recursive: true,
                force: false,
            });
        }
        let mut write_targets = Vec::new();
        for (index, arg) in raw_args.iter().enumerate() {
            if matches!(arg.as_str(), "-fprint" | "-fprint0" | "-fprintf" | "-fls") {
                if let Some(target) = raw_args.get(index + 1) {
                    push_unique(&mut write_targets, target.clone());
                }
            }
        }
        if !write_targets.is_empty() {
            intents.push(IntentKind::WriteFiles {
                targets: write_targets,
                append: false,
            });
        }
        if intents.is_empty() {
            intents.push(IntentKind::ReadFiles {
                targets: positional.to_vec(),
            });
        } else {
            push_unique(
                &mut intents,
                IntentKind::ReadFiles {
                    targets: positional.to_vec(),
                },
            );
        }
        return apply_redirect_intents(intents, redirects);
    }

    if matches!(name, "rm" | "unlink" | "rmdir" | "shred") {
        return apply_redirect_intents(
            vec![IntentKind::DeleteFiles {
                targets: positional.to_vec(),
                recursive: recursive_flag(flags),
                force: force_flag(flags),
            }],
            redirects,
        );
    }

    if matches!(
        name,
        "chmod" | "chown" | "chgrp" | "chflags" | "chcon" | "setfacl" | "chattr"
    ) {
        return apply_redirect_intents(
            vec![IntentKind::ModifyFiles {
                targets: positional.to_vec(),
                recursive: recursive_flag(flags),
            }],
            redirects,
        );
    }

    if name == "sed" {
        let (in_place, sandboxed) = sed_option_flags(raw_args);
        let mut intents = Vec::new();
        if in_place {
            intents.push(IntentKind::WriteFiles {
                targets: positional.to_vec(),
                append: false,
            });
        }
        if !sandboxed {
            intents.push(IntentKind::ArbitraryExec {
                runner: "sed".to_string(),
            });
            if !in_place {
                intents.push(IntentKind::WriteFiles {
                    targets: positional.to_vec(),
                    append: false,
                });
            }
        }
        push_unique(
            &mut intents,
            IntentKind::ReadFiles {
                targets: positional.to_vec(),
            },
        );
        return apply_redirect_intents(intents, redirects);
    }

    if matches!(name, "kill" | "pkill" | "killall") {
        return apply_redirect_intents(
            vec![IntentKind::ProcessControl {
                targets: positional.to_vec(),
                signal: flags.first().cloned(),
            }],
            redirects,
        );
    }

    if name == "git" {
        let (subcommand, sub_positional) = git_command_args(raw_args, positional);
        let mut intents = Vec::new();
        match subcommand.as_str() {
            "status" | "log" | "diff" | "show" | "blame" | "grep" | "rev-parse" | "ls-files"
            | "describe" => {
                let output_targets = git_output_targets(&sub_positional);
                let read_targets = git_local_targets(&sub_positional, false);
                if !output_targets.is_empty() {
                    intents.push(IntentKind::WriteFiles {
                        targets: output_targets,
                        append: false,
                    });
                }
                intents.push(IntentKind::ReadFiles {
                    targets: read_targets,
                });
            }
            "rm" => {
                let targets = git_local_targets(&sub_positional, false);
                intents.push(IntentKind::DeleteFiles {
                    targets: targets.clone(),
                    recursive: true,
                    force: force_flag(flags),
                });
                intents.push(IntentKind::ModifyFiles {
                    targets,
                    recursive: false,
                });
            }
            "remote" => {
                let action = sub_positional
                    .iter()
                    .find(|arg| !arg.starts_with('-'))
                    .map(String::as_str)
                    .unwrap_or("");
                let has_network_ops = match action {
                    "update" | "prune" => true,
                    "show" => !sub_positional
                        .iter()
                        .any(|arg| arg == "-n" || arg == "--no-query"),
                    "add" => sub_positional
                        .iter()
                        .any(|arg| arg == "-f" || arg == "--fetch"),
                    _ => false,
                };
                if matches!(action, "" | "get-url") {
                    intents.push(IntentKind::ReadFiles {
                        targets: git_local_targets(&sub_positional, false),
                    });
                } else if matches!(action, "show") {
                    if has_network_ops {
                        let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                        let analysis = analyze_network(
                            name,
                            flags,
                            &sub_positional,
                            raw_args,
                            &ops,
                            default_port,
                        );
                        intents.extend(network_intents_for_catalog(
                            &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                            &analysis,
                        ));
                    }
                    intents.push(IntentKind::ReadFiles {
                        targets: git_local_targets(&sub_positional, false),
                    });
                } else if matches!(action, "update" | "prune") || has_network_ops {
                    let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                    let analysis =
                        analyze_network(name, flags, &sub_positional, raw_args, &ops, default_port);
                    intents.extend(network_intents_for_catalog(
                        &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                        &analysis,
                    ));
                    intents.push(IntentKind::WriteFiles {
                        targets: vec![".git/config".to_string()],
                        append: false,
                    });
                } else {
                    intents.push(IntentKind::WriteFiles {
                        targets: vec![".git/config".to_string()],
                        append: false,
                    });
                }
            }
            "submodule" => {
                let action = sub_positional
                    .iter()
                    .find(|arg| !arg.starts_with('-'))
                    .map(String::as_str)
                    .unwrap_or("");
                if action == "foreach" {
                    intents.push(IntentKind::ArbitraryExec {
                        runner: "git submodule foreach".to_string(),
                    });
                }
                if matches!(action, "add" | "update" | "sync" | "foreach") {
                    let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                    let analysis =
                        analyze_network(name, flags, &sub_positional, raw_args, &ops, default_port);
                    intents.extend(network_intents_for_catalog(
                        &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                        &analysis,
                    ));
                }
                intents.push(IntentKind::WriteFiles {
                    targets: vec![".".to_string()],
                    append: false,
                });
            }
            "clone" | "fetch" | "pull" | "push" | "ls-remote" => {
                let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                let analysis =
                    analyze_network(name, flags, &sub_positional, raw_args, &ops, default_port);
                intents.extend(network_intents_for_catalog(
                    &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                    &analysis,
                ));
                match subcommand.as_str() {
                    "clone" => {
                        intents.push(IntentKind::WriteFiles {
                            targets: git_clone_targets(&sub_positional),
                            append: false,
                        });
                    }
                    "fetch" | "pull" => {
                        intents.push(IntentKind::WriteFiles {
                            targets: vec![".git".to_string()],
                            append: false,
                        });
                    }
                    "ls-remote" => {}
                    _ => {}
                }
            }
            _ => {
                if sub_positional.iter().any(|arg| looks_remote_target(arg)) {
                    let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                    let analysis =
                        analyze_network(name, flags, &sub_positional, raw_args, &ops, default_port);
                    intents.extend(network_intents_for_catalog(
                        &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                        &analysis,
                    ));
                }
                let output_targets = git_output_targets(&sub_positional);
                let mut targets = git_local_targets(&sub_positional, false);
                if targets.is_empty() {
                    targets = output_targets;
                } else {
                    for target in output_targets {
                        push_unique(&mut targets, target);
                    }
                }
                if targets.is_empty() {
                    targets.push(".".to_string());
                }
                intents.push(IntentKind::WriteFiles {
                    targets,
                    append: false,
                });
            }
        }
        let mut result = apply_redirect_intents(intents, redirects);
        if git_execution_override(raw_args) {
            result.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
            result.insert(
                0,
                IntentKind::ArbitraryExec {
                    runner: "git execution override".to_string(),
                },
            );
        }
        return result;
    }

    let filtered_positional = if matches!(name, "gpg" | "gpg2" | "openssl") {
        strip_sensitive_operands(name, raw_args, positional)
    } else {
        positional.to_vec()
    };
    let positional = filtered_positional.as_slice();
    let mut network_operations = Vec::new();
    for catalog_intent in catalog_intents {
        if let Some(operation) = catalog_intent.network_operation() {
            push_unique(&mut network_operations, operation);
        }
    }
    let analysis = analyze_network(
        name,
        flags,
        positional,
        raw_args,
        &network_operations,
        default_port,
    );

    let transfer_like = matches!(
        name,
        "cp" | "mv" | "ln" | "link" | "install" | "scp" | "sftp" | "rsync" | "rclone"
    );
    let (read_targets, write_targets) = if transfer_like && positional.len() >= 2 {
        (
            positional[..positional.len() - 1].to_vec(),
            vec![positional[positional.len() - 1].clone()],
        )
    } else {
        (positional.to_vec(), positional.to_vec())
    };

    let mut intents = Vec::new();
    for catalog_intent in catalog_intents {
        match catalog_intent {
            CatalogIntent::ReadFiles => {
                push_unique(
                    &mut intents,
                    IntentKind::ReadFiles {
                        targets: read_targets.clone(),
                    },
                );
            }
            CatalogIntent::WriteFiles => {
                push_unique(
                    &mut intents,
                    IntentKind::WriteFiles {
                        targets: write_targets.clone(),
                        append: append_flag(name, flags),
                    },
                );
            }
            CatalogIntent::ModifyFiles => {
                push_unique(
                    &mut intents,
                    IntentKind::ModifyFiles {
                        targets: positional.to_vec(),
                        recursive: recursive_flag(flags),
                    },
                );
            }
            CatalogIntent::DeleteFiles => {
                push_unique(
                    &mut intents,
                    IntentKind::DeleteFiles {
                        targets: positional.to_vec(),
                        recursive: recursive_flag(flags),
                        force: force_flag(flags),
                    },
                );
            }
            CatalogIntent::NetworkSend
            | CatalogIntent::NetworkReceive
            | CatalogIntent::DnsResolve
            | CatalogIntent::NetworkListen => {
                if let Some(operation) = catalog_intent.network_operation() {
                    if analysis.operations.contains(&operation) {
                        push_unique(&mut intents, network_intent_payload(operation, &analysis));
                    }
                }
            }
            CatalogIntent::ProcessControl => {
                push_unique(
                    &mut intents,
                    IntentKind::ProcessControl {
                        targets: positional.to_vec(),
                        signal: flags.first().cloned(),
                    },
                );
            }
            CatalogIntent::PrivilegeEscalation => {
                push_unique(&mut intents, IntentKind::PrivilegeEscalation);
            }
            CatalogIntent::ArbitraryExec => {
                push_unique(
                    &mut intents,
                    IntentKind::ArbitraryExec {
                        runner: name.to_string(),
                    },
                );
            }
            CatalogIntent::SystemInspect => {
                push_unique(&mut intents, IntentKind::SystemInspect);
            }
            CatalogIntent::TextOutput => {
                push_unique(&mut intents, IntentKind::TextOutput);
            }
            CatalogIntent::ControlFlowCheck => {
                push_unique(&mut intents, IntentKind::ControlFlowCheck);
            }
            CatalogIntent::VariableAssignment => {
                push_unique(&mut intents, IntentKind::VariableAssignment);
            }
            CatalogIntent::ExternalCommand => {
                push_unique(&mut intents, IntentKind::ExternalCommand);
            }
        }
    }

    if intents.is_empty() {
        intents.push(IntentKind::ExternalCommand);
    }

    let output_targets = download_output_targets(name, raw_args);
    if !output_targets.is_empty() {
        push_unique(
            &mut intents,
            IntentKind::WriteFiles {
                targets: output_targets,
                append: false,
            },
        );
    }
    let rewrite_targets = rewrite_output_targets(name, raw_args, positional);
    if !rewrite_targets.is_empty() {
        push_unique(
            &mut intents,
            IntentKind::WriteFiles {
                targets: rewrite_targets,
                append: false,
            },
        );
    }

    if analysis.listen
        && !intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::NetworkListen { .. }))
    {
        push_unique(
            &mut intents,
            network_intent_payload(NetworkOperation::Listen, &analysis),
        );
    }

    let execution_runner = match name {
        "nc" | "ncat" | "netcat" => nc_exec_runner(name, raw_args),
        "socat" => socat_exec_runner(raw_args),
        "nice" | "nohup" | "setsid" if launcher_command_present(name, raw_args) => {
            Some(format!("{name} delegated command"))
        }
        _ => None,
    };
    let mut intents = apply_redirect_intents(intents, redirects);
    if let Some(runner) = execution_runner {
        intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
        intents.insert(0, IntentKind::ArbitraryExec { runner });
    }
    intents
}

fn sed_option_flags(raw_args: &[String]) -> (bool, bool) {
    let mut in_place = false;
    let mut sandbox = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "--sandbox" {
            sandbox = true;
            i += 1;
            continue;
        }
        if arg == "--in-place" || arg.starts_with("--in-place=") {
            in_place = true;
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-e" | "--expression" | "-f" | "--file" | "-l" | "--line-length"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with("--expression=")
            || arg.starts_with("--file=")
            || arg.starts_with("--line-length=")
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" && !arg.starts_with("--") {
            let mut consumes_next = false;
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    'i' => {
                        in_place = true;
                        if chars.peek().is_some() {
                            break;
                        }
                    }
                    'e' | 'f' | 'l' => {
                        let rest: String = chars.collect();
                        consumes_next = rest.is_empty();
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    (in_place, sandbox)
}

fn nc_exec_runner(name: &str, raw_args: &[String]) -> Option<String> {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for(name);
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "--exec"
            || arg == "--sh-exec"
            || arg == "--lua-exec"
            || (name == "ncat" && (arg == "-e" || arg == "-c"))
            || (name != "ncat" && arg == "-e")
        {
            return Some(format!("{name} executable option"));
        }
        if arg.starts_with("--exec=")
            || arg.starts_with("--sh-exec=")
            || arg.starts_with("--lua-exec=")
        {
            return Some(format!("{name} executable option"));
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                let is_exec = ch == 'e' || (name == "ncat" && ch == 'c');
                if is_exec {
                    return Some(format!("{name} executable option"));
                }
                i += if short_option_takes_arg(name, ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'e' || (name == "ncat" && ch == 'c') {
                    return Some(format!("{name} executable option"));
                }
                if short_option_takes_arg(name, ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    None
}

fn git_execution_override(raw_args: &[String]) -> bool {
    for arg in raw_args {
        if arg == "--" {
            break;
        }
        if arg == "-c"
            || (arg.starts_with("-c") && arg.len() > 2 && !arg.starts_with("--"))
            || arg == "--config-env"
            || arg.starts_with("--config-env=")
            || arg == "--exec-path"
            || arg.starts_with("--exec-path=")
            || arg == "--upload-pack"
            || arg.starts_with("--upload-pack=")
            || arg == "-u"
            || (arg.starts_with("-u") && arg.len() > 2 && !arg.starts_with("--"))
        {
            return true;
        }
    }
    false
}

fn launcher_command_present(name: &str, raw_args: &[String]) -> bool {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            return i + 1 < raw_args.len();
        }
        match name {
            "nice" => {
                if matches!(arg.as_str(), "-n" | "--adjustment") {
                    i += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    i += 1;
                    continue;
                }
                return true;
            }
            "nohup" | "setsid" => {
                if arg.starts_with('-') {
                    i += 1;
                    continue;
                }
                return true;
            }
            _ => return false,
        }
    }
    false
}

fn strip_sensitive_operands(name: &str, raw_args: &[String], positional: &[String]) -> Vec<String> {
    let sensitive: &[&str] = match name {
        "gpg" | "gpg2" => &[
            "--passphrase",
            "--passphrase-file",
            "--passphrase-fd",
            "--passwd",
        ],
        "openssl" => &["-passin", "-passout", "-pass"],
        _ => return positional.to_vec(),
    };
    let mut filtered = Vec::new();
    let mut skip_next = false;
    for arg in raw_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=') {
            if sensitive.contains(&flag) {
                continue;
            }
        }
        if sensitive.contains(&arg.as_str()) {
            skip_next = true;
            continue;
        }
        if sensitive.iter().any(|option| {
            !option.starts_with("--") && arg.starts_with(option) && arg.len() > option.len()
        }) {
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            filtered.push(arg.clone());
        }
    }
    filtered
}

fn socat_exec_runner(raw_args: &[String]) -> Option<String> {
    for arg in raw_args {
        for part in arg.split(',') {
            let lower = part.to_ascii_lowercase();
            if lower.starts_with("exec:")
                || lower.starts_with("system:")
                || lower.starts_with("shell:")
            {
                return Some("socat exec".to_string());
            }
        }
    }
    None
}
