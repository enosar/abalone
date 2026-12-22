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

    let mut output_targets = Vec::new();
    let mut append_targets = Vec::new();
    for target in download_output_target_details(name, raw_args) {
        if target.append {
            push_unique(&mut append_targets, target.path);
        } else {
            push_unique(&mut output_targets, target.path);
        }
    }
    if !output_targets.is_empty() {
        push_unique(
            &mut intents,
            IntentKind::WriteFiles {
                targets: output_targets,
                append: false,
            },
        );
    }
    if !append_targets.is_empty() {
        push_unique(
            &mut intents,
            IntentKind::WriteFiles {
                targets: append_targets,
                append: true,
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
        if matches!(name, "nice" | "nohup" | "setsid") {
            intents.retain(|intent| {
                !matches!(
                    intent,
                    IntentKind::ArbitraryExec { .. } | IntentKind::ProcessControl { .. }
                )
            });
        } else {
            intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
        }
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
    let mut i = 0;
    let mut subcommand = None;
    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        if arg == "--" {
            i += 1;
            if i < raw_args.len() {
                subcommand = Some(raw_args[i].as_str());
                i += 1;
            }
            break;
        }
        if arg == "-c"
            || (arg.starts_with("-c") && arg.len() > 2 && !arg.starts_with("--"))
            || arg == "--config-env"
            || arg.starts_with("--config-env=")
            || arg == "--exec-path"
            || arg.starts_with("--exec-path=")
        {
            return true;
        }
        if matches!(
            arg,
            "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with("--git-dir=")
            || arg.starts_with("--work-tree=")
            || arg.starts_with("--namespace=")
            || arg.starts_with("--super-prefix=")
            || (arg.starts_with("-C") && arg.len() > 2)
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        subcommand = Some(arg);
        i += 1;
        break;
    }
    let Some(subcommand) = subcommand else {
        return false;
    };
    if !matches!(
        subcommand,
        "clone" | "fetch" | "ls-remote" | "pull" | "push"
    ) {
        return false;
    }
    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        if arg == "--" {
            break;
        }
        let is_override = match subcommand {
            "clone" => {
                arg == "--config"
                    || arg.starts_with("--config=")
                    || arg == "--upload-pack"
                    || arg.starts_with("--upload-pack=")
                    || arg == "-u"
                    || (arg.starts_with("-u") && arg.len() > 2 && !arg.starts_with("--"))
                    || arg == "-c"
                    || (arg.starts_with("-c") && arg.len() > 2 && !arg.starts_with("--"))
            }
            "fetch" | "ls-remote" | "pull" => {
                arg == "--upload-pack" || arg.starts_with("--upload-pack=")
            }
            "push" => {
                arg == "--receive-pack"
                    || arg.starts_with("--receive-pack=")
                    || arg == "--exec"
                    || arg.starts_with("--exec=")
            }
            _ => false,
        };
        if is_override {
            return true;
        }
        if git_subcommand_option_takes_value(subcommand, arg) {
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

fn git_subcommand_option_takes_value(subcommand: &str, arg: &str) -> bool {
    if arg.contains('=') {
        return false;
    }
    match subcommand {
        "clone" => matches!(
            arg,
            "--depth"
                | "-b"
                | "--branch"
                | "-o"
                | "--origin"
                | "--reference"
                | "--reference-if-able"
                | "--separate-git-dir"
                | "--template"
                | "--shallow-since"
                | "--shallow-exclude"
                | "--filter"
                | "--jobs"
                | "-j"
                | "--bundle-uri"
                | "--server-option"
                | "--negotiation-tip"
        ),
        "fetch" | "ls-remote" | "pull" => matches!(
            arg,
            "--depth"
                | "--deepen"
                | "--shallow-since"
                | "--shallow-exclude"
                | "--filter"
                | "--jobs"
                | "-j"
                | "--refmap"
                | "--server-option"
                | "--negotiation-tip"
                | "--bundle-uri"
        ),
        "push" => matches!(arg, "--repo" | "--push-option" | "-o"),
        _ => false,
    }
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
        "openssl" => &["-passin", "-passout", "-pass", "-k", "-K"],
        _ => return positional.to_vec(),
    };
    let mut filtered = Vec::new();
    let mut skip_next = false;
    for arg in raw_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if name == "openssl" {
            match openssl_sensitive_operand(arg) {
                Some(OpenSslSensitiveOperand::Inline) => continue,
                Some(OpenSslSensitiveOperand::Separated) => {
                    skip_next = true;
                    continue;
                }
                None => {}
            }
        } else {
            if let Some((flag, _)) = arg.split_once('=') {
                if sensitive.contains(&flag) {
                    continue;
                }
            }
            if sensitive.contains(&arg.as_str()) {
                skip_next = true;
                continue;
            }
        }
        if !arg.starts_with('-') || arg == "-" {
            filtered.push(arg.clone());
        }
    }
    filtered
}

enum OpenSslSensitiveOperand {
    Inline,
    Separated,
}

fn openssl_sensitive_operand(arg: &str) -> Option<OpenSslSensitiveOperand> {
    // OpenSSL accepts both single- and double-dash spellings for its options.
    let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    let (flag, has_equals) = match option.split_once('=') {
        Some((flag, _)) => (flag, true),
        None => (option, false),
    };
    if matches!(flag, "passin" | "passout" | "pass" | "k" | "K") {
        return Some(if has_equals {
            OpenSslSensitiveOperand::Inline
        } else {
            OpenSslSensitiveOperand::Separated
        });
    }
    if has_equals {
        return None;
    }
    if ["passin", "passout", "pass"]
        .iter()
        .any(|prefix| flag.starts_with(prefix) && flag.len() > prefix.len())
    {
        return Some(OpenSslSensitiveOperand::Inline);
    }
    // Long OpenSSL options beginning with `k` are not attached `-k` password
    // values (for example `-key`, `-keyform`, `-kdf`, or `-keepalive`).
    if !["key", "kdf", "keepalive"]
        .iter()
        .any(|prefix| flag.starts_with(prefix))
        && (flag.starts_with('k') || flag.starts_with('K'))
        && flag.len() > 1
    {
        return Some(OpenSslSensitiveOperand::Inline);
    }
    None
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

#[cfg(test)]
mod tests {
    use super::*;
    use abalone_syntax::{parse_script, ShellDialect};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_passwords_and_keys() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&["enc", "-k", "s3cret", "-K", "deadbeef", "-in", "plain.txt"]),
            &args(&["enc", "s3cret", "deadbeef", "plain.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "plain.txt"]));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&["enc", "-ks3cret", "-Kdeadbeef", "-in", "plain.txt"]),
            &args(&["enc", "plain.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "plain.txt"]));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "enc",
                "--k",
                "s3cret",
                "--K=deadbeef",
                "--passin",
                "pass:secret",
                "--passout=pass:out",
                "--kattached",
                "--Kattached",
                "-in",
                "plain.txt",
            ]),
            &args(&["enc", "plain.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "plain.txt"]));
    }

    #[test]
    fn strip_sensitive_operands_keeps_openssl_key_and_kdf_options() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&["req", "-key", "server.key", "-kdf", "PBKDF2", "req.cnf"]),
            &args(&["req", "server.key", "PBKDF2", "req.cnf"]),
        );
        assert_eq!(filtered, args(&["req", "server.key", "PBKDF2", "req.cnf"]));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "req",
                "--key",
                "server.key",
                "--keyform",
                "PEM",
                "--kdf",
                "PBKDF2",
                "--keepalive",
                "req.cnf",
            ]),
            &args(&["req", "server.key", "PEM", "PBKDF2", "req.cnf"]),
        );
        assert_eq!(
            filtered,
            args(&["req", "server.key", "PEM", "PBKDF2", "req.cnf"])
        );

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "req",
                "--key=server.key",
                "--keyform=PEM",
                "--kdf=PBKDF2",
                "req.cnf",
            ]),
            &args(&["req", "req.cnf"]),
        );
        assert_eq!(filtered, args(&["req", "req.cnf"]));
    }

    #[test]
    fn strip_sensitive_operands_preserves_pass_options_and_gpg() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "enc",
                "-passin",
                "pass:secret",
                "-passout=pass:out",
                "-pass",
                "inline",
                "-in",
                "plain.txt",
            ]),
            &args(&["enc", "plain.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "plain.txt"]));

        let filtered = strip_sensitive_operands(
            "gpg",
            &args(&[
                "--passphrase",
                "secret",
                "--passphrase=inline",
                "-o",
                "out.gpg",
                "in.txt",
            ]),
            &args(&["out.gpg", "in.txt"]),
        );
        assert_eq!(filtered, args(&["out.gpg", "in.txt"]));
    }

    #[test]
    fn git_execution_override_is_subcommand_aware() {
        let overrides = [
            &[
                "clone",
                "--config",
                "core.sshCommand=echo",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--config=core.sshCommand=echo",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--upload-pack",
                "/tmp/up",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--upload-pack=/tmp/up",
                "https://example.com/repo.git",
            ][..],
            &["clone", "-u", "/tmp/up", "https://example.com/repo.git"][..],
            &["clone", "-u/tmp/up", "https://example.com/repo.git"][..],
            &[
                "clone",
                "-c",
                "core.sshCommand=echo",
                "https://example.com/repo.git",
            ][..],
            &[
                "-c",
                "core.sshCommand=echo",
                "clone",
                "https://example.com/repo.git",
            ][..],
            &[
                "-ccore.sshCommand=echo",
                "clone",
                "https://example.com/repo.git",
            ][..],
            &["--config-env", "core.sshCommand=EVIL", "status"][..],
            &["--config-env=core.sshCommand=EVIL", "status"][..],
            &["--exec-path", "/tmp/evil", "status"][..],
            &["--exec-path=/tmp/evil", "status"][..],
            &["-C", "/repo", "-c", "core.sshCommand=echo", "status"][..],
            &["--git-dir=/repo", "-cx=y", "status"][..],
            &[
                "--work-tree",
                "/w",
                "--namespace",
                "ns",
                "--super-prefix",
                "p/",
                "-c",
                "x=y",
                "status",
            ][..],
            &["fetch", "--upload-pack=/tmp/helper", "/local/repo"][..],
            &["fetch", "--upload-pack", "/tmp/helper", "/local/repo"][..],
            &["pull", "--upload-pack=/tmp/helper", "origin"][..],
            &["ls-remote", "--upload-pack", "/tmp/helper", "origin"][..],
            &["push", "--receive-pack=/tmp/helper", "origin", "main"][..],
            &["push", "--receive-pack", "/tmp/helper", "origin", "main"][..],
            &["push", "--exec=/tmp/helper", "origin", "main"][..],
            &["push", "--exec", "/tmp/helper", "origin", "main"][..],
        ];
        for case in overrides {
            assert!(
                git_execution_override(&args(case)),
                "expected execution override for {case:?}"
            );
        }

        let non_overrides = [
            &["status", "-uno"][..],
            &["push", "-u", "origin", "main"][..],
            &["fetch", "-u", "origin"][..],
            &["pull", "-u", "origin"][..],
            &["fetch", "-u", "--depth", "1", "origin"][..],
            &["push", "--", "--receive-pack=/tmp/helper", "origin", "main"][..],
            &[
                "clone",
                "--depth",
                "1",
                "--branch",
                "main",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "-b",
                "main",
                "-o",
                "upstream",
                "https://example.com/repo.git",
            ][..],
            &["clone", "--", "-u", "/tmp/up"][..],
            &["status", "--config-env=core.sshCommand=EVIL"][..],
            &["status", "-c", "x=y"][..],
            &["-C", "/repo", "status", "-uno"][..],
            &[
                "--git-dir",
                "/repo",
                "clone",
                "-b",
                "main",
                "https://example.com/repo.git",
            ][..],
            &["status", "--", "-c", "x=y"][..],
            &["--", "-c", "x=y", "status"][..],
        ];
        for case in non_overrides {
            assert!(
                !git_execution_override(&args(case)),
                "expected no execution override for {case:?}"
            );
        }
    }

    #[test]
    fn openssl_double_dash_credentials_do_not_leak_into_actions_or_paths() {
        for script in [
            "openssl enc --k secret -in input.txt -out output.enc",
            "openssl enc --k=secret -in input.txt -out output.enc",
            "openssl enc --passin pass:secret -in input.txt -out output.enc",
            "openssl enc --passout=pass:secret -in input.txt -out output.enc",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                command
                    .describe_actions()
                    .iter()
                    .all(|action| !action.contains("secret")),
                "secret leaked in action description for {script:?}"
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .all(|path| !path.contains("secret")),
                "secret leaked in affected paths for {script:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("secret")),
                "secret leaked in effects for {script:?}"
            );
        }
    }

    #[test]
    fn git_fetch_upload_pack_override_becomes_arbitrary_exec() {
        let script = "git fetch --upload-pack=/tmp/helper /local/repo";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        assert!(matches!(
            command.primary_intent(),
            Some(IntentKind::ArbitraryExec { runner }) if runner == "git execution override"
        ));
    }

    #[test]
    fn launcher_delegated_command_drops_process_control_credentials() {
        for script in [
            "nohup curl -u token https://example.com",
            "nice curl -u token https://example.com",
            "setsid curl -u token https://example.com",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                matches!(
                    command.primary_intent(),
                    Some(IntentKind::ArbitraryExec { .. })
                ),
                "expected arbitrary_exec primary intent for {script:?}"
            );
            assert!(
                command.intents.iter().any(|intent| matches!(
                    intent,
                    IntentKind::ArbitraryExec { runner }
                        if runner.as_str() == format!("{} delegated command", command.program)
                )),
                "expected delegated runner for {script:?}"
            );
            assert!(
                !command
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::ProcessControl { .. })),
                "unexpected process_control intent for {script:?}"
            );
            assert!(
                command
                    .describe_actions()
                    .iter()
                    .all(|action| !action.contains("token")),
                "token leaked in action description for {script:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("token")),
                "token leaked in effects for {script:?}"
            );
            assert!(
                !command
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::ProcessSignal { .. })),
                "unexpected process signal effect for {script:?}"
            );
        }
    }

    #[test]
    fn launcher_without_command_keeps_process_control() {
        for script in ["nohup", "nice", "setsid"] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(matches!(
                command.primary_intent(),
                Some(IntentKind::ProcessControl { .. })
            ));
            assert!(!command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })));
        }
    }
}
