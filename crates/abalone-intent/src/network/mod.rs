use std::collections::HashSet;

use crate::vocab::{NetworkOperation, NetworkTargetKind};

mod options;
mod ports;
mod targets;

pub use targets::classify_network_target;

use options::*;
use ports::*;
use targets::*;

pub(crate) use options::{short_option_takes_arg, value_flags_for};
pub(crate) use targets::{has_url_scheme, split_url_scheme};

pub(crate) fn is_download_operand(raw: &str) -> bool {
    if has_url_scheme(raw) {
        return true;
    }
    if let Some(end) = raw.find(['/', '?', '#']) {
        let authority = &raw[..end];
        if authority.is_empty() {
            return false;
        }
        let host_part = userinfo_authority(raw).unwrap_or(authority);
        let (host, _) = parse_host_port(host_part);
        return classify_host(&host).is_some();
    }
    if classify_host(raw).is_some() {
        return true;
    }
    let (host, port) = parse_host_port(raw);
    port.is_some() && classify_host(&host).is_some()
}

pub(crate) fn git_subcommand(raw_args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            return raw_args.get(i + 1).cloned();
        }
        if matches!(
            arg.as_str(),
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--exec-path"
                | "--config-env"
                | "--super-prefix"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with("--git-dir=")
            || arg.starts_with("--work-tree=")
            || arg.starts_with("--namespace=")
            || arg.starts_with("--exec-path=")
            || arg.starts_with("--config-env=")
            || arg.starts_with("--super-prefix=")
            || (arg.starts_with("-C") && arg.len() > 2)
            || (arg.starts_with("-c") && arg.len() > 2)
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        return Some(arg.clone());
    }
    None
}

const GIT_GLOBAL_LONG_OPTIONS: &[(&str, bool)] = &[
    ("git-dir", true),
    ("work-tree", true),
    ("namespace", true),
    ("exec-path", true),
    ("config-env", true),
    ("super-prefix", true),
    ("attr-source", true),
    ("bare", false),
    ("no-pager", false),
    ("paginate", false),
    ("no-replace-objects", false),
    ("literal-pathspecs", false),
    ("glob-pathspecs", false),
    ("noglob-pathspecs", false),
    ("icase-pathspecs", false),
    ("no-optional-locks", false),
    ("version", false),
    ("help", false),
    ("html-path", false),
    ("man-path", false),
    ("info-path", false),
];

const GIT_CLONE_LONG_OPTIONS: &[(&str, bool)] = &[
    ("depth", true),
    ("branch", true),
    ("origin", true),
    ("config", true),
    ("reference", true),
    ("reference-if-able", true),
    ("separate-git-dir", true),
    ("template", true),
    ("upload-pack", true),
    ("shallow-since", true),
    ("shallow-exclude", true),
    ("filter", true),
    ("jobs", true),
    ("bundle-uri", true),
    ("server-option", true),
    ("negotiation-tip", true),
    ("recurse-submodules", true),
    ("revision", true),
    ("ref-format", true),
    ("bare", false),
    ("mirror", false),
    ("local", false),
    ("no-hardlinks", false),
    ("shared", false),
    ("recursive", false),
    ("single-branch", false),
    ("no-single-branch", false),
    ("quiet", false),
    ("verbose", false),
    ("progress", false),
    ("no-checkout", false),
    ("checkout", false),
    ("detached", false),
    ("ipv4", false),
    ("ipv6", false),
    ("dissociate", false),
    ("sparse", false),
    ("also-filter-submodules", false),
    ("remote-head", false),
    ("no-local", false),
    ("no-shallow-submodules", false),
    ("shallow-submodules", false),
    ("no-recurse-submodules", false),
];

const GIT_FETCH_LONG_OPTIONS: &[(&str, bool)] = &[
    ("depth", true),
    ("deepen", true),
    ("shallow-since", true),
    ("shallow-exclude", true),
    ("upload-pack", true),
    ("jobs", true),
    ("refmap", true),
    ("server-option", true),
    ("negotiation-tip", true),
    ("bundle-uri", true),
    ("filter", true),
    ("recurse-submodules", true),
    ("output", true),
    ("all", false),
    ("append", false),
    ("atomic", false),
    ("dry-run", false),
    ("force", false),
    ("keep", false),
    ("multiple", false),
    ("prune", false),
    ("prune-tags", false),
    ("tags", false),
    ("no-tags", false),
    ("quiet", false),
    ("verbose", false),
    ("progress", false),
    ("update-head-ok", false),
    ("write-fetch-head", false),
    ("no-write-fetch-head", false),
    ("unshallow", false),
    ("update-shallow", false),
    ("auto-maintenance", false),
    ("no-auto-maintenance", false),
    ("ipv4", false),
    ("ipv6", false),
    ("self-update", false),
    ("show-forced-updates", false),
    ("no-show-forced-updates", false),
];

const GIT_PULL_LONG_OPTIONS: &[(&str, bool)] = &[
    ("depth", true),
    ("deepen", true),
    ("shallow-since", true),
    ("shallow-exclude", true),
    ("upload-pack", true),
    ("jobs", true),
    ("refmap", true),
    ("server-option", true),
    ("negotiation-tip", true),
    ("bundle-uri", true),
    ("filter", true),
    ("recurse-submodules", true),
    ("strategy", true),
    ("strategy-option", true),
    ("rebase", true),
    ("cleanup", true),
    ("into-name", true),
    ("all", false),
    ("append", false),
    ("atomic", false),
    ("dry-run", false),
    ("force", false),
    ("keep", false),
    ("multiple", false),
    ("prune", false),
    ("prune-tags", false),
    ("tags", false),
    ("no-tags", false),
    ("quiet", false),
    ("verbose", false),
    ("progress", false),
    ("update-head-ok", false),
    ("edit", false),
    ("no-edit", false),
    ("ff", false),
    ("no-ff", false),
    ("ff-only", false),
    ("stat", false),
    ("no-stat", false),
    ("log", false),
    ("no-log", false),
    ("summary", false),
    ("no-summary", false),
    ("autostash", false),
    ("no-autostash", false),
    ("no-rebase", false),
    ("no-recurse-submodules", false),
    ("squash", false),
    ("no-squash", false),
    ("commit", false),
    ("no-commit", false),
    ("signoff", false),
    ("no-signoff", false),
    ("verify-signatures", false),
    ("no-verify-signatures", false),
    ("allow-unrelated-histories", false),
    ("ipv4", false),
    ("ipv6", false),
    ("update-shallow", false),
    ("unshallow", false),
];

const GIT_PUSH_LONG_OPTIONS: &[(&str, bool)] = &[
    ("repo", true),
    ("push-option", true),
    ("receive-pack", true),
    ("exec", true),
    ("force-with-lease", true),
    ("recurse-submodules", true),
    ("all", false),
    ("branches", false),
    ("mirror", false),
    ("tags", false),
    ("delete", false),
    ("dry-run", false),
    ("force", false),
    ("porcelain", false),
    ("progress", false),
    ("prune", false),
    ("quiet", false),
    ("verbose", false),
    ("thin", false),
    ("set-upstream", false),
    ("follow-tags", false),
    ("atomic", false),
    ("ipv4", false),
    ("ipv6", false),
    ("no-verify", false),
    ("verify", false),
    ("signed", false),
];

const GIT_LS_REMOTE_LONG_OPTIONS: &[(&str, bool)] = &[
    ("upload-pack", true),
    ("repo", true),
    ("sort", true),
    ("ref-format", true),
    ("server-option", true),
    ("negotiation-tip", true),
    ("heads", false),
    ("tags", false),
    ("refs", false),
    ("quiet", false),
    ("branches", false),
    ("get-url", false),
    ("symref", false),
    ("exit-code", false),
    ("ipv4", false),
    ("ipv6", false),
];

pub(crate) struct GitLongOption<'a> {
    pub(crate) option: &'static str,
    pub(crate) inline_value: Option<&'a str>,
    pub(crate) takes_value: bool,
}

fn git_subcommand_long_options(subcommand: &str) -> &'static [(&'static str, bool)] {
    match subcommand {
        "clone" => GIT_CLONE_LONG_OPTIONS,
        "fetch" => GIT_FETCH_LONG_OPTIONS,
        "pull" => GIT_PULL_LONG_OPTIONS,
        "push" => GIT_PUSH_LONG_OPTIONS,
        "ls-remote" => GIT_LS_REMOTE_LONG_OPTIONS,
        _ => &[],
    }
}

fn resolve_long_in_table<'a>(
    flag: &str,
    inline_value: Option<&'a str>,
    table: &[(&'static str, bool)],
) -> Option<GitLongOption<'a>> {
    if let Some(&(option, takes_value)) = table.iter().find(|(name, _)| *name == flag) {
        return Some(GitLongOption {
            option,
            inline_value,
            takes_value,
        });
    }
    if flag.len() < 3 {
        return None;
    }
    let mut matched: Option<(&'static str, bool)> = None;
    for &(name, takes_value) in table {
        if name.starts_with(flag) {
            if matched.is_some() {
                return None;
            }
            matched = Some((name, takes_value));
        }
    }
    matched.map(|(option, takes_value)| GitLongOption {
        option,
        inline_value,
        takes_value,
    })
}

pub(crate) fn git_resolve_long_option<'a>(
    subcommand: Option<&str>,
    arg: &'a str,
) -> Option<GitLongOption<'a>> {
    let rest = arg.strip_prefix("--")?;
    if rest.is_empty() {
        return None;
    }
    let (flag, inline_value) = match rest.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (rest, None),
    };
    if let Some(subcommand) = subcommand {
        if let Some(option) =
            resolve_long_in_table(flag, inline_value, git_subcommand_long_options(subcommand))
        {
            return Some(option);
        }
    }
    resolve_long_in_table(flag, inline_value, GIT_GLOBAL_LONG_OPTIONS)
}

pub(crate) fn git_short_option_takes_value(subcommand: Option<&str>, ch: char) -> bool {
    match ch {
        'C' | 'c' => true,
        'b' | 'u' => subcommand == Some("clone"),
        'o' => matches!(
            subcommand,
            Some("clone" | "fetch" | "ls-remote" | "pull" | "push")
        ),
        'j' => matches!(subcommand, Some("clone" | "fetch" | "pull")),
        's' | 'X' => subcommand == Some("pull"),
        _ => false,
    }
}

pub(crate) fn git_remote_operands(raw_args: &[String]) -> Vec<String> {
    let subcommand = git_subcommand(raw_args);
    let mut operands = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            operands.extend(raw_args[i + 1..].iter().cloned());
            break;
        }
        if let Some(option) = git_resolve_long_option(subcommand.as_deref(), arg) {
            if option.option == "bundle-uri" || option.option == "repo" {
                let (value, consumed) = match option.inline_value {
                    Some(value) => (Some(value.to_string()), 1),
                    None => (raw_args.get(i + 1).cloned(), 2),
                };
                if let Some(value) = value {
                    if !value.is_empty() {
                        operands.push(value);
                    }
                }
                i += consumed;
                continue;
            }
            i += if option.takes_value && option.inline_value.is_none() {
                2
            } else {
                1
            };
            continue;
        }
        if matches!(
            arg.as_str(),
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--exec-path"
                | "--config-env"
                | "--super-prefix"
                | "--depth"
                | "-b"
                | "--branch"
                | "-o"
                | "--origin"
                | "--config"
                | "--reference"
                | "--reference-if-able"
                | "--separate-git-dir"
                | "--template"
                | "--upload-pack"
                | "--push-option"
                | "--receive-pack"
                | "--exec"
                | "--shallow-since"
                | "--shallow-exclude"
                | "--filter"
                | "--jobs"
                | "-j"
                | "--server-option"
                | "--negotiation-tip"
        ) || (arg == "-u" && subcommand.as_deref() == Some("clone"))
        {
            i += 2;
            continue;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
            let mut consumes_next = false;
            let mut chars = arg[1..].chars();
            while let Some(ch) = chars.next() {
                if git_short_option_takes_value(subcommand.as_deref(), ch) {
                    consumes_next = chars.next().is_none();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        operands.push(arg.clone());
        i += 1;
    }
    operands
}

pub(crate) fn download_url_candidates(name: &str, raw_args: &[String]) -> Vec<String> {
    let value_flags = value_flags_for(name);
    let mut candidates = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            for value in &raw_args[i + 1..] {
                if is_download_operand(value) {
                    candidates.push(value.clone());
                }
            }
            break;
        }
        if let Some(value) = name
            .eq("curl")
            .then(|| arg.strip_prefix("--url="))
            .flatten()
        {
            if is_download_operand(value) {
                candidates.push(value.to_string());
            }
            i += 1;
            continue;
        }
        if name == "curl" && arg == "--url" {
            if let Some(value) = raw_args.get(i + 1) {
                if is_download_operand(value) {
                    candidates.push(value.clone());
                }
            }
            i += 2;
            continue;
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
                if short_option_takes_arg(name, ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if is_download_operand(arg) {
            candidates.push(arg.clone());
        }
        i += 1;
    }
    candidates
}

pub(crate) struct NetworkAnalysis {
    pub(crate) targets: Vec<String>,
    pub(crate) domains: Vec<String>,
    pub(crate) ip_addresses: Vec<String>,
    pub(crate) ports: Vec<u16>,
    pub(crate) bind_ports: Vec<u16>,
    pub(crate) operations: Vec<NetworkOperation>,
    pub(crate) listen: bool,
}

fn push_unique<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

pub(crate) fn analyze_network(
    name: &str,
    flags: &[String],
    positional: &[String],
    raw_args: &[String],
    base_operations: &[NetworkOperation],
    default_port: Option<u16>,
) -> NetworkAnalysis {
    let mut operations = Vec::new();
    for op in base_operations {
        push_unique(&mut operations, *op);
    }

    let docker_publication = if name == "docker" {
        Some(docker_run_publication(raw_args))
    } else {
        None
    };
    let computed_listen = match &docker_publication {
        Some(publication) => publication.listen,
        None => detect_listen(name, flags, positional, raw_args),
    };
    let listen = operations.contains(&NetworkOperation::Listen) || computed_listen;
    if listen {
        push_unique(&mut operations, NetworkOperation::Listen);
    }

    let git_operands = (name == "git").then(|| git_remote_operands(raw_args));
    let effective_raw_args: &[String] = git_operands.as_deref().unwrap_or(raw_args);
    let candidates: Vec<&str> = match &git_operands {
        Some(operands) => operands.iter().map(String::as_str).collect(),
        None => candidate_target_args(name, raw_args),
    };
    let mut ports = extract_ports(flags, positional, effective_raw_args, name, listen);
    let mut bind_ports = Vec::new();
    let mut ssh_hosts = Vec::new();
    let mut ssh_jumps = Vec::new();

    if name == "socat" {
        bind_ports = socat_listen_ports(positional);
        ports.retain(|port| !bind_ports.contains(port));
    } else if matches!(name, "nc" | "ncat" | "netcat") && listen {
        bind_ports = std::mem::take(&mut ports);
    } else if name == "ssh" {
        let transport = ssh_transport_port(raw_args);
        if listen {
            let (ssh_bind, ssh_remote, hosts) = ssh_forward_ports(raw_args);
            for port in ssh_bind {
                push_unique(&mut bind_ports, port);
            }
            ports.retain(|port| !bind_ports.contains(port));
            for port in ssh_remote {
                push_unique(&mut ports, port);
            }
            ssh_hosts = hosts;
        }
        if listen || ports.is_empty() {
            push_unique(&mut ports, transport);
        }
        ssh_jumps = ssh_jump_destinations(raw_args);
    } else if name == "docker" {
        if let Some(publication) = docker_publication {
            bind_ports = publication.bind;
            ports = publication.remote;
        }
    } else if listen && !ports.is_empty() {
        bind_ports = std::mem::take(&mut ports);
    }

    let docker_remote_ports = if name == "docker" {
        ports.clone()
    } else {
        Vec::new()
    };
    let mut collector = TargetCollector::new();
    collector.ports.extend(ports);

    let is_dns = operations.contains(&NetworkOperation::Resolve);

    if name == "curl" {
        let (resolve_specs, connect_to_specs) = curl_connection_overrides(raw_args);
        for spec in resolve_specs {
            if let Some((port, addresses)) = parse_curl_resolve(&spec) {
                push_unique(&mut collector.ports, port);
                for address in addresses {
                    collector.add_target(&address);
                    collector.add_host(&address);
                }
            }
        }
        for spec in connect_to_specs {
            if let Some((host, port)) = parse_curl_connect_to(&spec) {
                if let Some(host) = host {
                    collector.add_target(&host);
                    collector.add_host(&host);
                }
                if let Some(port) = port {
                    push_unique(&mut collector.ports, port);
                }
            }
        }
    }

    for value in destination_option_values(raw_args, name) {
        collector.add_argument(&value);
        if URL_TOOLS.contains(&name) && !has_url_scheme(&value) {
            let end = value.find(['/', '?', '#']).unwrap_or(value.len());
            let authority = &value[..end];
            let (_, port) = parse_host_port(authority);
            if port.is_none() {
                if let Some(port) = bare_url_port(name, default_port) {
                    push_unique(&mut collector.ports, port);
                }
            }
        }
    }

    for host in &ssh_hosts {
        collector.add_target(host);
        collector.add_host(host);
    }

    for jump in &ssh_jumps {
        collector.add_argument(jump);
        let has_explicit_port = if has_url_scheme(jump) {
            parse_url_host_port(jump).is_some_and(|(_, port)| port.is_some())
        } else if has_userinfo_prefix(jump) {
            userinfo_authority(jump)
                .and_then(|authority| parse_user_host(authority).1)
                .is_some()
        } else {
            let end = jump.find(['/', '?', '#']).unwrap_or(jump.len());
            parse_host_port(&jump[..end]).1.is_some()
        };
        if !has_explicit_port {
            push_unique(&mut collector.ports, 22);
        }
    }

    if name != "socat" {
        for arg in &candidates {
            if listen && !bind_ports.is_empty() && !matches!(name, "ssh" | "docker") && {
                let end = arg.find(['/', '?', '#']).unwrap_or(arg.len());
                let authority = &arg[..end];
                let (_, port) = parse_host_port(authority);
                port.is_some_and(|port| bind_ports.contains(&port))
            } {
                continue;
            }
            if has_url_scheme(arg) {
                collector.add_url(arg);
                continue;
            }
            if has_userinfo_prefix(arg) {
                collector.add_user_host(arg);
                if URL_TOOLS.contains(&name) {
                    if let Some(authority) = userinfo_authority(arg) {
                        let (_, port) = parse_user_host(authority);
                        if port.is_none() {
                            if let Some(port) = bare_url_port(name, default_port) {
                                push_unique(&mut collector.ports, port);
                            }
                        }
                    }
                }
                continue;
            }
            if parse_ip_literal(arg).is_some() {
                collector.add_target(arg);
                collector.add_host(arg);
                if URL_TOOLS.contains(&name) {
                    if let Some(port) = bare_url_port(name, default_port) {
                        push_unique(&mut collector.ports, port);
                    }
                }
                continue;
            }
            collector.add_host_port(arg);
        }
    }

    if let Some(operands) = &git_operands {
        for arg in operands {
            if arg.starts_with('-') || has_url_scheme(arg) {
                continue;
            }
            let without_user = if has_userinfo_prefix(arg) {
                arg.find('@')
                    .map(|at| &arg[at + 1..])
                    .unwrap_or(arg.as_str())
            } else {
                arg.as_str()
            };
            if let Some((host, path)) = without_user.split_once(':') {
                if !host.is_empty() && !path.is_empty() && classify_host(host).is_some() {
                    collector.add_target(arg);
                    collector.add_host(host);
                    push_unique(&mut collector.ports, 22);
                }
            }
        }
    }

    if is_dns {
        for arg in &candidates {
            if arg.starts_with('+') || is_dns_record_type(arg) || is_getent_database(arg) {
                continue;
            }
            if let Some(server) = arg.strip_prefix('@') {
                if classify_host(server).is_some() {
                    collector.add_target(server);
                    collector.add_host(server);
                }
                continue;
            }
            if let Some((kind, value)) = classify_host(arg) {
                collector.add_target(arg);
                match kind {
                    NetworkTargetKind::IpAddress => push_unique(&mut collector.ip_addresses, value),
                    NetworkTargetKind::Domain => push_unique(&mut collector.domains, value),
                    _ => {}
                }
            }
        }
    } else {
        if HOST_FIRST_TOOLS.contains(&name) {
            for arg in &candidates {
                if arg.starts_with('/')
                    || arg.starts_with('.')
                    || *arg == "-"
                    || has_url_scheme(arg)
                    || has_userinfo_prefix(arg)
                    || parse_ip_literal(arg).is_some()
                {
                    continue;
                }
                if arg.parse::<u16>().is_ok() {
                    continue;
                }
                if let Some((_, value)) = classify_host(arg) {
                    collector.add_target(arg);
                    collector.add_host(&value);
                }
            }
        }
        if URL_TOOLS.contains(&name) {
            for arg in &candidates {
                if arg.starts_with('-')
                    || arg.starts_with('/')
                    || arg.starts_with('.')
                    || has_url_scheme(arg)
                    || has_userinfo_prefix(arg)
                    || parse_ip_literal(arg).is_some()
                {
                    continue;
                }
                let end = arg.find(['/', '?', '#']).unwrap_or(arg.len());
                let authority = &arg[..end];
                let (host, port) = parse_host_port(authority);
                if let Some(port) = port {
                    push_unique(&mut collector.ports, port);
                }
                if let Some((_, value)) = classify_host(&host) {
                    collector.add_target(arg);
                    collector.add_host(&value);
                    if port.is_none() {
                        if let Some(port) = bare_url_port(name, default_port) {
                            push_unique(&mut collector.ports, port);
                        }
                    }
                }
            }
        }
        if TRANSFER_TOOLS.contains(&name) {
            for arg in &candidates {
                if has_url_scheme(arg)
                    || has_userinfo_prefix(arg)
                    || parse_ip_literal(arg).is_some()
                {
                    continue;
                }
                if let Some((host, port)) = arg.split_once(':') {
                    if let Some((_, value)) = classify_host(host) {
                        collector.add_target(arg);
                        collector.add_host(&value);
                        if let Ok(port) = port.parse::<u16>() {
                            push_unique(&mut collector.ports, port);
                        }
                    }
                }
            }
        }
    }

    // Socat endpoint context: `TCP:host:port` destinations and `TCP-LISTEN:port` binds.
    if name == "socat" {
        for arg in &candidates {
            for part in arg.split(',') {
                let lower = part.to_ascii_lowercase();
                for prefix in ["tcp:", "udp:", "tcp4:", "tcp6:", "udp4:", "udp6:"] {
                    if let Some(rest) = lower.strip_prefix(prefix) {
                        let (host, port) = parse_host_port(rest);
                        if let Some(port) = port {
                            push_unique(&mut collector.ports, port);
                        }
                        if classify_host(&host).is_some() {
                            collector.add_target(part);
                            collector.add_host(&host);
                        }
                    }
                }
            }
        }
    }

    if bind_ports.is_empty() && collector.ports.is_empty() {
        let fallback = scheme_default_port(name, effective_raw_args)
            .or(default_port)
            .or_else(|| {
                if (matches!(name, "python" | "python3")
                    && positional.iter().any(|arg| arg == "http.server"))
                    || matches!(name, "uvicorn" | "gunicorn")
                {
                    Some(8000)
                } else if name == "redis-server" {
                    Some(6379)
                } else {
                    None
                }
            });
        if let Some(port) = fallback {
            if listen {
                bind_ports.push(port);
            } else {
                collector.ports.push(port);
            }
        }
    }

    if !matches!(name, "docker" | "ssh" | "socat") && listen && !bind_ports.is_empty() {
        collector.ports.retain(|port| !bind_ports.contains(port));
    }
    if name == "docker" && !docker_remote_ports.is_empty() {
        let remote_set: HashSet<u16> = docker_remote_ports.into_iter().collect();
        let daemon_set: HashSet<u16> = docker_daemon_ports(raw_args).into_iter().collect();
        collector
            .ports
            .retain(|port| remote_set.contains(port) || !daemon_set.contains(port));
    }

    let ports = collector.ports;
    NetworkAnalysis {
        targets: collector.targets,
        domains: collector.domains,
        ip_addresses: collector.ip_addresses,
        ports,
        bind_ports,
        operations,
        listen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn git_subcommand_skips_global_options_and_values() {
        assert_eq!(
            git_subcommand(&args(&["clone", "https://example.com/repo.git"])),
            Some("clone".to_string())
        );
        assert_eq!(
            git_subcommand(&args(&[
                "-C",
                "/tmp",
                "-c",
                "k=v",
                "--git-dir=/repo",
                "--work-tree",
                "/work",
                "--namespace=ns",
                "--exec-path",
                "/exec",
                "--config-env=a=b",
                "--super-prefix",
                "prefix",
                "fetch",
                "origin",
            ])),
            Some("fetch".to_string())
        );
        assert_eq!(
            git_subcommand(&args(&["-C/tmp", "-ck=v", "--git-dir=/r", "push"])),
            Some("push".to_string())
        );
        assert_eq!(
            git_subcommand(&args(&["--", "status"])),
            Some("status".to_string())
        );
        assert_eq!(git_subcommand(&args(&["-c", "k=v"])), None);
    }

    #[test]
    fn git_remote_operands_respects_u_arity_by_subcommand() {
        assert_eq!(
            git_remote_operands(&args(&["push", "-u", "origin", "main"])),
            vec!["push", "origin", "main"]
        );
        assert_eq!(
            git_remote_operands(&args(&["fetch", "-u", "origin"])),
            vec!["fetch", "origin"]
        );
        assert_eq!(
            git_remote_operands(&args(&[
                "clone",
                "-u",
                "/usr/lib/git-core/git-upload-pack",
                "https://repo.example/project",
            ])),
            vec!["clone", "https://repo.example/project"]
        );
        assert_eq!(
            git_remote_operands(&args(&[
                "clone",
                "--config",
                "core.sshCommand=echo",
                "--server-option",
                "https://blocked.example:8443",
                "--branch",
                "main",
                "https://repo.example/project",
            ])),
            vec!["clone", "https://repo.example/project"]
        );
    }

    #[test]
    fn git_analysis_ignores_option_operands_but_keeps_operands() {
        let clone = analyze_network(
            "git",
            &[],
            &[],
            &args(&[
                "clone",
                "--server-option",
                "https://blocked.example:8443",
                "https://repo.example/project",
            ]),
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert!(clone.domains.contains(&"repo.example".to_string()));
        assert!(!clone.domains.contains(&"blocked.example".to_string()));
        assert!(!clone.ports.contains(&8443));
        assert!(clone.ports.contains(&443));
        assert!(!clone
            .targets
            .iter()
            .any(|target| target.contains("blocked.example")));

        let scp = analyze_network(
            "git",
            &[],
            &[],
            &args(&["clone", "git@host.example:repo.git"]),
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert!(scp.domains.contains(&"host.example".to_string()));
        assert!(scp.ports.contains(&22));

        let push = analyze_network(
            "git",
            &[],
            &[],
            &args(&["push", "-u", "git@host.example:repo.git"]),
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert!(push.domains.contains(&"host.example".to_string()));
        assert!(push.ports.contains(&22));
    }

    #[test]
    fn git_bundle_uri_is_a_network_destination_without_reviving_other_option_values() {
        assert_eq!(
            git_remote_operands(&args(&[
                "clone",
                "--bundle-uri",
                "https://blocked.example:8443/base.bundle",
                "https://allowed.example/repo.git",
            ])),
            vec![
                "clone",
                "https://blocked.example:8443/base.bundle",
                "https://allowed.example/repo.git",
            ]
        );
        assert_eq!(
            git_remote_operands(&args(&[
                "clone",
                "--server-option",
                "https://blocked.example:8443",
                "--bundle-uri=https://bundle.example/base.bundle",
                "https://allowed.example/repo.git",
            ])),
            vec![
                "clone",
                "https://bundle.example/base.bundle",
                "https://allowed.example/repo.git",
            ]
        );
        assert_eq!(
            git_remote_operands(&args(&[
                "clone",
                "--upload-pack",
                "https://blocked.example:8443/upload-pack",
                "--bundle-uri=https://bundle.example/base.bundle",
            ])),
            vec!["clone", "https://bundle.example/base.bundle"]
        );

        let analysis = analyze_network(
            "git",
            &[],
            &[],
            &args(&[
                "clone",
                "--bundle-uri",
                "https://blocked.example:8443/base.bundle",
                "https://allowed.example/repo.git",
            ]),
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert!(analysis.domains.contains(&"allowed.example".to_string()));
        assert!(analysis.domains.contains(&"blocked.example".to_string()));
        assert!(analysis.ports.contains(&8443));
        assert!(analysis
            .targets
            .contains(&"https://allowed.example/repo.git".to_string()));
        assert!(analysis
            .targets
            .contains(&"https://blocked.example:8443/base.bundle".to_string()));

        for script in [
            "git clone --bundle-uri https://blocked.example:8443/base.bundle https://allowed.example/repo.git",
            "git clone --bundle-uri=https://blocked.example:8443/base.bundle https://allowed.example/repo.git",
        ] {
            let syntax = abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh)
                .unwrap();
            let lowered =
                crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            let domains = command.network_domains();
            assert!(
                domains.contains(&"allowed.example".to_string()),
                "{script}: {domains:?}"
            );
            assert!(
                domains.contains(&"blocked.example".to_string()),
                "{script}: {domains:?}"
            );
            assert!(
                command.affected_ports().contains(&8443),
                "{script}: {:?}",
                command.affected_ports()
            );
            let paths = command.affected_paths();
            assert!(paths.contains(&"repo".to_string()), "{script}: {paths:?}");
        }
    }

    #[test]
    fn curl_connection_overrides_add_destination_endpoints() {
        let connect = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--connect-to",
                "example.com:443:blocked.example:8443",
                "https://example.com",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(connect.domains.contains(&"example.com".to_string()));
        assert!(connect.domains.contains(&"blocked.example".to_string()));
        assert!(connect.targets.contains(&"blocked.example".to_string()));
        assert!(connect.ports.contains(&8443));

        let resolve = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--resolve",
                "allowed.example:443:blocked.example",
                "https://allowed.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(resolve.domains.contains(&"blocked.example".to_string()));
        assert!(resolve.targets.contains(&"blocked.example".to_string()));
        assert!(resolve.ports.contains(&443));

        let resolve_v6 = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--resolve",
                "allowed.example:8443: [2001:db8::1] , 192.0.2.10",
                "https://allowed.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(resolve_v6.ip_addresses.contains(&"2001:db8::1".to_string()));
        assert!(resolve_v6.ip_addresses.contains(&"192.0.2.10".to_string()));
        assert!(resolve_v6.targets.contains(&"2001:db8::1".to_string()));
        assert!(resolve_v6.targets.contains(&"192.0.2.10".to_string()));
        assert!(resolve_v6.ports.contains(&8443));

        let connect_v6 = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--connect-to=example.com:443:[2001:db8::2]:8443",
                "https://example.com",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(connect_v6.ip_addresses.contains(&"2001:db8::2".to_string()));
        assert!(connect_v6.targets.contains(&"2001:db8::2".to_string()));
        assert!(connect_v6.ports.contains(&8443));

        let malformed = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--resolve",
                "bad:notaport:blocked.example",
                "--connect-to",
                "example.com:443:blocked2.example",
                "https://example.com",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(!malformed
            .domains
            .iter()
            .any(|domain| domain.contains("blocked")));

        let option_operand = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "-A",
                "--resolve",
                "allowed.example:443:blocked.example",
                "https://allowed.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(!option_operand
            .domains
            .contains(&"blocked.example".to_string()));
        assert!(!option_operand
            .targets
            .iter()
            .any(|target| target.contains("blocked.example")));
    }

    #[test]
    fn git_push_repo_option_is_a_destination_without_reviving_other_options() {
        for raw in [
            vec!["push", "--repo=https://blocked.example:8443/repo.git"],
            vec!["push", "--repo", "https://blocked.example:8443/repo.git"],
        ] {
            assert_eq!(
                git_remote_operands(&args(&raw)),
                vec![
                    "push".to_string(),
                    "https://blocked.example:8443/repo.git".to_string(),
                ],
                "{raw:?}"
            );
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert_eq!(analysis.domains, vec!["blocked.example".to_string()]);
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis
                .targets
                .contains(&"https://blocked.example:8443/repo.git".to_string()));
        }

        let raw = [
            "push",
            "--push-option",
            "https://pushopt.example:8443",
            "--push-option=https://pushopt-eq.example:8443",
            "--receive-pack",
            "https://receive.example:8443",
            "--receive-pack=https://receive-eq.example:8443",
            "--exec",
            "https://exec.example:8443",
            "--exec=https://exec-eq.example:8443",
            "--repo",
            "https://dest.example/repo.git",
        ];
        assert_eq!(
            git_remote_operands(&args(&raw)),
            vec!["push", "https://dest.example/repo.git"]
        );
        let analysis = analyze_network(
            "git",
            &[],
            &[],
            &args(&raw),
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert_eq!(analysis.domains, vec!["dest.example".to_string()]);
        assert!(analysis.ports.contains(&443));
        assert!(!analysis.ports.contains(&8443));
        assert!(!analysis
            .targets
            .iter()
            .any(|target| target.contains("example:8443")));
    }

    #[test]
    fn git_clustered_short_options_consume_their_operands() {
        let helper = args(&["clone", "-qu", "helper", "https://repo.example/project.git"]);
        assert_eq!(
            git_remote_operands(&helper),
            vec!["clone", "https://repo.example/project.git"]
        );

        let helper_url = args(&[
            "clone",
            "-qu",
            "https://blocked.example:8443/git-upload-pack",
            "https://repo.example/project.git",
        ]);
        assert_eq!(
            git_remote_operands(&helper_url),
            vec!["clone", "https://repo.example/project.git"]
        );
        let analysis = analyze_network(
            "git",
            &[],
            &[],
            &helper_url,
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert_eq!(analysis.domains, vec!["repo.example".to_string()]);
        assert!(analysis.ports.contains(&443));
        assert!(!analysis.ports.contains(&8443));
        assert!(!analysis
            .targets
            .iter()
            .any(|target| target.contains("blocked.example")));

        let config = args(&[
            "clone",
            "-qc",
            "core.sshCommand=echo",
            "https://repo.example/project.git",
        ]);
        assert_eq!(
            git_remote_operands(&config),
            vec!["clone", "https://repo.example/project.git"]
        );

        let attached = args(&[
            "clone",
            "-quhttps://blocked.example:8443/git-upload-pack",
            "https://repo.example/project.git",
        ]);
        assert_eq!(
            git_remote_operands(&attached),
            vec!["clone", "https://repo.example/project.git"]
        );

        assert_eq!(
            git_remote_operands(&args(&[
                "fetch",
                "-qo",
                "https://blocked.example:8443/server-option",
                "https://repo.example/project.git",
            ])),
            vec!["fetch", "https://repo.example/project.git"]
        );
        assert_eq!(
            git_remote_operands(&args(&[
                "fetch",
                "-qj",
                "4",
                "https://repo.example/project.git",
            ])),
            vec!["fetch", "https://repo.example/project.git"]
        );
        assert_eq!(
            git_remote_operands(&args(&[
                "clone",
                "-qb",
                "main",
                "https://repo.example/project.git",
            ])),
            vec!["clone", "https://repo.example/project.git"]
        );
    }

    #[test]
    fn curl_url_query_operand_is_not_a_destination() {
        let raw = args(&[
            "--output-dir",
            "/tmp/restricted",
            "-O",
            "--url-query",
            "name=val",
            "https://example.com/report",
        ]);
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert_eq!(analysis.domains, vec!["example.com".to_string()]);
        assert_eq!(analysis.ports, vec![443]);
        assert_eq!(
            analysis.targets,
            vec!["https://example.com/report".to_string()]
        );

        let blocked = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--url-query",
                "https://blocked.example:8443",
                "https://example.com/report",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(blocked.domains, vec!["example.com".to_string()]);
        assert!(!blocked.ports.contains(&8443));
        assert!(!blocked
            .targets
            .iter()
            .any(|target| target.contains("blocked.example")));

        for script in [
            "curl --output-dir /tmp/restricted -O --url-query name=val https://example.com/report",
            "curl --output-dir /tmp/restricted -O --url-query=name=val https://example.com/report",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["example.com".to_string()],
                "{script}"
            );
            assert_eq!(
                command.network_targets(),
                vec!["https://example.com/report".to_string()],
                "{script}"
            );
            assert_eq!(command.affected_ports(), vec![443], "{script}");
            assert_eq!(
                command.network_operations(),
                vec![NetworkOperation::Send, NetworkOperation::Receive],
                "{script}"
            );
            let paths = command.affected_paths();
            assert!(
                paths.contains(&"/tmp/restricted/report".to_string()),
                "{script}: {paths:?}"
            );
            assert!(
                !paths.iter().any(|path| path.contains("name=val")),
                "{script}: {paths:?}"
            );
        }
    }

    #[test]
    fn docker_run_skips_configuration_values_but_keeps_publication_and_host() {
        let analysis = analyze_network(
            "docker",
            &[],
            &[],
            &args(&[
                "run",
                "--network",
                "192.0.2.7",
                "--ip",
                "192.0.2.9",
                "-e",
                "ENDPOINT=https://blocked.example:8443",
                "-v",
                "/host:/container",
                "--mount",
                "type=bind,source=/tmp,target=/app",
                "--add-host",
                "blocked2.example:1.2.3.4",
                "-p",
                "8080:80",
                "image",
            ]),
            &[NetworkOperation::Listen],
            None,
        );
        assert!(
            analysis.bind_ports.contains(&8080),
            "{:?}",
            analysis.bind_ports
        );
        assert!(analysis.ports.contains(&80), "{:?}", analysis.ports);
        assert!(!analysis
            .ip_addresses
            .iter()
            .any(|ip| ip == "192.0.2.7" || ip == "192.0.2.9"));
        assert!(!analysis
            .targets
            .iter()
            .any(|target| target.contains("192.0.2") || target.contains("blocked")));
        assert!(!analysis
            .domains
            .iter()
            .any(|domain| domain.contains("blocked")));

        let published = analyze_network(
            "docker",
            &[],
            &[],
            &args(&["run", "--network", "app", "--publish", "9090:90", "image"]),
            &[NetworkOperation::Listen],
            None,
        );
        assert!(published.bind_ports.contains(&9090));
        assert!(published.ports.contains(&90));

        let daemon = analyze_network(
            "docker",
            &[],
            &[],
            &args(&["--host", "tcp://daemon.example:2375", "ps"]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(daemon.domains, vec!["daemon.example".to_string()]);
        assert!(daemon.ports.contains(&2375), "{:?}", daemon.ports);
        assert!(daemon
            .targets
            .contains(&"tcp://daemon.example:2375".to_string()));
    }

    #[test]
    fn ssh_transport_port_parses_config_and_flag_forms() {
        assert_eq!(ssh_transport_port(&args(&["bastion.example"])), 22);
        assert_eq!(
            ssh_transport_port(&args(&["-p", "2222", "bastion.example"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["-p2222", "bastion.example"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["-o", "Port=2222", "bastion.example"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["-oPort=2222", "bastion.example"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["-o", "Port 2222", "bastion.example"])),
            2222
        );

        for raw in [
            vec!["-p", "2222", "bastion.example"],
            vec!["-o", "Port=2222", "bastion.example"],
            vec!["-oPort=2222", "bastion.example"],
            vec!["-o", "Port 2222", "bastion.example"],
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert_eq!(analysis.ports, vec![2222], "{raw:?}: {:?}", analysis.ports);
            assert!(analysis.bind_ports.is_empty(), "{raw:?}");
            assert!(analysis.domains.contains(&"bastion.example".to_string()));
        }

        let syntax = abalone_syntax::parse_script(
            "ssh -o 'Port 2222' bastion.example",
            abalone_syntax::ShellDialect::Sh,
        )
        .unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(command.affected_ports(), vec![2222]);
    }

    #[test]
    fn ssh_jump_hosts_are_outbound_destinations_with_ports() {
        for raw in [
            vec!["-J", "jump.example:2201", "bastion.example"],
            vec!["-Jjump.example:2201", "bastion.example"],
            vec!["-o", "ProxyJump=jump.example:2201", "bastion.example"],
            vec!["-o", "ProxyJump jump.example:2201", "bastion.example"],
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert!(
                analysis.domains.contains(&"jump.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(analysis.domains.contains(&"bastion.example".to_string()));
            assert_eq!(
                analysis.ports.iter().copied().collect::<HashSet<_>>(),
                HashSet::from([22, 2201]),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis.bind_ports.is_empty(), "{raw:?}");
            assert!(!analysis.listen, "{raw:?}");
        }

        let multiple = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&[
                "-J",
                "user@jump1.example:2201,jump2.example:2202",
                "bastion.example",
            ]),
            &[],
            None,
        );
        for domain in ["jump1.example", "jump2.example", "bastion.example"] {
            assert!(
                multiple.domains.contains(&domain.to_string()),
                "{domain}: {:?}",
                multiple.domains
            );
        }
        assert_eq!(
            multiple.ports.iter().copied().collect::<HashSet<_>>(),
            HashSet::from([22, 2201, 2202])
        );
        assert!(multiple.bind_ports.is_empty());
        assert!(multiple
            .targets
            .contains(&"user@jump1.example:2201".to_string()));

        let configured = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&[
                "-o",
                "Port=2222",
                "-J",
                "jump.example:2201",
                "bastion.example",
            ]),
            &[],
            None,
        );
        assert_eq!(
            configured.ports.iter().copied().collect::<HashSet<_>>(),
            HashSet::from([2201, 2222])
        );
        assert!(configured.bind_ports.is_empty());
    }

    #[test]
    fn ssh_unix_socket_forward_reports_bind_port_without_host_confusion() {
        for raw in [
            vec!["-R", "127.0.0.1:9000:/tmp/service.sock", "bastion.example"],
            vec!["-R", "9000:/tmp/service.sock", "bastion.example"],
            vec![
                "-o",
                "RemoteForward 127.0.0.1:9000 /tmp/service.sock",
                "bastion.example",
            ],
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert_eq!(
                analysis.bind_ports,
                vec![9000],
                "{raw:?}: {:?}",
                analysis.bind_ports
            );
            assert!(
                analysis.ports.contains(&22),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(!analysis.ports.contains(&9000), "{raw:?}");
            assert!(!analysis.targets.contains(&"9000".to_string()), "{raw:?}");
            assert!(!analysis.domains.contains(&"9000".to_string()), "{raw:?}");
            assert!(analysis.domains.contains(&"bastion.example".to_string()));
            assert!(analysis.listen, "{raw:?}");
        }
    }
}
