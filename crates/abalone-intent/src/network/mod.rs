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
        if arg == "--bundle-uri" {
            if let Some(value) = raw_args.get(i + 1) {
                if !value.is_empty() {
                    operands.push(value.clone());
                }
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--bundle-uri=") {
            if !value.is_empty() {
                operands.push(value.to_string());
            }
            i += 1;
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
}
