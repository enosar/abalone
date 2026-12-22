//! Port extraction, listener detection, and forwarding/publish parsing.
use std::collections::HashSet;

use super::options::{candidate_target_args, short_option_takes_arg, value_flags_for};
use super::push_unique;
use super::targets::{has_url_scheme, parse_host_port, parse_url_host_port};

#[derive(Default)]
pub(super) struct DockerPublication {
    pub(super) bind: Vec<u16>,
    pub(super) remote: Vec<u16>,
    pub(super) listen: bool,
}

const DOCKER_RUN_VALUE_LONG: &[&str] = &[
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "-u",
    "--user",
    "-w",
    "--workdir",
    "--entrypoint",
    "--network",
    "--net",
    "-h",
    "--hostname",
    "-l",
    "--label",
    "-m",
    "--memory",
    "--cpus",
    "--cap-add",
    "--cap-drop",
    "--device",
    "--dns",
    "--add-host",
    "--log-driver",
    "--log-opt",
    "--ulimit",
    "--tmpfs",
    "--volumes-from",
    "--expose",
    "--link",
    "--pid",
    "--ipc",
    "--uts",
    "--security-opt",
    "--shm-size",
    "--stop-signal",
    "--stop-timeout",
    "--health-cmd",
    "--pull",
    "--cidfile",
    "--group-add",
    "--userns",
    "--sysctl",
    "--gpus",
    "--platform",
    "--restart",
    "--runtime",
    "--isolation",
    "--cgroupns",
    "--cgroup-parent",
    "--oom-score-adj",
    "--cpu-period",
    "--cpu-quota",
    "--cpuset-cpus",
    "--cpuset-mems",
    "--blkio-weight",
    "--blkio-weight-device",
    "--memory-swap",
    "--memory-reservation",
    "--kernel-memory",
    "--pids-limit",
    "--storage-opt",
    "--volume-driver",
    "--mac-address",
    "--ip",
    "--ip6",
    "--link-local-ip",
    "--dns-search",
    "--dns-option",
    "--annotation",
    "--domainname",
    "--label-file",
    "--network-alias",
    "--device-cgroup-rule",
    "--device-read-bps",
    "--device-read-iops",
    "--device-write-bps",
    "--device-write-iops",
    "--health-interval",
    "--health-timeout",
    "--health-retries",
    "--health-start-period",
    "--health-start-interval",
    "--init-path",
    "--stop-signal",
    "--stop-timeout",
    "--cpu-rt-period",
    "--cpu-rt-runtime",
    "--memory-swappiness",
    "--detach-keys",
    "-a",
    "--attach",
    "-c",
    "--cpu-shares",
];

pub(super) fn split_colon_fields(spec: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (idx, ch) in spec.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => {
                fields.push(&spec[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    fields.push(&spec[start..]);
    fields
}

fn parse_port_value(value: &str) -> Option<u16> {
    if let Ok(port) = value.parse::<u16>() {
        return Some(port);
    }
    if let Some((_, Some(port))) = parse_url_host_port(value) {
        return Some(port);
    }
    let end = value.find(['/', '?', '#']).unwrap_or(value.len());
    let authority = &value[..end];
    parse_host_port(authority).1
}

fn parse_port_range(value: &str) -> Vec<u16> {
    if let Ok(port) = value.parse::<u16>() {
        return vec![port];
    }
    let Some((start, end)) = value.split_once('-') else {
        return Vec::new();
    };
    let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) else {
        return Vec::new();
    };
    if start > end || start == 0 {
        return Vec::new();
    }
    (start..=end).collect()
}

fn short_port_flag(name: &str, ch: char) -> bool {
    match name {
        "ssh" | "mosh" | "nc" | "ncat" | "netcat" | "dig" | "httpd" => ch == 'p',
        "scp" | "sftp" => ch == 'P',
        _ => false,
    }
}

pub(super) fn docker_daemon_ports(raw_args: &[String]) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        let value = if matches!(arg.as_str(), "-H" | "--host") {
            let value = raw_args.get(i + 1).map(String::as_str);
            i += 2;
            value
        } else if let Some(value) = arg.strip_prefix("--host=") {
            i += 1;
            Some(value)
        } else if let Some(value) = arg.strip_prefix("-H") {
            i += 1;
            if value.is_empty() {
                None
            } else {
                Some(value)
            }
        } else {
            i += 1;
            None
        };
        if let Some(value) = value {
            if has_url_scheme(value) {
                if let Some((_, Some(port))) = parse_url_host_port(value) {
                    push_unique(&mut ports, port);
                }
            }
        }
    }
    ports
}

pub(super) fn docker_run_publication(raw_args: &[String]) -> DockerPublication {
    let mut publication = DockerPublication::default();
    let mut i = 0;
    let mut saw_run = false;
    let mut saw_container = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if matches!(
            arg.as_str(),
            "-H" | "--host"
                | "-c"
                | "--context"
                | "--config"
                | "-l"
                | "--log-level"
                | "--tlscacert"
                | "--tlscert"
                | "--tlskey"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with("--host=")
            || arg.starts_with("--context=")
            || arg.starts_with("--config=")
            || arg.starts_with("--log-level=")
            || arg.starts_with("--tlscacert=")
            || arg.starts_with("--tlscert=")
            || arg.starts_with("--tlskey=")
            || (arg.starts_with("-H") && arg.len() > 2)
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if arg == "container" && !saw_container {
            saw_container = true;
            i += 1;
            continue;
        }
        saw_run = arg == "run";
        i += 1;
        break;
    }
    if !saw_run {
        return publication;
    }

    let mut specs = Vec::new();
    let mut publish_all = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some(value) = arg.strip_prefix("-P=") {
            let value = value.to_ascii_lowercase();
            publish_all = matches!(value.as_str(), "true" | "t" | "1");
            i += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("-p=") {
            specs.push(value.to_string());
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            if arg == "--publish" {
                if let Some(value) = raw_args.get(i + 1) {
                    specs.push(value.clone());
                }
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--publish=") {
                specs.push(value.to_string());
                i += 1;
                continue;
            }
            if arg == "--publish-all" {
                publish_all = true;
                i += 1;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--publish-all=") {
                let value = value.to_ascii_lowercase();
                publish_all = matches!(value.as_str(), "true" | "t" | "1");
                i += 1;
                continue;
            }
            if !arg.contains('=') && DOCKER_RUN_VALUE_LONG.contains(&arg.as_str()) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let mut chars = arg[1..].chars();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                match ch {
                    'p' => {
                        let rest: String = chars.collect();
                        if rest.is_empty() {
                            if let Some(value) = raw_args.get(i + 1) {
                                specs.push(value.clone());
                            }
                            consumes_next = true;
                        } else {
                            specs.push(rest.strip_prefix('=').unwrap_or(&rest).to_string());
                        }
                        break;
                    }
                    'P' => publish_all = true,
                    'e' | 'u' | 'v' | 'w' | 'h' | 'l' | 'm' | 'a' | 'c' => {
                        let rest: String = chars.collect();
                        if rest.is_empty() {
                            consumes_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        // First non-option after `run` is the image; following args are container args.
        break;
    }

    let mut bind_seen = HashSet::new();
    let mut remote_seen = HashSet::new();
    for spec in specs {
        let spec = spec.split('/').next().unwrap_or(&spec);
        let fields = split_colon_fields(spec);
        if let Some(container) = fields.last() {
            for port in parse_port_range(container) {
                if remote_seen.insert(port) {
                    publication.remote.push(port);
                }
            }
        }
        if fields.len() >= 2 {
            if let Some(host) = fields.get(fields.len() - 2) {
                for port in parse_port_range(host) {
                    if bind_seen.insert(port) {
                        publication.bind.push(port);
                    }
                }
            }
        }
    }
    publication.listen =
        publish_all || !publication.remote.is_empty() || !publication.bind.is_empty();
    publication
}

pub(super) fn ssh_transport_port(raw_args: &[String]) -> u16 {
    let value_flags = value_flags_for("ssh");
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-p" {
            if let Some(value) = raw_args.get(i + 1) {
                if let Ok(port) = value.parse::<u16>() {
                    return port;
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
            let mut consumes_next = false;
            let mut found = None;
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                if ch == 'p' {
                    let rest: String = chars.collect();
                    let value = if rest.is_empty() {
                        consumes_next = true;
                        raw_args.get(i + 1).map(String::as_str)
                    } else {
                        Some(rest.as_str())
                    };
                    if let Some(value) = value {
                        if let Ok(port) = value.parse::<u16>() {
                            found = Some(port);
                        }
                    }
                    break;
                }
                if short_option_takes_arg("ssh", ch) {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                    }
                    break;
                }
            }
            if let Some(port) = found {
                return port;
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    22
}

pub(super) fn socat_listen_ports(positional: &[String]) -> Vec<u16> {
    let mut ports = Vec::new();
    for arg in positional {
        for part in arg.split(',') {
            let lower = part.to_ascii_lowercase();
            for prefix in [
                "tcp-listen:",
                "udp-listen:",
                "tcp4-listen:",
                "tcp6-listen:",
                "udp4-listen:",
                "udp6-listen:",
            ] {
                if let Some(rest) = lower.strip_prefix(prefix) {
                    if let Some(port) = rest.rsplit(':').next().and_then(|p| p.parse::<u16>().ok())
                    {
                        push_unique(&mut ports, port);
                    }
                }
            }
        }
    }
    ports
}

pub(super) fn ssh_forward_ports(raw_args: &[String]) -> (Vec<u16>, Vec<u16>, Vec<String>) {
    let value_flags = value_flags_for("ssh");
    let mut bind = Vec::new();
    let mut remote = Vec::new();
    let mut hosts = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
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
                if matches!(ch, 'L' | 'R' | 'D') {
                    if let Some(spec) = raw_args.get(i + 1) {
                        apply_ssh_forward(ch, spec, &mut bind, &mut remote, &mut hosts);
                    }
                    i += 2;
                    continue;
                }
                i += if short_option_takes_arg("ssh", ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if matches!(ch, 'L' | 'R' | 'D') {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(spec) = raw_args.get(i + 1) {
                            apply_ssh_forward(ch, spec, &mut bind, &mut remote, &mut hosts);
                        }
                    } else {
                        apply_ssh_forward(ch, &rest, &mut bind, &mut remote, &mut hosts);
                    }
                    break;
                }
                if short_option_takes_arg("ssh", ch) {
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
    (bind, remote, hosts)
}

fn apply_ssh_forward(
    option: char,
    spec: &str,
    bind: &mut Vec<u16>,
    remote: &mut Vec<u16>,
    hosts: &mut Vec<String>,
) {
    let fields = split_colon_fields(spec);
    if option == 'D' {
        if let Some(port) = fields.last().and_then(|p| p.parse::<u16>().ok()) {
            push_unique(bind, port);
        }
    } else if fields.len() >= 3 {
        if let Ok(port) = fields[fields.len() - 3].parse::<u16>() {
            push_unique(bind, port);
        }
        let host = fields[fields.len() - 2].trim_matches(['[', ']']);
        if !host.is_empty() {
            hosts.push(host.to_string());
        }
        if let Ok(port) = fields[fields.len() - 1].parse::<u16>() {
            push_unique(remote, port);
        }
    } else if fields.len() == 2 {
        if let Ok(port) = fields[0].parse::<u16>() {
            push_unique(bind, port);
        }
        if let Ok(port) = fields[1].parse::<u16>() {
            push_unique(remote, port);
        }
    } else if fields.len() == 1 {
        if let Ok(port) = fields[0].parse::<u16>() {
            push_unique(bind, port);
        }
    }
}

pub(super) fn extract_ports(
    _flags: &[String],
    _positional: &[String],
    raw_args: &[String],
    name: &str,
    listen: bool,
) -> Vec<u16> {
    let candidates = candidate_target_args(name, raw_args);
    let value_flags = value_flags_for(name);
    let mut ports = Vec::new();
    let mut push_port = |port: u16| {
        if port > 0 {
            push_unique(&mut ports, port);
        }
    };
    let mut has_port_flag = false;

    let mut raw_index = 0;
    while raw_index < raw_args.len() {
        let arg = &raw_args[raw_index];
        if arg == "--" {
            break;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if matches!(flag, "--port" | "--dport" | "--sport") {
                has_port_flag = true;
                if let Some(port) = parse_port_value(value) {
                    push_port(port);
                }
                raw_index += 1;
                continue;
            }
        }
        if matches!(arg.as_str(), "--port" | "--dport" | "--sport") {
            has_port_flag = true;
            if let Some(value) = raw_args.get(raw_index + 1) {
                if let Some(port) = parse_port_value(value) {
                    push_port(port);
                }
            }
            raw_index += 2;
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                raw_index += 2;
            } else {
                raw_index += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                if short_option_takes_arg(name, ch) {
                    if short_port_flag(name, ch) {
                        has_port_flag = true;
                        if let Some(value) = raw_args.get(raw_index + 1) {
                            if let Some(port) = parse_port_value(value) {
                                push_port(port);
                            }
                        }
                    }
                    raw_index += 2;
                } else {
                    if short_port_flag(name, ch) {
                        has_port_flag = true;
                    }
                    raw_index += 1;
                }
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            let mut port_value = None;
            while let Some(ch) = chars.next() {
                if short_option_takes_arg(name, ch) {
                    let rest: String = chars.collect();
                    if short_port_flag(name, ch) {
                        has_port_flag = true;
                        if rest.is_empty() {
                            if let Some(value) = raw_args.get(raw_index + 1) {
                                port_value = Some(value.clone());
                            }
                            consumes_next = true;
                        } else {
                            port_value = Some(rest);
                        }
                    } else if rest.is_empty() {
                        consumes_next = true;
                    }
                    break;
                } else if short_port_flag(name, ch) {
                    has_port_flag = true;
                }
            }
            if let Some(value) = port_value {
                if let Some(port) = parse_port_value(&value) {
                    push_port(port);
                }
            }
            raw_index += if consumes_next { 2 } else { 1 };
            continue;
        }
        raw_index += 1;
    }

    for arg in &candidates {
        if has_url_scheme(arg) {
            if let Some((_, Some(port))) = parse_url_host_port(arg) {
                push_port(port);
            }
            continue;
        }
        if let Some(value) = arg
            .strip_prefix('-')
            .filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
        {
            if let Ok(port) = value.parse::<u16>() {
                push_port(port);
                continue;
            }
        }
        if has_port_flag {
            let first_segment = arg.split(':').next().unwrap_or(arg);
            if let Ok(port) = first_segment.parse::<u16>() {
                push_port(port);
                continue;
            }
        }
        let (_, port) = parse_host_port(arg);
        if let Some(port) = port {
            push_port(port);
        }
    }

    if matches!(name, "nc" | "ncat" | "netcat") {
        if let Some(last) = candidates.last() {
            if let Ok(port) = last.parse::<u16>() {
                if has_port_flag || candidates.len() >= 2 || listen {
                    push_port(port);
                }
            }
        }
    }

    if name == "socat" {
        for arg in &candidates {
            for part in arg.split(',') {
                let lower = part.to_ascii_lowercase();
                let rest = lower
                    .strip_prefix("tcp-listen:")
                    .or_else(|| lower.strip_prefix("udp-listen:"))
                    .or_else(|| lower.strip_prefix("tcp4-listen:"))
                    .or_else(|| lower.strip_prefix("tcp6-listen:"))
                    .or_else(|| lower.strip_prefix("udp4-listen:"))
                    .or_else(|| lower.strip_prefix("udp6-listen:"))
                    .or_else(|| lower.strip_prefix("tcp:"))
                    .or_else(|| lower.strip_prefix("udp:"))
                    .or_else(|| lower.strip_prefix("tcp4:"))
                    .or_else(|| lower.strip_prefix("tcp6:"))
                    .or_else(|| lower.strip_prefix("udp4:"))
                    .or_else(|| lower.strip_prefix("udp6:"));
                if let Some(rest) = rest {
                    if let Some(port) = rest.rsplit(':').next().and_then(|p| p.parse::<u16>().ok())
                    {
                        push_port(port);
                    }
                }
            }
        }
    }

    if matches!(name, "python" | "python3") && candidates.contains(&"http.server") {
        if let Some(port) = candidates
            .iter()
            .rev()
            .find_map(|arg| arg.parse::<u16>().ok())
        {
            push_port(port);
        }
    }

    ports
}

pub(super) fn detect_listen(
    name: &str,
    flags: &[String],
    positional: &[String],
    raw_args: &[String],
) -> bool {
    if matches!(name, "nc" | "ncat" | "netcat")
        && flags
            .iter()
            .any(|flag| matches!(flag.as_str(), "-l" | "--listen"))
    {
        return true;
    }
    if name == "socat" && !socat_listen_ports(positional).is_empty() {
        return true;
    }
    if matches!(name, "python" | "python3") && positional.iter().any(|arg| arg == "http.server") {
        return true;
    }
    if matches!(
        name,
        "uvicorn" | "gunicorn" | "redis-server" | "nginx" | "caddy"
    ) {
        return true;
    }
    if name == "ssh" && ssh_has_forward(raw_args) {
        return true;
    }
    if name == "docker" && docker_run_publication(raw_args).listen {
        return true;
    }
    false
}

fn ssh_has_forward(raw_args: &[String]) -> bool {
    let value_flags = value_flags_for("ssh");
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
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
                if matches!(ch, 'L' | 'R' | 'D') {
                    return true;
                }
                i += if short_option_takes_arg("ssh", ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if matches!(ch, 'L' | 'R' | 'D') {
                    return true;
                }
                if short_option_takes_arg("ssh", ch) {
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
    false
}
