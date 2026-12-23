//! Port extraction, listener detection, and forwarding/publish parsing.

use std::cell::Cell;
use std::collections::HashSet;

use super::options::{
    candidate_target_args, canonical_curl_option, docker_value_flags, long_option_takes_value,
    short_option_takes_arg, value_flags_for, walk_curl_short_cluster,
};
use super::targets::{
    has_url_scheme, parse_host_port, parse_url_host_port, split_transfer_host, split_url_scheme,
    TRANSFER_TOOLS,
};
use crate::dynamic::{
    authority_end_without_expansions, decode_internal_markers, last_delimiter_outside_expansions,
    split_authority_without_expansions, DynamicExpansionScanner,
};

fn push_unique_string(values: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    if !seen.contains(&value) {
        seen.insert(value.clone());
        values.push(value);
    }
}

fn push_unique_port(values: &mut Vec<u16>, seen: &mut HashSet<u16>, port: u16) {
    if seen.insert(port) {
        values.push(port);
    }
}

fn push_nonzero_port(values: &mut Vec<u16>, seen: &mut HashSet<u16>, port: u16) {
    if port > 0 {
        push_unique_port(values, seen, port);
    }
}

#[derive(Default)]
pub(super) struct DockerPublication {
    pub(super) bind: Vec<u16>,
    pub(super) remote: Vec<u16>,
    pub(super) listen: bool,
    /// True when range expansion was compacted by the aggregate budget or the
    /// compact endpoint limit, so omitted interior ports remain unresolved.
    pub(super) truncated: bool,
    /// True when a publication specification contains a dynamic field whose
    /// ports could not be determined statically.
    pub(super) unresolved: bool,
}

pub(super) const DOCKER_RUN_VALUE_FLAGS: &[&str] = &[
    "-H",
    "--host",
    "-p",
    "--publish",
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
    "--cpu-count",
    "--cpu-percent",
    "--io-maxbandwidth",
    "--io-maxiops",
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
    "--dns-opt",
    "--annotation",
    "--domainname",
    "--label-file",
    "--network-alias",
    "--net-alias",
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
    "--umask",
    "-a",
    "--attach",
    "-c",
    "--cpu-shares",
];

fn is_dynamic_target_text(value: &str) -> bool {
    value.contains('$')
        || value.contains('`')
        || value.contains("{{")
        || value.contains("}}")
        || value.contains("<(")
        || value.contains(">(")
}

/// Byte offset of the last dynamic marker occurrence in `value`, if any.
/// Callers that test many suffixes of one string can compute this once to
/// avoid rescanning each suffix.
fn last_dynamic_marker_offset(value: &str) -> Option<usize> {
    ["$", "`", "{{", "}}", "<(", ">("]
        .into_iter()
        .filter_map(|marker| value.rfind(marker))
        .max()
}

/// Interpret a Docker Boolean option value. Dynamic shell expansions return
/// `None` so callers can fail closed instead of treating them as false.
fn docker_boolean_value(value: &str) -> Option<bool> {
    if is_dynamic_target_text(value) {
        return None;
    }
    let value = value.to_ascii_lowercase();
    Some(matches!(value.as_str(), "true" | "t" | "1"))
}

/// Split a colon-separated spec into at most the four required fields,
/// recording whether each field was terminated by a delimiter and whether the
/// spec continued into a fifth field. Bracketed IPv6 literals and double-brace
/// expansion fragments may contain colons without splitting. Scanning stops as
/// soon as a fifth field is detected so large delimiter-heavy operands cannot
/// grow an allocation.
pub(super) fn split_colon_fields(spec: &str) -> ([(&str, bool); 4], usize, bool) {
    let bytes = spec.as_bytes();
    let mut fields = [("", false); 4];
    let mut len = 0usize;
    let mut has_tail = false;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' if bytes.get(index + 1) == Some(&b'{') => {
                brace_depth += 1;
                index += 2;
                continue;
            }
            b'}' if bytes.get(index + 1) == Some(&b'}') && brace_depth > 0 => {
                brace_depth -= 1;
                index += 2;
                continue;
            }
            b'[' if brace_depth == 0 => bracket_depth += 1,
            b']' if brace_depth == 0 => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if brace_depth == 0 && bracket_depth == 0 => {
                fields[len] = (&spec[start..index], true);
                len += 1;
                start = index + 1;
                if len == 4 {
                    has_tail = true;
                    break;
                }
            }
            _ => {}
        }
        index += 1;
    }
    if !has_tail && len < 4 {
        fields[len] = (&spec[start..], false);
        len += 1;
    }
    (fields, len, has_tail)
}

fn parse_port_value(value: &str) -> Option<u16> {
    if let Ok(port) = value.parse::<u16>() {
        return Some(port);
    }
    if let Some((_, Some(port))) = parse_url_host_port(value) {
        return Some(port);
    }
    let end = authority_end_without_expansions(value);
    let authority = &value[..end];
    parse_host_port(authority).1
}

fn parse_port_ranges(value: &str) -> Vec<(u16, u16)> {
    let Some((start, end)) = value.split_once('-') else {
        return Vec::new();
    };
    let (Ok(start), Ok(end)) = (start.parse::<u16>(), end.parse::<u16>()) else {
        return Vec::new();
    };
    if start > end || start == 0 {
        return Vec::new();
    }
    vec![(start, end)]
}

fn collect_port_field(value: &str, explicit: &mut Vec<u16>, ranges: &mut Vec<(u16, u16)>) {
    if let Ok(port) = value.parse::<u16>() {
        explicit.push(port);
    } else {
        ranges.extend(parse_port_ranges(value));
    }
}

fn merge_port_ranges(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if u32::from(start) <= u32::from(last.1).saturating_add(1) {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

/// Aggregate expanded-range budget per lowered/analyzed program.
///
/// One docker command can publish both a bind range and a remote range, each
/// covering all 65535 nonzero ports, so this allows one maximal command to
/// expand exactly (preserving single-command behavior, including repeated
/// merged `-p` specs). Explicitly specified single ports are never charged
/// against this budget and are always retained. Once a program's budget is
/// exhausted, later independent range-bearing commands fail closed to bounded
/// range endpoints plus any explicit ports while keeping `listen` true rather
/// than silently dropping the publication.
const DOCKER_PROGRAM_EXPANDED_PORT_BUDGET: usize = 2 * (u16::MAX as usize);

/// Maximum number of compact range endpoints retained after budget exhaustion.
const DOCKER_COMPACT_RANGE_ENDPOINT_LIMIT: usize = 256;

/// Network target marker recorded when Docker port ranges were compacted or
/// truncated. The existing unresolved-target path turns this into a
/// policy-visible `Effect::Unknown` while published endpoints, explicit ports,
/// and listener evidence are preserved.
pub(super) const DOCKER_TRUNCATED_PORT_RANGE_MARKER: &str =
    "unknown.invalid/unresolved-docker-port-range";

thread_local! {
    /// `None` means no active program guard: standalone `docker_run_publication`
    /// / `analyze_network` calls each get a fresh sufficient budget.
    static DOCKER_PORT_BUDGET: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(crate) struct DockerPortBudgetGuard {
    previous: Option<usize>,
}

impl Drop for DockerPortBudgetGuard {
    fn drop(&mut self) {
        DOCKER_PORT_BUDGET.with(|budget| budget.set(self.previous));
    }
}

/// Start a fresh aggregate docker port budget for the duration of one lowered
/// program. Nested guards restore the enclosing budget when dropped.
pub(crate) fn docker_port_budget_guard() -> DockerPortBudgetGuard {
    let previous =
        DOCKER_PORT_BUDGET.with(|budget| budget.replace(Some(DOCKER_PROGRAM_EXPANDED_PORT_BUDGET)));
    DockerPortBudgetGuard { previous }
}

fn consume_docker_port_budget(expanded_ports: usize) -> bool {
    DOCKER_PORT_BUDGET.with(|budget| match budget.get() {
        None => true,
        Some(remaining) if expanded_ports <= remaining => {
            budget.set(Some(remaining - expanded_ports));
            true
        }
        Some(_) => {
            // Fail closed for the rest of the program once a command cannot fit.
            budget.set(Some(0));
            false
        }
    })
}

fn port_range_count(ranges: &[(u16, u16)]) -> usize {
    ranges
        .iter()
        .map(|(start, end)| usize::from(end - start) + 1)
        .sum()
}

fn expand_port_ranges(ranges: &[(u16, u16)]) -> Vec<u16> {
    let total = port_range_count(ranges);
    let mut ports = Vec::with_capacity(total);
    for &(start, end) in ranges {
        ports.extend(start..=end);
    }
    ports
}

fn compact_port_range_endpoints(ranges: &[(u16, u16)]) -> Vec<u16> {
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for &(start, end) in ranges {
        for port in [start, end] {
            if ports.len() >= DOCKER_COMPACT_RANGE_ENDPOINT_LIMIT {
                return ports;
            }
            if seen.insert(port) {
                ports.push(port);
            }
        }
    }
    ports
}

fn short_port_flag(name: &str, ch: char) -> bool {
    match name {
        "mosh" | "nc" | "ncat" | "netcat" | "dig" | "host" | "httpd" | "dnsd" => ch == 'p',
        "scp" | "sftp" => ch == 'P',
        _ => false,
    }
}

struct PortExtraction {
    ports: Vec<u16>,
    ports_seen: HashSet<u16>,
    transfer_flag_port: TransferTransportPortState,
    unresolved_dns_port: bool,
    unresolved_listener_port: bool,
}

impl PortExtraction {
    fn new() -> Self {
        Self {
            ports: Vec::new(),
            ports_seen: HashSet::new(),
            transfer_flag_port: TransferTransportPortState::Unset,
            unresolved_dns_port: false,
            unresolved_listener_port: false,
        }
    }
}

fn record_port_option_value(
    value: &str,
    transfer_tool: bool,
    dns_tool: bool,
    listener_port: bool,
    state: &mut PortExtraction,
) {
    if let Some(port) = parse_port_value(value) {
        if transfer_tool {
            state.transfer_flag_port = TransferTransportPortState::Port(port);
        } else if listener_port && port == 0 {
            // An explicit port 0 asks the OS to choose an ephemeral bind
            // port. Keep listener evidence unresolved instead of fabricating
            // a default or treating port 0 as a definite bind.
            state.unresolved_listener_port = true;
        } else {
            push_nonzero_port(&mut state.ports, &mut state.ports_seen, port);
        }
    } else if is_dynamic_target_text(value) {
        if transfer_tool {
            state.transfer_flag_port = TransferTransportPortState::Unresolved;
        }
        if dns_tool {
            state.unresolved_dns_port = true;
        }
        if listener_port {
            state.unresolved_listener_port = true;
        }
    }
}

struct DockerBoundary<'a> {
    subcommand: &'a str,
    subcommand_end: usize,
    option_end: usize,
}

fn advance_option_cursor(index: usize, consumes_next: bool, len: usize) -> usize {
    index
        .saturating_add(if consumes_next { 2 } else { 1 })
        .min(len)
}

fn docker_boundary(raw_args: &[String]) -> Option<DockerBoundary<'_>> {
    let len = raw_args.len();
    let mut i = 0;
    let mut saw_container = false;
    while i < len {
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
            i = advance_option_cursor(i, true, len);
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
            i = advance_option_cursor(i, false, len);
            continue;
        }
        if arg.starts_with('-') {
            i = advance_option_cursor(i, false, len);
            continue;
        }
        if arg == "container" && !saw_container {
            saw_container = true;
            i = advance_option_cursor(i, false, len);
            continue;
        }
        let subcommand = arg.as_str();
        let subcommand_end = i + 1;
        let value_flags = docker_value_flags(raw_args);
        let mut j = subcommand_end;
        while j < len {
            let arg = &raw_args[j];
            if arg == "--" {
                break;
            }
            if arg.starts_with("--") {
                let consumes_next = !arg.contains('=') && value_flags.contains(&arg.as_str());
                j = advance_option_cursor(j, consumes_next, len);
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                let mut chars = arg[1..].chars().peekable();
                let mut consumes_next = false;
                while let Some(ch) = chars.next() {
                    if short_option_takes_arg("docker", ch) {
                        let rest: String = chars.collect();
                        consumes_next = rest.is_empty();
                        break;
                    }
                }
                j = advance_option_cursor(j, consumes_next, len);
                continue;
            }
            break;
        }
        return Some(DockerBoundary {
            subcommand,
            subcommand_end,
            option_end: j.min(len),
        });
    }
    None
}

pub(super) fn docker_option_scan_end(raw_args: &[String]) -> usize {
    docker_boundary(raw_args)
        .map(|boundary| boundary.option_end.min(raw_args.len()))
        .unwrap_or(raw_args.len())
}

pub(super) fn docker_run_publication(raw_args: &[String]) -> DockerPublication {
    let mut publication = DockerPublication::default();
    let Some(boundary) = docker_boundary(raw_args) else {
        return publication;
    };
    if boundary.subcommand != "run" {
        return publication;
    }
    let option_end = boundary.option_end.min(raw_args.len());
    let mut i = boundary.subcommand_end;

    let mut specs = Vec::new();
    let mut publish_all = false;
    let mut publish_all_unresolved = false;
    let mut saw_publish = false;
    while i < option_end {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some(value) = arg.strip_prefix("-P=") {
            match docker_boolean_value(value) {
                Some(parsed) => publish_all = parsed,
                None => {
                    publication.unresolved = true;
                    publish_all_unresolved = true;
                }
            }
            i = advance_option_cursor(i, false, option_end);
            continue;
        }
        if let Some(value) = arg.strip_prefix("-p=") {
            saw_publish = true;
            specs.push(value.to_string());
            i = advance_option_cursor(i, false, option_end);
            continue;
        }
        if arg == "-P" {
            if raw_args
                .get(i + 1)
                .is_some_and(|value| is_dynamic_target_text(value))
            {
                publication.unresolved = true;
                publish_all_unresolved = true;
                i = advance_option_cursor(i, true, option_end);
            } else {
                publish_all = true;
                i = advance_option_cursor(i, false, option_end);
            }
            continue;
        }
        if arg.starts_with("--") {
            if arg == "--publish" {
                saw_publish = true;
                if let Some(value) = raw_args.get(i + 1) {
                    specs.push(value.clone());
                }
                i = advance_option_cursor(i, true, option_end);
                continue;
            }
            if let Some(value) = arg.strip_prefix("--publish=") {
                saw_publish = true;
                specs.push(value.to_string());
                i = advance_option_cursor(i, false, option_end);
                continue;
            }
            if arg == "--publish-all" {
                if raw_args
                    .get(i + 1)
                    .is_some_and(|value| is_dynamic_target_text(value))
                {
                    publication.unresolved = true;
                    publish_all_unresolved = true;
                    i = advance_option_cursor(i, true, option_end);
                } else {
                    publish_all = true;
                    i = advance_option_cursor(i, false, option_end);
                }
                continue;
            }
            if let Some(value) = arg.strip_prefix("--publish-all=") {
                match docker_boolean_value(value) {
                    Some(parsed) => publish_all = parsed,
                    None => {
                        publication.unresolved = true;
                        publish_all_unresolved = true;
                    }
                }
                i = advance_option_cursor(i, false, option_end);
                continue;
            }
            if !arg.contains('=') && DOCKER_RUN_VALUE_FLAGS.contains(&arg.as_str()) {
                i = advance_option_cursor(i, true, option_end);
                continue;
            }
            i = advance_option_cursor(i, false, option_end);
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let cluster = &arg[1..];
            let last_dynamic = last_dynamic_marker_offset(cluster);
            let mut consumes_next = false;
            for (pos, ch) in cluster.char_indices() {
                let rest_start = pos + ch.len_utf8();
                let rest = &cluster[rest_start..];
                match ch {
                    'p' => {
                        saw_publish = true;
                        if rest.is_empty() {
                            if let Some(value) = raw_args.get(i + 1) {
                                specs.push(value.clone());
                            }
                            consumes_next = true;
                        } else {
                            specs.push(rest.strip_prefix('=').unwrap_or(rest).to_string());
                        }
                        break;
                    }
                    'P' => {
                        if rest.is_empty() {
                            publish_all = true;
                            break;
                        }
                        if let Some(value) = rest.strip_prefix('=') {
                            match docker_boolean_value(value) {
                                Some(parsed) => publish_all = parsed,
                                None => {
                                    publication.unresolved = true;
                                    publish_all_unresolved = true;
                                }
                            }
                            break;
                        }
                        if last_dynamic.is_some_and(|offset| offset >= rest_start) {
                            publication.unresolved = true;
                            publish_all_unresolved = true;
                            break;
                        }
                        // Preserve cluster parsing for attached flags after `-P`.
                        publish_all = true;
                    }
                    'e' | 'u' | 'v' | 'w' | 'h' | 'l' | 'm' | 'a' | 'c' | 'H' => {
                        if rest.is_empty() {
                            consumes_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i = advance_option_cursor(i, consumes_next, option_end);
            continue;
        }
        // First non-option after `run` is the image; following args are container args.
        break;
    }

    let mut bind_explicit = Vec::new();
    let mut remote_explicit = Vec::new();
    let mut bind_ranges = Vec::new();
    let mut remote_ranges = Vec::new();
    for spec in specs {
        let spec = spec.split('/').next().unwrap_or(&spec);
        if is_dynamic_target_text(spec) {
            publication.unresolved = true;
        }
        let (fields, len, has_tail) = split_colon_fields(spec);
        if has_tail {
            continue;
        }
        if len >= 1 {
            collect_port_field(fields[len - 1].0, &mut remote_explicit, &mut remote_ranges);
        }
        if len >= 2 {
            collect_port_field(fields[len - 2].0, &mut bind_explicit, &mut bind_ranges);
        }
    }
    let bind_ranges = merge_port_ranges(bind_ranges);
    let remote_ranges = merge_port_ranges(remote_ranges);
    let range_ports =
        port_range_count(&bind_ranges).saturating_add(port_range_count(&remote_ranges));
    let finalize = |explicit: Vec<u16>, ranges: &[(u16, u16)], expanded: bool| {
        let mut ports = if expanded {
            expand_port_ranges(ranges)
        } else {
            compact_port_range_endpoints(ranges)
        };
        ports.extend(explicit);
        ports.sort_unstable();
        ports.dedup();
        ports
    };
    if consume_docker_port_budget(range_ports) {
        publication.bind = finalize(bind_explicit, &bind_ranges, true);
        publication.remote = finalize(remote_explicit, &remote_ranges, true);
    } else {
        // Budget exhausted or compact endpoint limit reached: explicitly
        // specified individual ports are still retained; only range expansion
        // degrades to bounded range endpoints while keeping listener evidence
        // instead of silently dropping it. Mark the publication truncated so
        // omitted interior ports stay policy-visible as unresolved.
        publication.truncated = true;
        publication.bind = finalize(bind_explicit, &bind_ranges, false);
        publication.remote = finalize(remote_explicit, &remote_ranges, false);
    }
    publication.listen = publish_all
        || publish_all_unresolved
        || saw_publish
        || !publication.remote.is_empty()
        || !publication.bind.is_empty();
    publication
}

fn ssh_option_value(spec: &str, name: &str) -> Option<String> {
    let (key, tokens) = split_ssh_option(spec)?;
    if key.eq_ignore_ascii_case(name) {
        let value = tokens.join(" ");
        if value.is_empty() {
            None
        } else {
            Some(value)
        }
    } else {
        None
    }
}

fn ssh_option_port(spec: &str) -> Option<u16> {
    let value = ssh_option_value(spec, "port")?;
    let token = value.split_whitespace().next()?;
    token.parse::<u16>().ok().filter(|port| *port > 0)
}

pub(super) fn ssh_pre_command_args(raw_args: &[String]) -> &[String] {
    let value_flags = value_flags_for("ssh");
    let mut operands = 0usize;
    let mut i = 0;
    let mut options_ended = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !options_ended && arg == "--" {
            options_ended = true;
            i += 1;
            continue;
        }
        if !options_ended && arg.starts_with('-') && arg != "-" {
            if arg.starts_with("--") {
                if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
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
                if short_option_takes_arg("ssh", ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        operands += 1;
        if operands == 2 {
            return &raw_args[..i];
        }
        i += 1;
    }
    raw_args
}

/// Inline SSH remote-command evidence: the shell text SSH forwards after the
/// destination and the SSH transport hosts (destination plus any `HostName`
/// override) for policy matching. Returns `None` when no inline remote command
/// is present. Jump hosts and network domains contributed only by the remote
/// command are intentionally not transport hosts.
pub(crate) struct SshRemoteInvocation {
    pub(crate) command: String,
    pub(crate) hosts: Vec<String>,
    pub(crate) unresolved_host: bool,
}

pub(crate) fn ssh_remote_invocation(raw_args: &[String]) -> Option<SshRemoteInvocation> {
    let prefix = ssh_pre_command_args(raw_args);
    if ssh_has_ambiguous_option(raw_args, prefix) {
        return Some(SshRemoteInvocation {
            command: String::new(),
            hosts: Vec::new(),
            unresolved_host: true,
        });
    }
    if prefix.len() >= raw_args.len() || ssh_suppresses_remote_command(raw_args) {
        return None;
    }
    let command = raw_args[prefix.len()..].join(" ");
    if command.is_empty() {
        return None;
    }
    let mut hosts = Vec::new();
    let mut seen = HashSet::new();
    let mut unresolved_host = ssh_config_has_unresolved_host(raw_args);
    let destinations = candidate_target_args("ssh", prefix);
    if destinations.is_empty() {
        unresolved_host = true;
    }
    for destination in destinations {
        match ssh_policy_host(destination) {
            Some(host) => push_unique_string(&mut hosts, &mut seen, host),
            None => unresolved_host = true,
        }
    }
    let template_host = hosts.first().cloned().unwrap_or_default();
    for hostname in ssh_config_hostnames_for("ssh", prefix) {
        let expanded = expand_ssh_hostname_template(&hostname, &template_host)
            .and_then(|host| ssh_policy_host(&host));
        match expanded {
            Some(host) => push_unique_string(&mut hosts, &mut seen, host),
            None => unresolved_host = true,
        }
    }
    Some(SshRemoteInvocation {
        command,
        hosts,
        unresolved_host,
    })
}

fn ssh_policy_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ssh_uri_rest = split_url_scheme(trimmed)
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("ssh"))
        .map(|(_, rest)| rest);
    let host = if let Some(rest) = ssh_uri_rest {
        let without_user = last_delimiter_outside_expansions(rest, b"@")
            .map(|at| &rest[at + 1..])
            .unwrap_or(rest);
        let authority = split_authority_without_expansions(without_user).host;
        let host = if authority.starts_with('[') {
            parse_host_port(authority).0
        } else if authority.matches(':').count() == 1 {
            authority
                .split_once(':')
                .map(|(host, _)| host)
                .unwrap_or(authority)
                .to_string()
        } else {
            parse_host_port(authority).0
        };
        decode_internal_markers(&host)
    } else {
        let without_user = last_delimiter_outside_expansions(trimmed, b"@")
            .map(|at| &trimmed[at + 1..])
            .unwrap_or(trimmed);
        decode_internal_markers(without_user)
    };
    let host = host.rsplit_once('@').map(|(_, host)| host).unwrap_or(&host);
    if host.is_empty()
        || host.chars().any(|ch| {
            ch.is_whitespace()
                || ch.is_control()
                || matches!(ch, '$' | '`' | '{' | '}' | '<' | '>' | '\\')
        })
    {
        return None;
    }
    // SSH config aliases need not be valid DNS hostnames and may include
    // delimiter characters (for example `prod_db`, `prod.`, `[::1]`, or
    // `prod:2222`); retain the complete static alias for policy matching.
    Some(host.to_ascii_lowercase())
}

fn ssh_config_has_unresolved_host(raw_args: &[String]) -> bool {
    let prefix = ssh_pre_command_args(raw_args);
    let value_flags = value_flags_for("ssh");
    let mut i = 0;
    let mut options_ended = false;
    while i < prefix.len() {
        let arg = &prefix[i];
        if !options_ended && arg == "--" {
            options_ended = true;
            i += 1;
            continue;
        }
        if !options_ended && arg.starts_with('-') && arg != "-" {
            if ssh_dynamic_text(arg) {
                return true;
            }
            if arg.starts_with("--") {
                if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                    if prefix
                        .get(i + 1)
                        .is_some_and(|value| ssh_dynamic_text(value))
                    {
                        return true;
                    }
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                if ch == 'o' {
                    let Some(spec) = prefix.get(i + 1) else {
                        return true;
                    };
                    if ssh_config_spec_has_unresolved_host(spec) {
                        return true;
                    }
                    i += 2;
                    continue;
                }
                let consumes_next = short_option_takes_arg("ssh", ch);
                if consumes_next
                    && prefix
                        .get(i + 1)
                        .is_some_and(|value| ssh_dynamic_text(value))
                {
                    return true;
                }
                i += if consumes_next { 2 } else { 1 };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'o' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        let Some(spec) = prefix.get(i + 1) else {
                            return true;
                        };
                        if ssh_config_spec_has_unresolved_host(spec) {
                            return true;
                        }
                    } else if ssh_config_spec_has_unresolved_host(&rest) {
                        return true;
                    }
                    break;
                }
                if short_option_takes_arg("ssh", ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            if consumes_next
                && prefix
                    .get(i + 1)
                    .is_some_and(|value| ssh_dynamic_text(value))
            {
                return true;
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    false
}

fn ssh_has_ambiguous_option(raw_args: &[String], prefix: &[String]) -> bool {
    let scope = if prefix.len() < raw_args.len() {
        prefix
    } else {
        raw_args
    };
    let value_flags = value_flags_for("ssh");
    let mut i = 0;
    let mut options_ended = false;
    while i < scope.len() {
        let arg = &scope[i];
        if !options_ended && arg == "--" {
            options_ended = true;
            i += 1;
            continue;
        }
        if !options_ended && arg.starts_with('-') && arg != "-" {
            if ssh_option_has_ambiguous_cluster(arg) {
                return true;
            }
            if arg.starts_with("--") {
                if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'o' {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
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
    false
}

fn ssh_option_has_ambiguous_cluster(arg: &str) -> bool {
    if !arg.starts_with('-') || arg == "-" {
        return false;
    }
    if arg.starts_with("--") {
        return ssh_dynamic_text(arg);
    }
    let Some(mut remaining) = arg.strip_prefix('-') else {
        return false;
    };
    while let Some(ch) = remaining.chars().next() {
        if matches!(ch, '$' | '`' | '{' | '}' | '<' | '>') {
            return true;
        }
        if ch == 'o' || short_option_takes_arg("ssh", ch) {
            return false;
        }
        remaining = &remaining[ch.len_utf8()..];
    }
    false
}

fn ssh_config_spec_has_unresolved_host(spec: &str) -> bool {
    let Some((key, tokens)) = split_ssh_option(spec) else {
        return true;
    };
    if ssh_dynamic_text(&key) {
        return true;
    }
    if tokens.iter().any(|token| ssh_dynamic_text(token)) {
        return true;
    }
    if key.eq_ignore_ascii_case("sessiontype") && ssh_session_type_value(&tokens).is_none() {
        return true;
    }
    key.eq_ignore_ascii_case("hostname") && ssh_policy_host(&tokens.join(" ")).is_none()
}

fn ssh_session_type_value(tokens: &[String]) -> Option<String> {
    if tokens.len() != 1 {
        return None;
    }
    let value = tokens[0].to_ascii_lowercase();
    matches!(value.as_str(), "none" | "subsystem" | "default").then_some(value)
}

fn ssh_dynamic_text(text: &str) -> bool {
    text.contains('$')
        || text.contains('`')
        || text.contains('{')
        || text.contains('}')
        || text.contains("<(")
        || text.contains(">(")
}

const MAX_SSH_HOSTNAME_TEMPLATE_BYTES: usize = 64 * 1024;

fn expand_ssh_hostname_template(value: &str, base_host: &str) -> Option<String> {
    let mut expanded_len = 0usize;
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            expanded_len = expanded_len.checked_add(ch.len_utf8())?;
            continue;
        }
        match chars.next()? {
            '%' => expanded_len = expanded_len.checked_add(1)?,
            'h' if !base_host.is_empty() => {
                expanded_len = expanded_len.checked_add(base_host.len())?;
            }
            _ => return None,
        }
    }
    if expanded_len == 0 || expanded_len > MAX_SSH_HOSTNAME_TEMPLATE_BYTES {
        return None;
    }
    if !crate::budget::try_consume_synthesis_budget(expanded_len) {
        return None;
    }
    let mut expanded = String::with_capacity(expanded_len);
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            expanded.push(ch);
            continue;
        }
        match chars.next()? {
            '%' => expanded.push('%'),
            'h' => expanded.push_str(base_host),
            _ => return None,
        }
    }
    Some(expanded)
}

fn ssh_suppresses_remote_command(raw_args: &[String]) -> bool {
    if ssh_config_has_unresolved_host(raw_args) {
        return false;
    }
    let prefix = ssh_pre_command_args(raw_args);
    let value_flags = value_flags_for("ssh");
    let mut session_type: Option<String> = None;
    let mut session_type_unknown = false;
    let mut i = 0;
    let mut options_ended = false;
    while i < prefix.len() {
        let arg = &prefix[i];
        if !options_ended && arg == "--" {
            options_ended = true;
            i += 1;
            continue;
        }
        if !options_ended && arg.starts_with('-') && arg != "-" {
            if arg.starts_with("--") {
                if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if matches!(ch, 's' | 'G' | 'N' | 'W' | 'O' | 'Q' | 'V' | 'Z') {
                    return true;
                }
                if ch == 'o' {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    let spec = if rest.is_empty() {
                        prefix.get(i + 1).map(String::as_str)
                    } else {
                        Some(rest.as_str())
                    };
                    if let Some(spec) = spec {
                        if session_type.is_none() && !session_type_unknown {
                            match split_ssh_option(spec) {
                                Some((key, tokens)) => {
                                    if ssh_dynamic_text(&key) {
                                        session_type_unknown = true;
                                    } else if key.eq_ignore_ascii_case("sessiontype") {
                                        if tokens.iter().any(|token| ssh_dynamic_text(token)) {
                                            session_type_unknown = true;
                                        } else if let Some(value) = ssh_session_type_value(&tokens)
                                        {
                                            session_type = Some(value);
                                        } else {
                                            session_type_unknown = true;
                                        }
                                    }
                                }
                                None => session_type_unknown = true,
                            }
                        }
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
    !session_type_unknown
        && matches!(
            session_type
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("none" | "subsystem")
        )
}

/// Extract the effective client-side SSH logging destination (`-E`), i.e. the
/// last one specified before the destination and remote command boundary.
/// Attached forms such as `-Esession.log` are recognized, while `-o` operands
/// and switches in the remote command are ignored.
pub(crate) fn ssh_log_targets(raw_args: &[String]) -> Vec<String> {
    let raw_args = ssh_pre_command_args(raw_args);
    let value_flags = value_flags_for("ssh");
    let mut target: Option<String> = None;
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
                if ch == 'E' {
                    if let Some(value) = raw_args.get(i + 1) {
                        if !value.is_empty() {
                            target = Some(value.clone());
                        }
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
                if ch == 'E' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(value) = raw_args.get(i + 1) {
                            if !value.is_empty() {
                                target = Some(value.clone());
                            }
                        }
                    } else {
                        target = Some(rest);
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
    target.into_iter().collect()
}

fn ssh_flag_port(value: &str) -> Option<u16> {
    value.parse::<u16>().ok().filter(|port| *port > 0)
}

fn ssh_option_port_unresolved(spec: &str) -> bool {
    ssh_option_value(spec, "port").is_some_and(|value| is_dynamic_target_text(&value))
}

/// Record an OpenSSH `Port` configuration value from `-o` for transfer clients
/// (`scp`/`sftp`). OpenSSH keeps the first obtained `Port` value from repeated
/// command-line options, so a dynamic first value consumes the slot as
/// unresolved rather than letting a later static `-o Port=...` hide it. These
/// `-o` options are forwarded ahead of the client's own `-P`/port setting, so a
/// configured port also takes precedence over `-P`.
fn capture_transfer_config_port(state: &mut TransferTransportPortState, spec: &str) {
    if !matches!(state, TransferTransportPortState::Unset) {
        return;
    }
    if let Some(port) = ssh_option_port(spec) {
        *state = TransferTransportPortState::Port(port);
    } else if ssh_option_port_unresolved(spec) {
        *state = TransferTransportPortState::Unresolved;
    }
}

fn ssh_uri_port_field(arg: &str) -> Option<&str> {
    let (scheme, rest) = split_url_scheme(arg)?;
    if !scheme.eq_ignore_ascii_case("ssh") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let host_part = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    if let Some(rest) = host_part.strip_prefix('[') {
        let (_, after) = rest.split_once(']')?;
        return after.strip_prefix(':');
    }
    let (host, port) = host_part.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some(port)
}

fn ssh_uri_port_unresolved(arg: &str) -> bool {
    ssh_uri_port_field(arg).is_some_and(is_dynamic_target_text)
}

/// Resolve the SSH transport port from the single initially unset port used
/// across `-p`, `-o Port=...`, and an `ssh://host:port` URI. The first valid
/// value obtained in encounter order wins, matching OpenSSH's first-value
/// semantics rather than per-class precedence or later overwrites; default 22.
///
/// An explicit port whose value is a dynamic shell expansion yields
/// `Unresolved` instead of silently falling back to the default: it consumes
/// the same first-value slot as a static port so later options cannot hide the
/// uncertainty. Static absence still resolves to `Unset` (default 22).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SshTransportPortState {
    Unset,
    Port(u16),
    Unresolved,
}

impl SshTransportPortState {
    fn set_port(&mut self, port: u16) {
        if matches!(self, Self::Unset) {
            *self = Self::Port(port);
        }
    }

    fn set_unresolved(&mut self) {
        if matches!(self, Self::Unset) {
            *self = Self::Unresolved;
        }
    }
}

/// Unresolved SSH transport marker recorded when an explicit `-p`, `-o Port`,
/// or `ssh://host:port` value could not be determined statically. The existing
/// unresolved-target path turns it into policy-visible `Effect::Unknown` while
/// avoiding a fabricated default port.
pub(super) const SSH_UNRESOLVED_PORT_MARKER: &str = "unknown.invalid/unresolved-ssh-port";

/// Unresolved SSH forwarding marker recorded when a `-L`/`-R`/`-D`/`-W`
/// forwarding field contains a dynamic port or destination. The existing
/// unresolved-target path turns it into policy-visible `Effect::Unknown` while
/// preserving statically known bind ports, forwarding destinations, host
/// evidence, and listener status.
pub(super) const SSH_UNRESOLVED_FORWARD_MARKER: &str = "unknown.invalid/unresolved-ssh-forward";

/// Unresolved transport marker recorded when an explicit rsync, scp, or sftp
/// transport port option has a dynamic value that cannot be determined
/// statically. The existing unresolved-target path turns it into
/// policy-visible `Effect::Unknown` while avoiding a fabricated default port.
pub(super) const TRANSFER_UNRESOLVED_PORT_MARKER: &str = "unknown.invalid/unresolved-transfer-port";

/// Unresolved DNS query port marker recorded when an explicit `dig`/`host`
/// `-p` or `nslookup` `-port=` option has a dynamic value. The existing
/// unresolved-target path turns it into policy-visible `Effect::Unknown` while
/// avoiding a fabricated default port 53.
pub(super) const DNS_UNRESOLVED_PORT_MARKER: &str = "unknown.invalid/unresolved-dns-port";

/// Unresolved listener-port marker recorded when an explicit server/listen
/// port option or operand has a dynamic value that cannot be determined
/// statically. The existing unresolved-target path turns it into
/// policy-visible `Effect::Unknown` while avoiding a fabricated default bind
/// port.
pub(super) const LISTENER_UNRESOLVED_PORT_MARKER: &str = "unknown.invalid/unresolved-listener-port";

/// Resolution of an explicit rsync, scp, or sftp transport port option.
///
/// Unlike OpenSSH `ssh`'s first-value-wins option parsing, these tools keep
/// the last option value. A dynamic value is retained as `Unresolved` so
/// callers suppress default ports instead of fabricating them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TransferTransportPortState {
    Unset,
    Port(u16),
    Unresolved,
}

pub(super) fn ssh_transport_port_state(raw_args: &[String]) -> SshTransportPortState {
    let raw_args = ssh_pre_command_args(raw_args);
    let value_flags = value_flags_for("ssh");
    let mut port = SshTransportPortState::Unset;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            if let Some(dest) = raw_args.get(i + 1) {
                if let Some(uri_port) = ssh_uri_port(dest) {
                    port.set_port(uri_port);
                } else if ssh_uri_port_unresolved(dest) {
                    port.set_unresolved();
                }
            }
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
                if ch == 'p' {
                    if let Some(value) = raw_args.get(i + 1) {
                        if let Some(found) = ssh_flag_port(value) {
                            port.set_port(found);
                        } else if is_dynamic_target_text(value) {
                            port.set_unresolved();
                        }
                    }
                    i += 2;
                    continue;
                }
                if ch == 'o' {
                    if let Some(spec) = raw_args.get(i + 1) {
                        if let Some(found) = ssh_option_port(spec) {
                            port.set_port(found);
                        } else if ssh_option_port_unresolved(spec) {
                            port.set_unresolved();
                        }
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
                if ch == 'p' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(value) = raw_args.get(i + 1) {
                            if let Some(found) = ssh_flag_port(value) {
                                port.set_port(found);
                            } else if is_dynamic_target_text(value) {
                                port.set_unresolved();
                            }
                        }
                    } else if let Some(found) = ssh_flag_port(&rest) {
                        port.set_port(found);
                    } else if is_dynamic_target_text(&rest) {
                        port.set_unresolved();
                    }
                    break;
                }
                if ch == 'o' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(spec) = raw_args.get(i + 1) {
                            if let Some(found) = ssh_option_port(spec) {
                                port.set_port(found);
                            } else if ssh_option_port_unresolved(spec) {
                                port.set_unresolved();
                            }
                        }
                    } else if let Some(found) = ssh_option_port(&rest) {
                        port.set_port(found);
                    } else if ssh_option_port_unresolved(&rest) {
                        port.set_unresolved();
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
        if let Some(found) = ssh_uri_port(arg) {
            port.set_port(found);
        } else if ssh_uri_port_unresolved(arg) {
            port.set_unresolved();
        }
        i += 1;
    }
    port
}

#[cfg(test)]
pub(super) fn ssh_transport_port(raw_args: &[String]) -> u16 {
    match ssh_transport_port_state(raw_args) {
        SshTransportPortState::Port(port) => port,
        _ => 22,
    }
}

fn ssh_uri_port(arg: &str) -> Option<u16> {
    let (scheme, _) = split_url_scheme(arg)?;
    if !scheme.eq_ignore_ascii_case("ssh") {
        return None;
    }
    parse_url_host_port(arg)
        .and_then(|(_, port)| port)
        .filter(|port| *port > 0)
}

#[cfg(test)]
pub(super) fn ssh_config_hostnames(raw_args: &[String]) -> Vec<String> {
    ssh_config_hostnames_for("ssh", raw_args)
}

/// Extract OpenSSH `HostName` configuration overrides for `ssh` or the
/// transfer clients that forward `-o` options to it (`scp`/`sftp`).
pub(super) fn ssh_config_hostnames_for(name: &str, raw_args: &[String]) -> Vec<String> {
    let raw_args = if name == "ssh" {
        ssh_pre_command_args(raw_args)
    } else {
        raw_args
    };
    let value_flags = value_flags_for(name);
    let mut hostnames = Vec::new();
    let mut hostnames_seen = HashSet::new();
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
                if ch == 'o' {
                    let hostname = raw_args
                        .get(i + 1)
                        .and_then(|spec| ssh_option_value(spec, "hostname"));
                    if let Some(hostname) = hostname {
                        push_unique_string(&mut hostnames, &mut hostnames_seen, hostname);
                    }
                    i += 2;
                    continue;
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
                if ch == 'o' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        let hostname = raw_args
                            .get(i + 1)
                            .and_then(|spec| ssh_option_value(spec, "hostname"));
                        if let Some(hostname) = hostname {
                            push_unique_string(&mut hostnames, &mut hostnames_seen, hostname);
                        }
                    } else if let Some(hostname) = ssh_option_value(&rest, "hostname") {
                        push_unique_string(&mut hostnames, &mut hostnames_seen, hostname);
                    }
                    break;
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
    hostnames
}

fn push_ssh_jump_spec(jumps: &mut Vec<String>, jumps_seen: &mut HashSet<String>, spec: &str) {
    let bytes = spec.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(spec);
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        if bytes[index] == b',' {
            let entry = spec[start..index].trim();
            if !entry.is_empty() && !entry.eq_ignore_ascii_case("none") {
                push_unique_string(jumps, jumps_seen, entry.to_string());
            }
            start = index + 1;
        }
        index += 1;
    }
    let entry = spec[start..].trim();
    if !entry.is_empty() && !entry.eq_ignore_ascii_case("none") {
        push_unique_string(jumps, jumps_seen, entry.to_string());
    }
}

fn collect_ssh_jump_destinations(
    tool: &str,
    raw_args: &[String],
    jumps: &mut Vec<String>,
    jumps_seen: &mut HashSet<String>,
) {
    let value_flags = value_flags_for(tool);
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
                if ch == 'J' {
                    if let Some(spec) = raw_args.get(i + 1) {
                        push_ssh_jump_spec(jumps, jumps_seen, spec);
                    }
                    i += 2;
                    continue;
                }
                if ch == 'o' {
                    if let Some(spec) = raw_args.get(i + 1) {
                        if let Some(value) = ssh_option_value(spec, "proxyjump") {
                            push_ssh_jump_spec(jumps, jumps_seen, &value);
                        }
                    }
                    i += 2;
                    continue;
                }
                i += if short_option_takes_arg(tool, ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'J' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(spec) = raw_args.get(i + 1) {
                            push_ssh_jump_spec(jumps, jumps_seen, spec);
                        }
                    } else {
                        push_ssh_jump_spec(jumps, jumps_seen, &rest);
                    }
                    break;
                }
                if ch == 'o' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(spec) = raw_args.get(i + 1) {
                            if let Some(value) = ssh_option_value(spec, "proxyjump") {
                                push_ssh_jump_spec(jumps, jumps_seen, &value);
                            }
                        }
                    } else if let Some(value) = ssh_option_value(&rest, "proxyjump") {
                        push_ssh_jump_spec(jumps, jumps_seen, &value);
                    }
                    break;
                }
                if short_option_takes_arg(tool, ch) {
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
}

pub(super) fn ssh_jump_destinations(raw_args: &[String]) -> Vec<String> {
    let raw_args = ssh_pre_command_args(raw_args);
    let mut jumps = Vec::new();
    let mut jumps_seen = HashSet::new();
    collect_ssh_jump_destinations("ssh", raw_args, &mut jumps, &mut jumps_seen);
    jumps
}

/// Return true when an rsync remote-shell command token names OpenSSH `ssh`,
/// including absolute, relative, or bare command paths.
fn is_ssh_command_token(token: &str) -> bool {
    token.rsplit('/').next() == Some("ssh")
}

/// Tokenize an rsync remote-shell command and keep it only when it invokes
/// OpenSSH `ssh`. Non-SSH remote shells such as `rsh` must not have their
/// option operands interpreted as SSH jump or transport options.
fn ssh_rsh_tokens(rsh: &str) -> Option<Vec<String>> {
    let tokens = tokenize_rsync_rsh_value(rsh)?;
    let (command, _) = tokens.split_first()?;
    if !is_ssh_command_token(command) {
        return None;
    }
    Some(tokens)
}

/// Tokenize an rsync remote-shell command using rsync's own grammar.
///
/// rsync splits only on spaces (not general whitespace), preserves spaces
/// inside single/double quotes, doubles a quote character to include it in a
/// quoted token, and treats backslashes literally (unlike OpenSSH config
/// parsing).  A trailing backslash is therefore an ordinary token character,
/// not an escape error that would erase transport evidence.
fn tokenize_rsync_rsh_value(value: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                if chars.peek() == Some(&q) {
                    current.push(q);
                    chars.next();
                } else {
                    quote = None;
                }
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            ' ' => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '"' | '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            other => {
                current.push(other);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_token {
        tokens.push(current);
    }
    Some(tokens)
}

fn push_rsync_rsh_jumps(rsh: &str, jumps: &mut Vec<String>, jumps_seen: &mut HashSet<String>) {
    let Some(tokens) = ssh_rsh_tokens(rsh) else {
        return;
    };
    collect_ssh_jump_destinations("ssh", &tokens[1..], jumps, jumps_seen);
}

fn rsync_rsh_ssh_port_state(rsh: &str) -> TransferTransportPortState {
    let Some(tokens) = ssh_rsh_tokens(rsh) else {
        return TransferTransportPortState::Unset;
    };
    match ssh_transport_port_state(&tokens[1..]) {
        SshTransportPortState::Port(port) => TransferTransportPortState::Port(port),
        SshTransportPortState::Unresolved => TransferTransportPortState::Unresolved,
        SshTransportPortState::Unset => TransferTransportPortState::Unset,
    }
}

/// Extract OpenSSH `HostName` overrides carried by rsync's effective `-e`/`--rsh`
/// command. The last remote-shell option wins, and non-SSH shells contribute no
/// SSH configuration hosts.
fn rsync_rsh_ssh_hostnames(rsh: &str) -> Vec<String> {
    let Some(tokens) = ssh_rsh_tokens(rsh) else {
        return Vec::new();
    };
    ssh_config_hostnames_for("ssh", &tokens[1..])
}

/// Select the effective (last) rsync `-e`/`--rsh` value in one pass over the
/// command line. Callers parse only that final value so a large superseded
/// remote-shell option cannot leave retained capacity that is repeatedly
/// cleared for every later replacement.
fn rsync_effective_rsh(raw_args: &[String]) -> Option<String> {
    let value_flags = value_flags_for("rsync");
    let mut effective = None;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some(value) = arg.strip_prefix("--rsh=") {
            effective = Some(value.to_string());
            i += 1;
            continue;
        }
        if arg == "--rsh" {
            if let Some(value) = raw_args.get(i + 1) {
                effective = Some(value.clone());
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
                if ch == 'e' {
                    if let Some(value) = raw_args.get(i + 1) {
                        effective = Some(value.clone());
                    }
                    i += 2;
                    continue;
                }
                i += if short_option_takes_arg("rsync", ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'e' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(value) = raw_args.get(i + 1) {
                            effective = Some(value.clone());
                        }
                    } else {
                        effective = Some(rest);
                    }
                    break;
                }
                if short_option_takes_arg("rsync", ch) {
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
    effective
}

/// `rsync` has no `-J`/`ProxyJump` option of its own; jump hops only apply
/// when carried by the effective (last) `-e`/`--rsh` remote shell, matching
/// rsync's option semantics.
fn rsync_ssh_jump_destinations(raw_args: &[String]) -> Vec<String> {
    let Some(rsh) = rsync_effective_rsh(raw_args) else {
        return Vec::new();
    };
    let mut jumps = Vec::new();
    let mut jumps_seen = HashSet::new();
    push_rsync_rsh_jumps(&rsh, &mut jumps, &mut jumps_seen);
    jumps
}

/// Extract the SSH transport port configured by rsync's `-e`/`--rsh` shell.
/// The last remote-shell option wins, matching rsync's option semantics; a
/// dynamic port remains unresolved rather than falling back to 22.
pub(super) fn rsync_ssh_transport_port_state(raw_args: &[String]) -> TransferTransportPortState {
    rsync_effective_rsh(raw_args).map_or(TransferTransportPortState::Unset, |rsh| {
        rsync_rsh_ssh_port_state(&rsh)
    })
}

/// Extract OpenSSH `HostName` overrides configured by rsync's `-e`/`--rsh`
/// shell. Only the effective (last) remote-shell command contributes, and
/// non-SSH remote shells leave no SSH hostname evidence.
pub(super) fn rsync_ssh_config_hostnames(raw_args: &[String]) -> Vec<String> {
    rsync_effective_rsh(raw_args).map_or_else(Vec::new, |rsh| rsync_rsh_ssh_hostnames(&rsh))
}

/// Retain jump destinations for clients that consume OpenSSH jump options:
/// `ssh`, `scp`, and `sftp` accept `-J`/`-o ProxyJump`; `rsync` only through
/// its `-e`/`--rsh` command. `scp`/`sftp` have no remote-command boundary, so
/// their own option arity is scanned across the full command line.
pub(super) fn jump_destinations_for(name: &str, raw_args: &[String]) -> Vec<String> {
    match name {
        "ssh" => ssh_jump_destinations(raw_args),
        "scp" | "sftp" => {
            let mut jumps = Vec::new();
            let mut jumps_seen = HashSet::new();
            collect_ssh_jump_destinations(name, raw_args, &mut jumps, &mut jumps_seen);
            jumps
        }
        "rsync" => rsync_ssh_jump_destinations(raw_args),
        _ => Vec::new(),
    }
}

pub(super) fn socat_listen_ports(positional: &[String]) -> Vec<u16> {
    socat_listen_scan(positional).0
}

/// Extract static `TCP-LISTEN`/`UDP-LISTEN` bind ports from socat operands and
/// report whether any listen endpoint has a dynamic port field.
pub(super) fn socat_listen_scan(positional: &[String]) -> (Vec<u16>, bool) {
    let mut ports = Vec::new();
    let mut ports_seen = HashSet::new();
    let mut unresolved = false;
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
                    let port_field = rest.rsplit(':').next().unwrap_or("");
                    if let Ok(port) = port_field.parse::<u16>() {
                        if port == 0 {
                            unresolved = true;
                        } else {
                            push_unique_port(&mut ports, &mut ports_seen, port);
                        }
                    } else if is_dynamic_target_text(port_field) {
                        unresolved = true;
                    }
                }
            }
        }
    }
    (ports, unresolved)
}

#[derive(Default)]
struct SshForwardCollector {
    bind: Vec<u16>,
    bind_seen: HashSet<u16>,
    remote: Vec<u16>,
    remote_seen: HashSet<u16>,
    hosts: Vec<String>,
    hosts_seen: HashSet<String>,
    unresolved: bool,
}

pub(super) struct SshForwardScan {
    pub(super) bind: Vec<u16>,
    pub(super) remote: Vec<u16>,
    pub(super) hosts: Vec<String>,
    pub(super) unresolved: bool,
}

impl SshForwardCollector {
    fn push_bind(&mut self, port: u16) {
        if port == 0 {
            // OpenSSH allocates a dynamic remote listening port for `-R 0`
            // and lets the OS select an ephemeral local bind for `-L 0` /
            // `-D 0`; port zero is never a definite forwarding bind.
            self.mark_unresolved();
            return;
        }
        push_unique_port(&mut self.bind, &mut self.bind_seen, port);
    }

    fn mark_unresolved(&mut self) {
        self.unresolved = true;
    }

    fn push_remote(&mut self, port: u16) {
        push_unique_port(&mut self.remote, &mut self.remote_seen, port);
    }

    fn push_host_unique(&mut self, host: &str) {
        if !self.hosts_seen.contains(host) {
            self.hosts_seen.insert(host.to_string());
            self.hosts.push(host.to_string());
        }
    }

    fn push_host(&mut self, host: &str) {
        // Destination hosts have historically been appended without dedup;
        // mirror every entry in the membership set to preserve later checks.
        let owned = host.to_string();
        self.hosts_seen.insert(owned.clone());
        self.hosts.push(owned);
    }
}

pub(super) fn scan_ssh_forward_ports(raw_args: &[String]) -> SshForwardScan {
    let raw_args = ssh_pre_command_args(raw_args);
    let value_flags = value_flags_for("ssh");
    let mut collector = SshForwardCollector::default();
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
                if ch == 'o' {
                    if let Some(spec) = raw_args.get(i + 1) {
                        apply_ssh_option(spec, &mut collector);
                    }
                    i += 2;
                    continue;
                }
                if matches!(ch, 'L' | 'R' | 'D' | 'W') {
                    if let Some(spec) = raw_args.get(i + 1) {
                        apply_ssh_forward(ch, spec, &mut collector);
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
                if ch == 'o' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(spec) = raw_args.get(i + 1) {
                            apply_ssh_option(spec, &mut collector);
                        }
                    } else {
                        apply_ssh_option(&rest, &mut collector);
                    }
                    break;
                }
                if matches!(ch, 'L' | 'R' | 'D' | 'W') {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(spec) = raw_args.get(i + 1) {
                            apply_ssh_forward(ch, spec, &mut collector);
                        }
                    } else {
                        apply_ssh_forward(ch, &rest, &mut collector);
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
    SshForwardScan {
        bind: collector.bind,
        remote: collector.remote,
        hosts: collector.hosts,
        unresolved: collector.unresolved,
    }
}

#[cfg(test)]
pub(super) fn ssh_forward_ports(raw_args: &[String]) -> (Vec<u16>, Vec<u16>, Vec<String>) {
    let scan = scan_ssh_forward_ports(raw_args);
    (scan.bind, scan.remote, scan.hosts)
}

/// Tokenize an OpenSSH configuration value, honoring quotes and escapes.
///
/// Matching OpenSSH's `argv_split`, an unquoted `#` at the start of a token
/// begins a comment and ends tokenization, while `#` inside a token or quotes
/// is preserved literally.
#[cfg(test)]
fn tokenize_ssh_config_value(value: &str) -> Vec<String> {
    tokenize_ssh_config_value_checked(value).unwrap_or_default()
}

fn tokenize_ssh_config_value_checked(value: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if escaped {
                current.push(ch);
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '#' if !in_token => break,
            '"' | '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            '\\' => {
                let next = chars.next()?;
                current.push(next);
                in_token = true;
            }
            ch if ch.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            ch => {
                current.push(ch);
                in_token = true;
            }
        }
    }
    if quote.is_some() || escaped {
        return None;
    }
    if in_token {
        tokens.push(current);
    }
    Some(tokens)
}

fn split_ssh_option(spec: &str) -> Option<(String, Vec<String>)> {
    let spec = spec.trim_start();
    let (key, rest_spec) = parse_ssh_config_keyword(spec)?;
    let rest = rest_spec.trim_start();
    let value = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let tokens = tokenize_ssh_config_value_checked(value)?;
    if tokens.is_empty() || tokens.iter().all(|token| token.is_empty()) {
        return None;
    }
    Some((key, tokens))
}

fn parse_ssh_config_keyword(spec: &str) -> Option<(String, &str)> {
    let spec = spec.trim_start();
    if spec.starts_with('#') {
        return None;
    }
    let mut key = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut saw_quoted = false;
    let mut skipped_leading_equals = false;
    let mut iter = spec.char_indices().peekable();
    while let Some((index, ch)) = iter.next() {
        if let Some(open_quote) = quote {
            if escaped {
                key.push(ch);
                escaped = false;
            } else if ch == '\\' && open_quote == '"' {
                escaped = true;
            } else if ch == open_quote {
                if key.is_empty() {
                    return None;
                }
                return Some((key, &spec[index + ch.len_utf8()..]));
            } else {
                key.push(ch);
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                saw_quoted = true;
            }
            '\\' => {
                if let Some((_, next)) = iter.next() {
                    key.push(next);
                }
            }
            '=' => {
                if key.is_empty() && !saw_quoted && !skipped_leading_equals {
                    skipped_leading_equals = true;
                    continue;
                }
                if key.is_empty() {
                    return None;
                }
                return Some((key, &spec[index..]));
            }
            ch if ch.is_whitespace() => {
                if key.is_empty() && !saw_quoted {
                    return None;
                }
                if key.is_empty() {
                    return None;
                }
                return Some((key, &spec[index..]));
            }
            ch => key.push(ch),
        }
    }
    if quote.is_some() || key.is_empty() {
        return None;
    }
    Some((key, ""))
}

fn ssh_option_is_forward(spec: &str) -> bool {
    split_ssh_option(spec)
        .map(|(key, _)| {
            matches!(
                key.to_ascii_lowercase().as_str(),
                "localforward" | "remoteforward" | "dynamicforward"
            )
        })
        .unwrap_or(false)
}

fn apply_ssh_option(spec: &str, collector: &mut SshForwardCollector) {
    let Some((key, tokens)) = split_ssh_option(spec) else {
        return;
    };
    match key.to_ascii_lowercase().as_str() {
        "localforward" | "remoteforward" => {
            let Some(listen) = tokens.first() else {
                return;
            };
            let combined = match tokens.get(1) {
                Some(destination) => format!("{listen}:{destination}"),
                None if key.eq_ignore_ascii_case("remoteforward") => listen.to_string(),
                None if listen.contains(':') => listen.to_string(),
                None => return,
            };
            let option = if key.eq_ignore_ascii_case("localforward") {
                'L'
            } else {
                'R'
            };
            apply_ssh_forward(option, &combined, collector);
        }
        "dynamicforward" => {
            if let Some(listen) = tokens.first() {
                apply_ssh_forward('D', listen, collector);
            }
        }
        _ => {}
    }
}

fn is_unix_socket_path(field: &str) -> bool {
    // OpenSSH marks a forwarding field as a Unix-domain socket path whenever
    // it contains a slash, which also disambiguates relative paths such as
    // `run/service.sock` from bare hostnames and `host:port` destinations.
    field.trim().contains('/')
}

fn ssh_forward_port(field: &str, collector: &mut SshForwardCollector) -> Option<u16> {
    match field.trim().parse::<u16>() {
        Ok(port) => Some(port),
        Err(_) => {
            if is_dynamic_target_text(field) {
                collector.mark_unresolved();
            }
            None
        }
    }
}

fn ssh_forward_host_field(field: &str, collector: &mut SshForwardCollector) {
    if is_dynamic_target_text(field) {
        collector.mark_unresolved();
    }
}

fn apply_ssh_forward(option: char, spec: &str, collector: &mut SshForwardCollector) {
    let (fields, len, has_tail) = split_colon_fields(spec);
    if has_tail {
        return;
    }
    let field_values = fields.map(|(field, _)| field);
    let fields = &field_values[..len];
    if option == 'W' {
        if fields.len() >= 2 {
            let host_field = fields[fields.len() - 2];
            ssh_forward_host_field(host_field, collector);
            let host = host_field.trim_matches(['[', ']']);
            if !host.is_empty() {
                collector.push_host_unique(host);
            }
            if let Some(port) = ssh_forward_port(fields[fields.len() - 1], collector) {
                collector.push_remote(port);
            }
        } else if let Some(field) = fields.first() {
            if is_dynamic_target_text(field) {
                collector.mark_unresolved();
            }
        }
        return;
    }
    if option == 'D' {
        if let Some(field) = fields.last() {
            if let Some(port) = ssh_forward_port(field, collector) {
                collector.push_bind(port);
            }
        }
        for field in &fields[..fields.len().saturating_sub(1)] {
            ssh_forward_host_field(field, collector);
        }
    } else if fields.len() >= 2
        && fields
            .last()
            .is_some_and(|field| is_unix_socket_path(field))
    {
        for field in &fields[..fields.len() - 2] {
            ssh_forward_host_field(field, collector);
        }
        if let Some(field) = fields.get(fields.len() - 2) {
            if let Some(port) = ssh_forward_port(field, collector) {
                collector.push_bind(port);
            }
        }
        if let Some(field) = fields.last() {
            ssh_forward_host_field(field, collector);
        }
    } else if fields.len() >= 3 {
        for field in &fields[..fields.len() - 3] {
            ssh_forward_host_field(field, collector);
        }
        if let Some(port) = ssh_forward_port(fields[fields.len() - 3], collector) {
            collector.push_bind(port);
        }
        let host_field = fields[fields.len() - 2];
        ssh_forward_host_field(host_field, collector);
        let host = host_field.trim_matches(['[', ']']);
        if !host.is_empty() {
            collector.push_host(host);
        }
        if let Some(port) = ssh_forward_port(fields[fields.len() - 1], collector) {
            collector.push_remote(port);
        }
    } else if fields.len() == 2 {
        if let Some(port) = ssh_forward_port(fields[0], collector) {
            collector.push_bind(port);
            if let Some(port) = ssh_forward_port(fields[1], collector) {
                collector.push_remote(port);
            }
        } else if let Some(port) = ssh_forward_port(fields[1], collector) {
            collector.push_bind(port);
        }
    } else if fields.len() == 1 {
        if let Some(port) = ssh_forward_port(fields[0], collector) {
            collector.push_bind(port);
        }
    }
}

/// Extract the positional port operand of `python -m http.server`, skipping
/// options and their values. A dynamic port operand is returned as-is so
/// callers can retain listener uncertainty instead of fabricating the default.
fn python_http_server_port(raw_args: &[String]) -> Option<&str> {
    let start = raw_args.iter().position(|arg| arg == "http.server")? + 1;
    let mut options_ended = false;
    let mut index = start;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        if !options_ended {
            if arg == "--" {
                options_ended = true;
                index += 1;
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                if arg[1..]
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_digit() || ch == '_')
                {
                    // A negative-looking integer token is an explicit port
                    // operand for `int()`, not an `http.server` option.
                    return Some(arg);
                }
                if arg.contains('=') {
                    index += 1;
                    continue;
                }
                let takes_value = matches!(
                    arg,
                    "-b" | "--bind"
                        | "-d"
                        | "--directory"
                        | "-p"
                        | "--protocol"
                        | "--tls-cert"
                        | "--tls-key"
                        | "--tls-password-file"
                );
                index += if takes_value { 2 } else { 1 };
                continue;
            }
        }
        return Some(arg);
    }
    None
}

/// Parse a Python `int()` base-10 port operand as `http.server` receives it:
/// surrounding whitespace and single underscores between digits are accepted,
/// while negative values, hex prefixes, malformed underscores, and out-of-range
/// values are not definite static ports.
fn parse_python_port_operand(value: &str) -> Option<u16> {
    let trimmed = value.trim();
    let digits = trimmed.strip_prefix('+').unwrap_or(trimmed);
    if digits.is_empty() || digits.starts_with('-') {
        return None;
    }
    let mut result: u32 = 0;
    let mut saw_digit = false;
    let mut previous_was_digit = false;
    for ch in digits.chars() {
        if ch == '_' {
            if !previous_was_digit {
                return None;
            }
            previous_was_digit = false;
            continue;
        }
        let digit = ch.to_digit(10)?;
        result = result.checked_mul(10)?.checked_add(digit)?;
        if result > u32::from(u16::MAX) {
            return None;
        }
        saw_digit = true;
        previous_was_digit = true;
    }
    if !saw_digit || !previous_was_digit {
        return None;
    }
    u16::try_from(result).ok()
}

struct TcpsvdArgs<'a> {
    port: Option<&'a str>,
    program: Option<&'a str>,
    help: bool,
}

/// Parse `tcpsvd`/`udpsvd` (`IP PORT PROG`) operands, honoring clustered
/// short options and their arguments. `-h` selects reverse hostname lookup
/// rather than help, while BusyBox's `--help` exits without running `PROG`.
fn parse_tcpsvd_args(raw_args: &[String]) -> TcpsvdArgs<'_> {
    let mut parsed = TcpsvdArgs {
        port: None,
        program: None,
        help: false,
    };
    let mut options_ended = false;
    let mut operands = 0usize;
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        if !options_ended {
            if arg == "--" {
                options_ended = true;
                index += 1;
                continue;
            }
            if arg == "--help" {
                parsed.help = true;
                index += 1;
                continue;
            }
            if arg.starts_with("--") {
                index += 1;
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                let mut chars = arg[1..].chars().peekable();
                let mut consumes_next = false;
                while let Some(ch) = chars.next() {
                    if matches!(ch, 'c' | 'C' | 'b' | 'u' | 'l' | 'i' | 't' | 'T') {
                        consumes_next = chars.peek().is_none();
                        break;
                    }
                }
                index += if consumes_next { 2 } else { 1 };
                continue;
            }
        }
        // BusyBox `getopt` stops option parsing at the first non-option
        // operand; later `--help`/`-` tokens belong to `PROG` or its args.
        options_ended = true;
        match operands {
            0 => {}
            1 => parsed.port = Some(arg),
            2 => parsed.program = Some(arg),
            _ => {}
        }
        operands += 1;
        index += 1;
    }
    parsed
}

pub(crate) fn tcpsvd_program_operand(raw_args: &[String]) -> Option<&str> {
    let parsed = parse_tcpsvd_args(raw_args);
    if parsed.help {
        None
    } else {
        parsed.program
    }
}

fn record_gunicorn_bind_value(
    value: &str,
    ports: &mut Vec<u16>,
    ports_seen: &mut HashSet<u16>,
) -> bool {
    let mut unresolved = false;
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty()
            || entry.starts_with("unix:")
            || entry.starts_with("fd://")
            || entry.starts_with("abstract:")
        {
            continue;
        }
        let port_field = if entry.starts_with('[') {
            entry.rsplit_once("]:").map(|(_, port)| port)
        } else {
            entry.rsplit_once(':').map(|(_, port)| port).or(Some(entry))
        };
        match port_field {
            Some(field) if !field.is_empty() => {
                if let Ok(port) = field.parse::<u16>() {
                    if port == 0 {
                        unresolved = true;
                    } else {
                        push_nonzero_port(ports, ports_seen, port);
                    }
                } else if is_dynamic_target_text(field) {
                    unresolved = true;
                }
            }
            _ => {}
        }
    }
    unresolved
}

/// Extract static bind ports from gunicorn `-b`/`--bind` values and report
/// whether any bind address has a dynamic port field.
fn gunicorn_bind_ports(raw_args: &[String]) -> (Vec<u16>, bool) {
    let mut ports = Vec::new();
    let mut ports_seen = HashSet::new();
    let mut unresolved = false;
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        let value = if let Some(value) = arg.strip_prefix("--bind=") {
            index += 1;
            Some(value)
        } else if arg == "--bind" || arg == "-b" {
            let value = raw_args.get(index + 1).map(String::as_str);
            index += if value.is_some() { 2 } else { 1 };
            value
        } else if let Some(value) = arg.strip_prefix("-b") {
            if !value.is_empty() {
                index += 1;
                Some(value)
            } else {
                index += 1;
                None
            }
        } else {
            index += 1;
            None
        };
        if let Some(value) = value {
            unresolved |= record_gunicorn_bind_value(value, &mut ports, &mut ports_seen);
        }
    }
    (ports, unresolved)
}

pub(super) fn has_explicit_rsync_daemon_port(raw_args: &[String]) -> bool {
    let value_flags = value_flags_for("rsync");
    let mut index = 0usize;
    while index < raw_args.len() {
        let raw_arg = &raw_args[index];
        if raw_arg == "--" {
            break;
        }
        if let Some((flag, value)) = raw_arg.split_once('=') {
            if flag == "--port" && matches!(parse_port_value(value), Some(port) if port > 0) {
                return true;
            }
            index += 1;
            continue;
        }
        if raw_arg == "--port" {
            if raw_args
                .get(index + 1)
                .and_then(|value| parse_port_value(value))
                .is_some_and(|port| port > 0)
            {
                return true;
            }
            index += 2;
            continue;
        }
        if raw_arg.starts_with("--") {
            index += if long_option_takes_value("rsync", value_flags, raw_arg) {
                2
            } else {
                1
            };
            continue;
        }
        if raw_arg.starts_with('-') && raw_arg != "-" {
            let mut chars = raw_arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if short_option_takes_arg("rsync", ch) {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                    }
                    break;
                }
            }
            index += if consumes_next { 2 } else { 1 };
            continue;
        }
        index += 1;
    }
    false
}

pub(super) fn extract_ports(
    _flags: &[String],
    positional: &[String],
    raw_args: &[String],
    name: &str,
    listen: bool,
) -> (Vec<u16>, TransferTransportPortState, bool, bool) {
    let raw_args = if name == "ssh" {
        ssh_pre_command_args(raw_args)
    } else {
        raw_args
    };
    // `tcpsvd`/`udpsvd` stop option parsing at their first operand and own
    // port extraction through `parse_tcpsvd_args`; never scan the delegated
    // program's flags or arguments as supervisor ports or candidates.
    let supervisor = matches!(name, "tcpsvd" | "udpsvd");
    let scan_args: &[String] = if supervisor { &raw_args[..0] } else { raw_args };
    let git_operands;
    let candidates: Vec<&str> = if supervisor {
        Vec::new()
    } else if name == "git" {
        git_operands = super::git_remote_operands(raw_args);
        git_operands.iter().map(String::as_str).collect()
    } else {
        candidate_target_args(name, raw_args)
    };
    let value_flags = if name == "docker" {
        docker_value_flags(raw_args)
    } else {
        value_flags_for(name)
    };
    let mut has_port_flag = false;
    let transfer_tool = matches!(name, "rsync" | "scp" | "sftp");
    let transfer_config_tool = matches!(name, "scp" | "sftp");
    let dns_tool = matches!(name, "dig" | "host" | "nslookup");
    let mut transfer_config_port = TransferTransportPortState::Unset;
    let mut extraction = PortExtraction::new();

    let mut raw_index = 0;
    while raw_index < scan_args.len() {
        let raw_arg = &raw_args[raw_index];
        let canonical;
        let arg = if name == "curl" {
            canonical = canonical_curl_option(raw_arg);
            canonical.as_ref()
        } else {
            raw_arg.as_str()
        };
        if arg == "--" {
            break;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if matches!(flag, "--port" | "--dport" | "--sport") {
                has_port_flag = true;
                record_port_option_value(
                    value,
                    transfer_tool,
                    dns_tool,
                    listen && flag == "--port",
                    &mut extraction,
                );
                raw_index += 1;
                continue;
            }
        }
        if matches!(arg, "--port" | "--dport" | "--sport") {
            has_port_flag = true;
            if let Some(value) = raw_args.get(raw_index + 1) {
                record_port_option_value(
                    value,
                    transfer_tool,
                    dns_tool,
                    listen && arg == "--port",
                    &mut extraction,
                );
            }
            raw_index += 2;
            continue;
        }
        if name == "nslookup" {
            if let Some(value) = arg
                .strip_prefix("-port=")
                .or_else(|| arg.strip_prefix("-po="))
            {
                has_port_flag = true;
                record_port_option_value(value, transfer_tool, dns_tool, false, &mut extraction);
                raw_index += 1;
                continue;
            }
        }
        if arg.starts_with("--") {
            if long_option_takes_value(name, value_flags, raw_arg) {
                raw_index += 2;
            } else {
                raw_index += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if name == "curl" {
                let consumes_next = walk_curl_short_cluster(arg, &mut || {});
                raw_index += if consumes_next { 2 } else { 1 };
                continue;
            }
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                if short_option_takes_arg(name, ch) {
                    if short_port_flag(name, ch) {
                        has_port_flag = true;
                        if let Some(value) = raw_args.get(raw_index + 1) {
                            record_port_option_value(
                                value,
                                transfer_tool,
                                dns_tool,
                                listen,
                                &mut extraction,
                            );
                        }
                    } else if transfer_config_tool && ch == 'o' {
                        if let Some(value) = raw_args.get(raw_index + 1) {
                            capture_transfer_config_port(&mut transfer_config_port, value);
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
            let mut config_value = None;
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
                    } else if transfer_config_tool && ch == 'o' {
                        if rest.is_empty() {
                            if let Some(value) = raw_args.get(raw_index + 1) {
                                config_value = Some(value.clone());
                            }
                            consumes_next = true;
                        } else {
                            config_value = Some(rest);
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
                record_port_option_value(&value, transfer_tool, dns_tool, listen, &mut extraction);
            }
            if let Some(value) = config_value {
                capture_transfer_config_port(&mut transfer_config_port, &value);
            }
            raw_index += if consumes_next { 2 } else { 1 };
            continue;
        }
        raw_index += 1;
    }

    let PortExtraction {
        mut ports,
        mut ports_seen,
        transfer_flag_port,
        unresolved_dns_port,
        mut unresolved_listener_port,
    } = extraction;

    for arg in &candidates {
        if has_url_scheme(arg) {
            if name != "ssh" && !transfer_tool {
                if let Some((_, Some(port))) = parse_url_host_port(arg) {
                    push_nonzero_port(&mut ports, &mut ports_seen, port);
                }
            }
            continue;
        }
        if name == "rsync" && super::split_rsync_daemon_remote(arg).is_some() {
            continue;
        }
        if (name == "git" && super::split_scp_remote(arg).is_some())
            || (matches!(name, "scp" | "rsync" | "sftp")
                && super::split_transfer_scp_remote(arg).is_some())
        {
            continue;
        }
        if TRANSFER_TOOLS.contains(&name) && split_transfer_host(arg, name == "rsync").is_some() {
            // Transfer remotes are `[user@]host:path` / `host::module`: path
            // colons are not ports. Daemon port defaults are added during
            // target collection.
            continue;
        }
        if let Some(value) = arg
            .strip_prefix('-')
            .filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
        {
            if let Ok(port) = value.parse::<u16>() {
                push_nonzero_port(&mut ports, &mut ports_seen, port);
                continue;
            }
        }
        if has_port_flag {
            let authority_end = authority_end_without_expansions(arg);
            let authority = &arg[..authority_end];
            let first_segment = authority.split(':').next().unwrap_or(authority);
            if let Ok(port) = first_segment.parse::<u16>() {
                push_nonzero_port(&mut ports, &mut ports_seen, port);
                continue;
            }
        }
        let authority_end = authority_end_without_expansions(arg);
        let authority = &arg[..authority_end];
        let (_, port) = parse_host_port(authority);
        if let Some(port) = port {
            push_nonzero_port(&mut ports, &mut ports_seen, port);
        }
    }

    if matches!(name, "nc" | "ncat" | "netcat") {
        if let Some(last) = candidates.last() {
            if let Ok(port) = last.parse::<u16>() {
                if has_port_flag || candidates.len() >= 2 || listen {
                    if port == 0 && listen {
                        unresolved_listener_port = true;
                    } else {
                        push_nonzero_port(&mut ports, &mut ports_seen, port);
                    }
                }
            } else if listen && is_dynamic_target_text(last) {
                unresolved_listener_port = true;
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
                        push_nonzero_port(&mut ports, &mut ports_seen, port);
                    }
                }
            }
        }
    }

    if name == "socat" && socat_listen_scan(positional).1 {
        unresolved_listener_port = true;
    }

    if matches!(name, "python" | "python3") {
        if let Some(value) = python_http_server_port(raw_args) {
            match parse_python_port_operand(value) {
                Some(0) | None => unresolved_listener_port = true,
                Some(port) => push_nonzero_port(&mut ports, &mut ports_seen, port),
            }
        }
    }

    if matches!(name, "tcpsvd" | "udpsvd") {
        if let Some(value) = parse_tcpsvd_args(raw_args).port {
            if let Ok(port) = value.parse::<u16>() {
                if port == 0 {
                    unresolved_listener_port = true;
                } else {
                    push_nonzero_port(&mut ports, &mut ports_seen, port);
                }
            } else if is_dynamic_target_text(value) {
                unresolved_listener_port = true;
            }
        }
    }

    if name == "gunicorn" {
        let (bind_ports, bind_unresolved) = gunicorn_bind_ports(raw_args);
        for port in bind_ports {
            push_nonzero_port(&mut ports, &mut ports_seen, port);
        }
        unresolved_listener_port |= bind_unresolved;
    }

    let transfer_option_port = if transfer_config_tool
        && !matches!(transfer_config_port, TransferTransportPortState::Unset)
    {
        transfer_config_port
    } else {
        transfer_flag_port
    };

    (
        ports,
        transfer_option_port,
        unresolved_dns_port,
        unresolved_listener_port,
    )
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
    if name == "socat" {
        let (ports, unresolved) = socat_listen_scan(positional);
        if !ports.is_empty() || unresolved {
            return true;
        }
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
    let raw_args = ssh_pre_command_args(raw_args);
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
                if ch == 'o' {
                    if let Some(spec) = raw_args.get(i + 1) {
                        if ssh_option_is_forward(spec) {
                            return true;
                        }
                    }
                    i += 2;
                    continue;
                }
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
            let mut found = false;
            while let Some(ch) = chars.next() {
                if ch == 'o' {
                    let rest: String = chars.collect();
                    let spec = if rest.is_empty() {
                        consumes_next = true;
                        raw_args.get(i + 1).map(String::as_str)
                    } else {
                        Some(rest.as_str())
                    };
                    if spec.is_some_and(ssh_option_is_forward) {
                        found = true;
                    }
                    break;
                }
                if matches!(ch, 'L' | 'R' | 'D') {
                    return true;
                }
                if short_option_takes_arg("ssh", ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            if found {
                return true;
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn ssh_config_value_tokenizer_stops_at_unquoted_comments() {
        assert_eq!(
            tokenize_ssh_config_value("actual.example # route"),
            vec!["actual.example"]
        );
        assert_eq!(
            tokenize_ssh_config_value("actual.example\t# route"),
            vec!["actual.example"]
        );
        assert_eq!(
            tokenize_ssh_config_value("8080 db.example:5432 # comment"),
            vec!["8080", "db.example:5432"]
        );
        assert!(tokenize_ssh_config_value("# whole line comment").is_empty());
        assert_eq!(
            tokenize_ssh_config_value("actual.example #"),
            vec!["actual.example"]
        );
    }

    #[test]
    fn ssh_config_value_tokenizer_preserves_hashes_inside_tokens_and_quotes() {
        assert_eq!(
            tokenize_ssh_config_value("actual.example#literal"),
            vec!["actual.example#literal"]
        );
        assert_eq!(
            tokenize_ssh_config_value("\"actual.example#literal\""),
            vec!["actual.example#literal"]
        );
        assert_eq!(tokenize_ssh_config_value("'#literal'"), vec!["#literal"]);
        assert_eq!(
            tokenize_ssh_config_value("\"actual.example # route\""),
            vec!["actual.example # route"]
        );
        assert_eq!(
            tokenize_ssh_config_value("first 'second # third' # comment"),
            vec!["first", "second # third"]
        );
    }

    #[test]
    fn ssh_config_comments_do_not_pollute_hostnames_and_ports() {
        assert_eq!(
            ssh_option_value("HostName=actual.example # route", "hostname"),
            Some("actual.example".to_string())
        );
        assert_eq!(
            ssh_option_value("HostName actual.example # route", "hostname"),
            Some("actual.example".to_string())
        );
        assert_eq!(
            ssh_option_value("HostName=\"actual.example#literal\"", "hostname"),
            Some("actual.example#literal".to_string())
        );
        assert_eq!(ssh_option_value("HostName= # comment", "hostname"), None);
        assert_eq!(ssh_option_port("Port=2222 # comment"), Some(2222));
        assert_eq!(ssh_option_port("Port \"2222\" # comment"), Some(2222));

        let raw = args(&["-o", "HostName=actual.example # route", "alias"]);
        assert_eq!(ssh_config_hostnames(&raw), vec!["actual.example"]);
        assert_eq!(ssh_transport_port(&raw), 22);
    }

    #[test]
    fn ssh_config_comments_do_not_break_forwarding_options() {
        let local = args(&[
            "-o",
            "LocalForward 8080 db.example:5432 # comment",
            "bastion.example",
        ]);
        assert!(ssh_option_is_forward(
            "LocalForward 8080 db.example:5432 # comment"
        ));
        assert_eq!(
            ssh_forward_ports(&local),
            (vec![8080], vec![5432], vec!["db.example".to_string()])
        );
        assert_eq!(ssh_transport_port(&local), 22);

        let remote = args(&[
            "-o",
            "RemoteForward \"9000\" \"localhost:22\" # comment",
            "bastion.example",
        ]);
        assert_eq!(
            ssh_forward_ports(&remote),
            (vec![9000], vec![22], vec!["localhost".to_string()])
        );

        let dynamic = args(&["-o", "DynamicForward \"1080\" # comment", "bastion.example"]);
        assert_eq!(ssh_forward_ports(&dynamic), (vec![1080], vec![], vec![]));
    }

    #[test]
    fn ssh_quoted_config_values_and_forwarding_still_tokenize() {
        for spec in ["HostName=\"host.example\"", "HostName \"host.example\""] {
            assert_eq!(
                ssh_option_value(spec, "hostname"),
                Some("host.example".to_string()),
                "{spec}"
            );
        }
        for spec in ["Port=\"2222\"", "Port \"2222\""] {
            assert_eq!(ssh_option_port(spec), Some(2222), "{spec}");
        }
        let raw = args(&[
            "-o",
            "HostName=\"host.example\"",
            "-o",
            "Port=\"2222\"",
            "bastion.example",
        ]);
        assert_eq!(ssh_config_hostnames(&raw), vec!["host.example"]);
        assert_eq!(ssh_transport_port(&raw), 2222);

        let quoted_forward = args(&[
            "-o",
            "LocalForward \"8080\" \"db.example:5432\"",
            "bastion.example",
        ]);
        assert_eq!(
            ssh_forward_ports(&quoted_forward),
            (vec![8080], vec![5432], vec!["db.example".to_string()])
        );
    }

    #[test]
    fn ssh_config_equals_in_comments_does_not_split_keyword() {
        for spec in [
            "HostName=actual.example # route=prod",
            "HostName actual.example # route=prod",
            "HostName = actual.example # route=prod",
            "HostName =actual.example # route=prod",
        ] {
            assert_eq!(
                ssh_option_value(spec, "hostname"),
                Some("actual.example".to_string()),
                "{spec}"
            );
            let raw = args(&["-o", spec, "alias"]);
            assert_eq!(ssh_config_hostnames(&raw), vec!["actual.example"], "{spec}");
            assert_eq!(ssh_transport_port(&raw), 22, "{spec}");
        }
        assert_eq!(
            ssh_option_value(
                "HostName=\"actual.example#literal\" # route=prod",
                "hostname"
            ),
            Some("actual.example#literal".to_string())
        );
        assert_eq!(
            ssh_option_value("HostName actual.example#literal # route=prod", "hostname"),
            Some("actual.example#literal".to_string())
        );
        assert_eq!(ssh_option_value("HostName # route=prod", "hostname"), None);
        assert_eq!(ssh_option_port("Port=2222 # route=prod"), Some(2222));
        assert_eq!(ssh_option_port("Port 2222 # route=prod"), Some(2222));
        assert_eq!(ssh_option_port("Port = 2222 # route=prod"), Some(2222));
    }

    #[test]
    fn ssh_config_equals_in_comments_preserves_forwarding() {
        for spec in [
            "LocalForward 8080 db.example:5432 # route=internal",
            "LocalForward=8080 db.example:5432 # route=internal",
            "LocalForward = 8080 db.example:5432 # route=internal",
        ] {
            assert!(ssh_option_is_forward(spec), "{spec}");
            let raw = args(&["-o", spec, "bastion.example"]);
            assert_eq!(
                ssh_forward_ports(&raw),
                (vec![8080], vec![5432], vec!["db.example".to_string()]),
                "{spec}"
            );
            assert_eq!(ssh_transport_port(&raw), 22, "{spec}");
        }
        for spec in [
            "RemoteForward 9000 localhost:22 # route=internal",
            "RemoteForward=9000 localhost:22 # route=internal",
            "RemoteForward = 9000 localhost:22 # route=internal",
        ] {
            assert!(ssh_option_is_forward(spec), "{spec}");
            let raw = args(&["-o", spec, "bastion.example"]);
            assert_eq!(
                ssh_forward_ports(&raw),
                (vec![9000], vec![22], vec!["localhost".to_string()]),
                "{spec}"
            );
            assert_eq!(ssh_transport_port(&raw), 22, "{spec}");
        }
        for spec in [
            "DynamicForward 1080 # route=internal",
            "DynamicForward=1080 # route=internal",
            "DynamicForward = 1080 # route=internal",
        ] {
            assert!(ssh_option_is_forward(spec), "{spec}");
            let raw = args(&["-o", spec, "bastion.example"]);
            assert_eq!(
                ssh_forward_ports(&raw),
                (vec![1080], vec![], vec![]),
                "{spec}"
            );
            assert_eq!(ssh_transport_port(&raw), 22, "{spec}");
        }
    }

    #[test]
    fn ssh_unix_socket_paths_preserve_bind_ports_and_tcp_destinations() {
        for path in [
            "/tmp/service.sock",
            "./service.sock",
            "../service.sock",
            "~/service.sock",
            "run/service.sock",
        ] {
            for spec in [
                format!("LocalForward 127.0.0.1:9000 {path}"),
                format!("LocalForward 9000 {path}"),
                format!("RemoteForward 127.0.0.1:9000 {path}"),
                format!("RemoteForward 9000 {path}"),
            ] {
                let raw = args(&["-o", &spec, "bastion.example"]);
                assert_eq!(
                    ssh_forward_ports(&raw),
                    (vec![9000], vec![], vec![]),
                    "{spec}"
                );
            }
        }

        for (spec, bind_port) in [
            ("LocalForward 8080 db.example:5432", 8080),
            ("LocalForward 127.0.0.1:8080 db.example:5432", 8080),
            ("RemoteForward 9000 db.example:5432", 9000),
            ("RemoteForward 127.0.0.1:9000 db.example:5432", 9000),
        ] {
            let raw = args(&["-o", spec, "bastion.example"]);
            assert_eq!(
                ssh_forward_ports(&raw),
                (vec![bind_port], vec![5432], vec!["db.example".to_string()]),
                "{spec}"
            );
        }
        for raw in [
            args(&["-L", "127.0.0.1:8080:db.example:5432", "bastion.example"]),
            args(&["-R", "127.0.0.1:9000:db.example:5432", "bastion.example"]),
        ] {
            let expected_bind = if raw.iter().any(|arg| arg == "-L") {
                8080
            } else {
                9000
            };
            assert_eq!(
                ssh_forward_ports(&raw),
                (
                    vec![expected_bind],
                    vec![5432],
                    vec!["db.example".to_string()]
                ),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn ssh_jump_hosts_deduplicate_in_insertion_order_at_scale() {
        use std::fmt::Write as _;

        let count = 50_000;
        let mut jump_spec = String::with_capacity(count * 22);
        for index in 0..count {
            if index > 0 {
                jump_spec.push(',');
            }
            write!(jump_spec, "jump{index}.example:22").unwrap();
        }
        let raw = args(&[
            "-J",
            &jump_spec,
            "-o",
            "ProxyJump=dup.example, jump0.example:22",
            "bastion.example",
        ]);
        let destinations = ssh_jump_destinations(&raw);
        assert_eq!(destinations.len(), count + 1);
        assert_eq!(destinations[0], "jump0.example:22");
        assert_eq!(
            destinations[count - 1],
            format!("jump{}.example:22", count - 1)
        );
        assert_eq!(destinations[count], "dup.example");
        assert_eq!(
            destinations
                .iter()
                .filter(|entry| entry.as_str() == "jump0.example:22")
                .count(),
            1
        );
    }

    #[test]
    fn docker_attach_value_options_preserve_publication_scanning() {
        for raw in [
            vec!["run", "-a", "stdout", "-p", "8080:80", "nginx"],
            vec!["run", "-astdout", "-p", "8080:80", "nginx"],
            vec!["run", "-a=stdout", "-p", "8080:80", "nginx"],
            vec!["run", "--attach", "stdout", "-p", "8080:80", "nginx"],
            vec!["run", "--attach=stdout", "-p", "8080:80", "nginx"],
        ] {
            let raw = args(&raw);
            let publication = docker_run_publication(&raw);
            assert!(publication.listen, "{raw:?}");
            assert_eq!(publication.bind, vec![8080], "{raw:?}");
            assert_eq!(publication.remote, vec![80], "{raw:?}");
            assert!(detect_listen("docker", &[], &[], &raw), "{raw:?}");

            let analysis = crate::network::analyze_network("docker", &[], &[], &raw, &[], None);
            assert!(analysis.listen, "{raw:?}");
            assert_eq!(analysis.bind_ports, vec![8080], "{raw:?}");
            assert_eq!(analysis.ports, vec![80], "{raw:?}");
            assert!(
                analysis
                    .targets
                    .iter()
                    .chain(analysis.domains.iter())
                    .all(|candidate| !candidate.contains("stdout")),
                "{raw:?}: {:?} / {:?}",
                analysis.targets,
                analysis.domains
            );
        }

        for script in [
            "docker run -a stdout -p 8080:80 nginx",
            "docker run -astdout -p 8080:80 nginx",
            "docker run -a=stdout -p 8080:80 nginx",
            "docker run --attach stdout -p 8080:80 nginx",
            "docker run --attach=stdout -p 8080:80 nginx",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            let ports = command.affected_ports();
            assert!(ports.contains(&8080), "{script}: {ports:?}");
            assert!(ports.contains(&80), "{script}: {ports:?}");
            assert!(
                command.intents.iter().any(|intent| matches!(
                    intent,
                    crate::intent::IntentKind::NetworkListen { ports } if ports.contains(&8080)
                )),
                "{script}: {:?}",
                command.intents
            );
            assert!(
                !command
                    .network_domains()
                    .iter()
                    .any(|domain| domain.contains("stdout")),
                "{script}: {:?}",
                command.network_domains()
            );
        }
    }

    #[test]
    fn docker_run_short_value_options_do_not_become_image_boundary() {
        for (flag, value) in [
            ("-a", "stdout"),
            ("-c", "512"),
            ("-e", "FOO=bar"),
            ("-h", "host.example"),
            ("-l", "label=value"),
            ("-m", "512m"),
            ("-u", "user"),
            ("-v", "/data:/data"),
            ("-w", "/work"),
            ("-p", "8080:80"),
        ] {
            for raw in [
                args(&["run", flag, value, "-p", "8080:80", "nginx"]),
                args(&["run", &format!("{flag}{value}"), "-p", "8080:80", "nginx"]),
                args(&["run", &format!("{flag}={value}"), "-p", "8080:80", "nginx"]),
            ] {
                let publication = docker_run_publication(&raw);
                assert!(publication.listen, "{raw:?}");
                assert_eq!(publication.bind, vec![8080], "{raw:?}");
                assert_eq!(publication.remote, vec![80], "{raw:?}");
                let analysis = crate::network::analyze_network("docker", &[], &[], &raw, &[], None);
                assert!(analysis.listen, "{raw:?}");
                assert_eq!(analysis.bind_ports, vec![8080], "{raw:?}");
                assert_eq!(analysis.ports, vec![80], "{raw:?}");
            }
        }

        for raw in [
            vec!["run", "-P", "-p", "8080:80", "nginx"],
            vec!["run", "-dP", "-p", "8080:80", "nginx"],
            vec!["run", "-da", "stdout", "-p", "8080:80", "nginx"],
        ] {
            let raw = args(&raw);
            let publication = docker_run_publication(&raw);
            assert!(publication.listen, "{raw:?}");
            assert_eq!(publication.bind, vec![8080], "{raw:?}");
            assert_eq!(publication.remote, vec![80], "{raw:?}");
        }
    }

    #[test]
    fn docker_attach_missing_operands_do_not_panic() {
        for raw in [
            vec!["run", "-a"],
            vec!["run", "--attach"],
            vec!["run", "-a", "-p"],
            vec!["run", "-a", "stdout", "-p"],
            vec!["run", "--attach", "stdout", "--publish"],
        ] {
            let raw = args(&raw);
            let publication = docker_run_publication(&raw);
            assert!(publication.bind.is_empty(), "{raw:?}");
            assert!(publication.remote.is_empty(), "{raw:?}");
            let _ = detect_listen("docker", &[], &[], &raw);
            let analysis = crate::network::analyze_network("docker", &[], &[], &raw, &[], None);
            assert!(analysis.bind_ports.is_empty(), "{raw:?}");
            assert!(analysis.ports.is_empty(), "{raw:?}");
        }
    }

    #[test]
    fn curl_short_cluster_colon_protects_credential_operand_from_port_scan() {
        let raw = args(&[
            "https://first.example",
            "-s:o",
            "--proxy-pass",
            "--expand-port=8443",
            "https://second.example",
        ]);
        let analysis = crate::network::analyze_network(
            "curl",
            &[],
            &[],
            &raw,
            &[crate::vocab::NetworkOperation::Send],
            None,
        );
        assert!(!analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(
            analysis.domains.contains(&"first.example".to_string()),
            "{:?}",
            analysis.domains
        );
        assert!(
            analysis.domains.contains(&"second.example".to_string()),
            "{:?}",
            analysis.domains
        );

        let script =
            "curl https://first.example -s:o --proxy-pass --expand-port=8443 https://second.example";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        let ports = command.affected_ports();
        assert!(!ports.contains(&8443), "{ports:?}");
        let domains = command.network_domains();
        assert!(
            domains.contains(&"first.example".to_string()),
            "{domains:?}"
        );
        assert!(
            domains.contains(&"second.example".to_string()),
            "{domains:?}"
        );
    }

    #[test]
    fn docker_large_port_ranges_are_bounded_across_commands() {
        let full = args(&["run", "-p", "1-65535:1-65535", "nginx"]);
        let publication = docker_run_publication(&full);
        assert!(publication.listen);
        assert_eq!(publication.bind.len(), 65535);
        assert_eq!(publication.remote.len(), 65535);
        assert!(publication.bind.contains(&1));
        assert!(publication.bind.contains(&65535));
        assert!(publication.remote.contains(&1));
        assert!(publication.remote.contains(&65535));

        let repeated = format!("docker run {} nginx", "-p 1-65535:1-65535 ".repeat(8));
        let syntax =
            abalone_syntax::parse_script(&repeated, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered_repeated = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let repeated_ports = lowered_repeated.intents[0].affected_ports();
        assert_eq!(repeated_ports.len(), 65535);
        assert!(repeated_ports.contains(&1));
        assert!(repeated_ports.contains(&65535));

        let mixed = docker_run_publication(&args(&[
            "run",
            "-p",
            "1-65535:1-65535",
            "-p",
            "8000-8300:8000-8300",
            "nginx",
        ]));
        assert_eq!(mixed.bind.len(), 65535);
        assert_eq!(mixed.remote.len(), 65535);
        assert!(mixed.bind.contains(&8080));
        assert!(mixed.bind.contains(&65535));

        let small = docker_run_publication(&args(&["run", "-p", "8080-8082:80-82", "nginx"]));
        assert_eq!(small.bind, vec![8080, 8081, 8082]);
        assert_eq!(small.remote, vec![80, 81, 82]);

        let script = (0..8)
            .map(|_| "docker run -p 1-65535:1-65535 nginx")
            .collect::<Vec<_>>()
            .join("; ");
        let syntax =
            abalone_syntax::parse_script(&script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        assert_eq!(lowered.intents.len(), 8);
        let first_ports = lowered.intents[0].affected_ports();
        assert_eq!(first_ports.len(), 65535);
        assert!(first_ports.contains(&1));
        assert!(first_ports.contains(&65535));
        let affected_total: usize = lowered
            .intents
            .iter()
            .map(|command| command.affected_ports().len())
            .sum();
        assert!(
            affected_total <= 65535 + 7 * 2 * DOCKER_COMPACT_RANGE_ENDPOINT_LIMIT,
            "affected ports retain {affected_total} entries"
        );
        for command in &lowered.intents[1..] {
            assert!(command.has_network_listen());
            let ports = command.affected_ports();
            assert!(ports.contains(&1), "{ports:?}");
            assert!(ports.contains(&65535), "{ports:?}");
            assert!(
                ports.len() <= 2 * DOCKER_COMPACT_RANGE_ENDPOINT_LIMIT,
                "{ports:?}"
            );
        }

        // Each separate lowering program gets a fresh budget.
        for _ in 0..2 {
            let syntax = abalone_syntax::parse_script(
                "docker run -p 1-65535:1-65535 nginx",
                abalone_syntax::ShellDialect::Sh,
            )
            .unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            assert_eq!(lowered.intents[0].affected_ports().len(), 65535);
        }
        // Standalone analysis/publication calls outside a lowering guard are not
        // charged against a previous program's exhausted budget.
        let publication = docker_run_publication(&full);
        assert_eq!(publication.bind.len(), 65535);
        assert_eq!(publication.remote.len(), 65535);
    }

    #[test]
    fn docker_explicit_ports_survive_exhausted_range_budget() {
        let script = concat!(
            "docker run -p 1-65535:1-65535 nginx; ",
            "docker run -p 8079:90 -p 8080:91 -p 8081:92 nginx; ",
            "docker run -p 1000-5000:1000-5000 -p 8080:80 nginx"
        );
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        assert_eq!(lowered.intents.len(), 3);

        let explicit = lowered.intents[1].affected_ports();
        for port in [8079, 8080, 8081, 90, 91, 92] {
            assert!(explicit.contains(&port), "{port}: {explicit:?}");
        }

        let mixed = lowered.intents[2].affected_ports();
        for port in [1000, 5000, 8080, 80] {
            assert!(mixed.contains(&port), "{port}: {mixed:?}");
        }
        assert!(
            mixed.len() <= 2 * DOCKER_COMPACT_RANGE_ENDPOINT_LIMIT + 2,
            "mixed affected ports retain {} entries",
            mixed.len()
        );
    }
}
