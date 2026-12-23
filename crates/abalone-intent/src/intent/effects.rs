use std::collections::HashSet;

use super::*;
use crate::network::{UNRESOLVED_NETWORK_DOMAIN, UNRESOLVED_NETWORK_TARGET};

// Bounded placeholder kept in redirect records when a target cannot be
// retained within the synthesis budget. It is an analysis marker, never a real
// path or hostname, so derived effects must not treat it as network evidence.
pub(super) const TRUNCATED_REDIRECT_TARGET: &str = "<truncated redirect target>";
/// Semantic effect annotated on a [`CommandIntent`] during Layer 2 lowering.
#[derive(Debug, Clone, PartialEq, Eq)]

pub enum Effect {
    FileRead {
        paths: Vec<String>,
    },
    FileWrite {
        paths: Vec<String>,
        append: bool,
    },
    FileDelete {
        paths: Vec<String>,
        recursive: bool,
    },
    FileMetadata {
        paths: Vec<String>,
    },
    Network {
        targets: Vec<String>,
        domains: Vec<String>,
        ip_addresses: Vec<String>,
        ports: Vec<u16>,
        operations: Vec<NetworkOperation>,
        outbound: bool,
        listen: bool,
    },
    PortBind {
        ports: Vec<u16>,
    },
    ProcessSignal {
        targets: Vec<String>,
        signal: Option<String>,
    },
    ProcessExec {
        runner: String,
    },
    PrivilegeChange,
    EnvMutation {
        keys: Vec<String>,
    },
    SystemRead,
    /// Analysis could not determine the exact operation or target.
    /// Policies can allow or reject this via `context.effects.contains("unknown")`
    /// or `context.has_unknown`.
    Unknown {
        reason: String,
    },
}

impl Effect {
    /// Return the canonical snake_case category name of this effect.
    #[must_use]
    pub fn category(&self) -> &'static str {
        match self {
            Effect::FileRead { .. } => "file_read",
            Effect::FileWrite { .. } => "file_write",
            Effect::FileDelete { .. } => "file_delete",
            Effect::FileMetadata { .. } => "file_metadata",
            Effect::Network { .. } => "network",
            Effect::PortBind { .. } => "port_bind",
            Effect::ProcessSignal { .. } => "process_signal",
            Effect::ProcessExec { .. } => "process_exec",
            Effect::PrivilegeChange => "privilege_change",
            Effect::EnvMutation { .. } => "env_mutation",
            Effect::SystemRead => "system_read",
            Effect::Unknown { .. } => "unknown",
        }
    }

    /// Human-readable description of the action this effect represents.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Effect::FileRead { paths } => {
                if paths.is_empty() {
                    "read file(s) / stdin".to_string()
                } else {
                    format!(
                        "read file(s): {}",
                        paths
                            .iter()
                            .map(|path| sanitize_file_target(path))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Effect::FileWrite { paths, append } => {
                let mode = if *append { "append" } else { "write" };
                if paths.is_empty() {
                    format!("{mode} file(s)")
                } else {
                    format!(
                        "{mode} file(s): {}",
                        paths
                            .iter()
                            .map(|path| sanitize_file_target(path))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Effect::FileDelete { paths, recursive } => {
                let rec = if *recursive { " (recursive)" } else { "" };
                if paths.is_empty() {
                    format!("delete file(s){rec}")
                } else {
                    format!(
                        "delete file(s){rec}: {}",
                        paths
                            .iter()
                            .map(|path| sanitize_file_target(path))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Effect::FileMetadata { paths } => {
                if paths.is_empty() {
                    "modify file permissions/metadata".to_string()
                } else {
                    format!(
                        "modify file permissions/metadata: {}",
                        paths
                            .iter()
                            .map(|path| sanitize_file_target(path))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Effect::Network {
                targets,
                domains,
                ip_addresses,
                ports,
                operations,
                outbound,
                listen,
            } => {
                let direction = match (*outbound, *listen) {
                    (true, true) => "outbound+listen",
                    (true, false) => "outbound",
                    (false, true) => "listen",
                    (false, false) => "network",
                };
                let ops = if operations.is_empty() {
                    direction.to_string()
                } else {
                    operations
                        .iter()
                        .map(NetworkOperation::as_str)
                        .collect::<Vec<_>>()
                        .join("+")
                };
                let t = if targets.is_empty() {
                    "unspecified target".to_string()
                } else {
                    targets
                        .iter()
                        .map(|target| sanitize_network_target(target))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let mut out = if ports.is_empty() {
                    format!("network ({ops}) to {t}")
                } else {
                    let p_str: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
                    format!("network ({ops}) to {t} on port(s) {}", p_str.join(", "))
                };
                if !domains.is_empty() {
                    out.push_str(&format!(" [domains: {}]", domains.join(", ")));
                }
                if !ip_addresses.is_empty() {
                    out.push_str(&format!(" [ip addresses: {}]", ip_addresses.join(", ")));
                }
                out
            }
            Effect::PortBind { ports } => {
                let p_str: Vec<String> = ports.iter().map(|p| p.to_string()).collect();
                format!("bind local port(s): {}", p_str.join(", "))
            }
            Effect::ProcessSignal { targets, signal } => {
                let sig = signal.as_deref().unwrap_or("SIGTERM");
                if targets.is_empty() {
                    format!("send signal {sig} to process(es)")
                } else {
                    format!("send signal {sig} to process(es): {}", targets.join(", "))
                }
            }
            Effect::ProcessExec { runner } => format!("execute subcommand via `{runner}`"),
            Effect::PrivilegeChange => "elevate or switch privileges".to_string(),
            Effect::EnvMutation { keys } => describe_env_mutation(keys, false),
            Effect::SystemRead => "inspect system/process state".to_string(),
            Effect::Unknown { reason } => format!("unknown/unsupported analysis: {reason}"),
        }
    }
}

pub(super) const TRAP_EVIDENCE_OVERFLOW_REASON: &str =
    "trap prefix assignment evidence exceeded the bounded synthesis budget";

/// Describe an environment mutation effect. Key-free markers either inherit a
/// prior assignment's mutation or represent an assignment whose original key
/// evidence was omitted by the bounded synthesis budget; callers that can see
/// the paired overflow evidence distinguish the two, while a bare key-free
/// marker keeps the generic inherited description.
pub(super) fn describe_env_mutation(keys: &[String], keys_truncated: bool) -> String {
    if keys.is_empty() {
        if keys_truncated {
            "environment variable mutation from assignment with truncated key evidence".to_string()
        } else {
            "inherit environment variable mutation from prior assignment".to_string()
        }
    } else {
        format!("set/unset environment variable(s): {}", keys.join(", "))
    }
}

/// Return `true` when an intent carries the bounded trap-prefix overflow marker
/// paired with a key-free `EnvMutation` created from the original assignment
/// rather than from key-free inheritance on a later handler command.
pub(super) fn env_mutation_keys_truncated(effects: &[Effect]) -> bool {
    effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::Unknown { reason } if reason == TRAP_EVIDENCE_OVERFLOW_REASON
        )
    })
}

fn scheme_looks_like_host(scheme: &str) -> bool {
    scheme.contains('.')
        || scheme.eq_ignore_ascii_case("localhost")
        || scheme.parse::<std::net::IpAddr>().is_ok()
}

/// Split a network URL into its scheme and the authority/path remainder,
/// normalizing curl's accepted one- and three-slash separators to the
/// canonical `scheme://` form. Returns `None` for non-URL inputs.
/// Find the URL scheme colon while skipping colons inside `{{...}}`
/// placeholders, so a template transform such as `{{S:trim}}` is not mistaken
/// for the scheme separator.
fn url_scheme_colon(raw: &str) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut index = 0;
    let mut depth = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'{' && bytes.get(index + 1) == Some(&b'{') {
            depth += 1;
            index += 2;
            continue;
        }
        if bytes[index] == b'}' && bytes.get(index + 1) == Some(&b'}') && depth > 0 {
            depth -= 1;
            index += 2;
            continue;
        }
        if bytes[index] == b':' && depth == 0 {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn split_sanitized_url(raw: &str) -> Option<(&str, &str)> {
    if let Some((scheme, rest)) = crate::network::split_url_scheme(raw) {
        if !scheme.eq_ignore_ascii_case("file") && rest.starts_with('/') {
            let separator = &raw[scheme.len() + 1..];
            let slashes = separator.bytes().take_while(|&byte| byte == b'/').count();
            if slashes == 3 && rest.len() > 1 {
                return Some((scheme, &rest[1..]));
            }
        }
        return Some((scheme, rest));
    }

    // curl accepts `scheme:/authority/path`, which `split_url_scheme` does not
    // recognize because it has no `://`. An unresolved scheme template
    // (`http{{S}}://...`) is URL-like too; sanitize it so userinfo cannot leak
    // through an explicit output filename.
    let colon = url_scheme_colon(raw)?;
    let scheme = &raw[..colon];
    let template_scheme = scheme.contains("{{") || scheme.contains("}}");
    let dynamic_scheme =
        template_scheme || scheme.contains('$') || scheme.contains('`') || scheme.contains("<(");
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !dynamic_scheme
        && (!first.is_ascii_alphabetic()
            || !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.')))
    {
        return None;
    }
    if scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    let after_colon = &raw[colon + 1..];
    if !dynamic_scheme
        && scheme_looks_like_host(scheme)
        && after_colon.starts_with('/')
        && !after_colon.starts_with("//")
    {
        return None;
    }
    if dynamic_scheme {
        let slashes = after_colon.bytes().take_while(|&byte| byte == b'/').count();
        let rest = match slashes {
            1 => {
                let rest = &after_colon[1..];
                if rest.is_empty() || rest.starts_with('/') {
                    return None;
                }
                return Some((scheme, rest));
            }
            2 => &after_colon[2..],
            3 => &after_colon[3..],
            _ => return None,
        };
        return (!rest.is_empty()).then_some((scheme, rest));
    }
    let rest = after_colon.strip_prefix('/')?;
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    Some((scheme, rest))
}

/// Sanitize a raw network target for human-readable action descriptions.
///
/// Raw targets remain available for policy evaluation, but action strings must
/// not leak URL userinfo or query/fragment data.
pub(super) fn sanitize_network_target(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("/dev/tcp/") {
        return format!("/dev/tcp/{}", sanitize_network_target_body(rest));
    }
    if let Some(rest) = raw.strip_prefix("/dev/udp/") {
        return format!("/dev/udp/{}", sanitize_network_target_body(rest));
    }
    sanitize_network_target_body(raw)
}

// Sanitize an ordinary network target body (including an embedded URL after a
// `/dev/tcp`/`/dev/udp` prefix) without leaking userinfo or query/fragments.
fn sanitize_network_target_body(raw: &str) -> String {
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    if let Some((scheme, rest)) = split_sanitized_url(without_query) {
        let authority_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let host = authority
            .rsplit_once('@')
            .map(|(_, host)| host)
            .unwrap_or(authority);
        let path = &rest[authority_end..];
        return format!("{scheme}://{host}{path}");
    }
    if !without_query.starts_with('@') {
        let authority_end = without_query.find('/').unwrap_or(without_query.len());
        let authority = &without_query[..authority_end];
        if let Some((user, host)) = authority.rsplit_once('@') {
            if !user.is_empty() {
                return host.to_string();
            }
        }
    }
    without_query.to_string()
}

fn placeholder_end_map(raw: &str) -> Vec<Option<usize>> {
    let bytes = raw.as_bytes();
    let mut ends = vec![None; bytes.len()];
    if !raw.contains("{{") {
        return ends;
    }
    let mut stack = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'{' && bytes.get(index + 1) == Some(&b'{') {
            stack.push(index);
            index += 2;
            continue;
        }
        if bytes[index] == b'}' && bytes.get(index + 1) == Some(&b'}') {
            if let Some(open) = stack.pop() {
                ends[open] = Some(index + 2);
            }
            index += 2;
            continue;
        }
        index += 1;
    }
    ends
}

fn boundary_prefix(raw: &str) -> Vec<usize> {
    let bytes = raw.as_bytes();
    let mut prefix = Vec::with_capacity(bytes.len() + 1);
    prefix.push(0usize);
    for &byte in bytes {
        prefix.push(
            prefix.last().copied().unwrap_or(0) + usize::from(matches!(byte, b'/' | b'?' | b'#')),
        );
    }
    prefix
}

fn valid_placeholder_end(
    raw: &str,
    ends: &[Option<usize>],
    prefix: &[usize],
    start: usize,
) -> Option<usize> {
    let end = ends.get(start).copied().flatten()?;
    if raw.len() < end
        || prefix.get(end).copied().unwrap_or(0) > prefix.get(start).copied().unwrap_or(0)
    {
        return None;
    }
    Some(end)
}

/// Recognize a URL-like scheme at `start`, returning the scheme colon index and
/// the first authority byte after one-to-three slash separators. `file` schemes
/// and one-character ordinary schemes (Windows drive prefixes) are excluded.
fn embedded_url_start(
    raw: &str,
    start: usize,
    ends: &[Option<usize>],
    prefix: &[usize],
) -> Option<(usize, usize)> {
    let bytes = raw.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    let mut index = start;
    let mut has_placeholder = false;
    let mut seen_alpha = false;
    let mut ordinary_len = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'{' && bytes.get(index + 1) == Some(&b'{') {
            index = valid_placeholder_end(raw, ends, prefix, index)?;
            has_placeholder = true;
            seen_alpha = true;
            continue;
        }
        if byte == b':' {
            break;
        }
        if byte == b'$' || byte == b'`' {
            seen_alpha = true;
            ordinary_len += 1;
            index += 1;
            continue;
        }
        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')) {
            return None;
        }
        if !seen_alpha {
            if !byte.is_ascii_alphabetic() {
                return None;
            }
            seen_alpha = true;
        }
        ordinary_len += 1;
        index += 1;
    }
    if index >= bytes.len() || index == start {
        return None;
    }
    let scheme = &raw[start..index];
    if !has_placeholder && ordinary_len == 1 {
        return None;
    }
    if !has_placeholder && scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    let mut rest_start = index + 1;
    let mut slashes = 0usize;
    while rest_start < bytes.len() && bytes[rest_start] == b'/' && slashes < 4 {
        slashes += 1;
        rest_start += 1;
    }
    if !(1..=3).contains(&slashes) || rest_start >= bytes.len() {
        return None;
    }
    Some((index, rest_start))
}

/// Sanitize URL-like components in a human-readable file target in one linear
/// pass. Structured targets are unchanged; only display strings use this.
pub(super) fn sanitize_file_target(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let ends = placeholder_end_map(raw);
    let prefix = if ends.iter().any(Option::is_some) {
        boundary_prefix(raw)
    } else {
        Vec::new()
    };
    let mut output: Option<String> = None;
    let mut last_copy = 0usize;
    let mut index = 0usize;
    let mut at_boundary = true;
    let mut saw_url = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if saw_url && (byte == b'?' || byte == b'#') {
            if let Some(buffer) = output.as_mut() {
                buffer.push_str(&raw[last_copy..index]);
            }
            return output.unwrap_or_else(|| raw[..index].to_string());
        }
        if at_boundary {
            if let Some((colon, rest_start)) = embedded_url_start(raw, index, &ends, &prefix) {
                if let Some((nested_colon, nested_rest)) =
                    embedded_url_start(raw, rest_start, &ends, &prefix)
                {
                    let nested_scheme = &raw[rest_start..nested_colon];
                    let nested_slashes = nested_rest - nested_colon - 1;
                    if !(scheme_looks_like_host(nested_scheme) && nested_slashes == 1) {
                        index = rest_start;
                        at_boundary = true;
                        continue;
                    }
                }
                let buffer = output.get_or_insert_with(|| String::with_capacity(raw.len()));
                buffer.push_str(&raw[last_copy..index]);
                let scheme = &raw[index..colon];
                let mut authority_end = rest_start;
                while authority_end < bytes.len()
                    && !matches!(bytes[authority_end], b'/' | b'?' | b'#')
                {
                    authority_end += 1;
                }
                let authority = &raw[rest_start..authority_end];
                let host = authority
                    .rsplit_once('@')
                    .map_or(authority, |(_, host)| host);
                buffer.push_str(scheme);
                buffer.push_str("://");
                buffer.push_str(host);
                last_copy = authority_end;
                index = authority_end;
                saw_url = true;
                at_boundary = false;
                continue;
            }
        }
        if byte == b'{' && bytes.get(index + 1) == Some(&b'{') {
            if let Some(end) = valid_placeholder_end(raw, &ends, &prefix, index) {
                index = end;
                at_boundary = false;
                continue;
            }
        }
        at_boundary = byte == b'/';
        index += 1;
    }
    if let Some(mut buffer) = output {
        buffer.push_str(&raw[last_copy..]);
        buffer
    } else {
        raw.to_string()
    }
}

fn dev_network_operation(
    target: &str,
    kind: RedirectKind,
    dialect: ShellDialect,
) -> Option<NetworkOperation> {
    let file_open = matches!(
        kind,
        RedirectKind::Stdin
            | RedirectKind::StdoutTruncate
            | RedirectKind::StdoutAppend
            | RedirectKind::StdoutStderrTruncate
            | RedirectKind::StdoutStderrAppend
    );
    // Special `/dev/tcp` and `/dev/udp` redirect targets are a documented
    // Bash/Zsh feature; other dialects (including ksh/mksh) treat them as files.
    let supports_dev_network = matches!(dialect, ShellDialect::Bash | ShellDialect::Zsh);
    if !file_open
        || !supports_dev_network
        || !(target.starts_with("/dev/tcp/") || target.starts_with("/dev/udp/"))
    {
        return None;
    }
    Some(if kind == RedirectKind::Stdin {
        NetworkOperation::Receive
    } else {
        NetworkOperation::Send
    })
}

fn unresolved_dev_network_intent(operation: NetworkOperation) -> IntentKind {
    let targets = vec![UNRESOLVED_NETWORK_TARGET.to_string()];
    let domains = vec![UNRESOLVED_NETWORK_DOMAIN.to_string()];
    match operation {
        NetworkOperation::Receive => IntentKind::NetworkReceive {
            targets,
            domains,
            ip_addresses: Vec::new(),
            ports: Vec::new(),
        },
        _ => IntentKind::NetworkSend {
            targets,
            domains,
            ip_addresses: Vec::new(),
            ports: Vec::new(),
        },
    }
}

// Return the end of a structured dynamic expansion rendered in flattened
// target text (`$VAR`, `${...}`, `$((...))`, `$(...)`, backticks, `{{...}}`,
// or process substitution), so literal host validation and path/port splitting
// do not inspect operators or slashes inside expansion syntax as literal text.
fn dynamic_expansion_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let first = *bytes.get(start)?;
    match first {
        b'$' => {
            let next = *bytes.get(start + 1)?;
            if next == b'(' || next == b'{' {
                let (open, close) = if next == b'(' {
                    (b'(', b')')
                } else {
                    (b'{', b'}')
                };
                let mut depth = 0usize;
                let mut index = start + 1;
                while index < bytes.len() {
                    if bytes[index] == open {
                        depth += 1;
                    } else if bytes[index] == close {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Some(index + 1);
                        }
                    }
                    index += 1;
                }
                None
            } else {
                let mut end = start + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end == start + 1 && end < bytes.len() {
                    end += 1;
                }
                Some(end)
            }
        }
        b'`' => {
            let mut index = start + 1;
            while index < bytes.len() {
                if bytes[index] == b'`' {
                    return Some(index + 1);
                }
                index += 1;
            }
            None
        }
        b'{' if bytes.get(start + 1) == Some(&b'{') => {
            let mut depth = 0usize;
            let mut index = start;
            while index < bytes.len() {
                if bytes.get(index) == Some(&b'{') && bytes.get(index + 1) == Some(&b'{') {
                    depth += 1;
                    index += 2;
                } else if bytes.get(index) == Some(&b'}') && bytes.get(index + 1) == Some(&b'}') {
                    depth = depth.saturating_sub(1);
                    index += 2;
                    if depth == 0 {
                        return Some(index);
                    }
                } else {
                    index += 1;
                }
            }
            None
        }
        b'<' | b'>' if bytes.get(start + 1) == Some(&b'(') => {
            let mut depth = 0usize;
            let mut index = start + 1;
            while index < bytes.len() {
                if bytes[index] == b'(' {
                    depth += 1;
                } else if bytes[index] == b')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(index + 1);
                    }
                }
                index += 1;
            }
            None
        }
        _ => None,
    }
}

fn host_literal_bytes_invalid(host: &str) -> bool {
    let bytes = host.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = dynamic_expansion_end(host, index) {
            index = end;
            continue;
        }
        let byte = bytes[index];
        if byte.is_ascii_whitespace()
            || byte.is_ascii_control()
            || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\' | b'\'' | b'"')
        {
            return true;
        }
        index += 1;
    }
    false
}

fn host_literal_has_bracket(host: &str) -> bool {
    let bytes = host.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = dynamic_expansion_end(host, index) {
            index = end;
            continue;
        }
        if matches!(bytes[index], b'[' | b']') {
            return true;
        }
        index += 1;
    }
    false
}

fn split_dev_network_host_port(rest: &str) -> (&str, Option<u16>) {
    let bytes = rest.as_bytes();
    let mut index = 0usize;
    let mut last_slash = None;
    while index < bytes.len() {
        if let Some(end) = dynamic_expansion_end(rest, index) {
            index = end;
            continue;
        }
        if bytes[index] == b'/' {
            last_slash = Some(index);
        }
        index += 1;
    }
    match last_slash {
        Some(slash) => (&rest[..slash], rest[slash + 1..].parse::<u16>().ok()),
        None => (rest, None),
    }
}

// Validate complete host structure independently of dynamic expansion so
// dynamic text cannot smuggle paths, schemes, userinfo, quotes, or whitespace
// into a raw policy-visible target. Brackets are either one balanced pair
// around a static IPv6 literal (optionally zoned) or one unresolved bracketed
// dynamic expression; any other bracket shape stays unresolved. Repeated
// trailing hostname separators are malformed only for DNS hosts, while a
// single root dot is a normal DNS root suffix and an IPv6 zone may contain
// dots (including consecutive dots) as RFC 6874 unreserved characters.
fn is_valid_dev_network_host(host: &str) -> bool {
    if host.is_empty() || host.trim() != host || host_literal_bytes_invalid(host) {
        return false;
    }
    if host.ends_with("..")
        && !matches!(
            crate::network::classify_host(host),
            Some((crate::vocab::NetworkTargetKind::IpAddress, _))
        )
    {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some(inner) = rest.strip_suffix(']') else {
            return false;
        };
        if inner.is_empty() || inner.trim() != inner || host_literal_has_bracket(inner) {
            return false;
        }
        if target_text_is_dynamic(inner) {
            return true;
        }
        return inner.contains(':')
            && matches!(
                crate::network::classify_host(host),
                Some((crate::vocab::NetworkTargetKind::IpAddress, _))
            );
    } else if host_literal_has_bracket(host) {
        return false;
    }
    true
}

fn dev_network_intent(target: &str, operation: NetworkOperation) -> IntentKind {
    // A truncated redirect target is an analysis marker, not a hostname: keep
    // the network operation observable through the reserved unresolved marker
    // instead of inventing domain/port evidence from the marker text.
    if target == TRUNCATED_REDIRECT_TARGET {
        return unresolved_dev_network_intent(operation);
    }
    let rest = target
        .strip_prefix("/dev/tcp/")
        .or_else(|| target.strip_prefix("/dev/udp/"))
        .unwrap_or(target);
    let (host, port) = split_dev_network_host_port(rest);
    if !is_valid_dev_network_host(host) {
        return unresolved_dev_network_intent(operation);
    }
    let mut domains = Vec::new();
    let mut ip_addresses = Vec::new();
    if let Some((kind, value)) = crate::network::classify_host(host) {
        match kind {
            crate::vocab::NetworkTargetKind::IpAddress => ip_addresses.push(value),
            crate::vocab::NetworkTargetKind::Domain => domains.push(value),
            _ => {}
        }
    } else if !target_text_is_dynamic(host) {
        // Strict DNS/IP host classification rejects static service aliases
        // such as single-label underscore names (`db_service`). Keep their
        // normalized host evidence in `domains` instead of silently dropping
        // static policy-visible destinations, while dynamic expressions stay
        // out of DNS domains and fail closed through their raw target text.
        // Only hostname-compatible labels qualify: arbitrary redirect text
        // (queries, credentials, paths, whitespace) must stay unresolved
        // instead of being republished verbatim as a domain.
        if !is_static_host_alias(host) {
            return unresolved_dev_network_intent(operation);
        }
        let alias = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        domains.push(alias);
    }
    let ports = port.into_iter().collect();
    match operation {
        NetworkOperation::Receive => IntentKind::NetworkReceive {
            targets: vec![target.to_string()],
            domains,
            ip_addresses,
            ports,
        },
        _ => IntentKind::NetworkSend {
            targets: vec![target.to_string()],
            domains,
            ip_addresses,
            ports,
        },
    }
}

// Static `/dev/tcp`/`/dev/udp` fallback aliases are limited to
// hostname-compatible labels so arbitrary redirect text (queries, fragments,
// credentials, paths, or whitespace) cannot become a fabricated domain.
fn is_static_host_alias(host: &str) -> bool {
    if host.is_empty() || host.trim() != host {
        return false;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > 253 || name.ends_with('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().any(|byte| byte.is_ascii_alphanumeric())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

/// Return `true` when the redirect target starts with a lexically unquoted `-`.
/// Bash parses `>&-` as a descriptor-closing operator only when the dash is
/// unquoted, so `>&"-report"` opens the file `-report` while `>&-report`
/// closes the descriptor.
fn has_unquoted_leading_dash(word: &IrWord) -> bool {
    matches!(
        word.parts.first(),
        Some(IrWordPart::Literal(text)) if text.starts_with('-')
    )
}

/// Return `true` when a `>&` target is a descriptor operand rather than a
/// combined-output filename. Every dialect recognizes an exact `-` close and
/// all-digit duplication operands (including `2>&1`). Only Bash treats an
/// unquoted leading `-` as a close and digits with an optional trailing `-` as
/// a descriptor move/close (`>&-report`, `>&2-`, `>&02-`); Zsh and POSIX
/// shells keep those targets as file paths.
fn is_descriptor_dup_target(word: &IrWord, dialect: ShellDialect) -> bool {
    if display_text_equals(word, "-") {
        return true;
    }
    if dialect == ShellDialect::Bash && has_unquoted_leading_dash(word) {
        return true;
    }
    let allow_trailing_dash = dialect == ShellDialect::Bash;
    let mut digits = 0usize;
    let mut trailing_dash = false;
    let mut valid = true;
    visit_display_text(word, &mut |piece| {
        for &byte in piece {
            if byte.is_ascii_digit() {
                if trailing_dash {
                    valid = false;
                    return false;
                }
                digits += 1;
            } else if allow_trailing_dash && byte == b'-' && !trailing_dash {
                trailing_dash = true;
            } else {
                valid = false;
                return false;
            }
        }
        true
    });
    valid && digits > 0
}

pub(super) fn lower_redirect(r: &IrRedirect, dialect: ShellDialect) -> RedirectIntent {
    let target = r.target.display_text();
    lower_redirect_with_target(r, dialect, target)
}

fn lowered_redirect_kind(r: &IrRedirect, dialect: ShellDialect) -> RedirectKind {
    let mut kind = r.kind;
    if kind == RedirectKind::DupOut
        && (r.fd.is_none() || r.fd == Some(1))
        && !is_descriptor_dup_target(&r.target, dialect)
    {
        kind = RedirectKind::StdoutStderrTruncate;
    }
    kind
}

/// Classify an `IrRedirect` as effect-free without rendering its target, so
/// deferred metadata selection can route redirects before any allocation or
/// budget charge.
pub(super) fn redirect_is_effect_free_ir(r: &IrRedirect, dialect: ShellDialect) -> bool {
    matches!(
        lowered_redirect_kind(r, dialect),
        RedirectKind::DupIn
            | RedirectKind::DupOut
            | RedirectKind::HereString
            | RedirectKind::HereDoc
            | RedirectKind::HereDocStrip
    )
}

pub(super) fn lower_redirect_with_target(
    r: &IrRedirect,
    dialect: ShellDialect,
    target: String,
) -> RedirectIntent {
    let kind = lowered_redirect_kind(r, dialect);
    let is_write = matches!(
        kind,
        RedirectKind::StdoutTruncate
            | RedirectKind::StdoutAppend
            | RedirectKind::StdoutStderrTruncate
            | RedirectKind::StdoutStderrAppend
    );
    let network_operation = dev_network_operation(&target, kind, dialect);
    RedirectIntent {
        fd: r.fd,
        kind,
        target,
        is_write,
        network_operation,
    }
}

pub(super) fn redirect_intents_only(redirects: &[RedirectIntent]) -> Vec<IntentKind> {
    let mut intents = Vec::new();
    push_redirect_intents(&mut intents, redirects);
    intents
}

fn push_redirect_intents(intents: &mut Vec<IntentKind>, redirects: &[RedirectIntent]) {
    let mut seen: HashSet<IntentKind> = intents.iter().cloned().collect();
    for redirect in redirects {
        if let Some(operation) = redirect.network_operation {
            push_unique_intent(
                intents,
                &mut seen,
                dev_network_intent(&redirect.target, operation),
            );
            continue;
        }
        match redirect.kind {
            RedirectKind::Stdin => {
                push_unique_intent(
                    intents,
                    &mut seen,
                    IntentKind::ReadFiles {
                        targets: vec![redirect.target.clone()],
                    },
                );
            }
            RedirectKind::StdoutTruncate | RedirectKind::StdoutStderrTruncate => {
                let write = IntentKind::WriteFiles {
                    targets: vec![redirect.target.clone()],
                    append: false,
                };
                let write_primary = intents.first().is_none_or(|kind| {
                    matches!(
                        kind,
                        IntentKind::ReadFiles { .. }
                            | IntentKind::TextOutput
                            | IntentKind::SystemInspect
                    )
                });
                if write_primary {
                    seen.insert(write.clone());
                    intents.insert(0, write);
                } else {
                    push_unique_intent(intents, &mut seen, write);
                }
            }
            RedirectKind::StdoutAppend | RedirectKind::StdoutStderrAppend => {
                let write = IntentKind::WriteFiles {
                    targets: vec![redirect.target.clone()],
                    append: true,
                };
                let write_primary = intents.first().is_none_or(|kind| {
                    matches!(
                        kind,
                        IntentKind::ReadFiles { .. }
                            | IntentKind::TextOutput
                            | IntentKind::SystemInspect
                    )
                });
                if write_primary {
                    seen.insert(write.clone());
                    intents.insert(0, write);
                } else {
                    push_unique_intent(intents, &mut seen, write);
                }
            }
            RedirectKind::DupIn
            | RedirectKind::DupOut
            | RedirectKind::HereString
            | RedirectKind::HereDoc
            | RedirectKind::HereDocStrip => {}
        }
    }
}

pub(super) fn apply_redirect_intents(
    mut intents: Vec<IntentKind>,
    redirects: &[RedirectIntent],
) -> Vec<IntentKind> {
    push_redirect_intents(&mut intents, redirects);
    if intents.is_empty() {
        intents.push(IntentKind::ExternalCommand);
    }
    intents
}

pub(super) fn effects_from_intents(
    program: &str,
    delegated_program: Option<&str>,
    env_wrapper_assignments: bool,
    intents: &[IntentKind],
    flags: &[String],
    positional: &[String],
    env_keys: &[String],
) -> Vec<Effect> {
    let name = program.rsplit('/').next().unwrap_or(program);
    let effective_name = delegated_program
        .map(|delegated| delegated.rsplit('/').next().unwrap_or(delegated))
        .unwrap_or(name);
    let mut effects = Vec::new();
    let mut net_targets = Vec::new();
    let mut net_targets_seen = HashSet::new();
    let mut net_domains = Vec::new();
    let mut net_domains_seen = HashSet::new();
    let mut net_ip_addresses = Vec::new();
    let mut net_ip_addresses_seen = HashSet::new();
    let mut net_ports = Vec::new();
    let mut net_ports_seen = HashSet::new();
    let mut net_bind_ports = Vec::new();
    let mut net_bind_ports_seen = HashSet::new();
    let mut net_operations = Vec::new();
    let mut net_operations_seen = HashSet::new();
    let mut net_outbound = false;
    let mut net_listen = false;

    for intent in intents {
        match intent {
            IntentKind::ReadFiles { targets } => {
                effects.push(Effect::FileRead {
                    paths: targets.clone(),
                });
            }
            IntentKind::WriteFiles { targets, append } => {
                effects.push(Effect::FileWrite {
                    paths: targets.clone(),
                    append: *append,
                });
            }
            IntentKind::ModifyFiles { targets, .. } => {
                effects.push(Effect::FileMetadata {
                    paths: targets.clone(),
                });
            }
            IntentKind::DeleteFiles {
                targets, recursive, ..
            } => {
                effects.push(Effect::FileDelete {
                    paths: targets.clone(),
                    recursive: *recursive,
                });
            }
            IntentKind::NetworkSend {
                targets,
                domains,
                ip_addresses,
                ports,
            }
            | IntentKind::NetworkReceive {
                targets,
                domains,
                ip_addresses,
                ports,
            } => {
                for target in targets {
                    push_unique_str(&mut net_targets, &mut net_targets_seen, target);
                }
                for domain in domains {
                    push_unique_str(&mut net_domains, &mut net_domains_seen, domain);
                }
                for ip in ip_addresses {
                    push_unique_str(&mut net_ip_addresses, &mut net_ip_addresses_seen, ip);
                }
                for &port in ports {
                    if net_ports_seen.insert(port) {
                        net_ports.push(port);
                    }
                }
                let operation = if matches!(intent, IntentKind::NetworkSend { .. }) {
                    NetworkOperation::Send
                } else {
                    NetworkOperation::Receive
                };
                if net_operations_seen.insert(operation) {
                    net_operations.push(operation);
                }
                net_outbound = true;
            }
            IntentKind::DnsResolve {
                domains,
                ip_addresses,
                ports,
            } => {
                for domain in domains {
                    push_unique_str(&mut net_domains, &mut net_domains_seen, domain);
                    push_unique_str(&mut net_targets, &mut net_targets_seen, domain);
                }
                for ip in ip_addresses {
                    push_unique_str(&mut net_ip_addresses, &mut net_ip_addresses_seen, ip);
                    push_unique_str(&mut net_targets, &mut net_targets_seen, ip);
                }
                for &port in ports {
                    if net_ports_seen.insert(port) {
                        net_ports.push(port);
                    }
                }
                if net_operations_seen.insert(NetworkOperation::Resolve) {
                    net_operations.push(NetworkOperation::Resolve);
                }
                net_outbound = true;
            }
            IntentKind::NetworkListen { ports } => {
                for &port in ports {
                    if net_bind_ports_seen.insert(port) {
                        net_bind_ports.push(port);
                    }
                }
                if net_operations_seen.insert(NetworkOperation::Listen) {
                    net_operations.push(NetworkOperation::Listen);
                }
                net_listen = true;
            }
            IntentKind::ProcessControl { targets, signal } => {
                effects.push(Effect::ProcessSignal {
                    targets: targets.clone(),
                    signal: signal.clone(),
                });
            }
            IntentKind::PrivilegeEscalation => {
                effects.push(Effect::PrivilegeChange);
                effects.push(Effect::ProcessExec {
                    runner: name.to_string(),
                });
            }
            IntentKind::ArbitraryExec { runner } => {
                effects.push(Effect::ProcessExec {
                    runner: runner.clone(),
                });
            }
            IntentKind::SystemInspect => {
                effects.push(Effect::SystemRead);
            }
            IntentKind::VariableAssignment
            | IntentKind::TextOutput
            | IntentKind::ControlFlowCheck
            | IntentKind::ExternalCommand => {}
        }
    }

    if !net_operations.is_empty() {
        effects.push(Effect::Network {
            targets: net_targets,
            domains: net_domains,
            ip_addresses: net_ip_addresses,
            ports: net_ports,
            operations: net_operations,
            outbound: net_outbound,
            listen: net_listen,
        });
    }
    if !net_bind_ports.is_empty() {
        effects.push(Effect::PortBind {
            ports: net_bind_ports,
        });
    }

    let mut keys = env_keys.to_vec();
    let mut keys_seen: HashSet<&str> = env_keys.iter().map(String::as_str).collect();
    let declaration_builtin = matches!(
        effective_name,
        "export"
            | "unset"
            | "declare"
            | "local"
            | "readonly"
            | "typeset"
            | "read"
            | "integer"
            | "float"
            | "set"
            | "setopt"
            | "unsetopt"
            | "let"
            | "mapfile"
            | "readarray"
            | "getln"
            | "getopts"
            | "shift"
            | "vared"
    );
    if !env_wrapper_assignments
        && effective_name != "env"
        && (matches!(effective_name, "export" | "unset")
            || (declaration_builtin
                && intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::VariableAssignment))))
    {
        for arg in positional {
            if arg.starts_with('-') || (!arg.contains('=') && !declaration_builtin) {
                continue;
            }
            let key = arg.split('=').next().unwrap_or(arg);
            if !key.is_empty() {
                push_unique_str(&mut keys, &mut keys_seen, key);
            }
        }
    }
    if !keys.is_empty() {
        effects.push(Effect::EnvMutation { keys });
    }

    let mut unknown_reasons: Vec<String> = Vec::new();
    if intents
        .iter()
        .any(|intent| matches!(intent, IntentKind::ExternalCommand))
    {
        unknown_reasons.push(format!(
            "command `{name}` is not fully modeled by the catalog"
        ));
    }
    let has_unresolved_path = effects.iter().any(|effect| match effect {
        Effect::FileRead { paths }
        | Effect::FileWrite { paths, .. }
        | Effect::FileDelete { paths, .. }
        | Effect::FileMetadata { paths } => paths.iter().any(|path| {
            path == "."
                || path == "./"
                || path.ends_with("/.")
                || path.ends_with("/./")
                || target_text_is_dynamic(path)
        }),
        _ => false,
    });
    if has_unresolved_path {
        unknown_reasons.push("unresolved file target".to_string());
    }
    let has_unresolved_network = effects.iter().any(|effect| match effect {
        Effect::Network { targets, .. } => targets.iter().any(|target| {
            target.contains("unknown.invalid")
                || target.contains("unresolved")
                || target_text_is_dynamic(target)
        }),
        _ => false,
    });
    let dynamic_network_operand = effects
        .iter()
        .any(|effect| matches!(effect, Effect::Network { .. }))
        && positional.iter().any(|arg| target_text_is_dynamic(arg));
    if has_unresolved_network || dynamic_network_operand {
        unknown_reasons.push("unresolved network target".to_string());
    }
    if !unknown_reasons.is_empty() {
        effects.push(Effect::Unknown {
            reason: unknown_reasons.join("; "),
        });
    }

    let _ = flags;
    effects
}

fn target_text_is_dynamic(value: &str) -> bool {
    value.contains('$')
        || value.contains('`')
        || value.contains("{{")
        || value.contains("}}")
        || value.contains("<(")
        || value.contains(">(")
}

#[cfg(test)]
mod tests {
    use abalone_syntax::parse_script;

    use super::*;

    fn lower_command_with_dialect(
        script: &str,
        dialect: ShellDialect,
    ) -> crate::intent::CommandIntent {
        let syntax = parse_script(script, dialect).expect("script should parse");
        crate::intent::lower_to_intent(&syntax, dialect)
            .intents
            .into_iter()
            .next()
            .expect("script should lower to a command")
    }

    fn lower_command(script: &str) -> crate::intent::CommandIntent {
        lower_command_with_dialect(script, ShellDialect::Bash)
    }

    #[test]
    fn descriptor_moves_and_dups_are_not_file_writes() {
        for script in [
            "echo ok >&2-",
            "echo ok >&2",
            "echo ok >&-",
            "echo ok >&02-",
            "echo ok >&-file",
            "echo ok 2>&1",
        ] {
            let cmd = lower_command(script);
            assert!(!cmd.has_file_write(), "{script}: {cmd:?}");
            assert!(
                cmd.redirects.iter().all(|redirect| !redirect.is_write),
                "{script}"
            );
            assert!(cmd.affected_paths().is_empty(), "{script}");
            assert_eq!(cmd.redirects[0].kind, RedirectKind::DupOut, "{script}");
        }
        assert_eq!(lower_command("echo ok 2>&1").redirects[0].fd, Some(2));
    }

    #[test]
    fn combined_output_redirects_remain_file_writes() {
        for (script, append, fd) in [
            ("echo ok &>file", false, None),
            ("echo ok &>>file", true, None),
            ("echo ok >&report", false, None),
            ("echo ok 1>&report", false, Some(1)),
        ] {
            let cmd = lower_command(script);
            assert!(cmd.has_file_write(), "{script}: {cmd:?}");
            assert_eq!(cmd.redirects.len(), 1, "{script}");
            assert_eq!(cmd.redirects[0].fd, fd, "{script}");
            assert_eq!(
                cmd.redirects[0].kind,
                if append {
                    RedirectKind::StdoutStderrAppend
                } else {
                    RedirectKind::StdoutStderrTruncate
                },
                "{script}"
            );
            assert!(cmd.redirects[0].is_write, "{script}");
            let target = if script.contains("report") {
                "report"
            } else {
                "file"
            };
            assert_eq!(cmd.affected_paths(), vec![target.to_string()], "{script}");
        }
    }

    #[test]
    fn quoted_dash_redirect_target_is_a_file_write() {
        for script in [
            "echo ok >&\"-report\"",
            "echo ok >&'-report'",
            "echo ok >&\\-report",
            "echo ok 1>&\"-report\"",
        ] {
            let cmd = lower_command(script);
            assert!(cmd.has_file_write(), "{script}: {cmd:?}");
            assert_eq!(cmd.redirects.len(), 1, "{script}");
            assert!(
                cmd.redirects.iter().all(|redirect| redirect.is_write),
                "{script}"
            );
            assert_eq!(
                cmd.affected_paths(),
                vec!["-report".to_string()],
                "{script}"
            );
        }

        // An exact `-` target closes the descriptor even when quoted or
        // escaped, while an unquoted leading dash remains a descriptor close.
        for script in ["echo ok >&\"-\"", "echo ok >&\\-", "echo ok >&-file"] {
            let cmd = lower_command(script);
            assert!(!cmd.has_file_write(), "{script}: {cmd:?}");
            assert!(
                cmd.redirects.iter().all(|redirect| !redirect.is_write),
                "{script}"
            );
            assert!(cmd.affected_paths().is_empty(), "{script}");
            assert_eq!(cmd.redirects[0].kind, RedirectKind::DupOut, "{script}");
        }
    }

    #[test]
    fn non_bash_redirect_dash_and_move_targets_are_file_writes() {
        for dialect in [ShellDialect::Sh, ShellDialect::Zsh] {
            for (script, target) in [
                ("echo ok >& -report", "-report"),
                ("echo ok >&2-", "2-"),
                ("echo ok >&-report", "-report"),
            ] {
                let cmd = lower_command_with_dialect(script, dialect);
                assert!(cmd.has_file_write(), "{dialect}: {script}: {cmd:?}");
                assert_eq!(cmd.redirects.len(), 1, "{dialect}: {script}");
                assert_eq!(
                    cmd.redirects[0].kind,
                    RedirectKind::StdoutStderrTruncate,
                    "{dialect}: {script}"
                );
                assert!(cmd.redirects[0].is_write, "{dialect}: {script}");
                assert_eq!(
                    cmd.affected_paths(),
                    vec![target.to_string()],
                    "{dialect}: {script}"
                );
                assert_eq!(
                    cmd.positional_args,
                    vec!["ok".to_string()],
                    "{dialect}: {script}"
                );
            }

            for script in ["echo ok >&-", "echo ok >&2", "echo ok 2>&1"] {
                let cmd = lower_command_with_dialect(script, dialect);
                assert!(!cmd.has_file_write(), "{dialect}: {script}: {cmd:?}");
                assert!(cmd.affected_paths().is_empty(), "{dialect}: {script}");
                assert_eq!(
                    cmd.redirects[0].kind,
                    RedirectKind::DupOut,
                    "{dialect}: {script}"
                );
            }
        }
    }

    #[test]
    fn network_effects_preserve_order_and_deduplicate_many_destinations() {
        let mut intents = Vec::new();
        let mut expected_targets = Vec::new();
        let mut expected_domains = Vec::new();
        let mut expected_ips = Vec::new();

        for index in 0..64 {
            let target = format!("https://host{index}.example/path");
            let domain = format!("host{index}.example");
            let ip = format!("10.0.1.{index}");
            intents.push(IntentKind::NetworkSend {
                targets: vec![target.clone(), target.clone()],
                domains: vec![domain.clone(), domain.clone()],
                ip_addresses: vec![ip.clone(), ip.clone()],
                ports: vec![443, 443],
            });
            expected_targets.push(target);
            expected_domains.push(domain.clone());
            expected_ips.push(ip.clone());
            if index % 4 == 0 {
                intents.push(IntentKind::NetworkReceive {
                    targets: vec!["https://host0.example/path".to_string()],
                    domains: vec!["host0.example".to_string()],
                    ip_addresses: vec!["10.0.1.0".to_string()],
                    ports: vec![443],
                });
            }
            if index % 5 == 0 {
                intents.push(IntentKind::DnsResolve {
                    domains: vec![domain.clone(), domain],
                    ip_addresses: vec![ip.clone(), ip],
                    ports: vec![53, 53],
                });
                expected_targets.push(format!("host{index}.example"));
                expected_targets.push(format!("10.0.1.{index}"));
            }
        }
        intents.push(IntentKind::NetworkListen {
            ports: vec![8443, 8443],
        });

        let effects = effects_from_intents("curl", None, false, &intents, &[], &[], &[]);
        let Effect::Network {
            targets,
            domains,
            ip_addresses,
            ports,
            operations,
            outbound,
            listen,
        } = effects
            .iter()
            .find(|effect| matches!(effect, Effect::Network { .. }))
            .expect("expected network effect")
        else {
            unreachable!();
        };
        assert_eq!(effects.len(), 2);
        assert_eq!(targets, &expected_targets);
        assert_eq!(domains, &expected_domains);
        assert_eq!(ip_addresses, &expected_ips);
        assert_eq!(ports, &vec![443, 53]);
        assert_eq!(
            operations,
            &vec![
                NetworkOperation::Send,
                NetworkOperation::Receive,
                NetworkOperation::Resolve,
                NetworkOperation::Listen,
            ]
        );
        assert!(*outbound);
        assert!(*listen);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::PortBind { ports } if ports.as_slice() == [8443]
        )));
    }

    #[test]
    fn sanitize_network_target_normalizes_slash_variants_and_strips_credentials() {
        for (raw, expected) in [
            (
                "https://alice:password@example.org/report",
                "https://example.org/report",
            ),
            (
                "https:/alice:password@example.org/report",
                "https://example.org/report",
            ),
            (
                "https:///alice:password@example.org/report",
                "https://example.org/report",
            ),
            (
                "https://alice:password@example.org/report?token=secret#fragment",
                "https://example.org/report",
            ),
            (
                "https:/alice:password@example.org/report?token=secret#fragment",
                "https://example.org/report",
            ),
            (
                "https:///alice:password@example.org/report?token=secret#fragment",
                "https://example.org/report",
            ),
            ("https://alice:password@example.org", "https://example.org"),
            ("https:/alice:password@example.org", "https://example.org"),
            ("https:///alice:password@example.org", "https://example.org"),
        ] {
            let sanitized = sanitize_network_target(raw);
            assert_eq!(sanitized, expected, "{raw}");
            assert!(!sanitized.contains("alice"), "{raw}: {sanitized}");
            assert!(!sanitized.contains("password"), "{raw}: {sanitized}");
        }
    }

    #[test]
    fn sanitize_network_target_strips_proxy_credentials_across_slash_variants() {
        for (raw, expected) in [
            (
                "http://alice:password@proxy.example:8080",
                "http://proxy.example:8080",
            ),
            (
                "http:/alice:password@proxy.example:8080",
                "http://proxy.example:8080",
            ),
            (
                "http:///alice:password@proxy.example:8080",
                "http://proxy.example:8080",
            ),
        ] {
            let sanitized = sanitize_network_target(raw);
            assert_eq!(sanitized, expected, "{raw}");
            assert!(!sanitized.contains("alice"), "{raw}: {sanitized}");
            assert!(!sanitized.contains("password"), "{raw}: {sanitized}");
        }
    }

    #[test]
    fn curl_credential_urls_are_sanitized_in_actions_and_raw_targets_are_preserved() {
        for (script, raw_target) in [
            (
                "curl https://alice:password@example.org/report",
                "https://alice:password@example.org/report",
            ),
            (
                "curl https:/alice:password@example.org/report",
                "https:/alice:password@example.org/report",
            ),
            (
                "curl https:///alice:password@example.org/report",
                "https:///alice:password@example.org/report",
            ),
        ] {
            let cmd = lower_command(script);
            let actions = cmd.describe_actions().join(" ");
            assert!(!actions.contains("alice"), "{script}: {actions}");
            assert!(!actions.contains("password"), "{script}: {actions}");
            assert!(actions.contains("example.org"), "{script}: {actions}");
            assert!(
                cmd.network_targets().contains(&raw_target.to_string()),
                "{script}: {:?}",
                cmd.network_targets()
            );
        }
    }

    #[test]
    fn curl_proxy_credentials_are_sanitized_in_actions_and_raw_targets_are_preserved() {
        for (script, proxy_target, url_target) in [
            (
                "curl --proxy https:///s3cr3t:p4ss@proxy.example:8080 https://alice:password@example.org/report",
                "https:///s3cr3t:p4ss@proxy.example:8080",
                "https://alice:password@example.org/report",
            ),
            (
                "curl --proxy https:/s3cr3t:p4ss@proxy.example:8080 https:///alice:password@example.org/report",
                "https:/s3cr3t:p4ss@proxy.example:8080",
                "https:///alice:password@example.org/report",
            ),
        ] {
            let cmd = lower_command(script);
            let actions = cmd.describe_actions().join(" ");
            for token in ["s3cr3t", "p4ss", "alice", "password"] {
                assert!(!actions.contains(token), "{script}: {actions}");
            }
            assert!(actions.contains("proxy.example"), "{script}: {actions}");
            assert!(actions.contains("example.org"), "{script}: {actions}");
            let targets = cmd.network_targets();
            assert!(
                targets.contains(&proxy_target.to_string()),
                "{script}: {targets:?}"
            );
            assert!(
                targets.contains(&url_target.to_string()),
                "{script}: {targets:?}"
            );
        }
    }

    #[test]
    fn file_target_sanitizer_keeps_local_at_names_and_scales_linearly() {
        let mut raw = String::new();
        for index in 0..20_000 {
            raw.push_str(&format!("file:///name{index}@local/"));
        }
        assert_eq!(sanitize_file_target(&raw), raw);

        let relocated = "downloads/https:/example.org/report?token=MARKER";
        let sanitized = sanitize_file_target(relocated);
        assert_eq!(sanitized, "downloads/https://example.org/report");

        let nested = "https://alice:SECRET@files.example/https://bob:OTHER@mirror.example/report";
        let sanitized = sanitize_file_target(nested);
        assert_eq!(
            sanitized,
            "https://files.example/https://mirror.example/report"
        );
    }

    #[test]
    fn sanitize_network_target_handles_dev_network_embedded_urls_and_userinfo() {
        for (raw, expected) in [
            (
                "/dev/tcp/https://demo:PLACEHOLDER@$HOST/443",
                "/dev/tcp/https://$HOST/443",
            ),
            (
                "/dev/tcp/https:/demo:PLACEHOLDER@$HOST/443",
                "/dev/tcp/https://$HOST/443",
            ),
            (
                "/dev/udp/https:///u:p@example.org/53?token=secret#frag",
                "/dev/udp/https://example.org/53",
            ),
        ] {
            let sanitized = sanitize_network_target(raw);
            assert_eq!(sanitized, expected, "{raw}");
            assert!(!sanitized.contains("PLACEHOLDER"), "{raw}: {sanitized}");
            assert!(!sanitized.contains("demo"), "{raw}: {sanitized}");
            assert!(!sanitized.contains("secret"), "{raw}: {sanitized}");
        }
        let sanitized = sanitize_network_target("/dev/tcp/user:pass@$HOST/443");
        assert!(sanitized.starts_with("/dev/tcp/$HOST"), "{sanitized}");
        assert!(!sanitized.contains("user"), "{sanitized}");
        assert!(!sanitized.contains("pass"), "{sanitized}");
    }
}
