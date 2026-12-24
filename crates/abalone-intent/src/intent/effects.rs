use std::collections::HashSet;

use super::*;
use crate::dynamic::{
    first_sanitized_delimiter_outside_expansions, last_delimiter_outside_expansions,
    split_authority_for_redaction, DynamicExpansionScanner,
};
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
        raw_operands: Vec<String>,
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
                raw_operands,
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
                if !raw_operands.is_empty() {
                    let rendered = raw_operands
                        .iter()
                        .map(|operand| sanitize_network_target(operand))
                        .collect::<Vec<_>>()
                        .join(", ");
                    out.push_str(&format!(" [raw operands: {rendered}]"));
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

fn scheme_is_dynamic(scheme: &str) -> bool {
    scheme.contains("{{")
        || scheme.contains("}}")
        || scheme.contains('$')
        || scheme.contains('`')
        || scheme.contains("<(")
}

fn static_one_slash_hostlike_scheme(scheme: &str, slashes: usize) -> bool {
    slashes == 1 && !scheme_is_dynamic(scheme) && scheme_looks_like_host(scheme)
}

/// Return the end of a complete dynamic expansion starting at `start` that
/// sanitization should skip as opaque. Expansion-looking spans containing URL
/// delimiters (`@`, `?`, `#`) are treated as literal text because lexical
/// quoting was lost in rendering, and one-byte special parameters stay literal
/// when `ambiguous_specials` is set.
fn sanitized_expansion_end(
    raw: &str,
    scanner: &mut DynamicExpansionScanner<'_>,
    start: usize,
    ambiguous_specials: bool,
) -> Option<usize> {
    let end = scanner.expansion_end(start)?;
    let bytes = raw.as_bytes();
    if end == start + 2 && bytes[start] == b'$' {
        return if ambiguous_specials { None } else { Some(end) };
    }
    if bytes[start..end]
        .iter()
        .any(|byte| matches!(byte, b'@' | b'?' | b'#'))
    {
        return None;
    }
    Some(end)
}

fn contains_outside_sanitized_expansions(raw: &str, start: usize, end: usize, needle: u8) -> bool {
    let bytes = raw.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(raw);
    let mut index = start;
    while index < end {
        if let Some(expansion_end) = sanitized_expansion_end(raw, &mut scanner, index, true) {
            index = expansion_end;
            continue;
        }
        if bytes[index] == needle {
            return true;
        }
        index += 1;
    }
    false
}

fn first_whitespace_outside_sanitized_expansions(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(text);
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = sanitized_expansion_end(text, &mut scanner, index, true) {
            index = end;
            continue;
        }
        let ch = text[index..].chars().next()?;
        if ch.is_whitespace() {
            return Some(index);
        }
        index += ch.len_utf8();
    }
    None
}

fn first_enclosing_query_stop(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(text);
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = sanitized_expansion_end(text, &mut scanner, index, true) {
            index = end;
            continue;
        }
        let ch = text[index..].chars().next()?;
        if matches!(ch, '?' | '#' | '&' | ';') || ch.is_whitespace() {
            return Some(index);
        }
        index += ch.len_utf8();
    }
    None
}

/// Find the end of a URL authority. Query/list separators terminate the
/// authority only outside RFC 3986 userinfo, unless the scan is inside an
/// enclosing query/fragment where outer `&` and `;` separators also end a
/// nested destination. Complete dynamic expansions are skipped as opaque,
/// while expansion-looking spans with URL delimiters stay literal because
/// lexical quoting was lost in rendering.
fn network_authority_end(raw: &str, start: usize, stop_at_enclosing_separators: bool) -> usize {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut base_scanner = DynamicExpansionScanner::new(raw);
    let mut base_end = start;
    let mut last_at = None;
    let mut cursor = start;
    while cursor < len {
        if let Some(end) = sanitized_expansion_end(raw, &mut base_scanner, cursor, true) {
            cursor = end;
            continue;
        }
        let byte = bytes[cursor];
        if matches!(byte, b'/' | b'?' | b'#') || byte.is_ascii_whitespace() {
            base_end = cursor;
            break;
        }
        if byte == b'@' {
            last_at = Some(cursor);
        }
        cursor += 1;
    }
    if cursor >= len {
        base_end = len;
    }
    let last_eq_before_at =
        last_at.and_then(|at| raw[start..at].rfind('=').map(|offset| start + offset));
    let mut scanner = DynamicExpansionScanner::new(raw);
    let mut host_len = 0usize;
    let mut colon_seen = false;
    let mut host_prefix_host_like = false;
    let mut port_all_digits = true;
    let mut port_dynamic = false;
    let mut in_brackets = false;
    let mut userinfo_like = false;
    let mut at_seen = false;
    let mut index = start;
    while index < base_end {
        if let Some(end) = sanitized_expansion_end(raw, &mut scanner, index, true) {
            let span_len = end - index;
            if !colon_seen || in_brackets {
                host_len += span_len;
            } else {
                port_all_digits = false;
                port_dynamic = true;
            }
            index = end;
            continue;
        }
        let byte = bytes[index];
        if byte == b'@' {
            host_len = 0;
            colon_seen = false;
            host_prefix_host_like = false;
            port_all_digits = true;
            port_dynamic = false;
            in_brackets = false;
            userinfo_like = false;
            at_seen = true;
            index += 1;
            continue;
        }
        let before_final_at = last_at.is_some_and(|at| index < at);
        // A separator before the final `@` belongs to userinfo only when the
        // authority already carries credential evidence. A dotted suffix after
        // an outer parameter's `@` must not turn `&token=user@secret.example`
        // into credentials for the nested destination.
        let outer_assignment_after_separator = last_eq_before_at.is_some_and(|eq| eq > index);
        let port_like_host = port_all_digits && host_prefix_host_like;
        let later_same_userinfo = before_final_at
            && !at_seen
            && (userinfo_like
                || (colon_seen && !outer_assignment_after_separator && !port_like_host));
        if matches!(byte, b'&' | b';')
            && host_len > 0
            && (!colon_seen || port_all_digits || port_dynamic)
            && (if stop_at_enclosing_separators {
                !later_same_userinfo
            } else {
                !before_final_at
            })
        {
            return index;
        }
        if in_brackets {
            if byte == b']' {
                in_brackets = false;
            }
            host_len += 1;
            index += 1;
            continue;
        }
        if byte == b'[' && host_len == 0 {
            in_brackets = true;
            host_len += 1;
            index += 1;
            continue;
        }
        if byte == b':' {
            if !colon_seen {
                host_prefix_host_like = bytes.get(start) == Some(&b'[')
                    || contains_outside_sanitized_expansions(raw, start, index, b'.');
            }
            if colon_seen {
                userinfo_like = true;
            }
            colon_seen = true;
            port_all_digits = true;
            port_dynamic = false;
            index += 1;
            continue;
        }
        if colon_seen {
            if !byte.is_ascii_digit() {
                port_all_digits = false;
            }
            let next = bytes.get(index + 1).copied();
            if byte == b'$'
                || byte == b'`'
                || (byte == b'{' && next == Some(b'{'))
                || (byte == b'}' && next == Some(b'}'))
                || (matches!(byte, b'<' | b'>') && next == Some(b'('))
            {
                port_dynamic = true;
            }
            if !byte.is_ascii_digit() && !port_dynamic {
                userinfo_like = true;
            }
        } else {
            host_len += 1;
        }
        index += 1;
    }
    let host_start = last_at.map_or(start, |at| at + 1);
    let mut tail_scanner = DynamicExpansionScanner::new(raw);
    let mut tail = host_start;
    while tail < base_end {
        if let Some(end) = sanitized_expansion_end(raw, &mut tail_scanner, tail, true) {
            tail = end;
            continue;
        }
        if matches!(bytes[tail], b'&' | b',' | b';') {
            return tail;
        }
        tail += 1;
    }
    base_end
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
            let trimmed = rest.trim_start_matches('/');
            if !trimmed.is_empty() {
                return Some((scheme, trimmed));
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
    let dynamic_scheme = scheme_is_dynamic(scheme);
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

fn split_authority_host_port(hostport: &str) -> (&str, Option<&str>) {
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            let host_len = hostport.len() - rest[close + 1..].len();
            let host = &hostport[..host_len];
            let after = &hostport[host_len..];
            return (host, after.strip_prefix(':'));
        }
    }
    let bytes = hostport.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(hostport);
    let mut last_colon = None;
    let mut depth = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = sanitized_expansion_end(hostport, &mut scanner, index, true) {
            index = end;
            continue;
        }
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
            last_colon = Some(index);
        }
        index += 1;
    }
    match last_colon {
        Some(position) => (&hostport[..position], Some(&hostport[position + 1..])),
        None => (hostport, None),
    }
}

fn port_is_dynamic(port: &str) -> bool {
    port.contains('$')
        || port.contains('`')
        || port.contains("{{")
        || port.contains("}}")
        || port.contains("<(")
        || port.contains(">(")
}

/// Keep a static numeric port (or an explicit empty port marker) while
/// stripping unresolved or nonnumeric port fields from display strings.
fn sanitize_display_hostport(hostport: &str) -> String {
    let (host, port) = split_authority_host_port(hostport);
    match port {
        Some(port) if port_is_dynamic(port) => host.to_string(),
        _ => hostport.to_string(),
    }
}

/// Precomputed boundaries for linear scheme-less authority and userinfo scans.
///
/// Every query below is O(1), so callers that visit many comma/semicolon
/// separated pieces (or probe each separator in a URL path) stay linear in the
/// input length instead of rescanning the remaining suffix.
struct SchemelessScan<'a> {
    raw: &'a str,
    next_base: Vec<usize>,
    next_whitespace: Vec<usize>,
    next_query: Vec<usize>,
    next_list_sep: Vec<usize>,
    next_host_sep: Vec<usize>,
    next_double_dot: Vec<usize>,
    prev_at: Vec<usize>,
    prev_colon: Vec<usize>,
    prev_boundary: Vec<usize>,
    non_digit_prefix: Vec<usize>,
    dynamic_single_prefix: Vec<usize>,
    dynamic_pair_prefix: Vec<usize>,
    next_close_bracket: Option<Vec<usize>>,
}

impl<'a> SchemelessScan<'a> {
    fn new(raw: &'a str) -> Self {
        let len = raw.len();
        let bytes = raw.as_bytes();
        let mut opaque = vec![false; len];
        {
            let mut scanner = DynamicExpansionScanner::new(raw);
            let mut cursor = 0usize;
            while cursor < len {
                if let Some(end) = sanitized_expansion_end(raw, &mut scanner, cursor, true) {
                    for flag in &mut opaque[cursor..end] {
                        *flag = true;
                    }
                    cursor = end;
                    continue;
                }
                cursor += 1;
            }
        }
        let mut next_base = vec![len; len + 1];
        let mut next_whitespace = vec![len; len + 1];
        let mut next_query = vec![len; len + 1];
        let mut next_list_sep = vec![len; len + 1];
        let mut next_host_sep = vec![len; len + 1];
        let mut next_double_dot = vec![len; len + 1];
        let mut base = len;
        let mut whitespace = len;
        let mut query = len;
        let mut list_sep = len;
        let mut host_sep = len;
        let mut double_dot = len;
        for index in (0..len).rev() {
            if !opaque[index] {
                let byte = bytes[index];
                if byte.is_ascii_whitespace() {
                    whitespace = index;
                    base = index;
                } else if matches!(byte, b'/' | b'?' | b'#') {
                    base = index;
                }
                if matches!(byte, b'?' | b'#') {
                    query = index;
                }
                if matches!(byte, b',' | b';') {
                    list_sep = index;
                }
                if matches!(byte, b'&' | b',' | b';') {
                    host_sep = index;
                }
                if byte == b'.' && bytes.get(index + 1) == Some(&b'.') {
                    double_dot = index;
                }
            }
            next_base[index] = base;
            next_whitespace[index] = whitespace;
            next_query[index] = query;
            next_list_sep[index] = list_sep;
            next_host_sep[index] = host_sep;
            next_double_dot[index] = double_dot;
        }
        let mut prev_at = vec![usize::MAX; len + 1];
        let mut prev_colon = vec![usize::MAX; len + 1];
        let mut prev_boundary = vec![usize::MAX; len + 1];
        let mut last_at = usize::MAX;
        let mut last_colon = usize::MAX;
        let mut last_boundary = usize::MAX;
        for (index, &byte) in bytes.iter().enumerate() {
            prev_at[index] = last_at;
            prev_colon[index] = last_colon;
            prev_boundary[index] = last_boundary;
            if !opaque[index] {
                if byte == b'@' {
                    last_at = index;
                } else if byte == b':' {
                    last_colon = index;
                }
                if matches!(byte, b'/' | b'?' | b'#') || byte.is_ascii_whitespace() {
                    last_boundary = index;
                }
            }
        }
        prev_at[len] = last_at;
        prev_colon[len] = last_colon;
        prev_boundary[len] = last_boundary;
        let mut non_digit_prefix = Vec::with_capacity(len + 1);
        let mut dynamic_single_prefix = Vec::with_capacity(len + 1);
        let mut dynamic_pair_prefix = Vec::with_capacity(len + 1);
        non_digit_prefix.push(0);
        dynamic_single_prefix.push(0);
        dynamic_pair_prefix.push(0);
        let mut non_digits = 0usize;
        let mut dynamic_single = 0usize;
        let mut dynamic_pair = 0usize;
        for (index, &byte) in bytes.iter().enumerate() {
            if !byte.is_ascii_digit() {
                non_digits += 1;
            }
            if matches!(byte, b'$' | b'`') {
                dynamic_single += 1;
            }
            if index > 0
                && matches!(
                    (bytes[index - 1], byte),
                    (b'{', b'{') | (b'}', b'}') | (b'<', b'(') | (b'>', b'(')
                )
            {
                dynamic_pair += 1;
            }
            non_digit_prefix.push(non_digits);
            dynamic_single_prefix.push(dynamic_single);
            dynamic_pair_prefix.push(dynamic_pair);
        }
        let next_close_bracket = raw.contains('[').then(|| next_byte_position(bytes, b']'));
        Self {
            raw,
            next_base,
            next_whitespace,
            next_query,
            next_list_sep,
            next_host_sep,
            next_double_dot,
            prev_at,
            prev_colon,
            prev_boundary,
            non_digit_prefix,
            dynamic_single_prefix,
            dynamic_pair_prefix,
            next_close_bracket,
        }
    }

    fn range_all_digits(&self, start: usize, end: usize) -> bool {
        self.non_digit_prefix[end] == self.non_digit_prefix[start]
    }

    fn range_port_dynamic(&self, start: usize, end: usize) -> bool {
        if self.dynamic_single_prefix[end] > self.dynamic_single_prefix[start] {
            return true;
        }
        end > start + 1 && self.dynamic_pair_prefix[end] > self.dynamic_pair_prefix[start + 1]
    }

    fn authority_end(&self, start: usize) -> usize {
        let len = self.raw.len();
        if start >= len {
            return len;
        }
        let base_end = self.next_base[start];
        let at = self.prev_at[base_end];
        let host_start = if at != usize::MAX && at >= start {
            at + 1
        } else {
            start
        };
        self.next_host_sep[host_start].min(base_end)
    }

    /// Find one scheme-less authority/path piece, treating comma and
    /// semicolon as list separators only outside RFC 3986 userinfo (before the
    /// final `@`).
    fn piece(&self, start: usize) -> SchemelessPiece {
        let len = self.raw.len();
        if start >= len {
            return SchemelessPiece {
                end: len,
                head_end: len,
                query_at: None,
            };
        }
        let whitespace_end = self.next_whitespace[start];
        let auth_end = self.authority_end(start);
        let end = whitespace_end.min(self.next_list_sep[auth_end]);
        let query = self.next_query[start];
        let query_at = (query < end).then_some(query);
        SchemelessPiece {
            end,
            head_end: query_at.unwrap_or(end),
            query_at,
        }
    }

    /// Recognize the host/port after userinfo without requiring a dotted
    /// hostname or a resolved port. Ordinary relative paths (`..`, invalid
    /// ports, and `scheme://` tails) still fail so local package specs remain
    /// local.
    fn hostport_recognized(&self, host_start: usize, auth_end: usize) -> bool {
        if host_start >= auth_end {
            return false;
        }
        let bytes = self.raw.as_bytes();
        if bytes[host_start] == b'[' {
            let close = self
                .next_close_bracket
                .as_ref()
                .and_then(|positions| positions.get(host_start + 1))
                .copied()
                .unwrap_or(usize::MAX);
            return close != usize::MAX && close < auth_end && close > host_start + 1;
        }
        if bytes[host_start] == b'.' || self.next_double_dot[host_start] < auth_end {
            return false;
        }
        let colon = self.prev_colon[auth_end];
        if colon != usize::MAX && colon >= host_start {
            if colon <= host_start {
                return false;
            }
            let port_start = colon + 1;
            if port_start == auth_end {
                if !bytes[auth_end..].starts_with(b"//") {
                    return true;
                }
                // An empty-port host followed by `//` is authority/path content
                // after userinfo (`alice:secret@proxy://report`). Keep local
                // `name@file:///...` package specs intact when no credential
                // separator is present.
                let host = &self.raw[host_start..colon];
                if host.eq_ignore_ascii_case("file") {
                    if host_start == 0 {
                        return false;
                    }
                    let at = host_start - 1;
                    let colon = self.prev_colon[at];
                    let boundary = self.prev_boundary[at];
                    return colon != usize::MAX && (boundary == usize::MAX || colon > boundary);
                }
                return true;
            }
            self.range_all_digits(port_start, auth_end)
                || self.range_port_dynamic(port_start, auth_end)
        } else {
            auth_end > host_start
        }
    }

    /// Whether the piece beginning at `start` carries recognized userinfo.
    /// Host and port shape are intentionally not used as URL evidence:
    /// single-label hosts and empty ports still redact.
    fn redacts(&self, start: usize) -> bool {
        let len = self.raw.len();
        if start >= len || self.raw.as_bytes()[start] == b'@' {
            return false;
        }
        let auth_end = self.authority_end(start);
        if auth_end <= start {
            return false;
        }
        let at = self.prev_at[auth_end];
        at != usize::MAX
            && at > start
            && at + 1 < auth_end
            && self.hostport_recognized(at + 1, auth_end)
    }

    /// File targets keep ordinary local names such as `alice:secret@file`
    /// and `report@2024.txt` intact. Only redact a scheme-less authority when
    /// its shape is URL-like (a path after the host or an explicit port).
    fn redacts_url_like(&self, start: usize) -> bool {
        if !self.redacts(start) {
            return false;
        }
        let auth_end = self.authority_end(start);
        let piece = self.piece(start);
        if auth_end < piece.head_end {
            return true;
        }
        let at = self.prev_at[auth_end];
        if at == usize::MAX {
            return false;
        }
        let host_start = at + 1;
        let colon = self.prev_colon[auth_end];
        colon != usize::MAX && colon >= host_start
    }

    /// Whether a scheme-less path component should have its userinfo redacted
    /// in a file target. Relocated output paths can place a credential-bearing
    /// component after directory slashes (`downloads/alice:secret@proxy:/report`),
    /// while ordinary local paths (`downloads/alice@file`,
    /// `downloads/alice@files.example/report`) remain intact.
    fn redacts_file_component(&self, start: usize) -> bool {
        if !self.redacts_url_like(start) {
            return false;
        }
        if start == 0 {
            return true;
        }
        let auth_end = self.authority_end(start);
        let at = self.prev_at[auth_end];
        if at == usize::MAX || at <= start || at >= auth_end {
            return false;
        }
        let colon = self.prev_colon[at];
        if colon != usize::MAX && colon >= start {
            return true;
        }
        let colon = self.prev_colon[auth_end];
        colon != usize::MAX && colon > at && colon < auth_end
    }

    fn redacted_head(&self, start: usize, head_end: usize) -> Option<String> {
        if !self.redacts(start) {
            return None;
        }
        let auth_end = self.authority_end(start);
        let at = self.prev_at[auth_end];
        let hostport = &self.raw[at + 1..auth_end];
        let raw_path = &self.raw[auth_end..head_end];
        let path = raw_path.split('@').next().unwrap_or(raw_path);
        let mut redacted = String::with_capacity(hostport.len() + path.len());
        redacted.push_str(&sanitize_display_hostport(hostport));
        redacted.push_str(path);
        Some(redacted)
    }
}

#[derive(Clone, Copy)]
struct SchemelessPiece {
    end: usize,
    head_end: usize,
    query_at: Option<usize>,
}

fn sanitize_schemeless_text_state(raw: &str) -> (String, bool) {
    if raw.is_empty() {
        return (String::new(), false);
    }
    let bytes = raw.as_bytes();
    if !raw.contains('@') {
        let mut output = String::with_capacity(raw.len());
        let mut in_query = false;
        for ch in raw.chars() {
            if in_query {
                if ch.is_ascii_whitespace() {
                    output.push(ch);
                    in_query = false;
                }
            } else if matches!(ch, '?' | '#') {
                in_query = true;
            } else {
                output.push(ch);
            }
        }
        return (output, in_query);
    }
    let len = bytes.len();
    let scan = SchemelessScan::new(raw);
    let mut output = String::with_capacity(raw.len());
    let mut index = 0usize;
    let mut in_query = false;
    while index < len {
        let byte = bytes[index];
        if in_query {
            if byte.is_ascii_whitespace() {
                output.push(char::from(byte));
                index += 1;
                in_query = false;
            } else if matches!(byte, b',' | b';') && scan.redacts(index + 1) {
                in_query = false;
            } else {
                index += 1;
            }
            continue;
        }
        if byte.is_ascii_whitespace() || matches!(byte, b',' | b';') {
            output.push(char::from(byte));
            index += 1;
            continue;
        }
        let start = index;
        let piece = scan.piece(start);
        let head = &raw[start..piece.head_end];
        if let Some(redacted) = scan.redacted_head(start, piece.head_end) {
            output.push_str(&redacted);
        } else {
            output.push_str(head);
        }
        if let Some(marker) = piece.query_at {
            index = marker;
            in_query = true;
        } else {
            index = piece.end;
            if index == start {
                index += 1;
            }
        }
    }
    (output, in_query)
}

fn sanitize_schemeless_text(raw: &str) -> String {
    sanitize_schemeless_text_state(raw).0
}

fn find_redacting_separator(value: &str) -> Option<usize> {
    if !value.contains('@') || (!value.contains(',') && !value.contains(';')) {
        return None;
    }
    let scan = SchemelessScan::new(value);
    let bytes = value.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(value);
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = sanitized_expansion_end(value, &mut scanner, index, true) {
            index = end;
            continue;
        }
        if matches!(bytes[index], b',' | b';') && scan.redacts(index + 1) {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Sanitize one URL-shaped slice (from a detected URL start up to the next
/// detected start or list boundary), preserving URL path data while stripping
/// userinfo, unresolved port fields, and query/fragment text. When the start
/// lies inside an enclosing query or fragment, `&` and `;` also terminate the
/// nested destination so trailing outer query parameters cannot leak.
fn sanitize_url_interval(
    slice: &str,
    inside_enclosing_query: bool,
    preserve_dynamic_ports: bool,
) -> (String, bool) {
    let Some((scheme, rest)) = split_sanitized_url(slice) else {
        return (sanitize_schemeless_text(slice), false);
    };
    let rest_offset = slice.len() - rest.len();
    let authority_len = network_authority_end(rest, 0, inside_enclosing_query);
    let authority = &rest[..authority_len];
    let hostport = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hostport)| hostport);
    let mut output = String::with_capacity(slice.len());
    output.push_str(scheme);
    output.push_str("://");
    if preserve_dynamic_ports {
        output.push_str(hostport);
    } else {
        output.push_str(&sanitize_display_hostport(hostport));
    }
    let remaining = &slice[rest_offset + authority_len..];
    if inside_enclosing_query {
        let stop = first_enclosing_query_stop(remaining).unwrap_or(remaining.len());
        output.push_str(&remaining[..stop]);
        return (output, true);
    }
    let query_at = first_sanitized_delimiter_outside_expansions(remaining, b"?#", true);
    let path = query_at.map_or(remaining, |position| &remaining[..position]);
    if let Some(position) = find_redacting_separator(path) {
        output.push_str(&path[..position]);
        output.push_str(&sanitize_schemeless_text(&remaining[position..]));
        return (output, query_at.is_some());
    }
    output.push_str(path);
    (output, query_at.is_some())
}

fn is_scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

fn is_common_url_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http"
            | "https"
            | "ws"
            | "wss"
            | "ftp"
            | "ftps"
            | "sftp"
            | "ssh"
            | "scp"
            | "git"
            | "git+http"
            | "git+https"
            | "git+ssh"
            | "git+file"
            | "ssh+git"
            | "file"
            | "data"
            | "ldap"
            | "ldaps"
            | "smtp"
            | "smtps"
            | "imap"
            | "imaps"
            | "mqtt"
            | "mqtts"
            | "telnet"
            | "rtsp"
            | "smb"
            | "nfs"
            | "gopher"
            | "dict"
            | "tftp"
    )
}

/// True when a candidate scheme starts inside or immediately after URL
/// authority userinfo, as in `alice:secret@proxy:/report` or
/// `alice:secret@proxy://report`. Such a scheme-looking suffix is host/path
/// content, not a nested URL. Multi-slash suffixes after an `@` require an
/// explicit userinfo credential colon so package specs such as
/// `demo@https://host` remain recognized nested URLs.
fn scheme_start_inside_authority(
    raw: &str,
    start: usize,
    rest_start: usize,
    slashes: usize,
) -> bool {
    let bytes = raw.as_bytes();
    let mut saw_colon = false;
    let mut at_position = None;
    let mut index = start;
    while index > 0 {
        let byte = bytes[index - 1];
        if matches!(byte, b'/' | b'?' | b'#' | b',' | b';' | b'&') || byte.is_ascii_whitespace() {
            break;
        }
        index -= 1;
        if byte == b'@' {
            if slashes == 1 {
                return true;
            }
            at_position = Some(index);
            break;
        }
        if byte == b':' {
            saw_colon = true;
        }
    }
    if let Some(at) = at_position {
        let mut before = at;
        while before > 0 {
            let byte = bytes[before - 1];
            if matches!(byte, b'/' | b'?' | b'#' | b',' | b';' | b'&') || byte.is_ascii_whitespace()
            {
                break;
            }
            before -= 1;
            if byte == b':' {
                return true;
            }
        }
        let colon = rest_start.saturating_sub(slashes + 1);
        return !is_common_url_scheme(&raw[start..colon]);
    }
    if saw_colon {
        // A `://` fragment inside userinfo before its terminating `@` is not
        // a nested scheme start.
        let mut ahead = rest_start;
        while ahead < bytes.len() {
            let byte = bytes[ahead];
            if matches!(byte, b'/' | b'?' | b'#' | b',' | b';' | b'&') || byte.is_ascii_whitespace()
            {
                break;
            }
            if byte == b'@' {
                return true;
            }
            ahead += 1;
        }
    }
    false
}

#[derive(Clone, Copy)]
struct NetworkUrlStart {
    start: usize,
    colon: usize,
    rest_start: usize,
}

/// Count the slash separator following a scheme colon, treating one slash with
/// a non-empty remainder and any multi-slash forms as URL-like.
fn network_scheme_slashes(raw: &str, colon: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut position = colon + 1;
    let mut slashes = 0usize;
    while position < bytes.len() && bytes[position] == b'/' && slashes < 4 {
        slashes += 1;
        position += 1;
    }
    if slashes == 0 || (slashes == 1 && position >= bytes.len()) {
        return None;
    }
    Some(slashes)
}

/// Find scheme starts for ordinary URL forms (`scheme://`, `scheme:///`, and
/// curl's `scheme:/`) in one forward pass. Backward scans over contiguous
/// scheme-character runs are disjoint, keeping the scan linear.
fn ordinary_network_url_starts(raw: &str, unresolved: &mut bool) -> Vec<NetworkUrlStart> {
    let bytes = raw.as_bytes();
    let mut starts = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b':' {
            if let Some(slashes) = network_scheme_slashes(raw, index) {
                let mut run_start = index;
                while run_start > 0 && is_scheme_byte(bytes[run_start - 1]) {
                    run_start -= 1;
                }
                if let Some(offset) = bytes[run_start..index]
                    .iter()
                    .position(|byte| byte.is_ascii_alphabetic())
                {
                    let start = run_start + offset;
                    let scheme = &raw[start..index];
                    let rest_start = index + 1 + slashes;
                    let skip = scheme.eq_ignore_ascii_case("file")
                        || static_one_slash_hostlike_scheme(scheme, slashes)
                        || scheme_start_inside_authority(raw, start, rest_start, slashes);
                    if !skip
                        && starts
                            .last()
                            .is_none_or(|last: &NetworkUrlStart| last.start != start)
                    {
                        starts.push(NetworkUrlStart {
                            start,
                            colon: index,
                            rest_start,
                        });
                    }
                } else {
                    *unresolved = true;
                }
            }
        }
        index += 1;
    }
    starts
}

/// Find URL starts that depend on `{{...}}`, shell variable, or backtick
/// scheme templates. Called only when an unresolved colon-slash candidate was
/// seen, so ordinary multi-URL arguments avoid this extra pass.
fn dynamic_network_url_starts(raw: &str) -> Vec<NetworkUrlStart> {
    let bytes = raw.as_bytes();
    let ends = placeholder_end_map(raw);
    let prefix = if ends.iter().any(Option::is_some) {
        boundary_prefix(raw)
    } else {
        Vec::new()
    };
    let dynamic = DynamicTokenTable::new(raw);
    let embedded = EmbeddedSchemeTable::new(raw, &ends, &prefix, &dynamic);
    let mut starts = Vec::new();
    let mut index = 0usize;
    let mut covered_scheme_end = 0usize;
    while index < bytes.len() {
        if index < covered_scheme_end {
            index += 1;
            continue;
        }
        let previous_scheme = index > 0 && is_scheme_byte(bytes[index - 1]);
        let starter = bytes[index] == b'$'
            || bytes[index] == b'`'
            || (bytes[index] == b'{' && bytes.get(index + 1) == Some(&b'{'));
        if index == 0 || !previous_scheme || starter {
            if let Some((colon, rest_start)) = embedded.get(index) {
                if colon > covered_scheme_end {
                    covered_scheme_end = colon;
                }
                let slashes = rest_start - colon - 1;
                let scheme = &raw[index..colon];
                if !scheme.eq_ignore_ascii_case("file")
                    && !static_one_slash_hostlike_scheme(scheme, slashes)
                    && !scheme_start_inside_authority(raw, index, rest_start, slashes)
                    && starts
                        .last()
                        .is_none_or(|last: &NetworkUrlStart| last.start != index)
                {
                    starts.push(NetworkUrlStart {
                        start: index,
                        colon,
                        rest_start,
                    });
                }
            }
        }
        index += 1;
    }
    starts
}

fn merge_sorted_starts(
    left: &[NetworkUrlStart],
    right: &[NetworkUrlStart],
) -> Vec<NetworkUrlStart> {
    let mut merged = Vec::with_capacity(left.len() + right.len());
    let mut left_index = 0usize;
    let mut right_index = 0usize;
    while left_index < left.len() || right_index < right.len() {
        let next = match (left.get(left_index), right.get(right_index)) {
            (Some(left_start), Some(right_start)) if left_start.start <= right_start.start => {
                left_index += 1;
                *left_start
            }
            (Some(left_start), None) => {
                left_index += 1;
                *left_start
            }
            (_, Some(right_start)) => {
                right_index += 1;
                *right_start
            }
            (None, None) => break,
        };
        if merged
            .last()
            .is_none_or(|last: &NetworkUrlStart| last.start != next.start)
        {
            merged.push(next);
        }
    }
    merged
}

fn network_url_starts(raw: &str) -> Vec<NetworkUrlStart> {
    let mut unresolved = false;
    let mut starts = ordinary_network_url_starts(raw, &mut unresolved);
    if unresolved && raw.bytes().any(|byte| matches!(byte, b'$' | b'`' | b'{')) {
        let dynamic = dynamic_network_url_starts(raw);
        if !dynamic.is_empty() {
            starts = merge_sorted_starts(&starts, &dynamic);
        }
    }
    starts
}

fn target_authority_has_userinfo(authority: &str) -> bool {
    authority
        .rsplit_once('@')
        .is_some_and(|(userinfo, _host)| !userinfo.is_empty())
}

/// Return `true` when any URL-like component carries non-empty userinfo,
/// recognizing one-, two-, and multi-slash separators as well as multi-URL
/// arguments and scheme-less authorities.
pub(super) fn network_target_has_userinfo(raw: &str) -> bool {
    if !raw.contains('@') {
        return false;
    }
    let mut last_authority = None;
    for entry in network_url_starts(raw) {
        if last_authority == Some((entry.colon, entry.rest_start)) {
            continue;
        }
        last_authority = Some((entry.colon, entry.rest_start));
        let authority_end = network_authority_end(raw, entry.rest_start, false);
        let authority = &raw[entry.rest_start..authority_end];
        if target_authority_has_userinfo(authority) {
            return true;
        }
    }
    let bytes = raw.as_bytes();
    let scan = SchemelessScan::new(raw);
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_whitespace() || matches!(byte, b',' | b';') {
            index += 1;
            continue;
        }
        if scan.redacts(index) {
            return true;
        }
        let piece = scan.piece(index);
        index = if piece.end > index {
            piece.end
        } else {
            index + 1
        };
    }
    false
}

/// Sanitize a raw network operand for policy-visible structured evidence:
/// strip URL userinfo and query/fragment data but preserve unresolved port
/// fields so network analysis can still record uncertainty.
pub(super) fn sanitize_network_operand(raw: &str) -> String {
    if let Some((prefix, rest)) = dev_network_prefix(raw) {
        return format!("{prefix}{}", sanitize_network_target_body(rest, false));
    }
    sanitize_network_target_mode(raw, true)
}

/// Sanitize a raw network target for human-readable action descriptions.
///
/// Raw targets remain available for policy evaluation, but action strings must
/// not leak URL userinfo or query/fragment data. Every credential-bearing URL,
/// scheme-less authority, or nested destination in a multi-URL argument is
/// processed in one linear pass.
pub(super) fn sanitize_network_target(raw: &str) -> String {
    if let Some((prefix, rest)) = dev_network_prefix(raw) {
        return format!("{prefix}{}", sanitize_network_target_body(rest, false));
    }
    sanitize_network_target_mode(raw, false)
}

fn dev_network_prefix(raw: &str) -> Option<(&'static str, &str)> {
    if let Some(rest) = raw.strip_prefix("/dev/tcp/") {
        return Some(("/dev/tcp/", rest));
    }
    raw.strip_prefix("/dev/udp/")
        .map(|rest| ("/dev/udp/", rest))
}

// Sanitize an ordinary network target body (including an embedded URL after a
// `/dev/tcp`/`/dev/udp` prefix) without leaking userinfo or query/fragments.
// URL targets use conservative ambiguous `$@`/`$?`/`$#` delimiter handling
// because lexical quoting was lost in rendering; `/dev/tcp`/`/dev/udp` host
// bodies keep real `$?` expansion spelling intact while still stripping literal
// query/fragment suffixes.
fn sanitize_network_target_body(raw: &str, ambiguous_delimiters: bool) -> String {
    let fragment_end =
        first_sanitized_delimiter_outside_expansions(raw, b"#", ambiguous_delimiters)
            .unwrap_or(raw.len());
    let without_fragment = &raw[..fragment_end];
    let query_end =
        first_sanitized_delimiter_outside_expansions(without_fragment, b"?", ambiguous_delimiters)
            .unwrap_or(without_fragment.len());
    let without_query = &without_fragment[..query_end];
    if let Some((scheme, rest)) = split_sanitized_url(without_query) {
        let split = split_authority_for_redaction(rest, ambiguous_delimiters);
        return format!("{scheme}://{}{}", split.host, split.rest);
    }
    if !without_query.starts_with('@') {
        let split = split_authority_for_redaction(without_query, ambiguous_delimiters);
        if split.userinfo.is_some() {
            return split.host.to_string();
        }
    }
    without_query.to_string()
}

fn sanitize_network_target_mode(raw: &str, preserve_dynamic_ports: bool) -> String {
    let starts = network_url_starts(raw);
    if starts.is_empty() {
        return sanitize_schemeless_text(raw);
    }
    let bytes = raw.as_bytes();
    let mut output = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    let mut inside_enclosing_query = false;
    for (index, entry) in starts.iter().enumerate() {
        let start = entry.start;
        if start < cursor {
            continue;
        }
        let next_start = starts.get(index + 1).map_or(raw.len(), |next| next.start);
        let has_next = index + 1 < starts.len();
        // Bound the whitespace search to the current URL interval so repeated
        // URLs separated by commas stay linear rather than rescanning the
        // remaining suffix for every scheme.
        let whitespace_end = first_whitespace_outside_sanitized_expansions(&raw[start..next_start])
            .map_or(next_start, |offset| start + offset);
        let original_end = whitespace_end;
        let mut content_end = original_end;
        if has_next {
            while content_end > start && matches!(bytes[content_end - 1], b'/' | b',' | b';') {
                content_end -= 1;
            }
        }
        if start > cursor {
            let (sanitized, ends_in_query) = sanitize_schemeless_text_state(&raw[cursor..start]);
            output.push_str(&sanitized);
            inside_enclosing_query = ends_in_query;
        }
        let (sanitized, ends_in_query) = sanitize_url_interval(
            &raw[start..content_end],
            inside_enclosing_query,
            preserve_dynamic_ports,
        );
        output.push_str(&sanitized);
        if has_next {
            output.push_str(&raw[content_end..original_end]);
        }
        cursor = original_end;
        if next_start > original_end {
            inside_enclosing_query = false;
        } else {
            inside_enclosing_query = ends_in_query;
        }
    }
    output.push_str(&sanitize_schemeless_text(&raw[cursor..]));
    output
}

fn placeholder_end_map(raw: &str) -> Vec<Option<usize>> {
    let bytes = raw.as_bytes();
    if !raw.contains("{{") {
        return Vec::new();
    }
    let mut ends = vec![None; bytes.len()];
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

fn barrier_prefix(bytes: &[u8], is_barrier: impl Fn(u8) -> bool) -> Vec<usize> {
    let mut prefix = Vec::with_capacity(bytes.len() + 1);
    let mut count = 0usize;
    prefix.push(0);
    for &byte in bytes {
        if is_barrier(byte) {
            count += 1;
        }
        prefix.push(count);
    }
    prefix
}

fn next_byte_position(bytes: &[u8], needle: u8) -> Vec<usize> {
    let mut next = vec![usize::MAX; bytes.len() + 1];
    let mut current = usize::MAX;
    for (index, &byte) in bytes.iter().enumerate().rev() {
        if byte == needle {
            current = index;
        }
        next[index] = current;
    }
    next
}

fn is_shell_special_parameter(byte: u8) -> bool {
    matches!(
        byte,
        b'*' | b'@' | b'?' | b'!' | b'#' | b'$' | b'-' | b'_' | b'0'..=b'9'
    )
}

/// Precomputed token boundaries for dynamic shell fragments scanned by
/// [`embedded_url_start`]. Building these arrays once keeps repeated boundary
/// probes with unmatched `$(`, `${`, or backtick fragments linear in input
/// length instead of rescanning the remaining suffix at every boundary.
struct DynamicTokenTable {
    paren_match: Vec<usize>,
    paren_barriers: Vec<usize>,
    brace_close: Vec<usize>,
    brace_barriers: Vec<usize>,
    backtick_close: Vec<usize>,
    backtick_barriers: Vec<usize>,
}

impl DynamicTokenTable {
    fn new(raw: &str) -> Self {
        let bytes = raw.as_bytes();
        let needs_paren = raw.contains("$(");
        let needs_brace = raw.contains("${");
        let needs_backtick = raw.contains('`');

        let mut paren_match = Vec::new();
        if needs_paren {
            paren_match = vec![usize::MAX; bytes.len()];
            let mut stack = Vec::new();
            for (index, &byte) in bytes.iter().enumerate() {
                if byte == b'(' {
                    stack.push(index);
                } else if byte == b')' {
                    if let Some(open) = stack.pop() {
                        paren_match[open] = index;
                    }
                }
            }
        }
        let paren_barriers = if needs_paren {
            barrier_prefix(bytes, |byte| {
                matches!(byte, b'/' | b'?' | b'#' | b'\r' | b'\n')
            })
        } else {
            Vec::new()
        };
        let brace_close = if needs_brace {
            next_byte_position(bytes, b'}')
        } else {
            Vec::new()
        };
        let brace_barriers = if needs_brace {
            barrier_prefix(bytes, |byte| {
                matches!(
                    byte,
                    b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'`'
                )
            })
        } else {
            Vec::new()
        };
        let backtick_close = if needs_backtick {
            next_byte_position(bytes, b'`')
        } else {
            Vec::new()
        };
        let backtick_barriers = if needs_backtick {
            barrier_prefix(bytes, |byte| {
                matches!(
                    byte,
                    b'/' | b'?' | b'#' | b':' | b' ' | b'\t' | b'\r' | b'\n' | b'\\'
                )
            })
        } else {
            Vec::new()
        };
        Self {
            paren_match,
            paren_barriers,
            brace_close,
            brace_barriers,
            backtick_close,
            backtick_barriers,
        }
    }

    /// Consume a shell variable token (`$NAME`, `${...}`, `$(...)`, `$1`,
    /// or a special parameter such as `$*`, `$@`, `$?`, `$$`) used as part of
    /// a dynamic URL scheme prefix, returning the byte after the token.
    fn shell_variable_end(&self, raw: &str, start: usize) -> Option<usize> {
        let bytes = raw.as_bytes();
        let after = start + 1;
        let first = *bytes.get(after)?;
        match first {
            b'{' => {
                let interior = after + 1;
                if interior >= bytes.len() || bytes[interior] == b'}' {
                    return None;
                }
                if is_shell_special_parameter(bytes[interior])
                    && bytes.get(interior + 1) == Some(&b'}')
                {
                    return Some(interior + 2);
                }
                let close = *self.brace_close.get(interior)?;
                if close == usize::MAX || self.brace_barriers[close] > self.brace_barriers[interior]
                {
                    return None;
                }
                Some(close + 1)
            }
            b'(' => {
                let close = *self.paren_match.get(after)?;
                if close == usize::MAX || self.paren_barriers[close] > self.paren_barriers[after] {
                    return None;
                }
                Some(close + 1)
            }
            b'*' | b'@' | b'?' | b'!' | b'#' | b'$' | b'-' => Some(after + 1),
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                let mut index = after + 1;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
                {
                    index += 1;
                }
                Some(index)
            }
            byte if byte.is_ascii_digit() => Some(after + 1),
            _ => None,
        }
    }

    /// Consume a backtick-delimited command substitution used in a dynamic URL
    /// scheme prefix. Whitespace and URL delimiters bound the scan so malformed
    /// input stays linear and cannot swallow an entire path.
    fn backtick_scheme_end(&self, raw: &str, start: usize) -> Option<usize> {
        let bytes = raw.as_bytes();
        let index = start + 1;
        if index >= bytes.len() || bytes[index] == b'`' {
            return None;
        }
        let close = *self.backtick_close.get(index)?;
        if close == usize::MAX || self.backtick_barriers[close] > self.backtick_barriers[index] {
            return None;
        }
        Some(close + 1)
    }
}

#[derive(Clone, Copy)]
struct EmbeddedSchemeCont {
    colon: usize,
    has_placeholder: bool,
    ordinary_len: u8,
}

/// Precomputed embedded URL start table. A single backward dynamic-programming
/// pass resolves every scheme continuation, so repeated probes at adjacent
/// bytes (for example thousands of `${x}` tokens) no longer rescan the
/// remaining suffix.
struct EmbeddedSchemeTable {
    starts: Vec<Option<(usize, usize)>>,
}

impl EmbeddedSchemeTable {
    fn new(
        raw: &str,
        ends: &[Option<usize>],
        prefix: &[usize],
        dynamic: &DynamicTokenTable,
    ) -> Self {
        let bytes = raw.as_bytes();
        let len = bytes.len();
        let mut cont: Vec<Option<EmbeddedSchemeCont>> = vec![None; len];
        for index in (0..len).rev() {
            let byte = bytes[index];
            if byte == b':' {
                cont[index] = Some(EmbeddedSchemeCont {
                    colon: index,
                    has_placeholder: false,
                    ordinary_len: 0,
                });
                continue;
            }
            if matches!(byte, b'{' | b'$' | b'`') {
                let next_index = if byte == b'{' && bytes.get(index + 1) == Some(&b'{') {
                    valid_placeholder_end(raw, ends, prefix, index)
                } else if byte == b'$' {
                    dynamic.shell_variable_end(raw, index)
                } else if byte == b'`' {
                    dynamic.backtick_scheme_end(raw, index)
                } else {
                    None
                };
                if let Some(end) = next_index {
                    if let Some(mut entry) = cont.get(end).copied().flatten() {
                        entry.has_placeholder = true;
                        cont[index] = Some(entry);
                    }
                }
                continue;
            }
            if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.' | b'_') {
                if let Some(mut entry) = cont.get(index + 1).copied().flatten() {
                    entry.ordinary_len = entry.ordinary_len.saturating_add(1).min(2);
                    cont[index] = Some(entry);
                }
            }
        }
        let mut starts = vec![None; len];
        for index in 0..len {
            let byte = bytes[index];
            let can_start = byte.is_ascii_alphabetic()
                || byte == b'$'
                || byte == b'`'
                || (byte == b'{' && bytes.get(index + 1) == Some(&b'{'));
            if !can_start {
                continue;
            }
            let Some(entry) = cont[index] else {
                continue;
            };
            if !entry.has_placeholder && entry.ordinary_len == 1 {
                continue;
            }
            let colon = entry.colon;
            if colon <= index {
                continue;
            }
            if !entry.has_placeholder && raw[index..colon].eq_ignore_ascii_case("file") {
                continue;
            }
            let mut rest_start = colon + 1;
            let mut slashes = 0usize;
            while rest_start < len && bytes[rest_start] == b'/' && slashes < 4 {
                slashes += 1;
                rest_start += 1;
            }
            if !(1..=3).contains(&slashes) || rest_start >= len {
                continue;
            }
            starts[index] = Some((colon, rest_start));
        }
        Self { starts }
    }

    fn get(&self, start: usize) -> Option<(usize, usize)> {
        self.starts.get(start).copied().flatten()
    }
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
    let dynamic = DynamicTokenTable::new(raw);
    let embedded = EmbeddedSchemeTable::new(raw, &ends, &prefix, &dynamic);
    let schemeless = raw.contains('@').then(|| SchemelessScan::new(raw));
    let mut output: Option<String> = None;
    let mut last_copy = 0usize;
    let mut index = 0usize;
    let mut at_boundary = true;
    let mut saw_url = false;
    let mut inside_enclosing_query = false;
    let mut scanner = DynamicExpansionScanner::new(raw);
    while index < bytes.len() {
        let byte = bytes[index];
        if saw_url && (byte == b'?' || byte == b'#') {
            if let Some(buffer) = output.as_mut() {
                buffer.push_str(&raw[last_copy..index]);
            }
            let mut end = index + 1;
            while end < bytes.len() {
                let current = bytes[end];
                if current.is_ascii_whitespace() {
                    break;
                }
                if matches!(current, b',' | b';') && embedded.get(end + 1).is_some() {
                    break;
                }
                if embedded.get(end).is_some() {
                    break;
                }
                end += 1;
            }
            let at_embedded = embedded.get(end).is_some();
            let at_nested_delimiter = end < bytes.len()
                && matches!(bytes[end], b',' | b';')
                && embedded.get(end + 1).is_some();
            if at_embedded || at_nested_delimiter {
                at_boundary = true;
                inside_enclosing_query = true;
            } else {
                inside_enclosing_query = false;
            }
            last_copy = end;
            index = end;
            saw_url = false;
            continue;
        }
        if saw_url
            && inside_enclosing_query
            && (byte == b'&' || (byte == b';' && embedded.get(index + 1).is_none()))
        {
            if let Some(buffer) = output.as_mut() {
                buffer.push_str(&raw[last_copy..index]);
            }
            let mut end = index + 1;
            while end < bytes.len() {
                let current = bytes[end];
                if current.is_ascii_whitespace() {
                    break;
                }
                if matches!(current, b',' | b';') && embedded.get(end + 1).is_some() {
                    break;
                }
                if embedded.get(end).is_some() {
                    break;
                }
                end += 1;
            }
            let at_embedded = embedded.get(end).is_some();
            let at_nested_delimiter = end < bytes.len()
                && matches!(bytes[end], b',' | b';')
                && embedded.get(end + 1).is_some();
            if at_embedded || at_nested_delimiter {
                at_boundary = true;
                inside_enclosing_query = true;
            } else {
                inside_enclosing_query = false;
            }
            last_copy = end;
            index = end;
            saw_url = false;
            continue;
        }
        if at_boundary {
            if let Some((colon, rest_start)) = embedded.get(index) {
                if let Some((nested_colon, nested_rest)) = embedded.get(rest_start) {
                    let nested_scheme = &raw[rest_start..nested_colon];
                    let nested_slashes = nested_rest - nested_colon - 1;
                    if !static_one_slash_hostlike_scheme(nested_scheme, nested_slashes) {
                        index = rest_start;
                        at_boundary = true;
                        continue;
                    }
                }
                let buffer = output.get_or_insert_with(|| String::with_capacity(raw.len()));
                buffer.push_str(&raw[last_copy..index]);
                let scheme = &raw[index..colon];
                let (scanner_end, _) = scanner.authority_bounds_sanitized(rest_start, true);
                let authority_end =
                    network_authority_end(raw, rest_start, inside_enclosing_query).min(scanner_end);
                let authority = &raw[rest_start..authority_end];
                let host = authority
                    .rsplit_once('@')
                    .map_or(authority, |(_, host)| host);
                buffer.push_str(scheme);
                buffer.push_str("://");
                buffer.push_str(&sanitize_display_hostport(host));
                last_copy = authority_end;
                index = authority_end;
                saw_url = true;
                at_boundary = false;
                continue;
            }
            if let Some(scan) = schemeless.as_ref() {
                if scan.redacts_file_component(index) {
                    let piece = scan.piece(index);
                    if let Some(redacted) = scan.redacted_head(index, piece.head_end) {
                        let buffer = output.get_or_insert_with(|| String::with_capacity(raw.len()));
                        buffer.push_str(&raw[last_copy..index]);
                        buffer.push_str(&redacted);
                        if let Some(marker) = piece.query_at {
                            last_copy = marker;
                            index = marker;
                            saw_url = true;
                        } else {
                            last_copy = piece.end;
                            index = piece.end;
                            saw_url = false;
                        }
                        at_boundary = false;
                        continue;
                    }
                }
            }
        }
        if byte == b'{' && bytes.get(index + 1) == Some(&b'{') {
            if let Some(end) = valid_placeholder_end(raw, &ends, &prefix, index) {
                if !raw[index..end]
                    .bytes()
                    .any(|byte| matches!(byte, b'@' | b'?' | b'#'))
                {
                    index = end;
                    at_boundary = false;
                    continue;
                }
            }
        }
        at_boundary = matches!(byte, b'/' | b',' | b';' | b' ' | b'\t' | b'\n' | b'\r');
        if byte.is_ascii_whitespace()
            || (matches!(byte, b',' | b';') && embedded.get(index + 1).is_some())
        {
            saw_url = false;
            if byte.is_ascii_whitespace() {
                inside_enclosing_query = false;
            }
        }
        index += 1;
    }
    if let Some(mut buffer) = output {
        buffer.push_str(&raw[last_copy..]);
        buffer
    } else {
        raw.to_string()
    }
}

fn dev_network_operations(
    target: &str,
    kind: RedirectKind,
    dialect: ShellDialect,
) -> Vec<NetworkOperation> {
    let file_open = matches!(
        kind,
        RedirectKind::Stdin
            | RedirectKind::StdoutTruncate
            | RedirectKind::StdoutAppend
            | RedirectKind::StdoutClobber
            | RedirectKind::ReadWrite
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
        return Vec::new();
    }
    match kind {
        RedirectKind::Stdin => vec![NetworkOperation::Receive],
        RedirectKind::ReadWrite => {
            vec![NetworkOperation::Receive, NetworkOperation::Send]
        }
        _ => vec![NetworkOperation::Send],
    }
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

// Structured dynamic expansion recognition is shared with network authority
// parsing through `crate::dynamic`, which builds match tables once per text
// so repeated unmatched openers stay linear.

fn host_literal_bytes_invalid(host: &str) -> bool {
    let bytes = host.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(host);
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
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
    let mut scanner = DynamicExpansionScanner::new(host);
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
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
    match last_delimiter_outside_expansions(rest, b"/") {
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
/// Whether a network redirect target fails the same static host validation
/// used for legacy network intents. Used by canonical lowering so network
/// redirect endpoints stay in agreement with legacy evidence.
pub(super) fn dev_network_target_unresolved(target: &str, operations: &[NetworkOperation]) -> bool {
    let Some(operation) = operations.first().copied() else {
        return false;
    };
    match dev_network_intent(target, operation) {
        IntentKind::NetworkReceive { targets, .. } | IntentKind::NetworkSend { targets, .. } => {
            targets.is_empty()
                || targets
                    .iter()
                    .all(|resolved| resolved == UNRESOLVED_NETWORK_TARGET)
        }
        _ => true,
    }
}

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
            | RedirectKind::StdoutClobber
            | RedirectKind::ReadWrite
            | RedirectKind::StdoutStderrTruncate
            | RedirectKind::StdoutStderrAppend
    );
    let network_operations = dev_network_operations(&target, kind, dialect);
    let network_operation = network_operations.first().copied();
    RedirectIntent {
        fd: r.fd,
        kind,
        target,
        is_write,
        network_operation,
        network_operations,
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
        if !redirect.network_operations.is_empty() {
            for operation in &redirect.network_operations {
                push_unique_intent(
                    intents,
                    &mut seen,
                    dev_network_intent(&redirect.target, *operation),
                );
            }
            continue;
        }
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
            RedirectKind::StdoutTruncate
            | RedirectKind::StdoutClobber
            | RedirectKind::StdoutStderrTruncate => {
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
            RedirectKind::ReadWrite => {
                push_unique_intent(
                    intents,
                    &mut seen,
                    IntentKind::ReadFiles {
                        targets: vec![redirect.target.clone()],
                    },
                );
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

pub(super) struct EffectInputs<'a> {
    pub(super) intents: &'a [IntentKind],
    pub(super) positional: &'a [String],
    pub(super) env_keys: &'a [String],
    pub(super) raw_args: &'a [String],
    pub(super) unresolved_network_targets: &'a [String],
}

pub(super) fn effects_from_intents(
    program: &str,
    delegated_program: Option<&str>,
    env_wrapper_assignments: bool,
    inputs: EffectInputs<'_>,
) -> Vec<Effect> {
    let EffectInputs {
        intents,
        positional,
        env_keys,
        raw_args,
        unresolved_network_targets,
    } = inputs;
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
    let mut net_raw_operands = Vec::new();
    let mut net_raw_operands_seen = HashSet::new();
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
                raw_operands,
            } => {
                for domain in domains {
                    push_unique_str(&mut net_domains, &mut net_domains_seen, domain);
                    push_unique_str(&mut net_targets, &mut net_targets_seen, domain);
                }
                for ip in ip_addresses {
                    push_unique_str(&mut net_ip_addresses, &mut net_ip_addresses_seen, ip);
                    push_unique_str(&mut net_targets, &mut net_targets_seen, ip);
                }
                for raw_operand in raw_operands {
                    push_unique_str(
                        &mut net_raw_operands,
                        &mut net_raw_operands_seen,
                        raw_operand,
                    );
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
        for target in unresolved_network_targets {
            push_unique_str(&mut net_targets, &mut net_targets_seen, target);
        }
        effects.push(Effect::Network {
            targets: net_targets,
            domains: net_domains,
            ip_addresses: net_ip_addresses,
            raw_operands: net_raw_operands,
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
        if effective_name == "getopts" {
            let getopts_args = if raw_args.is_empty() {
                positional
            } else {
                raw_args
            };
            if let Some(destination) = getopts_destination_variable(getopts_args) {
                if is_shell_identifier(destination) {
                    push_unique_str(&mut keys, &mut keys_seen, destination);
                }
            }
        } else if effective_name == "read" {
            let read_args = if raw_args.is_empty() {
                positional
            } else {
                raw_args
            };
            for destination in read_destination_variables(read_args) {
                if is_shell_identifier(destination) {
                    push_unique_str(&mut keys, &mut keys_seen, destination);
                }
            }
        } else {
            let set_positional_prefix = if effective_name == "set" && !raw_args.is_empty() {
                let mut count = 0usize;
                for arg in raw_args {
                    if arg == "--" {
                        break;
                    }
                    if arg == "-" || !arg.starts_with('-') {
                        count += 1;
                    }
                }
                count.min(positional.len())
            } else {
                positional.len()
            };
            for (index, arg) in positional.iter().enumerate() {
                if arg.starts_with('-') {
                    continue;
                }
                if effective_name == "set" && (index >= set_positional_prefix || !arg.contains('='))
                {
                    // `set -- args` assigns positional parameters, not named
                    // environment variables; preserve `set VAR=...` assignments.
                    continue;
                }
                if !arg.contains('=') && !declaration_builtin {
                    continue;
                }
                let Some(key) = declared_variable_name(arg, declaration_builtin) else {
                    continue;
                };
                push_unique_str(&mut keys, &mut keys_seen, key);
            }
        }
    }
    if !keys.is_empty() {
        effects.push(Effect::EnvMutation { keys });
    }

    let mut unknown_reasons: Vec<String> = Vec::new();
    if matches!(effective_name, "alias" | "unalias") {
        unknown_reasons.push("shell alias table mutation is not statically resolvable".to_string());
    }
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
            path == UNRESOLVED_FILE_TARGET
                || target_text_is_dynamic(path)
                || path.split('/').any(|part| part == "..")
        }),
        _ => false,
    });
    if has_unresolved_path {
        unknown_reasons.push("unresolved file target".to_string());
    }
    let has_unresolved_network = effects.iter().any(|effect| match effect {
        Effect::Network {
            targets,
            raw_operands,
            ..
        } => {
            targets
                .iter()
                .any(|target| is_unresolved_network_target(target))
                || raw_operands
                    .iter()
                    .any(|operand| target_text_is_dynamic(operand))
        }
        _ => false,
    });
    let dynamic_network_operand = effects
        .iter()
        .any(|effect| matches!(effect, Effect::Network { .. }))
        && if matches!(effective_name, "scp" | "sftp" | "rsync") {
            // Transfer clients classify positional targets from the projected
            // operand list; check those targets instead of raw positional
            // tokens so excluded option values never manufacture uncertainty.
            effects.iter().any(|effect| match effect {
                Effect::FileRead { paths }
                | Effect::FileWrite { paths, .. }
                | Effect::FileDelete { paths, .. }
                | Effect::FileMetadata { paths } => {
                    paths.iter().any(|path| target_text_is_dynamic(path))
                }
                _ => false,
            })
        } else {
            positional.iter().any(|arg| target_text_is_dynamic(arg))
        };
    if has_unresolved_network || dynamic_network_operand {
        unknown_reasons.push("unresolved network target".to_string());
    }
    if !unknown_reasons.is_empty() {
        effects.push(Effect::Unknown {
            reason: unknown_reasons.join("; "),
        });
    }

    effects
}

fn is_shell_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// Resolve the destination variable operand of `getopts optstring name ...`.
/// A lone `-` is a valid optstring in Bash; only a leading `--` acts as the
/// builtin option terminator. Parsed option operands are not destinations.
fn getopts_destination_variable(args: &[String]) -> Option<&str> {
    let index = usize::from(args.first().is_some_and(|arg| arg == "--"));
    args.get(index)?;
    args.get(index + 1).map(String::as_str)
}

/// Recognize `NAME=value` and `NAME+=value` assignment operands, stripping a
/// single append operator before validating the variable identifier.
fn declared_variable_name(arg: &str, declaration_builtin: bool) -> Option<&str> {
    if let Some((key, _)) = arg.split_once('=') {
        let key = key.strip_suffix('+').unwrap_or(key);
        return is_shell_identifier(key).then_some(key);
    }
    (declaration_builtin && is_shell_identifier(arg)).then_some(arg)
}

/// Collect the destination variables of Bash `read`, skipping value-taking
/// option arguments (`-i`, `-d`, `-n`, `-N`, `-t`, `-u`, `-p`) while keeping
/// the array destination of `-a` and all ordinary NAME operands.
fn read_destination_variables(args: &[String]) -> Vec<&str> {
    let mut names = Vec::new();
    let mut array_name: Option<&str> = None;
    let mut parse_options = true;
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if parse_options && arg == "--" {
            parse_options = false;
            index += 1;
            continue;
        }
        if parse_options && arg.starts_with('-') && arg.len() > 1 {
            let mut consumed_next = false;
            let rest = &arg[1..];
            for (offset, ch) in rest.char_indices() {
                match ch {
                    'e' | 'E' | 'r' | 's' => {}
                    'a' => {
                        let attached = &rest[offset + ch.len_utf8()..];
                        if attached.is_empty() {
                            consumed_next = true;
                            if let Some(value) = args.get(index + 1) {
                                array_name = Some(value.as_str());
                            }
                        } else {
                            array_name = Some(attached);
                        }
                        break;
                    }
                    'd' | 'i' | 'n' | 'N' | 'p' | 't' | 'u' => {
                        let attached = &rest[offset + ch.len_utf8()..];
                        if attached.is_empty() {
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            index += if consumed_next { 2 } else { 1 };
            continue;
        }
        names.push(arg);
        index += 1;
    }
    if let Some(array) = array_name {
        return vec![array];
    }
    names
}

fn target_text_is_dynamic(value: &str) -> bool {
    value.contains('$')
        || value.contains('`')
        || value.contains("{{")
        || value.contains("}}")
        || value.contains("<(")
        || value.contains(">(")
}

fn is_unresolved_network_target(target: &str) -> bool {
    target.contains("unknown.invalid")
        || target.contains("unresolved")
        || target_text_is_dynamic(target)
}

/// Collect raw network target evidence whose value cannot be validated as a
/// static destination, so it stays policy-visible without polluting typed DNS
/// domain/IP fields.
pub(super) fn collect_unresolved_network_targets(targets: &[String]) -> Vec<String> {
    targets
        .iter()
        .filter(|target| is_unresolved_network_target(target))
        .cloned()
        .collect()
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
                    raw_operands: Vec::new(),
                });
                expected_targets.push(format!("host{index}.example"));
                expected_targets.push(format!("10.0.1.{index}"));
            }
        }
        intents.push(IntentKind::NetworkListen {
            ports: vec![8443, 8443],
        });

        let effects = effects_from_intents(
            "curl",
            None,
            false,
            EffectInputs {
                intents: &intents,
                positional: &[],
                env_keys: &[],
                raw_args: &[],
                unresolved_network_targets: &[],
            },
        );
        let Effect::Network {
            targets,
            domains,
            ip_addresses,
            raw_operands,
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
        assert!(raw_operands.is_empty());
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
