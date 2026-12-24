//! Network target parsing, classification, and target collection.
use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;

use super::options::url_scheme_port;
use super::{UNRESOLVED_NETWORK_DOMAIN, UNRESOLVED_NETWORK_TARGET};
use crate::dynamic::{
    authority_end_without_expansions, first_delimiter_outside_expansions,
    split_authority_without_expansions, strip_internal_markers, DynamicExpansionScanner,
};
use crate::vocab::NetworkTargetKind;

// Longest textual unbracketed IPv6 host is an IPv4-mapped address (45 bytes)
// plus an RFC 6874 zone (`%` + at most 255 bytes).
const MAX_UNBRACKETED_IPV6_HOST_BYTES: usize = 45 + 1 + 255;

pub(super) const DNS_RECORD_TYPES: &[&str] = &[
    "A", "AAAA", "AFSDB", "ANY", "CAA", "CNAME", "DNSKEY", "DS", "HINFO", "HTTPS", "MX", "NAPTR",
    "NS", "NSEC", "NSEC3", "PTR", "RRSIG", "SOA", "SRV", "SVCB", "TLSA", "TXT", "TYPE33",
];

pub(super) const HOST_FIRST_TOOLS: &[&str] = &[
    "ssh",
    "mosh",
    "telnet",
    "ftp",
    "lftp",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ping",
    "ping6",
    "fping",
    "traceroute",
    "traceroute6",
    "tracepath",
    "mtr",
    "whois",
    "sftp",
    "rcp",
    "rlogin",
    "rsh",
    "nmap",
    "masscan",
    "rustscan",
    "ssh-keyscan",
];

pub(super) const URL_TOOLS: &[&str] = &["curl", "wget", "http", "https", "xh", "aria2c"];
pub(super) const TRANSFER_TOOLS: &[&str] = &["scp", "sftp", "rsync", "rclone"];

// RFC 6874 ZoneID: 1*( unreserved / pct-encoded ). Cap the textual zone so an
// oversized hostname cannot spend unbounded classification work while still
// accepting interface names, numeric zones, and escape prefixes.
fn is_valid_ipv6_zone(zone: &str) -> bool {
    if zone.is_empty() || zone.len() > 255 {
        return false;
    }
    let bytes = zone.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            index += 1;
        } else if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            return false;
        }
    }
    true
}

pub(super) fn parse_ip_literal(raw: &str) -> Option<String> {
    let raw = strip_internal_markers(raw);
    let raw = raw.as_ref();
    // Validate the complete host: surrounding whitespace is malformed rather
    // than an address to silently normalize.
    if raw.is_empty() || raw.trim() != raw {
        return None;
    }
    let bracketed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    // Only IPv6 literals support a `%zone` identifier. Validate the complete
    // host instead of dropping everything after `%`, so malformed IPv4 zones
    // or empty/invalid/dynamic zone text cannot resolve to a bare IP.
    let (address, zone) = match bracketed.split_once('%') {
        Some((address, zone)) => {
            if !is_valid_ipv6_zone(zone) {
                return None;
            }
            (address, Some(zone))
        }
        None => (bracketed, None),
    };
    let parsed = IpAddr::from_str(address).ok()?;
    if zone.is_some() && !matches!(parsed, IpAddr::V6(_)) {
        return None;
    }
    Some(parsed.to_string())
}

pub(super) fn is_domain_name(raw: &str) -> bool {
    let raw = strip_internal_markers(raw);
    let raw = raw.as_ref();
    // Validate the complete host before removing at most one trailing DNS root
    // separator; `example.com..` is malformed, while `example.com.` is a valid
    // rooted domain normalized without the root dot.
    if raw.is_empty() || raw.trim() != raw {
        return false;
    }
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > 253 || name.starts_with('-') || name.ends_with('-') {
        return false;
    }
    let mut has_alpha = false;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        for ch in label.chars() {
            if ch.is_ascii_alphabetic() {
                has_alpha = true;
            } else if !(ch.is_ascii_digit() || ch == '-') {
                return false;
            }
        }
    }
    has_alpha
}

/// DNS owner names (the query targets of `dig`/`host`/`nslookup`) allow
/// underscore labels such as `_dmarc.example.org` or `_sip._tcp.example.org`,
/// unlike hostnames. Keep this validation separate from `is_domain_name` so
/// hostname consumers stay conservative.
pub(super) fn is_dns_owner_name(raw: &str) -> bool {
    let raw = strip_internal_markers(raw);
    let raw = raw.as_ref();
    if raw.is_empty() || raw.trim() != raw {
        return false;
    }
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > 253 || name.starts_with('-') || name.ends_with('-') {
        return false;
    }
    let mut has_alpha = false;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        for ch in label.chars() {
            if ch.is_ascii_alphabetic() {
                has_alpha = true;
            } else if !(ch.is_ascii_digit() || ch == '-' || ch == '_') {
                return false;
            }
        }
    }
    has_alpha
}

/// Classify a DNS query target, accepting underscore owner labels as domains
/// while preserving IP-literal classification and rejecting dynamic or
/// malformed values.
pub(crate) fn classify_dns_query(raw: &str) -> Option<(NetworkTargetKind, String)> {
    if let Some(classified) = classify_host(raw) {
        return Some(classified);
    }
    let name = raw.trim();
    if is_dns_owner_name(name) {
        let normalized = name.strip_suffix('.').unwrap_or(name);
        return Some((NetworkTargetKind::Domain, normalized.to_ascii_lowercase()));
    }
    None
}

fn closing_bracket_outside_expansions(raw: &str, start: usize) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(raw);
    let mut index = start;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        if bytes[index] == b']' {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn last_colon_outside_expansions(raw: &str) -> Option<usize> {
    let bytes = raw.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(raw);
    let mut last = None;
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        if bytes[index] == b':' {
            last = Some(index);
        }
        index += 1;
    }
    last
}

pub(super) fn parse_host_port(raw: &str) -> (String, Option<u16>) {
    let raw = strip_internal_markers(raw);
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Some(close) = closing_bracket_outside_expansions(trimmed, 1) {
            let host = &trimmed[1..close];
            let after = &trimmed[close + 1..];
            if after.is_empty() || after.starts_with(':') || after.starts_with('/') {
                let port = after
                    .strip_prefix(':')
                    .and_then(|p| p.split('/').next())
                    .and_then(|p| p.parse::<u16>().ok());
                return (host.to_string(), port);
            }
            return (trimmed.to_string(), None);
        }
        return (trimmed.to_string(), None);
    }
    if parse_ip_literal(trimmed).is_some() {
        return (trimmed.to_string(), None);
    }
    if let Some(colon) = last_colon_outside_expansions(trimmed) {
        let host = &trimmed[..colon];
        let port = &trimmed[colon + 1..];
        if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(p) = port.parse::<u16>() {
                return (host.to_string(), Some(p));
            }
        }
    }
    (trimmed.to_string(), None)
}

fn host_port_field_malformed(field: &str) -> bool {
    let field = strip_internal_markers(field);
    let field = field.as_ref();
    if field.is_empty() || host_has_dynamic_text(field) {
        return false;
    }
    let field = field.split('/').next().unwrap_or(field);
    if field.is_empty() || host_has_dynamic_text(field) {
        return false;
    }
    field.parse::<u16>().is_err()
}

// Report whether a host[:port] authority carries a nonempty port field that
// is not a valid u16. Empty explicit ports are permitted (curl uses the scheme
// default), and dynamic port text stays uncertain rather than malformed.
pub(super) fn host_port_malformed(raw: &str) -> bool {
    let raw = strip_internal_markers(raw);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('[') {
        let Some(close) = closing_bracket_outside_expansions(trimmed, 1) else {
            return false;
        };
        let after = &trimmed[close + 1..];
        return after
            .strip_prefix(':')
            .is_some_and(host_port_field_malformed);
    }
    if parse_ip_literal(trimmed).is_some() {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(trimmed);
    let mut first_colon = None;
    let mut last_colon = None;
    let mut colon_count = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        if bytes[index] == b':' {
            if first_colon.is_none() {
                first_colon = Some(index);
            }
            last_colon = Some(index);
            colon_count += 1;
        }
        index += 1;
    }
    let (Some(first), Some(last)) = (first_colon, last_colon) else {
        return false;
    };
    if colon_count > 1 {
        // Multiple colons on an unbracketed host are IPv6-like (or a
        // structurally malformed unbracketed literal); only a hostname prefix
        // followed by extra colon fields is a malformed port field.
        return !is_initial_ipv6_hextet(&trimmed[..first]);
    }
    if first == 0 {
        return false;
    }
    host_port_field_malformed(&trimmed[last + 1..])
}

// Report whether an endpoint value (URL or scheme-less authority, optionally
// user-qualified) has a malformed nonempty port field.
pub(super) fn endpoint_malformed_port(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    if let Some((_, rest)) = split_url_scheme(value) {
        let split = split_authority_without_expansions(rest);
        if split.authority.is_empty() {
            return false;
        }
        return host_port_malformed(split.host);
    }
    let split = split_authority_without_expansions(value);
    let host_part = if split.userinfo.is_some() {
        split.host
    } else {
        split.authority
    };
    host_port_malformed(host_part)
}

// Split `host[:port][/path]` from a user-qualified destination, honoring
// bracketed IPv6 hosts and scp-style `:/path` suffixes. Unbracketed IPv6-like
// hosts that fail literal validation never fall back to their first label as a
// hostname prefix.
pub(super) fn parse_user_host(raw: &str) -> (String, Option<u16>) {
    let raw = strip_internal_markers(raw);
    let raw = raw.as_ref();
    if raw.is_empty() || raw.trim() != raw {
        return (raw.to_string(), None);
    }
    let trimmed = raw;
    if trimmed.starts_with('[') {
        let Some(close) = closing_bracket_outside_expansions(trimmed, 1) else {
            return (trimmed.to_string(), None);
        };
        let host = &trimmed[1..close];
        let after = &trimmed[close + 1..];
        if after.is_empty() || after.starts_with(':') {
            let port_field = after
                .strip_prefix(':')
                .map(|p| p.split('/').next().unwrap_or(p));
            if port_field.is_some_and(host_port_field_malformed) {
                return (trimmed.to_string(), None);
            }
            let port = port_field.and_then(|p| p.parse::<u16>().ok());
            return (host.to_string(), port);
        }
        return (trimmed.to_string(), None);
    }
    let authority_end = authority_end_without_expansions(trimmed);
    let authority = &trimmed[..authority_end];
    if parse_ip_literal(authority).is_some() {
        return (authority.to_string(), None);
    }
    if is_structurally_unbracketed_ipv6(authority) {
        // Unbracketed IPv6-like host with an invalid literal or zone: keep the
        // complete malformed authority so classification stays unresolved
        // instead of publishing its first label as a DNS domain/IP prefix.
        return (authority.to_string(), None);
    }
    let Some(colon) = first_delimiter_outside_expansions(authority, b":") else {
        return (authority.to_string(), None);
    };
    let host = &authority[..colon];
    let port_field = &authority[colon + 1..];
    if host.is_empty() || last_colon_outside_expansions(host).is_some() {
        return (authority.to_string(), None);
    }
    let port = if port_field.is_empty() || host_has_dynamic_text(port_field) {
        None
    } else {
        port_field.parse::<u16>().ok()
    };
    (host.to_string(), port)
}
fn is_initial_ipv6_hextet(prefix: &str) -> bool {
    prefix.is_empty() || (prefix.len() <= 4 && prefix.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn is_structurally_unbracketed_ipv6(host: &str) -> bool {
    let Some(first_colon) = host.find(':') else {
        return false;
    };
    if !is_initial_ipv6_hextet(&host[..first_colon]) {
        return false;
    }
    if let Some((address, zone)) = host.split_once('%') {
        return !zone.contains(':')
            && address.contains(':')
            && address
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.'));
    }
    let mut colon_count = 0usize;
    let mut previous_colon = false;
    let mut double_colon = false;
    for byte in host.bytes() {
        match byte {
            b':' => {
                colon_count += 1;
                if previous_colon {
                    double_colon = true;
                }
                previous_colon = true;
            }
            b'.' => previous_colon = false,
            byte if byte.is_ascii_hexdigit() => previous_colon = false,
            _ => return false,
        }
    }
    double_colon || colon_count >= 7
}

// Return the first byte index at or after `start` that is not inside a
// complete dynamic expansion and matches a path/whitespace boundary.
fn transfer_boundary_outside_expansions(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(text);
    let mut index = start;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        let byte = bytes[index];
        if matches!(byte, b'/' | b'\\' | b'?' | b'#')
            || byte.is_ascii_whitespace()
            || byte.is_ascii_control()
        {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn finish_transfer_host(rest: &str, colon: usize) -> Option<(&str, bool)> {
    let host = &rest[..colon];
    if host.is_empty()
        || first_delimiter_outside_expansions(host, b"/\\?#").is_some()
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let daemon = rest
        .get(colon + 1..)
        .is_some_and(|tail| tail.starts_with(':'));
    Some((host, daemon))
}

// Split rsync daemon `host::module` syntax ahead of hex-looking unbracketed
// IPv6 interpretation. A bracketed host is handled by the bracketed path; an
// unbracketed IPv6 host is accepted only when the text before the final `::`
// is itself a valid IPv6 literal (for example
// `2001:db8::1:2::module`). A colon-free host such as `db::abc` is a daemon
// hostname even if the whole string also looks like a compressed IPv6 value.
fn split_rsync_daemon_host(rest: &str) -> Option<(&str, bool)> {
    if rest.starts_with('[') {
        return None;
    }
    let bytes = rest.as_bytes();
    // The daemon separator precedes the module/path boundary. Components after
    // the first path delimiter belong to the module/path and cannot be part of
    // the host, so stop separator discovery there.
    let path_end = transfer_boundary_outside_expansions(rest, 0).unwrap_or(bytes.len());
    let region = &rest[..path_end];
    let region_bytes = region.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(region);
    let mut separators = Vec::new();
    let mut first_colon = None;
    let mut index = 0usize;
    while index < region_bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        if region_bytes[index] == b':' {
            first_colon.get_or_insert(index);
            if region_bytes.get(index + 1) == Some(&b':') {
                separators.push(index);
            }
        }
        index += 1;
    }
    for separator in separators.into_iter().rev() {
        let prefix = &rest[..separator];
        let suffix = &rest[separator + 2..];
        if !suffix.is_empty() && !suffix.starts_with(':') {
            let prefix_has_colon = first_colon.is_some_and(|colon| colon < separator);
            let valid_host = if prefix_has_colon {
                prefix.len() <= MAX_UNBRACKETED_IPV6_HOST_BYTES
                    && parse_ip_literal(prefix).is_some()
            } else {
                !prefix.is_empty()
            };
            if valid_host {
                if let Some((host, daemon)) = finish_transfer_host(rest, separator) {
                    return Some((host, daemon));
                }
            }
        }
    }
    None
}

// Split the host boundary of a transfer destination (`[user@]host:path` or
// `host::module`) without treating colons in the path/module or an
// unbracketed IPv6 literal as an invalid multi-colon authority. Returns the
// host slice and whether the suffix starts with rsync's daemon `::` marker.
pub(super) fn split_transfer_host(raw: &str, rsync_daemon: bool) -> Option<(&str, bool)> {
    if raw.is_empty()
        || has_url_scheme(raw)
        || raw.starts_with('/')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with("~/")
        || raw == "."
        || raw == ".."
    {
        return None;
    }
    let mut host_start = 0usize;
    if let Some(at) = first_delimiter_outside_expansions(raw, b"@") {
        let before = &raw[..at];
        if !before.is_empty() && first_delimiter_outside_expansions(before, b":/\\?#").is_none() {
            host_start = at + 1;
        }
    }
    let rest = &raw[host_start..];
    if rest.is_empty() {
        return None;
    }
    if rsync_daemon {
        if let Some(found) = split_rsync_daemon_host(rest) {
            return Some(found);
        }
    }
    if parse_ip_literal(raw).is_some() {
        return None;
    }
    if rest.starts_with('[') {
        let Some(close) = closing_bracket_outside_expansions(rest, 1) else {
            let colon = first_delimiter_outside_expansions(rest, b":")?;
            let host = &rest[..colon];
            if host.is_empty()
                || first_delimiter_outside_expansions(host, b"/\\?#").is_some()
                || host.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return None;
            }
            return Some((host, false));
        };
        let after = &rest[close + 1..];
        let colon = first_delimiter_outside_expansions(after, b":")?;
        let host = &rest[..close + 1 + colon];
        if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let daemon = after[colon + 1..].starts_with(':');
        return Some((host, daemon));
    }
    let first_colon = first_delimiter_outside_expansions(rest, b":")?;
    if !is_initial_ipv6_hextet(&rest[..first_colon]) {
        return finish_transfer_host(rest, first_colon);
    }
    let candidate_end = transfer_boundary_outside_expansions(rest, 0).unwrap_or(rest.len());
    let candidate = &rest[..candidate_end];
    if let Some(host_candidate) = candidate.strip_suffix(':') {
        if !host_candidate.is_empty() && parse_ip_literal(host_candidate).is_some() {
            return finish_transfer_host(rest, candidate_end - 1);
        }
        if is_structurally_unbracketed_ipv6(host_candidate) {
            // A structurally IPv6 authority that fails literal validation is a
            // malformed genuine IPv6 destination, not a hostname prefix.
            if host_candidate.is_empty()
                || host_candidate.contains(['/', '\\', '?', '#'])
                || host_candidate
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return None;
            }
            return Some((host_candidate, false));
        }
    } else if parse_ip_literal(candidate).is_some() {
        // Preserve an unbracketed literal destination without a path suffix.
        return Some((candidate, false));
    }
    if let Some((address, after_percent)) = candidate.split_once('%') {
        if parse_ip_literal(address).is_some() {
            if let Some(colon_offset) = after_percent.find(':') {
                let zone_end = address.len() + 1 + colon_offset;
                if parse_ip_literal(&candidate[..zone_end]).is_none() {
                    return Some((&candidate[..zone_end], false));
                }
            }
        }
    }
    if is_structurally_unbracketed_ipv6(candidate) {
        if candidate.is_empty()
            || candidate.contains(['/', '\\', '?', '#'])
            || candidate
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        return Some((candidate, false));
    }
    // IPv6 syntax is recognized only within the maximum host length and only
    // up to the host/path boundary, so colon-heavy paths stay linear.
    let scan_end = candidate.len().min(MAX_UNBRACKETED_IPV6_HOST_BYTES + 1);
    let mut best_boundary = None;
    for offset in 0..scan_end {
        if rest.as_bytes()[offset] == b':' && parse_ip_literal(&rest[..offset]).is_some() {
            best_boundary = Some(offset);
        }
    }
    if let Some(colon) = best_boundary {
        return finish_transfer_host(rest, colon);
    }
    finish_transfer_host(rest, first_colon)
}

/// Split a URL with a valid leading scheme (`scheme://...`); embedded `://` in
/// paths or queries is not treated as a scheme.
pub(crate) fn split_url_scheme(raw: &str) -> Option<(&str, &str)> {
    let index = raw.find("://")?;
    let scheme = &raw[..index];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic()
        || !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
    {
        return None;
    }
    Some((scheme, &raw[index + 3..]))
}

pub(crate) fn has_url_scheme(raw: &str) -> bool {
    split_url_scheme(raw).is_some()
}

pub(super) fn parse_url_host_port(raw: &str) -> Option<(String, Option<u16>)> {
    let (_, rest) = split_url_scheme(raw)?;
    let split = split_authority_without_expansions(rest);
    if split.authority.is_empty() {
        return None;
    }
    let host_part = split.host;
    // Curl accepts an empty explicit port field (for example
    // `https://dns.example:/dns-query`) and uses the scheme default. Strip
    // only that trailing empty-port marker so malformed nonempty ports stay
    // unparsed.
    let host_part = match host_part.strip_suffix(':') {
        Some(without_port) if without_port.starts_with('[') => {
            if without_port.ends_with(']') {
                without_port
            } else {
                host_part
            }
        }
        Some(without_port) if !without_port.contains(':') => without_port,
        _ => host_part,
    };
    Some(parse_host_port(host_part))
}

/// Split a raw authority into its host text and optional explicit port field
/// while honoring bracketed IPv6 literals and unresolved `{{...}}`
/// placeholders.
fn authority_host_port_field(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.is_empty() {
        return None;
    }
    let mut authority_scanner = DynamicExpansionScanner::new(authority);
    let (_, last_at) = authority_scanner.authority_bounds_from(0, false);
    let host_part = last_at.map(|at| &authority[at + 1..]).unwrap_or(authority);
    if host_part.is_empty() {
        return None;
    }
    if parse_ip_literal(host_part).is_some() {
        return Some((host_part, None));
    }
    if host_part.starts_with('[') {
        let close = closing_bracket_outside_expansions(host_part, 1)?;
        let host = &host_part[1..close];
        let after = &host_part[close + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port = after.strip_prefix(':')?;
        return Some((host, Some(port)));
    }
    let bytes = host_part.as_bytes();
    let mut scanner = DynamicExpansionScanner::new(host_part);
    let mut index = 0usize;
    while index < bytes.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        if bytes[index] == b':' {
            return Some((&host_part[..index], Some(&host_part[index + 1..])));
        }
        index += 1;
    }
    Some((host_part, None))
}

/// Split a URL authority's host text from its explicit port field while
/// honoring bracketed IPv6 literals and unresolved `{{...}}` placeholders.
pub(super) fn url_authority_host_port_field(raw: &str) -> Option<(&str, &str)> {
    let (_, rest) = split_url_scheme(raw)?;
    let split = split_authority_without_expansions(rest);
    if split.authority.is_empty() {
        return None;
    }
    let (host, port) = authority_host_port_field(split.authority)?;
    port.map(|port| (host, port))
}

/// Explicit port evidence for a scheme-less destination authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthorityPortState {
    Absent,
    Static(u16),
    Unresolved,
    Invalid,
}

fn authority_host_port_state(authority: &str) -> Option<(String, AuthorityPortState)> {
    let (host, port_field) = authority_host_port_field(authority)?;
    let port = match port_field {
        None | Some("") => AuthorityPortState::Absent,
        Some(field) if url_component_is_dynamic(field) => AuthorityPortState::Unresolved,
        Some(field) if field.chars().all(|ch| ch.is_ascii_digit()) => match field.parse::<u16>() {
            Ok(port) => AuthorityPortState::Static(port),
            Err(_) => AuthorityPortState::Invalid,
        },
        Some(_) => AuthorityPortState::Invalid,
    };
    Some((host.to_string(), port))
}

/// Inspect a URL's authority for its host text and explicit port state using
/// the same component-aware splitting as scheme-less destinations. Userinfo
/// is stripped and the host is returned without validating it so callers can
/// retain known hosts independently from unresolved ports or dynamic hosts.
pub(super) fn parse_url_host_port_state(raw: &str) -> Option<(String, AuthorityPortState)> {
    let (_, rest) = split_url_scheme(raw)?;
    let split = split_authority_without_expansions(rest);
    if split.authority.is_empty() {
        return None;
    }
    authority_host_port_state(split.authority)
}

/// Inspect a scheme-less destination authority (the portion before `/`, `?`,
/// or `#`) for its host text and explicit port state. Userinfo is stripped;
/// the host is returned without validating it so callers can keep malformed or
/// dynamic hosts conservative while still preserving static port evidence.
pub(super) fn schemeless_authority_host_port_state(
    raw: &str,
) -> Option<(String, AuthorityPortState)> {
    let end = authority_end_without_expansions(raw);
    authority_host_port_state(&raw[..end])
}

/// Return a URL's explicit port field, including empty or dynamic fields, so
/// callers can distinguish an absent port from an unresolved one.
pub(super) fn url_port_field(raw: &str) -> Option<&str> {
    url_authority_host_port_field(raw).map(|(_, port)| port)
}

pub(super) fn url_port_field_is_dynamic(raw: &str) -> bool {
    url_port_field(raw).is_some_and(|field| !field.is_empty() && url_component_is_dynamic(field))
}

fn url_component_is_dynamic(value: &str) -> bool {
    value.contains('$')
        || value.contains('`')
        || value.contains("{{")
        || value.contains("}}")
        || value.contains("<(")
        || value.contains(">(")
}

pub(crate) fn classify_host(host: &str) -> Option<(NetworkTargetKind, String)> {
    let host = strip_internal_markers(host);
    let host = host.as_ref();
    let clean = if let Some(rest) = host.strip_prefix('[') {
        let inner = rest
            .strip_suffix(']')
            .filter(|inner| !inner.contains(['[', ']']))?;
        inner
    } else if host.contains(['[', ']']) {
        return None;
    } else {
        host
    };
    if let Some(ip) = parse_ip_literal(clean) {
        return Some((NetworkTargetKind::IpAddress, ip));
    }
    if is_domain_name(clean) {
        let normalized = clean.strip_suffix('.').unwrap_or(clean);
        return Some((NetworkTargetKind::Domain, normalized.to_ascii_lowercase()));
    }
    None
}

/// Return the host portion after userinfo within the authority/path prefix.
pub(super) fn userinfo_authority(raw: &str) -> Option<&str> {
    let split = split_authority_without_expansions(raw);
    split.userinfo?;
    if split.host.is_empty() {
        None
    } else {
        Some(split.host)
    }
}

/// Return true when `raw` has URL/scp-style userinfo before any path slash.
pub(super) fn has_userinfo_prefix(raw: &str) -> bool {
    !raw.starts_with('@') && userinfo_authority(raw).is_some()
}

/// Classify a raw network target value into a standardized target kind.
#[must_use]
pub fn classify_network_target(raw: &str) -> NetworkTargetKind {
    let trimmed = raw.trim();
    if has_url_scheme(trimmed) {
        return NetworkTargetKind::Url;
    }
    let (host, _) = parse_host_port(trimmed);
    if let Some((kind, _)) = classify_host(&host) {
        return kind;
    }
    if trimmed.contains('@') {
        return NetworkTargetKind::Host;
    }
    NetworkTargetKind::Host
}

pub(super) fn is_dns_record_type(arg: &str) -> bool {
    DNS_RECORD_TYPES
        .iter()
        .any(|record| record.eq_ignore_ascii_case(arg))
}

pub(super) fn is_getent_database(arg: &str) -> bool {
    matches!(
        arg,
        "hosts" | "passwd" | "group" | "services" | "protocols" | "networks" | "aliases" | "ethers"
    )
}

pub(super) struct TargetCollector {
    pub(super) targets: Vec<String>,
    pub(super) domains: Vec<String>,
    pub(super) ip_addresses: Vec<String>,
    pub(super) raw_operands: Vec<String>,
    pub(super) ports: Vec<u16>,
    pub(super) unresolved_default_port: bool,
    targets_seen: HashSet<String>,
    domains_seen: HashSet<String>,
    ip_addresses_seen: HashSet<String>,
    raw_operands_seen: HashSet<String>,
    ports_seen: HashSet<u16>,
}

impl TargetCollector {
    pub(super) fn new() -> Self {
        Self {
            targets: Vec::new(),
            domains: Vec::new(),
            ip_addresses: Vec::new(),
            raw_operands: Vec::new(),
            ports: Vec::new(),
            unresolved_default_port: false,
            targets_seen: HashSet::new(),
            domains_seen: HashSet::new(),
            ip_addresses_seen: HashSet::new(),
            raw_operands_seen: HashSet::new(),
            ports_seen: HashSet::new(),
        }
    }

    pub(super) fn mark_unresolved_default_port(&mut self) {
        self.unresolved_default_port = true;
    }

    pub(super) fn add_raw_operand(&mut self, raw: &str) {
        if !self.raw_operands_seen.contains(raw) {
            let value = raw.to_string();
            self.raw_operands_seen.insert(value.clone());
            self.raw_operands.push(value);
        }
    }

    pub(super) fn add_port(&mut self, port: u16) {
        if self.ports_seen.insert(port) {
            self.ports.push(port);
        }
    }

    pub(super) fn extend_ports<I: IntoIterator<Item = u16>>(&mut self, ports: I) {
        for port in ports {
            self.add_port(port);
        }
    }

    pub(super) fn add_host(&mut self, host: &str) {
        if let Some((kind, value)) = classify_host(host) {
            self.add_normalized_host(kind, value);
        }
    }

    pub(super) fn add_normalized_host(&mut self, kind: NetworkTargetKind, value: String) {
        match kind {
            NetworkTargetKind::IpAddress => {
                push_unique_host(&mut self.ip_addresses, &mut self.ip_addresses_seen, value);
            }
            NetworkTargetKind::Domain => {
                push_unique_host(&mut self.domains, &mut self.domains_seen, value);
            }
            _ => {}
        }
    }

    pub(super) fn add_target(&mut self, raw: &str) {
        if !self.targets_seen.contains(raw) {
            let value = raw.to_string();
            self.targets_seen.insert(value.clone());
            self.targets.push(value);
        }
    }

    pub(super) fn add_url(&mut self, raw: &str) {
        self.add_url_with_parsed(raw, raw);
    }

    pub(super) fn add_url_with_parsed(&mut self, raw: &str, parsed: &str) {
        if url_port_field_is_dynamic(parsed) {
            self.mark_unresolved_default_port();
            if let Some((host, _)) = url_authority_host_port_field(parsed) {
                self.add_target(raw);
                self.add_host(host);
            }
            return;
        }
        if let Some((host, port)) = parse_url_host_port(parsed) {
            self.add_target(raw);
            if endpoint_malformed_port(parsed) {
                // A malformed nonempty port field must not fabricate a
                // classified host/IP or default port from the prefix field.
                self.add_unresolved_host();
                return;
            }
            if classify_host(&host).is_some() {
                self.add_host(&host);
            } else if !host_has_dynamic_text(&host) {
                self.add_unresolved_host();
            }
            if let Some(port) = port {
                self.add_port(port);
            } else if let Some(port) = url_scheme_port(parsed) {
                self.add_port(port);
            }
        }
    }

    pub(super) fn add_unresolved_host(&mut self) {
        self.add_target(UNRESOLVED_NETWORK_TARGET);
        self.add_normalized_host(
            NetworkTargetKind::Domain,
            UNRESOLVED_NETWORK_DOMAIN.to_string(),
        );
    }

    /// Record a parsed explicit endpoint host, preserving its raw target text,
    /// any independently known port, and conservative unresolved evidence for
    /// rejected static hosts without fabricating a normalized domain.
    pub(super) fn add_endpoint_evidence(
        &mut self,
        raw: &str,
        host: Option<&str>,
        port: Option<u16>,
    ) {
        if let Some(host) = host {
            if classify_host(host).is_some() {
                self.add_target(raw);
                self.add_host(host);
                if let Some(port) = port {
                    self.add_port(port);
                }
                return;
            }
            if host_has_dynamic_text(host) {
                self.add_target(raw);
                if let Some(port) = port {
                    self.add_port(port);
                }
                return;
            }
        }
        if host_has_dynamic_text(raw) {
            self.add_target(raw);
            if let Some(port) = port {
                self.add_port(port);
            }
            return;
        }
        self.add_target(raw);
        self.add_unresolved_host();
        if let Some(port) = port {
            self.add_port(port);
        }
    }

    pub(super) fn add_user_host(&mut self, raw: &str) {
        if let Some(authority) = userinfo_authority(raw) {
            let (host, port) = parse_user_host(authority);
            if classify_host(&host).is_some() {
                self.add_target(raw);
                self.add_host(&host);
                if let Some(port) = port {
                    self.add_port(port);
                }
            } else if host_has_dynamic_text(&host) {
                // Dynamic destinations remain policy-visible as raw target
                // evidence without fabricating resolved hosts/IPs; dynamic
                // target text fails closed through Unknown downstream.
                self.add_target(raw);
                if let Some(port) = port {
                    self.add_port(port);
                }
            } else {
                self.add_unresolved_host();
                if let Some(port) = port {
                    self.add_port(port);
                }
            }
        }
    }

    pub(super) fn add_bare_host(&mut self, raw: &str) {
        if classify_host(raw).is_some() {
            self.add_target(raw);
            self.add_host(raw);
        } else if host_has_dynamic_text(raw) {
            self.add_target(raw);
        } else if !is_local_path_like(raw) {
            self.add_unresolved_host();
        }
    }

    pub(super) fn add_host_port(&mut self, raw: &str) {
        let (host, port) = parse_host_port(raw);
        if let Some(port) = port {
            if classify_host(&host).is_some() {
                self.add_target(raw);
                self.add_host(&host);
                self.add_port(port);
            } else if host_has_dynamic_text(&host) {
                self.add_target(raw);
                self.add_port(port);
            } else if !is_local_path_like(&host) {
                self.add_unresolved_host();
                self.add_port(port);
            }
        }
    }

    pub(super) fn add_argument(&mut self, raw: &str) {
        if has_url_scheme(raw) {
            self.add_url(raw);
        } else if has_userinfo_prefix(raw) {
            self.add_user_host(raw);
        } else if parse_ip_literal(raw).is_some() {
            self.add_target(raw);
            self.add_host(raw);
        } else {
            let end = authority_end_without_expansions(raw);
            let authority = &raw[..end];
            let (host, port) = parse_host_port(authority);
            if let Some(port) = port {
                if classify_host(&host).is_some() {
                    self.add_target(raw);
                    self.add_host(&host);
                    self.add_port(port);
                } else if host_has_dynamic_text(&host) {
                    self.add_target(raw);
                    self.add_port(port);
                } else if !is_local_path_like(&host) {
                    if raw.starts_with('[') || host.contains([':', '%']) {
                        self.add_target(raw);
                    }
                    self.add_unresolved_host();
                    self.add_port(port);
                }
            } else if classify_host(authority).is_some() {
                self.add_target(raw);
                self.add_host(authority);
            } else if !authority.is_empty()
                && !host_has_dynamic_text(authority)
                && !is_local_path_like(authority)
            {
                if authority.starts_with('[') || authority.contains([':', '%']) {
                    self.add_target(raw);
                }
                self.add_unresolved_host();
            } else if host_has_dynamic_text(authority) {
                self.add_target(authority);
            }
        }
    }

    // Transfer tools use `[user@]host:path` / `host::module` syntax rather
    // than an authority/port split: parse the transfer host boundary before
    // IPv6 validation so colons in paths/modules are not mistaken for a
    // malformed multi-colon IPv6 authority.
    pub(super) fn add_transfer_destination(
        &mut self,
        raw: &str,
        tool: &str,
        explicit_daemon_port: bool,
    ) -> bool {
        let Some((host, daemon_suffix)) = split_transfer_host(raw, tool == "rsync") else {
            return false;
        };
        let daemon = tool == "rsync" && daemon_suffix;
        let add_daemon_port = daemon && !explicit_daemon_port;
        if classify_host(host).is_some() {
            self.add_target(raw);
            self.add_host(host);
            if add_daemon_port {
                self.add_port(873);
            }
        } else if host_has_dynamic_text(host) {
            self.add_target(raw);
            if add_daemon_port {
                self.add_port(873);
            }
        } else {
            self.add_unresolved_host();
            if add_daemon_port {
                self.add_port(873);
            }
        }
        true
    }
}

fn host_has_dynamic_text(value: &str) -> bool {
    value.contains('$')
        || value.contains('`')
        || value.contains("{{")
        || value.contains("}}")
        || value.contains("<(")
        || value.contains(">(")
}

fn is_local_path_like(value: &str) -> bool {
    value.starts_with('.')
        || value.starts_with('/')
        || value.starts_with('~')
        || value.contains(['/', '\\'])
}

fn push_unique_host(values: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    if !seen.contains(&value) {
        seen.insert(value.clone());
        values.push(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_host_port_strips_only_empty_explicit_ports() {
        assert_eq!(
            parse_url_host_port("https://dns.example:/dns-query"),
            Some(("dns.example".to_string(), None))
        );
        assert_eq!(
            parse_url_host_port("https://[2001:db8::53]:/dns-query"),
            Some(("2001:db8::53".to_string(), None))
        );
        assert_eq!(
            parse_url_host_port("https://dns.example:8443/dns-query"),
            Some(("dns.example".to_string(), Some(8443)))
        );
        assert_eq!(
            parse_url_host_port("https://dns.example:not-a-port/dns-query"),
            Some(("dns.example:not-a-port".to_string(), None))
        );
        assert_eq!(
            parse_url_host_port("https://dns.example:8443:/dns-query"),
            Some(("dns.example:8443:".to_string(), None))
        );
    }

    #[test]
    fn target_collector_deduplicates_ports_in_insertion_order() {
        let mut collector = TargetCollector::new();
        let expected: Vec<u16> = (2000..2064).collect();
        for port in expected
            .iter()
            .copied()
            .chain(expected.iter().copied().rev())
        {
            collector.add_port(port);
        }

        assert_eq!(collector.ports, expected);
        assert_eq!(collector.ports.len(), collector.ports_seen.len());
    }

    #[test]
    fn target_collector_preserves_order_and_deduplicates_many_hosts() {
        let mut collector = TargetCollector::new();
        let mut expected_targets = Vec::new();
        let mut expected_domains = Vec::new();
        let mut expected_ips = Vec::new();

        for index in 0..64 {
            let target = format!("https://host{index}.example/resource");
            let domain = format!("host{index}.example");
            let ip = format!("10.0.0.{index}");

            collector.add_target(&target);
            collector.add_host(&format!("Host{index}.Example."));
            collector.add_host(&ip);

            collector.add_target(&target);
            collector.add_host(&domain);
            collector.add_host(&ip);

            expected_targets.push(target);
            expected_domains.push(domain);
            expected_ips.push(ip);
        }

        collector.add_normalized_host(NetworkTargetKind::Domain, "external.example".to_string());
        expected_domains.push("external.example".to_string());

        assert_eq!(collector.targets, expected_targets);
        assert_eq!(collector.domains, expected_domains);
        assert_eq!(collector.ip_addresses, expected_ips);
        assert_eq!(collector.targets.len(), collector.targets_seen.len());
        assert_eq!(collector.domains.len(), collector.domains_seen.len());
        assert_eq!(
            collector.ip_addresses.len(),
            collector.ip_addresses_seen.len()
        );
    }

    #[test]
    fn normalized_host_collector_deduplicates_many_dns_operands_without_reconciliation() {
        let mut collector = TargetCollector::new();
        let mut expected_domains = Vec::new();
        let mut expected_ips = Vec::new();

        for index in 0..128 {
            let domain = format!("query{index}.example");
            let raw_domain = format!("Query{index}.Example.");
            let server = format!("ns{index}.example");
            let ip = format!("192.0.2.{}", index + 1);

            collector.add_target(&raw_domain);
            if let Some((kind, value)) = classify_host(&raw_domain) {
                collector.add_normalized_host(kind, value);
            }
            expected_domains.push(domain.clone());

            // Repeated query in another spelling and an @server destination.
            collector.add_host(&domain.to_ascii_uppercase());
            collector.add_host(&server);
            expected_domains.push(server);

            collector.add_target(&ip);
            if let Some((kind, value)) = classify_host(&ip) {
                collector.add_normalized_host(kind, value);
            }
            expected_ips.push(ip.clone());

            // Repeat both normalized forms; neither vector nor membership may grow.
            collector.add_normalized_host(NetworkTargetKind::Domain, domain.clone());
            collector.add_host(&ip);

            assert_eq!(collector.targets.len(), collector.targets_seen.len());
            assert_eq!(collector.domains.len(), collector.domains_seen.len());
            assert_eq!(
                collector.ip_addresses.len(),
                collector.ip_addresses_seen.len()
            );
        }

        assert_eq!(collector.domains, expected_domains);
        assert_eq!(collector.ip_addresses, expected_ips);
    }

    #[test]
    fn ipv6_zones_and_rooted_domains_validate_complete_hosts() {
        for raw in [
            "fe80::1%lan~0",
            "[fe80::1%eth-0]",
            "fe80::1%eth_0",
            "[fe80::1%eth.0]",
            "fe80::1%eth%30",
            "fe80::1%25eth0",
            "fe80::1%lan~0%20",
        ] {
            assert_eq!(
                parse_ip_literal(raw),
                Some("fe80::1".to_string()),
                "valid IPv6 zone {raw}"
            );
        }
        for raw in [
            "fe80::1%",
            "fe80::1%eth%zz",
            "fe80::1%eth0%extra",
            "fe80::1%eth 0",
            "fe80::1%eth0/4",
            "192.0.2.1%eth0",
            "[192.0.2.1%eth0]",
            " fe80::1%eth0",
            "fe80::1%eth0 ",
        ] {
            assert_eq!(parse_ip_literal(raw), None, "malformed IPv6 zone {raw}");
        }
        let max_zone = format!("fe80::1%{}", "a".repeat(255));
        assert_eq!(parse_ip_literal(&max_zone), Some("fe80::1".to_string()));
        let long_zone = format!("fe80::1%{}", "a".repeat(256));
        assert_eq!(parse_ip_literal(&long_zone), None);

        assert_eq!(
            parse_user_host("fe80::1%lan~0"),
            ("fe80::1%lan~0".to_string(), None)
        );
        assert_eq!(
            parse_user_host("[fe80::1%lan~0]:2222"),
            ("fe80::1%lan~0".to_string(), Some(2222))
        );
        assert_eq!(
            parse_user_host("[fe80::1]:/tmp/file"),
            ("fe80::1".to_string(), None)
        );
        for malformed in [
            "fe80::1%eth 0",
            "fe80::1%eth%zz",
            "fe80::1%eth0%extra",
            "fe80::1%",
            "[fe80::1]extra",
        ] {
            let (host, port) = parse_user_host(malformed);
            assert_eq!(host, malformed, "{malformed}");
            assert_eq!(port, None, "{malformed}");
        }

        assert_eq!(
            classify_host("Example.COM."),
            Some((NetworkTargetKind::Domain, "example.com".to_string()))
        );
        for malformed in [
            "Example.COM..",
            "bad..alias",
            " example.com ",
            "example.com ",
        ] {
            assert_eq!(classify_host(malformed), None, "{malformed}");
        }
        assert_eq!(
            classify_host("[2001:db8::1]"),
            Some((NetworkTargetKind::IpAddress, "2001:db8::1".to_string()))
        );
        assert_eq!(classify_host("[[2001:db8::1]]"), None);
    }
}
