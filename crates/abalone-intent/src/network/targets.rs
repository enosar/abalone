//! Network target parsing, classification, and target collection.
use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;

use super::options::url_scheme_port;
use crate::vocab::NetworkTargetKind;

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

pub(super) fn parse_ip_literal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_zone = bracketed.split('%').next().unwrap_or(bracketed);
    IpAddr::from_str(without_zone)
        .ok()
        .map(|addr| addr.to_string())
}

pub(super) fn is_domain_name(raw: &str) -> bool {
    let name = raw.trim().trim_end_matches('.');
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
    let name = raw.trim().trim_end_matches('.');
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
pub(super) fn classify_dns_query(raw: &str) -> Option<(NetworkTargetKind, String)> {
    if let Some(classified) = classify_host(raw) {
        return Some(classified);
    }
    let name = raw.trim();
    if is_dns_owner_name(name) {
        return Some((
            NetworkTargetKind::Domain,
            name.trim_end_matches('.').to_ascii_lowercase(),
        ));
    }
    None
}

pub(super) fn parse_host_port(raw: &str) -> (String, Option<u16>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host.to_string(), port);
        }
    }
    if parse_ip_literal(trimmed).is_some() {
        return (trimmed.to_string(), None);
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(p) = port.parse::<u16>() {
                return (host.to_string(), Some(p));
            }
        }
    }
    (trimmed.to_string(), None)
}

// Split `host[:port][/path]` from a user-qualified destination, honoring
// bracketed IPv6 hosts and scp-style `:/path` suffixes.
pub(super) fn parse_user_host(raw: &str) -> (String, Option<u16>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.split('/').next())
                .and_then(|p| p.parse::<u16>().ok());
            return (host.to_string(), port);
        }
    }
    if parse_ip_literal(trimmed).is_some() {
        return (trimmed.to_string(), None);
    }
    if let Some((host, rest)) = trimmed.split_once(':') {
        let port = rest.split('/').next().and_then(|p| p.parse::<u16>().ok());
        return (host.to_string(), port);
    }
    (
        trimmed.split('/').next().unwrap_or(trimmed).to_string(),
        None,
    )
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
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let host_part = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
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
    let host_part = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    if parse_ip_literal(host_part).is_some() {
        return Some((host_part, None));
    }
    if let Some(rest) = host_part.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if after.is_empty() {
            return Some((host, None));
        }
        let port = after.strip_prefix(':')?;
        return Some((host, Some(port)));
    }
    let bytes = host_part.as_bytes();
    let mut depth = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' if bytes.get(index + 1) == Some(&b'{') => {
                depth += 1;
                index += 2;
                continue;
            }
            b'}' if bytes.get(index + 1) == Some(&b'}') && depth > 0 => {
                depth -= 1;
                index += 2;
                continue;
            }
            b':' if depth == 0 => {
                return Some((&host_part[..index], Some(&host_part[index + 1..])));
            }
            _ => {}
        }
        index += 1;
    }
    Some((host_part, None))
}

/// Split a URL authority's host text from its explicit port field while
/// honoring bracketed IPv6 literals and unresolved `{{...}}` placeholders.
pub(super) fn url_authority_host_port_field(raw: &str) -> Option<(&str, &str)> {
    let (_, rest) = split_url_scheme(raw)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = authority_host_port_field(authority)?;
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
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority_host_port_state(authority)
}

/// Inspect a scheme-less destination authority (the portion before `/`, `?`,
/// or `#`) for its host text and explicit port state. Userinfo is stripped;
/// the host is returned without validating it so callers can keep malformed or
/// dynamic hosts conservative while still preserving static port evidence.
pub(super) fn schemeless_authority_host_port_state(
    raw: &str,
) -> Option<(String, AuthorityPortState)> {
    let end = raw.find(['/', '?', '#']).unwrap_or(raw.len());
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

pub(super) fn classify_host(host: &str) -> Option<(NetworkTargetKind, String)> {
    let clean = host.trim_matches(['[', ']']);
    if let Some(ip) = parse_ip_literal(clean) {
        return Some((NetworkTargetKind::IpAddress, ip));
    }
    if is_domain_name(clean) {
        return Some((
            NetworkTargetKind::Domain,
            clean.trim_end_matches('.').to_ascii_lowercase(),
        ));
    }
    None
}

/// Return the host portion after userinfo within the authority/path prefix.
pub(super) fn userinfo_authority(raw: &str) -> Option<&str> {
    let end = raw.find(['/', '?', '#']).unwrap_or(raw.len());
    let prefix = &raw[..end];
    let (user, host) = prefix.rsplit_once('@')?;
    if user.is_empty() || host.is_empty() {
        None
    } else {
        Some(host)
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
    pub(super) ports: Vec<u16>,
    pub(super) unresolved_default_port: bool,
    targets_seen: HashSet<String>,
    domains_seen: HashSet<String>,
    ip_addresses_seen: HashSet<String>,
    ports_seen: HashSet<u16>,
}

impl TargetCollector {
    pub(super) fn new() -> Self {
        Self {
            targets: Vec::new(),
            domains: Vec::new(),
            ip_addresses: Vec::new(),
            ports: Vec::new(),
            unresolved_default_port: false,
            targets_seen: HashSet::new(),
            domains_seen: HashSet::new(),
            ip_addresses_seen: HashSet::new(),
            ports_seen: HashSet::new(),
        }
    }

    pub(super) fn mark_unresolved_default_port(&mut self) {
        self.unresolved_default_port = true;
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
            self.add_host(&host);
            if let Some(port) = port {
                self.add_port(port);
            } else if let Some(port) = url_scheme_port(parsed) {
                self.add_port(port);
            }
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
            }
        }
    }

    pub(super) fn add_host_port(&mut self, raw: &str) {
        let (host, port) = parse_host_port(raw);
        if let Some(port) = port {
            if classify_host(&host).is_some() {
                self.add_target(raw);
                self.add_host(&host);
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
            let end = raw.find(['/', '?', '#']).unwrap_or(raw.len());
            let authority = &raw[..end];
            let (host, port) = parse_host_port(authority);
            if let Some(port) = port {
                if classify_host(&host).is_some() {
                    self.add_target(raw);
                    self.add_host(&host);
                    self.add_port(port);
                }
            } else if classify_host(authority).is_some() {
                self.add_target(raw);
                self.add_host(authority);
            }
        }
    }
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
}
