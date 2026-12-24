//! Ordered network request occurrence model (issue #11).
//!
//! Static, metadata-only request facts suitable for exact Cedar policies.
//! No runtime URLs, DNS, HTTP, or payload values are resolved or executed.

use std::collections::HashSet;

use crate::network::{
    download_url_candidates, split_transfer_scp_remote, split_url_scheme, transfer_operand_args,
};

/// Primary normalized direction of a network request occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NetworkRequestDirection {
    Send,
    Receive,
    Bidirectional,
    Listen,
    Resolve,
}

impl NetworkRequestDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Send => "send",
            Self::Receive => "receive",
            Self::Bidirectional => "bidirectional",
            Self::Listen => "listen",
            Self::Resolve => "resolve",
        }
    }
}

impl std::fmt::Display for NetworkRequestDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outward payload category carried by a network request occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NetworkPayloadCategory {
    UrlQuery,
    Header,
    Cookie,
    Auth,
    Body,
    Form,
    File,
    Stdin,
    Config,
}

impl NetworkPayloadCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UrlQuery => "url_query",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Auth => "auth",
            Self::Body => "body",
            Self::Form => "form",
            Self::File => "file",
            Self::Stdin => "stdin",
            Self::Config => "config",
        }
    }
}

impl std::fmt::Display for NetworkPayloadCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One actual payload-category to source association.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetworkPayloadLink {
    pub category: NetworkPayloadCategory,
    pub source: String,
}

/// One ordered network request occurrence retained before target deduplication.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NetworkRequestOccurrence {
    /// Command intent index in the owning `IntentProgram`.
    pub command_index: usize,
    /// Index among this command's ordered request occurrences.
    pub occurrence_index: usize,
    /// Outer wrapper/catalog program spelling (e.g. `env`, `curl`).
    pub program: String,
    /// Underlying delegated program when a wrapper resolved (e.g. `curl`).
    pub delegated_program: String,
    /// Normalized destination host (empty when unresolved/dynamic).
    pub host: String,
    /// Normalized HTTP/application method (`GET`, `POST`, `SSH`, `QUERY`, ...).
    pub method: String,
    pub direction: NetworkRequestDirection,
    pub payloads: Vec<NetworkPayloadCategory>,
    /// Correlated payload source links (`url`, `literal`, `stdin`, `file:path`).
    pub payload_sources: Vec<String>,
    /// Actual correlated category/source pairs; Cedar projects only these.
    pub payload_links: Vec<NetworkPayloadLink>,
    /// Raw destination/URL spelling retained for exact rules and diagnostics.
    pub raw_url: String,
    /// Literal UTF-8 URL byte length; `None` for dynamic/unresolved targets.
    pub url_bytes: Option<usize>,
    pub unresolved: bool,
    pub flags: Vec<String>,
    pub ports: Vec<u16>,
}

impl NetworkRequestOccurrence {
    /// Effective canonical program identity used for history signatures.
    #[must_use]
    pub fn canonical_program(&self) -> &str {
        if self.delegated_program.is_empty() {
            &self.program
        } else {
            &self.delegated_program
        }
    }

    /// Approximate retained bytes for aggregate view budgets.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        let payload_bytes = self
            .payloads
            .iter()
            .map(|category| category.as_str().len() + 24)
            .sum::<usize>();
        let source_bytes = self
            .payload_sources
            .iter()
            .map(|source| source.len() + 24)
            .sum::<usize>();
        let flag_bytes = self.flags.iter().map(|flag| flag.len() + 24).sum::<usize>();
        256usize
            .saturating_add(self.program.len())
            .saturating_add(self.delegated_program.len())
            .saturating_add(self.host.len())
            .saturating_add(self.method.len())
            .saturating_add(self.raw_url.len())
            .saturating_add(payload_bytes)
            .saturating_add(source_bytes)
            .saturating_add(flag_bytes)
            .saturating_add(self.ports.len().saturating_mul(4))
    }
}

fn is_dynamic(raw: &str) -> bool {
    raw.contains('$')
        || raw.contains('`')
        || raw.contains("{{")
        || raw.contains("}}")
        || raw.contains("<(")
        || raw.contains(">(")
}

fn parse_target_host(raw: &str) -> (String, Vec<u16>) {
    let rest = split_url_scheme(raw).map_or(raw, |(_, rest)| rest);
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let mut ports = Vec::new();
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            let host = &stripped[..end];
            let after = &stripped[end + 1..];
            if let Some(port) = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()) {
                ports.push(port);
            }
            host.to_string()
        } else {
            host_port.to_string()
        }
    } else if let Some((host, port)) = host_port.split_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            ports.push(port);
        }
        host.to_string()
    } else {
        host_port.to_string()
    };
    let host = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (host, ports)
}

fn push_unique<T: Eq + std::hash::Hash + Clone>(
    values: &mut Vec<T>,
    seen: &mut HashSet<T>,
    value: T,
) {
    if seen.insert(value.clone()) {
        values.push(value);
    }
}

fn upload_source_for_value(value: &str) -> String {
    if value == "-" || value == "@-" {
        "stdin".to_string()
    } else {
        format!("file:{value}")
    }
}

fn payload_source_for_value(value: &str) -> String {
    if value == "-" || value == "@-" {
        "stdin".to_string()
    } else if let Some(path) = value.strip_prefix('@') {
        format!("file:{path}")
    } else {
        "literal".to_string()
    }
}

fn file_backed_value(value: &str) -> Option<String> {
    if value == "-" || value == "@-" {
        return Some("stdin".to_string());
    }
    if let Some(path) = value.strip_prefix('@') {
        if !path.is_empty() {
            return Some(format!("file:{path}"));
        }
    }
    if let Some((_, path)) = value.split_once('@') {
        if !path.is_empty() && !value.starts_with("http://") && !value.starts_with("https://") {
            return Some(format!("file:{path}"));
        }
    }
    if let Some((_, path)) = value.split_once("=<") {
        if !path.is_empty() {
            return Some(format!("file:{path}"));
        }
    }
    if let Some(path) = value.strip_prefix('<') {
        if !path.is_empty() {
            return Some(format!("file:{path}"));
        }
    }
    None
}

fn add_payload(
    payloads: &mut Vec<NetworkPayloadCategory>,
    sources: &mut Vec<String>,
    links: &mut Vec<NetworkPayloadLink>,
    category: NetworkPayloadCategory,
    source: String,
) {
    let mut seen = payloads.iter().copied().collect::<HashSet<_>>();
    push_unique(payloads, &mut seen, category);
    if !sources.contains(&source) {
        sources.push(source.clone());
    }
    if !links
        .iter()
        .any(|link| link.category == category && link.source == source)
    {
        links.push(NetworkPayloadLink { category, source });
    }
}

fn direction_for_method(
    method: &str,
    payloads: &[NetworkPayloadCategory],
) -> NetworkRequestDirection {
    let upper = method.to_ascii_uppercase();
    let has_outward_data = payloads.iter().any(|category| {
        matches!(
            category,
            NetworkPayloadCategory::Body
                | NetworkPayloadCategory::Form
                | NetworkPayloadCategory::File
                | NetworkPayloadCategory::Stdin
        )
    });
    match upper.as_str() {
        "GET" | "HEAD" | "OPTIONS" | "TRACE" | "" => {
            if upper.is_empty() && has_outward_data {
                NetworkRequestDirection::Send
            } else {
                NetworkRequestDirection::Receive
            }
        }
        _ => NetworkRequestDirection::Send,
    }
}

fn option_flags(args: &[String]) -> Vec<String> {
    let mut flags = Vec::new();
    let mut seen = HashSet::new();
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg.starts_with('-') && arg != "-" {
            let name = if arg.starts_with("--") {
                arg.split('=').next().unwrap_or(arg).to_string()
            } else if arg.len() > 1 {
                let ch = arg.chars().nth(1).unwrap();
                format!("-{ch}")
            } else {
                arg.clone()
            };
            push_unique(&mut flags, &mut seen, name);
        }
    }
    flags
}

struct HttpDetails {
    method: String,
    payloads: Vec<NetworkPayloadCategory>,
    payload_sources: Vec<String>,
    payload_links: Vec<NetworkPayloadLink>,
    force_get: bool,
}

fn collect_http_details(effective: &str, args: &[String]) -> HttpDetails {
    let mut method = String::new();
    let mut payloads = Vec::new();
    let mut sources = Vec::new();
    let mut payload_links = Vec::new();
    let mut force_get = false;
    let mut has_data = false;
    let value_flags = crate::network::value_flags_for(effective);
    let mut i = 0usize;
    let mut end_options = false;
    let mut positional_items: Vec<String> = Vec::new();
    while i < args.len() {
        let arg = &args[i];
        if !end_options {
            if arg == "--" {
                end_options = true;
                i += 1;
                continue;
            }
            if arg.starts_with("--") {
                let (name, inline) = arg
                    .split_once('=')
                    .map_or((arg.as_str(), None), |(name, value)| (name, Some(value)));
                let value = if let Some(value) = inline {
                    Some((value.to_string(), i + 1))
                } else if value_flags.contains(&name) {
                    args.get(i + 1).map(|value| (value.clone(), i + 2))
                } else {
                    None
                };
                match (effective, name) {
                    ("curl" | "wget", "--request" | "--method") => {
                        if let Some((v, next)) = value {
                            method = v.to_ascii_uppercase();
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--head") => {
                        method = "HEAD".to_string();
                        i += 1;
                        continue;
                    }
                    ("curl", "--get") => {
                        force_get = true;
                        i += 1;
                        continue;
                    }
                    ("curl", "--data" | "--data-ascii" | "--data-binary" | "--json")
                    | ("wget", "--post-data" | "--body-data")
                    | ("http" | "https" | "xh", "--raw" | "--form") => {
                        if let Some((v, next)) = value {
                            has_data = true;
                            if force_get && effective == "curl" {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::UrlQuery,
                                    payload_source_for_value(&v),
                                );
                            } else {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::Body,
                                    payload_source_for_value(&v),
                                );
                            }
                            if v == "-" || v == "@-" || v.starts_with('@') {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    if v == "-" || v == "@-" {
                                        NetworkPayloadCategory::Stdin
                                    } else {
                                        NetworkPayloadCategory::File
                                    },
                                    payload_source_for_value(&v),
                                );
                            }
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--data-raw") => {
                        if let Some((v, next)) = value {
                            has_data = true;
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                if force_get {
                                    NetworkPayloadCategory::UrlQuery
                                } else {
                                    NetworkPayloadCategory::Body
                                },
                                "literal".to_string(),
                            );
                            let _ = v;
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--data-urlencode") => {
                        if let Some((v, next)) = value {
                            has_data = true;
                            let source =
                                file_backed_value(&v).unwrap_or_else(|| "literal".to_string());
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                NetworkPayloadCategory::Body,
                                source.clone(),
                            );
                            if source.starts_with("file:") || source == "stdin" {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    if source == "stdin" {
                                        NetworkPayloadCategory::Stdin
                                    } else {
                                        NetworkPayloadCategory::File
                                    },
                                    source,
                                );
                            }
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--url-query") => {
                        if let Some((v, next)) = value {
                            let source =
                                file_backed_value(&v).unwrap_or_else(|| "literal".to_string());
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                NetworkPayloadCategory::UrlQuery,
                                source.clone(),
                            );
                            if source.starts_with("file:") || source == "stdin" {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    if source == "stdin" {
                                        NetworkPayloadCategory::Stdin
                                    } else {
                                        NetworkPayloadCategory::File
                                    },
                                    source,
                                );
                            }
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--form" | "--form-string") => {
                        if let Some((v, next)) = value {
                            has_data = true;
                            let backed = if name == "--form" {
                                file_backed_value(&v)
                            } else {
                                None
                            };
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                NetworkPayloadCategory::Form,
                                backed.clone().unwrap_or_else(|| "literal".to_string()),
                            );
                            if let Some(source) = backed {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    if source == "stdin" {
                                        NetworkPayloadCategory::Stdin
                                    } else {
                                        NetworkPayloadCategory::File
                                    },
                                    source,
                                );
                            }
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--upload-file") | ("wget", "--post-file" | "--body-file") => {
                        if let Some((v, next)) = value {
                            has_data = true;
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                NetworkPayloadCategory::File,
                                upload_source_for_value(&v),
                            );
                            if v == "-" || v == "@-" {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::Stdin,
                                    "stdin".to_string(),
                                );
                            }
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--header")
                    | ("wget", "--header")
                    | ("http" | "https" | "xh", "--header") => {
                        if let Some((v, next)) = value {
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                NetworkPayloadCategory::Header,
                                payload_source_for_value(&v),
                            );
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--cookie") | ("wget", "--load-cookies" | "--save-cookies") => {
                        if let Some((v, next)) = value {
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                NetworkPayloadCategory::Cookie,
                                payload_source_for_value(&v),
                            );
                            i = next;
                            continue;
                        }
                    }
                    (
                        "curl",
                        "--user" | "--netrc" | "--netrc-file" | "--oauth2-bearer" | "--aws-sigv4",
                    )
                    | ("wget", "--user" | "--password" | "--http-user" | "--http-password") => {
                        if let Some((v, next)) = value {
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                NetworkPayloadCategory::Auth,
                                payload_source_for_value(&v),
                            );
                            i = next;
                            continue;
                        }
                    }
                    ("curl", "--config") => {
                        if let Some((v, next)) = value {
                            add_payload(
                                &mut payloads,
                                &mut sources,
                                &mut payload_links,
                                NetworkPayloadCategory::Config,
                                payload_source_for_value(&v),
                            );
                            i = next;
                            continue;
                        }
                    }
                    _ => {}
                }
                if inline.is_some() {
                    i += 1;
                } else if value_flags.contains(&name) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                let short = &arg[1..];
                let chars: Vec<char> = short.chars().collect();
                let mut consumed_next = false;
                let mut offset = 0usize;
                while offset < chars.len() {
                    let ch = chars[offset];
                    let takes_arg = crate::network::short_option_takes_arg(effective, ch);
                    let mut value = None;
                    if takes_arg {
                        if offset + 1 < chars.len() {
                            value = Some(chars[offset + 1..].iter().collect());
                        } else if let Some(next) = args.get(i + 1) {
                            value = Some(next.clone());
                            consumed_next = true;
                        }
                    }
                    match (effective, ch) {
                        ("curl", 'X') => {
                            if let Some(v) = &value {
                                method = v.to_ascii_uppercase();
                            }
                        }
                        ("curl", 'I') => {
                            method = "HEAD".to_string();
                        }
                        ("curl", 'G') => {
                            force_get = true;
                        }
                        ("curl", 'd') => {
                            if let Some(v) = &value {
                                has_data = true;
                                let source = payload_source_for_value(v);
                                if force_get {
                                    add_payload(
                                        &mut payloads,
                                        &mut sources,
                                        &mut payload_links,
                                        NetworkPayloadCategory::UrlQuery,
                                        source.clone(),
                                    );
                                } else {
                                    add_payload(
                                        &mut payloads,
                                        &mut sources,
                                        &mut payload_links,
                                        NetworkPayloadCategory::Body,
                                        source.clone(),
                                    );
                                }
                                if source.starts_with("file:") || source == "stdin" {
                                    add_payload(
                                        &mut payloads,
                                        &mut sources,
                                        &mut payload_links,
                                        if source == "stdin" {
                                            NetworkPayloadCategory::Stdin
                                        } else {
                                            NetworkPayloadCategory::File
                                        },
                                        source,
                                    );
                                }
                            }
                        }
                        ("curl", 'F') => {
                            if let Some(v) = &value {
                                has_data = true;
                                let backed = file_backed_value(v);
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::Form,
                                    backed.clone().unwrap_or_else(|| "literal".to_string()),
                                );
                                if let Some(source) = backed {
                                    add_payload(
                                        &mut payloads,
                                        &mut sources,
                                        &mut payload_links,
                                        if source == "stdin" {
                                            NetworkPayloadCategory::Stdin
                                        } else {
                                            NetworkPayloadCategory::File
                                        },
                                        source,
                                    );
                                }
                            }
                        }
                        ("curl", 'T') => {
                            if let Some(v) = &value {
                                has_data = true;
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::File,
                                    upload_source_for_value(v),
                                );
                                if v == "-" || v == "@-" {
                                    add_payload(
                                        &mut payloads,
                                        &mut sources,
                                        &mut payload_links,
                                        NetworkPayloadCategory::Stdin,
                                        "stdin".to_string(),
                                    );
                                }
                            }
                        }
                        ("curl", 'H') => {
                            if let Some(v) = &value {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::Header,
                                    payload_source_for_value(v),
                                );
                            }
                        }
                        ("curl", 'b') => {
                            if let Some(v) = &value {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::Cookie,
                                    payload_source_for_value(v),
                                );
                            }
                        }
                        ("curl", 'u' | 'U') => {
                            if let Some(v) = &value {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::Auth,
                                    payload_source_for_value(v),
                                );
                            }
                        }
                        ("curl", 'K') => {
                            if let Some(v) = &value {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::Config,
                                    payload_source_for_value(v),
                                );
                            }
                        }
                        ("wget", 'e') => {}
                        ("http" | "https" | "xh", 'a') => {
                            if let Some(v) = &value {
                                add_payload(
                                    &mut payloads,
                                    &mut sources,
                                    &mut payload_links,
                                    NetworkPayloadCategory::Auth,
                                    payload_source_for_value(v),
                                );
                            }
                        }
                        _ => {}
                    }
                    if takes_arg {
                        break;
                    }
                    offset += 1;
                }
                i += if consumed_next { 2 } else { 1 };
                continue;
            }
        }
        positional_items.push(arg.clone());
        i += 1;
    }
    if matches!(effective, "http" | "https" | "xh") {
        let mut items = Vec::new();
        for (index, item) in positional_items.iter().enumerate() {
            if index == 0
                && matches!(
                    item.to_ascii_uppercase().as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
                )
            {
                if method.is_empty() {
                    method = item.to_ascii_uppercase();
                }
                continue;
            }
            items.push(item.clone());
        }
        let mut destination_consumed = false;
        for item in items {
            if !destination_consumed
                && (item.contains("://")
                    || item.starts_with('/')
                    || (!item.contains(':') && !item.contains('=')))
            {
                destination_consumed = true;
                continue;
            }
            if item.starts_with("--") || item.starts_with('-') {
                continue;
            }
            if let Some((name, value)) = item.split_once(':') {
                if !name.contains('=')
                    && !name.contains('/')
                    && !name.contains('@')
                    && !value.starts_with("//")
                {
                    add_payload(
                        &mut payloads,
                        &mut sources,
                        &mut payload_links,
                        NetworkPayloadCategory::Header,
                        payload_source_for_value(value.trim()),
                    );
                    continue;
                }
            }
            if let Some((name, value)) = item.split_once('=') {
                if !name.is_empty() && !value.is_empty() {
                    let form_flag = args
                        .iter()
                        .any(|arg| matches!(arg.as_str(), "-f" | "--form"));
                    add_payload(
                        &mut payloads,
                        &mut sources,
                        &mut payload_links,
                        if form_flag {
                            NetworkPayloadCategory::Form
                        } else {
                            NetworkPayloadCategory::Body
                        },
                        payload_source_for_value(value),
                    );
                    has_data = true;
                }
            } else if let Some((name, value)) = item.split_once('@') {
                if !name.is_empty() && !value.is_empty() {
                    add_payload(
                        &mut payloads,
                        &mut sources,
                        &mut payload_links,
                        NetworkPayloadCategory::Form,
                        format!("file:{value}"),
                    );
                    has_data = true;
                }
            }
        }
    }
    if method.is_empty() {
        if effective == "wget" {
            if has_data {
                method = "POST".to_string();
            } else {
                method = "GET".to_string();
            }
        } else if force_get {
            method = "GET".to_string();
        } else if has_data {
            if matches!(effective, "http" | "https" | "xh") {
                method = "POST".to_string();
            } else if payloads.contains(&NetworkPayloadCategory::File)
                && !payloads.contains(&NetworkPayloadCategory::Body)
                && !payloads.contains(&NetworkPayloadCategory::Form)
            {
                method = "PUT".to_string();
            } else {
                method = "POST".to_string();
            }
        } else if method.is_empty()
            && (effective == "http" || effective == "https" || effective == "xh")
        {
            // HTTPie without data still sends GET.
            method = "GET".to_string();
        } else if effective == "curl" || effective == "wget" {
            method = "GET".to_string();
        }
    }
    if force_get {
        method = "GET".to_string();
    }
    HttpDetails {
        method,
        payloads,
        payload_sources: sources,
        payload_links,
        force_get,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_occurrence(
    command_index: usize,
    occurrence_index: usize,
    outer_program: &str,
    effective_program: &str,
    raw_url: String,
    host_override: Option<String>,
    method: String,
    direction: NetworkRequestDirection,
    payloads: Vec<NetworkPayloadCategory>,
    payload_sources: Vec<String>,
    payload_links: Vec<NetworkPayloadLink>,
    flags: Vec<String>,
) -> NetworkRequestOccurrence {
    let dynamic = is_dynamic(&raw_url) || raw_url.is_empty();
    let (parsed_host, ports) = if dynamic {
        (String::new(), Vec::new())
    } else {
        parse_target_host(&raw_url)
    };
    let host = host_override.unwrap_or(parsed_host);
    let unresolved =
        dynamic || (host.is_empty() && !matches!(direction, NetworkRequestDirection::Listen));
    let delegated = if outer_program == effective_program {
        String::new()
    } else {
        effective_program.to_string()
    };
    let url_bytes = (!dynamic).then_some(raw_url.len());
    let raw_url = super::effects::sanitize_network_target(&raw_url);
    NetworkRequestOccurrence {
        command_index,
        occurrence_index,
        program: outer_program.to_string(),
        delegated_program: delegated,
        host,
        method,
        direction,
        payloads,
        payload_sources,
        payload_links,
        url_bytes,
        raw_url,
        unresolved,
        flags,
        ports,
    }
}

const MAX_NETWORK_REQUEST_OCCURRENCES: usize = 4_096;
const MAX_NETWORK_REQUEST_RETAINED_BYTES: usize = 4 * 1024 * 1024;

/// Ordered request extraction result with explicit budget incompleteness.
#[derive(Debug, Clone, Default)]
pub(crate) struct NetworkRequestExtraction {
    pub occurrences: Vec<NetworkRequestOccurrence>,
    pub incomplete: bool,
}

fn network_capable_command(program: &str) -> bool {
    matches!(
        program,
        "curl"
            | "wget"
            | "http"
            | "https"
            | "xh"
            | "aria2c"
            | "fetch"
            | "scp"
            | "sftp"
            | "rsync"
            | "rclone"
            | "dig"
            | "dog"
            | "drill"
            | "host"
            | "nslookup"
            | "getent"
            | "getaddrinfo"
            | "whois"
            | "resolvectl"
            | "arp"
            | "arping"
            | "ndp"
            | "ssh"
            | "mosh"
            | "rlogin"
            | "rsh"
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "telnet"
            | "ftp"
            | "lftp"
            | "tcpdump"
            | "tshark"
            | "nmap"
            | "masscan"
            | "rustscan"
    ) || crate::catalog::lookup_catalog_entry(program).is_some_and(|entry| entry.network_capable())
}

fn occurrence_budget_ok(
    requests: &[NetworkRequestOccurrence],
    retained: usize,
    estimate: usize,
) -> bool {
    requests.len() < MAX_NETWORK_REQUEST_OCCURRENCES
        && retained.saturating_add(estimate) <= MAX_NETWORK_REQUEST_RETAINED_BYTES
}

fn retain_request(
    requests: &mut Vec<NetworkRequestOccurrence>,
    retained: &mut usize,
    incomplete: &mut bool,
    request: NetworkRequestOccurrence,
) {
    let size = request.retained_bytes();
    if requests.len() >= MAX_NETWORK_REQUEST_OCCURRENCES
        || retained.saturating_add(size) > MAX_NETWORK_REQUEST_RETAINED_BYTES
    {
        *incomplete = true;
        return;
    }
    *retained = retained.saturating_add(size);
    requests.push(request);
}

fn http_requests(
    outer_program: &str,
    effective_program: &str,
    raw_args: &[String],
) -> NetworkRequestExtraction {
    let mut requests = Vec::new();
    let mut retained = 0usize;
    let mut incomplete = false;
    let segments: Vec<&[String]> = if effective_program == "curl" {
        let mut out = Vec::new();
        let mut start = 0usize;
        for (index, arg) in raw_args.iter().enumerate() {
            if arg == "--next" || arg == "-:" {
                if start < index {
                    out.push(&raw_args[start..index]);
                }
                start = index + 1;
            }
        }
        if start < raw_args.len() {
            out.push(&raw_args[start..]);
        } else if out.is_empty() {
            out.push(raw_args);
        }
        out
    } else {
        vec![raw_args]
    };
    for segment in segments {
        let details = collect_http_details(effective_program, segment);
        let flags = option_flags(segment);
        let detail_bytes = details
            .payloads
            .iter()
            .map(|category| category.as_str().len() + 24)
            .sum::<usize>()
            .saturating_add(
                details
                    .payload_sources
                    .iter()
                    .map(|source| source.len() + 24)
                    .sum::<usize>(),
            )
            .saturating_add(
                details
                    .payload_links
                    .iter()
                    .map(|link| link.category.as_str().len() + link.source.len() + 48)
                    .sum::<usize>(),
            )
            .saturating_add(flags.iter().map(|flag| flag.len() + 24).sum::<usize>());
        let base_estimate = 320usize
            .saturating_add(outer_program.len())
            .saturating_add(effective_program.len())
            .saturating_add(details.method.len())
            .saturating_add(detail_bytes);
        let literals = download_url_candidates(effective_program, segment);
        let operands = transfer_operand_args(effective_program, segment);
        let mut destinations = Vec::new();
        for operand in &operands {
            if is_dynamic(operand) || literals.contains(operand) {
                destinations.push(operand.clone());
            }
        }
        for literal in literals {
            if !destinations.contains(&literal) {
                destinations.push(literal);
            }
        }
        if destinations.is_empty() {
            destinations = operands;
        }
        for destination in destinations {
            let estimate = base_estimate
                .saturating_add(destination.len())
                .saturating_add(destination.len());
            if !occurrence_budget_ok(&requests, retained, estimate) {
                incomplete = true;
                break;
            }
            let mut payloads = details.payloads.clone();
            let mut sources = details.payload_sources.clone();
            let mut payload_links = details.payload_links.clone();
            if let Some(query) = destination.split_once('?').map(|(_, query)| query) {
                let query = query.split('#').next().unwrap_or(query);
                if !query.is_empty() {
                    add_payload(
                        &mut payloads,
                        &mut sources,
                        &mut payload_links,
                        NetworkPayloadCategory::UrlQuery,
                        "url".to_string(),
                    );
                }
            }
            let mut method = details.method.clone();
            if method.is_empty() {
                method = "GET".to_string();
            }
            let direction = if details.force_get {
                NetworkRequestDirection::Receive
            } else {
                direction_for_method(&method, &payloads)
            };
            let index = requests.len();
            let occurrence = build_occurrence(
                0,
                index,
                outer_program,
                effective_program,
                destination,
                None,
                method,
                direction,
                payloads,
                sources,
                payload_links,
                flags.clone(),
            );
            retain_request(&mut requests, &mut retained, &mut incomplete, occurrence);
        }
    }
    NetworkRequestExtraction {
        occurrences: requests,
        incomplete,
    }
}

fn transfer_requests(
    outer_program: &str,
    effective_program: &str,
    raw_args: &[String],
) -> NetworkRequestExtraction {
    let operands = transfer_operand_args(effective_program, raw_args);
    let flags = option_flags(raw_args);
    let mut requests = Vec::new();
    let mut retained = 0usize;
    let mut incomplete = false;
    let mut remote_positions = Vec::new();
    for (index, operand) in operands.iter().enumerate() {
        if split_transfer_scp_remote(operand).is_some() {
            remote_positions.push((index, operand.clone()));
        }
    }
    let last_index = operands.len().saturating_sub(1);
    if !remote_positions.is_empty()
        && matches!(effective_program, "scp" | "sftp" | "rsync" | "rclone")
    {
        for (index, operand) in remote_positions {
            let is_destination = index == last_index;
            let direction = if operands.len() > 1 && is_destination {
                NetworkRequestDirection::Send
            } else if index == 0 {
                NetworkRequestDirection::Receive
            } else {
                NetworkRequestDirection::Bidirectional
            };
            let mut payloads = Vec::new();
            let mut sources = Vec::new();
            let mut payload_links = Vec::new();
            if direction == NetworkRequestDirection::Send {
                let mut added_source = false;
                for local in &operands {
                    if split_transfer_scp_remote(local).is_none() {
                        add_payload(
                            &mut payloads,
                            &mut sources,
                            &mut payload_links,
                            NetworkPayloadCategory::File,
                            format!("file:{local}"),
                        );
                        added_source = true;
                    }
                }
                if !added_source {
                    add_payload(
                        &mut payloads,
                        &mut sources,
                        &mut payload_links,
                        NetworkPayloadCategory::File,
                        "literal".to_string(),
                    );
                }
            }
            let method = match direction {
                NetworkRequestDirection::Send => "PUT",
                NetworkRequestDirection::Receive => "GET",
                _ => "TRANSFER",
            };
            let estimate = 320usize
                .saturating_add(outer_program.len())
                .saturating_add(effective_program.len())
                .saturating_add(operand.len().saturating_mul(2))
                .saturating_add(flags.iter().map(|flag| flag.len() + 24).sum::<usize>());
            if !occurrence_budget_ok(&requests, retained, estimate) {
                incomplete = true;
                break;
            }
            let occurrence_index = requests.len();
            let occurrence = build_occurrence(
                0,
                occurrence_index,
                outer_program,
                effective_program,
                operand.clone(),
                None,
                method.to_string(),
                direction,
                payloads,
                sources,
                payload_links,
                flags.clone(),
            );
            retain_request(&mut requests, &mut retained, &mut incomplete, occurrence);
        }
        return NetworkRequestExtraction {
            occurrences: requests,
            incomplete,
        };
    }
    // SSH/remote access, netcat/socat, DNS and generic network commands.
    let dns_tools = [
        "dig",
        "dog",
        "drill",
        "host",
        "nslookup",
        "getent",
        "getaddrinfo",
        "whois",
        "resolvectl",
        "arp",
        "arping",
        "ndp",
    ];
    let listen_tools = [
        "nc", "ncat", "netcat", "socat", "telnet", "ftp", "lftp", "tcpdump", "tshark", "nmap",
        "masscan", "rustscan",
    ];
    let is_listen_tool = listen_tools.contains(&effective_program);
    let listen_flag = raw_args.iter().any(|arg| arg == "-l" || arg == "--listen");
    let is_dns = dns_tools.contains(&effective_program);
    let is_remote =
        matches!(effective_program, "ssh" | "mosh" | "rlogin" | "rsh") || is_listen_tool;
    let mut candidates = if is_dns || is_remote {
        transfer_operand_args(effective_program, raw_args)
    } else {
        Vec::new()
    };
    if candidates.is_empty() {
        candidates = download_url_candidates(effective_program, raw_args);
    }
    if is_dns {
        let mut i = 0usize;
        while i < raw_args.len() {
            let arg = &raw_args[i];
            if arg == "-q" || arg == "--query" {
                if let Some(value) = raw_args.get(i + 1) {
                    candidates.insert(0, value.clone());
                }
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--query=") {
                candidates.insert(0, value.to_string());
            }
            i += 1;
        }
    }
    if candidates.is_empty() {
        return NetworkRequestExtraction {
            occurrences: requests,
            incomplete,
        };
    }
    let record_types = [
        "A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "CAA", "ANY", "HTTPS",
    ];
    let mut filtered: Vec<String> = candidates
        .into_iter()
        .filter(|candidate| {
            if candidate.starts_with('-') || candidate == "{}" || candidate == ";" {
                return false;
            }
            if is_dns {
                if candidate.starts_with('@') {
                    return false;
                }
                if record_types
                    .iter()
                    .any(|record_type| candidate.eq_ignore_ascii_case(record_type))
                {
                    return false;
                }
                let host = candidate
                    .rsplit('@')
                    .next()
                    .unwrap_or(candidate)
                    .trim_matches(['[', ']']);
                return crate::network::classify_dns_query(host).is_some();
            }
            if is_listen_tool && !listen_flag && candidate.parse::<u16>().is_ok() {
                return false;
            }
            true
        })
        .collect();
    if matches!(effective_program, "ssh" | "mosh" | "rlogin" | "rsh") {
        filtered.truncate(1);
    }
    if is_listen_tool {
        // Keep one primary host/address request per connection.
        filtered.truncate(1);
    }
    for candidate in filtered {
        if candidate.starts_with('-') || candidate == "{}" || candidate == ";" {
            continue;
        }
        let (method, direction, payloads, sources, payload_links) = if is_dns {
            (
                "QUERY".to_string(),
                NetworkRequestDirection::Resolve,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        } else if is_listen_tool {
            if listen_flag {
                (
                    "LISTEN".to_string(),
                    NetworkRequestDirection::Listen,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
            } else {
                let mut payloads = Vec::new();
                let mut sources = Vec::new();
                let mut payload_links = Vec::new();
                add_payload(
                    &mut payloads,
                    &mut sources,
                    &mut payload_links,
                    NetworkPayloadCategory::Stdin,
                    "stdin".to_string(),
                );
                (
                    "STREAM".to_string(),
                    NetworkRequestDirection::Bidirectional,
                    payloads,
                    sources,
                    payload_links,
                )
            }
        } else if matches!(effective_program, "ssh" | "mosh" | "rlogin" | "rsh") {
            (
                "SSH".to_string(),
                NetworkRequestDirection::Bidirectional,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        } else {
            (
                "GET".to_string(),
                NetworkRequestDirection::Receive,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        };
        let estimate = 320usize
            .saturating_add(outer_program.len())
            .saturating_add(effective_program.len())
            .saturating_add(candidate.len().saturating_mul(2))
            .saturating_add(flags.iter().map(|flag| flag.len() + 24).sum::<usize>());
        if !occurrence_budget_ok(&requests, retained, estimate) {
            incomplete = true;
            break;
        }
        let occurrence_index = requests.len();
        let occurrence = build_occurrence(
            0,
            occurrence_index,
            outer_program,
            effective_program,
            candidate,
            None,
            method,
            direction,
            payloads,
            sources,
            payload_links,
            flags.clone(),
        );
        retain_request(&mut requests, &mut retained, &mut incomplete, occurrence);
    }
    NetworkRequestExtraction {
        occurrences: requests,
        incomplete,
    }
}

/// Extract ordered request occurrences for one lowered command.
#[must_use]
pub(crate) fn extract_network_requests(
    outer_program: &str,
    effective_program: &str,
    raw_args: &[String],
) -> NetworkRequestExtraction {
    if !network_capable_command(effective_program) {
        return NetworkRequestExtraction::default();
    }
    if matches!(
        effective_program,
        "curl" | "wget" | "http" | "https" | "xh" | "aria2c" | "fetch"
    ) {
        return http_requests(outer_program, effective_program, raw_args);
    }
    if matches!(effective_program, "scp" | "sftp" | "rsync" | "rclone") {
        return transfer_requests(outer_program, effective_program, raw_args);
    }
    if matches!(
        effective_program,
        "dig"
            | "dog"
            | "drill"
            | "host"
            | "nslookup"
            | "getent"
            | "getaddrinfo"
            | "whois"
            | "resolvectl"
            | "arp"
            | "arping"
            | "ndp"
            | "ssh"
            | "mosh"
            | "rlogin"
            | "rsh"
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "telnet"
            | "ftp"
            | "lftp"
            | "tcpdump"
            | "tshark"
            | "nmap"
            | "masscan"
            | "rustscan"
    ) {
        return transfer_requests(outer_program, effective_program, raw_args);
    }
    if effective_program == "git"
        && !raw_args.iter().any(|arg| {
            matches!(
                arg.as_str(),
                "clone"
                    | "fetch"
                    | "pull"
                    | "push"
                    | "ls-remote"
                    | "send-email"
                    | "submodule"
                    | "remote"
            )
        })
    {
        return NetworkRequestExtraction::default();
    }
    // Explicit conservative fallback for other cataloged network-capable
    // commands: extract URL/host-shaped operands without inventing missing
    // destinations, methods, or lengths.
    let flags = option_flags(raw_args);
    let destinations = download_url_candidates(effective_program, raw_args);
    let mut requests = Vec::new();
    let mut retained = 0usize;
    let mut incomplete = false;
    for (index, destination) in destinations.into_iter().enumerate() {
        let estimate = 320usize
            .saturating_add(outer_program.len())
            .saturating_add(effective_program.len())
            .saturating_add(destination.len().saturating_mul(2))
            .saturating_add(flags.iter().map(|flag| flag.len() + 24).sum::<usize>());
        if !occurrence_budget_ok(&requests, retained, estimate) {
            incomplete = true;
            break;
        }
        let occurrence = build_occurrence(
            0,
            index,
            outer_program,
            effective_program,
            destination,
            None,
            String::new(),
            NetworkRequestDirection::Bidirectional,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            flags.clone(),
        );
        retain_request(&mut requests, &mut retained, &mut incomplete, occurrence);
    }
    NetworkRequestExtraction {
        occurrences: requests,
        incomplete,
    }
}

/// Coverage inventory for cataloged network-capable commands. Each entry maps
/// to the normalized extractor family or explicit conservative fallback.
#[must_use]
pub fn network_request_model_inventory() -> Vec<(String, &'static str)> {
    let http = ["curl", "wget", "http", "https", "xh", "aria2c", "fetch"];
    let transfer = ["scp", "sftp", "rsync", "rclone"];
    let dns = [
        "dig",
        "dog",
        "drill",
        "host",
        "nslookup",
        "getent",
        "getaddrinfo",
        "whois",
        "resolvectl",
        "arp",
        "arping",
        "ndp",
    ];
    let remote = [
        "ssh", "mosh", "rlogin", "rsh", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "lftp",
        "tcpdump", "tshark", "nmap", "masscan", "rustscan",
    ];
    let mut inventory = Vec::new();
    for name in crate::catalog::catalog_names() {
        let Some(entry) = crate::catalog::lookup_catalog_entry(name) else {
            continue;
        };
        if !entry.network_capable() {
            continue;
        }
        let family = if http.contains(&name) {
            "http"
        } else if transfer.contains(&name) {
            "transfer"
        } else if dns.contains(&name) {
            "dns"
        } else if remote.contains(&name) {
            "remote"
        } else {
            "conservative_fallback"
        };
        inventory.push((name.to_string(), family));
    }
    inventory
}
