use std::collections::HashSet;
use std::hash::Hash;

use crate::dynamic::{
    authority_end_without_expansions, decode_internal_markers, first_delimiter_outside_expansions,
    split_authority_without_expansions, DynamicExpansionScanner,
};
use crate::vocab::NetworkOperation;

/// Reserved unresolved-network target/domain markers shared by network target
/// collection and intent effects.
pub(crate) const UNRESOLVED_NETWORK_TARGET: &str = "https://unknown.invalid/unresolved";
pub(crate) const UNRESOLVED_NETWORK_DOMAIN: &str = "unknown.invalid";

mod options;
mod ports;
mod targets;

pub use targets::classify_network_target;

use options::*;
use ports::*;
use targets::*;

#[allow(unused_imports)]
pub(crate) use options::{
    canonical_curl_option, long_option_takes_value, short_option_takes_arg, transfer_operand_args,
    value_flags_for, wget_long_option_takes_value,
};
pub(crate) use ports::{
    docker_port_budget_guard, ssh_log_targets, ssh_remote_invocation, tcpsvd_program_operand,
};
pub(crate) use targets::{classify_dns_query, classify_host, has_url_scheme, split_url_scheme};

pub(crate) fn is_download_operand(raw: &str) -> bool {
    if has_url_scheme(raw) {
        return true;
    }
    if let Some(end) = first_delimiter_outside_expansions(raw, b"/?#") {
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
        if let Some(consumes_next) = git_global_option_arity(arg) {
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        return Some(arg.clone());
    }
    None
}

/// Split a userless or user-qualified SCP-style remote (`host:path` or
/// `user@host:path`) while leaving local filesystem paths untouched.
pub(crate) fn split_scp_remote(raw: &str) -> Option<(&str, &str)> {
    split_scp_remote_with(raw, false)
}

/// Recognize an SCP-style transfer endpoint, including an empty path
/// (`host:`) that scp/rsync/sftp interpret as the remote home directory.
pub(super) fn split_transfer_scp_remote(raw: &str) -> Option<(&str, &str)> {
    let (host, _daemon) = split_transfer_host(raw, false)?;
    classify_host(host)?;
    let path = host_suffix_after(raw, host).strip_prefix(':')?;
    Some((host, path))
}

fn split_scp_remote_with(raw: &str, allow_empty_path: bool) -> Option<(&str, &str)> {
    let (host, path) = split_scp_remote_parts(raw, allow_empty_path)?;
    classify_host(host)?;
    Some((host, path))
}

fn split_scp_remote_parts(raw: &str, allow_empty_path: bool) -> Option<(&str, &str)> {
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
    let mut bracket_depth = 0usize;
    let mut separator = None;
    let mut scanner = DynamicExpansionScanner::new(raw);
    let mut index = 0usize;
    while index < raw.len() {
        if let Some(end) = scanner.expansion_end(index) {
            index = end;
            continue;
        }
        let ch = raw[index..].chars().next().expect("valid utf-8 boundaries");
        match ch {
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ':' if bracket_depth == 0 => {
                separator = Some(index);
                break;
            }
            _ => {}
        }
        index += ch.len_utf8();
    }
    let separator = separator?;
    let host_part = &raw[..separator];
    let path = &raw[separator + 1..];
    if host_part.is_empty()
        || first_delimiter_outside_expansions(host_part, b"/\\?#").is_some()
        || host_part
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let host = match first_delimiter_outside_expansions(host_part, b"@") {
        Some(at) => {
            let user = &host_part[..at];
            let host = &host_part[at + 1..];
            if user.is_empty() || host.is_empty() {
                return None;
            }
            host
        }
        None => host_part,
    };
    if host.is_empty() || (!allow_empty_path && path.is_empty()) {
        return None;
    }
    if host.len() == 1 && host.chars().all(|ch| ch.is_ascii_alphabetic()) && path.starts_with('\\')
    {
        return None;
    }
    Some((host, path))
}

/// Recognize an SCP-style remote whose host contains dynamic shell text, so
/// its default transport port still resolves independently from jump hops.
fn host_suffix_after<'a>(raw: &'a str, host: &str) -> &'a str {
    let offset = host.as_ptr() as usize - raw.as_ptr() as usize;
    &raw[offset + host.len()..]
}

/// Extract the destination host from a bare SFTP destination operand,
/// including `[user@]host`, bracketed IPv6 literals, and dynamic host text.
/// Static SCP-style `host:path` destinations are handled by [`split_scp_remote`].
fn sftp_destination_host(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw == "-"
        || raw.starts_with('/')
        || raw.starts_with('.')
        || raw.find(['/', '?', '#']).is_some()
    {
        return None;
    }
    let host = if let Some(authority) = userinfo_authority(raw) {
        parse_user_host(authority).0
    } else if raw.starts_with('[') {
        parse_host_port(raw).0
    } else {
        let end = raw.find(':').unwrap_or(raw.len());
        raw[..end].to_string()
    };
    (!host.is_empty()).then_some(host)
}

/// Recognized rsync daemon default port for `[user@]host::module` remotes.
pub(super) const RSYNC_DAEMON_PORT: u16 = 873;

/// Split an rsync daemon remote (`[user@]host::module[/path]`) before the
/// single-colon SCP-style branch can consume it. The host classification and
/// path validation are shared with [`split_scp_remote`].
pub(super) fn split_rsync_daemon_remote(raw: &str) -> Option<(&str, &str)> {
    let (host, daemon) = split_transfer_host(raw, true)?;
    if !daemon {
        return None;
    }
    classify_host(host)?;
    let module = host_suffix_after(raw, host).strip_prefix("::")?;
    Some((host, module))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GitOptionArity {
    Flag,
    RequiredValue,
    OptionalInline,
}

use GitOptionArity::{Flag, OptionalInline, RequiredValue};

const GIT_GLOBAL_LONG_OPTIONS: &[(&str, GitOptionArity)] = &[
    ("git-dir", RequiredValue),
    ("work-tree", RequiredValue),
    ("namespace", RequiredValue),
    ("exec-path", OptionalInline),
    ("config-env", RequiredValue),
    ("super-prefix", RequiredValue),
    ("attr-source", RequiredValue),
    ("shallow-file", RequiredValue),
    ("bare", Flag),
    ("no-pager", Flag),
    ("paginate", Flag),
    ("no-replace-objects", Flag),
    ("literal-pathspecs", Flag),
    ("glob-pathspecs", Flag),
    ("noglob-pathspecs", Flag),
    ("icase-pathspecs", Flag),
    ("no-optional-locks", Flag),
    ("version", Flag),
    ("help", Flag),
    ("html-path", Flag),
    ("man-path", Flag),
    ("info-path", Flag),
];

const GIT_CLONE_LONG_OPTIONS: &[(&str, GitOptionArity)] = &[
    ("depth", RequiredValue),
    ("branch", RequiredValue),
    ("origin", RequiredValue),
    ("config", RequiredValue),
    ("reference", RequiredValue),
    ("reference-if-able", RequiredValue),
    ("separate-git-dir", RequiredValue),
    ("template", RequiredValue),
    ("upload-pack", RequiredValue),
    ("shallow-since", RequiredValue),
    ("shallow-exclude", RequiredValue),
    ("filter", RequiredValue),
    ("jobs", RequiredValue),
    ("bundle-uri", RequiredValue),
    ("server-option", RequiredValue),
    ("negotiation-tip", RequiredValue),
    ("recurse-submodules", OptionalInline),
    ("revision", RequiredValue),
    ("ref-format", RequiredValue),
    ("ref-storage-format", RequiredValue),
    ("object-storage-format", RequiredValue),
    ("bare", Flag),
    ("naked", Flag),
    ("no-bare", Flag),
    ("no-naked", Flag),
    ("mirror", Flag),
    ("local", Flag),
    ("no-hardlinks", Flag),
    ("shared", Flag),
    ("recursive", Flag),
    ("single-branch", Flag),
    ("no-single-branch", Flag),
    ("quiet", Flag),
    ("verbose", Flag),
    ("progress", Flag),
    ("no-checkout", Flag),
    ("checkout", Flag),
    ("detached", Flag),
    ("ipv4", Flag),
    ("ipv6", Flag),
    ("dissociate", Flag),
    ("sparse", Flag),
    ("also-filter-submodules", Flag),
    ("remote-head", Flag),
    ("no-local", Flag),
    ("no-shallow-submodules", Flag),
    ("shallow-submodules", Flag),
    ("no-recurse-submodules", Flag),
];

const GIT_FETCH_LONG_OPTIONS: &[(&str, GitOptionArity)] = &[
    ("depth", RequiredValue),
    ("deepen", RequiredValue),
    ("shallow-since", RequiredValue),
    ("shallow-exclude", RequiredValue),
    ("upload-pack", RequiredValue),
    ("jobs", RequiredValue),
    ("refmap", RequiredValue),
    ("server-option", RequiredValue),
    ("negotiation-tip", RequiredValue),
    ("negotiation-restrict", RequiredValue),
    ("negotiation-include", RequiredValue),
    ("submodule-prefix", RequiredValue),
    ("recurse-submodules-default", RequiredValue),
    ("bundle-uri", RequiredValue),
    ("filter", RequiredValue),
    ("recurse-submodules", OptionalInline),
    ("output", RequiredValue),
    ("all", Flag),
    ("append", Flag),
    ("atomic", Flag),
    ("dry-run", Flag),
    ("force", Flag),
    ("keep", Flag),
    ("multiple", Flag),
    ("prune", Flag),
    ("prune-tags", Flag),
    ("tags", Flag),
    ("no-tags", Flag),
    ("quiet", Flag),
    ("verbose", Flag),
    ("progress", Flag),
    ("update-head-ok", Flag),
    ("write-fetch-head", Flag),
    ("no-write-fetch-head", Flag),
    ("unshallow", Flag),
    ("update-shallow", Flag),
    ("auto-maintenance", Flag),
    ("no-auto-maintenance", Flag),
    ("ipv4", Flag),
    ("ipv6", Flag),
    ("self-update", Flag),
    ("show-forced-updates", Flag),
    ("no-show-forced-updates", Flag),
];

const GIT_PULL_LONG_OPTIONS: &[(&str, GitOptionArity)] = &[
    ("depth", RequiredValue),
    ("deepen", RequiredValue),
    ("shallow-since", RequiredValue),
    ("shallow-exclude", RequiredValue),
    ("upload-pack", RequiredValue),
    ("jobs", RequiredValue),
    ("refmap", RequiredValue),
    ("server-option", RequiredValue),
    ("negotiation-tip", RequiredValue),
    ("negotiation-restrict", RequiredValue),
    ("negotiation-include", RequiredValue),
    ("bundle-uri", RequiredValue),
    ("filter", RequiredValue),
    ("recurse-submodules", OptionalInline),
    ("strategy", RequiredValue),
    ("strategy-option", RequiredValue),
    ("rebase", OptionalInline),
    ("cleanup", RequiredValue),
    ("into-name", RequiredValue),
    ("all", Flag),
    ("append", Flag),
    ("atomic", Flag),
    ("dry-run", Flag),
    ("force", Flag),
    ("keep", Flag),
    ("multiple", Flag),
    ("prune", Flag),
    ("prune-tags", Flag),
    ("tags", Flag),
    ("no-tags", Flag),
    ("quiet", Flag),
    ("verbose", Flag),
    ("progress", Flag),
    ("update-head-ok", Flag),
    ("edit", Flag),
    ("no-edit", Flag),
    ("ff", Flag),
    ("no-ff", Flag),
    ("ff-only", Flag),
    ("stat", Flag),
    ("no-stat", Flag),
    ("log", Flag),
    ("no-log", Flag),
    ("summary", Flag),
    ("no-summary", Flag),
    ("autostash", Flag),
    ("no-autostash", Flag),
    ("no-rebase", Flag),
    ("no-recurse-submodules", Flag),
    ("squash", Flag),
    ("no-squash", Flag),
    ("commit", Flag),
    ("no-commit", Flag),
    ("signoff", Flag),
    ("no-signoff", Flag),
    ("verify-signatures", Flag),
    ("no-verify-signatures", Flag),
    ("allow-unrelated-histories", Flag),
    ("ipv4", Flag),
    ("ipv6", Flag),
    ("update-shallow", Flag),
    ("unshallow", Flag),
];

const GIT_PUSH_LONG_OPTIONS: &[(&str, GitOptionArity)] = &[
    ("repo", RequiredValue),
    ("push-option", RequiredValue),
    ("receive-pack", RequiredValue),
    ("exec", RequiredValue),
    ("force-with-lease", OptionalInline),
    ("recurse-submodules", RequiredValue),
    ("all", Flag),
    ("branches", Flag),
    ("mirror", Flag),
    ("tags", Flag),
    ("delete", Flag),
    ("dry-run", Flag),
    ("force", Flag),
    ("porcelain", Flag),
    ("progress", Flag),
    ("prune", Flag),
    ("quiet", Flag),
    ("verbose", Flag),
    ("thin", Flag),
    ("set-upstream", Flag),
    ("follow-tags", Flag),
    ("atomic", Flag),
    ("ipv4", Flag),
    ("ipv6", Flag),
    ("no-verify", Flag),
    ("verify", Flag),
    ("signed", Flag),
];

const GIT_SUBMODULE_LONG_OPTIONS: &[(&str, GitOptionArity)] = &[
    ("branch", RequiredValue),
    ("name", RequiredValue),
    ("reference", RequiredValue),
    ("reference-if-able", RequiredValue),
    ("depth", RequiredValue),
    ("jobs", RequiredValue),
    ("filter", RequiredValue),
    ("force", Flag),
    ("quiet", Flag),
    ("progress", Flag),
    ("recursive", Flag),
    ("init", Flag),
    ("remote", Flag),
    ("checkout", Flag),
    ("merge", Flag),
    ("rebase", Flag),
    ("cached", Flag),
    ("single-branch", Flag),
    ("no-single-branch", Flag),
    ("dissociate", Flag),
    ("recommend-shallow", Flag),
];

const GIT_LS_REMOTE_LONG_OPTIONS: &[(&str, GitOptionArity)] = &[
    ("upload-pack", RequiredValue),
    ("repo", RequiredValue),
    ("sort", RequiredValue),
    ("ref-format", RequiredValue),
    ("server-option", RequiredValue),
    ("negotiation-tip", RequiredValue),
    ("heads", Flag),
    ("tags", Flag),
    ("refs", Flag),
    ("quiet", Flag),
    ("branches", Flag),
    ("get-url", Flag),
    ("symref", Flag),
    ("exit-code", Flag),
    ("ipv4", Flag),
    ("ipv6", Flag),
];

pub(crate) struct GitLongOption<'a> {
    pub(crate) option: &'static str,
    pub(crate) inline_value: Option<&'a str>,
    pub(crate) takes_value: bool,
}

fn git_subcommand_long_options(subcommand: &str) -> &'static [(&'static str, GitOptionArity)] {
    match subcommand {
        "clone" => GIT_CLONE_LONG_OPTIONS,
        "fetch" => GIT_FETCH_LONG_OPTIONS,
        "pull" => GIT_PULL_LONG_OPTIONS,
        "push" => GIT_PUSH_LONG_OPTIONS,
        "ls-remote" => GIT_LS_REMOTE_LONG_OPTIONS,
        "submodule" => GIT_SUBMODULE_LONG_OPTIONS,
        _ => &[],
    }
}

enum LongOptionResolution<'a> {
    Found(GitLongOption<'a>),
    Ambiguous,
    NotFound,
}

/// Git treats some long options as aliases of one another; `git clone`
/// accepts `ref-format` as an alias for `ref-storage-format`. Prefix
/// abbreviations that match multiple spellings of the same option resolve to
/// the canonical option instead of being ambiguous.
fn git_canonical_long_option(name: &str) -> &str {
    match name {
        "ref-format" => "ref-storage-format",
        _ => name,
    }
}

fn resolve_long_in_table<'a>(
    flag: &str,
    inline_value: Option<&'a str>,
    table: &[(&'static str, GitOptionArity)],
) -> LongOptionResolution<'a> {
    if flag.is_empty() {
        return LongOptionResolution::NotFound;
    }
    if let Some(&(option, arity)) = table.iter().find(|(name, _)| *name == flag) {
        return LongOptionResolution::Found(GitLongOption {
            option,
            inline_value,
            takes_value: arity == RequiredValue,
        });
    }
    let mut matched: Option<(&'static str, GitOptionArity)> = None;
    let mut alias_match = false;
    for &(name, arity) in table {
        if !name.starts_with(flag) {
            continue;
        }
        if let Some((previous, _)) = matched {
            if git_canonical_long_option(previous) != git_canonical_long_option(name) {
                return LongOptionResolution::Ambiguous;
            }
            alias_match = true;
        } else {
            matched = Some((name, arity));
        }
    }
    match matched {
        Some((option, arity)) => LongOptionResolution::Found(GitLongOption {
            option: if alias_match {
                git_canonical_long_option(option)
            } else {
                option
            },
            inline_value,
            takes_value: arity == RequiredValue,
        }),
        None => LongOptionResolution::NotFound,
    }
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
        match resolve_long_in_table(flag, inline_value, git_subcommand_long_options(subcommand)) {
            LongOptionResolution::Found(option) => return Some(option),
            LongOptionResolution::Ambiguous => return None,
            LongOptionResolution::NotFound => {}
        }
    }
    match resolve_long_in_table(flag, inline_value, GIT_GLOBAL_LONG_OPTIONS) {
        LongOptionResolution::Found(option) => Some(option),
        LongOptionResolution::Ambiguous | LongOptionResolution::NotFound => None,
    }
}

pub(crate) fn git_short_option_takes_value(subcommand: Option<&str>, ch: char) -> bool {
    match ch {
        'C' | 'c' => true,
        'b' => matches!(subcommand, Some("clone" | "submodule")),
        'u' => subcommand == Some("clone"),
        'o' => matches!(
            subcommand,
            Some("clone" | "fetch" | "ls-remote" | "pull" | "push")
        ),
        'j' => matches!(subcommand, Some("clone" | "fetch" | "pull")),
        's' | 'X' => subcommand == Some("pull"),
        _ => false,
    }
}

/// Git pull's `-r` and `-S` accept an attached optional value, such as
/// `-rmerges`, `-Skeyid`, or `--rebase=merges`. The remainder of the cluster
/// is that value rather than further short flags, and a bare option consumes
/// no following argument.
pub(crate) fn git_short_option_takes_optional_value(subcommand: Option<&str>, ch: char) -> bool {
    matches!(subcommand, Some("pull")) && matches!(ch, 'r' | 'S')
}

pub(crate) fn git_global_option_arity(arg: &str) -> Option<bool> {
    if arg.len() <= 1 || !arg.starts_with('-') || arg == "-" {
        return None;
    }
    if let Some(rest) = arg.strip_prefix("--") {
        if rest.is_empty() {
            return None;
        }
        return Some(git_resolve_long_option(None, arg).is_some_and(|option| {
            option.inline_value.is_none() && (option.takes_value || option.option == "exec-path")
        }));
    }
    let mut chars = arg[1..].chars().peekable();
    while let Some(ch) = chars.next() {
        if git_short_option_takes_value(None, ch) {
            return Some(chars.peek().is_none());
        }
    }
    Some(false)
}

fn git_has_positional_repository(subcommand: &str, positionals: &[(usize, String)]) -> bool {
    let values: Vec<&str> = positionals
        .iter()
        .map(|(_, value)| value.as_str())
        .collect();
    match subcommand {
        "clone" | "fetch" | "pull" | "push" | "ls-remote" => !positionals.is_empty(),
        "submodule" if values.first().copied() == Some("add") => positionals.get(1).is_some(),
        "remote" if matches!(values.first().copied(), Some("add" | "set-url")) => {
            positionals.get(2).is_some()
        }
        _ => false,
    }
}

pub(crate) fn git_remote_operands(raw_args: &[String]) -> Vec<String> {
    let subcommand = git_subcommand(raw_args);
    let mut operands: Vec<(usize, String)> = Vec::new();
    let mut positionals: Vec<(usize, String)> = Vec::new();
    let mut repo_fallbacks: Vec<(usize, String)> = Vec::new();
    let mut i = 0;
    let mut seen_subcommand = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            for (offset, value) in raw_args[i + 1..].iter().enumerate() {
                let index = i + 1 + offset;
                operands.push((index, value.clone()));
                positionals.push((index, value.clone()));
            }
            break;
        }
        if !seen_subcommand {
            if let Some(consumes_next) = git_global_option_arity(arg) {
                i += if consumes_next { 2 } else { 1 };
                continue;
            }
            seen_subcommand = true;
            operands.push((i, arg.clone()));
            i += 1;
            continue;
        }
        if let Some(option) = git_resolve_long_option(subcommand.as_deref(), arg) {
            if option.option == "bundle-uri" || option.option == "repo" {
                let (value, consumed) = match option.inline_value {
                    Some(value) => (Some(value.to_string()), 1),
                    None => (raw_args.get(i + 1).cloned(), 2),
                };
                if let Some(value) = value {
                    if !value.is_empty() {
                        if option.option == "repo" {
                            repo_fallbacks.push((i, value));
                        } else {
                            operands.push((i, value));
                        }
                    }
                }
                i += consumed;
                continue;
            }
            let consumes_next = option.inline_value.is_none()
                && (option.takes_value || option.option == "exec-path");
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let mut consumes_next = false;
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                if git_short_option_takes_value(subcommand.as_deref(), ch) {
                    consumes_next = chars.peek().is_none();
                    break;
                }
                if git_short_option_takes_optional_value(subcommand.as_deref(), ch) {
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        operands.push((i, arg.clone()));
        positionals.push((i, arg.clone()));
        i += 1;
    }
    if !git_has_positional_repository(subcommand.as_deref().unwrap_or_default(), &positionals) {
        operands.extend(repo_fallbacks);
    }
    operands.sort_by_key(|(index, _)| *index);
    operands.into_iter().map(|(_, value)| value).collect()
}

fn looks_explicit_remote(arg: &str) -> bool {
    has_url_scheme(arg)
        || arg.starts_with("git@")
        || arg.split_once(':').is_some_and(|(host, _)| {
            !host.starts_with('@') && !host.contains('/') && host.contains('@')
        })
}

/// Extract git operands that identify a remote repository source. Local
/// destinations, refspecs, and command-specific paths must not be interpreted
/// as userless SCP remotes.
fn git_source_operands(raw_args: &[String]) -> Vec<String> {
    let subcommand = git_subcommand(raw_args).unwrap_or_default();
    let mut sources: Vec<(usize, String)> = Vec::new();
    let mut positionals: Vec<(usize, String)> = Vec::new();
    let mut repo_fallbacks: Vec<(usize, String)> = Vec::new();
    let mut i = 0;
    let mut seen_subcommand = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            for (offset, value) in raw_args[i + 1..].iter().enumerate() {
                positionals.push((i + 1 + offset, value.clone()));
            }
            break;
        }
        if !seen_subcommand {
            if let Some(consumes_next) = git_global_option_arity(arg) {
                i += if consumes_next { 2 } else { 1 };
                continue;
            }
            seen_subcommand = true;
            i += 1;
            continue;
        }
        if subcommand == "remote" && arg.starts_with("--") {
            if let Some(long) = arg.strip_prefix("--") {
                let (flag, inline_value) = match long.split_once('=') {
                    Some((flag, value)) => (flag, Some(value)),
                    None => (long, None),
                };
                let mut matched = None;
                let mut ambiguous = false;
                for option in ["fetch", "track", "master"] {
                    if option.starts_with(flag) && !flag.is_empty() {
                        if matched.is_some() {
                            ambiguous = true;
                            break;
                        }
                        matched = Some(option);
                    }
                }
                if !ambiguous {
                    if let Some(option) = matched {
                        match option {
                            "fetch" => {
                                i += 1;
                                continue;
                            }
                            "track" | "master" => {
                                i += if inline_value.is_some() { 1 } else { 2 };
                                continue;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        if let Some(option) = git_resolve_long_option(Some(&subcommand), arg) {
            if option.option == "bundle-uri" || option.option == "repo" {
                let (value, consumed) = match option.inline_value {
                    Some(value) => (Some(value.to_string()), 1),
                    None => (raw_args.get(i + 1).cloned(), 2),
                };
                if let Some(value) = value {
                    if !value.is_empty() {
                        if option.option == "repo" {
                            repo_fallbacks.push((i, value));
                        } else {
                            sources.push((i, value));
                        }
                    }
                }
                i += consumed;
                continue;
            }
            let consumes_next = option.inline_value.is_none()
                && (option.takes_value || option.option == "exec-path");
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let mut consumes_next = false;
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                if subcommand == "remote" && matches!(ch, 't' | 'm') {
                    consumes_next = chars.peek().is_none();
                    break;
                }
                if git_short_option_takes_value(Some(&subcommand), ch) {
                    consumes_next = chars.peek().is_none();
                    break;
                }
                if git_short_option_takes_optional_value(Some(&subcommand), ch) {
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        positionals.push((i, arg.clone()));
        i += 1;
    }

    let positional_values: Vec<&str> = positionals
        .iter()
        .map(|(_, value)| value.as_str())
        .collect();
    match subcommand.as_str() {
        "clone" | "fetch" | "pull" | "push" | "ls-remote" => {
            if let Some(source) = positionals.first() {
                sources.push(source.clone());
            }
        }
        "submodule" if positional_values.first().copied() == Some("add") => {
            if let Some(source) = positionals.get(1) {
                sources.push(source.clone());
            }
        }
        "remote" if matches!(positional_values.first().copied(), Some("add" | "set-url")) => {
            if let Some(source) = positionals.get(2) {
                sources.push(source.clone());
            }
        }
        "status" | "log" | "diff" | "show" | "blame" | "grep" | "rev-parse" | "ls-files"
        | "describe" | "rm" => {}
        _ => {
            for (index, value) in &positionals {
                if looks_explicit_remote(value) {
                    sources.push((*index, value.clone()));
                }
            }
        }
    }
    if !git_has_positional_repository(&subcommand, &positionals) {
        sources.extend(repo_fallbacks);
    }
    sources.sort_by_key(|(index, _)| *index);
    sources.into_iter().map(|(_, value)| value).collect()
}

pub(crate) fn download_url_candidates(name: &str, raw_args: &[String]) -> Vec<String> {
    let value_flags = value_flags_for(name);
    let mut candidates = Vec::new();
    let mut skip_http_method = is_http_tool(name);
    let mut i = 0;
    while i < raw_args.len() {
        let raw_arg = &raw_args[i];
        let canonical;
        let arg = if name == "curl" {
            canonical = canonical_curl_option(raw_arg);
            canonical.as_ref()
        } else {
            raw_arg.as_str()
        };
        if arg == "--" {
            let mut values = raw_args[i + 1..].iter();
            if let Some(first) = values.next() {
                if skip_http_method && is_http_method_token(first) {
                    // Optional HTTP method token is not a download URL.
                } else if is_download_operand(first) {
                    candidates.push(first.clone());
                }
            }
            for value in values {
                if is_download_operand(value) {
                    candidates.push(value.clone());
                }
            }
            break;
        }
        if name == "curl" {
            if let Some(value) = arg.strip_prefix("--url=") {
                if is_download_operand(value) {
                    candidates.push(value.to_string());
                }
                i += 1;
                continue;
            }
            if arg == "--url" {
                if let Some(value) = raw_args.get(i + 1) {
                    if is_download_operand(value) {
                        candidates.push(value.clone());
                    }
                }
                i += 2;
                continue;
            }
        }
        if arg.starts_with("--") {
            if long_option_takes_value(name, value_flags, raw_arg) {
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
        if skip_http_method {
            skip_http_method = false;
            if is_http_method_token(arg) {
                i += 1;
                continue;
            }
        }
        if is_download_operand(arg) {
            candidates.push(arg.to_string());
        }
        i += 1;
    }
    candidates
}

pub(crate) struct NetworkAnalysis {
    pub(crate) targets: Vec<String>,
    pub(crate) domains: Vec<String>,
    pub(crate) ip_addresses: Vec<String>,
    pub(crate) raw_operands: Vec<String>,
    pub(crate) ports: Vec<u16>,
    pub(crate) bind_ports: Vec<u16>,
    pub(crate) operations: Vec<NetworkOperation>,
    pub(crate) listen: bool,
}

fn push_unique<T: Eq + Hash + Clone>(values: &mut Vec<T>, seen: &mut HashSet<T>, value: T) {
    if !seen.contains(&value) {
        seen.insert(value.clone());
        values.push(value);
    }
}

/// Normalize curl's accepted one-, two-, or three-slash URL separators to the
/// canonical `scheme://` form used by target parsing. Returns `None` when the
/// operand is unchanged or is not a curl-style URL.
fn is_dynamic_target_text(value: &str) -> bool {
    value.contains('$')
        || value.contains('`')
        || value.contains("{{")
        || value.contains("}}")
        || value.contains("<(")
        || value.contains(">(")
}

/// Preserve independently static host/port evidence from a dynamic jump entry
/// (for example `$USER@jump.example:2201`) without inventing a host for a fully
/// dynamic value such as `$JUMP`. The raw jump remains a target so unresolved
/// evidence and `Effect::Unknown` stay policy-visible.
fn add_dynamic_ssh_jump_components(collector: &mut TargetCollector, jump: &str) {
    let authority = if let Some((_, rest)) = split_url_scheme(jump) {
        let split = split_authority_without_expansions(rest);
        if split.authority.is_empty() {
            return;
        }
        split.host
    } else if has_userinfo_prefix(jump) {
        let Some(authority) = userinfo_authority(jump) else {
            return;
        };
        authority
    } else {
        let end = authority_end_without_expansions(jump);
        let authority = &jump[..end];
        if authority.is_empty() {
            return;
        }
        authority
    };
    let (host, port_state) = schemeless_authority_host_port_state(authority)
        .unwrap_or_else(|| (authority.to_string(), AuthorityPortState::Absent));
    let host_static = classify_host(&host).is_some();
    if host_static {
        collector.add_host(&host);
    }
    match port_state {
        AuthorityPortState::Static(port) if port > 0 => collector.add_port(port),
        AuthorityPortState::Unresolved | AuthorityPortState::Static(_) => {}
        AuthorityPortState::Absent if host_static => collector.add_port(22),
        AuthorityPortState::Absent | AuthorityPortState::Invalid => {}
    }
}

// Collect one DNS query operand with identical classification/raw evidence.
// Positional record-type and getent-database shorthand filtering applies only
// to positional operands: explicit query options (`dig -q ns`, `--query=hosts`)
// always name the queried host even when the name collides with a type/database
// keyword.
fn collect_dns_operand(collector: &mut TargetCollector, arg: &str, positional: bool) {
    if positional && (arg.starts_with('+') || is_dns_record_type(arg) || is_getent_database(arg)) {
        return;
    }
    if let Some(server) = arg.strip_prefix('@') {
        if classify_host(server).is_some() {
            collector.add_target(server);
            collector.add_host(server);
        } else if is_dns_owner_name(server) {
            // Valid underscore owner names (for example `_server.example`)
            // may name the resolver without becoming a hostname domain.
        } else if is_dynamic_target_text(server) {
            collector.add_target(server);
            collector.add_raw_operand(server);
        } else if !server.is_empty() {
            collector.add_target(server);
            collector.add_unresolved_host();
            collector.add_raw_operand(server);
        }
        return;
    }
    if let Some((kind, value)) = classify_dns_query(arg) {
        collector.add_target(arg);
        collector.add_normalized_host(kind, value);
    } else if is_dynamic_target_text(arg) {
        collector.add_target(arg);
        collector.add_raw_operand(arg);
    } else if !arg.is_empty() && !has_invalid_owner_label_syntax(arg) {
        collector.add_target(arg);
        collector.add_unresolved_host();
        collector.add_raw_operand(arg);
    }
}

fn has_invalid_owner_label_syntax(arg: &str) -> bool {
    arg.contains('_')
        || arg
            .split('.')
            .any(|label| label.starts_with('-') || label.ends_with('-'))
}

fn looks_like_rejected_hostname(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut has_alnum = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            has_alnum = true;
        } else if !matches!(ch, '.' | '-' | '_') {
            return false;
        }
    }
    has_alnum
}

pub(crate) fn normalize_curl_url(raw: &str) -> Option<String> {
    if curl_schemeless_empty_port_host(raw).is_some() {
        return None;
    }
    let colon = raw.find(':')?;
    let scheme = &raw[..colon];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic()
        || !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
    {
        return None;
    }
    if scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    let after = &raw[colon + 1..];
    let slashes = after.bytes().take_while(|&byte| byte == b'/').count();
    if slashes == 0 || slashes > 3 || slashes == 2 {
        return None;
    }
    let rest = &after[slashes..];
    if rest.is_empty() {
        return None;
    }
    let mut normalized = String::with_capacity(raw.len() + 1);
    normalized.push_str(scheme);
    normalized.push_str("://");
    normalized.push_str(rest);
    Some(normalized)
}

struct TransferPortTracker {
    option: TransferTransportPortState,
    rsh_option: TransferTransportPortState,
    option_used: bool,
    remote_seen: bool,
    unresolved: bool,
}

impl TransferPortTracker {
    fn new(option: TransferTransportPortState, rsh_option: TransferTransportPortState) -> Self {
        Self {
            option,
            rsh_option,
            option_used: false,
            remote_seen: false,
            unresolved: false,
        }
    }

    fn resolve_endpoint(
        &mut self,
        collector: &mut TargetCollector,
        uri_port: Option<TransferTransportPortState>,
        default_port: Option<u16>,
        allow_rsh_port: bool,
    ) {
        self.remote_seen = true;
        match uri_port {
            Some(TransferTransportPortState::Port(port)) => collector.add_port(port),
            Some(TransferTransportPortState::Unresolved) => self.unresolved = true,
            Some(TransferTransportPortState::Unset) | None => {
                self.option_used = true;
                match self.option {
                    TransferTransportPortState::Port(port) => collector.add_port(port),
                    TransferTransportPortState::Unresolved => self.unresolved = true,
                    TransferTransportPortState::Unset => {
                        let fallback = if allow_rsh_port {
                            self.rsh_option
                        } else {
                            TransferTransportPortState::Unset
                        };
                        match fallback {
                            TransferTransportPortState::Port(port) => collector.add_port(port),
                            TransferTransportPortState::Unresolved => self.unresolved = true,
                            TransferTransportPortState::Unset => {
                                if let Some(port) = default_port {
                                    collector.add_port(port);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn finish(&mut self, collector: &mut TargetCollector) {
        if !self.remote_seen {
            self.option_used = true;
        }
        if self.option_used {
            match self.option {
                TransferTransportPortState::Port(port) => collector.add_port(port),
                TransferTransportPortState::Unresolved => self.unresolved = true,
                TransferTransportPortState::Unset => {}
            }
        }
    }
}

/// Marker recorded when a scheme-less curl destination's effective protocol
/// default is unresolved. The unresolved target path emits `Effect::Unknown`
/// while preserving known host evidence and suppressing a fabricated port.
const CURL_UNRESOLVED_PROTO_DEFAULT_MARKER: &str = "unknown.invalid/unresolved-curl-proto-default";

fn apply_unresolved_proto_default(
    collector: &mut TargetCollector,
    proto_default: CurlProtoDefaultState,
) -> bool {
    if proto_default.is_unresolved() {
        collector.mark_unresolved_default_port();
        collector.add_target(CURL_UNRESOLVED_PROTO_DEFAULT_MARKER);
        true
    } else {
        false
    }
}

fn transfer_uri_port_field(raw: &str) -> Option<&str> {
    url_port_field(raw)
}

fn transfer_uri_dynamic_host(raw: &str) -> Option<String> {
    let (_, rest) = split_url_scheme(raw)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let host_part = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    if let Some(rest) = host_part.strip_prefix('[') {
        let (host, _) = rest.split_once(']')?;
        return Some(host.to_string());
    }
    let (host, _) = host_part.split_once(':')?;
    (!host.is_empty()).then(|| host.to_string())
}

/// Parse a transfer URI into its host and explicit port evidence. A portless
/// URI returns `Unset` so the transport option or scheme default can apply;
/// an explicit URI port overrides the transport option.
fn transfer_uri_endpoint(raw: &str) -> Option<(String, TransferTransportPortState)> {
    let (host, explicit_port) = parse_url_host_port(raw)?;
    let state = if let Some(port) = explicit_port {
        TransferTransportPortState::Port(port)
    } else {
        match transfer_uri_port_field(raw) {
            Some(field) if !field.is_empty() => {
                if let Ok(port) = field.parse::<u16>() {
                    TransferTransportPortState::Port(port)
                } else if is_dynamic_target_text(field) {
                    TransferTransportPortState::Unresolved
                } else {
                    TransferTransportPortState::Unset
                }
            }
            _ => TransferTransportPortState::Unset,
        }
    };
    let host = if matches!(state, TransferTransportPortState::Unresolved) {
        transfer_uri_dynamic_host(raw).unwrap_or(host)
    } else {
        host
    };
    Some((host, state))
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
    let mut operations_seen = HashSet::new();
    for op in base_operations {
        push_unique(&mut operations, &mut operations_seen, *op);
    }

    let docker_publication = if name == "docker" {
        Some(docker_run_publication(raw_args))
    } else {
        None
    };
    let docker_publication_unresolved = docker_publication
        .as_ref()
        .is_some_and(|publication| publication.truncated || publication.unresolved);
    let computed_listen = match &docker_publication {
        Some(publication) => publication.listen,
        None => detect_listen(name, flags, positional, raw_args),
    };
    let listen = operations_seen.contains(&NetworkOperation::Listen) || computed_listen;
    if listen {
        push_unique(
            &mut operations,
            &mut operations_seen,
            NetworkOperation::Listen,
        );
    }

    let git_operands = (name == "git").then(|| git_source_operands(raw_args));
    let ssh_args = (name == "ssh").then(|| ssh_pre_command_args(raw_args));
    let effective_raw_args: &[String] = match (&git_operands, ssh_args) {
        (Some(operands), _) => operands,
        (None, Some(args)) => args,
        (None, None) => raw_args,
    };
    let mut candidate_entries: Vec<(String, CurlProtoDefaultState)> = Vec::new();
    match &git_operands {
        Some(operands) => {
            candidate_entries.extend(
                operands
                    .iter()
                    .map(|operand| (operand.clone(), CurlProtoDefaultState::Absent)),
            );
        }
        None if name == "curl" => {
            candidate_entries.extend(curl_positional_destination_entries(effective_raw_args));
        }
        None => {
            candidate_entries.extend(
                candidate_target_args(name, effective_raw_args)
                    .into_iter()
                    .map(|arg| (arg.to_string(), CurlProtoDefaultState::Absent)),
            );
        }
    }
    let (mut ports, transfer_option_port, dns_port_unresolved, listener_port_unresolved) =
        extract_ports(flags, positional, effective_raw_args, name, listen);
    let mut bind_ports = Vec::new();
    let mut bind_ports_seen: HashSet<u16> = HashSet::new();
    let mut ssh_hosts = Vec::new();
    let mut ssh_config_hosts = Vec::new();
    let ssh_jumps = jump_destinations_for(name, effective_raw_args);
    let mut ssh_port_unresolved = false;
    let mut ssh_forward_unresolved = false;
    let transfer_tool = matches!(name, "scp" | "sftp" | "rsync");
    let transfer_rsh_port = if name == "rsync" {
        rsync_ssh_transport_port_state(effective_raw_args)
    } else {
        TransferTransportPortState::Unset
    };
    let mut transfer_tracker = TransferPortTracker::new(transfer_option_port, transfer_rsh_port);

    if name == "socat" {
        bind_ports = socat_listen_ports(positional);
        bind_ports_seen = bind_ports.iter().copied().collect();
        ports.retain(|port| !bind_ports_seen.contains(port));
    } else if matches!(name, "nc" | "ncat" | "netcat") && listen {
        bind_ports = std::mem::take(&mut ports);
        bind_ports_seen = bind_ports.iter().copied().collect();
    } else if name == "ssh" {
        let transport = ssh_transport_port_state(effective_raw_args);
        let forward = scan_ssh_forward_ports(effective_raw_args);
        if listen {
            for port in forward.bind {
                push_unique(&mut bind_ports, &mut bind_ports_seen, port);
            }
            ports.retain(|port| !bind_ports_seen.contains(port));
        }
        let mut ports_seen: HashSet<u16> = ports.iter().copied().collect();
        for port in forward.remote {
            push_unique(&mut ports, &mut ports_seen, port);
        }
        ssh_hosts = forward.hosts;
        ssh_forward_unresolved = forward.unresolved;
        match transport {
            SshTransportPortState::Port(port) => {
                push_unique(&mut ports, &mut ports_seen, port);
            }
            SshTransportPortState::Unset => push_unique(&mut ports, &mut ports_seen, 22),
            SshTransportPortState::Unresolved => ssh_port_unresolved = true,
        }
    } else if name == "docker" {
        if let Some(publication) = docker_publication {
            bind_ports = publication.bind;
            bind_ports_seen = bind_ports.iter().copied().collect();
            ports = publication.remote;
        }
    } else if listen && !ports.is_empty() {
        bind_ports = std::mem::take(&mut ports);
        bind_ports_seen = bind_ports.iter().copied().collect();
    }

    if matches!(name, "ssh" | "scp" | "sftp") {
        ssh_config_hosts = ssh_config_hostnames_for(name, effective_raw_args);
    } else if name == "rsync" {
        ssh_config_hosts = rsync_ssh_config_hostnames(effective_raw_args);
    }

    let mut collector = TargetCollector::new();
    collector.extend_ports(ports);
    if dns_port_unresolved {
        collector.mark_unresolved_default_port();
    }

    let is_dns = operations_seen.contains(&NetworkOperation::Resolve);
    let explicit_rsync_daemon_port =
        name == "rsync" && has_explicit_rsync_daemon_port(effective_raw_args);

    if name == "curl" {
        let (resolve_specs, connect_to_specs) = curl_connection_overrides(raw_args);
        for spec in resolve_specs {
            if let Some((host, port, addresses)) = parse_curl_resolve(&spec) {
                if let Some(host) = host {
                    collector.add_target(&host);
                    collector.add_host(&host);
                }
                collector.add_port(port);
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
                    collector.add_port(port);
                }
            }
        }
        for endpoint in curl_explicit_endpoints(raw_args) {
            let normalized = normalize_curl_url(&endpoint.value);
            let parsed = normalized.as_deref().unwrap_or(&endpoint.value);
            if is_dynamic_target_text(&endpoint.value) {
                collector.add_target(&endpoint.value);
            }
            if endpoint_malformed_port(parsed) {
                // A malformed nonempty port field is not a rejected hostname
                // and historically produced no endpoint evidence. Check the
                // actual port field rather than inferring a malformed port
                // from colons in a rejected IPv6 host.
                continue;
            }
            let (host, port_state) = if let Some(host) = curl_schemeless_empty_port_host(parsed) {
                (Some(host), AuthorityPortState::Absent)
            } else if has_url_scheme(parsed) {
                if url_port_field_is_dynamic(parsed) {
                    (
                        url_authority_host_port_field(parsed).map(|(host, _)| host.to_string()),
                        AuthorityPortState::Unresolved,
                    )
                } else {
                    parse_url_host_port(parsed).map_or(
                        (None, AuthorityPortState::Absent),
                        |(host, port)| {
                            (
                                Some(host),
                                port.map_or(AuthorityPortState::Absent, AuthorityPortState::Static),
                            )
                        },
                    )
                }
            } else {
                schemeless_authority_host_port_state(parsed)
                    .map_or((None, AuthorityPortState::Absent), |(host, state)| {
                        (Some(host), state)
                    })
            };
            let host = if matches!(port_state, AuthorityPortState::Invalid) {
                None
            } else {
                host
            };
            if let Some(host) = host.as_deref() {
                collector.add_endpoint_evidence(&endpoint.value, Some(host), None);
                if matches!(port_state, AuthorityPortState::Absent) && classify_host(host).is_some()
                {
                    if let Some(port) = endpoint.default_port {
                        collector.add_port(port);
                    }
                }
            } else {
                collector.add_endpoint_evidence(&endpoint.value, None, None);
            }
            match port_state {
                AuthorityPortState::Static(port) => collector.add_port(port),
                AuthorityPortState::Unresolved => collector.mark_unresolved_default_port(),
                AuthorityPortState::Absent | AuthorityPortState::Invalid => {}
            }
        }
        for (server, default_port) in curl_dns_server_endpoints(raw_args) {
            let (host, port) = parse_host_port(&server);
            collector.add_argument(&server);
            if default_port && port.is_none() && classify_host(&host).is_some() {
                collector.add_port(53);
            }
        }
    }

    if name == "aria2c" {
        for endpoint in aria2c_proxy_endpoints(raw_args) {
            collector.add_argument(&endpoint);
        }
    }

    let destination_values: Vec<(String, CurlProtoDefaultState)> = if name == "curl" {
        curl_destination_entries(effective_raw_args)
    } else {
        destination_option_values(raw_args, name)
            .into_iter()
            .map(|value| (value, CurlProtoDefaultState::Absent))
            .collect()
    };
    for (value, proto_default) in destination_values {
        if is_dns {
            collect_dns_operand(&mut collector, &value, false);
            continue;
        }
        let scheme_less_host = if name == "curl" {
            curl_schemeless_empty_port_host(&value)
        } else {
            None
        };
        let normalized = if name == "curl" && scheme_less_host.is_none() {
            normalize_curl_url(&value)
        } else {
            None
        };
        let scheme_less_authority =
            if normalized.is_none() && !has_url_scheme(&value) && scheme_less_host.is_none() {
                schemeless_authority_host_port_state(&value)
            } else {
                None
            };
        let scheme_less_port_unresolved = matches!(
            scheme_less_authority,
            Some((_, AuthorityPortState::Unresolved))
        );
        if let Some(normalized) = normalized.as_deref() {
            collector.add_url_with_parsed(&value, normalized);
        } else if let Some(host) = scheme_less_host {
            collector.add_target(&value);
            collector.add_host(&host);
        } else {
            if is_dynamic_target_text(&value) {
                collector.add_target(&value);
            }
            collector.add_argument(&value);
            if let Some((host, AuthorityPortState::Unresolved)) = &scheme_less_authority {
                collector.add_target(&value);
                collector.add_host(host);
                collector.mark_unresolved_default_port();
            }
        }
        if URL_TOOLS.contains(&name) && normalized.is_none() && !has_url_scheme(&value) {
            let unresolved_proto = apply_unresolved_proto_default(&mut collector, proto_default);
            if !scheme_less_port_unresolved && !unresolved_proto {
                let end = authority_end_without_expansions(&value);
                let authority = &value[..end];
                let (_, port) = parse_host_port(authority);
                if port.is_none() {
                    if let Some(port) = bare_url_port(name, default_port, proto_default.port()) {
                        collector.add_port(port);
                    }
                }
            }
        }
        if name == "docker" {
            if let Some(port) = docker_daemon_endpoint_port(&value) {
                collector.add_port(port);
            }
        }
    }

    for host in &ssh_hosts {
        collector.add_endpoint_evidence(host, Some(host), None);
    }

    for host in &ssh_config_hosts {
        if host_port_malformed(host) {
            collector.add_endpoint_evidence(host, None, None);
            continue;
        }
        let (host_part, port) = parse_host_port(host);
        collector.add_endpoint_evidence(host, Some(&host_part), port);
    }

    for jump in &ssh_jumps {
        if is_dynamic_target_text(jump) {
            collector.add_target(jump);
            add_dynamic_ssh_jump_components(&mut collector, jump);
            continue;
        }
        collector.add_argument(jump);
        let has_explicit_port = if has_url_scheme(jump) {
            parse_url_host_port(jump).is_some_and(|(_, port)| port.is_some())
        } else if has_userinfo_prefix(jump) {
            userinfo_authority(jump)
                .and_then(|authority| parse_user_host(authority).1)
                .is_some()
        } else {
            let end = authority_end_without_expansions(jump);
            parse_host_port(&jump[..end]).1.is_some()
        };
        if !has_explicit_port {
            collector.add_port(22);
        }
    }

    if name != "socat" {
        for (arg, proto_default) in &candidate_entries {
            let arg = arg.as_str();
            let proto_default = *proto_default;
            if listen && !bind_ports.is_empty() && !matches!(name, "ssh" | "docker") && {
                let end = authority_end_without_expansions(arg);
                let authority = &arg[..end];
                let (_, port) = parse_host_port(authority);
                port.is_some_and(|port| bind_ports_seen.contains(&port))
            } {
                continue;
            }
            if name == "git" && is_dynamic_target_text(arg) && !has_url_scheme(arg) {
                collector.add_target(arg);
                if let Some((host, _daemon)) = split_transfer_host(arg, false) {
                    if classify_host(host).is_some() {
                        collector.add_host(host);
                    } else if !is_dynamic_target_text(host) {
                        collector.add_unresolved_host();
                    }
                }
                continue;
            }
            if name == "git" {
                let slash_before_colon =
                    first_delimiter_outside_expansions(arg, b":").is_some_and(|colon| {
                        first_delimiter_outside_expansions(&arg[..colon], b"/").is_some()
                    });
                if split_scp_remote(arg).is_some() || slash_before_colon {
                    continue;
                }
            }
            if name == "rsync" {
                if let Some((host, _module)) = split_rsync_daemon_remote(arg) {
                    collector.add_target(arg);
                    collector.add_host(host);
                    transfer_tracker.resolve_endpoint(
                        &mut collector,
                        None,
                        Some(RSYNC_DAEMON_PORT),
                        false,
                    );
                    continue;
                }
                if let Some((host, daemon)) = split_transfer_host(arg, true) {
                    if daemon && classify_host(host).is_none() && is_dynamic_target_text(host) {
                        collector.add_target(arg);
                        collector.add_host(host);
                        transfer_tracker.resolve_endpoint(
                            &mut collector,
                            None,
                            Some(RSYNC_DAEMON_PORT),
                            false,
                        );
                        continue;
                    }
                }
            }
            if matches!(name, "scp" | "rsync" | "sftp") {
                if let Some((host, _path)) = split_transfer_scp_remote(arg) {
                    collector.add_target(arg);
                    collector.add_host(host);
                    transfer_tracker.resolve_endpoint(&mut collector, None, default_port, true);
                    continue;
                }
                if let Some((host, _daemon)) = split_transfer_host(arg, name == "rsync") {
                    if classify_host(host).is_none() && is_dynamic_target_text(host) {
                        collector.add_target(arg);
                        collector.add_host(host);
                        transfer_tracker.resolve_endpoint(&mut collector, None, default_port, true);
                        continue;
                    }
                }
            }
            if name == "curl" {
                if let Some(normalized) = normalize_curl_url(arg) {
                    collector.add_url_with_parsed(arg, &normalized);
                    continue;
                }
            }
            if has_url_scheme(arg) {
                if name == "ssh" {
                    let host = if endpoint_malformed_port(arg) {
                        None
                    } else if let Some((host, port_state)) = parse_url_host_port_state(arg) {
                        (!matches!(port_state, AuthorityPortState::Invalid)).then_some(host)
                    } else {
                        None
                    };
                    collector.add_endpoint_evidence(arg, host.as_deref(), None);
                } else if transfer_tool {
                    if let Some((host, port_state)) = transfer_uri_endpoint(arg) {
                        collector.add_target(arg);
                        collector.add_host(&host);
                        let rsync_daemon_uri = name == "rsync"
                            && split_url_scheme(arg)
                                .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("rsync"));
                        transfer_tracker.resolve_endpoint(
                            &mut collector,
                            Some(port_state),
                            url_scheme_port(arg).or(default_port),
                            !rsync_daemon_uri,
                        );
                    }
                } else {
                    collector.add_url(arg);
                }
                continue;
            }
            if name == "sftp" {
                if let Some(host) = sftp_destination_host(arg) {
                    let static_host = classify_host(&host).is_some();
                    let dynamic = is_dynamic_target_text(&host);
                    if static_host || dynamic {
                        collector.add_target(arg);
                        collector.add_host(&host);
                        transfer_tracker.resolve_endpoint(&mut collector, None, default_port, true);
                        continue;
                    }
                }
            }
            if TRANSFER_TOOLS.contains(&name)
                && collector.add_transfer_destination(arg, name, explicit_rsync_daemon_port)
            {
                continue;
            }
            if has_userinfo_prefix(arg) {
                collector.add_user_host(arg);
                if URL_TOOLS.contains(&name) {
                    if let Some(authority) = userinfo_authority(arg) {
                        let (_, port) = parse_user_host(authority);
                        let unresolved_proto =
                            apply_unresolved_proto_default(&mut collector, proto_default);
                        let port_unresolved = schemeless_authority_host_port_state(authority)
                            .is_some_and(|(_, state)| {
                                matches!(state, AuthorityPortState::Unresolved)
                            });
                        if port_unresolved {
                            collector.mark_unresolved_default_port();
                        }
                        if port.is_none() && !unresolved_proto && !port_unresolved {
                            if let Some(port) =
                                bare_url_port(name, default_port, proto_default.port())
                            {
                                collector.add_port(port);
                            }
                        }
                    }
                }
                continue;
            }
            if parse_ip_literal(arg).is_some() {
                collector.add_target(arg);
                collector.add_host(arg);
                if URL_TOOLS.contains(&name)
                    && !apply_unresolved_proto_default(&mut collector, proto_default)
                {
                    if let Some(port) = bare_url_port(name, default_port, proto_default.port()) {
                        collector.add_port(port);
                    }
                }
                continue;
            }
            collector.add_host_port(arg);
        }
    }

    if transfer_tool {
        transfer_tracker.finish(&mut collector);
    }
    let transfer_port_unresolved = transfer_tool && transfer_tracker.unresolved;

    if let Some(operands) = &git_operands {
        for arg in operands {
            if arg.starts_with('-') || has_url_scheme(arg) {
                continue;
            }
            if let Some((host, _path)) = split_scp_remote(arg) {
                collector.add_target(arg);
                collector.add_host(host);
                collector.add_port(22);
            }
        }
    }

    if is_dns {
        for (arg, _) in &candidate_entries {
            collect_dns_operand(&mut collector, arg, true);
        }
    } else {
        if HOST_FIRST_TOOLS.contains(&name) {
            for (arg, _) in &candidate_entries {
                let arg = arg.as_str();
                if arg.starts_with('/')
                    || arg.starts_with('.')
                    || arg.starts_with('-')
                    || has_url_scheme(arg)
                    || has_userinfo_prefix(arg)
                    || parse_ip_literal(arg).is_some()
                    || (TRANSFER_TOOLS.contains(&name)
                        && split_transfer_host(arg, name == "rsync").is_some())
                {
                    continue;
                }
                if arg.parse::<u16>().is_ok() || parse_host_port(arg).1.is_some() {
                    continue;
                }
                collector.add_bare_host(arg);
            }
        }
        if URL_TOOLS.contains(&name) {
            for (arg, proto_default) in &candidate_entries {
                let arg = arg.as_str();
                let proto_default = *proto_default;
                if arg.starts_with('-')
                    || arg.starts_with('/')
                    || arg.starts_with('.')
                    || has_url_scheme(arg)
                    || (name == "curl" && normalize_curl_url(arg).is_some())
                    || has_userinfo_prefix(arg)
                    || parse_ip_literal(arg).is_some()
                {
                    continue;
                }
                let unresolved_proto =
                    apply_unresolved_proto_default(&mut collector, proto_default);
                if name == "curl" {
                    if let Some(host) = curl_schemeless_empty_port_host(arg) {
                        collector.add_target(arg);
                        collector.add_host(&host);
                        if !unresolved_proto {
                            if let Some(port) =
                                bare_url_port(name, default_port, proto_default.port())
                            {
                                collector.add_port(port);
                            }
                        }
                        continue;
                    }
                }
                if let Some((host, AuthorityPortState::Unresolved)) =
                    schemeless_authority_host_port_state(arg)
                {
                    collector.add_target(arg);
                    collector.add_host(&host);
                    collector.mark_unresolved_default_port();
                    continue;
                }
                let end = authority_end_without_expansions(arg);
                let authority = &arg[..end];
                if host_port_malformed(authority) {
                    if arg.starts_with('[') {
                        collector.add_target(arg);
                    }
                    collector.add_unresolved_host();
                    continue;
                }
                let (host, port) = parse_host_port(authority);
                if let Some(port) = port {
                    collector.add_port(port);
                }
                if let Some((_, value)) = classify_host(&host) {
                    collector.add_target(arg);
                    collector.add_host(&value);
                    if port.is_none() && !unresolved_proto {
                        if let Some(port) = bare_url_port(name, default_port, proto_default.port())
                        {
                            collector.add_port(port);
                        }
                    }
                } else if is_dynamic_target_text(arg) {
                    collector.add_target(arg);
                } else if looks_like_rejected_hostname(&host)
                    || host.contains('%')
                    || host.matches(':').count() > 1
                    || arg.starts_with('[')
                {
                    collector.add_target(arg);
                    collector.add_unresolved_host();
                } else {
                    collector.add_bare_host(arg);
                }
            }
        }
        if TRANSFER_TOOLS.contains(&name) {
            for (arg, _) in &candidate_entries {
                let arg = arg.as_str();
                if has_url_scheme(arg)
                    || has_userinfo_prefix(arg)
                    || parse_ip_literal(arg).is_some()
                    || (matches!(name, "scp" | "rsync" | "sftp")
                        && split_transfer_scp_remote(arg).is_some())
                {
                    continue;
                }
                if let Some((host, port)) = arg.split_once(':') {
                    if let Some((_, value)) = classify_host(host) {
                        collector.add_target(arg);
                        collector.add_host(&value);
                        if let Ok(port) = port.parse::<u16>() {
                            collector.add_port(port);
                        }
                    }
                }
            }
        }
    }

    // Socat endpoint context: `TCP:host:port` destinations and `TCP-LISTEN:port` binds.
    if name == "socat" {
        for (arg, _) in &candidate_entries {
            let arg = arg.as_str();
            for part in arg.split(',') {
                let lower = part.to_ascii_lowercase();
                for prefix in ["tcp:", "udp:", "tcp4:", "tcp6:", "udp4:", "udp6:"] {
                    if let Some(rest) = lower.strip_prefix(prefix) {
                        let (host, port) = parse_host_port(rest);
                        if let Some(port) = port {
                            collector.add_port(port);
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

    if bind_ports.is_empty()
        && collector.ports.is_empty()
        && !ssh_port_unresolved
        && !transfer_port_unresolved
        && !listener_port_unresolved
        && !collector.unresolved_default_port
    {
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
                push_unique(&mut bind_ports, &mut bind_ports_seen, port);
            } else {
                collector.add_port(port);
            }
        }
    }

    if !matches!(name, "docker" | "ssh" | "socat") && listen && !bind_ports.is_empty() {
        collector
            .ports
            .retain(|port| !bind_ports_seen.contains(port));
    }

    if ssh_port_unresolved {
        // An explicit SSH transport port could not be resolved statically.
        // Retain a policy-visible unresolved marker instead of fabricating the
        // default port.
        collector.add_target(SSH_UNRESOLVED_PORT_MARKER);
    }

    if transfer_port_unresolved {
        // An explicit rsync, scp, or sftp transport port option had a dynamic
        // value. Retain a policy-visible unresolved marker instead of
        // fabricating a default transport port.
        collector.add_target(TRANSFER_UNRESOLVED_PORT_MARKER);
    }

    if dns_port_unresolved {
        // An explicit DNS query port option had a dynamic value. Retain a
        // policy-visible unresolved marker instead of fabricating default 53.
        collector.add_target(DNS_UNRESOLVED_PORT_MARKER);
    }

    if listener_port_unresolved {
        // An explicit listener bind port option or operand had a dynamic
        // value. Retain a policy-visible unresolved marker instead of
        // fabricating a default bind port.
        collector.add_target(LISTENER_UNRESOLVED_PORT_MARKER);
    }

    if ssh_forward_unresolved {
        // A forwarding bind or destination port was dynamic. Retain the
        // policy-visible unresolved marker alongside statically known bind
        // ports, destinations, and listener evidence.
        collector.add_target(SSH_UNRESOLVED_FORWARD_MARKER);
    }

    if docker_publication_unresolved {
        // Range compaction or dynamic publication fields left some ports
        // unresolved. Retain an unresolved target so effects analysis emits a
        // policy-visible `Effect::Unknown` while the retained endpoints,
        // explicit ports, and listener evidence stay intact.
        collector.add_target(DOCKER_TRUNCATED_PORT_RANGE_MARKER);
    }

    let ports = collector.ports;
    let decode = |values: Vec<String>| -> Vec<String> {
        values
            .into_iter()
            .map(|value| decode_internal_markers(&value))
            .collect()
    };
    NetworkAnalysis {
        targets: decode(collector.targets),
        domains: decode(collector.domains),
        ip_addresses: decode(collector.ip_addresses),
        raw_operands: decode(collector.raw_operands),
        ports,
        bind_ports,
        operations,
        listen,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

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
    fn git_clone_storage_format_options_consume_required_values() {
        for option in ["ref-storage-format", "object-storage-format"] {
            let separate = format!("--{option}");
            let attached = format!("--{option}=files");
            let resolved = git_resolve_long_option(Some("clone"), &separate).unwrap();
            assert_eq!(resolved.option, option);
            assert!(resolved.takes_value);
            let attached = git_resolve_long_option(Some("clone"), &attached).unwrap();
            assert_eq!(attached.option, option);
            assert!(attached.takes_value);
            assert_eq!(attached.inline_value, Some("files"));
        }

        let remote = "https://blocked.example:8443/project.git";
        for option in ["ref-storage-format", "object-storage-format"] {
            let separate = format!("--{option}");
            let attached = format!("--{option}=files");
            for raw in [
                vec!["clone", separate.as_str(), "files", remote],
                vec!["clone", attached.as_str(), remote],
            ] {
                assert_eq!(
                    git_remote_operands(&args(&raw)),
                    vec!["clone", remote],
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
                assert_eq!(
                    analysis.domains,
                    vec!["blocked.example".to_string()],
                    "{raw:?}: {:?}",
                    analysis.domains
                );
                assert_eq!(analysis.ports, vec![8443], "{raw:?}");
                assert_eq!(analysis.targets, vec![remote.to_string()], "{raw:?}");
                assert!(
                    !analysis
                        .targets
                        .iter()
                        .chain(analysis.domains.iter())
                        .any(|value| value == "files"),
                    "{raw:?}: {:?} / {:?}",
                    analysis.targets,
                    analysis.domains
                );
            }
        }

        for (script, expected_path) in [
            (
                "git clone --ref-storage-format files https://blocked.example:8443/project.git",
                "project",
            ),
            (
                "git clone --object-storage-format=files https://blocked.example:8443/project.git project.git",
                "project.git",
            ),
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["blocked.example".to_string()],
                "{script}"
            );
            assert_eq!(
                command.network_targets(),
                vec![remote.to_string()],
                "{script}"
            );
            assert!(command.affected_ports().contains(&8443), "{script}");
            let paths = command.affected_paths();
            assert!(
                !paths.iter().any(|path| path == "files"),
                "{script}: {paths:?}"
            );
            assert!(
                paths.contains(&expected_path.to_string()),
                "{script}: {paths:?}"
            );
        }

        let bare =
            "git clone --bare --ref-storage-format files https://blocked.example:8443/project.git";
        let syntax = abalone_syntax::parse_script(bare, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(
            command
                .affected_paths()
                .contains(&"project.git".to_string()),
            "{bare}: {:?}",
            command.affected_paths()
        );
        for negated in [
            "git clone --no-bare --ref-storage-format files https://blocked.example:8443/project.git",
            "git clone --recursive --no-recurse-submodules --object-storage-format files https://blocked.example:8443/project.git",
        ] {
            let syntax =
                abalone_syntax::parse_script(negated, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            let paths = command.affected_paths();
            assert!(
                paths.contains(&"project".to_string()),
                "{negated}: {paths:?}"
            );
            assert!(
                !paths.iter().any(|path| path == "files"),
                "{negated}: {paths:?}"
            );
        }
    }

    #[test]
    fn git_clone_ref_storage_format_alias_abbreviations_consume_values() {
        let remote = "https://blocked.example:8443/project.git";
        for (flag, expected_option) in [
            ("--ref-", "ref-storage-format"),
            ("--ref-f", "ref-format"),
            ("--ref-format", "ref-format"),
            ("--ref-storage-format", "ref-storage-format"),
            ("--object-", "object-storage-format"),
        ] {
            let resolved = git_resolve_long_option(Some("clone"), flag).unwrap();
            assert_eq!(resolved.option, expected_option, "{flag}");
            assert!(resolved.takes_value, "{flag}");
            let attached = format!("{flag}=files");
            let resolved = git_resolve_long_option(Some("clone"), &attached).unwrap();
            assert_eq!(resolved.option, expected_option, "{attached}");
            assert_eq!(resolved.inline_value, Some("files"), "{attached}");
            assert!(resolved.takes_value, "{attached}");

            let separate_raw = args(&["clone", flag, "files", remote]);
            let attached_raw = args(&["clone", &attached, remote]);
            for raw in [&separate_raw, &attached_raw] {
                assert_eq!(git_remote_operands(raw), vec!["clone", remote]);
                let analysis = analyze_network(
                    "git",
                    &[],
                    &[],
                    raw,
                    &[NetworkOperation::Send, NetworkOperation::Receive],
                    None,
                );
                assert_eq!(
                    analysis.domains,
                    vec!["blocked.example".to_string()],
                    "{raw:?}"
                );
                assert_eq!(analysis.ports, vec![8443], "{raw:?}");
                assert_eq!(analysis.targets, vec![remote.to_string()], "{raw:?}");
                assert!(
                    !analysis.targets.iter().any(|value| value == "files"),
                    "{raw:?}: {:?}",
                    analysis.targets
                );
            }
        }

        assert!(git_resolve_long_option(Some("clone"), "--ref").is_none());
        assert!(git_resolve_long_option(Some("clone"), "--re").is_none());
        assert!(git_resolve_long_option(Some("clone"), "--shallow-").is_none());

        for (script, expected_path) in [
            (
                "git clone --ref- files https://blocked.example:8443/project.git",
                "project",
            ),
            (
                "git clone --ref-format files https://blocked.example:8443/project.git",
                "project",
            ),
            (
                "git clone --bare --quiet --ref- files https://blocked.example:8443/project.git",
                "project.git",
            ),
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["blocked.example".to_string()],
                "{script}"
            );
            assert_eq!(
                command.network_targets(),
                vec![remote.to_string()],
                "{script}"
            );
            assert!(command.affected_ports().contains(&8443), "{script}");
            let paths = command.affected_paths();
            assert!(
                paths.contains(&expected_path.to_string()),
                "{script}: {paths:?}"
            );
            assert!(
                !paths.iter().any(|path| path == "files"),
                "{script}: {paths:?}"
            );
        }
    }

    #[test]
    fn git_clone_naked_alias_and_negation_resolve_bare_destination() {
        for flag in ["--naked", "--no-naked", "--no-bare", "--bare"] {
            let resolved = git_resolve_long_option(Some("clone"), flag).unwrap();
            assert!(!resolved.takes_value, "{flag}");
            assert!(resolved.inline_value.is_none(), "{flag}");
        }

        let remote = "https://files.example/project.git";
        for (flags, expected_path) in [
            ("--naked", "project.git"),
            ("--naked --no-naked", "project"),
            ("--no-naked --naked", "project.git"),
            ("--bare --no-naked", "project"),
            ("--naked --no-bare", "project"),
        ] {
            let script = format!("git clone {flags} {remote}");
            let syntax =
                abalone_syntax::parse_script(&script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["files.example".to_string()],
                "{script}"
            );
            assert_eq!(
                command.network_targets(),
                vec![remote.to_string()],
                "{script}"
            );
            let paths = command.affected_paths();
            assert!(
                paths.contains(&expected_path.to_string()),
                "{script}: {paths:?}"
            );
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
    fn git_push_positional_repository_takes_precedence_over_repo_option() {
        let unused = "https://unused.example:8443/r";
        let active = "https://active.example/r";
        for raw in [
            args(&[
                "push",
                "--repo=https://unused.example:8443/r",
                active,
                "main",
            ]),
            args(&["push", "--repo", unused, active, "main"]),
        ] {
            assert_eq!(
                git_remote_operands(&raw),
                vec!["push".to_string(), active.to_string(), "main".to_string()],
                "{raw:?}"
            );
            assert_eq!(git_source_operands(&raw), vec![active.to_string()]);

            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &raw,
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert_eq!(analysis.domains, vec!["active.example".to_string()]);
            assert_eq!(analysis.ports, vec![443]);
            assert_eq!(analysis.targets, vec![active.to_string()]);
            assert!(!analysis.ports.contains(&8443));
            assert!(!analysis
                .targets
                .iter()
                .chain(analysis.domains.iter())
                .any(|value| value.contains("unused.example")));
        }

        for raw in [
            args(&["push", "--repo=https://only.example:8443/r"]),
            args(&["push", "--repo", "https://only.example:8443/r"]),
        ] {
            assert_eq!(
                git_remote_operands(&raw),
                vec![
                    "push".to_string(),
                    "https://only.example:8443/r".to_string()
                ],
                "{raw:?}"
            );
            assert_eq!(
                git_source_operands(&raw),
                vec!["https://only.example:8443/r".to_string()]
            );
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &raw,
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert_eq!(analysis.domains, vec!["only.example".to_string()]);
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis
                .targets
                .contains(&"https://only.example:8443/r".to_string()));
        }

        let bundle = "https://bundle.example:8443/base.bundle";
        let allowed = "https://allowed.example/repo.git";
        let raw = args(&["clone", "--bundle-uri", bundle, allowed]);
        assert_eq!(git_remote_operands(&raw), vec!["clone", bundle, allowed]);
        assert_eq!(git_source_operands(&raw), vec![bundle, allowed]);
        let analysis = analyze_network(
            "git",
            &[],
            &[],
            &raw,
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert!(analysis.domains.contains(&"bundle.example".to_string()));
        assert!(analysis.domains.contains(&"allowed.example".to_string()));
        assert!(analysis.ports.contains(&8443));
        assert!(analysis.ports.contains(&443));
        assert!(analysis.targets.contains(&bundle.to_string()));
        assert!(analysis.targets.contains(&allowed.to_string()));

        let script = "git push --repo=https://unused.example:8443/r https://active.example/r main";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["active.example".to_string()],
            "{script}"
        );
        assert!(command.affected_ports().contains(&443));
        assert!(!command.affected_ports().contains(&8443));
    }

    #[test]
    fn git_push_recurse_submodules_requires_and_consumes_its_value() {
        let remote = "https://blocked.example:8443/repo.git";
        for (raw, expected_operands) in [
            (
                vec!["push", "--recurse-submodules", "check", remote],
                vec!["push", remote],
            ),
            (
                vec!["push", "--recurse-submodules=check", remote],
                vec!["push", remote],
            ),
            (
                vec!["push", "--recurse-submodules", "on-demand", remote, "main"],
                vec!["push", remote, "main"],
            ),
        ] {
            assert_eq!(
                git_remote_operands(&args(&raw)),
                expected_operands,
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
            assert_eq!(
                analysis.domains,
                vec!["blocked.example".to_string()],
                "{raw:?}"
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.contains(&remote.to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert!(
                !analysis
                    .targets
                    .iter()
                    .chain(analysis.domains.iter())
                    .any(|value| value == "check" || value == "on-demand"),
                "{raw:?}: {:?} / {:?}",
                analysis.targets,
                analysis.domains
            );
        }
    }

    #[test]
    fn git_pull_attached_rebase_mode_keeps_destination_and_port() {
        let remote = "https://repo.example:8443/project.git";
        let raw = args(&["pull", "-rmerges", remote]);
        assert_eq!(git_remote_operands(&raw), vec!["pull", remote]);
        let analysis = analyze_network(
            "git",
            &[],
            &[],
            &raw,
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert_eq!(analysis.domains, vec!["repo.example".to_string()]);
        assert_eq!(analysis.ports, vec![8443]);
        assert_eq!(analysis.targets, vec![remote.to_string()]);

        let script = "git pull -rmerges https://repo.example:8443/project.git";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(
            command
                .network_domains()
                .contains(&"repo.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.affected_ports().contains(&8443),
            "{script}: {:?}",
            command.affected_ports()
        );
        assert!(
            command.network_targets().contains(&remote.to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
    }

    #[test]
    fn git_pull_attached_signing_key_keeps_destination_and_port() {
        let remote = "https://repo.example:8443/project.git";
        for attached in ["-Skeys", "-S1234567C"] {
            let raw = args(&["pull", attached, remote]);
            assert_eq!(git_remote_operands(&raw), vec!["pull", remote]);
            assert_eq!(git_source_operands(&raw), vec![remote]);
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &raw,
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert_eq!(analysis.domains, vec!["repo.example".to_string()]);
            assert_eq!(analysis.ports, vec![8443]);
            assert_eq!(analysis.targets, vec![remote.to_string()]);

            let script = format!("git pull {attached} {remote}");
            let syntax =
                abalone_syntax::parse_script(&script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert!(
                command
                    .network_domains()
                    .contains(&"repo.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&8443),
                "{script}: {:?}",
                command.affected_ports()
            );
            assert!(
                command.network_targets().contains(&remote.to_string()),
                "{script}: {:?}",
                command.network_targets()
            );
        }
    }

    #[test]
    fn curl_resolver_ports_preserve_order_and_deduplicate_many_entries() {
        let mut raw_args = Vec::new();
        let mut expected_domains = Vec::new();
        let mut expected_ports = Vec::new();
        let mut distinct = Vec::new();

        for index in 0..256u16 {
            let host = format!("resolver{index}.example");
            let port = 2000 + index;
            raw_args.push("--dns-servers".to_string());
            raw_args.push(format!("{host}:{port}"));
            expected_domains.push(host.clone());
            expected_ports.push(port);
            distinct.push((host, port));
        }
        for (index, (_, port)) in distinct.iter().enumerate().rev() {
            let host = format!("repeat{index}.example");
            raw_args.push("--dns-servers".to_string());
            raw_args.push(format!("{host}:{port}"));
            expected_domains.push(host);
        }
        for index in 0..64u16 {
            let host = format!("default{index}.example");
            raw_args.push("--dns-servers".to_string());
            raw_args.push(host.clone());
            expected_domains.push(host);
        }
        expected_ports.push(53);

        let analysis =
            analyze_network("curl", &[], &[], &raw_args, &[NetworkOperation::Send], None);
        assert_eq!(analysis.domains, expected_domains);
        assert_eq!(analysis.ports, expected_ports);
        assert_eq!(analysis.ports.len(), expected_ports.len());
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
            vec![
                "-o",
                "LocalForward 127.0.0.1:9000 run/service.sock",
                "bastion.example",
            ],
            vec![
                "-o",
                "LocalForward 127.0.0.1:9000 ./service.sock",
                "bastion.example",
            ],
            vec![
                "-o",
                "LocalForward 127.0.0.1:9000 ~/service.sock",
                "bastion.example",
            ],
            vec!["-L", "127.0.0.1:9000:run/service.sock", "bastion.example"],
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
            assert!(
                !analysis
                    .targets
                    .iter()
                    .chain(analysis.domains.iter())
                    .any(|value| value.contains("service.sock")),
                "{raw:?}: {:?} / {:?}",
                analysis.targets,
                analysis.domains
            );
            assert!(analysis.domains.contains(&"bastion.example".to_string()));
            assert!(analysis.listen, "{raw:?}");
        }
    }

    #[test]
    fn git_fetch_submodule_options_consume_required_values() {
        let remote = "https://example.org/repo.git";
        for option in [
            "submodule-prefix",
            "recurse-submodules-default",
            "negotiation-restrict",
            "negotiation-include",
        ] {
            let separate = format!("--{option}");
            let attached = format!("--{option}=sub/");
            let resolved = git_resolve_long_option(Some("fetch"), &separate).unwrap();
            assert_eq!(resolved.option, option);
            assert!(resolved.takes_value, "{separate}");
            let resolved = git_resolve_long_option(Some("fetch"), &attached).unwrap();
            assert_eq!(resolved.option, option);
            assert!(resolved.takes_value, "{attached}");
            assert_eq!(resolved.inline_value, Some("sub/"), "{attached}");
        }

        for option in ["submodule-prefix", "recurse-submodules-default"] {
            let separate = format!("--{option}");
            let attached = format!("--{option}=sub/");
            for raw in [
                vec!["fetch", separate.as_str(), "sub/", remote],
                vec!["fetch", attached.as_str(), remote],
            ] {
                assert_eq!(
                    git_remote_operands(&args(&raw)),
                    vec!["fetch", remote],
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
                assert_eq!(
                    analysis.domains,
                    vec!["example.org".to_string()],
                    "{raw:?}: {:?}",
                    analysis.domains
                );
                assert_eq!(analysis.ports, vec![443], "{raw:?}");
                assert_eq!(analysis.targets, vec![remote.to_string()], "{raw:?}");
                assert!(
                    !analysis
                        .targets
                        .iter()
                        .chain(analysis.domains.iter())
                        .any(|value| value == "sub/" || value == "sub"),
                    "{raw:?}: {:?} / {:?}",
                    analysis.targets,
                    analysis.domains
                );
            }
        }

        for script in [
            "git fetch --submodule-prefix sub/ https://example.org/repo.git",
            "git fetch --submodule-prefix=sub/ https://example.org/repo.git",
            "git fetch --recurse-submodules-default sub/ https://example.org/repo.git",
            "git fetch --recurse-submodules-default=sub/ https://example.org/repo.git",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["example.org".to_string()],
                "{script}"
            );
            assert_eq!(
                command.network_targets(),
                vec![remote.to_string()],
                "{script}"
            );
            assert!(
                command.affected_ports().contains(&443),
                "{script}: {:?}",
                command.affected_ports()
            );
            let paths = command.affected_paths();
            assert!(
                !paths.iter().any(|path| path == "sub" || path == "sub/"),
                "{script}: {paths:?}"
            );
            assert!(paths.contains(&".git".to_string()), "{script}: {paths:?}");
        }
    }

    #[test]
    fn git_pull_negotiation_options_consume_required_values() {
        let remote = "https://example.org/repo.git";
        for option in ["negotiation-restrict", "negotiation-include"] {
            let separate = format!("--{option}");
            let attached = format!("--{option}=HEAD");
            let resolved = git_resolve_long_option(Some("pull"), &separate).unwrap();
            assert_eq!(resolved.option, option);
            assert!(resolved.takes_value, "{separate}");
            let resolved = git_resolve_long_option(Some("pull"), &attached).unwrap();
            assert_eq!(resolved.option, option);
            assert!(resolved.takes_value, "{attached}");
            assert_eq!(resolved.inline_value, Some("HEAD"), "{attached}");

            for raw in [
                vec!["pull", separate.as_str(), "HEAD", remote],
                vec!["pull", attached.as_str(), remote],
            ] {
                assert_eq!(
                    git_remote_operands(&args(&raw)),
                    vec!["pull", remote],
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
                assert_eq!(
                    analysis.domains,
                    vec!["example.org".to_string()],
                    "{raw:?}: {:?}",
                    analysis.domains
                );
                assert_eq!(analysis.ports, vec![443], "{raw:?}");
                assert_eq!(
                    analysis.targets,
                    vec![remote.to_string()],
                    "{raw:?}: {:?}",
                    analysis.targets
                );
                assert!(
                    !analysis
                        .targets
                        .iter()
                        .chain(analysis.domains.iter())
                        .any(|value| value == "HEAD"),
                    "{raw:?}: {:?} / {:?}",
                    analysis.targets,
                    analysis.domains
                );
            }

            for script in [
                format!("git pull --{option} HEAD {remote}"),
                format!("git pull --{option}=HEAD {remote}"),
            ] {
                let syntax =
                    abalone_syntax::parse_script(&script, abalone_syntax::ShellDialect::Sh)
                        .unwrap();
                let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
                let command = &lowered.intents[0];
                assert_eq!(
                    command.network_domains(),
                    vec!["example.org".to_string()],
                    "{script}"
                );
                assert_eq!(
                    command.network_targets(),
                    vec![remote.to_string()],
                    "{script}"
                );
                assert!(
                    command.affected_ports().contains(&443),
                    "{script}: {:?}",
                    command.affected_ports()
                );
                let paths = command.affected_paths();
                assert!(paths.contains(&".git".to_string()), "{script}: {paths:?}");
                assert!(
                    !paths
                        .iter()
                        .any(|path| path == "HEAD" || path == "repo.git"),
                    "{script}: {paths:?}"
                );
            }
        }
    }

    #[test]
    fn git_optional_inline_options_preserve_operands_and_destinations() {
        let bare = git_resolve_long_option(Some("clone"), "--recurse-submodules").unwrap();
        assert_eq!(bare.option, "recurse-submodules");
        assert!(!bare.takes_value);
        assert!(bare.inline_value.is_none());

        let attached = git_resolve_long_option(Some("clone"), "--recurse-submodules=sub").unwrap();
        assert_eq!(attached.option, "recurse-submodules");
        assert!(!attached.takes_value);
        assert_eq!(attached.inline_value, Some("sub"));

        let required = git_resolve_long_option(Some("clone"), "--depth").unwrap();
        assert_eq!(required.option, "depth");
        assert!(required.takes_value);

        let boolean = git_resolve_long_option(Some("clone"), "--bare").unwrap();
        assert_eq!(boolean.option, "bare");
        assert!(!boolean.takes_value);

        let remote = "https://blocked.example:8443/repo.git";
        for raw in [
            vec!["clone", "--recurse-submodules", remote, "/restricted/work"],
            vec![
                "clone",
                "--recurse-submodules=sub",
                remote,
                "/restricted/work",
            ],
            vec![
                "clone",
                "--no-recurse-submodules",
                remote,
                "/restricted/work",
            ],
        ] {
            assert_eq!(
                git_remote_operands(&args(&raw)),
                vec!["clone", remote, "/restricted/work"],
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
            assert!(
                analysis.domains.contains(&"blocked.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.contains(&remote.to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
        }

        for script in [
            "git clone --recurse-submodules https://blocked.example:8443/repo.git /restricted/work",
            "git clone --recurse-submodules=sub https://blocked.example:8443/repo.git /restricted/work",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert!(
                command
                    .network_domains()
                    .contains(&"blocked.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&8443),
                "{script}: {:?}",
                command.affected_ports()
            );
            let paths = command.affected_paths();
            assert!(
                paths.contains(&"/restricted/work".to_string()),
                "{script}: {paths:?}"
            );
            assert!(
                !paths.iter().any(|path| path == "sub"),
                "{script}: {paths:?}"
            );
        }

        for (raw, expected) in [
            (
                vec!["fetch", "--recurse-submodules", "origin", "main"],
                vec!["fetch", "origin", "main"],
            ),
            (
                vec!["fetch", "--recurse-submodules=on-demand", "origin", "main"],
                vec!["fetch", "origin", "main"],
            ),
            (
                vec!["fetch", "--recurse-submodules", remote, "main"],
                vec!["fetch", remote, "main"],
            ),
            (
                vec!["pull", "--rebase", "origin", "main"],
                vec!["pull", "origin", "main"],
            ),
            (
                vec!["pull", "--rebase=true", "origin", "main"],
                vec!["pull", "origin", "main"],
            ),
            (
                vec!["pull", "--rebase", remote, "main"],
                vec!["pull", remote, "main"],
            ),
            (
                vec!["pull", "--recurse-submodules", remote, "main"],
                vec!["pull", remote, "main"],
            ),
            (
                vec!["push", "--force-with-lease", "origin", "main"],
                vec!["push", "origin", "main"],
            ),
            (
                vec!["push", "--force-with-lease=main", "origin", "main"],
                vec!["push", "origin", "main"],
            ),
            (
                vec!["push", "--force-with-lease", remote, "main"],
                vec!["push", remote, "main"],
            ),
            (
                vec!["push", "--recurse-submodules=check", "origin", "main"],
                vec!["push", "origin", "main"],
            ),
        ] {
            assert_eq!(git_remote_operands(&args(&raw)), expected, "{raw:?}");
        }

        for (subcommand, option) in [
            ("fetch", "--recurse-submodules"),
            ("pull", "--rebase"),
            ("push", "--force-with-lease"),
        ] {
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &args(&[subcommand, option, remote, "main"]),
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert!(
                analysis.domains.contains(&"blocked.example".to_string()),
                "{subcommand} {option}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{subcommand} {option}: {:?}",
                analysis.ports
            );
        }
    }

    #[test]
    fn git_two_character_long_option_abbreviations_resolve_bundle_uri() {
        let bundle = "https://blocked.example:8443/base.bundle";
        let allowed = "https://allowed.example/repo.git";
        let abbreviated_flag = format!("--bu={bundle}");
        let resolved = git_resolve_long_option(Some("clone"), &abbreviated_flag).unwrap();
        assert_eq!(resolved.option, "bundle-uri");
        assert_eq!(resolved.inline_value, Some(bundle));
        assert!(resolved.takes_value);

        let raw = args(&["clone", &format!("--bu={bundle}"), allowed]);
        assert_eq!(git_remote_operands(&raw), vec!["clone", bundle, allowed]);
        let analysis = analyze_network(
            "git",
            &[],
            &[],
            &raw,
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert!(analysis.domains.contains(&"allowed.example".to_string()));
        assert!(analysis.domains.contains(&"blocked.example".to_string()));
        assert!(analysis.ports.contains(&8443));
        assert!(analysis.ports.contains(&443));
        assert!(analysis.targets.contains(&bundle.to_string()));
        assert!(analysis.targets.contains(&allowed.to_string()));

        assert!(git_resolve_long_option(Some("clone"), "--b").is_none());
        assert!(git_resolve_long_option(Some("pull"), "--re").is_none());
        assert!(git_resolve_long_option(Some("clone"), "--=x").is_none());

        let script =
            "git clone --bu=https://blocked.example:8443/base.bundle https://allowed.example/repo.git";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        let domains = command.network_domains();
        assert!(domains.contains(&"allowed.example".to_string()));
        assert!(domains.contains(&"blocked.example".to_string()));
        assert!(command.affected_ports().contains(&8443));
        assert!(command.affected_paths().contains(&"repo".to_string()));
    }

    #[test]
    fn curl_request_target_arity_keeps_outputs_and_endpoints() {
        let url = "https://files.example/report";
        for raw in [
            vec!["-O", "--request-target", "/alternate", url],
            vec!["-O", "--request-target=/alternate", url],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(analysis.domains, vec!["files.example".to_string()]);
            assert_eq!(analysis.ports, vec![443]);
            assert_eq!(analysis.targets, vec![url.to_string()]);
        }

        for script in [
            "curl -O --request-target /alternate https://files.example/report",
            "curl -O --request-target=/alternate https://files.example/report",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["files.example".to_string()],
                "{script}"
            );
            assert_eq!(command.network_targets(), vec![url.to_string()], "{script}");
            assert_eq!(command.affected_ports(), vec![443], "{script}");
            let paths = command.affected_paths();
            assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
            assert!(
                !paths.iter().any(|path| path.contains("alternate")),
                "{script}: {paths:?}"
            );
        }
    }

    #[test]
    fn curl_proxy_and_doh_endpoints_are_network_targets() {
        let nominal = "https://nominal.example:443/report";
        for raw in [
            vec!["--proxy", "http://proxy.example:8080", nominal],
            vec!["--proxy=http://proxy.example:8080", nominal],
            vec!["-x", "http://proxy.example:8080", nominal],
            vec!["-xhttp://proxy.example:8080", nominal],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                analysis.domains.contains(&"nominal.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"proxy.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(analysis.ports.contains(&443), "{raw:?}");
            assert!(
                analysis.ports.contains(&8080),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis
                .targets
                .iter()
                .any(|target| target.contains("proxy.example")));
        }

        let preproxy = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--preproxy",
                "socks5://preproxy.example:1081",
                "--proxy",
                "http://proxy.example:8080",
                nominal,
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(preproxy.domains.contains(&"preproxy.example".to_string()));
        assert!(preproxy.ports.contains(&1081));
        assert!(preproxy.ports.contains(&8080));
        assert!(preproxy.ports.contains(&443));

        for raw in [
            vec!["--doh-url", "https://doh.example:8443/dns-query", nominal],
            vec!["--doh-url=https://doh.example:8443/dns-query", nominal],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(analysis.domains.contains(&"nominal.example".to_string()));
            assert!(analysis.domains.contains(&"doh.example".to_string()));
            assert!(analysis.ports.contains(&443));
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis
                .targets
                .contains(&"https://doh.example:8443/dns-query".to_string()));
        }

        let script =
            "curl -O --proxy http://s3cr3t:p4ss@proxy.example:8080 https://files.example/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command
            .network_domains()
            .contains(&"proxy.example".to_string()));
        assert!(command
            .network_domains()
            .contains(&"files.example".to_string()));
        assert!(command.affected_ports().contains(&8080));
        assert!(command.affected_ports().contains(&443));
        let paths = command.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{paths:?}");
        assert!(
            !paths
                .iter()
                .any(|path| path.contains("s3cr3t") || path.contains("p4ss")),
            "{paths:?}"
        );
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("s3cr3t"), "{actions}");
        assert!(!actions.contains("p4ss"), "{actions}");
        assert!(actions.contains("proxy.example"), "{actions}");
    }

    #[test]
    fn curl_empty_explicit_ports_use_scheme_defaults() {
        for raw in [
            vec![
                "--doh-url",
                "https://dns.example:/dns-query",
                "https://origin.example",
            ],
            vec![
                "--doh-url=https://dns.example:/dns-query",
                "https://origin.example",
            ],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["dns.example".to_string(), "origin.example".to_string()],
                "{raw:?}"
            );
            assert_eq!(analysis.ports, vec![443], "{raw:?}: {:?}", analysis.ports);
            assert!(analysis
                .targets
                .contains(&"https://dns.example:/dns-query".to_string()));
        }

        let script = "curl --doh-url https://dns.example:/dns-query https://origin.example";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command
            .network_domains()
            .contains(&"dns.example".to_string()));
        assert!(command
            .network_domains()
            .contains(&"origin.example".to_string()));
        assert!(command.affected_ports().contains(&443), "{script}");

        let url = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["https://origin.example:/report"]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(url.domains, vec!["origin.example".to_string()]);
        assert_eq!(url.ports, vec![443]);

        let http_url = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["http://origin.example:/report"]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(http_url.domains, vec!["origin.example".to_string()]);
        assert_eq!(http_url.ports, vec![80]);

        let proxy = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--proxy",
                "http://proxy.example:/report",
                "https://origin.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(
            proxy.domains,
            vec!["proxy.example".to_string(), "origin.example".to_string()]
        );
        assert_eq!(proxy.ports, vec![1080, 443]);

        let https_proxy = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["--proxy=https://proxy.example:/", "https://origin.example"]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(
            https_proxy.domains,
            vec!["proxy.example".to_string(), "origin.example".to_string()]
        );
        assert_eq!(https_proxy.ports, vec![443]);

        let malformed = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--doh-url",
                "https://dns.example:not-a-port/dns-query",
                "https://origin.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(malformed.domains, vec!["origin.example".to_string()]);
    }

    #[test]
    fn docker_daemon_ports_survive_container_publication() {
        for raw in [
            vec![
                "-H",
                "tcp://daemon.example:2375",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
            vec![
                "-Htcp://daemon.example:2375",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
            vec![
                "--host",
                "tcp://daemon.example:2375",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
            vec![
                "--host=tcp://daemon.example:2375",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
            vec![
                "-H=tcp://daemon.example:2375",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
        ] {
            let analysis = analyze_network(
                "docker",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Listen],
                None,
            );
            assert_eq!(analysis.bind_ports, vec![8080], "{raw:?}");
            assert!(
                analysis.ports.contains(&80),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&2375),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.domains.contains(&"daemon.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(analysis
                .targets
                .contains(&"tcp://daemon.example:2375".to_string()));
            assert!(analysis.listen);
        }
    }

    #[test]
    fn docker_daemon_endpoint_scan_stops_at_image_or_container() {
        for raw in [
            vec!["--host", "tcp://daemon.example:2375", "run", "nginx"],
            vec!["--host=tcp://daemon.example:2375", "run", "nginx"],
            vec!["run", "--host", "tcp://daemon.example:2375", "nginx"],
            vec!["run", "--host=tcp://daemon.example:2375", "nginx"],
            vec!["run", "-H", "tcp://daemon.example:2375", "nginx"],
            vec!["run", "-Htcp://daemon.example:2375", "nginx"],
            vec!["exec", "--host", "tcp://daemon.example:2375", "container"],
        ] {
            let analysis = analyze_network(
                "docker",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                analysis.domains.contains(&"daemon.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&2375),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis
                    .targets
                    .contains(&"tcp://daemon.example:2375".to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
        }

        for raw in [
            vec!["run", "nginx", "--host=tcp://example.invalid:2375"],
            vec!["run", "nginx", "echo", "--host=tcp://example.invalid:2375"],
            vec!["run", "nginx", "-Htcp://example.invalid:2375"],
            vec![
                "exec",
                "container",
                "echo",
                "--host=tcp://example.invalid:2375",
            ],
        ] {
            let analysis = analyze_network(
                "docker",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                !analysis.domains.contains(&"example.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                !analysis.ports.contains(&2375),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                !analysis
                    .targets
                    .iter()
                    .any(|target| target.contains("example.invalid")),
                "{raw:?}: {:?}",
                analysis.targets
            );
        }
    }

    #[test]
    fn ssh_hostname_option_records_actual_endpoint_and_port() {
        for raw in [
            vec!["-o", "HostName=actual.example", "bastion.example"],
            vec!["-oHostName=actual.example", "bastion.example"],
            vec!["-o", "HostName actual.example", "bastion.example"],
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert!(
                analysis.domains.contains(&"actual.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"bastion.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(analysis.targets.contains(&"actual.example".to_string()));
            assert!(analysis.targets.contains(&"bastion.example".to_string()));
            assert_eq!(analysis.ports, vec![22], "{raw:?}");
            assert!(analysis.bind_ports.is_empty());
            assert!(!analysis.listen);
        }

        for (raw, port) in [
            (
                vec![
                    "-o",
                    "HostName=actual.example",
                    "-o",
                    "Port=8443",
                    "bastion.example",
                ],
                8443,
            ),
            (
                vec![
                    "-oHostName=actual.example",
                    "-oPort=2222",
                    "bastion.example",
                ],
                2222,
            ),
            (
                vec![
                    "-o",
                    "HostName actual.example",
                    "-p",
                    "2200",
                    "bastion.example",
                ],
                2200,
            ),
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert_eq!(analysis.ports, vec![port], "{raw:?}: {:?}", analysis.ports);
            assert!(analysis.domains.contains(&"actual.example".to_string()));
            assert!(analysis.domains.contains(&"bastion.example".to_string()));
            assert!(!analysis.listen);
        }

        let ip_hostname = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&["-o", "HostName=192.0.2.44", "bastion.example"]),
            &[],
            None,
        );
        assert!(ip_hostname.ip_addresses.contains(&"192.0.2.44".to_string()));
        assert!(ip_hostname.targets.contains(&"192.0.2.44".to_string()));
        assert!(ip_hostname.domains.contains(&"bastion.example".to_string()));
        assert_eq!(ip_hostname.ports, vec![22]);

        let script = "ssh -o 'HostName actual.example' -o Port=8443 bastion.example";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command
            .network_domains()
            .contains(&"actual.example".to_string()));
        assert!(command
            .network_domains()
            .contains(&"bastion.example".to_string()));
        assert_eq!(command.affected_ports(), vec![8443], "{script}");
    }

    #[test]
    fn ssh_stdio_forward_w_records_destination_host_port_and_transport() {
        for raw in [
            vec!["-W", "internal.example:8443", "bastion.example"],
            vec!["-Winternal.example:8443", "bastion.example"],
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert!(
                analysis.domains.contains(&"internal.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(analysis.domains.contains(&"bastion.example".to_string()));
            assert!(analysis.targets.contains(&"internal.example".to_string()));
            assert!(analysis.targets.contains(&"bastion.example".to_string()));
            assert_eq!(
                analysis.ports.iter().copied().collect::<HashSet<_>>(),
                HashSet::from([8443, 22]),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis.bind_ports.is_empty());
            assert!(!analysis.listen);
        }

        for raw in [
            vec![
                "-p",
                "2222",
                "-W",
                "internal.example:8443",
                "bastion.example",
            ],
            vec!["-Winternal.example:8443", "-p2222", "bastion.example"],
            vec![
                "-o",
                "Port=2222",
                "-W",
                "internal.example:8443",
                "bastion.example",
            ],
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert_eq!(
                analysis.ports.iter().copied().collect::<HashSet<_>>(),
                HashSet::from([8443, 2222]),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(!analysis.ports.contains(&22), "{raw:?}");
        }

        let combined = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&[
                "-W",
                "internal.example:8443",
                "-L",
                "8080:remote.example:80",
                "bastion.example",
            ]),
            &[],
            None,
        );
        assert_eq!(combined.bind_ports, vec![8080]);
        for port in [8443, 80, 22] {
            assert!(
                combined.ports.contains(&port),
                "{port}: {:?}",
                combined.ports
            );
        }
        assert!(!combined.ports.contains(&8080));
        for domain in ["internal.example", "remote.example", "bastion.example"] {
            assert!(
                combined.domains.contains(&domain.to_string()),
                "{domain}: {:?}",
                combined.domains
            );
        }
        assert!(combined.listen);

        let script = "ssh -Winternal.example:8443 -p 2222 bastion.example";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command
            .network_domains()
            .contains(&"internal.example".to_string()));
        assert!(command.affected_ports().contains(&8443), "{script}");
        assert!(command.affected_ports().contains(&2222), "{script}");
        assert!(!command.affected_ports().contains(&22), "{script}");
    }

    #[test]
    fn git_global_option_scanner_handles_attr_source_and_shallow_file() {
        assert_eq!(
            git_subcommand(&args(&["--attr-source", "HEAD", "rm", "--", "tracked.txt"])),
            Some("rm".to_string())
        );
        assert_eq!(
            git_subcommand(&args(&["--attr-source=HEAD", "rm", "--", "tracked.txt"])),
            Some("rm".to_string())
        );
        assert_eq!(
            git_subcommand(&args(&["--shallow-file", "/tmp/s", "fetch", "origin"])),
            Some("fetch".to_string())
        );
        assert_eq!(
            git_subcommand(&args(&["--shallow-file=/tmp/s", "fetch", "origin"])),
            Some("fetch".to_string())
        );
        assert_eq!(
            git_remote_operands(&args(&["--attr-source", "HEAD", "rm", "--", "tracked.txt"])),
            vec!["rm", "tracked.txt"]
        );
        assert_eq!(
            git_remote_operands(&args(&["--shallow-file", "/tmp/s", "fetch", "origin"])),
            vec!["fetch", "origin"]
        );

        let delete_script = "git --attr-source HEAD rm -- tracked.txt";
        let syntax =
            abalone_syntax::parse_script(delete_script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(
            matches!(
                command.primary_intent(),
                Some(crate::IntentKind::DeleteFiles { targets, .. })
                    if targets.contains(&"tracked.txt".to_string())
            ),
            "{delete_script}: {:?}",
            command.primary_intent_name()
        );

        let override_script = "git --shallow-file /tmp/s fetch --upload-pack=/tmp/helper /repo";
        let syntax =
            abalone_syntax::parse_script(override_script, abalone_syntax::ShellDialect::Sh)
                .unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(
            matches!(
                command.primary_intent(),
                Some(crate::IntentKind::ArbitraryExec { runner })
                    if runner == "git execution override"
            ),
            "{override_script}: {:?}",
            command.primary_intent_name()
        );
    }

    #[test]
    fn httpie_boolean_switches_expose_destination_and_port() {
        let url = "https://blocked.example:8443/report";
        for name in ["http", "https", "xh"] {
            for flag in ["--body", "-b", "--form", "-f", "--data", "-d"] {
                let analysis = analyze_network(
                    name,
                    &[],
                    &[],
                    &args(&[flag, url]),
                    &[NetworkOperation::Send],
                    None,
                );
                assert_eq!(
                    analysis.domains,
                    vec!["blocked.example".to_string()],
                    "{name} {flag}"
                );
                assert!(
                    analysis.ports.contains(&8443),
                    "{name} {flag}: {:?}",
                    analysis.ports
                );
                assert_eq!(analysis.targets, vec![url.to_string()], "{name} {flag}");
            }
        }

        let valued = analyze_network(
            "http",
            &[],
            &[],
            &args(&[
                "-a",
                "user:pass",
                "-A",
                "basic",
                "-o",
                "/tmp/out",
                "https://allowed.example:8443/report",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(valued.domains, vec!["allowed.example".to_string()]);
        assert_eq!(valued.ports, vec![8443]);
        assert_eq!(
            valued.targets,
            vec!["https://allowed.example:8443/report".to_string()]
        );

        let script = "http --body https://blocked.example:8443/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["blocked.example".to_string()],
            "{script}"
        );
        assert!(command.affected_ports().contains(&8443), "{script}");
    }

    #[test]
    fn curl_protocol_and_noproxy_options_consume_values_without_hiding_url() {
        let url = "https://files.example/report";
        for raw in [
            vec!["-O", "--noproxy", "localhost", url],
            vec!["-O", "--noproxy=localhost", url],
            vec!["-O", "--proto", "=https", url],
            vec!["-O", "--proto==https", url],
            vec!["-O", "--proto-redir", "=https", url],
            vec!["-O", "--proto-default", "https", url],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["files.example".to_string()],
                "{raw:?}"
            );
            assert_eq!(analysis.ports, vec![443], "{raw:?}");
            assert_eq!(analysis.targets, vec![url.to_string()], "{raw:?}");
        }

        for script in [
            "curl -O --noproxy localhost https://files.example/report",
            "curl -O --proto '=https' https://files.example/report",
            "curl -O --proto-redir '=https' https://files.example/report",
            "curl -O --proto-default https https://files.example/report",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            let paths = command.affected_paths();
            assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
            assert!(
                !paths
                    .iter()
                    .any(|path| { path == "localhost" || path == "=https" || path == "https" }),
                "{script}: {paths:?}"
            );
            assert_eq!(
                command.network_domains(),
                vec!["files.example".to_string()],
                "{script}"
            );
            assert!(command.affected_ports().contains(&443), "{script}");
        }
    }

    #[test]
    fn curl_dns_servers_are_destinations_separate_from_url_candidates() {
        for raw in [
            vec![
                "--dns-servers",
                "192.0.2.53,192.0.2.54:5353",
                "https://files.example/report",
            ],
            vec![
                "--dns-servers=192.0.2.53,192.0.2.54:5353",
                "https://files.example/report",
            ],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["files.example".to_string()],
                "{raw:?}"
            );
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.53".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.54".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.ports.contains(&5353),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                !analysis.ports.contains(&80),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.contains(&"192.0.2.54:5353".to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
        }

        let v6 = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--dns-servers",
                "[2001:db8::53]:5353",
                "https://files.example/report",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(v6.ip_addresses.contains(&"2001:db8::53".to_string()));
        assert!(v6.ports.contains(&5353));
        assert!(v6.ports.contains(&443));
        assert!(!v6.ports.contains(&80));
    }

    #[test]
    fn curl_proxy_default_ports_follow_proxy_scheme() {
        let http_proxy = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["--proxy", "http://proxy.example", "https://allowed.example"]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(http_proxy.domains.contains(&"proxy.example".to_string()));
        assert!(http_proxy.ports.contains(&1080), "{:?}", http_proxy.ports);
        assert!(http_proxy.ports.contains(&443), "{:?}", http_proxy.ports);
        assert!(!http_proxy.ports.contains(&80), "{:?}", http_proxy.ports);
        assert!(!http_proxy.ports.contains(&8080), "{:?}", http_proxy.ports);

        let https_proxy = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["--proxy", "https://proxy.example", "http://allowed.example"]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(https_proxy.ports.contains(&443), "{:?}", https_proxy.ports);
        assert!(https_proxy.ports.contains(&80), "{:?}", https_proxy.ports);
        assert!(
            !https_proxy.ports.contains(&1080),
            "{:?}",
            https_proxy.ports
        );

        let explicit = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--proxy",
                "http://proxy.example:8080",
                "https://allowed.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(explicit.ports.contains(&8080), "{:?}", explicit.ports);
        assert!(explicit.ports.contains(&443), "{:?}", explicit.ports);
        assert!(!explicit.ports.contains(&1080), "{:?}", explicit.ports);
        assert!(!explicit.ports.contains(&80), "{:?}", explicit.ports);

        let script = "curl --proxy http://s3cr3t:p4ss@proxy.example https://allowed.example/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command
            .network_domains()
            .contains(&"proxy.example".to_string()));
        assert!(
            command.affected_ports().contains(&1080),
            "{:?}",
            command.affected_ports()
        );
        assert!(command.affected_ports().contains(&443));
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("s3cr3t"), "{actions}");
        assert!(!actions.contains("p4ss"), "{actions}");
        assert!(actions.contains("proxy.example"), "{actions}");
    }

    #[test]
    fn curl_proxy1_0_and_expand_proxy1_0_register_proxy_endpoint() {
        for raw in [
            vec![
                "--proxy1.0",
                "http://blocked.example:8080",
                "https://allowed.example",
            ],
            vec![
                "--proxy1.0=http://blocked.example:8080",
                "https://allowed.example",
            ],
            vec![
                "--expand-proxy1.0",
                "http://blocked.example:8080",
                "https://allowed.example",
            ],
            vec![
                "--expand-proxy1.0=http://blocked.example:8080",
                "https://allowed.example",
            ],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                analysis.domains.contains(&"blocked.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(analysis.domains.contains(&"allowed.example".to_string()));
            assert!(
                analysis.ports.contains(&8080),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis
                .targets
                .iter()
                .any(|target| target.contains("blocked.example")));
        }

        for raw in [
            vec![
                "--proxy1.0",
                "http://proxy.example",
                "https://allowed.example",
            ],
            vec![
                "--expand-proxy1.0",
                "http://proxy.example",
                "https://allowed.example",
            ],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                analysis.ports.contains(&1080),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&443),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        for script in [
            "curl --expand-proxy1.0 http://s3cr3t:p4ss@blocked.example:8080 https://allowed.example",
            "curl --expand-proxy1.0=http://s3cr3t:p4ss@blocked.example:8080 https://allowed.example",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert!(
                command
                    .network_domains()
                    .contains(&"blocked.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(command.affected_ports().contains(&8080), "{script}");
            assert!(command.affected_ports().contains(&443), "{script}");
            let actions = command.describe_actions().join(" ");
            assert!(!actions.contains("s3cr3t"), "{script}: {actions}");
            assert!(!actions.contains("p4ss"), "{script}: {actions}");
            assert!(actions.contains("blocked.example"), "{script}: {actions}");
        }
    }

    #[test]
    fn aria2c_proxy_options_are_network_destinations() {
        let url = "https://files.example/report";
        for flag in [
            "--all-proxy",
            "--http-proxy",
            "--https-proxy",
            "--ftp-proxy",
        ] {
            let equals = format!("{flag}=http://proxy.example:8080");
            for raw in [
                vec![equals.as_str(), url],
                vec![flag, "http://proxy.example:8080", url],
            ] {
                let analysis = analyze_network(
                    "aria2c",
                    &[],
                    &[],
                    &args(&raw),
                    &[NetworkOperation::Send],
                    None,
                );
                assert!(
                    analysis.domains.contains(&"files.example".to_string()),
                    "{flag} {raw:?}: {:?}",
                    analysis.domains
                );
                assert!(
                    analysis.domains.contains(&"proxy.example".to_string()),
                    "{flag} {raw:?}: {:?}",
                    analysis.domains
                );
                assert!(
                    analysis.ports.contains(&443),
                    "{flag} {raw:?}: {:?}",
                    analysis.ports
                );
                assert!(
                    analysis.ports.contains(&8080),
                    "{flag} {raw:?}: {:?}",
                    analysis.ports
                );
                assert!(
                    analysis
                        .targets
                        .contains(&"http://proxy.example:8080".to_string()),
                    "{flag} {raw:?}: {:?}",
                    analysis.targets
                );
            }
        }

        let script =
            "aria2c --all-proxy=http://s3cr3t:p4ss@proxy.example:8080 https://files.example/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command
            .network_domains()
            .contains(&"proxy.example".to_string()));
        assert!(command
            .network_domains()
            .contains(&"files.example".to_string()));
        assert!(command.affected_ports().contains(&8080));
        assert!(command.affected_ports().contains(&443));
        let paths = command.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{paths:?}");
        assert!(
            !paths
                .iter()
                .any(|path| path.contains("s3cr3t") || path.contains("p4ss")),
            "{paths:?}"
        );
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("s3cr3t"), "{actions}");
        assert!(!actions.contains("p4ss"), "{actions}");
        assert!(actions.contains("proxy.example"), "{actions}");
    }

    #[test]
    fn ssh_remote_command_boundary_ignores_command_switches() {
        let ignored = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&["bastion.example", "echo", "-p", "9999"]),
            &[],
            None,
        );
        assert_eq!(ignored.ports, vec![22]);
        assert_eq!(ignored.domains, vec!["bastion.example".to_string()]);
        assert!(ignored.bind_ports.is_empty());
        assert!(!ignored.listen);

        let after_destination = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&["bastion.example", "-p", "2222", "echo", "hi"]),
            &[],
            None,
        );
        assert_eq!(after_destination.ports, vec![2222]);
        assert_eq!(
            after_destination.domains,
            vec!["bastion.example".to_string()]
        );

        let option_in_command = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&["bastion.example", "echo", "-o", "Port=2222"]),
            &[],
            None,
        );
        assert_eq!(option_in_command.ports, vec![22]);
        assert_eq!(
            option_in_command.domains,
            vec!["bastion.example".to_string()]
        );

        assert_eq!(
            ssh_transport_port(&args(&["bastion.example", "echo", "-p", "9999"])),
            22
        );
        assert_eq!(
            ssh_transport_port(&args(&["bastion.example", "-p", "2222", "echo", "hi"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["bastion.example", "echo", "-o", "Port=2222"])),
            22
        );
        assert_eq!(
            ssh_transport_port(&args(&["-p", "2222", "bastion.example", "echo", "hi"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["--", "bastion.example", "-p", "9999"])),
            22
        );

        let switches = [
            "-L",
            "8080:remote.example:80",
            "-R",
            "9000:remote2.example:90",
            "-o",
            "HostName=actual.example",
            "-J",
            "jump.example:2201",
            "-W",
            "internal.example:8443",
        ];
        let mut ignored_raw = vec!["bastion.example".to_string(), "echo".to_string()];
        ignored_raw.extend(switches.iter().map(|value| value.to_string()));
        let ignored = analyze_network("ssh", &[], &[], &ignored_raw, &[], None);
        assert_eq!(ignored.ports, vec![22], "{:?}", ignored.ports);
        assert_eq!(
            ignored.domains,
            vec!["bastion.example".to_string()],
            "{:?}",
            ignored.domains
        );
        assert_eq!(ignored.targets, vec!["bastion.example".to_string()]);
        assert!(ignored.bind_ports.is_empty());
        assert!(!ignored.listen);
        let (ignored_bind, ignored_remote, ignored_hosts) = ssh_forward_ports(&ignored_raw);
        assert!(ignored_bind.is_empty());
        assert!(ignored_remote.is_empty());
        assert!(ignored_hosts.is_empty());
        assert!(ssh_config_hostnames(&ignored_raw).is_empty());
        assert!(ssh_jump_destinations(&ignored_raw).is_empty());

        let mut active_raw = vec![
            "bastion.example".to_string(),
            "-p".to_string(),
            "2222".to_string(),
        ];
        active_raw.extend(switches.iter().map(|value| value.to_string()));
        active_raw.extend(["echo".to_string(), "hi".to_string()]);
        let active = analyze_network("ssh", &[], &[], &active_raw, &[], None);
        assert!(active.listen);
        assert!(active.bind_ports.contains(&8080));
        assert!(active.bind_ports.contains(&9000));
        for port in [2222, 80, 90, 8443, 2201] {
            assert!(active.ports.contains(&port), "{port}: {:?}", active.ports);
        }
        assert!(!active.ports.contains(&22), "{:?}", active.ports);
        for domain in [
            "bastion.example",
            "remote.example",
            "remote2.example",
            "actual.example",
            "jump.example",
            "internal.example",
        ] {
            assert!(
                active.domains.contains(&domain.to_string()),
                "{domain}: {:?}",
                active.domains
            );
        }
        assert!(!active
            .domains
            .iter()
            .any(|domain| domain == "echo" || domain == "hi"));
    }

    #[test]
    fn docker_daemon_endpoint_defaults_are_independent_of_publication() {
        for raw in [
            vec![
                "-H",
                "ssh://daemon.example",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
            vec!["-Hssh://daemon.example", "run", "-p", "8080:80", "nginx"],
            vec![
                "--host",
                "ssh://daemon.example",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
            vec![
                "--host=ssh://daemon.example",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
        ] {
            let analysis = analyze_network(
                "docker",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Listen],
                None,
            );
            assert_eq!(analysis.bind_ports, vec![8080], "{raw:?}");
            assert!(
                analysis.ports.contains(&80),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&22),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                !analysis.ports.contains(&8080),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis.domains.contains(&"daemon.example".to_string()));
            assert!(analysis
                .targets
                .contains(&"ssh://daemon.example".to_string()));
            assert!(analysis.listen);
        }

        let explicit = analyze_network(
            "docker",
            &[],
            &[],
            &args(&[
                "-H",
                "ssh://daemon.example:2222",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ]),
            &[NetworkOperation::Listen],
            None,
        );
        assert_eq!(explicit.bind_ports, vec![8080]);
        assert!(explicit.ports.contains(&80));
        assert!(explicit.ports.contains(&2222));
        assert!(!explicit.ports.contains(&22));
        assert!(!explicit.ports.contains(&8080));
        assert!(explicit.domains.contains(&"daemon.example".to_string()));

        let http = analyze_network(
            "docker",
            &[],
            &[],
            &args(&["-H", "http://daemon.example", "ps"]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(http.ports, vec![80]);
        assert_eq!(http.domains, vec!["daemon.example".to_string()]);
        let https = analyze_network(
            "docker",
            &[],
            &[],
            &args(&["-H", "https://daemon.example", "ps"]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(https.ports, vec![443]);
        assert_eq!(https.domains, vec!["daemon.example".to_string()]);

        let script = "docker -H ssh://daemon.example run -p 8080:80 nginx";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command
            .network_domains()
            .contains(&"daemon.example".to_string()));
        assert!(command.affected_ports().contains(&22), "{script}");
        assert!(command.affected_ports().contains(&8080), "{script}");
        assert!(command.affected_ports().contains(&80), "{script}");
    }

    #[test]
    fn ssh_value_options_keep_destination_and_exclude_option_operands() {
        for (raw, hidden) in [
            (vec!["-B", "eth0", "blocked.example"], "eth0"),
            (vec!["-qB", "eth0", "blocked.example"], "eth0"),
            (vec!["-Beth0", "blocked.example"], "eth0"),
            (
                vec!["-I", "/tmp/provider.so", "blocked.example"],
                "/tmp/provider.so",
            ),
            (
                vec!["-qI", "/tmp/provider.so", "blocked.example"],
                "/tmp/provider.so",
            ),
            (vec!["-O", "check", "blocked.example"], "check"),
            (vec!["-qO", "check", "blocked.example"], "check"),
            (vec!["-P", "tag", "blocked.example"], "tag"),
            (vec!["-qP", "tag", "blocked.example"], "tag"),
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert!(
                analysis.domains.contains(&"blocked.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert_eq!(analysis.ports, vec![22], "{raw:?}");
            assert!(
                !analysis.domains.iter().any(|domain| domain == hidden),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                !analysis.targets.iter().any(|target| target == hidden),
                "{raw:?}: {:?}",
                analysis.targets
            );
        }

        for script in [
            "ssh -B eth0 blocked.example",
            "ssh -qB eth0 blocked.example",
            "ssh -O check blocked.example",
            "ssh -P tag blocked.example",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["blocked.example".to_string()],
                "{script}"
            );
            assert_eq!(command.affected_ports(), vec![22], "{script}");
        }
    }

    #[test]
    fn httpie_boolean_header_and_unsorted_flags_keep_destination() {
        let url = "https://files.example/report";
        for name in ["http", "https", "xh"] {
            for flag in ["-H", "--header", "-u", "--user"] {
                let analysis = analyze_network(
                    name,
                    &[],
                    &[],
                    &args(&[flag, url]),
                    &[NetworkOperation::Send],
                    None,
                );
                assert_eq!(
                    analysis.domains,
                    vec!["files.example".to_string()],
                    "{name} {flag}"
                );
                assert_eq!(analysis.targets, vec![url.to_string()], "{name} {flag}");
                assert_eq!(analysis.ports, vec![443], "{name} {flag}");
            }

            let method = analyze_network(
                name,
                &[],
                &[],
                &args(&["GET", url]),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                method.domains,
                vec!["files.example".to_string()],
                "{name} GET"
            );
            assert_eq!(method.targets, vec![url.to_string()], "{name} GET");
            assert_eq!(method.ports, vec![443], "{name} GET");
            assert!(!method
                .targets
                .iter()
                .any(|target| target.eq_ignore_ascii_case("GET")));
        }

        let script = "http GET https://files.example/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["files.example".to_string()],
            "{script}"
        );
        assert_eq!(command.network_targets(), vec![url.to_string()], "{script}");
        assert_eq!(command.affected_ports(), vec![443], "{script}");
    }

    #[test]
    fn curl_trace_and_cipher_options_consume_values() {
        let url = "https://files.example/report";
        for flag in ["--trace-config", "--tls13-ciphers", "--proxy-ciphers"] {
            let separated = args(&[flag, "blocked.example:8443", url]);
            let inline = format!("{flag}=blocked.example:8443");
            let inline = args(&[inline.as_str(), url]);
            for raw in [separated, inline] {
                let analysis =
                    analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
                assert_eq!(
                    analysis.domains,
                    vec!["files.example".to_string()],
                    "{flag}: {raw:?}"
                );
                assert_eq!(analysis.ports, vec![443], "{flag}: {raw:?}");
                assert_eq!(analysis.targets, vec![url.to_string()], "{flag}: {raw:?}");
                assert!(!analysis
                    .targets
                    .iter()
                    .any(|target| target.contains("blocked.example")));
            }
        }
    }

    #[test]
    fn curl_proto_default_applies_to_scheme_less_destinations() {
        let destination = "files.example/report";
        for (raw, expected_port) in [
            (vec!["--proto-default", "https", destination], 443),
            (vec!["--proto-default=https", destination], 443),
            (vec!["-O", "--proto-default", "https", destination], 443),
            (vec!["--proto-default", "http", destination], 80),
            (vec!["--proto-default=ftp", destination], 21),
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["files.example".to_string()],
                "{raw:?}"
            );
            assert_eq!(analysis.ports, vec![expected_port], "{raw:?}");
            assert_eq!(analysis.targets, vec![destination.to_string()], "{raw:?}");
        }

        let explicit = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["--proto-default", "https", "files.example:8443/report"]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(explicit.ports, vec![8443]);
        assert_eq!(explicit.domains, vec!["files.example".to_string()]);

        let script = "curl -O --proto-default https files.example/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["files.example".to_string()],
            "{script}"
        );
        assert_eq!(command.affected_ports(), vec![443], "{script}");
        assert!(
            command.affected_paths().contains(&"report".to_string()),
            "{script}"
        );
    }

    #[test]
    fn curl_dns_servers_default_to_port_53_without_overriding_explicit_ports() {
        for raw in [
            vec![
                "--dns-servers",
                "192.0.2.53,192.0.2.54:5353",
                "https://files.example/report",
            ],
            vec![
                "--dns-servers=192.0.2.53,192.0.2.54:5353",
                "https://files.example/report",
            ],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                analysis.ports.contains(&53),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&5353),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                !analysis.ports.contains(&80),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis.targets.contains(&"192.0.2.53".to_string()));
            assert!(analysis.targets.contains(&"192.0.2.54:5353".to_string()));
        }

        let v6 = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--dns-servers",
                "[2001:db8::53]",
                "https://files.example/report",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(v6.ip_addresses.contains(&"2001:db8::53".to_string()));
        assert!(v6.ports.contains(&53), "{:?}", v6.ports);
        assert!(v6.ports.contains(&443));

        let explicit_only = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--dns-servers",
                "192.0.2.54:5353",
                "https://files.example/report",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(explicit_only.ports.contains(&5353));
        assert!(!explicit_only.ports.contains(&53));
        assert!(!explicit_only.ports.contains(&80));
    }

    #[test]
    fn wget_abbreviated_value_options_consume_operands() {
        let url = "https://files.example/report";
        for raw in [
            vec!["--passw", "secret", url],
            vec!["--passw=secret", url],
            vec!["--password", "secret", url],
        ] {
            let analysis = analyze_network(
                "wget",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["files.example".to_string()],
                "{raw:?}"
            );
            assert_eq!(analysis.targets, vec![url.to_string()], "{raw:?}");
            assert_eq!(analysis.ports, vec![443], "{raw:?}");
            assert!(!analysis
                .targets
                .iter()
                .any(|target| target.contains("secret")));
            assert!(!analysis
                .domains
                .iter()
                .any(|domain| domain.contains("secret")));
        }

        let script = "wget --passw secret https://files.example/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["files.example".to_string()],
            "{script}"
        );
        assert_eq!(command.network_targets(), vec![url.to_string()], "{script}");
        assert!(command.affected_ports().contains(&443), "{script}");
        assert!(!command.affected_ports().contains(&80), "{script}");
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("secret"), "{script}: {actions}");
        let paths = command.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
        assert!(
            !paths.iter().any(|path| path.contains("secret")),
            "{script}: {paths:?}"
        );
    }

    #[test]
    fn docker_tcp_daemon_defaults_to_2375_with_explicit_override() {
        for raw in [
            vec![
                "-H",
                "tcp://daemon.example",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
            vec!["-Htcp://daemon.example", "run", "-p", "8080:80", "nginx"],
            vec![
                "--host",
                "tcp://daemon.example",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
            vec![
                "--host=tcp://daemon.example",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ],
        ] {
            let analysis = analyze_network(
                "docker",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Listen],
                None,
            );
            assert_eq!(analysis.bind_ports, vec![8080], "{raw:?}");
            assert!(
                analysis.ports.contains(&80),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&2375),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                !analysis.ports.contains(&8080),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert_eq!(
                analysis.domains,
                vec!["daemon.example".to_string()],
                "{raw:?}"
            );
            assert!(analysis
                .targets
                .contains(&"tcp://daemon.example".to_string()));
            assert!(analysis.listen);
        }

        let explicit = analyze_network(
            "docker",
            &[],
            &[],
            &args(&[
                "-H",
                "tcp://daemon.example:1234",
                "run",
                "-p",
                "8080:80",
                "nginx",
            ]),
            &[NetworkOperation::Listen],
            None,
        );
        assert_eq!(explicit.bind_ports, vec![8080]);
        assert!(explicit.ports.contains(&80));
        assert!(explicit.ports.contains(&1234));
        assert!(!explicit.ports.contains(&2375));
        assert!(!explicit.ports.contains(&8080));
        assert_eq!(explicit.domains, vec!["daemon.example".to_string()]);

        let script = "docker -H tcp://daemon.example run -p 8080:80 nginx";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["daemon.example".to_string()],
            "{script}"
        );
        assert!(command.affected_ports().contains(&2375), "{script}");
        assert!(command.affected_ports().contains(&8080), "{script}");
        assert!(command.affected_ports().contains(&80), "{script}");
    }

    #[test]
    fn curl_proto_default_expansion_carries_variables_across_segments() {
        for separator in ["--next", "-:"] {
            let raw = args(&[
                "--variable",
                "proto=https",
                "http://first.example",
                separator,
                "--expand-proto-default",
                "{{proto}}",
                "second.example",
            ]);
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ports.contains(&80),
                "{separator}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&443),
                "{separator}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.domains.contains(&"first.example".to_string()),
                "{separator}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"second.example".to_string()),
                "{separator}: {:?}",
                analysis.domains
            );

            let url_raw = args(&[
                "--variable",
                "proto=https",
                "http://first.example",
                separator,
                "--expand-proto-default",
                "{{proto}}",
                "--url",
                "second.example",
            ]);
            let url_analysis =
                analyze_network("curl", &[], &[], &url_raw, &[NetworkOperation::Send], None);
            assert!(
                url_analysis.ports.contains(&80),
                "{separator}: {:?}",
                url_analysis.ports
            );
            assert!(
                url_analysis.ports.contains(&443),
                "{separator}: {:?}",
                url_analysis.ports
            );
        }
    }

    #[test]
    fn curl_proto_default_is_per_next_segment() {
        let first = "first.example/a";
        let second = "second.example/b";
        for separator in ["--next", "-:"] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&["--proto-default", "https", first, separator, second]),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["first.example".to_string(), "second.example".to_string()],
                "{separator}"
            );
            assert_eq!(
                analysis.targets,
                vec![first.to_string(), second.to_string()],
                "{separator}"
            );
            assert!(
                analysis.ports.contains(&443),
                "{separator}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&80),
                "{separator}: {:?}",
                analysis.ports
            );
        }

        let second_segment = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[first, "--next", "--proto-default", "https", second]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(second_segment.ports, vec![80, 443]);

        let explicit = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--proto-default",
                "https",
                "first.example:8443/a",
                "--next",
                "--proto-default",
                "http",
                "https://second.example/b",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(explicit.ports.contains(&8443), "{:?}", explicit.ports);
        assert!(explicit.ports.contains(&443), "{:?}", explicit.ports);
        assert!(!explicit.ports.contains(&80), "{:?}", explicit.ports);

        for script in [
            "curl --proto-default https first.example/a --next second.example/b",
            "curl --proto-default https first.example/a -: second.example/b",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert!(
                command.affected_ports().contains(&443),
                "{script}: {:?}",
                command.affected_ports()
            );
            assert!(
                command.affected_ports().contains(&80),
                "{script}: {:?}",
                command.affected_ports()
            );
        }
    }

    #[test]
    fn git_scp_path_at_sign_keeps_host_and_port() {
        for remote in [
            "blocked.example:group/project@v2.git",
            "git@blocked.example:group/project@v2.git",
        ] {
            assert_eq!(
                split_scp_remote(remote),
                Some(("blocked.example", "group/project@v2.git")),
                "{remote}"
            );
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &args(&["clone", remote]),
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["blocked.example".to_string()],
                "{remote}: {:?}",
                analysis.domains
            );
            assert_eq!(analysis.ports, vec![22], "{remote}: {:?}", analysis.ports);
            assert!(
                analysis.targets.contains(&remote.to_string()),
                "{remote}: {:?}",
                analysis.targets
            );
        }
    }

    #[test]
    fn git_local_path_slash_before_colon_is_not_an_scp_remote() {
        for local in [
            "team/repo@v1:cache.git",
            "team/repo:cache.git",
            "team/repo@host.example:cache.git",
            "user@team/repo:cache.git",
        ] {
            assert_eq!(split_scp_remote(local), None, "{local}");
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &args(&["clone", local]),
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert!(
                analysis.targets.is_empty(),
                "{local}: {:?}",
                analysis.targets
            );
            assert!(
                analysis.domains.is_empty(),
                "{local}: {:?}",
                analysis.domains
            );
            assert!(analysis.ports.is_empty(), "{local}: {:?}", analysis.ports);
        }

        for (remote, host, path) in [
            ("git@host.example:repo.git", "host.example", "repo.git"),
            ("host.example:repo.git", "host.example", "repo.git"),
            (
                "user@host.example:group/repo.git",
                "host.example",
                "group/repo.git",
            ),
        ] {
            assert_eq!(split_scp_remote(remote), Some((host, path)), "{remote}");
        }

        let script = "git clone team/repo@v1:cache.git";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        let write_targets = command
            .intents
            .iter()
            .find_map(|intent| match intent {
                crate::IntentKind::WriteFiles { targets, .. } => Some(targets.clone()),
                _ => None,
            })
            .expect("clone write targets");
        assert_eq!(
            write_targets,
            vec!["unknown.invalid/unresolved-path".to_string()],
            "{script}"
        );
        assert!(command.network_targets().is_empty(), "{script}");
        assert!(command.network_domains().is_empty(), "{script}");
        assert!(command.affected_ports().is_empty(), "{script}");
    }

    #[test]
    fn curl_accepts_one_to_three_url_separator_slashes() {
        for url in [
            "https:///example.org:8443/report",
            "https:/example.org:8443/report",
            "https://example.org:8443/report",
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&[url]),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["example.org".to_string()],
                "{url}: {:?}",
                analysis.domains
            );
            assert_eq!(analysis.ports, vec![8443], "{url}: {:?}", analysis.ports);
            assert_eq!(
                analysis.targets,
                vec![url.to_string()],
                "{url}: {:?}",
                analysis.targets
            );
        }

        for (url, expected_port) in [
            ("https:///example.org", 443),
            ("https:/example.org/path", 443),
            ("https://example.org/path?next=user@other.example", 443),
            (
                "https:///example.org:8443/path?next=user@other.example",
                8443,
            ),
            ("https:///user:pass@example.org:8443/report", 8443),
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&[url]),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["example.org".to_string()],
                "{url}: {:?}",
                analysis.domains
            );
            assert_eq!(
                analysis.ports,
                vec![expected_port],
                "{url}: {:?}",
                analysis.ports
            );
            assert_eq!(
                analysis.targets,
                vec![url.to_string()],
                "{url}: {:?}",
                analysis.targets
            );
        }

        for raw in [
            vec!["--url", "https:///example.org:8443/report"],
            vec!["--url=https:///example.org:8443/report"],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["example.org".to_string()],
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert_eq!(analysis.ports, vec![8443], "{raw:?}: {:?}", analysis.ports);
            assert_eq!(
                analysis.targets,
                vec!["https:///example.org:8443/report".to_string()],
                "{raw:?}: {:?}",
                analysis.targets
            );
        }

        let proxy = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--proxy",
                "https:///proxy.example:8080",
                "https:///example.org:8443/report",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(proxy.domains.contains(&"proxy.example".to_string()));
        assert!(proxy.domains.contains(&"example.org".to_string()));
        assert!(proxy.ports.contains(&8080), "{:?}", proxy.ports);
        assert!(proxy.ports.contains(&8443), "{:?}", proxy.ports);
        assert!(proxy
            .targets
            .contains(&"https:///proxy.example:8080".to_string()));
        assert!(proxy
            .targets
            .contains(&"https:///example.org:8443/report".to_string()));

        let script = "curl https:///example.org:8443/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["example.org".to_string()],
            "{script}"
        );
        assert!(
            command.affected_ports().contains(&8443),
            "{script}: {:?}",
            command.affected_ports()
        );
        assert!(
            command
                .network_targets()
                .contains(&"https:///example.org:8443/report".to_string()),
            "{script}: {:?}",
            command.network_targets()
        );
    }

    #[test]
    fn other_url_tools_do_not_normalize_curl_slash_separators() {
        for url in [
            "https:///example.org:8443/report",
            "https:/example.org:8443/report",
        ] {
            let analysis = analyze_network(
                "wget",
                &[],
                &[],
                &args(&[url]),
                &[NetworkOperation::Send],
                None,
            );
            assert!(analysis.domains.is_empty(), "{url}: {:?}", analysis.domains);
            assert!(analysis.targets.is_empty(), "{url}: {:?}", analysis.targets);
            assert!(
                !analysis.ports.contains(&8443),
                "{url}: {:?}",
                analysis.ports
            );
        }
    }

    #[test]
    fn explicit_url_schemes_use_scheme_ports_with_explicit_precedence() {
        let ftp = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["ftp://files.example/report"]),
            &[NetworkOperation::Send],
            Some(443),
        );
        assert_eq!(ftp.domains, vec!["files.example".to_string()]);
        assert_eq!(ftp.ports, vec![21]);

        let ftp_explicit = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["ftp://files.example:2121/report"]),
            &[NetworkOperation::Send],
            Some(443),
        );
        assert_eq!(ftp_explicit.ports, vec![2121]);

        let ssh = analyze_network(
            "git",
            &[],
            &[],
            &args(&["clone", "ssh://host.example/project.git"]),
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert_eq!(ssh.domains, vec!["host.example".to_string()]);
        assert_eq!(ssh.ports, vec![22]);

        let ssh_explicit = analyze_network(
            "git",
            &[],
            &[],
            &args(&["clone", "ssh://host.example:2222/project.git"]),
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert_eq!(ssh_explicit.ports, vec![2222]);

        let script = "curl ftp://files.example/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command.affected_ports().contains(&21), "{script}");
        assert!(!command.affected_ports().contains(&443), "{script}");

        let script = "git clone ssh://host.example/project.git";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command.affected_ports().contains(&22), "{script}");
    }

    #[test]
    fn curl_additional_value_options_consume_values_without_hiding_url() {
        let url = "https://files.example/report";
        for raw in [
            vec!["-O", "--curves", "X25519", url],
            vec!["-O", "--curves=X25519", url],
            vec!["-O", "--proxy-capath", "/certs/roots", url],
            vec!["-O", "--proxy-capath=/certs/roots", url],
            vec!["-O", "--proxy-tls13-ciphers", "X25519", url],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["files.example".to_string()],
                "{raw:?}"
            );
            assert_eq!(analysis.ports, vec![443], "{raw:?}");
            assert_eq!(analysis.targets, vec![url.to_string()], "{raw:?}");
        }

        for script in [
            "curl -O --curves X25519 https://files.example/report",
            "curl -O --proxy-capath /certs/roots https://files.example/report",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["files.example".to_string()],
                "{script}"
            );
            assert!(command.affected_ports().contains(&443), "{script}");
            let paths = command.affected_paths();
            assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
            assert!(
                !paths
                    .iter()
                    .any(|path| path == "X25519" || path == "/certs/roots" || path == "roots"),
                "{script}: {paths:?}"
            );
        }
    }

    #[test]
    fn httpie_request_content_options_consume_values() {
        let url = "https://files.example/report";
        for flag in [
            "--raw",
            "--print",
            "-p",
            "--history-print",
            "-P",
            "--style",
            "-s",
            "--format-options",
            "--timeout",
            "--proxy",
            "--verify",
            "--cert",
            "--cert-key",
            "--cert-key-pass",
            "--proxy-cert-key-pass",
            "--ciphers",
            "--ssl",
            "--max-redirects",
            "--session",
            "--session-read-only",
        ] {
            let analysis = analyze_network(
                "http",
                &[],
                &[],
                &args(&[flag, "example.com:8443", url]),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["files.example".to_string()],
                "{flag}"
            );
            assert_eq!(analysis.ports, vec![443], "{flag}: {:?}", analysis.ports);
            assert_eq!(analysis.targets, vec![url.to_string()], "{flag}");
        }

        for script in [
            "http --raw example.com:8443 https://files.example/report",
            "http -p example.com:8443 https://files.example/report",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["files.example".to_string()],
                "{script}: {:?}",
                command.network_domains()
            );
            assert_eq!(
                command.affected_ports(),
                vec![443],
                "{script}: {:?}",
                command.affected_ports()
            );
            assert_eq!(command.network_targets(), vec![url.to_string()], "{script}");
        }
    }

    #[test]
    fn httpie_cert_key_pass_does_not_expose_secret() {
        let allowed = "https://allowed.example";
        for name in ["http", "https", "xh"] {
            for raw in [
                vec![
                    "--cert",
                    "cert.pem",
                    "--cert-key",
                    "key.pem",
                    "--cert-key-pass",
                    "Secret123",
                    allowed,
                ],
                vec![
                    "--cert=cert.pem",
                    "--cert-key=key.pem",
                    "--cert-key-pass=Secret123",
                    allowed,
                ],
            ] {
                let analysis =
                    analyze_network(name, &[], &[], &args(&raw), &[NetworkOperation::Send], None);
                assert_eq!(
                    analysis.domains,
                    vec!["allowed.example".to_string()],
                    "{name} {raw:?}: {:?}",
                    analysis.domains
                );
                assert_eq!(
                    analysis.targets,
                    vec![allowed.to_string()],
                    "{name} {raw:?}"
                );
                assert!(
                    !analysis
                        .targets
                        .iter()
                        .chain(analysis.domains.iter())
                        .any(|value| value.to_ascii_lowercase().contains("secret123")),
                    "{name} {raw:?}: {:?}",
                    analysis.targets
                );
            }

            let proxy = analyze_network(
                name,
                &[],
                &[],
                &args(&["--proxy-cert-key-pass", "Secret123", allowed]),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(proxy.domains, vec!["allowed.example".to_string()]);
            assert_eq!(proxy.targets, vec![allowed.to_string()]);
        }

        let script =
            "http --cert cert.pem --cert-key key.pem --cert-key-pass Secret123 https://allowed.example";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["allowed.example".to_string()],
            "{script}"
        );
        assert_eq!(command.network_targets(), vec![allowed.to_string()]);
        assert!(command.affected_ports().contains(&443));
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("Secret123"), "{script}: {actions}");
        assert!(!actions.contains("secret123"), "{script}: {actions}");
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.to_ascii_lowercase().contains("secret123")),
            "{script}: {:?}",
            command.affected_paths()
        );
    }

    #[test]
    fn git_submodule_add_consumes_branch_and_other_value_options() {
        for option in ["-b", "--branch", "--branch=main", "-bmain"] {
            assert_eq!(
                git_resolve_long_option(Some("submodule"), "--branch")
                    .map(|option| option.takes_value),
                Some(true)
            );
            assert!(git_short_option_takes_value(Some("submodule"), 'b'));
            let mut raw = vec!["submodule", "add"];
            if option.contains('=') || option == "-bmain" {
                raw.push(option);
            } else {
                raw.extend([option, "main"]);
            }
            raw.extend(["https://blocked.example/lib.git", "libs/lib"]);
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["blocked.example".to_string()],
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis
                    .targets
                    .contains(&"https://blocked.example/lib.git".to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert_eq!(analysis.ports, vec![443], "{raw:?}: {:?}", analysis.ports);
            assert!(!analysis.domains.iter().any(|domain| domain == "main"));
        }

        for raw in [
            vec![
                "submodule",
                "add",
                "-b",
                "main",
                "host.example:libs/lib.git",
                "libs/lib",
            ],
            vec![
                "submodule",
                "add",
                "--branch=main",
                "host.example:libs/lib.git",
                "libs/lib",
            ],
            vec![
                "submodule",
                "add",
                "--name",
                "libs/lib",
                "--reference",
                "/srv/git/ref",
                "--depth",
                "1",
                "https://blocked.example/lib.git",
                "libs/lib",
            ],
            vec![
                "submodule",
                "add",
                "--name=libs/lib",
                "--reference=/srv/git/ref",
                "--depth=1",
                "host.example:libs/lib.git",
                "libs/lib",
            ],
        ] {
            let scp = raw.iter().any(|arg| arg.starts_with("host.example:"));
            let source = if scp {
                "host.example:libs/lib.git"
            } else {
                "https://blocked.example/lib.git"
            };
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            let expected_domain = if scp {
                "host.example"
            } else {
                "blocked.example"
            };
            assert_eq!(
                analysis.domains,
                vec![expected_domain.to_string()],
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.targets.contains(&source.to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert_eq!(
                analysis.ports,
                vec![if scp { 22 } else { 443 }],
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(!analysis.targets.iter().any(|target| target == "main"));
            assert!(!analysis.targets.iter().any(|target| target == "libs/lib"));
        }

        let script = "git submodule add -b main https://blocked.example/lib.git libs/lib";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["blocked.example".to_string()],
            "{script}"
        );
        assert!(command
            .network_targets()
            .contains(&"https://blocked.example/lib.git".to_string()));
        assert!(command.affected_ports().contains(&443));
        assert!(!command
            .network_targets()
            .iter()
            .any(|target| target == "main"));
    }

    #[test]
    fn ssh_explicit_uri_port_sets_transport_and_preserves_precedence() {
        assert_eq!(
            ssh_transport_port(&args(&["ssh://host.example:2222"])),
            2222
        );
        assert_eq!(ssh_transport_port(&args(&["ssh://host.example"])), 22);
        assert_eq!(
            ssh_transport_port(&args(&["--", "ssh://host.example:2222"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["-p", "2200", "ssh://host.example:2222"])),
            2200
        );
        assert_eq!(
            ssh_transport_port(&args(&["-o", "Port=2200", "ssh://host.example:2222"])),
            2200
        );
        assert_eq!(
            ssh_transport_port(&args(&["ssh://host.example:2222", "-p", "2200"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["ssh://host.example:2222", "-o", "Port=2200"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["-o", "Port=2222", "-p", "2200", "host.example"])),
            2222
        );
        assert_eq!(
            ssh_transport_port(&args(&["-p", "2200", "-o", "Port=2222", "host.example"])),
            2200
        );

        let uri = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&["ssh://host.example:2222"]),
            &[],
            None,
        );
        assert_eq!(uri.domains, vec!["host.example".to_string()]);
        assert_eq!(uri.ports, vec![2222], "{:?}", uri.ports);
        assert!(uri.targets.contains(&"ssh://host.example:2222".to_string()));

        let default = analyze_network("ssh", &[], &[], &args(&["ssh://host.example"]), &[], None);
        assert_eq!(default.ports, vec![22], "{:?}", default.ports);

        for raw in [
            vec!["-p", "2200", "ssh://host.example:2222"],
            vec!["-o", "Port=2200", "ssh://host.example:2222"],
        ] {
            let overridden = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert_eq!(
                overridden.ports,
                vec![2200],
                "{raw:?}: {:?}",
                overridden.ports
            );
            assert_eq!(overridden.domains, vec!["host.example".to_string()]);
        }

        let jumped = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&["-J", "jump.example:2201", "ssh://host.example:2222"]),
            &[],
            None,
        );
        assert!(jumped.domains.contains(&"jump.example".to_string()));
        assert!(jumped.domains.contains(&"host.example".to_string()));
        assert_eq!(
            jumped.ports.iter().copied().collect::<HashSet<_>>(),
            HashSet::from([2201, 2222]),
            "{:?}",
            jumped.ports
        );

        let forwarded = analyze_network(
            "ssh",
            &[],
            &[],
            &args(&["-L", "8080:remote.example:80", "ssh://host.example:2222"]),
            &[],
            None,
        );
        assert_eq!(forwarded.bind_ports, vec![8080]);
        assert!(forwarded.ports.contains(&80), "{:?}", forwarded.ports);
        assert!(forwarded.ports.contains(&2222), "{:?}", forwarded.ports);
        assert!(!forwarded.ports.contains(&8080), "{:?}", forwarded.ports);
        assert!(forwarded.listen);

        let script = "ssh ssh://host.example:2222";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(command.affected_ports(), vec![2222], "{script}");
        assert_eq!(
            command.network_domains(),
            vec!["host.example".to_string()],
            "{script}"
        );
    }

    #[test]
    fn git_scp_numeric_path_component_is_not_a_port() {
        for remote in [
            "host.example:2026/repo.git",
            "git@host.example:2026/repo.git",
        ] {
            let analysis = analyze_network(
                "git",
                &[],
                &[],
                &args(&["clone", remote]),
                &[NetworkOperation::Send, NetworkOperation::Receive],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["host.example".to_string()],
                "{remote}: {:?}",
                analysis.domains
            );
            assert_eq!(analysis.ports, vec![22], "{remote}: {:?}", analysis.ports);
            assert!(
                analysis.targets.contains(&remote.to_string()),
                "{remote}: {:?}",
                analysis.targets
            );
            assert!(!analysis.ports.contains(&2026));
        }

        let explicit = analyze_network(
            "git",
            &[],
            &[],
            &args(&["clone", "ssh://git@host.example:2222/2026/repo.git"]),
            &[NetworkOperation::Send, NetworkOperation::Receive],
            None,
        );
        assert_eq!(explicit.ports, vec![2222], "{:?}", explicit.ports);
        assert_eq!(explicit.domains, vec!["host.example".to_string()]);

        let other_tool = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["https://host.example:2026/report"]),
            &[NetworkOperation::Send],
            None,
        );
        assert_eq!(other_tool.ports, vec![2026], "{:?}", other_tool.ports);

        let script = "git clone host.example:2026/repo.git";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["host.example".to_string()],
            "{script}"
        );
        assert_eq!(command.affected_ports(), vec![22], "{script}");
        assert!(command.affected_paths().contains(&"repo".to_string()));
    }

    #[test]
    fn curl_missing_value_options_consume_operands() {
        let url = "https://files.example/report";
        for raw in [
            vec!["-O", "--rate", "1/s", url],
            vec!["-O", "--rate=1/s", url],
            vec!["-O", "--proxy-cert-type", "PEM", url],
            vec!["-O", "--proxy-cert-type=PEM", url],
            vec!["-O", "--proxy-key-type", "PEM", url],
            vec!["-O", "--proxy-key-type=PEM", url],
            vec!["-O", "--proxy-pinnedpubkey", "sha256//c2VjcmV0", url],
            vec!["-O", "--proxy-pinnedpubkey=sha256//c2VjcmV0", url],
            vec!["-O", "--parallel-max", "4", url],
            vec!["-O", "--parallel-max=4", url],
            vec!["-O", "--expand-header", "blocked.example:8443", url],
            vec!["-O", "--expand-data", "blocked.example:8443", url],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                analysis.domains,
                vec!["files.example".to_string()],
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert_eq!(analysis.targets, vec![url.to_string()], "{raw:?}");
            assert_eq!(analysis.ports, vec![443], "{raw:?}: {:?}", analysis.ports);
            assert!(!analysis
                .targets
                .iter()
                .chain(analysis.domains.iter())
                .any(|value| value.contains("blocked.example")
                    || value == "PEM"
                    || value.contains("sha256")));
        }

        for script in [
            "curl -O --rate 1/s https://files.example/report",
            "curl -O --proxy-cert-type PEM https://files.example/report",
            "curl -O --proxy-key-type PEM https://files.example/report",
            "curl -O --proxy-pinnedpubkey sha256//c2VjcmV0 https://files.example/report",
            "curl -O --parallel-max 4 https://files.example/report",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["files.example".to_string()],
                "{script}: {:?}",
                command.network_domains()
            );
            assert_eq!(command.affected_ports(), vec![443], "{script}");
            let paths = command.affected_paths();
            assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
            assert_eq!(paths, vec!["report".to_string()], "{script}: {paths:?}");
        }

        let expand_args = args(&["-O", "--expand-header", "blocked.example:8443", url]);
        assert_eq!(
            download_url_candidates("curl", &expand_args),
            vec![url.to_string()]
        );

        let script =
            "curl -o report --expand-header blocked.example:8443 https://files.example/report";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.network_domains(),
            vec!["files.example".to_string()],
            "{script}: {:?}",
            command.network_domains()
        );
        assert_eq!(command.affected_ports(), vec![443], "{script}");
        let paths = command.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
        assert!(
            !paths
                .iter()
                .any(|path| path.contains("blocked.example") || path.contains("8443")),
            "{script}: {paths:?}"
        );
        assert!(
            !command
                .network_targets()
                .iter()
                .any(|target| target.contains("blocked.example")),
            "{script}: {:?}",
            command.network_targets()
        );
    }

    #[test]
    fn docker_dns_opt_alias_consumes_value_before_publication() {
        for raw in [
            vec!["run", "--dns-opt", "ndots:1", "-p", "8080:80", "nginx"],
            vec!["run", "--dns-opt=ndots:1", "-p", "8080:80", "nginx"],
            vec!["run", "--dns-option", "ndots:1", "-p", "8080:80", "nginx"],
        ] {
            let analysis = analyze_network(
                "docker",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Listen],
                None,
            );
            assert_eq!(analysis.bind_ports, vec![8080], "{raw:?}");
            assert_eq!(analysis.ports, vec![80], "{raw:?}: {:?}", analysis.ports);
            assert!(analysis.listen, "{raw:?}");
            assert!(
                !analysis
                    .targets
                    .iter()
                    .chain(analysis.domains.iter())
                    .any(|value| value.contains("ndots")),
                "{raw:?}: {:?} / {:?}",
                analysis.targets,
                analysis.domains
            );
            assert!(
                !analysis.ports.contains(&1),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        let script = "docker run --dns-opt ndots:1 -p 8080:80 nginx";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(command.affected_ports().contains(&8080), "{script}");
        assert!(command.affected_ports().contains(&80), "{script}");
        assert!(!command.affected_ports().contains(&1), "{script}");
        assert!(
            !command
                .network_domains()
                .iter()
                .any(|domain| domain.contains("ndots")),
            "{script}: {:?}",
            command.network_domains()
        );
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("ndots"), "{script}: {actions}");
    }

    #[test]
    fn docker_run_remaining_value_options_do_not_become_image_boundary() {
        for (option, value) in [
            ("--umask", "077"),
            ("--cpu-count", "2"),
            ("--cpu-percent", "50"),
            ("--io-maxbandwidth", "10mb"),
            ("--io-maxiops", "1000"),
            ("--net-alias", "alias.example"),
        ] {
            for raw in [
                vec![
                    "run".to_string(),
                    option.to_string(),
                    value.to_string(),
                    "-p".to_string(),
                    "8080:80".to_string(),
                    "nginx".to_string(),
                ],
                vec![
                    "run".to_string(),
                    format!("{option}={value}"),
                    "-p".to_string(),
                    "8080:80".to_string(),
                    "nginx".to_string(),
                ],
            ] {
                let refs: Vec<&str> = raw.iter().map(String::as_str).collect();
                let analysis = analyze_network(
                    "docker",
                    &[],
                    &[],
                    &args(&refs),
                    &[NetworkOperation::Listen],
                    None,
                );
                assert_eq!(analysis.bind_ports, vec![8080], "{raw:?}");
                assert_eq!(analysis.ports, vec![80], "{raw:?}: {:?}", analysis.ports);
                assert!(analysis.listen, "{raw:?}");
                assert!(
                    !analysis
                        .targets
                        .iter()
                        .chain(analysis.domains.iter())
                        .any(|candidate| {
                            candidate.as_str() == value || candidate.contains(value)
                        }),
                    "{raw:?}: {:?} / {:?}",
                    analysis.targets,
                    analysis.domains
                );
            }

            for raw in [
                vec![
                    "run".to_string(),
                    option.to_string(),
                    value.to_string(),
                    "nginx".to_string(),
                    "-p".to_string(),
                    "9090:90".to_string(),
                ],
                vec![
                    "run".to_string(),
                    format!("{option}={value}"),
                    "nginx".to_string(),
                    "-p".to_string(),
                    "9090:90".to_string(),
                ],
            ] {
                let refs: Vec<&str> = raw.iter().map(String::as_str).collect();
                let analysis = analyze_network(
                    "docker",
                    &[],
                    &[],
                    &args(&refs),
                    &[NetworkOperation::Listen],
                    None,
                );
                assert!(
                    analysis.bind_ports.is_empty(),
                    "{raw:?}: {:?}",
                    analysis.bind_ports
                );
                assert!(analysis.ports.is_empty(), "{raw:?}: {:?}", analysis.ports);
            }
        }

        for script in [
            "docker run --umask 077 -p 8080:80 nginx",
            "docker run --cpu-count 2 -p 8080:80 nginx",
            "docker run --cpu-percent 50 -p 8080:80 nginx",
            "docker run --io-maxbandwidth 10mb -p 8080:80 nginx",
            "docker run --io-maxiops 1000 -p 8080:80 nginx",
            "docker run --net-alias alias.example -p 8080:80 nginx",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            let ports = command.affected_ports();
            assert!(ports.contains(&8080), "{script}: {ports:?}");
            assert!(ports.contains(&80), "{script}: {ports:?}");
            assert!(
                !command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == "alias.example"),
                "{script}: {:?}",
                command.network_domains()
            );
        }
    }

    #[test]
    fn curl_expand_options_route_through_ordinary_handlers() {
        for raw in [
            vec!["--expand-url", "https://blocked.example:8443/report"],
            vec!["--expand-url=https://blocked.example:8443/report"],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                analysis.domains.contains(&"blocked.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis
                    .targets
                    .contains(&"https://blocked.example:8443/report".to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        for raw in [
            vec![
                "-O",
                "--expand-proxy",
                "http://s3cr3t:p4ss@proxy.example:8080",
                "https://files.example/report",
            ],
            vec![
                "-O",
                "--expand-proxy=http://s3cr3t:p4ss@proxy.example:8080",
                "https://files.example/report",
            ],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                analysis.domains.contains(&"proxy.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(analysis.domains.contains(&"files.example".to_string()));
            assert!(
                analysis.ports.contains(&8080),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis.ports.contains(&443));
            assert!(analysis
                .targets
                .iter()
                .any(|target| target.contains("proxy.example")));
        }

        for script in [
            "curl -O --expand-proxy http://s3cr3t:p4ss@proxy.example:8080 https://files.example/report",
            "curl -O --expand-proxy=http://s3cr3t:p4ss@proxy.example:8080 https://files.example/report",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert!(
                command
                    .network_domains()
                    .contains(&"proxy.example".to_string()),
                "{script}"
            );
            assert!(command.affected_ports().contains(&8080), "{script}");
            let paths = command.affected_paths();
            assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
            assert!(
                !paths
                    .iter()
                    .any(|path| path.contains("s3cr3t") || path.contains("p4ss")),
                "{script}: {paths:?}"
            );
            let actions = command.describe_actions().join(" ");
            assert!(!actions.contains("s3cr3t"), "{script}: {actions}");
            assert!(!actions.contains("p4ss"), "{script}: {actions}");
            assert!(actions.contains("proxy.example"), "{script}: {actions}");
        }

        for raw in [
            vec![
                "--expand-doh-url",
                "https://doh.example:8443/dns-query",
                "https://files.example/report",
            ],
            vec![
                "--expand-doh-url=https://doh.example:8443/dns-query",
                "https://files.example/report",
            ],
        ] {
            let analysis = analyze_network(
                "curl",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Send],
                None,
            );
            assert!(
                analysis.domains.contains(&"doh.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(analysis
                .targets
                .contains(&"https://doh.example:8443/dns-query".to_string()));
        }

        let resolve = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--expand-resolve",
                "allowed.example:443:blocked.example",
                "https://allowed.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(resolve.domains.contains(&"blocked.example".to_string()));
        assert!(resolve.targets.contains(&"blocked.example".to_string()));

        let dns = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--expand-dns-servers",
                "192.0.2.53:5353",
                "https://files.example/report",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(dns.ip_addresses.contains(&"192.0.2.53".to_string()));
        assert!(dns.ports.contains(&5353), "{:?}", dns.ports);

        for script in [
            "curl -O --expand-url https://blocked.example:8443/report",
            "curl -O --expand-url=https://blocked.example:8443/report",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert!(
                command
                    .network_domains()
                    .contains(&"blocked.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&8443),
                "{script}: {:?}",
                command.affected_ports()
            );
            assert!(
                command.affected_paths().contains(&"report".to_string()),
                "{script}: {:?}",
                command.affected_paths()
            );
        }
    }

    #[test]
    fn ssh_quoted_config_values_are_normalized_and_preserve_uri_precedence() {
        for raw in [
            vec!["-o", "HostName=\"host.example\"", "bastion.example"],
            vec!["-o", "HostName \"host.example\"", "bastion.example"],
            vec!["-oHostName=\"host.example\"", "bastion.example"],
        ] {
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert!(
                analysis.domains.contains(&"host.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(analysis.domains.contains(&"bastion.example".to_string()));
            assert!(
                analysis.targets.contains(&"host.example".to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert_eq!(analysis.ports, vec![22], "{raw:?}: {:?}", analysis.ports);
        }

        for (raw, port) in [
            (vec!["-o", "Port=\"2222\"", "bastion.example"], 2222),
            (vec!["-o", "Port \"2222\"", "bastion.example"], 2222),
            (vec!["-oPort=\"2222\"", "bastion.example"], 2222),
            (
                vec![
                    "-o",
                    "HostName=\"actual.example\"",
                    "-o",
                    "Port=\"2222\"",
                    "bastion.example",
                ],
                2222,
            ),
        ] {
            assert_eq!(ssh_transport_port(&args(&raw)), port, "{raw:?}");
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert_eq!(analysis.ports, vec![port], "{raw:?}: {:?}", analysis.ports);
        }

        let config_over_uri = args(&["-o", "Port=\"2200\"", "ssh://host.example:2222"]);
        assert_eq!(ssh_transport_port(&config_over_uri), 2200);
        let analysis = analyze_network("ssh", &[], &[], &config_over_uri, &[], None);
        assert_eq!(analysis.ports, vec![2200], "{:?}", analysis.ports);
        assert!(!analysis.ports.contains(&2222), "{:?}", analysis.ports);

        let flag_over_config_and_uri = args(&[
            "-p",
            "2300",
            "-o",
            "Port=\"2200\"",
            "ssh://host.example:2222",
        ]);
        assert_eq!(ssh_transport_port(&flag_over_config_and_uri), 2300);
        let analysis = analyze_network("ssh", &[], &[], &flag_over_config_and_uri, &[], None);
        assert_eq!(analysis.ports, vec![2300], "{:?}", analysis.ports);
        assert!(!analysis.ports.contains(&2200), "{:?}", analysis.ports);
        assert!(!analysis.ports.contains(&2222), "{:?}", analysis.ports);

        for script in [
            "ssh -o 'HostName=\"host.example\"' -o 'Port=\"2222\"' bastion.example",
            "ssh -o 'HostName \"host.example\"' -o 'Port \"2222\"' bastion.example",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert!(
                command
                    .network_domains()
                    .contains(&"host.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"bastion.example".to_string()),
                "{script}"
            );
            assert_eq!(
                command.affected_ports(),
                vec![2222],
                "{script}: {:?}",
                command.affected_ports()
            );
        }
    }

    #[test]
    fn ssh_quoted_forward_options_tokenize_bind_destination_and_transport() {
        let raw = args(&[
            "-o",
            "LocalForward \"8080\" \"db.example:5432\"",
            "bastion.example",
        ]);
        assert_eq!(ssh_transport_port(&raw), 22);
        let (bind, remote, hosts) = ssh_forward_ports(&raw);
        assert_eq!(bind, vec![8080]);
        assert_eq!(remote, vec![5432]);
        assert_eq!(hosts, vec!["db.example".to_string()]);

        let analysis = analyze_network("ssh", &[], &[], &raw, &[], None);
        assert_eq!(analysis.bind_ports, vec![8080]);
        assert_eq!(
            analysis.ports.iter().copied().collect::<HashSet<_>>(),
            HashSet::from([22, 5432]),
            "{:?}",
            analysis.ports
        );
        assert!(analysis.domains.contains(&"db.example".to_string()));
        assert!(analysis.domains.contains(&"bastion.example".to_string()));
        assert!(analysis.targets.contains(&"db.example".to_string()));
        assert!(analysis.targets.contains(&"bastion.example".to_string()));
        assert!(!analysis.targets.iter().any(|target| target.contains('"')));
        assert!(!analysis.domains.iter().any(|domain| domain.contains('"')));
        assert!(analysis.listen);

        let remote_quoted = args(&[
            "-o",
            "RemoteForward \"9000\" \"localhost:22\"",
            "bastion.example",
        ]);
        let (bind, remote, hosts) = ssh_forward_ports(&remote_quoted);
        assert_eq!(bind, vec![9000]);
        assert_eq!(remote, vec![22]);
        assert_eq!(hosts, vec!["localhost".to_string()]);
        let analysis = analyze_network("ssh", &[], &[], &remote_quoted, &[], None);
        assert_eq!(analysis.bind_ports, vec![9000]);
        assert!(analysis.ports.contains(&22));
        assert!(analysis.listen);

        let dynamic_quoted = args(&["-o", "DynamicForward \"1080\"", "bastion.example"]);
        let analysis = analyze_network("ssh", &[], &[], &dynamic_quoted, &[], None);
        assert_eq!(analysis.bind_ports, vec![1080]);
        assert_eq!(analysis.ports, vec![22]);
        assert!(analysis.listen);

        let script = "ssh -o 'LocalForward \"8080\" \"db.example:5432\"' bastion.example";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(
            command.affected_ports().into_iter().collect::<HashSet<_>>(),
            HashSet::from([22, 5432, 8080]),
            "{script}"
        );
        assert!(
            command
                .network_domains()
                .contains(&"db.example".to_string()),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command
                .network_domains()
                .contains(&"bastion.example".to_string()),
            "{script}"
        );
        assert!(command
            .network_targets()
            .iter()
            .all(|target| !target.contains('"')));
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains('"'), "{script}: {actions}");
    }

    #[test]
    fn docker_missing_option_operands_do_not_panic() {
        for raw in [
            vec!["run", "--name"],
            vec!["run", "-p"],
            vec!["run", "--publish"],
            vec!["run", "--host"],
            vec!["run", "-H"],
            vec!["run", "--volume"],
            vec!["run", "--network"],
            vec!["--host"],
            vec!["run", "--name", "image"],
        ] {
            let publication = docker_run_publication(&args(&raw));
            assert!(publication.bind.is_empty(), "{raw:?}");
            assert!(publication.remote.is_empty(), "{raw:?}");
            let analysis = analyze_network(
                "docker",
                &[],
                &[],
                &args(&raw),
                &[NetworkOperation::Listen],
                None,
            );
            assert!(
                analysis.bind_ports.is_empty(),
                "{raw:?}: {:?}",
                analysis.bind_ports
            );
        }

        for script in [
            "docker run --name",
            "docker run -p",
            "docker run --publish",
            "docker run --host",
            "docker run -H",
            "docker run --volume",
            "docker run --network",
        ] {
            let syntax =
                abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
            let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
            let command = &lowered.intents[0];
            assert!(
                command.affected_ports().is_empty(),
                "{script}: {:?}",
                command.affected_ports()
            );
        }
    }

    #[test]
    fn ssh_repeated_port_specifications_keep_first_obtained_value() {
        for (raw, expected) in [
            (
                vec!["-o", "Port=2222", "-o", "Port=2200", "bastion.example"],
                2222,
            ),
            (vec!["-oPort=2222", "-oPort=2200", "bastion.example"], 2222),
            (
                vec![
                    "-o",
                    "Port=\"2222\"",
                    "-o",
                    "Port=\"2200\"",
                    "bastion.example",
                ],
                2222,
            ),
            (
                vec!["-o", "Port 2222", "-o", "Port 2200", "bastion.example"],
                2222,
            ),
            (
                vec!["-o", "Port=2222", "-oPort=2200", "bastion.example"],
                2222,
            ),
            (vec!["-p", "2222", "-p", "2200", "bastion.example"], 2222),
            (vec!["-p2222", "-p2200", "bastion.example"], 2222),
            (vec!["-p", "2222", "-p2200", "bastion.example"], 2222),
            (
                vec!["bastion.example", "-p", "2222", "-p", "2200", "echo", "hi"],
                2222,
            ),
            (
                vec!["-p", "2222", "-o", "Port=2200", "bastion.example"],
                2222,
            ),
            (
                vec!["-o", "Port=2222", "-p", "2200", "bastion.example"],
                2222,
            ),
            (
                vec!["-p", "2200", "-o", "Port=2222", "bastion.example"],
                2200,
            ),
            (
                vec!["-o", "Port=\"2222\"", "-p", "2200", "bastion.example"],
                2222,
            ),
            (vec!["-o", "Port=2200", "ssh://host.example:2222"], 2200),
            (vec!["ssh://host.example:2222", "-o", "Port=2200"], 2222),
            (
                vec![
                    "-o",
                    "Port=2222",
                    "-o",
                    "Port=2200",
                    "ssh://host.example:3333",
                ],
                2222,
            ),
            (vec!["-p", "2200", "ssh://host.example:2222"], 2200),
            (vec!["ssh://host.example:2222", "-p", "2200"], 2222),
        ] {
            assert_eq!(ssh_transport_port(&args(&raw)), expected, "{raw:?}");
            let analysis = analyze_network("ssh", &[], &[], &args(&raw), &[], None);
            assert_eq!(
                analysis.ports,
                vec![expected],
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        let script = "ssh -o 'Port=\"2222\"' -o 'Port=\"2200\"' bastion.example";
        let syntax =
            abalone_syntax::parse_script(script, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert_eq!(command.affected_ports(), vec![2222], "{script}");
    }

    #[test]
    fn ssh_log_targets_extract_client_logging_and_ignore_remote_commands() {
        assert_eq!(
            ssh_log_targets(&args(&["-E", "session.log", "host.example"])),
            vec!["session.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&["-Esession.log", "host.example"])),
            vec!["session.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&["-NE", "session.log", "host.example"])),
            vec!["session.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&[
                "-E",
                "session.log",
                "-E",
                "session.log",
                "host.example"
            ])),
            vec!["session.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&[
                "-E",
                "first.log",
                "-E",
                "second.log",
                "host.example"
            ])),
            vec!["second.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&["-E", "first.log", "-Esecond.log", "host.example"])),
            vec!["second.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&[
                "-NEfirst.log",
                "-o",
                "LogLevel=DEBUG",
                "-Esession.log",
                "host.example"
            ])),
            vec!["session.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&[
                "-o",
                "LogLevel=DEBUG",
                "-E",
                "session.log",
                "host.example"
            ])),
            vec!["session.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&["-o", "-E", "host.example"])),
            Vec::<String>::new()
        );
        assert_eq!(
            ssh_log_targets(&args(&[
                "-E",
                "first.log",
                "-E",
                "second.log",
                "host.example",
                "echo",
                "-E",
                "remote.log"
            ])),
            vec!["second.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&[
                "-E",
                "session.log",
                "host.example",
                "echo",
                "-E",
                "remote.log"
            ])),
            vec!["session.log".to_string()]
        );
        assert!(ssh_log_targets(&args(&["host.example", "echo", "-E", "remote.log"])).is_empty());
        assert!(
            ssh_log_targets(&args(&["host.example", "echo", "hi", "-E", "remote.log"])).is_empty()
        );
        assert!(ssh_log_targets(&args(&["-E"])).is_empty());
        assert_eq!(
            ssh_log_targets(&args(&["-E", "session.log", "--", "host.example"])),
            vec!["session.log".to_string()]
        );
        assert_eq!(
            ssh_log_targets(&args(&[
                "-E",
                "first.log",
                "-E",
                "second.log",
                "--",
                "host.example",
                "-E",
                "remote.log"
            ])),
            vec!["second.log".to_string()]
        );
    }

    #[test]
    fn dig_dns_operands_preserve_order_and_deduplicate_many_hosts() {
        let mut raw_args = Vec::new();
        let mut expected_targets = Vec::new();
        let mut dns_targets = Vec::new();
        let mut expected_domains = Vec::new();
        let mut expected_ips = Vec::new();

        for index in 0..160 {
            let domain = format!("query{index}.example");
            let raw_variant = format!("QUERY{index}.Example.");
            let server = format!("ns{index}.example");
            let ip = format!("192.0.2.{}", index + 1);

            raw_args.push(domain.clone());
            dns_targets.push(domain.clone());
            expected_domains.push(domain.clone());

            raw_args.push(raw_variant.clone());
            dns_targets.push(raw_variant);

            raw_args.push(format!("@{server}"));
            dns_targets.push(server.clone());
            expected_domains.push(server.clone());

            raw_args.push(format!("@{server}"));

            raw_args.push(ip.clone());
            expected_targets.push(ip.clone());
            expected_ips.push(ip.clone());

            raw_args.push(format!("@{ip}"));

            // Repeat the earliest query name to exercise non-adjacent dedup.
            raw_args.push(domain);
        }
        // Bare IP literals are collected before the DNS operand pass.
        expected_targets.extend(dns_targets);

        let analysis = analyze_network(
            "dig",
            &[],
            &[],
            &raw_args,
            &[NetworkOperation::Resolve],
            Some(53),
        );

        assert_eq!(analysis.targets, expected_targets);
        assert_eq!(analysis.domains, expected_domains);
        assert_eq!(analysis.ip_addresses, expected_ips);
        assert_eq!(analysis.ports, vec![53]);
    }

    #[test]
    fn network_operations_and_ports_deduplicate_many_inputs_in_order() {
        let operations = analyze_network(
            "custom",
            &[],
            &[],
            &[],
            &[
                NetworkOperation::Send,
                NetworkOperation::Receive,
                NetworkOperation::Send,
                NetworkOperation::Resolve,
                NetworkOperation::Receive,
            ],
            None,
        );
        assert_eq!(
            operations.operations,
            vec![
                NetworkOperation::Send,
                NetworkOperation::Receive,
                NetworkOperation::Resolve
            ]
        );

        const DISTINCT: usize = 2_000;
        let mut raw = Vec::new();
        let mut expected_bind = Vec::new();
        let mut expected_remote = Vec::new();
        for index in 0..DISTINCT {
            let bind = 10_000 + index as u16;
            let remote = 20_000 + index as u16;
            raw.push("-L".to_string());
            raw.push(format!("127.0.0.1:{bind}:db.example:{remote}"));
            expected_bind.push(bind);
            expected_remote.push(remote);
        }
        for index in (0..DISTINCT).step_by(67) {
            let bind = 10_000 + index as u16;
            let remote = 20_000 + index as u16;
            raw.push("-L".to_string());
            raw.push(format!("127.0.0.1:{bind}:db.example:{remote}"));
        }
        raw.push("bastion.example".to_string());

        let analysis = analyze_network("ssh", &[], &[], &raw, &[], None);
        assert!(analysis.listen);
        assert_eq!(analysis.bind_ports, expected_bind);
        expected_remote.push(22);
        assert_eq!(analysis.ports, expected_remote);
        assert_eq!(analysis.operations, vec![NetworkOperation::Listen]);
    }
}
