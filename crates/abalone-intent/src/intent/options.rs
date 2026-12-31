use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use super::*;

pub(super) struct InstallParse {
    pub(super) flags: Vec<String>,
    pub(super) operands: Vec<String>,
    pub(super) directory: bool,
    pub(super) target_directory: Option<String>,
    pub(super) stripping: bool,
    pub(super) strip_programs: Vec<String>,
}

fn looks_like_install_mode(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value.chars().all(|ch| ('0'..='7').contains(&ch)) {
        return true;
    }
    value.split(',').all(|clause| {
        let mut chars = clause.chars().peekable();
        if chars.peek().is_none() {
            return false;
        }
        while matches!(chars.peek(), Some('u' | 'g' | 'o' | 'a')) {
            chars.next();
        }
        match chars.next() {
            Some('-' | '+' | '=') => {}
            _ => return false,
        }
        chars.all(|ch| matches!(ch, 'r' | 'w' | 'x' | 'X' | 's' | 't' | 'u' | 'g' | 'o'))
    })
}

/// Project positional operands for transfer clients (`scp`, `sftp`, `rsync`),
/// excluding values consumed by transport options so they are not reported as
/// file or network targets or unresolved positional evidence.
pub(super) fn project_transfer_operands(name: &str, raw_args: &[String]) -> Vec<String> {
    crate::network::transfer_operand_args(name, raw_args)
}

/// Operand-aware parsing for GNU `install` options and operands.
///
/// Value-taking options are consumed without exposing their values as
/// positional operands or synthesizing short flags from attached values.
pub(super) fn parse_install_args(raw_args: &[String]) -> InstallParse {
    let mut flags = Vec::new();
    let mut operands = Vec::new();
    let mut directory = false;
    let mut target_directory = None;
    let mut stripping = false;
    let mut strip_programs = Vec::new();
    let mut strip_programs_seen = HashSet::new();
    let mut end_options = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if end_options {
            operands.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            end_options = true;
            i += 1;
            continue;
        }
        if arg == "-" || !arg.starts_with('-') {
            operands.push(arg.clone());
            i += 1;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline_value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            flags.push(format!("--{name}"));
            if name == "directory" {
                directory = true;
                i += 1;
                continue;
            }
            if name == "strip" {
                stripping = true;
                i += 1;
                continue;
            }
            let takes_value = matches!(
                name,
                "group" | "mode" | "owner" | "suffix" | "target-directory" | "strip-program"
            );
            if takes_value {
                let value = if let Some(value) = inline_value {
                    Some(value.to_string())
                } else if let Some(value) = raw_args.get(i + 1) {
                    i += 1;
                    Some(value.clone())
                } else {
                    None
                };
                if name == "target-directory" {
                    if let Some(value) = value {
                        target_directory = Some(value);
                    }
                } else if name == "strip-program" {
                    if let Some(value) = value {
                        if !value.is_empty() && !strip_programs_seen.contains(&value) {
                            strip_programs_seen.insert(value.clone());
                            strip_programs.push(value);
                        }
                    }
                }
            }
            i += 1;
            continue;
        }
        flags.push(arg.clone());
        let cluster = &arg[1..];
        let mut consumes_next = false;
        let mut offset = 0usize;
        while offset < cluster.len() {
            let ch = cluster[offset..].chars().next().unwrap_or_default();
            let ch_len = ch.len_utf8();
            offset += ch_len;
            flags.push(format!("-{ch}"));
            if ch == 's' {
                stripping = true;
            }
            if ch == 'd' {
                directory = true;
                continue;
            }
            if matches!(ch, 'g' | 'm' | 'o' | 'S' | 't') {
                let rest = &cluster[offset..];
                if !rest.is_empty() {
                    if ch == 't' {
                        target_directory = Some(rest.to_string());
                    }
                } else {
                    let mut take_next = true;
                    if ch == 'm' && offset > ch_len && directory {
                        if let Some(next) = raw_args.get(i + 1) {
                            if !looks_like_install_mode(next) {
                                take_next = false;
                            }
                        }
                    }
                    if take_next {
                        if let Some(next) = raw_args.get(i + 1) {
                            if ch == 't' {
                                target_directory = Some(next.clone());
                            }
                            consumes_next = true;
                        }
                    }
                }
                break;
            }
        }
        i += if consumes_next { 2 } else { 1 };
    }
    InstallParse {
        flags,
        operands,
        directory,
        target_directory,
        stripping,
        strip_programs,
    }
}

/// `split [options] [input [prefix]]` and `csplit [options] input pattern...`
/// each read only the first operand. Consume option values before selecting it:
/// a prefix, suffix format, line count or boundary pattern is not a read path.
/// Preserve conservative positional writes, including csplit's option prefix.
pub(super) fn split_file_targets(
    name: &str,
    raw_args: &[String],
    positional: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut uncertain = false;
    let mut end_options = false;
    let mut index = 0;
    let mut targets = Vec::new();
    let mut input_seen = false;
    let mut writes = positional.to_vec();
    while let Some(arg) = raw_args.get(index) {
        if !end_options && arg == "--" {
            end_options = true;
            index += 1;
            continue;
        }
        if end_options || arg == "-" || !arg.starts_with('-') {
            if !input_seen && arg != "-" {
                targets.push(arg.clone());
            }
            input_seen = true;
            // GNU permits options after operands; continue without treating
            // later prefixes or csplit patterns as additional input files.
            index += 1;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (option, attached) = long
                .split_once('=')
                .map_or((long, None), |(option, value)| (option, Some(value)));
            let takes_value = if name == "split" {
                matches!(
                    option,
                    "suffix-length"
                        | "bytes"
                        | "line-bytes"
                        | "lines"
                        | "number"
                        | "separator"
                        | "filter"
                        | "additional-suffix"
                )
            } else {
                matches!(option, "prefix" | "suffix-format" | "digits")
            };
            let known_flag = if name == "split" {
                matches!(
                    option,
                    "numeric-suffixes"
                        | "hex-suffixes"
                        | "elide-empty-files"
                        | "unbuffered"
                        | "verbose"
                        | "help"
                        | "version"
                )
            } else {
                matches!(
                    option,
                    "keep-files"
                        | "quiet"
                        | "silent"
                        | "elide-empty-files"
                        | "suppress-matched"
                        | "help"
                        | "version"
                )
            };
            uncertain |= !takes_value && !known_flag;
            uncertain |= takes_value && attached.is_none() && index + 1 == raw_args.len();
            if name == "csplit" && option == "prefix" {
                if let Some(prefix) =
                    attached.or_else(|| raw_args.get(index + 1).map(String::as_str))
                {
                    if !writes.iter().any(|target| target == prefix) {
                        writes.push(prefix.to_string());
                    }
                }
            }
            index += if takes_value && attached.is_none() {
                2
            } else {
                1
            };
            continue;
        }
        let cluster = &arg[1..];
        // Historical BSD/GNU split accepts a line count as `-123`.
        if name == "split" && cluster.chars().all(|ch| ch.is_ascii_digit()) {
            index += 1;
            continue;
        }
        let mut consumes_next = false;
        for (offset, ch) in cluster.char_indices() {
            let rest = &cluster[offset + ch.len_utf8()..];
            let takes_value = if name == "split" {
                matches!(ch, 'a' | 'b' | 'C' | 'l' | 'n' | 'p' | 't')
            } else {
                matches!(ch, 'b' | 'f' | 'n')
            };
            if takes_value {
                consumes_next = rest.is_empty();
                uncertain |= consumes_next && index + 1 == raw_args.len();
                if name == "csplit" && ch == 'f' {
                    let prefix = if rest.is_empty() {
                        raw_args.get(index + 1).map(String::as_str)
                    } else {
                        Some(rest)
                    };
                    if let Some(prefix) = prefix {
                        if !writes.iter().any(|target| target == prefix) {
                            writes.push(prefix.to_string());
                        }
                    }
                }
                break;
            }
            let known_flag = if name == "split" {
                matches!(ch, 'c' | 'd' | 'e' | 'u' | 'x')
            } else {
                matches!(ch, 'k' | 's' | 'z')
            };
            uncertain |= !known_flag;
            // GNU numeric/hex suffix starts, when present, are attached.
            if name == "split"
                && matches!(ch, 'd' | 'x')
                && !rest.is_empty()
                && rest.chars().all(|ch| ch.is_ascii_hexdigit())
            {
                break;
            }
        }
        index += if consumes_next { 2 } else { 1 };
    }
    if uncertain {
        targets.push(UNRESOLVED_FILE_TARGET.to_string());
    }
    (targets, writes)
}

fn sort_short_option_takes_value(name: &str, ch: char) -> bool {
    match name {
        "sort" => matches!(ch, 'k' | 't' | 'S' | 'T' | 'y'),
        "shuf" => matches!(ch, 'i' | 'n'),
        _ => false,
    }
}

fn sort_long_option_takes_value(name: &str, flag: &str) -> bool {
    match name {
        "sort" => matches!(
            flag,
            "key"
                | "field-separator"
                | "buffer-size"
                | "temporary-directory"
                | "batch-size"
                | "files0-from"
                | "compress-program"
                | "random-source"
                | "parallel"
                | "sort"
        ),
        "shuf" => matches!(flag, "input-range" | "head-count" | "random-source"),
        _ => false,
    }
}

pub(super) fn rewrite_output_targets(
    name: &str,
    raw_args: &[String],
    positional: &[String],
) -> Vec<String> {
    let mut targets = Vec::new();
    let mut targets_seen = HashSet::new();
    match name {
        "sort" | "shuf" => {
            let mut i = 0;
            while i < raw_args.len() {
                let arg = &raw_args[i];
                if arg == "--" {
                    break;
                }
                if let Some(long) = arg.strip_prefix("--") {
                    let (flag, inline) = match long.split_once('=') {
                        Some((flag, value)) => (flag, Some(value)),
                        None => (long, None),
                    };
                    if flag == "output" {
                        if let Some(value) = inline {
                            push_unique_string(&mut targets, &mut targets_seen, value);
                            i += 1;
                        } else {
                            if let Some(value) = raw_args.get(i + 1) {
                                push_unique_string(&mut targets, &mut targets_seen, value);
                            }
                            i += 2;
                        }
                        continue;
                    }
                    if inline.is_none() && sort_long_option_takes_value(name, flag) {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if arg.starts_with('-') && arg != "-" {
                    let cluster = &arg[1..];
                    let mut offset = 0usize;
                    let mut consumes_next = false;
                    while offset < cluster.len() {
                        let ch = cluster[offset..].chars().next().unwrap_or_default();
                        let next_offset = offset + ch.len_utf8();
                        if ch == 'o' {
                            let rest = &cluster[next_offset..];
                            if rest.is_empty() {
                                if let Some(value) = raw_args.get(i + 1) {
                                    push_unique_string(&mut targets, &mut targets_seen, value);
                                    consumes_next = true;
                                }
                            } else {
                                push_unique_string(&mut targets, &mut targets_seen, rest);
                            }
                            break;
                        }
                        if sort_short_option_takes_value(name, ch) {
                            let rest = &cluster[next_offset..];
                            if rest.is_empty() && raw_args.get(i + 1).is_some() {
                                consumes_next = true;
                            }
                            break;
                        }
                        offset = next_offset;
                    }
                    i += if consumes_next { 2 } else { 1 };
                    continue;
                }
                i += 1;
            }
        }
        "uniq" if positional.len() >= 2 => {
            if let Some(output) = positional.last() {
                if output != "-" {
                    push_unique_string(&mut targets, &mut targets_seen, output);
                }
            }
        }
        "flake8" | "pylint" | "mypy" | "bandit" | "checkov" | "tfsec" | "tflint"
        | "ansible-lint" | "infracost" => {
            let options: &[&str] = match name {
                "flake8" | "tflint" => &["--output-file"],
                "pylint" => &["--output"],
                "mypy" => &[
                    "--cache-dir",
                    "--junit-xml",
                    "--html-report",
                    "--xml-report",
                    "--txt-report",
                    "--any-exprs-report",
                    "--linecount-report",
                    "--linecoverage-report",
                    "--lineprecision-report",
                    "--cobertura-xml-report",
                    "--xslt-html-report",
                    "--xslt-txt-report",
                ],
                "bandit" => &["--output"],
                "checkov" => &["--output-file-path"],
                "tfsec" => &["--out"],
                "ansible-lint" => &["--sarif-file"],
                "infracost" => &["--out-file"],
                _ => &[],
            };
            if name == "ansible-lint" && raw_args.iter().any(|arg| arg == "--generate-ignore") {
                push_unique_string(&mut targets, &mut targets_seen, ".ansible-lint-ignore");
            }
            if name == "ansible-lint"
                && raw_args
                    .iter()
                    .any(|arg| arg == "--fix" || arg.starts_with("--fix="))
            {
                let mut added = false;
                let mut i = 0usize;
                while i < raw_args.len() {
                    let arg = &raw_args[i];
                    if arg == "--" {
                        for target in &raw_args[i + 1..] {
                            push_unique_string(&mut targets, &mut targets_seen, target);
                            added = true;
                        }
                        break;
                    }
                    let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
                    if flag == "--exclude" {
                        if arg.contains('=') {
                            i += 1;
                        } else {
                            i += 1;
                            while i < raw_args.len() && !raw_args[i].starts_with('-') {
                                i += 1;
                            }
                        }
                        continue;
                    }
                    if matches!(
                        flag,
                        "--sarif-file"
                            | "--config-file"
                            | "-c"
                            | "-x"
                            | "--profile"
                            | "--project-dir"
                            | "--format"
                            | "-f"
                            | "--skip-list"
                            | "--tags"
                            | "--warn-list"
                            | "--enable-list"
                            | "-t"
                            | "-w"
                    ) {
                        i += if arg.contains('=') { 1 } else { 2 };
                        continue;
                    }
                    if arg.starts_with('-') && arg != "-" {
                        i += 1;
                        continue;
                    }
                    push_unique_string(&mut targets, &mut targets_seen, arg);
                    added = true;
                    i += 1;
                }
                if !added {
                    push_unique_string(&mut targets, &mut targets_seen, UNRESOLVED_FILE_TARGET);
                }
            }
            let short_output = name == "bandit";
            let literal_dash = matches!(name, "mypy" | "flake8" | "pylint");
            let mut i = 0usize;
            while i < raw_args.len() {
                let arg = &raw_args[i];
                if arg == "--" {
                    break;
                }
                if name == "pylint" {
                    let (value, consumed): (Option<&str>, usize) =
                        if arg == "--output-format" || arg == "-f" {
                            (raw_args.get(i + 1).map(String::as_str), 2)
                        } else if let Some(value) = arg.strip_prefix("--output-format=") {
                            (Some(value), 1)
                        } else if let Some(value) = arg.strip_prefix("-f") {
                            if !value.is_empty() {
                                (Some(value), 1)
                            } else {
                                (None, 0)
                            }
                        } else {
                            (None, 0)
                        };
                    if consumed > 0 {
                        if let Some(value) = value {
                            for part in value.split(',') {
                                if let Some((_, target)) = part.split_once(':') {
                                    if !target.is_empty() && (literal_dash || target != "-") {
                                        push_unique_string(&mut targets, &mut targets_seen, target);
                                    }
                                }
                            }
                        }
                        i += consumed;
                        continue;
                    }
                }
                if options.contains(&arg.as_str()) {
                    if let Some(value) = raw_args.get(i + 1) {
                        if literal_dash || value != "-" {
                            push_unique_string(&mut targets, &mut targets_seen, value);
                        }
                    }
                    i += 2;
                    continue;
                }
                if let Some(value) = options.iter().find_map(|option| {
                    arg.strip_prefix(option)
                        .and_then(|rest| rest.strip_prefix('='))
                }) {
                    if !value.is_empty() && (literal_dash || value != "-") {
                        push_unique_string(&mut targets, &mut targets_seen, value);
                    }
                } else if short_output
                    && arg.starts_with('-')
                    && !arg.starts_with("--")
                    && arg.len() > 1
                {
                    let cluster = &arg[1..];
                    let mut consumed_cluster = false;
                    for (offset, ch) in cluster.char_indices() {
                        if ch == 'o' {
                            let rest = &cluster[offset + 1..];
                            let value = if let Some(value) = rest.strip_prefix('=') {
                                Some(value)
                            } else if !rest.is_empty() {
                                Some(rest)
                            } else {
                                raw_args.get(i + 1).map(String::as_str)
                            };
                            if let Some(value) = value {
                                if !value.is_empty() && value != "-" {
                                    push_unique_string(&mut targets, &mut targets_seen, value);
                                }
                            }
                            i += if rest.is_empty() { 2 } else { 1 };
                            consumed_cluster = true;
                            break;
                        }
                        if matches!(ch, 'a' | 'b' | 'c' | 'f' | 'n' | 'p' | 's' | 't' | 'x') {
                            let rest = &cluster[offset + 1..];
                            i += if rest.is_empty() { 2 } else { 1 };
                            consumed_cluster = true;
                            break;
                        }
                    }
                    if consumed_cluster {
                        continue;
                    }
                }
                i += 1;
            }
        }
        _ => {}
    }
    targets
}

/// Whether `candidate` has a URL scheme that cannot be established safely.
/// An unresolved placeholder in scheme position (for example
/// `http{{S}}://alice:SECRET@example.org/`) prevents URL recognition, so the
/// following `//authority` text must not be reinterpreted as a path component
/// that could leak userinfo into a derived filename. A `://` delimiter with an
/// invalid scheme is treated the same way.
fn derive_url_scheme_unresolved(candidate: &str) -> bool {
    if candidate.starts_with("//") {
        // A scheme-relative URL carries an authority after `//`; do not treat
        // it as a path or derive a filename from its userinfo.
        return true;
    }
    let bytes = candidate.as_bytes();
    let mut depth = 0usize;
    let mut index = 0usize;
    let mut colon = None;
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
            colon = Some(index);
            break;
        }
        index += 1;
    }
    let Some(colon) = colon else {
        return false;
    };
    let prefix = &candidate[..colon];
    if prefix.contains("{{") {
        return true;
    }
    if prefix.contains(['/', '?', '#']) {
        return false;
    }
    let after_colon = &candidate[colon + 1..];
    let url_separator =
        after_colon.starts_with("//") || (after_colon.starts_with('/') && after_colon.len() > 1);
    if !url_separator {
        return false;
    }
    let mut chars = prefix.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    let valid_scheme = first.is_ascii_alphabetic()
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'));
    !valid_scheme
}

fn derive_download_target_name(candidate: &str) -> String {
    if derive_url_scheme_unresolved(candidate) {
        return UNRESOLVED_FILE_TARGET.to_string();
    }
    let normalized = crate::network::normalize_curl_url(candidate);
    let candidate = normalized.as_deref().unwrap_or(candidate);
    let no_query = candidate.split(['?', '#']).next().unwrap_or(candidate);
    let rest = crate::network::split_url_scheme(no_query)
        .map(|(_, rest)| rest)
        .unwrap_or(no_query);
    // The authority ends at the first `/`; `@` after it is part of the path.
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, path),
        None => (rest, ""),
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some(rest) = host.strip_prefix('[') {
        rest.split_once(']').map_or(host, |(host, _)| host)
    } else if host.matches(':').count() == 1 {
        host.rsplit_once(':')
            .filter(|(host, port)| {
                !host.is_empty() && (port.is_empty() || port.chars().all(|ch| ch.is_ascii_digit()))
            })
            .map_or(host, |(host, _)| host)
    } else {
        host
    };
    let file = path.rsplit('/').next().unwrap_or("");
    if !file.is_empty() && !path.is_empty() {
        file.to_string()
    } else if !host.is_empty() {
        host.to_string()
    } else {
        UNRESOLVED_FILE_TARGET.to_string()
    }
}

fn push_output_file(value: &str, targets: &mut Vec<String>, targets_seen: &mut HashSet<String>) {
    if !value.is_empty() && value != "-" {
        push_unique_string(targets, targets_seen, value);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DownloadOutputTarget {
    pub(super) path: String,
    pub(super) append: bool,
}

/// Order-preserving target collector with hash-backed membership.
///
/// Deduplication keys match the historical `(path, append)` identity so a
/// path written and appended in the same command retains both entries.
#[derive(Default)]
struct DownloadOutputTargets {
    targets: Vec<DownloadOutputTarget>,
    seen: HashSet<(String, bool)>,
}

impl DownloadOutputTargets {
    fn push(&mut self, path: &str, append: bool) {
        if path.is_empty() {
            return;
        }
        if self.seen.insert((path.to_string(), append)) {
            self.targets.push(DownloadOutputTarget {
                path: path.to_string(),
                append,
            });
        }
    }

    fn extend(&mut self, targets: Vec<DownloadOutputTarget>) {
        for target in targets {
            self.push(&target.path, target.append);
        }
    }

    fn into_vec(self) -> Vec<DownloadOutputTarget> {
        self.targets
    }
}

fn push_download_target(targets: &mut DownloadOutputTargets, path: &str, append: bool) {
    targets.push(path, append);
}

fn push_curl_output_file(value: &str, targets: &mut DownloadOutputTargets) {
    push_auxiliary_file_target(value, false, false, targets);
}

fn push_auxiliary_file_target(
    value: &str,
    append: bool,
    literal_dash: bool,
    targets: &mut DownloadOutputTargets,
) {
    if !value.is_empty() && (literal_dash || value != "-") {
        push_download_target(targets, value, append);
    }
}

const CURL_AUX_LONG: &[&str] = &[
    "--cookie-jar",
    "--dump-header",
    "--trace",
    "--trace-ascii",
    "--stderr",
    "--etag-save",
    "--libcurl",
    "--hsts",
    "--alt-svc",
    "--ssl-sessions",
];
// `--ssl-sessions` takes a plain file path and replaces its contents; curl
// opens the literal filename, so `-` is a file named `-` rather than stdout.
const CURL_AUX_LITERAL_DASH_LONG: &[&str] = &["--ssl-sessions"];
const CURL_AUX_SHORT: &[char] = &['D', 'c'];

/// Canonicalize curl's `--expand-<option>` spelling to `--<option>`, returning
/// the option name without the leading `--`, any inline `=value`, and whether
/// the option used the expanding spelling.
fn canonical_curl_option(arg: &str) -> Option<(&str, Option<&str>, bool)> {
    let (flag, inline_value) = match arg.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (arg, None),
    };
    let name = flag.strip_prefix("--")?;
    let (name, expanded) = match name.strip_prefix("expand-") {
        Some(name) => (name, true),
        None => (name, false),
    };
    Some((name, inline_value, expanded))
}

const CURL_VARIABLE_MAX_VALUE_BYTES: usize = 64 * 1024;
const CURL_EXPANSION_MAX_ITERATIONS: usize = 1024;
const CURL_EXPANSION_MAX_WORK_BYTES: usize = 4 * 1024 * 1024;
const CURL_EXPANSION_OVERFLOW_MARKER: &str = "{{curl-expansion-overflow}}";

/// Static curl variables used by expanded options. This mirrors the minimal
/// parser in `network::options`; both scanners must resolve the same subset
/// so network and file effects cannot disagree about an expansion.
#[derive(Default)]
struct CurlVariables {
    values: HashMap<String, String>,
    /// Names whose contents come from the environment, a file, or an
    /// unsupported expansion and therefore cannot be determined statically.
    dynamic: HashSet<String>,
    /// An unresolved assignment name may have introduced a new binding whose
    /// name and value cannot be determined statically.
    unknown_assignment: bool,
    work: Cell<usize>,
}

struct CurlExpansion {
    value: String,
    unresolved: bool,
}

impl CurlVariables {
    fn observe(&mut self, assignment: &str, expanded: bool) {
        let stripped = assignment.strip_prefix('%').unwrap_or(assignment);
        let name_end = curl_variable_name_end(stripped);
        let raw_name = &stripped[..name_end];
        let suffix = &stripped[name_end..];
        let resolved_name = if raw_name.contains("{{") {
            let name_expansion = self.resolve(raw_name);
            if name_expansion.unresolved {
                // The assignment target is not statically known; every known
                // binding could survive or be overwritten, and an unknown new
                // binding may also have been introduced, so retain each name
                // as dynamic rather than silently dropping its evidence.
                self.mark_known_dynamic();
                self.unknown_assignment = true;
                return;
            }
            if name_expansion.value.is_empty() {
                self.mark_known_dynamic();
                self.unknown_assignment = true;
                return;
            }
            Some(name_expansion.value)
        } else {
            None
        };
        let effective_name = resolved_name.as_deref().unwrap_or(raw_name);
        if effective_name.is_empty() {
            return;
        }
        // `effective_name` can itself be a whole resolved assignment (for
        // example `{{def}}` expanding to `spec=body@report[0]`). Defer range
        // detection until the assignment has been split at its earliest
        // `=`/`@`/`<<` separator so a bracketed filename is not mistaken for
        // a ranged variable name.
        let normalized;
        let assignment = if resolved_name.is_some() {
            let prefix = if assignment.starts_with('%') { "%" } else { "" };
            normalized = format!("{prefix}{effective_name}{suffix}");
            normalized.as_str()
        } else {
            assignment
        };
        let resolved;
        let assignment = if expanded {
            let expansion = self.resolve(assignment);
            if expansion.unresolved {
                if let Some(name) = curl_variable_assignment_name(assignment) {
                    self.mark_dynamic(name);
                }
                return;
            }
            resolved = expansion.value;
            resolved.as_str()
        } else {
            assignment
        };
        if let Some((name, value)) = static_curl_variable(assignment) {
            if curl_variable_ranged_base(name).is_some() {
                self.mark_dynamic(name);
            } else {
                self.bind_static(name, value);
            }
        } else if let Some(name) = curl_variable_assignment_name(assignment) {
            self.mark_dynamic(name);
        }
    }

    fn invalidate_name(&mut self, name: &str) {
        self.values.remove(name);
        self.dynamic.remove(name);
        if let Some(base) = curl_variable_ranged_base(name) {
            self.values.remove(base);
            self.dynamic.remove(base);
        }
    }

    fn bind_static(&mut self, name: &str, value: &str) {
        self.invalidate_name(name);
        self.values.insert(name.to_string(), value.to_string());
    }

    fn mark_dynamic(&mut self, name: &str) {
        self.invalidate_name(name);
        if name.is_empty() {
            return;
        }
        if let Some(base) = curl_variable_ranged_base(name) {
            self.dynamic.insert(base.to_string());
        } else {
            self.dynamic.insert(name.to_string());
        }
    }

    fn mark_known_dynamic(&mut self) {
        // Existing dynamic entries already remain invalidated; replace the
        // static map with fresh storage so retained capacity cannot make
        // repeated drain/insert cycles quadratic.
        let invalidated = std::mem::take(&mut self.values);
        for (name, _) in invalidated {
            if let Some(base) = curl_variable_ranged_base(&name) {
                self.dynamic.insert(base.to_string());
            } else {
                self.dynamic.insert(name);
            }
        }
    }

    fn is_dynamic_name(&self, name: &str) -> bool {
        self.dynamic.contains(name)
            || curl_variable_ranged_base(name).is_some_and(|base| self.dynamic.contains(base))
    }

    /// Return the named file read by a `name@file` variable assignment.
    /// A leading `%` marks an environment fallback: the default file is read
    /// when the variable is unset, so record it conservatively. Expanded
    /// assignments are resolved as a whole before finding the separator.
    /// Literal `name=value` assignments, environment imports without a default,
    /// and stdin (`name@-`) do not read a named file.
    fn file_source(&self, assignment: &str, expanded: bool) -> Option<String> {
        if !expanded {
            let path = curl_variable_file_path(assignment)?;
            return Some(path.to_string());
        }
        let resolved = self.resolve(assignment);
        if let Some(path) = curl_variable_file_path(&resolved.value) {
            if resolved.unresolved && path.contains("{{") {
                return Some(UNRESOLVED_FILE_TARGET.to_string());
            }
            return Some(path.to_string());
        }
        if !resolved.unresolved {
            return None;
        }
        if self.unresolved_assignment_could_read(assignment) {
            return Some(UNRESOLVED_FILE_TARGET.to_string());
        }
        if curl_variable_file_path(assignment).is_some() {
            // Expansion overflow can collapse the resolved assignment before
            // its separator; retain the conservative file read.
            return Some(UNRESOLVED_FILE_TARGET.to_string());
        }
        None
    }

    /// Whether an unresolved expanded assignment could still denote a
    /// file-backed variable. An unresolved expansion is only dangerous when
    /// its source could supply the assignment separator (`@`/`=`) before any
    /// literal separator; otherwise a literal or missing value cannot read a
    /// file.
    fn unresolved_assignment_could_read(&self, assignment: &str) -> bool {
        let mut rest = assignment.strip_prefix('%').unwrap_or(assignment);
        loop {
            let Some(open) = rest.find("{{") else {
                return false;
            };
            if rest[..open].contains('=') {
                return false;
            }
            let after_open = &rest[open + 2..];
            let Some(close) = after_open.find("}}") else {
                return true;
            };
            let expression = &after_open[..close];
            let suffix = &after_open[close + 2..];
            if self.expression_could_supply_separator(expression, !suffix.is_empty()) {
                return true;
            }
            rest = suffix;
        }
    }

    fn expression_could_supply_separator(&self, expression: &str, has_suffix: bool) -> bool {
        let (name, transforms) = match expression.split_once(':') {
            Some((name, transforms)) => (name, Some(transforms)),
            None => (expression, None),
        };
        if name.is_empty() {
            return false;
        }
        if let Some(source) = self.values.get(name) {
            if let Some(transforms) = transforms {
                if !curl_variable_transforms_are_trims(transforms) {
                    // Other transformations can decode or encode the source
                    // into a separator (`@`/`=`) and hide a file operand.
                    return !source.is_empty();
                }
            }
            if !self.charge_work(source.len()) {
                // Recovery scanning is charged to the expansion budget; fail
                // closed when the budget is exhausted.
                return true;
            }
            let may_read = curl_variable_source_may_read_file(source);
            return may_read || (has_suffix && curl_variable_source_may_read_with_suffix(source));
        }
        self.is_dynamic_name(name) || self.unknown_assignment
    }

    fn resolve(&self, input: &str) -> CurlExpansion {
        let mut out = String::with_capacity(input.len().min(CURL_VARIABLE_MAX_VALUE_BYTES));
        let mut unresolved = false;
        let mut rest = input;
        let mut iterations = 0usize;
        while let Some(open) = rest.find("{{") {
            if open > 0 && !self.append_expansion(&mut out, &rest[..open]) {
                return Self::overflow();
            }
            if iterations >= CURL_EXPANSION_MAX_ITERATIONS {
                return Self::overflow();
            }
            iterations += 1;
            let after_open = &rest[open + 2..];
            let Some(close) = after_open.find("}}") else {
                let remainder = &rest[open..];
                if !self.charge_work(after_open.len()) {
                    return Self::overflow();
                }
                if !self.append_expansion(&mut out, remainder) {
                    return Self::overflow();
                }
                rest = "";
                break;
            };
            let expression = &after_open[..close];
            let resolved = match expression.split_once(':') {
                Some((name, transforms)) if curl_variable_transforms_are_trims(transforms) => {
                    self.values.get(name).map(|source| (source, true))
                }
                Some(_) => None,
                None => self.values.get(expression).map(|source| (source, false)),
            };
            if let Some((source, trim)) = resolved {
                if !self.charge_work(source.len()) {
                    return Self::overflow();
                }
                // `trim` is idempotent, so a supported chain of `trim`
                // transformations composes to a single trim without rescanning
                // the source for every chain segment.
                let value = if trim {
                    curl_trim_ascii_whitespace(source)
                } else {
                    source.as_str()
                };
                if !self.append_expansion(&mut out, value) {
                    return Self::overflow();
                }
            } else {
                unresolved = true;
                if !self.append_expansion(&mut out, "{{")
                    || !self.append_expansion(&mut out, expression)
                    || !self.append_expansion(&mut out, "}}")
                {
                    return Self::overflow();
                }
            }
            rest = &after_open[close + 2..];
        }
        if !self.append_expansion(&mut out, rest) {
            return Self::overflow();
        }
        if out.contains("{{") {
            unresolved = true;
        }
        CurlExpansion {
            value: out,
            unresolved,
        }
    }

    fn overflow() -> CurlExpansion {
        CurlExpansion {
            value: CURL_EXPANSION_OVERFLOW_MARKER.to_string(),
            unresolved: true,
        }
    }

    fn charge_work(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let Some(next_work) = self.work.get().checked_add(bytes) else {
            return false;
        };
        if next_work > CURL_EXPANSION_MAX_WORK_BYTES {
            return false;
        }
        if !crate::budget::consume_synthesis_budget(bytes) {
            return false;
        }
        self.work.set(next_work);
        true
    }

    fn append_expansion(&self, out: &mut String, text: &str) -> bool {
        if text.is_empty() {
            return true;
        }
        let Some(new_len) = out.len().checked_add(text.len()) else {
            return false;
        };
        if new_len > CURL_VARIABLE_MAX_VALUE_BYTES {
            return false;
        }
        if !self.charge_work(text.len()) {
            return false;
        }
        out.push_str(text);
        true
    }
}

fn static_curl_variable(assignment: &str) -> Option<(&str, &str)> {
    let (name, value) = assignment.split_once('=')?;
    if name.is_empty()
        || name.starts_with('%')
        || name.contains(['@', '<'])
        || value.len() > CURL_VARIABLE_MAX_VALUE_BYTES
        || value.contains(['$', '`'])
    {
        return None;
    }
    Some((name, value))
}

fn curl_variable_name_end(assignment: &str) -> usize {
    [
        assignment.find('='),
        assignment.find('@'),
        assignment.find("<<"),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(assignment.len())
}

fn curl_variable_assignment_name(assignment: &str) -> Option<&str> {
    let assignment = assignment.strip_prefix('%').unwrap_or(assignment);
    let name = &assignment[..curl_variable_name_end(assignment)];
    (!name.is_empty()).then_some(name)
}

fn curl_variable_file_path(assignment: &str) -> Option<&str> {
    let assignment = assignment.strip_prefix('%').unwrap_or(assignment);
    let name_end = curl_variable_name_end(assignment);
    if name_end == 0 {
        return None;
    }
    let path = assignment[name_end..].strip_prefix('@')?;
    (!path.is_empty() && path != "-").then_some(path)
}

fn curl_variable_source_may_read_file(source: &str) -> bool {
    if source.contains('=') {
        return true;
    }
    let Some((_, path)) = source.strip_prefix('%').unwrap_or(source).split_once('@') else {
        return false;
    };
    !path.is_empty() && path != "-"
}

fn curl_variable_source_may_read_with_suffix(source: &str) -> bool {
    if source.contains('=') {
        return true;
    }
    // Any literal suffix after the placeholder turns an empty or stdin
    // (`-`) path into a named file.
    source.strip_prefix('%').unwrap_or(source).contains('@')
}

fn curl_variable_transforms_are_trims(transforms: &str) -> bool {
    !transforms.is_empty() && transforms.split(',').all(|transform| transform == "trim")
}

/// Curl's `trim` transformation uses C-locale `isspace`: only ASCII
/// space/tab/newline/vertical-tab/form-feed/carriage-return are trimmed.
fn curl_trim_ascii_whitespace(value: &str) -> &str {
    value.trim_matches(|ch: char| matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r'))
}

fn curl_variable_ranged_base(name: &str) -> Option<&str> {
    let open = name.find('[')?;
    let base = &name[..open];
    if base.is_empty() || !name.ends_with(']') {
        return None;
    }
    Some(base)
}

fn resolve_curl_value(value: &str, expanded: bool, variables: &CurlVariables) -> CurlExpansion {
    if expanded {
        variables.resolve(value)
    } else {
        CurlExpansion {
            value: value.to_string(),
            unresolved: false,
        }
    }
}

fn long_option_operand<'a>(
    raw_args: &'a [String],
    index: usize,
    inline_value: Option<&'a str>,
) -> (Option<&'a str>, usize) {
    match inline_value {
        Some(value) => (Some(value), 1),
        None => (raw_args.get(index + 1).map(String::as_str), 2),
    }
}

fn extract_curl_write_out_outputs(value: &str, auxiliary: &mut DownloadOutputTargets) {
    if value.starts_with('@') {
        // `@file` and `@-` read the write-out format from an external source
        // whose contents are unknown; conservatively record an unresolved write.
        push_download_target(auxiliary, UNRESOLVED_FILE_TARGET, false);
        return;
    }
    let mut rest = value;
    while let Some(pos) = rest.find(['%', '\\']) {
        if rest[pos..].starts_with('\\') {
            // Curl consumes backslash escapes as pairs, so `\%` leaves the
            // following `%` to begin a directive.
            let escape_len = rest[pos + 1..]
                .chars()
                .next()
                .map_or(1, |ch| 1 + ch.len_utf8());
            rest = &rest[pos + escape_len..];
            continue;
        }
        let after_percent = &rest[pos + 1..];
        if let Some(after_escape) = after_percent.strip_prefix('\\') {
            // Curl pairs `%\` together as well; continue scanning after the
            // pair so a following `%output{...}` is still recognized.
            rest = after_escape;
            continue;
        }
        if let Some(after_escape) = after_percent.strip_prefix('%') {
            rest = after_escape;
            continue;
        }
        if let Some(after_open) = after_percent.strip_prefix("output{") {
            if let Some(close) = after_open.find('}') {
                let directive = &after_open[..close];
                if let Some(path) = directive.strip_prefix(">>") {
                    if !path.is_empty() {
                        push_download_target(auxiliary, path, true);
                    }
                } else if !directive.is_empty() {
                    // `%output{-}` is a literal file named `-`, not stdout.
                    push_download_target(auxiliary, directive, false);
                }
                rest = &after_open[close + 1..];
                continue;
            }
            // No closing brace remains anywhere in the suffix, so no later
            // `%output{...}` can be valid either; stop instead of rescanning.
            return;
        }
        rest = after_percent;
    }
}

fn is_curl_url_list_operand(value: &str) -> bool {
    value.starts_with('@') && value.len() > 1
}

fn curl_data_read_path<'a>(option: &str, value: &'a str) -> Option<&'a str> {
    let path = if option == "data-urlencode" {
        // curl checks `=` before `@` for --data-urlencode, so `name=value`
        // and `@field=value` are literal data while `name@file` reads a file.
        if value.contains('=') {
            return None;
        }
        value.split_once('@')?.1
    } else {
        value.strip_prefix('@')?
    };
    (!path.is_empty() && path != "-").then_some(path)
}

fn curl_url_query_read_path(value: &str) -> Option<&str> {
    // --url-query uses --data-urlencode's file syntax, with a leading `+`
    // marking the rest of the operand as literal query data.
    if value.starts_with('+') || value.contains('=') {
        return None;
    }
    let path = value.split_once('@')?.1;
    (!path.is_empty() && path != "-").then_some(path)
}

struct CurlFormWord<'a> {
    value: Cow<'a, str>,
    end: usize,
    quoted: bool,
}

fn curl_form_skip_blanks(text: &str, mut pos: usize) -> usize {
    while pos < text.len() {
        let ch = text[pos..].chars().next().unwrap();
        if ch == ' ' || ch == '\t' {
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    pos
}

/// Match curl's `get_param_word`: a word is only quoted when it starts with a
/// double quote; inside quotes only `\\` and `\"` are recognised escapes, and
/// outside quotes a backslash has no special meaning. Text after a closing
/// quote is consumed up to the next delimiter.
fn curl_form_word(text: &str, start: usize, endchar: Option<char>) -> CurlFormWord<'_> {
    let tail = &text[start..];
    if tail.starts_with('"') {
        let mut offset = 1usize;
        while offset < tail.len() {
            let ch = tail[offset..].chars().next().unwrap();
            if ch == '\\' {
                let mut chars = tail[offset..].chars();
                chars.next();
                match chars.next() {
                    Some('\\') | Some('"') => {
                        offset += 2;
                        continue;
                    }
                    _ => {
                        offset += ch.len_utf8();
                        continue;
                    }
                }
            }
            if ch == '"' {
                let value = curl_form_unescape_quoted(&tail[1..offset]);
                let mut end = start + offset + 1;
                while end < text.len() {
                    let ch = text[end..].chars().next().unwrap();
                    if ch == ';' || Some(ch) == endchar {
                        break;
                    }
                    end += ch.len_utf8();
                }
                return CurlFormWord {
                    value,
                    end,
                    quoted: true,
                };
            }
            offset += ch.len_utf8();
        }
    }
    let mut end = start;
    while end < text.len() {
        let ch = text[end..].chars().next().unwrap();
        if ch == ';' || Some(ch) == endchar {
            break;
        }
        end += ch.len_utf8();
    }
    CurlFormWord {
        value: Cow::Borrowed(&text[start..end]),
        end,
        quoted: false,
    }
}

/// Unescape a quoted curl form word; only `\\` and `\"` are escapes.
fn curl_form_unescape_quoted(text: &str) -> Cow<'_, str> {
    if !text.contains('\\') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.clone().next() {
                Some('\\') | Some('"') => {
                    out.push(chars.next().unwrap());
                    continue;
                }
                _ => {
                    out.push('\\');
                    continue;
                }
            }
        }
        out.push(ch);
    }
    Cow::Owned(out)
}

fn curl_form_trim_unquoted<'a>(value: Cow<'a, str>, quoted: bool) -> Cow<'a, str> {
    if quoted {
        return value;
    }
    match value {
        Cow::Borrowed(text) => Cow::Borrowed(text.trim_end_matches([' ', '\t'])),
        Cow::Owned(text) => Cow::Owned(text.trim_end_matches([' ', '\t']).to_string()),
    }
}

fn curl_form_prefix_ci<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let len = keyword.len();
    if text.len() >= len && text.is_char_boundary(len) && text[..len].eq_ignore_ascii_case(keyword)
    {
        Some(&text[len..])
    } else {
        None
    }
}

fn push_curl_form_attributes(
    text: &str,
    mut pos: usize,
    endchar: Option<char>,
    reads: &mut Vec<String>,
) -> (usize, Option<char>) {
    loop {
        if pos >= text.len() {
            return (pos, None);
        }
        let ch = text[pos..].chars().next().unwrap();
        if ch != ';' {
            return (pos, Some(ch));
        }
        pos += 1;
        pos = curl_form_skip_blanks(text, pos);
        if pos >= text.len() {
            return (pos, None);
        }
        let rest = &text[pos..];
        if curl_form_prefix_ci(rest, "headers=").is_some() {
            pos += "headers=".len();
            let after = &text[pos..];
            if after.starts_with('@') || after.starts_with('<') {
                pos += 1;
                pos = curl_form_skip_blanks(text, pos);
                let word = curl_form_word(text, pos, endchar);
                pos = word.end;
                let path = curl_form_trim_unquoted(word.value, word.quoted);
                if !path.is_empty() {
                    // curl opens the header file path literally, so `-` is a
                    // file named `-` rather than stdin.
                    reads.push(path.into_owned());
                }
            } else {
                pos = curl_form_skip_blanks(text, pos);
                let word = curl_form_word(text, pos, endchar);
                pos = word.end;
            }
            continue;
        }
        if curl_form_prefix_ci(rest, "filename=").is_some()
            || curl_form_prefix_ci(rest, "encoder=").is_some()
        {
            let keyword_len = if curl_form_prefix_ci(rest, "filename=").is_some() {
                "filename=".len()
            } else {
                "encoder=".len()
            };
            pos += keyword_len;
            pos = curl_form_skip_blanks(text, pos);
            let word = curl_form_word(text, pos, endchar);
            pos = word.end;
            continue;
        }
        if curl_form_prefix_ci(rest, "type=").is_some() {
            pos += "type=".len();
            pos = curl_form_skip_blanks(text, pos);
            while pos < text.len() {
                let ch = text[pos..].chars().next().unwrap();
                if ch.is_ascii() && "()<>@,;:\\\"[]?=\r\n ".contains(ch) {
                    break;
                }
                pos += ch.len_utf8();
            }
            continue;
        }
        let word = curl_form_word(text, pos, endchar);
        pos = word.end;
    }
}

/// Parse one comma-separated multipart file together with its per-file
/// semicolon attributes (for example `@first.txt;type=text/plain`).
fn push_curl_form_entry_reads(
    text: &str,
    start: usize,
    endchar: Option<char>,
    reads: &mut Vec<String>,
) -> (usize, Option<char>) {
    let start = curl_form_skip_blanks(text, start);
    let word = curl_form_word(text, start, endchar);
    let pos = word.end;
    let path = curl_form_trim_unquoted(word.value, word.quoted);
    push_curl_read_path(reads, path.as_ref());
    push_curl_form_attributes(text, pos, endchar, reads)
}

fn push_curl_form_reads(value: &str, reads: &mut Vec<String>) {
    let Some((_, content)) = value.split_once('=') else {
        return;
    };
    if let Some(rest) = content.strip_prefix('@') {
        let mut pos = 0usize;
        loop {
            let (end, delimiter) = push_curl_form_entry_reads(rest, pos, Some(','), reads);
            if delimiter != Some(',') {
                break;
            }
            pos = end + 1;
        }
    } else if let Some(rest) = content.strip_prefix('<') {
        push_curl_form_entry_reads(rest, 0, None, reads);
    } else {
        let start = curl_form_skip_blanks(content, 0);
        let primary = curl_form_word(content, start, None);
        push_curl_form_attributes(content, primary.end, None, reads);
    }
}

fn curl_unresolved_could_start_with_at(value: &str) -> bool {
    value.starts_with('@') || value.starts_with("{{")
}

fn push_curl_read_path(reads: &mut Vec<String>, path: &str) {
    if !path.is_empty() && path != "-" {
        reads.push(path.to_string());
    }
}

fn push_curl_file_read(reads: &mut Vec<String>, value: &str) {
    // `-T -` and `-T .` (nonblocking stdin) do not read a named file.
    if value != "." {
        push_curl_read_path(reads, value);
    }
}

fn push_curl_header_read(reads: &mut Vec<String>, value: &str) {
    if let Some(path) = value.strip_prefix('@') {
        push_curl_read_path(reads, path);
    }
}

/// Split a curl short-option cluster at `:` transfer separators, stopping at
/// value-taking options because the rest of the argument is their value.
/// A `:` separator ends the cluster immediately; any remaining characters are
/// ignored and never consume the following argument.
struct CurlShortClusterParts<'a> {
    rest: &'a str,
}

impl<'a> CurlShortClusterParts<'a> {
    fn new(arg: &'a str) -> Self {
        Self {
            rest: arg.strip_prefix('-').unwrap_or(arg),
        }
    }

    /// Return the next flag chunk and whether a `:` separator follows it.
    fn next_chunk(&mut self) -> Option<(&'a str, bool)> {
        if self.rest.is_empty() {
            return None;
        }
        for (index, ch) in self.rest.char_indices() {
            if ch == ':' {
                let chunk = &self.rest[..index];
                self.rest = "";
                return Some((chunk, true));
            }
            if crate::network::short_option_takes_arg("curl", ch) {
                let chunk = self.rest;
                self.rest = "";
                return Some((chunk, false));
            }
        }
        let chunk = self.rest;
        self.rest = "";
        Some((chunk, false))
    }
}

enum CurlOutput {
    File(String),
    RemoteName,
    Null,
}

struct CurlUrl {
    value: String,
    remote_all: bool,
    /// True for a `--url @file`/`--url @-` operand, which inserts an unknown
    /// number of transfers at this position in the URL list.
    unknown_list: bool,
    /// True when the expanded operand still contains unresolved placeholders,
    /// so a conservative unresolved list marker is recorded.
    unresolved: bool,
}

#[derive(Default)]
struct CurlSegment {
    urls: Vec<CurlUrl>,
    reads: Vec<String>,
    outputs: Vec<CurlOutput>,
    output_dir: Option<String>,
    output_dir_unresolved: bool,
    remote_all: bool,
    url_list_write: bool,
    write_out: Option<String>,
    write_out_unresolved: bool,
}

impl CurlSegment {
    fn set_write_out(&mut self, value: String, unresolved: bool) {
        if let Some(path) = value.strip_prefix('@') {
            if unresolved {
                // The expansion may hide the external format file path.
                push_curl_read_path(&mut self.reads, UNRESOLVED_FILE_TARGET);
            } else {
                push_curl_read_path(&mut self.reads, path);
            }
        } else if unresolved && curl_unresolved_could_start_with_at(&value) {
            // The unresolved expansion may start with `@`, reading an
            // external write-out format file.
            push_curl_read_path(&mut self.reads, UNRESOLVED_FILE_TARGET);
        }
        self.write_out = Some(value);
        self.write_out_unresolved = unresolved;
    }
}

fn scan_curl_segments(raw_args: &[String]) -> (Vec<CurlSegment>, Vec<DownloadOutputTarget>) {
    use crate::network::{long_option_takes_value, short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for("curl");
    let mut segments = Vec::new();
    let mut current = CurlSegment::default();
    let mut auxiliary = DownloadOutputTargets::default();
    let mut variables = CurlVariables::default();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            for value in &raw_args[i + 1..] {
                if !value.is_empty() {
                    current.urls.push(CurlUrl {
                        value: value.clone(),
                        remote_all: current.remote_all,
                        unknown_list: false,
                        unresolved: false,
                    });
                }
            }
            break;
        }
        if arg == "-:" {
            segments.push(std::mem::take(&mut current));
            i += 1;
            continue;
        }
        if let Some((option, inline_value, expanded)) = canonical_curl_option(arg) {
            match option {
                "variable" => {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    if let Some(value) = value {
                        if let Some(path) = variables.file_source(value, expanded) {
                            push_curl_read_path(&mut current.reads, &path);
                        }
                        variables.observe(value, expanded);
                    }
                    i += consumed;
                    continue;
                }
                "next" if inline_value.is_none() => {
                    segments.push(std::mem::take(&mut current));
                    i += 1;
                    continue;
                }
                "url" => {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    if let Some(value) = value {
                        let resolved = resolve_curl_value(value, expanded, &variables);
                        let unresolved_list = resolved.unresolved
                            && curl_unresolved_could_start_with_at(&resolved.value);
                        if is_curl_url_list_operand(&resolved.value) || unresolved_list {
                            current.url_list_write = true;
                            current.urls.push(CurlUrl {
                                value: resolved.value,
                                remote_all: current.remote_all,
                                unknown_list: true,
                                unresolved: resolved.unresolved,
                            });
                        } else if !resolved.value.is_empty() {
                            current.urls.push(CurlUrl {
                                value: resolved.value,
                                remote_all: current.remote_all,
                                unknown_list: false,
                                unresolved: resolved.unresolved,
                            });
                        }
                    }
                    i += consumed;
                    continue;
                }
                "output-dir" => {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    if let Some(value) = value {
                        let resolved = resolve_curl_value(value, expanded, &variables);
                        if resolved.unresolved {
                            current.output_dir_unresolved = true;
                            current.output_dir = Some(UNRESOLVED_FILE_TARGET.to_string());
                        } else if !resolved.value.is_empty() {
                            current.output_dir = Some(normalize_output_dir(&resolved.value));
                            current.output_dir_unresolved = false;
                        }
                    }
                    i += consumed;
                    continue;
                }
                "output" => {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    let value = value
                        .map(|value| {
                            let resolved = resolve_curl_value(value, expanded, &variables);
                            if resolved.unresolved {
                                UNRESOLVED_FILE_TARGET.to_string()
                            } else {
                                resolved.value
                            }
                        })
                        .unwrap_or_default();
                    current.outputs.push(CurlOutput::File(value));
                    i += consumed;
                    continue;
                }
                "out-null" if inline_value.is_none() => {
                    current.outputs.push(CurlOutput::Null);
                    i += 1;
                    continue;
                }
                "remote-name" if inline_value.is_none() => {
                    current.outputs.push(CurlOutput::RemoteName);
                    i += 1;
                    continue;
                }
                "no-remote-name" if inline_value.is_none() => {
                    // With --remote-name-all active, --no-remote-name still
                    // consumes the current transfer's output slot as a
                    // non-writing destination.
                    if current.remote_all {
                        current.outputs.push(CurlOutput::Null);
                    }
                    i += 1;
                    continue;
                }
                "remote-name-all" if inline_value.is_none() => {
                    current.remote_all = true;
                    i += 1;
                    continue;
                }
                "no-remote-name-all" if inline_value.is_none() => {
                    current.remote_all = false;
                    i += 1;
                    continue;
                }
                "write-out" => {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    if let Some(value) = value {
                        let resolved = resolve_curl_value(value, expanded, &variables);
                        current.set_write_out(resolved.value, resolved.unresolved);
                    }
                    i += consumed;
                    continue;
                }
                "upload-file" | "data" | "data-binary" | "data-ascii" | "data-urlencode"
                | "data-raw" | "json" => {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    if let Some(value) = value {
                        let resolved = resolve_curl_value(value, expanded, &variables);
                        match option {
                            "upload-file" => {
                                if resolved.unresolved {
                                    // The expansion may hide a file operand.
                                    push_curl_read_path(&mut current.reads, UNRESOLVED_FILE_TARGET);
                                } else {
                                    push_curl_file_read(&mut current.reads, &resolved.value);
                                }
                            }
                            "data" | "data-binary" | "data-ascii" | "data-urlencode" | "json" => {
                                if resolved.unresolved {
                                    // The expansion may hide `@file` or `name@file`.
                                    push_curl_read_path(&mut current.reads, UNRESOLVED_FILE_TARGET);
                                } else if let Some(path) =
                                    curl_data_read_path(option, &resolved.value)
                                {
                                    current.reads.push(path.to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                    i += consumed;
                    continue;
                }
                "url-query" | "form" | "form-string" => {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    if let Some(value) = value {
                        let resolved = resolve_curl_value(value, expanded, &variables);
                        match option {
                            "url-query" => {
                                if resolved.unresolved {
                                    if !resolved.value.starts_with('+')
                                        && !resolved.value.contains('=')
                                    {
                                        // The unresolved expansion may become `@file`
                                        // or `name@file`.
                                        push_curl_read_path(
                                            &mut current.reads,
                                            UNRESOLVED_FILE_TARGET,
                                        );
                                    }
                                } else if let Some(path) = curl_url_query_read_path(&resolved.value)
                                {
                                    push_curl_read_path(&mut current.reads, path);
                                }
                            }
                            "form" => {
                                if resolved.unresolved {
                                    // Multipart form grammar is delimiter- and
                                    // quote-sensitive across the whole operand.
                                    // An opaque expansion can introduce `@file` or
                                    // `<file`, a `;headers=@file` attribute, or
                                    // quotes exposing one even when no separator is
                                    // currently visible; resolved literal-only and
                                    // stdin operands still take the exact path below.
                                    push_curl_read_path(&mut current.reads, UNRESOLVED_FILE_TARGET);
                                } else {
                                    push_curl_form_reads(&resolved.value, &mut current.reads);
                                }
                            }
                            _ => {}
                        }
                    }
                    i += consumed;
                    continue;
                }
                "header" | "proxy-header" => {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    if let Some(value) = value {
                        let resolved = resolve_curl_value(value, expanded, &variables);
                        if resolved.unresolved {
                            if curl_unresolved_could_start_with_at(&resolved.value) {
                                // The expansion may become an `@file` header list.
                                push_curl_read_path(&mut current.reads, UNRESOLVED_FILE_TARGET);
                            }
                        } else {
                            push_curl_header_read(&mut current.reads, &resolved.value);
                        }
                    }
                    i += consumed;
                    continue;
                }
                _ if CURL_AUX_LONG
                    .iter()
                    .any(|aux| aux.strip_prefix("--") == Some(option)) =>
                {
                    let (value, consumed) = long_option_operand(raw_args, i, inline_value);
                    if let Some(value) = value {
                        let resolved = resolve_curl_value(value, expanded, &variables);
                        let literal_dash = CURL_AUX_LITERAL_DASH_LONG
                            .iter()
                            .any(|aux| aux.strip_prefix("--") == Some(option));
                        let target = if resolved.unresolved {
                            UNRESOLVED_FILE_TARGET
                        } else {
                            resolved.value.as_str()
                        };
                        push_auxiliary_file_target(target, false, literal_dash, &mut auxiliary);
                    }
                    i += consumed;
                    continue;
                }
                _ => {}
            }
        }
        if arg == "-w" {
            if let Some(value) = raw_args.get(i + 1) {
                current.set_write_out(value.clone(), false);
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if long_option_takes_value("curl", value_flags, arg) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let mut chunks = CurlShortClusterParts::new(arg);
            let mut consumes_next = false;
            while let Some((chunk, separator)) = chunks.next_chunk() {
                let mut chars = chunk.chars();
                while let Some(ch) = chars.next() {
                    if ch == 'o' {
                        let rest: String = chars.collect();
                        let value = if rest.is_empty() {
                            consumes_next = true;
                            raw_args.get(i + 1).cloned()
                        } else {
                            Some(rest)
                        };
                        current
                            .outputs
                            .push(CurlOutput::File(value.unwrap_or_default()));
                        break;
                    }
                    if ch == 'O' {
                        current.outputs.push(CurlOutput::RemoteName);
                        continue;
                    }
                    if ch == 'T' || ch == 'd' || ch == 'F' || ch == 'H' {
                        let rest: String = chars.collect();
                        let value = if rest.is_empty() {
                            consumes_next = true;
                            raw_args.get(i + 1).cloned()
                        } else {
                            Some(rest)
                        };
                        if let Some(value) = value {
                            match ch {
                                'T' => push_curl_file_read(&mut current.reads, &value),
                                'd' => {
                                    if let Some(path) = curl_data_read_path("data", &value) {
                                        current.reads.push(path.to_string());
                                    }
                                }
                                'F' => push_curl_form_reads(&value, &mut current.reads),
                                'H' => push_curl_header_read(&mut current.reads, &value),
                                _ => {}
                            }
                        }
                        break;
                    }
                    if ch == 'w' {
                        let rest: String = chars.collect();
                        let value = if rest.is_empty() {
                            consumes_next = true;
                            raw_args.get(i + 1).cloned()
                        } else {
                            Some(rest)
                        };
                        if let Some(value) = value {
                            current.set_write_out(value, false);
                        }
                        break;
                    }
                    if CURL_AUX_SHORT.contains(&ch) {
                        let rest: String = chars.collect();
                        let value = if rest.is_empty() {
                            consumes_next = true;
                            raw_args.get(i + 1).cloned()
                        } else {
                            Some(rest)
                        };
                        if let Some(value) = value {
                            push_curl_output_file(&value, &mut auxiliary);
                        }
                        break;
                    }
                    if short_option_takes_arg("curl", ch) {
                        let rest: String = chars.collect();
                        consumes_next = rest.is_empty();
                        break;
                    }
                }
                if separator {
                    segments.push(std::mem::take(&mut current));
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if !arg.is_empty() {
            current.urls.push(CurlUrl {
                value: arg.clone(),
                remote_all: current.remote_all,
                unknown_list: false,
                unresolved: false,
            });
        }
        i += 1;
    }
    if !current.urls.is_empty()
        || !current.reads.is_empty()
        || !current.outputs.is_empty()
        || current.remote_all
        || current.url_list_write
        || current.write_out.is_some()
    {
        segments.push(current);
    }
    for segment in &segments {
        if let Some(format) = &segment.write_out {
            extract_curl_write_out_outputs(format, &mut auxiliary);
            if segment.write_out_unresolved {
                // The unresolved expansion may hide `%output{...}` directives;
                // record the same conservative unresolved write used for `@file`.
                push_download_target(&mut auxiliary, UNRESOLVED_FILE_TARGET, false);
            }
        }
    }
    (segments, auxiliary.into_vec())
}

/// Return URL-list file operands (`--url @file` / `--expand-url @file`)
/// after variable expansion, excluding stdin (`@-`) and independent of any
/// `--output-dir` relocation. Unresolved expansions that may form a list
/// operand contribute a conservative unresolved read marker.
pub(super) fn curl_url_list_read_paths(raw_args: &[String]) -> Vec<String> {
    let (segments, _) = scan_curl_segments(raw_args);
    let mut paths = Vec::new();
    let mut seen = HashSet::new();
    for segment in &segments {
        for url in &segment.urls {
            if !url.unknown_list {
                continue;
            }
            if url.unresolved {
                if seen.insert(UNRESOLVED_FILE_TARGET.to_string()) {
                    paths.push(UNRESOLVED_FILE_TARGET.to_string());
                }
                continue;
            }
            if !is_curl_url_list_operand(&url.value) {
                continue;
            }
            let Some(path) = url.value.strip_prefix('@') else {
                continue;
            };
            if path.is_empty() || path == "-" {
                continue;
            }
            if seen.insert(path.to_string()) {
                paths.push(path.to_string());
            }
        }
    }
    paths
}

/// Return file-bearing curl operands (`--upload-file`/`-T` and data options
/// using `@file`) after variable expansion, excluding stdin (`-`/`@-`) and
/// literal data without file indirection.
pub(super) fn curl_input_read_paths(raw_args: &[String]) -> Vec<String> {
    let (segments, _) = scan_curl_segments(raw_args);
    let mut paths = Vec::new();
    let mut seen = HashSet::new();
    for segment in &segments {
        for path in &segment.reads {
            if seen.insert(path.clone()) {
                paths.push(path.clone());
            }
        }
    }
    paths
}

fn canonical_auxiliary_long<'a>(name: &str, flag: &'a str) -> Option<&'a str> {
    if matches!(name, "wget" | "wget2") {
        resolve_wget_long_option(flag)
    } else {
        Some(flag)
    }
}

fn scan_auxiliary_outputs(
    name: &str,
    raw_args: &[String],
    long_flags: &[&str],
    short_flags: &[char],
    append_long_flags: &[&str],
    append_short_flags: &[char],
    literal_dash_long_flags: &[&str],
) -> Vec<DownloadOutputTarget> {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for(name);
    let mut targets = DownloadOutputTargets::default();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if let Some(canonical) = canonical_auxiliary_long(name, flag) {
                if long_flags.contains(&canonical) {
                    push_auxiliary_file_target(
                        value,
                        append_long_flags.contains(&canonical),
                        literal_dash_long_flags.contains(&canonical),
                        &mut targets,
                    );
                    i += 1;
                    continue;
                }
            }
        }
        if let Some(canonical) = canonical_auxiliary_long(name, arg) {
            if long_flags.contains(&canonical) {
                if let Some(value) = raw_args.get(i + 1) {
                    push_auxiliary_file_target(
                        value,
                        append_long_flags.contains(&canonical),
                        literal_dash_long_flags.contains(&canonical),
                        &mut targets,
                    );
                }
                i += 2;
                continue;
            }
        }
        if arg.starts_with("--") {
            let takes_value = long_option_takes_value(name, value_flags, arg);
            i += if takes_value { 2 } else { 1 };
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                if short_flags.contains(&ch) {
                    if let Some(value) = raw_args.get(i + 1) {
                        push_auxiliary_file_target(
                            value,
                            append_short_flags.contains(&ch),
                            false,
                            &mut targets,
                        );
                    }
                    i += 2;
                } else {
                    i += if short_option_takes_arg(name, ch) {
                        2
                    } else {
                        1
                    };
                }
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if short_flags.contains(&ch) {
                    let rest: String = chars.collect();
                    let value = if rest.is_empty() {
                        consumes_next = true;
                        raw_args.get(i + 1).cloned()
                    } else {
                        Some(rest)
                    };
                    if let Some(value) = value {
                        push_auxiliary_file_target(
                            &value,
                            append_short_flags.contains(&ch),
                            false,
                            &mut targets,
                        );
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
    targets.into_vec()
}

const WGET_LONG_OPTIONS: &[&str] = &[
    "--accept",
    "--accept-regex",
    "--adjust-extension",
    "--append-output",
    "--ask-password",
    "--auth-no-challenge",
    "--background",
    "--backup-converted",
    "--backups",
    "--base",
    "--bind-address",
    "--body-data",
    "--body-file",
    "--ca-certificate",
    "--ca-directory",
    "--certificate",
    "--certificate-type",
    "--ciphers",
    "--compression",
    "--config",
    "--connect-timeout",
    "--content-disposition",
    "--content-on-error",
    "--continue",
    "--convert-file-only",
    "--convert-links",
    "--crl-file",
    "--cut-dirs",
    "--debug",
    "--default-page",
    "--delete-after",
    "--directory-prefix",
    "--dns-timeout",
    "--domains",
    "--exclude-directories",
    "--exclude-domains",
    "--execute",
    "--follow-ftp",
    "--follow-tags",
    "--force-directories",
    "--force-html",
    "--ftp-password",
    "--ftp-user",
    "--ftps-clear-data-connection",
    "--ftps-fallback-to-ftp",
    "--ftps-implicit",
    "--ftps-resume-ssl",
    "--header",
    "--help",
    "--hsts-file",
    "--http-password",
    "--http-passwd",
    "--http-user",
    "--https-only",
    "--ignore-case",
    "--ignore-length",
    "--ignore-tags",
    "--include-directories",
    "--inet4-only",
    "--inet6-only",
    "--input-file",
    "--keep-session-cookies",
    "--level",
    "--limit-rate",
    "--load-cookies",
    "--local-encoding",
    "--max-redirect",
    "--method",
    "--mirror",
    "--no-cache",
    "--no-check-certificate",
    "--no-clobber",
    "--no-config",
    "--no-cookies",
    "--no-directories",
    "--no-dns-cache",
    "--no-glob",
    "--no-host-directories",
    "--no-hsts",
    "--no-http-keep-alive",
    "--no-if-modified-since",
    "--no-iri",
    "--no-netrc",
    "--no-parent",
    "--no-passive-ftp",
    "--no-proxy",
    "--no-remove-listing",
    "--no-spider",
    "--no-use-server-timestamps",
    "--no-verbose",
    "--no-warc-compression",
    "--no-warc-digests",
    "--no-warc-keep-log",
    "--output-document",
    "--output-file",
    "--page-requisites",
    "--passive-ftp",
    "--password",
    "--pinnedpubkey",
    "--post-data",
    "--post-file",
    "--prefer-family",
    "--preserve-permissions",
    "--private-key",
    "--private-key-type",
    "--progress",
    "--protocol-directories",
    "--proxy-password",
    "--proxy-passwd",
    "--proxy-user",
    "--quiet",
    "--quota",
    "--random-file",
    "--random-wait",
    "--read-timeout",
    "--recursive",
    "--referer",
    "--regex-type",
    "--reject",
    "--reject-regex",
    "--rejected-log",
    "--relative",
    "--remote-encoding",
    "--report-speed",
    "--restrict-file-names",
    "--retr-symlinks",
    "--retry-connrefused",
    "--retry-on-host-error",
    "--retry-on-http-error",
    "--save-cookies",
    "--save-headers",
    "--secure-protocol",
    "--server-response",
    "--show-progress",
    "--span-hosts",
    "--spider",
    "--start-pos",
    "--strict-comments",
    "--timeout",
    "--timestamping",
    "--tries",
    "--trust-server-names",
    "--unlink",
    "--use-askpass",
    "--user",
    "--user-agent",
    "--verbose",
    "--version",
    "--wait",
    "--waitretry",
    "--warc-cdx",
    "--warc-dedup",
    "--warc-file",
    "--warc-header",
    "--warc-max-size",
    "--warc-tempdir",
    "--xattr",
];

fn resolve_wget_long_option(flag: &str) -> Option<&'static str> {
    if !flag.starts_with("--") || flag.len() <= 2 {
        return None;
    }
    let mut matched = None;
    for option in WGET_LONG_OPTIONS {
        if *option == flag {
            return Some(option);
        }
        if option.starts_with(flag) {
            if matched.is_some() {
                return None;
            }
            matched = Some(*option);
        }
    }
    matched
}

fn long_option_takes_value(name: &str, value_flags: &[&str], arg: &str) -> bool {
    crate::network::long_option_takes_value(name, value_flags, arg)
}

fn scan_httpie_outputs(raw_args: &[String]) -> Vec<String> {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for("http");
    let mut latest = None;
    let mut download = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-o" || arg == "--output" {
            if let Some(value) = raw_args.get(i + 1) {
                latest = Some(value.clone());
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg
            .strip_prefix("--output=")
            .or_else(|| arg.strip_prefix("-o="))
        {
            latest = Some(value.to_string());
            i += 1;
            continue;
        }
        if arg == "--download" {
            download = true;
            i += 1;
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
                if ch == 'o' {
                    if let Some(value) = raw_args.get(i + 1) {
                        latest = Some(value.clone());
                    }
                    i += 2;
                } else {
                    if ch == 'd' {
                        download = true;
                    }
                    i += if short_option_takes_arg("http", ch) {
                        2
                    } else {
                        1
                    };
                }
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'o' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(value) = raw_args.get(i + 1) {
                            latest = Some(value.clone());
                        }
                    } else {
                        latest = Some(rest.strip_prefix('=').unwrap_or(&rest).to_string());
                    }
                    break;
                }
                if ch == 'd' {
                    download = true;
                }
                if short_option_takes_arg("http", ch) {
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
    if let Some(path) = latest {
        return if !path.is_empty() && path != "-" {
            vec![path]
        } else {
            Vec::new()
        };
    }
    if download {
        return vec![UNRESOLVED_FILE_TARGET.to_string()];
    }
    Vec::new()
}

fn wget_boolean_flag_value(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "off" | "no" | "false" | "0"
    )
}

fn scan_wget_outputs(raw_args: &[String]) -> (Vec<String>, bool) {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for("wget");
    let mut targets = Vec::new();
    let mut targets_seen = HashSet::new();
    let mut explicit = false;
    let mut spider = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-O" {
            if let Some(value) = raw_args.get(i + 1) {
                push_output_file(value, &mut targets, &mut targets_seen);
                explicit = true;
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            let (flag, inline_value) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (arg.as_str(), None),
            };
            match resolve_wget_long_option(flag) {
                Some("--output-document") => {
                    if let Some(value) =
                        inline_value.or_else(|| raw_args.get(i + 1).map(String::as_str))
                    {
                        push_output_file(value, &mut targets, &mut targets_seen);
                        explicit = true;
                    }
                    i += if inline_value.is_some() { 1 } else { 2 };
                    continue;
                }
                Some("--spider") => {
                    spider = match inline_value {
                        Some(value) => wget_boolean_flag_value(value),
                        None => true,
                    };
                    i += 1;
                    continue;
                }
                Some("--no-spider") if inline_value.is_none() => {
                    spider = false;
                    i += 1;
                    continue;
                }
                Some(_) if long_option_takes_value("wget", value_flags, arg) => {
                    i += 2;
                    continue;
                }
                _ => {
                    i += 1;
                    continue;
                }
            }
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                if ch == 'O' {
                    if let Some(value) = raw_args.get(i + 1) {
                        push_output_file(value, &mut targets, &mut targets_seen);
                        explicit = true;
                    }
                    i += 2;
                } else {
                    i += if short_option_takes_arg("wget", ch) {
                        2
                    } else {
                        1
                    };
                }
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'O' {
                    let rest: String = chars.collect();
                    let value = if rest.is_empty() {
                        consumes_next = true;
                        raw_args.get(i + 1).cloned()
                    } else {
                        Some(rest)
                    };
                    if let Some(value) = value {
                        push_output_file(&value, &mut targets, &mut targets_seen);
                        explicit = true;
                    }
                    break;
                }
                if short_option_takes_arg("wget", ch) {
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
    (targets, explicit || spider)
}

fn scan_aria2c_outputs(raw_args: &[String]) -> (Vec<String>, bool) {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for("aria2c");
    let mut targets = Vec::new();
    let mut targets_seen = HashSet::new();
    let mut explicit = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-o" || arg == "--out" {
            if let Some(value) = raw_args.get(i + 1) {
                push_output_file(value, &mut targets, &mut targets_seen);
                explicit = true;
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--out=") {
            push_output_file(value, &mut targets, &mut targets_seen);
            explicit = true;
            i += 1;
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
                if ch == 'o' {
                    if let Some(value) = raw_args.get(i + 1) {
                        push_output_file(value, &mut targets, &mut targets_seen);
                        explicit = true;
                    }
                    i += 2;
                } else {
                    i += if short_option_takes_arg("aria2c", ch) {
                        2
                    } else {
                        1
                    };
                }
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'o' {
                    let rest: String = chars.collect();
                    let value = if rest.is_empty() {
                        consumes_next = true;
                        raw_args.get(i + 1).cloned()
                    } else {
                        Some(rest)
                    };
                    if let Some(value) = value {
                        push_output_file(&value, &mut targets, &mut targets_seen);
                        explicit = true;
                    }
                    break;
                }
                if short_option_takes_arg("aria2c", ch) {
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
    (targets, explicit)
}

fn has_unresolved_input_file(name: &str, raw_args: &[String]) -> bool {
    use crate::network::{short_option_takes_arg, value_flags_for};
    if !matches!(name, "wget" | "wget2" | "aria2c") {
        return false;
    }
    let value_flags = value_flags_for(name);
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg.starts_with("--") {
            let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
            let canonical = canonical_auxiliary_long(name, flag);
            if canonical == Some("--input-file") {
                return true;
            }
            let takes_value = long_option_takes_value(name, value_flags, arg);
            i += if takes_value { 2 } else { 1 };
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                if ch == 'i' {
                    return true;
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
                if ch == 'i' {
                    return true;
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
    false
}

fn has_unresolved_download_source(name: &str, raw_args: &[String]) -> bool {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for(name);
    let input_option = matches!(name, "wget" | "wget2" | "aria2c");
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            return i + 1 < raw_args.len();
        }
        if arg == "-" || !arg.starts_with('-') {
            return true;
        }
        if arg.starts_with("--") {
            let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
            let canonical = canonical_auxiliary_long(name, flag);
            if input_option && canonical == Some("--input-file") {
                return true;
            }
            let takes_value = long_option_takes_value(name, value_flags, arg);
            i += if takes_value { 2 } else { 1 };
            continue;
        }
        if arg.len() == 2 {
            let ch = arg[1..].chars().next().unwrap();
            if input_option && ch == 'i' {
                return true;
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
            if input_option && ch == 'i' {
                return true;
            }
            if short_option_takes_arg(name, ch) {
                let rest: String = chars.collect();
                consumes_next = rest.is_empty();
                break;
            }
        }
        i += if consumes_next { 2 } else { 1 };
    }
    false
}

fn effective_download_dir(name: &str, raw_args: &[String]) -> Option<String> {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for(name);
    let (long_flag, short_flag) = match name {
        "wget" | "wget2" => ("--directory-prefix", 'P'),
        "aria2c" => ("--dir", 'd'),
        _ => return None,
    };
    let mut dir = None;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg.starts_with("--") {
            let (flag, inline_value) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (arg.as_str(), None),
            };
            let canonical = canonical_auxiliary_long(name, flag);
            if canonical == Some(long_flag) {
                let value = inline_value
                    .map(str::to_string)
                    .or_else(|| raw_args.get(i + 1).cloned());
                if let Some(value) = value {
                    dir = (!value.is_empty()).then_some(value);
                }
                i += if inline_value.is_some() { 1 } else { 2 };
                continue;
            }
            let takes_value = long_option_takes_value(name, value_flags, arg);
            i += if takes_value { 2 } else { 1 };
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                if ch == short_flag {
                    if let Some(value) = raw_args.get(i + 1) {
                        dir = (!value.is_empty()).then(|| value.clone());
                    }
                    i += 2;
                } else {
                    i += if short_option_takes_arg(name, ch) {
                        2
                    } else {
                        1
                    };
                }
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == short_flag {
                    let rest: String = chars.collect();
                    let value = if rest.is_empty() {
                        consumes_next = true;
                        raw_args.get(i + 1).cloned()
                    } else {
                        Some(rest)
                    };
                    if let Some(value) = value {
                        dir = (!value.is_empty()).then(|| value.clone());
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
    dir.map(|dir| normalize_output_dir(&dir))
}

const CURL_JOINED_PATH_MAX_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct JoinedPathBudget {
    bytes: usize,
    exceeded: bool,
}

fn normalize_output_dir(dir: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() && !dir.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

impl JoinedPathBudget {
    fn join(&mut self, output_dir: Option<&str>, file: &str) -> Option<String> {
        let Some(dir) = output_dir.filter(|dir| !dir.is_empty() && !file.is_empty()) else {
            return Some(file.to_string());
        };
        if self.exceeded {
            return None;
        }
        let separator = usize::from(!dir.ends_with('/'));
        let bytes = dir
            .len()
            .checked_add(separator)
            .and_then(|len| len.checked_add(file.len()));
        let Some(next) = bytes.and_then(|bytes| self.bytes.checked_add(bytes)) else {
            self.exceeded = true;
            return None;
        };
        if next > CURL_JOINED_PATH_MAX_BYTES {
            self.exceeded = true;
            return None;
        }
        if !crate::budget::consume_synthesis_budget(next.saturating_sub(self.bytes)) {
            self.exceeded = true;
            return None;
        }
        self.bytes = next;
        Some(if separator == 1 {
            format!("{dir}/{file}")
        } else {
            format!("{dir}{file}")
        })
    }
}

fn push_joined_output(
    path: &str,
    output_dir: Option<&str>,
    literal_dash: bool,
    budget: &mut JoinedPathBudget,
    targets: &mut DownloadOutputTargets,
) {
    if path.is_empty() || (path == "-" && !literal_dash) {
        return;
    }
    if path == UNRESOLVED_FILE_TARGET {
        push_download_target(targets, UNRESOLVED_FILE_TARGET, false);
        return;
    }
    match budget.join(output_dir, path) {
        Some(resolved) => push_download_target(targets, &resolved, false),
        None => push_download_target(targets, UNRESOLVED_FILE_TARGET, false),
    }
}

pub(super) fn download_output_target_details(
    name: &str,
    raw_args: &[String],
) -> Vec<DownloadOutputTarget> {
    let mut targets = DownloadOutputTargets::default();
    match name {
        "curl" => {
            let (segments, auxiliary) = scan_curl_segments(raw_args);
            let mut path_budget = JoinedPathBudget::default();
            for segment in &segments {
                if segment.url_list_write {
                    if segment.output_dir_unresolved {
                        push_joined_output(
                            UNRESOLVED_FILE_TARGET,
                            None,
                            false,
                            &mut path_budget,
                            &mut targets,
                        );
                    } else {
                        push_joined_output(
                            UNRESOLVED_FILE_TARGET,
                            segment.output_dir.as_deref(),
                            false,
                            &mut path_budget,
                            &mut targets,
                        );
                    }
                }
            }
            targets.extend(auxiliary);
            for segment in segments {
                let output_dir = segment.output_dir.as_deref();
                for output in &segment.outputs {
                    if let CurlOutput::File(path) = output {
                        if segment.output_dir_unresolved {
                            push_joined_output(
                                UNRESOLVED_FILE_TARGET,
                                None,
                                false,
                                &mut path_budget,
                                &mut targets,
                            );
                        } else {
                            push_joined_output(
                                path,
                                output_dir,
                                false,
                                &mut path_budget,
                                &mut targets,
                            );
                        }
                    }
                }
                let mut unknown_lists_before = 0usize;
                let last_remote_name = segment
                    .outputs
                    .iter()
                    .rposition(|output| matches!(output, CurlOutput::RemoteName));
                for (index, url) in segment.urls.iter().enumerate() {
                    if url.unknown_list {
                        unknown_lists_before += 1;
                        continue;
                    }
                    let derived_from_url = if unknown_lists_before == 0 {
                        match segment.outputs.get(index) {
                            Some(CurlOutput::File(_)) => false,
                            Some(CurlOutput::RemoteName) => true,
                            Some(CurlOutput::Null) => false,
                            None => url.remote_all,
                        }
                    } else {
                        // A URL list may expand to zero or many transfers, so a
                        // following URL can pair with any output option at or
                        // after its earliest unshifted slot (or with no output
                        // option at all). Record the derived write when any
                        // possible pairing writes.
                        let earliest = index.saturating_sub(unknown_lists_before);
                        url.remote_all || last_remote_name.is_some_and(|last| last >= earliest)
                    };
                    if derived_from_url {
                        if segment.output_dir_unresolved {
                            push_joined_output(
                                UNRESOLVED_FILE_TARGET,
                                None,
                                true,
                                &mut path_budget,
                                &mut targets,
                            );
                        } else {
                            let file = derive_download_target_name(&url.value);
                            push_joined_output(
                                &file,
                                output_dir,
                                true,
                                &mut path_budget,
                                &mut targets,
                            );
                        }
                    }
                }
                if segment.urls.is_empty()
                    && segment
                        .outputs
                        .iter()
                        .any(|output| matches!(output, CurlOutput::RemoteName))
                {
                    if segment.output_dir_unresolved {
                        push_joined_output(
                            UNRESOLVED_FILE_TARGET,
                            None,
                            false,
                            &mut path_budget,
                            &mut targets,
                        );
                    } else {
                        push_joined_output(
                            UNRESOLVED_FILE_TARGET,
                            output_dir,
                            false,
                            &mut path_budget,
                            &mut targets,
                        );
                    }
                }
            }
        }
        "http" | "https" | "xh" => {
            for target in scan_httpie_outputs(raw_args) {
                push_download_target(&mut targets, &target, false);
            }
        }
        "wget" | "wget2" => {
            let output_dir = effective_download_dir(name, raw_args);
            let dir = output_dir.as_deref();
            let mut path_budget = JoinedPathBudget::default();
            let (explicit_targets, explicit) = scan_wget_outputs(raw_args);
            for target in explicit_targets {
                // wget applies -P/--directory-prefix only to names derived
                // from URLs, not to -O/--output-document destinations.
                push_download_target(&mut targets, &target, false);
            }
            let auxiliary = scan_auxiliary_outputs(
                name,
                raw_args,
                &[
                    "--output-file",
                    "--append-output",
                    "--save-cookies",
                    "--warc-file",
                    "--hsts-file",
                    "--rejected-log",
                ],
                &['o', 'a'],
                &["--append-output"],
                &['a'],
                &["--rejected-log"],
            );
            targets.extend(auxiliary);
            if !explicit {
                let urls = crate::network::download_url_candidates(name, raw_args);
                for url in &urls {
                    let target = derive_download_target_name(url);
                    push_joined_output(&target, dir, true, &mut path_budget, &mut targets);
                }
                if (urls.is_empty() && has_unresolved_download_source(name, raw_args))
                    || has_unresolved_input_file(name, raw_args)
                {
                    push_joined_output(
                        UNRESOLVED_FILE_TARGET,
                        dir,
                        false,
                        &mut path_budget,
                        &mut targets,
                    );
                }
            }
        }
        "aria2c" => {
            let output_dir = effective_download_dir(name, raw_args);
            let dir = output_dir.as_deref();
            let mut path_budget = JoinedPathBudget::default();
            let (explicit_targets, explicit) = scan_aria2c_outputs(raw_args);
            for target in explicit_targets {
                // aria2c --out is always relative to --dir, even when the
                // output name is absolute.
                push_joined_output(&target, dir, false, &mut path_budget, &mut targets);
            }
            let auxiliary = scan_auxiliary_outputs(
                name,
                raw_args,
                &["--log", "--save-session", "--save-cookies"],
                &['l'],
                &[],
                &[],
                &[],
            );
            targets.extend(auxiliary);
            if !explicit {
                let urls = crate::network::download_url_candidates(name, raw_args);
                for url in &urls {
                    let target = derive_download_target_name(url);
                    push_joined_output(&target, dir, true, &mut path_budget, &mut targets);
                }
                if urls.is_empty() && has_unresolved_download_source(name, raw_args) {
                    push_joined_output(
                        UNRESOLVED_FILE_TARGET,
                        dir,
                        false,
                        &mut path_budget,
                        &mut targets,
                    );
                }
            }
            if has_unresolved_input_file(name, raw_args) {
                // aria2c --out applies only to command-line URLs; entries read
                // from --input-file still write to their own unresolved names.
                push_joined_output(
                    UNRESOLVED_FILE_TARGET,
                    dir,
                    false,
                    &mut path_budget,
                    &mut targets,
                );
            }
        }
        _ => {}
    }
    targets.into_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lower_to_intent, IntentProgram};
    use abalone_syntax::{parse_script, ShellDialect};

    fn lower(script: &str) -> IntentProgram {
        let syntax = parse_script(script, ShellDialect::Sh).unwrap();
        lower_to_intent(&syntax, ShellDialect::Sh)
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn curl_write_out_output_directives_emit_auxiliary_writes() {
        let multiple =
            lower("curl --write-out '%output{a.txt}%output{}%output{b.txt}' https://example.com");
        let paths = multiple.intents[0].affected_paths();
        assert!(paths.contains(&"a.txt".to_string()));
        assert!(paths.contains(&"b.txt".to_string()));
        assert!(!paths.contains(&UNRESOLVED_FILE_TARGET.to_string()));

        for (script, expected) in [
            (
                "curl '--write-out=%output{c.txt}' https://example.com",
                "c.txt",
            ),
            ("curl -s -w '%output{d.txt}' https://example.com", "d.txt"),
            ("curl -sw '%output{e.txt}' https://example.com", "e.txt"),
            ("curl -w'%output{f.txt}' https://example.com", "f.txt"),
            (
                "curl --write-out '%%output{ignored.txt}%output{g.txt}' https://example.com",
                "g.txt",
            ),
        ] {
            let lowered = lower(script);
            let paths = lowered.intents[0].affected_paths();
            assert!(paths.contains(&expected.to_string()), "{script}: {paths:?}");
        }
        let escaped = lower("curl --write-out '%%output{ignored.txt}' https://example.com");
        assert!(!escaped.intents[0].has_file_write());
    }

    #[test]
    fn curl_required_value_options_consume_and_redact_secret() {
        let marker = "deadbeef0123456789abcdef";
        for script in [
            format!("curl --httpsig-key {marker} https://files.example/"),
            format!("curl --httpsig-key={marker} https://files.example/"),
        ] {
            let lowered = lower(&script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["files.example".to_string()],
                "{script}"
            );
            assert_eq!(
                command.network_targets(),
                vec!["https://files.example/".to_string()],
                "{script}"
            );
            let actions = command.describe_actions().join(" ");
            assert!(
                !actions.to_ascii_lowercase().contains(marker),
                "{script}: {actions}"
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .all(|path| !path.to_ascii_lowercase().contains(marker)),
                "{script}: {:?}",
                command.affected_paths()
            );
        }
    }

    #[test]
    fn curl_ip_tos_value_does_not_shift_out_null_slot() {
        let lowered = lower(
            "curl --ip-tos CS5 --out-null -O https://files.example/first https://files.example/second",
        );
        let paths = lowered.intents[0].affected_paths();
        assert_eq!(paths, vec!["second".to_string()]);

        let details = download_output_target_details(
            "curl",
            &args(&[
                "--ip-tos",
                "CS5",
                "--out-null",
                "-O",
                "https://files.example/first",
                "https://files.example/second",
            ]),
        );
        assert_eq!(
            details,
            vec![DownloadOutputTarget {
                path: "second".to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn curl_ssl_sessions_records_replace_write_and_literal_dash() {
        for script in [
            "curl --ssl-sessions sessions.txt https://example.com",
            "curl --ssl-sessions=sessions.txt https://example.com",
            "curl --expand-ssl-sessions sessions.txt https://example.com",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(command.has_file_write(), "{script}");
            assert_eq!(
                command.affected_paths(),
                vec!["sessions.txt".to_string()],
                "{script}"
            );
        }

        let dash = lower("curl --ssl-sessions - https://example.com");
        assert!(dash.intents[0].has_file_write());
        assert_eq!(dash.intents[0].affected_paths(), vec!["-".to_string()]);

        let deduped = lower(
            "curl --ssl-sessions sessions.txt -w '%output{sessions.txt}' https://example.com",
        );
        assert_eq!(
            deduped.intents[0].affected_paths(),
            vec!["sessions.txt".to_string()]
        );
        assert_eq!(
            download_output_target_details(
                "curl",
                &args(&[
                    "--ssl-sessions",
                    "sessions.txt",
                    "--ssl-sessions",
                    "sessions.txt",
                    "https://example.com",
                ]),
            ),
            vec![DownloadOutputTarget {
                path: "sessions.txt".to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn curl_write_out_malformed_output_scan_is_bounded() {
        for total in [64 * 1024, 1024 * 1024] {
            let mut format = String::from("%output{kept.txt}");
            while format.len() < total {
                format.push_str("%output{");
            }
            let raw = vec![
                "-w".to_string(),
                format.clone(),
                "https://example.com".to_string(),
            ];
            let started = std::time::Instant::now();
            let details = download_output_target_details("curl", &raw);
            let elapsed = started.elapsed();
            assert_eq!(
                details,
                vec![DownloadOutputTarget {
                    path: "kept.txt".to_string(),
                    append: false,
                }],
                "format length {}",
                format.len()
            );
            assert!(
                elapsed < std::time::Duration::from_secs(2),
                "format length {} took {elapsed:?}",
                format.len()
            );
        }
    }

    #[test]
    fn wget_clustered_input_option_detection_respects_option_arity() {
        for items in [
            &["-qiurls.txt"][..],
            &["-qi", "urls.txt"][..],
            &["-q", "-i", "urls.txt"][..],
            &["-iurls.txt"][..],
        ] {
            assert!(
                has_unresolved_download_source("wget", &args(items)),
                "{items:?}"
            );
        }
        for items in [
            &["-Oout"][..],
            &["-Oout", "-q"][..],
            &["-Oi"][..],
            &["-qOout"][..],
            &["-O", "-i"][..],
            &["-q"][..],
        ] {
            assert!(
                !has_unresolved_download_source("wget", &args(items)),
                "{items:?}"
            );
        }
        assert!(lower("wget -qiurls.txt").intents[0].has_file_write());
    }

    #[test]
    fn curl_unresolved_scheme_remote_name_does_not_leak_credentials() {
        let raw = args(&[
            "-O",
            "--variable",
            "%S=s",
            "--expand-url",
            "http{{S}}://alice:SECRET@example.org/",
        ]);
        assert_eq!(
            download_output_target_details("curl", &raw),
            vec![DownloadOutputTarget {
                path: UNRESOLVED_FILE_TARGET.to_string(),
                append: false,
            }]
        );

        let lowered =
            lower("curl -O --variable '%S=s' --expand-url 'http{{S}}://alice:SECRET@example.org/'");
        let command = &lowered.intents[0];
        let paths = command.affected_paths();
        assert!(command.has_file_write(), "{paths:?}");
        assert_eq!(paths, vec![UNRESOLVED_FILE_TARGET.to_string()]);
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, .. } if paths.contains(&UNRESOLVED_FILE_TARGET.to_string())
        )));
        assert!(
            paths
                .iter()
                .all(|path| !path.contains("SECRET") && !path.contains("alice")),
            "{paths:?}"
        );
        let actions = command.describe_actions().join(" ");
        assert!(
            !actions.contains("SECRET") && !actions.contains("alice"),
            "{actions}"
        );
        assert!(!command
            .network_targets()
            .iter()
            .any(|target| target.contains("SECRET") || target.contains("alice")));

        assert_eq!(
            derive_download_target_name("http{{S}}://alice:SECRET@example.org/"),
            UNRESOLVED_FILE_TARGET.to_string()
        );

        // Known URLs still strip userinfo and derive the host or path name.
        for (script, expected) in [
            ("curl -O https://alice:password@example.org/", "example.org"),
            ("curl -O https://alice:SECRET@example.org/report", "report"),
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(command.has_file_write(), "{script}");
            assert_eq!(
                command.affected_paths(),
                vec![expected.to_string()],
                "{script}"
            );
            let actions = command.describe_actions().join(" ");
            assert!(
                !actions.contains("SECRET")
                    && !actions.contains("alice")
                    && !actions.contains("password"),
                "{script}: {actions}"
            );
        }

        // Other unresolved shapes remain conservative and never leak userinfo.
        for (raw, expected) in [
            (
                args(&[
                    "-O",
                    "--expand-url",
                    "{{missing}}://alice:SECRET@example.org/",
                ]),
                UNRESOLVED_FILE_TARGET,
            ),
            (
                args(&["-O", "//alice:SECRET@example.org/"]),
                UNRESOLVED_FILE_TARGET,
            ),
            (
                args(&[
                    "-O",
                    "--variable",
                    "%H=example.org",
                    "--expand-url",
                    "https://alice:SECRET@{{H}}/{{missing}}",
                ]),
                "{{missing}}",
            ),
        ] {
            let details = download_output_target_details("curl", &raw);
            assert_eq!(
                details,
                vec![DownloadOutputTarget {
                    path: expected.to_string(),
                    append: false,
                }],
                "{raw:?}"
            );
            assert!(details
                .iter()
                .all(|target| !target.path.contains("SECRET") && !target.path.contains("alice")));
        }
    }

    #[test]
    fn curl_remote_filename_keeps_at_sign_after_authority() {
        for (script, expected) in [
            ("curl -O https://example.com/releases/file@v2", "file@v2"),
            ("curl -O example.com/releases/file@v2", "file@v2"),
            (
                "curl -O https://user@example.com/releases/file@v2",
                "file@v2",
            ),
            ("curl -O https://user@example.com/releases/file", "file"),
        ] {
            let lowered = lower(script);
            let paths = lowered.intents[0].affected_paths();
            assert!(paths.contains(&expected.to_string()), "{script}: {paths:?}");
            assert!(!paths.contains(&"v2".to_string()), "{script}: {paths:?}");
        }
        assert_eq!(
            derive_download_target_name("example.com/releases/file@v2"),
            "file@v2".to_string()
        );
    }

    #[test]
    fn curl_write_out_append_and_dash_outputs_are_preserved() {
        let appended = lower("curl -w '%output{>>/tmp/report}' https://example.com");
        let paths = appended.intents[0].affected_paths();
        assert!(paths.contains(&"/tmp/report".to_string()), "{paths:?}");
        assert!(!paths.contains(&">>/tmp/report".to_string()), "{paths:?}");

        let dash = lower("curl -w '%output{-}' https://example.com");
        let paths = dash.intents[0].affected_paths();
        assert!(paths.contains(&"-".to_string()), "{paths:?}");

        let details = download_output_target_details(
            "curl",
            &args(&[
                "-w",
                "%output{>>report.log}%output{plain.log}%output{>>}%output{}%output{-}%%output{escaped.log}",
                "https://example.com",
            ]),
        );
        assert_eq!(
            details,
            vec![
                DownloadOutputTarget {
                    path: "report.log".to_string(),
                    append: true,
                },
                DownloadOutputTarget {
                    path: "plain.log".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "-".to_string(),
                    append: false,
                },
            ]
        );
    }

    #[test]
    fn curl_output_dir_applies_to_output_paths_per_segment() {
        for script in [
            "curl --output-dir /tmp/restricted -O https://example.com/report",
            "curl --output-dir=/tmp/restricted -O https://example.com/report",
        ] {
            let lowered = lower(script);
            let paths = lowered.intents[0].affected_paths();
            assert!(
                paths.contains(&"/tmp/restricted/report".to_string()),
                "{script}: {paths:?}"
            );
            assert!(
                !paths.contains(&"report".to_string()),
                "{script}: {paths:?}"
            );
        }

        for script in [
            "curl --output-dir /tmp/restricted -o report.txt https://example.com/source",
            "curl --output-dir=/tmp/restricted --output report.txt https://example.com/source",
        ] {
            let lowered = lower(script);
            let paths = lowered.intents[0].affected_paths();
            assert!(
                paths.contains(&"/tmp/restricted/report.txt".to_string()),
                "{script}: {paths:?}"
            );
        }

        // curl prepends --output-dir to the destination name even when it is absolute.
        let absolute = lower(
            "curl --output-dir /tmp/restricted -o /var/tmp/report.txt https://example.com/source",
        );
        let paths = absolute.intents[0].affected_paths();
        assert!(
            paths.contains(&"/tmp/restricted/var/tmp/report.txt".to_string()),
            "{paths:?}"
        );

        // --output-dir is local to a --next segment, and the last value wins.
        let next = lower(
            "curl --output-dir /tmp/first -O https://example.com/a --next -O https://example.com/b",
        );
        let paths = next.intents[0].affected_paths();
        assert!(paths.contains(&"/tmp/first/a".to_string()), "{paths:?}");
        assert!(paths.contains(&"b".to_string()), "{paths:?}");
        assert!(!paths.contains(&"/tmp/first/b".to_string()), "{paths:?}");

        let last = lower(
            "curl --output-dir /tmp/first --output-dir=/tmp/second -O https://example.com/report",
        );
        let paths = last.intents[0].affected_paths();
        assert!(
            paths.contains(&"/tmp/second/report".to_string()),
            "{paths:?}"
        );
        assert!(
            !paths.contains(&"/tmp/first/report".to_string()),
            "{paths:?}"
        );

        // -o - remains stdout, and %output{} is not relocated by --output-dir.
        let stdout = lower("curl --output-dir /tmp/restricted -o - https://example.com/source");
        assert!(!stdout.intents[0].has_file_write());
        assert!(!stdout.intents[0]
            .affected_paths()
            .contains(&"-".to_string()));

        let writeout = lower(
            "curl --output-dir /tmp/restricted -o - -w '%output{note.txt}' https://example.com",
        );
        let paths = writeout.intents[0].affected_paths();
        assert!(paths.contains(&"note.txt".to_string()), "{paths:?}");
        assert!(
            !paths.contains(&"/tmp/restricted/note.txt".to_string()),
            "{paths:?}"
        );
    }

    #[test]
    fn curl_out_null_consumes_transfer_output_slot() {
        let details = download_output_target_details(
            "curl",
            &args(&[
                "--out-null",
                "-O",
                "https://files.example/first",
                "https://files.example/second",
            ]),
        );
        assert_eq!(
            details,
            vec![DownloadOutputTarget {
                path: "second".to_string(),
                append: false,
            }]
        );

        let lowered =
            lower("curl --out-null -O https://files.example/first https://files.example/second");
        let command = &lowered.intents[0];
        let paths = command.affected_paths();
        assert!(paths.contains(&"second".to_string()), "{paths:?}");
        assert!(!paths.contains(&"first".to_string()), "{paths:?}");
        assert!(command.has_file_write());

        // Only the long boolean spelling consumes a slot; value forms are not --out-null.
        let inline = download_output_target_details(
            "curl",
            &args(&[
                "--out-null=ignored",
                "-O",
                "https://files.example/first",
                "https://files.example/second",
            ]),
        );
        assert_eq!(
            inline,
            vec![DownloadOutputTarget {
                path: "first".to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn curl_derived_dash_filename_is_literal_not_stdout() {
        let plain =
            download_output_target_details("curl", &args(&["-O", "https://files.example/-"]));
        assert_eq!(
            plain,
            vec![DownloadOutputTarget {
                path: "-".to_string(),
                append: false,
            }]
        );

        let lowered = lower("curl -O https://files.example/-");
        let command = &lowered.intents[0];
        assert!(command.has_file_write());
        assert!(command.affected_paths().contains(&"-".to_string()));

        let with_dir = download_output_target_details(
            "curl",
            &args(&["--output-dir", "downloads", "-O", "https://files.example/-"]),
        );
        assert_eq!(
            with_dir,
            vec![DownloadOutputTarget {
                path: "downloads/-".to_string(),
                append: false,
            }]
        );

        let lowered = lower("curl --output-dir downloads -O https://files.example/-");
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&"downloads/-".to_string()), "{paths:?}");

        // Explicit -o - remains stdout even with --output-dir.
        for items in [
            &["-o", "-", "https://files.example/data"][..],
            &[
                "--output-dir",
                "downloads",
                "-o",
                "-",
                "https://files.example/data",
            ][..],
        ] {
            assert!(
                download_output_target_details("curl", &args(items)).is_empty(),
                "{items:?}"
            );
        }
    }

    #[test]
    fn curl_joined_path_budget_does_not_suppress_independent_outputs() {
        let dir = "d".repeat(64 * 1024);
        let mut raw = args(&["--output-dir", dir.as_str()]);
        for index in 0..32 {
            raw.push("-o".to_string());
            raw.push(format!("file{index}"));
        }
        raw.extend(args(&[
            "--next",
            "-o",
            "report",
            "https://files.example/data",
            "--next",
            "-O",
            "https://files.example/derived",
        ]));
        let details = download_output_target_details("curl", &raw);
        assert!(
            details
                .iter()
                .any(|target| target.path == UNRESOLVED_FILE_TARGET),
            "{details:?}"
        );
        assert!(
            details.iter().any(|target| target.path == "report"),
            "{details:?}"
        );
        assert!(
            details.iter().any(|target| target.path == "derived"),
            "{details:?}"
        );
    }

    #[test]
    fn curl_output_dir_normalizes_trailing_slashes_once() {
        let dir = format!("downloads{}", "/".repeat(65_536));
        let mut raw = args(&["--output-dir", dir.as_str()]);
        for _ in 0..20_000 {
            raw.push("-o".to_string());
            raw.push("x".to_string());
        }
        raw.push("https://files.example/data".to_string());
        let details = download_output_target_details("curl", &raw);
        assert_eq!(
            details,
            vec![DownloadOutputTarget {
                path: "downloads/x".to_string(),
                append: false,
            }]
        );

        for dir in ["/", "///"] {
            let details = download_output_target_details(
                "curl",
                &args(&["--output-dir", dir, "-O", "https://files.example/report"]),
            );
            assert_eq!(
                details,
                vec![DownloadOutputTarget {
                    path: "/report".to_string(),
                    append: false,
                }],
                "{dir}"
            );
        }

        let normalized = download_output_target_details(
            "curl",
            &args(&[
                "--output-dir",
                "downloads//",
                "--output",
                "report",
                "https://files.example/data",
            ]),
        );
        assert_eq!(
            normalized,
            vec![DownloadOutputTarget {
                path: "downloads/report".to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn curl_expanded_options_route_to_ordinary_output_handlers() {
        for (script, expected) in [
            (
                "curl --expand-write-out '%output{report.txt}done' https://example.com/source",
                "report.txt",
            ),
            (
                "curl '--expand-write-out=%output{report.txt}done' https://example.com/source",
                "report.txt",
            ),
            (
                "curl --expand-dump-header headers.log https://example.com/source",
                "headers.log",
            ),
            (
                "curl --expand-dump-header=headers.log https://example.com/source",
                "headers.log",
            ),
            (
                "curl --expand-cookie-jar jar.txt https://example.com/source",
                "jar.txt",
            ),
            (
                "curl --expand-cookie-jar=jar.txt https://example.com/source",
                "jar.txt",
            ),
            (
                "curl --expand-output file https://example.com/source",
                "file",
            ),
            (
                "curl --expand-output=file https://example.com/source",
                "file",
            ),
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec![expected.to_string()],
                "{script}"
            );
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileWrite { paths, .. } if paths == &vec![expected.to_string()]
                )),
                "{script}: {:?}",
                command.effects
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"example.com".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }

        for (script, expected) in [
            (
                "curl --expand-output-dir /tmp/dir --expand-output file https://example.com/source",
                "/tmp/dir/file",
            ),
            (
                "curl --expand-output-dir=/tmp/dir --expand-output=file https://example.com/source",
                "/tmp/dir/file",
            ),
            (
                "curl --expand-output-dir /tmp/dir -O https://example.com/report",
                "/tmp/dir/report",
            ),
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec![expected.to_string()],
                "{script}"
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"example.com".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }

        let unresolved = lower("curl --expand-write-out @format.txt https://example.com/source");
        let command = &unresolved.intents[0];
        assert_eq!(
            command.affected_paths(),
            vec!["format.txt".to_string(), UNRESOLVED_FILE_TARGET.to_string()]
        );
        assert!(command.has_file_write());
        assert!(
            command
                .network_domains()
                .contains(&"example.com".to_string()),
            "{:?}",
            command.network_domains()
        );
    }

    #[test]
    fn curl_last_write_out_wins_per_segment() {
        let overwritten = lower("curl -w '%output{unused}' -w '%{http_code}' https://example.com");
        assert!(!overwritten.intents[0].has_file_write());
        assert!(!overwritten.intents[0]
            .affected_paths()
            .contains(&"unused".to_string()));

        let details = download_output_target_details(
            "curl",
            &args(&[
                "-w",
                "%output{unused.log}",
                "--write-out=%output{>>final.log}%output{kept.log}",
                "https://example.com",
            ]),
        );
        assert_eq!(
            details,
            vec![
                DownloadOutputTarget {
                    path: "final.log".to_string(),
                    append: true,
                },
                DownloadOutputTarget {
                    path: "kept.log".to_string(),
                    append: false,
                },
            ]
        );

        for items in [
            &[
                "-sw",
                "%output{unused.log}",
                "-w",
                "%output{kept.log}",
                "https://example.com",
            ][..],
            &[
                "-w%output{unused.log}",
                "-w%output{kept.log}",
                "https://example.com",
            ][..],
            &[
                "--write-out",
                "%output{unused.log}",
                "--write-out",
                "%output{kept.log}",
                "https://example.com",
            ][..],
        ] {
            assert_eq!(
                download_output_target_details("curl", &args(items)),
                vec![DownloadOutputTarget {
                    path: "kept.log".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        let segments = download_output_target_details(
            "curl",
            &args(&[
                "-w",
                "%output{unused-first.log}",
                "-w",
                "%output{first.log}",
                "https://example.com/first",
                "--next",
                "--write-out=%output{second.log}",
                "https://example.com/second",
            ]),
        );
        assert_eq!(
            segments,
            vec![
                DownloadOutputTarget {
                    path: "first.log".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "second.log".to_string(),
                    append: false,
                },
            ]
        );

        let appended =
            lower("curl -w '%output{>>stale.log}' -w '%output{>>report.log}' https://example.com");
        assert!(!appended.intents[0]
            .affected_paths()
            .contains(&"stale.log".to_string()));
        assert!(appended.intents[0].effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, append } if paths.contains(&"report.log".to_string()) && *append
        )));
    }

    #[test]
    fn wget_mixed_input_file_and_known_url_track_unresolved_source() {
        for items in [
            &["-qiurls.txt", "https://files.example/known.txt"][..],
            &["-i", "urls.txt", "https://files.example/known.txt"][..],
            &[
                "--input-file",
                "urls.txt",
                "https://files.example/known.txt",
            ][..],
            &["--input-file=urls.txt", "https://files.example/known.txt"][..],
            &["--input-f=urls.txt", "https://files.example/known.txt"][..],
            &["--input-f", "urls.txt", "https://files.example/known.txt"][..],
        ] {
            let details = download_output_target_details("wget", &args(items));
            assert_eq!(
                details,
                vec![
                    DownloadOutputTarget {
                        path: "known.txt".to_string(),
                        append: false,
                    },
                    DownloadOutputTarget {
                        path: UNRESOLVED_FILE_TARGET.to_string(),
                        append: false,
                    },
                ],
                "{items:?}"
            );
        }

        let lowered = lower("wget -qiurls.txt https://files.example/known.txt");
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&"known.txt".to_string()), "{paths:?}");
        assert!(
            paths.contains(&UNRESOLVED_FILE_TARGET.to_string()),
            "{paths:?}"
        );

        // Non-mixed cases: an input file alone stays unresolved, and a plain
        // known URL still derives only its filename.
        assert_eq!(
            download_output_target_details("wget", &args(&["-qiurls.txt"])),
            vec![DownloadOutputTarget {
                path: UNRESOLVED_FILE_TARGET.to_string(),
                append: false,
            }]
        );
        assert!(lower("wget -qiurls.txt").intents[0].has_file_write());
        assert_eq!(
            download_output_target_details("wget", &args(&["https://files.example/known.txt"]),),
            vec![DownloadOutputTarget {
                path: "known.txt".to_string(),
                append: false,
            }]
        );
        assert!(!lower("wget https://files.example/known.txt").intents[0]
            .affected_paths()
            .contains(&UNRESOLVED_FILE_TARGET.to_string()));
    }

    #[test]
    fn wget_mixed_input_file_exclusions_retain_stdout_and_spider_behavior() {
        for script in [
            "wget --spider -qiurls.txt https://files.example/known.txt",
            "wget -O - -qiurls.txt https://files.example/known.txt",
        ] {
            let lowered = lower(script);
            let intent = &lowered.intents[0];
            assert!(
                !intent.has_file_write(),
                "{script}: {:?}",
                intent.affected_paths()
            );
            assert!(!intent
                .affected_paths()
                .contains(&UNRESOLVED_FILE_TARGET.to_string()));
        }

        assert!(download_output_target_details(
            "wget",
            &args(&["--spider", "-qiurls.txt", "https://files.example/known.txt"]),
        )
        .is_empty());
        assert!(download_output_target_details(
            "wget",
            &args(&[
                "-O",
                "-",
                "-i",
                "urls.txt",
                "https://files.example/known.txt",
            ]),
        )
        .is_empty());
    }

    #[test]
    fn aria2c_mixed_input_file_and_known_url_track_unresolved_source() {
        for items in [
            &["-i", "urls.txt", "https://files.example/known.txt"][..],
            &[
                "--input-file",
                "urls.txt",
                "https://files.example/known.txt",
            ][..],
            &["--input-file=urls.txt", "https://files.example/known.txt"][..],
        ] {
            assert_eq!(
                download_output_target_details("aria2c", &args(items)),
                vec![
                    DownloadOutputTarget {
                        path: "known.txt".to_string(),
                        append: false,
                    },
                    DownloadOutputTarget {
                        path: UNRESOLVED_FILE_TARGET.to_string(),
                        append: false,
                    },
                ],
                "{items:?}"
            );
        }

        // --out applies only to command-line URLs; entries read from
        // --input-file still write to their own unresolved remote names.
        assert_eq!(
            download_output_target_details(
                "aria2c",
                &args(&[
                    "-i",
                    "urls.txt",
                    "-o",
                    "out.bin",
                    "https://files.example/known.txt",
                ]),
            ),
            vec![
                DownloadOutputTarget {
                    path: "out.bin".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                },
            ]
        );
    }

    #[test]
    fn wget_directory_prefix_resolves_derived_names() {
        for items in [
            &["-P", "/tmp/restricted", "https://example.com/report"][..],
            &["-P/tmp/restricted", "https://example.com/report"][..],
            &["-qP/tmp/restricted", "https://example.com/report"][..],
            &["-qP", "/tmp/restricted", "https://example.com/report"][..],
            &[
                "--directory-prefix",
                "/tmp/restricted",
                "https://example.com/report",
            ][..],
            &[
                "--directory-prefix=/tmp/restricted",
                "https://example.com/report",
            ][..],
            &[
                "--directory-pref=/tmp/restricted",
                "https://example.com/report",
            ][..],
            &[
                "--directory-pref",
                "/tmp/restricted",
                "https://example.com/report",
            ][..],
            &["-P", "/tmp/restricted/", "https://example.com/report"][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "/tmp/restricted/report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        // The last prefix wins; an empty prefix resets to the current directory.
        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&[
                    "-P",
                    "/tmp/first",
                    "--directory-prefix=/tmp/second",
                    "https://example.com/report",
                ]),
            ),
            vec![DownloadOutputTarget {
                path: "/tmp/second/report".to_string(),
                append: false,
            }]
        );
        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&["-P", "/tmp/first", "-P", "", "https://example.com/report",]),
            ),
            vec![DownloadOutputTarget {
                path: "report".to_string(),
                append: false,
            }]
        );

        // Ambiguous long prefixes are not resolved to --directory-prefix.
        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&["--d=/tmp/restricted", "https://example.com/report"]),
            ),
            vec![DownloadOutputTarget {
                path: "report".to_string(),
                append: false,
            }]
        );

        let lowered = lower("wget -P /tmp/restricted https://example.com/report");
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&"/tmp/restricted/report".to_string()),
            "{paths:?}"
        );
        assert!(!paths.contains(&"report".to_string()), "{paths:?}");
    }

    #[test]
    fn wget_directory_prefix_leaves_explicit_and_auxiliary_paths() {
        for items in [
            &[
                "-P",
                "/tmp/restricted",
                "-O",
                "report.txt",
                "https://example.com/source",
            ][..],
            &[
                "-P",
                "/tmp/restricted",
                "-Oreport.txt",
                "https://example.com/source",
            ][..],
            &[
                "-P",
                "/tmp/restricted",
                "--output-document=report.txt",
                "https://example.com/source",
            ][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report.txt".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        let absolute = download_output_target_details(
            "wget",
            &args(&[
                "-P",
                "/tmp/restricted",
                "-O",
                "/var/tmp/report.txt",
                "https://example.com/source",
            ]),
        );
        assert_eq!(
            absolute,
            vec![DownloadOutputTarget {
                path: "/var/tmp/report.txt".to_string(),
                append: false,
            }]
        );

        // Auxiliary log and cookie paths are not relocated by -P.
        let auxiliary = download_output_target_details(
            "wget",
            &args(&[
                "-P",
                "/tmp/restricted",
                "-o",
                "wget.log",
                "--save-cookies",
                "cookies.txt",
                "https://example.com/report",
            ]),
        );
        assert_eq!(
            auxiliary,
            vec![
                DownloadOutputTarget {
                    path: "wget.log".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "cookies.txt".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "/tmp/restricted/report".to_string(),
                    append: false,
                },
            ]
        );

        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&[
                    "-P",
                    "/tmp/restricted",
                    "-qiurls.txt",
                    "https://files.example/known.txt",
                ]),
            ),
            vec![
                DownloadOutputTarget {
                    path: "/tmp/restricted/known.txt".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                },
            ]
        );
    }

    #[test]
    fn aria2c_directory_resolves_derived_and_explicit_names() {
        for items in [
            &["-d", "/tmp/restricted", "https://example.com/report"][..],
            &["-d/tmp/restricted", "https://example.com/report"][..],
            &["-qd/tmp/restricted", "https://example.com/report"][..],
            &["-qd", "/tmp/restricted", "https://example.com/report"][..],
            &["--dir", "/tmp/restricted", "https://example.com/report"][..],
            &["--dir=/tmp/restricted", "https://example.com/report"][..],
            &["-d", "/tmp/restricted/", "https://example.com/report"][..],
        ] {
            assert_eq!(
                download_output_target_details("aria2c", &args(items)),
                vec![DownloadOutputTarget {
                    path: "/tmp/restricted/report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        for items in [
            &[
                "-d",
                "/tmp/restricted",
                "-o",
                "out.bin",
                "https://files.example/known.txt",
            ][..],
            &[
                "-d",
                "/tmp/restricted",
                "-oout.bin",
                "https://files.example/known.txt",
            ][..],
            &[
                "-d",
                "/tmp/restricted",
                "--out=out.bin",
                "https://files.example/known.txt",
            ][..],
            &[
                "--dir=/tmp/restricted/",
                "--out",
                "out.bin",
                "https://files.example/known.txt",
            ][..],
        ] {
            assert_eq!(
                download_output_target_details("aria2c", &args(items)),
                vec![DownloadOutputTarget {
                    path: "/tmp/restricted/out.bin".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        // aria2c documents --out as relative to --dir even when absolute.
        assert_eq!(
            download_output_target_details(
                "aria2c",
                &args(&[
                    "-d",
                    "/tmp/restricted",
                    "-o",
                    "/var/tmp/out.bin",
                    "https://files.example/known.txt",
                ]),
            ),
            vec![DownloadOutputTarget {
                path: "/tmp/restricted//var/tmp/out.bin".to_string(),
                append: false,
            }]
        );

        // The last --dir wins.
        assert_eq!(
            download_output_target_details(
                "aria2c",
                &args(&[
                    "--dir=/tmp/first",
                    "-d",
                    "/tmp/second",
                    "https://example.com/report",
                ]),
            ),
            vec![DownloadOutputTarget {
                path: "/tmp/second/report".to_string(),
                append: false,
            }]
        );

        // Input-file entries are unresolved but originate under --dir, while
        // --out applies only to the command-line URL.
        assert_eq!(
            download_output_target_details(
                "aria2c",
                &args(&[
                    "-d",
                    "/tmp/restricted",
                    "-i",
                    "urls.txt",
                    "-o",
                    "out.bin",
                    "https://files.example/known.txt",
                ]),
            ),
            vec![
                DownloadOutputTarget {
                    path: "/tmp/restricted/out.bin".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                },
            ]
        );

        // Auxiliary log and session paths are not relocated by --dir.
        let auxiliary = download_output_target_details(
            "aria2c",
            &args(&[
                "-d/tmp/restricted",
                "--log",
                "aria.log",
                "--save-session",
                "aria.session",
                "https://example.com/report",
            ]),
        );
        assert_eq!(
            auxiliary,
            vec![
                DownloadOutputTarget {
                    path: "aria.log".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "aria.session".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "/tmp/restricted/report".to_string(),
                    append: false,
                },
            ]
        );
    }

    #[test]
    fn curl_request_target_arity_preserves_remote_name_derivation() {
        let details = download_output_target_details(
            "curl",
            &args(&[
                "-O",
                "--request-target",
                "/alternate",
                "https://files.example/report",
            ]),
        );
        assert_eq!(
            details,
            vec![DownloadOutputTarget {
                path: "report".to_string(),
                append: false,
            }]
        );

        let lowered = lower("curl -O --request-target /alternate https://files.example/report");
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&"report".to_string()), "{paths:?}");
        assert!(!paths.contains(&"alternate".to_string()), "{paths:?}");
    }

    #[test]
    fn curl_external_write_out_formats_are_unresolved_writes() {
        for items in [
            &["-w", "@format.txt", "https://example.com"][..],
            &["--write-out=@format.txt", "https://example.com"][..],
            &["-sw", "@format.txt", "https://example.com"][..],
            &["-w@format.txt", "https://example.com"][..],
            &["-w", "@-", "https://example.com"][..],
        ] {
            assert_eq!(
                download_output_target_details("curl", &args(items)),
                vec![DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        let lowered = lower("curl -w @format.txt https://example.com");
        assert!(lowered.intents[0]
            .affected_paths()
            .contains(&UNRESOLVED_FILE_TARGET.to_string()));

        // A later literal write-out overrides an earlier external format.
        assert_eq!(
            download_output_target_details(
                "curl",
                &args(&[
                    "-w",
                    "@format.txt",
                    "-w",
                    "%{http_code}",
                    "https://example.com",
                ]),
            ),
            Vec::new()
        );
        assert_eq!(
            download_output_target_details(
                "curl",
                &args(&[
                    "-w",
                    "@format.txt",
                    "--write-out=%output{kept.txt}",
                    "https://example.com",
                ]),
            ),
            vec![DownloadOutputTarget {
                path: "kept.txt".to_string(),
                append: false,
            }]
        );

        // A later external format overrides an earlier literal format.
        let details = download_output_target_details(
            "curl",
            &args(&[
                "-w",
                "%output{ignored.txt}",
                "-w",
                "@format.txt",
                "https://example.com",
            ]),
        );
        assert_eq!(
            details,
            vec![DownloadOutputTarget {
                path: UNRESOLVED_FILE_TARGET.to_string(),
                append: false,
            }]
        );
        let lowered = lower("curl -w '%output{ignored.txt}' -w @format.txt https://example.com");
        let paths = lowered.intents[0].affected_paths();
        assert!(
            paths.contains(&UNRESOLVED_FILE_TARGET.to_string()),
            "{paths:?}"
        );
        assert!(!paths.contains(&"ignored.txt".to_string()), "{paths:?}");

        // Literal directives, append semantics, and %% escapes are unchanged
        // across segments.
        assert_eq!(
            download_output_target_details(
                "curl",
                &args(&[
                    "-w",
                    "@format.txt",
                    "https://example.com/first",
                    "--next",
                    "-w",
                    "%output{>>kept.log}%output{done.log}%%output{escaped.log}",
                    "https://example.com/second",
                ]),
            ),
            vec![
                DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "kept.log".to_string(),
                    append: true,
                },
                DownloadOutputTarget {
                    path: "done.log".to_string(),
                    append: false,
                },
            ]
        );
    }

    #[test]
    fn wget_append_output_marks_append_semantics() {
        let details = download_output_target_details(
            "wget",
            &args(&[
                "-o",
                "truncate.log",
                "--output-file=other.log",
                "-a",
                "report.log",
                "--append-output",
                "second.log",
                "--append-output=third.log",
                "-afourth.log",
                "-qafifth.log",
                "-O",
                "-",
                "https://example.com",
            ]),
        );
        assert_eq!(
            details,
            vec![
                DownloadOutputTarget {
                    path: "truncate.log".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "other.log".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "report.log".to_string(),
                    append: true,
                },
                DownloadOutputTarget {
                    path: "second.log".to_string(),
                    append: true,
                },
                DownloadOutputTarget {
                    path: "third.log".to_string(),
                    append: true,
                },
                DownloadOutputTarget {
                    path: "fourth.log".to_string(),
                    append: true,
                },
                DownloadOutputTarget {
                    path: "fifth.log".to_string(),
                    append: true,
                },
            ]
        );

        let lowered = lower("wget -a report.log -O - https://example.com");
        let effects = &lowered.intents[0].effects;
        assert!(
            effects.contains(&Effect::FileWrite {
                paths: vec!["report.log".to_string()],
                append: true,
            }),
            "{effects:?}"
        );
        assert!(!effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, append: false } if paths.contains(&"report.log".to_string())
        )));
        assert!(!effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, .. } if paths.contains(&"-".to_string())
        )));
    }

    #[test]
    fn wget_rejected_log_is_recorded_for_full_abbreviated_and_spider_forms() {
        for (script, items) in [
            (
                "wget --rejected-log reject.log https://files.example/index.html",
                &[
                    "--rejected-log",
                    "reject.log",
                    "https://files.example/index.html",
                ][..],
            ),
            (
                "wget --rejected-log=reject.log https://files.example/index.html",
                &[
                    "--rejected-log=reject.log",
                    "https://files.example/index.html",
                ][..],
            ),
            (
                "wget --rejected-l reject.log https://files.example/index.html",
                &[
                    "--rejected-l",
                    "reject.log",
                    "https://files.example/index.html",
                ][..],
            ),
            (
                "wget --rejected-l=reject.log https://files.example/index.html",
                &[
                    "--rejected-l=reject.log",
                    "https://files.example/index.html",
                ][..],
            ),
            (
                "wget --rejected=reject.log https://files.example/index.html",
                &["--rejected=reject.log", "https://files.example/index.html"][..],
            ),
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![
                    DownloadOutputTarget {
                        path: "reject.log".to_string(),
                        append: false,
                    },
                    DownloadOutputTarget {
                        path: "index.html".to_string(),
                        append: false,
                    },
                ],
                "{items:?}"
            );
            let lowered = lower(script);
            let paths = lowered.intents[0].affected_paths();
            assert!(
                paths.contains(&"reject.log".to_string()),
                "{script}: {paths:?}"
            );
            assert!(
                paths.contains(&"index.html".to_string()),
                "{script}: {paths:?}"
            );
        }

        let spider = lower("wget -r --spider --rejected-log=reject.log https://files.example/");
        let command = &spider.intents[0];
        assert_eq!(command.affected_paths(), vec!["reject.log".to_string()]);
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, append: false }
                if paths == &vec!["reject.log".to_string()]
        )));
        assert!(
            command
                .network_domains()
                .contains(&"files.example".to_string()),
            "{:?}",
            command.network_domains()
        );
        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&[
                    "--spider",
                    "--rejected-log",
                    "reject.log",
                    "https://files.example/",
                ]),
            ),
            vec![DownloadOutputTarget {
                path: "reject.log".to_string(),
                append: false,
            }]
        );

        // Auxiliary logs are still recorded when stdout is the download target.
        let stdout = lower("wget -O - --rejected-log=reject.log https://files.example/");
        let paths = stdout.intents[0].affected_paths();
        assert_eq!(paths, vec!["reject.log".to_string()]);
    }

    #[test]
    fn wget_rejected_log_dash_is_a_literal_file_target() {
        for items in [
            &["--rejected-log", "-", "https://files.example/index.html"][..],
            &["--rejected-log=-", "https://files.example/index.html"][..],
            &["--rejected-l", "-", "https://files.example/index.html"][..],
            &["--rejected-l=-", "https://files.example/index.html"][..],
            &["--rejected", "-", "https://files.example/index.html"][..],
            &["--rejected=-", "https://files.example/index.html"][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![
                    DownloadOutputTarget {
                        path: "-".to_string(),
                        append: false,
                    },
                    DownloadOutputTarget {
                        path: "index.html".to_string(),
                        append: false,
                    },
                ],
                "{items:?}"
            );
        }

        for script in [
            "wget -r --spider --rejected-log=- https://files.example/",
            "wget -r --spider --rejected-log - https://files.example/",
            "wget -r --spider --rejected-l=- https://files.example/",
            "wget -r --spider --rejected-l - https://files.example/",
            "wget -r --spider --rejected=- https://files.example/",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(command.affected_paths(), vec!["-".to_string()], "{script}");
            assert!(command.has_file_write(), "{script}");
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileWrite { paths, append: false }
                        if paths == &vec!["-".to_string()]
                )),
                "{script}: {:?}",
                command.effects
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"files.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }

        // Normal rejection logs and genuine stdout targets keep their behavior.
        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&[
                    "--rejected-log",
                    "reject.log",
                    "https://files.example/index.html",
                ]),
            ),
            vec![
                DownloadOutputTarget {
                    path: "reject.log".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "index.html".to_string(),
                    append: false,
                },
            ]
        );
        assert!(download_output_target_details(
            "wget",
            &args(&["--output-document", "-", "https://files.example/index.html",]),
        )
        .is_empty());
        assert!(download_output_target_details(
            "wget",
            &args(&["-O", "-", "https://files.example/index.html"]),
        )
        .is_empty());
    }

    #[test]
    fn httpie_explicit_output_forms_emit_write_targets() {
        for (script, expected) in [
            ("http -o report https://allowed.example/", "report"),
            ("http --output report https://allowed.example/", "report"),
            ("http -o=report https://allowed.example/", "report"),
            ("http --output=report https://allowed.example/", "report"),
            ("http -oreport https://allowed.example/", "report"),
            ("https -o report https://allowed.example/", "report"),
            ("https --output=report https://allowed.example/", "report"),
            ("xh -o report https://allowed.example/", "report"),
            ("xh --output=report https://allowed.example/", "report"),
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec![expected.to_string()],
                "{script}"
            );
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileWrite { paths, append: false }
                        if paths == &vec![expected.to_string()]
                )),
                "{script}: {:?}",
                command.effects
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"allowed.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }

        for script in [
            "http -o - https://allowed.example/",
            "http --output - https://allowed.example/",
            "http -o=- https://allowed.example/",
            "http --output=- https://allowed.example/",
            "https -o - https://allowed.example/",
            "xh --output - https://allowed.example/",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(
                !command.has_file_write(),
                "{script}: {:?}",
                command.affected_paths()
            );
            assert!(
                !command.affected_paths().contains(&"-".to_string()),
                "{script}: {:?}",
                command.affected_paths()
            );
        }
    }

    #[test]
    fn httpie_option_values_do_not_become_output_or_url_targets() {
        for script in [
            "http -b https://allowed.example/",
            "http --body https://allowed.example/",
            "http --form https://allowed.example/",
            "http -H https://allowed.example/",
            "http --header https://allowed.example/",
            "http -u https://allowed.example/",
            "http --user https://allowed.example/",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(
                !command.has_file_write(),
                "{script}: {:?}",
                command.affected_paths()
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"allowed.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }

        let lowered = lower("http -H -u -a token -o report https://allowed.example/");
        let command = &lowered.intents[0];
        assert_eq!(command.affected_paths(), vec!["report".to_string()]);
        assert_eq!(
            command.network_domains(),
            vec!["allowed.example".to_string()]
        );
        assert_eq!(
            download_output_target_details(
                "http",
                &args(&["-H", "-u", "-o", "report", "https://allowed.example/"]),
            ),
            vec![DownloadOutputTarget {
                path: "report".to_string(),
                append: false,
            }]
        );
        assert!(download_output_target_details(
            "https",
            &args(&["-b", "-o", "-", "https://allowed.example/"]),
        )
        .is_empty());
    }

    #[test]
    fn wget_abbreviated_output_document_and_append_options() {
        for items in [
            &["--output-doc=/tmp/result", "https://example.com"][..],
            &["--output-doc", "/tmp/result", "https://example.com"][..],
            &["--output-docu=/tmp/result", "https://example.com"][..],
            &["--output-d", "/tmp/result", "https://example.com"][..],
            &["-O", "/tmp/result", "https://example.com"][..],
            &["-O/tmp/result", "https://example.com"][..],
            &["--output-document=/tmp/result", "https://example.com"][..],
            &["--output-document", "/tmp/result", "https://example.com"][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "/tmp/result".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        // Explicit output-document targets are not relocated by -P.
        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&[
                    "--output-doc=/tmp/result",
                    "-P",
                    "/tmp/prefix",
                    "https://example.com",
                ]),
            ),
            vec![DownloadOutputTarget {
                path: "/tmp/result".to_string(),
                append: false,
            }]
        );

        let lowered = lower("wget --output-doc /tmp/result https://example.com");
        let command = &lowered.intents[0];
        assert_eq!(command.affected_paths(), vec!["/tmp/result".to_string()]);
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, append: false }
                if paths == &vec!["/tmp/result".to_string()]
        )));

        for items in [
            &["--output", "/tmp/result", "https://example.com"][..],
            &["--out", "/tmp/result", "https://example.com"][..],
            &["--o", "/tmp/result", "https://example.com"][..],
            &["--output-", "/tmp/result", "https://example.com"][..],
            &["--output-foo", "/tmp/result", "https://example.com"][..],
        ] {
            let details = download_output_target_details("wget", &args(items));
            assert!(
                !details.iter().any(|target| target.path == "/tmp/result"),
                "{items:?}: {details:?}"
            );
        }

        for items in [
            &[
                "--append-outp=/tmp/report.log",
                "-O",
                "-",
                "https://example.com",
            ][..],
            &[
                "--append-outp",
                "/tmp/report.log",
                "-O",
                "-",
                "https://example.com",
            ][..],
            &[
                "--append",
                "/tmp/report.log",
                "-O",
                "-",
                "https://example.com",
            ][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "/tmp/report.log".to_string(),
                    append: true,
                }],
                "{items:?}"
            );
        }

        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&["--output-f=/tmp/wget.log", "-O", "-", "https://example.com",]),
            ),
            vec![DownloadOutputTarget {
                path: "/tmp/wget.log".to_string(),
                append: false,
            }]
        );

        let lowered = lower("wget --append-outp=/tmp/report.log -O - https://example.com");
        let command = &lowered.intents[0];
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, append: true }
                if paths == &vec!["/tmp/report.log".to_string()]
        )));
    }

    #[test]
    fn httpie_download_models_implicit_write_unless_output_explicit() {
        for script in [
            "http -d https://allowed.example/",
            "http --download https://allowed.example/",
            "https -d https://allowed.example/",
            "xh --download https://allowed.example/",
            "http -bd https://allowed.example/",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec![UNRESOLVED_FILE_TARGET.to_string()],
                "{script}"
            );
            assert!(command.has_file_write(), "{script}");
            assert!(
                command
                    .network_domains()
                    .contains(&"allowed.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }

        for script in [
            "http -d -o report https://allowed.example/",
            "http --download --output=report https://allowed.example/",
            "http -o report -d https://allowed.example/",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec!["report".to_string()],
                "{script}"
            );
            assert!(
                !command
                    .affected_paths()
                    .contains(&UNRESOLVED_FILE_TARGET.to_string()),
                "{script}: {:?}",
                command.affected_paths()
            );
            assert!(command.has_file_write(), "{script}");
        }

        for script in [
            "http -d -o - https://allowed.example/",
            "http --download --output=- https://allowed.example/",
            "https -d --output - https://allowed.example/",
            "xh -d -o - https://allowed.example/",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(
                !command.has_file_write(),
                "{script}: {:?}",
                command.affected_paths()
            );
            assert!(
                !command
                    .affected_paths()
                    .contains(&UNRESOLVED_FILE_TARGET.to_string()),
                "{script}: {:?}",
                command.affected_paths()
            );
        }
    }

    #[test]
    fn wget_abbreviated_credentials_and_input_files_are_consumed_consistently() {
        for items in [
            &["--passw", "-PMARKER", "https://files.example/report"][..],
            &["--passw=-PMARKER", "https://files.example/report"][..],
            &["--password", "-PMARKER", "https://files.example/report"][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        let lowered = lower("wget --passw -PMARKER https://files.example/report");
        let command = &lowered.intents[0];
        let paths = command.affected_paths();
        assert!(paths.contains(&"report".to_string()), "{paths:?}");
        assert!(
            !paths.iter().any(|path| path.contains("MARKER")),
            "{paths:?}"
        );
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("MARKER"), "{actions}");
        let domains = command.network_domains();
        assert!(
            domains.contains(&"files.example".to_string()),
            "{domains:?}"
        );
        assert!(
            !domains.iter().any(|domain| domain.contains("MARKER")),
            "{domains:?}"
        );

        for items in [&["--input-f=urls.txt"][..], &["--input-f", "urls.txt"][..]] {
            assert!(has_unresolved_input_file("wget", &args(items)), "{items:?}");
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }
        let input_abbrev = lower("wget --input-f urls.txt");
        assert!(input_abbrev.intents[0].has_file_write());
        assert!(input_abbrev.intents[0]
            .affected_paths()
            .contains(&UNRESOLVED_FILE_TARGET.to_string()));
    }

    #[test]
    fn wget_value_options_consume_option_looking_stdout_operand() {
        for (script, items) in [
            (
                "wget --default-page -O- https://files.example/report",
                &["--default-page", "-O-", "https://files.example/report"][..],
            ),
            (
                "wget --default-p -O- https://files.example/report",
                &["--default-p", "-O-", "https://files.example/report"][..],
            ),
            (
                "wget --reject-regex -O- https://files.example/report",
                &["--reject-regex", "-O-", "https://files.example/report"][..],
            ),
            (
                "wget --reject-reg -O- https://files.example/report",
                &["--reject-reg", "-O-", "https://files.example/report"][..],
            ),
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec!["report".to_string()],
                "{script}"
            );
            assert!(command.has_file_write(), "{script}");
            assert!(
                !command.affected_paths().contains(&"-".to_string()),
                "{script}"
            );
        }
    }

    #[test]
    fn wget_value_options_consume_option_looking_auxiliary_dir_and_input_operands() {
        for items in [
            &[
                "--default-page",
                "-o",
                "/tmp/report.log",
                "https://files.example/report",
            ][..],
            &[
                "--default-p",
                "-o",
                "/tmp/report.log",
                "https://files.example/report",
            ][..],
            &[
                "--reject-regex",
                "-a",
                "/tmp/report.log",
                "https://files.example/report",
            ][..],
            &[
                "--reject-reg",
                "-a",
                "/tmp/report.log",
                "https://files.example/report",
            ][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        for items in [
            &[
                "--default-page",
                "-P",
                "/tmp/prefix",
                "https://files.example/report",
            ][..],
            &[
                "--default-p",
                "-P",
                "/tmp/prefix",
                "https://files.example/report",
            ][..],
            &[
                "--reject-regex",
                "-P",
                "/tmp/prefix",
                "https://files.example/report",
            ][..],
            &[
                "--reject-reg",
                "-P",
                "/tmp/prefix",
                "https://files.example/report",
            ][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        for items in [
            &[
                "--default-page",
                "-i",
                "/tmp/urls.txt",
                "https://files.example/report",
            ][..],
            &[
                "--default-page",
                "-i/tmp/urls.txt",
                "https://files.example/report",
            ][..],
            &[
                "--default-p",
                "-i/tmp/urls.txt",
                "https://files.example/report",
            ][..],
            &[
                "--reject-regex",
                "-i",
                "/tmp/urls.txt",
                "https://files.example/report",
            ][..],
            &[
                "--reject-reg",
                "-i/tmp/urls.txt",
                "https://files.example/report",
            ][..],
        ] {
            assert!(
                !has_unresolved_input_file("wget", &args(items)),
                "{items:?}"
            );
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        for items in [
            &["--default-page", "-i"][..],
            &["--default-p", "-i"][..],
            &["--reject-regex", "-i"][..],
            &["--reject-reg", "-i"][..],
        ] {
            assert!(
                !has_unresolved_input_file("wget", &args(items)),
                "{items:?}"
            );
            assert!(
                !has_unresolved_download_source("wget", &args(items)),
                "{items:?}"
            );
            assert!(
                download_output_target_details("wget", &args(items)).is_empty(),
                "{items:?}"
            );
        }
    }

    #[test]
    fn curl_variables_resolve_expanded_network_and_file_effects() {
        let proxy = lower(
            "curl --variable proxy='http://s3cr3t:p4ss@blocked.example:8080' --expand-proxy1.0 '{{proxy}}' https://allowed.example",
        );
        let command = &proxy.intents[0];
        assert!(command
            .network_domains()
            .contains(&"blocked.example".to_string()));
        assert!(command
            .network_domains()
            .contains(&"allowed.example".to_string()));
        assert!(command.affected_ports().contains(&8080));
        assert!(command.affected_ports().contains(&443));
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("s3cr3t"), "{actions}");
        assert!(!actions.contains("p4ss"), "{actions}");
        assert!(actions.contains("blocked.example"), "{actions}");

        let write_out = lower(
            "curl --variable out='%output{secret.txt}' --expand-write-out '{{out}}' https://files.example/",
        );
        let command = &write_out.intents[0];
        assert_eq!(command.affected_paths(), vec!["secret.txt".to_string()]);
        assert!(command.has_file_write());
        assert!(command
            .network_domains()
            .contains(&"files.example".to_string()));

        let header = lower(
            "curl --variable header=headers.log --expand-dump-header '{{header}}' https://files.example/",
        );
        let command = &header.intents[0];
        assert_eq!(command.affected_paths(), vec!["headers.log".to_string()]);
        assert!(command.has_file_write());

        let output_dir = lower(
            "curl --variable dir=/tmp/dir --variable name=file --expand-output-dir '{{dir}}' --expand-output '{{name}}' https://files.example/",
        );
        let command = &output_dir.intents[0];
        assert_eq!(command.affected_paths(), vec!["/tmp/dir/file".to_string()]);

        let inline = download_output_target_details(
            "curl",
            &args(&[
                "--variable=out=%output{inline.txt}",
                "--expand-write-out",
                "{{out}}",
                "https://files.example/",
            ]),
        );
        assert_eq!(
            inline,
            vec![DownloadOutputTarget {
                path: "inline.txt".to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn curl_unresolved_expansions_fail_closed() {
        for script in [
            "curl --expand-url '{{missing}}'",
            "curl --expand-url 'https://{{missing}}'",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            let targets = command.network_targets();
            assert!(!targets.is_empty(), "{script}: {targets:?}");
            assert!(
                targets
                    .iter()
                    .any(|target| target.contains("unknown.invalid")),
                "{script}: {targets:?}"
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"unknown.invalid".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            let actions = command.describe_actions().join(" ");
            assert!(
                actions.contains("unknown.invalid") || actions.contains("unresolved"),
                "{script}: {actions}"
            );
        }

        let write_out = lower("curl --expand-write-out '{{missing}}' https://files.example/");
        let command = &write_out.intents[0];
        assert_eq!(
            command.affected_paths(),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );
        assert!(command.has_file_write());
        assert!(command
            .network_domains()
            .contains(&"files.example".to_string()));

        let output = lower("curl --expand-output '{{missing}}' https://files.example/");
        let paths = output.intents[0].affected_paths();
        assert!(
            paths.contains(&UNRESOLVED_FILE_TARGET.to_string()),
            "{paths:?}"
        );
        assert!(output.intents[0].has_unknown());

        // A later literal write-out still overrides an unresolved expansion.
        assert!(download_output_target_details(
            "curl",
            &args(&[
                "--expand-write-out",
                "{{missing}}",
                "--write-out",
                "%{http_code}",
                "https://example.com",
            ]),
        )
        .is_empty());

        // A resolved value that itself contains an unresolved placeholder keeps
        // both known output directives and the conservative unresolved write.
        assert_eq!(
            download_output_target_details(
                "curl",
                &args(&[
                    "--variable",
                    "fmt=%output{a.txt}{{missing}}",
                    "--expand-write-out",
                    "{{fmt}}",
                    "https://example.com",
                ]),
            ),
            vec![
                DownloadOutputTarget {
                    path: "a.txt".to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                },
            ]
        );
    }

    #[test]
    fn curl_bounded_variable_expansion_fails_closed() {
        let mut script = String::from("curl --variable x=ab");
        for _ in 0..20 {
            script.push_str(" --expand-variable 'x={{x}}{{x}}'");
        }
        script.push_str(" --expand-write-out '{{x}}' https://files.example/");
        let lowered = lower(&script);
        let command = &lowered.intents[0];
        assert_eq!(
            command.affected_paths(),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );
        assert!(command.has_file_write());
        assert!(command
            .network_domains()
            .contains(&"files.example".to_string()));

        let static_write = lower(
            "curl --variable out='%output{kept.txt}' --expand-write-out '{{out}}' https://files.example/",
        );
        assert_eq!(
            static_write.intents[0].affected_paths(),
            vec!["kept.txt".to_string()]
        );

        let mut variables = CurlVariables::default();
        variables.observe("x=ab", false);
        for _ in 0..20 {
            variables.observe("x={{x}}{{x}}", true);
        }
        let resolved = variables.resolve("{{x}}");
        assert!(resolved.unresolved);
        assert!(resolved.value.len() <= CURL_VARIABLE_MAX_VALUE_BYTES);
    }

    #[test]
    fn curl_dynamic_and_reassigned_variables_fail_closed() {
        for (script, expected_paths) in [
            (
                "curl --variable fmt='$FORMAT' --expand-write-out '{{fmt}}' https://files.example/",
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                "curl --variable fmt='`cat format`' --expand-write-out '{{fmt}}' https://files.example/",
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                "curl --variable out='%output{kept.txt}' --variable fmt='$FORMAT' --expand-write-out '{{fmt}}' https://files.example/",
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                "curl --variable out='%output{kept.txt}' --variable 'out=https://user@$HOST' --expand-write-out '{{out}}' https://files.example/",
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                "curl --variable out='%output{kept.txt}' --variable out@format.txt --expand-write-out '{{out}}' https://files.example/",
                &["format.txt", UNRESOLVED_FILE_TARGET][..],
            ),
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                args(expected_paths),
                "{script}"
            );
            assert!(command.has_file_write(), "{script}");
            assert!(
                command
                    .network_domains()
                    .contains(&"files.example".to_string()),
                "{script}"
            );
        }
    }

    #[test]
    fn curl_ranged_variable_assignment_invalidates_base_in_file_scanner() {
        let lowered = lower(
            "curl --variable fmt=quiet --variable 'fmt[0-]=%output{report}' --expand-write-out '{{fmt}}' https://files.example/",
        );
        let command = &lowered.intents[0];
        let paths = command.affected_paths();
        assert!(command.has_file_write(), "{paths:?}");
        assert!(
            paths == vec![UNRESOLVED_FILE_TARGET.to_string()]
                || paths == vec!["report".to_string()],
            "{paths:?}"
        );

        let expanded_name = lower(
            "curl --variable name='fmt[0-]' --variable fmt=quiet --expand-variable '{{name}}=%output{report.txt}' --expand-write-out '{{fmt}}' https://files.example/",
        );
        let command = &expanded_name.intents[0];
        assert!(command.has_file_write());
        assert_eq!(
            command.affected_paths(),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );
    }

    #[test]
    fn curl_expanded_assignment_bracketed_filename_reads_file() {
        let raw = args(&[
            "--variable",
            "def=spec=body@report[0]",
            "--expand-variable",
            "{{def}}",
            "--expand-variable",
            "{{spec}}",
        ]);
        assert_eq!(curl_input_read_paths(&raw), vec!["report[0]".to_string()]);

        let lowered = lower(
            "curl --variable 'def=spec=body@report[0]' --expand-variable '{{def}}' --expand-variable '{{spec}}'",
        );
        let command = &lowered.intents[0];
        assert_eq!(command.affected_paths(), vec!["report[0]".to_string()]);
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.contains(&"report[0]".to_string())
        )));
    }

    #[test]
    fn curl_expanded_assignment_names_resolve_and_fail_closed_in_file_scanner() {
        let resolved = lower(
            "curl --variable name=out --variable out='%output{stale.txt}' --expand-variable '{{name}}=%output{fresh.txt}' --expand-write-out '{{out}}' https://files.example/",
        );
        assert_eq!(
            resolved.intents[0].affected_paths(),
            vec!["fresh.txt".to_string()]
        );

        let normal = download_output_target_details(
            "curl",
            &args(&[
                "--variable",
                "name=out",
                "--variable",
                "out=%output{stale.txt}",
                "--variable",
                "{{name}}=%output{fresh.txt}",
                "--expand-write-out",
                "{{out}}",
                "https://files.example/",
            ]),
        );
        assert_eq!(
            normal,
            vec![DownloadOutputTarget {
                path: "fresh.txt".to_string(),
                append: false,
            }]
        );

        let unresolved_value = lower(
            "curl --variable name=out --variable out='%output{stale.txt}' --expand-variable '{{name}}=%output{blocked/{{missing}}' --expand-write-out '{{out}}' https://files.example/",
        );
        assert_eq!(
            unresolved_value.intents[0].affected_paths(),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );
        assert!(unresolved_value.intents[0].has_file_write());

        let unresolved_name = lower(
            "curl --variable out='%output{stale.txt}' --expand-variable '{{name}}=%output{fresh.txt}' --expand-write-out '{{out}}' https://files.example/",
        );
        assert_eq!(
            unresolved_name.intents[0].affected_paths(),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );
        assert!(unresolved_name.intents[0].has_file_write());
    }

    #[test]
    fn curl_trim_expansion_charges_work_budget() {
        let mut variables = CurlVariables::default();
        let spaces = " ".repeat(CURL_VARIABLE_MAX_VALUE_BYTES);
        variables.observe(&format!("space={spaces}"), false);
        let mut overflowed = false;
        for _ in 0..(CURL_EXPANSION_MAX_WORK_BYTES / CURL_VARIABLE_MAX_VALUE_BYTES + 2) {
            let resolved = variables.resolve("{{space:trim}}");
            if resolved.unresolved {
                assert_eq!(resolved.value, CURL_EXPANSION_OVERFLOW_MARKER);
                overflowed = true;
                break;
            }
            assert!(resolved.value.is_empty());
        }
        assert!(overflowed);
        assert!(variables.work.get() <= CURL_EXPANSION_MAX_WORK_BYTES);
    }

    #[test]
    fn curl_transformed_recovery_scans_of_large_bindings_are_bounded() {
        let mut variables = CurlVariables::default();
        let value = "a".repeat(CURL_VARIABLE_MAX_VALUE_BYTES);
        variables.observe(&format!("big={value}"), false);
        let mut saw_conservative_read = false;
        for _ in 0..(CURL_EXPANSION_MAX_WORK_BYTES / CURL_VARIABLE_MAX_VALUE_BYTES + 2) {
            if let Some(path) = variables.file_source("{{big:trim,trim}}", true) {
                assert_eq!(path, UNRESOLVED_FILE_TARGET);
                saw_conservative_read = true;
                break;
            }
        }
        assert!(saw_conservative_read);
        assert!(variables.work.get() <= CURL_EXPANSION_MAX_WORK_BYTES);
    }

    #[test]
    fn curl_output_dir_joined_targets_are_bounded() {
        let dir = "d".repeat(16 * 1024);
        let mut raw = args(&["--output-dir", dir.as_str()]);
        for index in 0..2000 {
            raw.push("-o".to_string());
            raw.push(format!("file{index}"));
        }
        raw.push("https://example.com/source".to_string());
        let targets = download_output_target_details("curl", &raw);
        let total: usize = targets.iter().map(|target| target.path.len()).sum();
        assert!(
            total <= CURL_JOINED_PATH_MAX_BYTES + 1,
            "materialized {total} bytes"
        );
        assert!(
            targets
                .iter()
                .any(|target| target.path == UNRESOLVED_FILE_TARGET),
            "missing conservative unresolved target"
        );
        assert!(targets.len() < 2000, "unbounded targets: {}", targets.len());
    }

    #[test]
    fn curl_variables_carry_across_segments() {
        for separator in ["--next", "-:"] {
            let script = format!(
                "curl --variable out='%output{{kept.txt}}' https://first.example/ {separator} --expand-write-out '{{{{out}}}}' https://second.example/"
            );
            let lowered = lower(&script);
            let command = &lowered.intents[0];
            assert!(
                command.affected_paths().contains(&"kept.txt".to_string()),
                "{separator}: {:?}",
                command.affected_paths()
            );
        }
    }

    #[test]
    fn wget_and_aria2c_joined_outputs_are_bounded() {
        let dir = "d".repeat(16 * 1024);
        for (name, flag) in [("wget", "-P"), ("aria2c", "-d")] {
            let mut raw = args(&[flag, dir.as_str()]);
            for index in 0..2000 {
                raw.push(format!("https://example.com/file{index}"));
            }
            let targets = download_output_target_details(name, &raw);
            let total: usize = targets.iter().map(|target| target.path.len()).sum();
            assert!(
                total <= CURL_JOINED_PATH_MAX_BYTES + 1,
                "{name}: materialized {total} bytes"
            );
            assert!(
                targets
                    .iter()
                    .any(|target| target.path == UNRESOLVED_FILE_TARGET),
                "{name}: missing conservative unresolved target"
            );
            assert!(
                targets.len() < 2000,
                "{name}: unbounded targets: {}",
                targets.len()
            );

            for dir in ["/", "///"] {
                let details = download_output_target_details(
                    name,
                    &args(&[flag, dir, "https://example.com/report"]),
                );
                assert_eq!(
                    details,
                    vec![DownloadOutputTarget {
                        path: "/report".to_string(),
                        append: false,
                    }],
                    "{name}: {dir}"
                );
            }
            let slashes = format!("downloads{}", "/".repeat(65_536));
            let details = download_output_target_details(
                name,
                &args(&[flag, slashes.as_str(), "https://example.com/report"]),
            );
            assert_eq!(
                details,
                vec![DownloadOutputTarget {
                    path: "downloads/report".to_string(),
                    append: false,
                }],
                "{name}: trailing slashes"
            );
        }
    }

    #[test]
    fn curl_keepalive_count_and_file_options_keep_arity() {
        let raw = args(&[
            "--keepalive-cnt",
            "3",
            "--out-null",
            "-O",
            "https://files.example/first",
            "https://files.example/second",
        ]);
        assert_eq!(
            download_output_target_details("curl", &raw),
            vec![DownloadOutputTarget {
                path: "second".to_string(),
                append: false,
            }]
        );
        let lowered = lower(
            "curl --keepalive-cnt 3 --out-null -O https://files.example/first https://files.example/second",
        );
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&"second".to_string()), "{paths:?}");
        assert!(!paths.contains(&"first".to_string()), "{paths:?}");

        for (option, value) in [
            ("--crlfile", "revoked.pem"),
            ("--proxy-crlfile", "proxy-revoked.pem"),
            ("--parallel-max-host", "4"),
        ] {
            for items in [
                args(&[option, value, "-O", "https://files.example/report"]),
                args(&[
                    &format!("{option}={value}"),
                    "-O",
                    "https://files.example/report",
                ]),
            ] {
                assert_eq!(
                    download_output_target_details("curl", &items),
                    vec![DownloadOutputTarget {
                        path: "report".to_string(),
                        append: false,
                    }],
                    "{items:?}"
                );
            }
        }
    }

    #[test]
    fn curl_negated_remote_name_consumes_slots_matching_curl() {
        let urls = [
            "https://files.example/first",
            "https://files.example/second",
            "https://files.example/third",
        ];
        for (options, expected) in [
            (
                &["--remote-name-all", "--no-remote-name", "-O", "--out-null"][..],
                "second",
            ),
            (&["--no-remote-name", "-O", "--out-null"][..], "first"),
            (
                &[
                    "--remote-name-all",
                    "--no-remote-name-all",
                    "-O",
                    "--out-null",
                ][..],
                "first",
            ),
            (
                &[
                    "--remote-name-all",
                    "--no-remote-name",
                    "-O",
                    "--no-remote-name-all",
                    "--out-null",
                ][..],
                "second",
            ),
        ] {
            let mut raw: Vec<String> = options.iter().map(|option| (*option).to_string()).collect();
            raw.extend(urls.iter().map(|url| (*url).to_string()));
            assert_eq!(
                download_output_target_details("curl", &raw),
                vec![DownloadOutputTarget {
                    path: expected.to_string(),
                    append: false,
                }],
                "{options:?}"
            );
            let script = format!("curl {} {}", options.join(" "), urls.join(" "));
            let lowered = lower(&script);
            let paths = lowered.intents[0].affected_paths();
            assert!(
                paths.contains(&expected.to_string()),
                "{options:?}: {paths:?}"
            );
            for other in ["first", "second", "third"] {
                if other != expected {
                    assert!(
                        !paths.contains(&other.to_string()),
                        "{options:?}: {paths:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn curl_unmatched_placeholders_charge_work_once_in_file_scanner() {
        let small = CurlVariables::default();
        let resolved = small.resolve("files.example/{{unclosed");
        assert!(resolved.unresolved);
        assert_eq!(resolved.value, "files.example/{{unclosed");
        assert!(small.work.get() <= CURL_EXPANSION_MAX_WORK_BYTES);

        let variables = CurlVariables::default();
        let input = "{".repeat(CURL_EXPANSION_MAX_WORK_BYTES + 16);
        let resolved = variables.resolve(&input);
        assert!(resolved.unresolved);
        assert_eq!(resolved.value, CURL_EXPANSION_OVERFLOW_MARKER);
        assert!(variables.work.get() <= CURL_EXPANSION_MAX_WORK_BYTES);

        let details = download_output_target_details(
            "curl",
            &args(&["--expand-write-out", &input, "https://files.example/"]),
        );
        assert_eq!(
            details,
            vec![DownloadOutputTarget {
                path: UNRESOLVED_FILE_TARGET.to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn curl_ipfs_gateway_endpoint_is_reported_and_credentials_redacted() {
        for script in [
            "curl --ipfs-gateway http://gateway.example:8080 ipfs://bafybeigagd5nmnn2iys2f3",
            "curl --ipfs-gateway=http://gateway.example:8080 ipfs://bafybeigagd5nmnn2iys2f3",
            "curl --expand-ipfs-gateway http://gateway.example:8080 ipfs://bafybeigagd5nmnn2iys2f3",
            "curl --expand-ipfs-gateway=http://gateway.example:8080 ipfs://bafybeigagd5nmnn2iys2f3",
            "curl --variable gw=http://gateway.example:8080 --expand-ipfs-gateway '{{gw}}' ipfs://bafybeigagd5nmnn2iys2f3",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(
                command
                    .network_domains()
                    .contains(&"gateway.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&8080),
                "{script}: {:?}",
                command.affected_ports()
            );
        }

        for script in [
            "curl --ipfs-gateway http://s3cr3t:p4ss@gateway.example:8080 ipfs://bafybeigagd5nmnn2iys2f3",
            "curl --variable gw=http://s3cr3t:p4ss@gateway.example:8080 --expand-ipfs-gateway '{{gw}}' ipfs://bafybeigagd5nmnn2iys2f3",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(
                command
                    .network_domains()
                    .contains(&"gateway.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(command.affected_ports().contains(&8080), "{script}");
            let actions = command.describe_actions().join(" ");
            assert!(!actions.contains("s3cr3t"), "{script}: {actions}");
            assert!(!actions.contains("p4ss"), "{script}: {actions}");
            assert!(actions.contains("gateway.example"), "{script}: {actions}");
        }
    }

    #[test]
    fn wget_password_aliases_are_consumed_and_redacted() {
        for (script, items) in [
            (
                "wget --http-passwd secret.example https://files.example/report",
                &[
                    "--http-passwd",
                    "secret.example",
                    "https://files.example/report",
                ][..],
            ),
            (
                "wget --http-passwd=secret.example https://files.example/report",
                &[
                    "--http-passwd=secret.example",
                    "https://files.example/report",
                ][..],
            ),
            (
                "wget --proxy-passwd secret.example https://files.example/report",
                &[
                    "--proxy-passwd",
                    "secret.example",
                    "https://files.example/report",
                ][..],
            ),
            (
                "wget --proxy-passwd=secret.example https://files.example/report",
                &[
                    "--proxy-passwd=secret.example",
                    "https://files.example/report",
                ][..],
            ),
            (
                "wget --http-passwd --secret.example https://files.example/report",
                &[
                    "--http-passwd",
                    "--secret.example",
                    "https://files.example/report",
                ][..],
            ),
            (
                "wget --proxy-passwd --secret.example https://files.example/report",
                &[
                    "--proxy-passwd",
                    "--secret.example",
                    "https://files.example/report",
                ][..],
            ),
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                }],
                "{script}"
            );
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.network_domains(),
                vec!["files.example".to_string()],
                "{script}"
            );
            assert!(
                command
                    .network_targets()
                    .contains(&"https://files.example/report".to_string()),
                "{script}"
            );
            assert!(command.affected_ports().contains(&443), "{script}");
            let actions = command.describe_actions().join(" ");
            assert!(!actions.contains("secret.example"), "{script}: {actions}");
            let paths = command.affected_paths();
            assert!(paths.contains(&"report".to_string()), "{script}: {paths:?}");
            assert!(
                !paths.iter().any(|path| path.contains("secret")),
                "{script}: {paths:?}"
            );
        }
    }

    #[test]
    fn wget_backups_is_optional_inline_and_keeps_destination() {
        for script in [
            "wget --backups https://files.example/report",
            "wget --backups=3 https://files.example/report",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec!["report".to_string()],
                "{script}"
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"files.example".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
            assert!(command.affected_ports().contains(&443), "{script}");
        }
        for items in [
            &["--backups", "https://files.example/report"][..],
            &["--backups=3", "https://files.example/report"][..],
        ] {
            assert_eq!(
                download_output_target_details("wget", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }
    }

    #[test]
    fn wget_spider_negation_uses_effective_boolean() {
        for script in [
            "wget --spider https://files.example/report",
            "wget --no-spider --spider https://files.example/report",
            "wget --spider=on https://files.example/report",
            "wget --spider=off --spider=on https://files.example/report",
            "wget --spider --no-spider --spider https://files.example/report",
        ] {
            let lowered = lower(script);
            assert!(
                !lowered.intents[0].has_file_write(),
                "{script}: {:?}",
                lowered.intents[0].affected_paths()
            );
        }

        for script in [
            "wget --spider --no-spider https://files.example/report",
            "wget --spider=off https://files.example/report",
            "wget --spider=on --spider=off https://files.example/report",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(
                command.has_file_write(),
                "{script}: {:?}",
                command.affected_paths()
            );
            assert_eq!(
                command.affected_paths(),
                vec!["report".to_string()],
                "{script}"
            );
        }

        assert_eq!(
            download_output_target_details(
                "wget",
                &args(&["--spider", "--no-spider", "https://files.example/report"]),
            ),
            vec![DownloadOutputTarget {
                path: "report".to_string(),
                append: false,
            }]
        );
        assert!(download_output_target_details(
            "wget",
            &args(&["--no-spider", "--spider", "https://files.example/report"]),
        )
        .is_empty());
    }

    #[test]
    fn curl_write_out_backslash_percent_escape_keeps_following_directive() {
        let lowered = lower(r"curl -w '\%%output{report.txt}' https://example.com");
        let command = &lowered.intents[0];
        assert!(command.has_file_write());
        assert_eq!(command.affected_paths(), vec!["report.txt".to_string()]);

        let literal = lower(r"curl -w '%%literal' https://example.com");
        assert!(!literal.intents[0].has_file_write());

        let mixed = lower(r"curl -w '\%literal%output{real.txt}' https://example.com");
        assert_eq!(
            mixed.intents[0].affected_paths(),
            vec!["real.txt".to_string()]
        );
    }

    #[test]
    fn curl_many_write_out_directives_dedup_in_order() {
        const DISTINCT: usize = 50_000;
        fn short_path(mut index: usize) -> String {
            const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
            let mut out = [b'0'; 4];
            for slot in out.iter_mut().rev() {
                *slot = DIGITS[index % DIGITS.len()];
                index /= DIGITS.len();
            }
            String::from_utf8(out.to_vec()).unwrap()
        }

        let mut format = String::new();
        for index in 0..DISTINCT {
            let path = short_path(index);
            if index % 2 == 0 {
                format.push_str(&format!("%output{{{path}}}"));
            } else {
                format.push_str(&format!("%output{{>>{path}}}"));
            }
        }
        // Same-mode duplicates for every 100th non-append path.
        for index in (0..DISTINCT).step_by(100) {
            let path = short_path(index);
            format.push_str(&format!("%output{{{path}}}"));
        }
        // Opposite append mode for the same path every 250th path.
        for index in (0..DISTINCT).step_by(250) {
            let path = short_path(index);
            format.push_str(&format!("%output{{>>{path}}}"));
        }
        format.push_str("%output{zzzz}");

        let raw = vec![
            "-w".to_string(),
            format.clone(),
            "https://example.com".to_string(),
        ];
        let details = download_output_target_details("curl", &raw);
        assert_eq!(details.len(), 50_201);
        assert_eq!(
            details[0],
            DownloadOutputTarget {
                path: "0000".to_string(),
                append: false,
            }
        );
        assert_eq!(
            details[1],
            DownloadOutputTarget {
                path: "0001".to_string(),
                append: true,
            }
        );
        assert_eq!(
            details.last(),
            Some(&DownloadOutputTarget {
                path: "zzzz".to_string(),
                append: false,
            })
        );
        assert_eq!(
            details
                .iter()
                .filter(|target| target.path == "0000")
                .count(),
            2
        );

        let script = format!("curl -w '{format}' https://example.com");
        let lowered = lower(&script);
        let command = &lowered.intents[0];
        let write_intents: Vec<_> = command
            .intents
            .iter()
            .filter_map(|intent| match intent {
                IntentKind::WriteFiles { targets, append } => Some((targets, *append)),
                _ => None,
            })
            .collect();
        assert_eq!(write_intents.len(), 2);
        let non_append = write_intents
            .iter()
            .find(|(_, append)| !*append)
            .map(|(targets, _)| *targets)
            .unwrap();
        let append = write_intents
            .iter()
            .find(|(_, append)| *append)
            .map(|(targets, _)| *targets)
            .unwrap();
        assert_eq!(non_append.len(), 25_001);
        assert_eq!(append.len(), 25_200);
        assert_eq!(non_append.first(), Some(&"0000".to_string()));
        assert_eq!(non_append.last(), Some(&"zzzz".to_string()));
        assert_eq!(append.first(), Some(&"0001".to_string()));
        assert_eq!(append.last(), Some(&short_path(49_750)));

        let paths = command.affected_paths();
        assert_eq!(paths.len(), 50_001);
        assert_eq!(paths.first(), Some(&"0000".to_string()));
        assert_eq!(paths.iter().filter(|path| *path == "0000").count(), 1);
        let position = |needle: &str| paths.iter().position(|path| path == needle).unwrap();
        assert!(position("0000") < position("0002"));
        assert!(position("0002") < position("zzzz"));
        assert!(position("zzzz") < position("0001"));
    }

    #[test]
    fn curl_url_list_preserves_transfer_positions() {
        for script in [
            "curl --url @urls.txt -o - -O https://example.org/report",
            "curl --url=@urls.txt -o - -O https://example.org/report",
            "curl -o - -O --url @urls.txt https://example.org/report",
            "curl -o - -O --url=@urls.txt https://example.org/report",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec![
                    "urls.txt".to_string(),
                    UNRESOLVED_FILE_TARGET.to_string(),
                    "report".to_string()
                ],
                "{script}"
            );
            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == "https://example.org/report"),
                "{script}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"example.org".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }

        // A URL list after the known URL keeps the known URL paired with the
        // earlier output slot while the list still records its unresolved write.
        for script in [
            "curl -o - -O https://example.org/report --url @urls.txt",
            "curl -o - -O https://example.org/report --url=@urls.txt",
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert_eq!(
                command.affected_paths(),
                vec!["urls.txt".to_string(), UNRESOLVED_FILE_TARGET.to_string()],
                "{script}"
            );
            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == "https://example.org/report"),
                "{script}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"example.org".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }
    }

    #[test]
    fn curl_url_list_pairing_many_following_urls_is_linear() {
        const URL_LISTS: usize = 32;
        const KNOWN_URLS: usize = 100_000;
        let mut raw = Vec::new();
        for _ in 0..URL_LISTS {
            raw.push("--url".to_string());
            raw.push("@urls.txt".to_string());
        }
        for index in 0..KNOWN_URLS {
            raw.push("-o-".to_string());
            raw.push(format!("https://files.example/file{index}"));
        }
        raw.push("-o".to_string());
        raw.push("report".to_string());
        raw.push("https://example.org/report".to_string());

        let started = std::time::Instant::now();
        let details = download_output_target_details("curl", &raw);
        let elapsed = started.elapsed();
        assert_eq!(
            details,
            vec![
                DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                },
                DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                },
            ]
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "pairing {KNOWN_URLS} following URLs after {URL_LISTS} lists took {elapsed:?}"
        );
    }

    #[test]
    fn curl_url_list_operands_emit_unresolved_remote_name_write() {
        for (script, expected_paths) in [
            (
                "curl --url @urls.txt",
                &["urls.txt", UNRESOLVED_FILE_TARGET][..],
            ),
            (
                "curl --url=@urls.txt",
                &["urls.txt", UNRESOLVED_FILE_TARGET][..],
            ),
            ("curl --url @-", &[UNRESOLVED_FILE_TARGET][..]),
            ("curl --url=@-", &[UNRESOLVED_FILE_TARGET][..]),
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(command.has_file_write(), "{script}");
            assert_eq!(command.affected_paths(), args(expected_paths), "{script}");
            assert!(
                !command.network_targets().is_empty(),
                "{script}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .contains(&"unknown.invalid".to_string()),
                "{script}: {:?}",
                command.network_domains()
            );
        }

        let literal = lower("curl --url https://example.com/report");
        assert!(!literal.intents[0].has_file_write());
        assert!(literal.intents[0].affected_paths().is_empty());
        assert_eq!(
            literal.intents[0].network_domains(),
            vec!["example.com".to_string()]
        );
        assert!(literal.intents[0]
            .network_targets()
            .contains(&"https://example.com/report".to_string()));

        let combined = lower(
            "curl --url @urls.txt -w '%output{report}' --next --url https://example.com/report",
        );
        assert_eq!(
            combined.intents[0].affected_paths(),
            vec![
                "urls.txt".to_string(),
                UNRESOLVED_FILE_TARGET.to_string(),
                "report".to_string()
            ]
        );
        assert!(combined.intents[0]
            .network_domains()
            .contains(&"unknown.invalid".to_string()));
        assert!(combined.intents[0]
            .network_domains()
            .contains(&"example.com".to_string()));

        let remote = lower("curl -O --url @urls.txt");
        assert_eq!(
            remote.intents[0].affected_paths(),
            vec!["urls.txt".to_string(), UNRESOLVED_FILE_TARGET.to_string()]
        );
    }

    #[test]
    fn curl_write_out_percent_backslash_escape_keeps_following_directive() {
        for format in [r"%\%output{report.txt}", r"\%%output{report.txt}"] {
            let lowered = lower(&format!("curl -w '{format}' https://example.com"));
            let command = &lowered.intents[0];
            assert!(command.has_file_write(), "{format}");
            assert_eq!(
                command.affected_paths(),
                vec!["report.txt".to_string()],
                "{format}"
            );
            assert_eq!(
                download_output_target_details(
                    "curl",
                    &args(&["-w", format, "https://example.com"]),
                ),
                vec![DownloadOutputTarget {
                    path: "report.txt".to_string(),
                    append: false,
                }],
                "{format}"
            );
        }

        let literal = lower(r"curl -w '%%literal' https://example.com");
        assert!(!literal.intents[0].has_file_write());
        assert!(literal.intents[0].affected_paths().is_empty());
    }

    #[test]
    fn curl_clustered_colon_separates_transfers() {
        let script =
            "curl -w '%output{report}' https://a.example -s: -w '%{http_code}' https://b.example";
        let lowered = lower(script);
        let command = &lowered.intents[0];
        assert!(command.has_file_write(), "{:?}", command.affected_paths());
        assert_eq!(command.affected_paths(), vec!["report".to_string()]);
        assert_eq!(
            command.network_domains(),
            vec!["a.example".to_string(), "b.example".to_string()]
        );

        let details =
            download_output_target_details("curl", &args(&["https://a.example/report", "-O:"]));
        assert_eq!(
            details,
            vec![DownloadOutputTarget {
                path: "report".to_string(),
                append: false,
            }]
        );

        let attached = download_output_target_details(
            "curl",
            &args(&[
                "-w%output{a:b}",
                "https://a.example",
                "-s:",
                "https://b.example",
            ]),
        );
        assert_eq!(
            attached,
            vec![DownloadOutputTarget {
                path: "a:b".to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn curl_remote_name_state_snapshots_per_url() {
        for (items, expected) in [
            (
                &[
                    "--remote-name-all",
                    "https://files.example/report",
                    "--no-remote-name-all",
                    "https://files.example/other",
                ][..],
                vec!["report"],
            ),
            (
                &[
                    "--no-remote-name-all",
                    "https://files.example/report",
                    "--remote-name-all",
                    "https://files.example/other",
                ][..],
                vec!["other"],
            ),
            (
                &[
                    "https://files.example/report",
                    "--remote-name-all",
                    "https://files.example/other",
                ][..],
                vec!["other"],
            ),
            (
                &[
                    "--remote-name-all",
                    "https://files.example/first",
                    "--next",
                    "https://files.example/second",
                ][..],
                vec!["first"],
            ),
            (
                &[
                    "--remote-name-all",
                    "https://files.example/first",
                    "--no-remote-name-all",
                    "https://files.example/second",
                    "--next",
                    "--remote-name-all",
                    "https://files.example/third",
                ][..],
                vec!["first", "third"],
            ),
        ] {
            let raw = args(items);
            let details = download_output_target_details("curl", &raw);
            let paths: Vec<String> = details.iter().map(|target| target.path.clone()).collect();
            let expected: Vec<String> = expected.into_iter().map(str::to_string).collect();
            assert_eq!(paths, expected, "{items:?}");

            let script = format!("curl {}", items.join(" "));
            let lowered = lower(&script);
            assert_eq!(lowered.intents[0].affected_paths(), expected, "{script}");
        }
    }

    #[test]
    fn curl_cluster_colon_ignores_remaining_characters() {
        let raw = args(&["https://a.example/a", "-s:o-", "-O", "https://b.example/b"]);
        assert_eq!(
            download_output_target_details("curl", &raw),
            vec![DownloadOutputTarget {
                path: "b".to_string(),
                append: false,
            }]
        );
        let lowered = lower("curl https://a.example/a -s:o- -O https://b.example/b");
        let paths = lowered.intents[0].affected_paths();
        assert_eq!(paths, vec!["b".to_string()]);
        assert!(!paths.contains(&"o-".to_string()));
        assert!(!paths.contains(&UNRESOLVED_FILE_TARGET.to_string()));

        let before = args(&["https://files.example/a", "-sO:", "https://files.example/b"]);
        assert_eq!(
            download_output_target_details("curl", &before),
            vec![DownloadOutputTarget {
                path: "a".to_string(),
                append: false,
            }]
        );

        let attached_write_out = args(&["-w%output{a:b}", "https://files.example/report"]);
        assert_eq!(
            download_output_target_details("curl", &attached_write_out),
            vec![DownloadOutputTarget {
                path: "a:b".to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn curl_url_list_write_joins_output_dir() {
        for (items, expected_paths) in [
            (
                &["--output-dir", "downloads", "--url", "@urls.txt"][..],
                &["urls.txt", UNRESOLVED_FILE_TARGET][..],
            ),
            (
                &["--output-dir", "downloads/", "--url=@urls.txt"][..],
                &["urls.txt", UNRESOLVED_FILE_TARGET][..],
            ),
            (
                &["--url", "@-", "--output-dir", "downloads"][..],
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                &["--output-dir", "/", "--url", "@urls.txt"][..],
                &["urls.txt", UNRESOLVED_FILE_TARGET][..],
            ),
        ] {
            let raw = args(items);
            let expected_output = expected_paths[expected_paths.len() - 1];
            assert_eq!(
                download_output_target_details("curl", &raw),
                vec![DownloadOutputTarget {
                    path: expected_output.to_string(),
                    append: false,
                }],
                "{items:?}"
            );
            let script = format!("curl {}", items.join(" "));
            let lowered = lower(&script);
            let paths = lowered.intents[0].affected_paths();
            assert_eq!(paths, args(expected_paths), "{script}");
            assert!(
                paths.contains(&UNRESOLVED_FILE_TARGET.to_string()),
                "{script}"
            );
        }

        let huge = "d".repeat(CURL_JOINED_PATH_MAX_BYTES + 1);
        let bounded = download_output_target_details(
            "curl",
            &args(&["--output-dir", huge.as_str(), "--url", "@urls.txt"]),
        );
        assert_eq!(
            bounded,
            vec![DownloadOutputTarget {
                path: UNRESOLVED_FILE_TARGET.to_string(),
                append: false,
            }]
        );
    }

    #[test]
    fn aria2c_short_log_alias_records_auxiliary_write() {
        for items in [
            &["--log", "aria.log", "https://files.example/report"][..],
            &["-l", "aria.log", "https://files.example/report"][..],
            &["-laria.log", "https://files.example/report"][..],
            &[
                "-l",
                "aria.log",
                "--log",
                "aria.log",
                "https://files.example/report",
            ][..],
            &[
                "--log",
                "aria.log",
                "-laria.log",
                "https://files.example/report",
            ][..],
        ] {
            assert_eq!(
                download_output_target_details("aria2c", &args(items)),
                vec![
                    DownloadOutputTarget {
                        path: "aria.log".to_string(),
                        append: false,
                    },
                    DownloadOutputTarget {
                        path: "report".to_string(),
                        append: false,
                    },
                ],
                "{items:?}"
            );
        }

        for items in [
            &["-l", "-", "https://files.example/report"][..],
            &["-l-", "https://files.example/report"][..],
            &["--log", "-", "https://files.example/report"][..],
        ] {
            assert_eq!(
                download_output_target_details("aria2c", &args(items)),
                vec![DownloadOutputTarget {
                    path: "report".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        let lowered = lower("aria2c -l aria.log https://files.example/report");
        let paths = lowered.intents[0].affected_paths();
        assert!(paths.contains(&"aria.log".to_string()), "{paths:?}");
        let stdout = lower("aria2c -l - https://files.example/report");
        let paths = stdout.intents[0].affected_paths();
        assert!(!paths.contains(&"-".to_string()), "{paths:?}");
    }

    #[test]
    fn curl_remote_filename_strips_credentials_and_normalizes_slashes() {
        for items in [
            &["-O", "https:/alice:password@example.org"][..],
            &["-O", "https:/alice:password@example.org/"][..],
            &["-O", "https:///alice:password@example.org"][..],
            &["-O", "https:///alice:password@example.org/"][..],
            &["-O", "https://alice:password@example.org/"][..],
        ] {
            let raw = args(items);
            assert_eq!(
                download_output_target_details("curl", &raw),
                vec![DownloadOutputTarget {
                    path: "example.org".to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        for script in [
            "curl -O https:/alice:password@example.org",
            "curl -O https:/alice:password@example.org/",
            "curl -O https:///alice:password@example.org",
            "curl -O https:///alice:password@example.org/",
        ] {
            let lowered = lower(script);
            let cmd = &lowered.intents[0];
            let paths = cmd.affected_paths();
            assert!(
                paths.contains(&"example.org".to_string()),
                "{script}: {paths:?}"
            );
            assert!(
                paths
                    .iter()
                    .all(|path| !path.contains("alice") && !path.contains("password")),
                "{script}: {paths:?}"
            );
            let actions = cmd.describe_actions().join(" ");
            assert!(
                !actions.contains("alice") && !actions.contains("password"),
                "{script}: {actions}"
            );
        }

        let explicit = lower("curl -o report.txt https:/alice:password@example.org/");
        assert_eq!(
            explicit.intents[0].affected_paths(),
            vec!["report.txt".to_string()]
        );
        let remote = lower("curl -O https:/alice:password@example.org/report.txt");
        assert_eq!(
            remote.intents[0].affected_paths(),
            vec!["report.txt".to_string()]
        );
    }

    #[test]
    fn curl_input_read_paths_collect_upload_and_data_operands() {
        for (items, expected) in [
            (&["--upload-file", "report.txt"][..], "report.txt"),
            (&["--upload-file=report.txt"][..], "report.txt"),
            (&["-T", "report.txt"][..], "report.txt"),
            (&["-Treport.txt"][..], "report.txt"),
            (&["-sTreport.txt"][..], "report.txt"),
            (&["-sT", "report.txt"][..], "report.txt"),
            (&["-d", "@body.txt"][..], "body.txt"),
            (&["-d@body.txt"][..], "body.txt"),
            (&["-sd@body.txt"][..], "body.txt"),
            (&["--data", "@body.txt"][..], "body.txt"),
            (&["--data=@body.txt"][..], "body.txt"),
            (&["--data-binary", "@body.txt"][..], "body.txt"),
            (&["--data-binary=@body.txt"][..], "body.txt"),
            (&["--data-ascii", "@body.txt"][..], "body.txt"),
            (&["--data-urlencode", "@body.txt"][..], "body.txt"),
            (&["--json", "@payload.json"][..], "payload.json"),
            (&["--expand-upload-file", "report.txt"][..], "report.txt"),
            (&["--expand-upload-file=report.txt"][..], "report.txt"),
            (
                &[
                    "--variable",
                    "f=report.txt",
                    "--expand-upload-file",
                    "{{f}}",
                ][..],
                "report.txt",
            ),
            (
                &["--variable", "f=body.txt", "--expand-data-binary", "@{{f}}"][..],
                "body.txt",
            ),
            (
                &["--variable", "f=body.txt", "--expand-data-binary=@{{f}}"][..],
                "body.txt",
            ),
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                vec![expected.to_string()],
                "{items:?}"
            );
        }

        for items in [
            &["--upload-file", "-"][..],
            &["--upload-file=-"][..],
            &["-T", "-"][..],
            &["-T-"][..],
            &["-d", "literal"][..],
            &["-d", "key=value"][..],
            &["-d", "@"][..],
            &["-d", "@-"][..],
            &["--data", "@-"][..],
            &["--data-binary", "@-"][..],
            &["--data-binary=@-"][..],
            &["--data-raw", "@body.txt"][..],
            &["--data-raw=@body.txt"][..],
            &["--expand-upload-file", "-"][..],
        ] {
            assert!(curl_input_read_paths(&args(items)).is_empty(), "{items:?}");
        }
        assert_eq!(
            curl_input_read_paths(&args(&[
                "--variable",
                "f=body.txt",
                "--expand-data-binary",
                "@{{missing}}"
            ])),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );

        for (script, expected) in [
            (
                "curl --upload-file report.txt https://files.example/",
                "report.txt",
            ),
            (
                "curl --data-binary @body.txt https://files.example/",
                "body.txt",
            ),
            (
                "curl --variable f=body.txt --expand-data-binary '@{{f}}' https://files.example/",
                "body.txt",
            ),
        ] {
            let lowered = lower(script);
            let cmd = &lowered.intents[0];
            let read_targets: Vec<&String> = cmd
                .intents
                .iter()
                .filter_map(|intent| match intent {
                    IntentKind::ReadFiles { targets } => Some(targets.iter()),
                    _ => None,
                })
                .flatten()
                .collect();
            assert!(
                read_targets.iter().any(|target| *target == expected),
                "{script}: {read_targets:?}"
            );
            assert!(
                cmd.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileRead { paths } if paths.contains(&expected.to_string())
                )),
                "{script}: {:?}",
                cmd.effects
            );
        }

        for script in [
            "curl --upload-file - https://files.example/",
            "curl -d literal https://files.example/",
        ] {
            let lowered = lower(script);
            let read_targets: Vec<String> = lowered.intents[0]
                .intents
                .iter()
                .filter_map(|intent| match intent {
                    IntentKind::ReadFiles { targets } => Some(targets.clone()),
                    _ => None,
                })
                .flatten()
                .collect();
            assert!(read_targets.is_empty(), "{script}: {read_targets:?}");
        }
    }

    #[test]
    fn curl_data_urlencode_named_file_operands() {
        for (items, expected) in [
            (&["--data-urlencode", "field@report.txt"][..], "report.txt"),
            (&["--data-urlencode=field@report.txt"][..], "report.txt"),
            (
                &["--expand-data-urlencode", "field@report.txt"][..],
                "report.txt",
            ),
            (
                &["--expand-data-urlencode=field@report.txt"][..],
                "report.txt",
            ),
            (
                &[
                    "--variable",
                    "f=report.txt",
                    "--expand-data-urlencode",
                    "field@{{f}}",
                ][..],
                "report.txt",
            ),
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                vec![expected.to_string()],
                "{items:?}"
            );
        }

        for items in [
            &["--data-urlencode", "field@-"][..],
            &["--data-urlencode=field@-"][..],
            &["--data-urlencode", "field=report.txt"][..],
            &["--data-urlencode", "@field=value"][..],
            &["--data-urlencode", "=@report.txt"][..],
            &["--data-urlencode", "@"][..],
            &["--data-urlencode", "field@"][..],
        ] {
            assert!(curl_input_read_paths(&args(items)).is_empty(), "{items:?}");
        }
    }

    #[test]
    fn curl_unresolved_expanded_file_operands_emit_conservative_reads() {
        for items in [
            &[
                "--variable",
                "f=report.txt",
                "--expand-upload-file",
                "{{f:unknown}}",
            ][..],
            &[
                "--variable",
                "f=report.txt",
                "--expand-data-binary",
                "@{{f:unknown}}",
            ][..],
            &[
                "--variable",
                "f=report.txt",
                "--expand-data-urlencode",
                "field@{{f:unknown}}",
            ][..],
            &["--variable", "f=report.txt", "--expand-data", "{{f:json}}"][..],
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                vec![UNRESOLVED_FILE_TARGET.to_string()],
                "{items:?}"
            );
        }
        assert!(curl_input_read_paths(&args(&[
            "--variable",
            "f=report.txt",
            "--expand-data-raw",
            "{{f:unknown}}"
        ]))
        .is_empty());

        let overflow = "{".repeat(CURL_EXPANSION_MAX_WORK_BYTES + 16);
        assert_eq!(
            curl_input_read_paths(&args(&["--expand-upload-file", &overflow])),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );
        assert_eq!(
            curl_input_read_paths(&args(&["--expand-data-binary", &overflow])),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );

        assert_eq!(
            curl_input_read_paths(&args(&[
                "--variable",
                "f=report.txt",
                "--expand-upload-file",
                "{{f}}"
            ])),
            vec!["report.txt".to_string()]
        );
        assert_eq!(
            curl_input_read_paths(&args(&[
                "--upload-file",
                "real.txt",
                "--variable",
                "f=report.txt",
                "--expand-upload-file",
                "{{f:unknown}}"
            ])),
            vec!["real.txt".to_string(), UNRESOLVED_FILE_TARGET.to_string()]
        );

        let lowered = lower(
            "curl --variable f=report.txt --expand-upload-file '{{f:unknown}}' https://files.example/",
        );
        let command = &lowered.intents[0];
        assert!(command.intents.iter().any(|intent| matches!(
            intent,
            IntentKind::ReadFiles { targets } if targets == &vec![UNRESOLVED_FILE_TARGET.to_string()]
        )));
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.contains(&UNRESOLVED_FILE_TARGET.to_string())
        )));

        let resolved = lower(
            "curl --variable f=report.txt --expand-upload-file '{{f}}' https://files.example/",
        );
        let paths = resolved.intents[0].affected_paths();
        assert!(paths.contains(&"report.txt".to_string()), "{paths:?}");
        assert!(
            !paths.contains(&UNRESOLVED_FILE_TARGET.to_string()),
            "{paths:?}"
        );
    }

    #[test]
    fn curl_external_write_out_formats_are_read_and_unresolved_writes() {
        for items in [
            &["-w", "@format.txt", "https://example.com"][..],
            &["--write-out=@format.txt", "https://example.com"][..],
            &["-sw", "@format.txt", "https://example.com"][..],
            &["-w@format.txt", "https://example.com"][..],
            &["--expand-write-out", "@format.txt", "https://example.com"][..],
            &[
                "--variable",
                "fmt=@format.txt",
                "--expand-write-out",
                "{{fmt}}",
                "https://example.com",
            ][..],
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                vec!["format.txt".to_string()],
                "{items:?}"
            );
            assert_eq!(
                download_output_target_details("curl", &args(items)),
                vec![DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        for items in [
            &["-w", "@-", "https://example.com"][..],
            &["--write-out=@-", "https://example.com"][..],
            &["-w", "@", "https://example.com"][..],
        ] {
            assert!(curl_input_read_paths(&args(items)).is_empty(), "{items:?}");
            assert_eq!(
                download_output_target_details("curl", &args(items)),
                vec![DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        let overridden = args(&[
            "-w",
            "@format.txt",
            "-w",
            "%{http_code}",
            "https://example.com",
        ]);
        assert_eq!(
            curl_input_read_paths(&overridden),
            vec!["format.txt".to_string()]
        );
        assert!(download_output_target_details("curl", &overridden).is_empty());

        let lowered = lower("curl --write-out @format.txt https://example.com");
        let command = &lowered.intents[0];
        let paths = command.affected_paths();
        assert!(paths.contains(&"format.txt".to_string()), "{paths:?}");
        assert!(
            paths.contains(&UNRESOLVED_FILE_TARGET.to_string()),
            "{paths:?}"
        );
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.contains(&"format.txt".to_string())
        )));
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileWrite { paths, .. } if paths.contains(&UNRESOLVED_FILE_TARGET.to_string())
        )));

        let stdin = lower("curl -w @- https://example.com");
        let paths = stdin.intents[0].affected_paths();
        assert!(!paths.contains(&"-".to_string()), "{paths:?}");
        assert!(
            paths.contains(&UNRESOLVED_FILE_TARGET.to_string()),
            "{paths:?}"
        );
    }

    #[test]
    fn curl_upload_dot_and_dash_are_stdin_not_file_reads() {
        for items in [
            &["-T", "."][..],
            &["-T."][..],
            &["-sT", "."][..],
            &["-sT."][..],
            &["--upload-file", "."][..],
            &["--upload-file=."][..],
            &["--expand-upload-file", "."][..],
            &["--expand-upload-file=."][..],
            &["-T", "-"][..],
            &["-T-"][..],
            &["--upload-file", "-"][..],
            &["--upload-file=-"][..],
        ] {
            assert!(curl_input_read_paths(&args(items)).is_empty(), "{items:?}");
        }

        // Only upload-file treats `.` as stdin; data options still name a file.
        assert_eq!(
            curl_input_read_paths(&args(&["--data", "@."])),
            vec![".".to_string()]
        );
        for (items, expected) in [
            (&["-T", "./report.txt"][..], "./report.txt"),
            (&["--upload-file", "report.txt"][..], "report.txt"),
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                vec![expected.to_string()],
                "{items:?}"
            );
        }
    }

    #[test]
    fn curl_variable_file_assignments_record_source_reads() {
        for (items, expected) in [
            (
                &[
                    "--variable",
                    "body@report.txt",
                    "--expand-data-raw",
                    "{{body}}",
                ][..],
                "report.txt",
            ),
            (
                &[
                    "--variable=body@report.txt",
                    "--expand-data-raw",
                    "{{body}}",
                ][..],
                "report.txt",
            ),
            (&["--variable", "body@report.txt"][..], "report.txt"),
            (
                &["--variable", "body@report.txt", "--expand-url", "@{{body}}"][..],
                "report.txt",
            ),
            (&["--expand-variable", "body@report.txt"][..], "report.txt"),
            (
                &[
                    "--variable",
                    "f=report.txt",
                    "--expand-variable",
                    "body@{{f}}",
                ][..],
                "report.txt",
            ),
            (
                &[
                    "--variable",
                    "body[0]@report.txt",
                    "--expand-data-raw",
                    "{{body}}",
                ][..],
                "report.txt",
            ),
        ] {
            assert!(
                curl_input_read_paths(&args(items)).contains(&expected.to_string()),
                "{items:?}: {:?}",
                curl_input_read_paths(&args(items))
            );
        }

        for items in [
            &["--variable", "body@-", "--expand-data-raw", "{{body}}"][..],
            &["--variable=body@-", "--expand-data-raw", "{{body}}"][..],
            &[
                "--variable",
                "body=report.txt",
                "--expand-data-raw",
                "{{body}}",
            ][..],
            &[
                "--variable",
                "body=@report.txt",
                "--expand-data-raw",
                "{{body}}",
            ][..],
            &["--variable", "body@", "--expand-data-raw", "{{body}}"][..],
            &["--variable", "@report.txt", "--expand-data-raw", "{{body}}"][..],
            &["--variable", "%BODY", "--expand-data-raw", "{{BODY}}"][..],
        ] {
            assert!(
                curl_input_read_paths(&args(items)).is_empty(),
                "{items:?}: {:?}",
                curl_input_read_paths(&args(items))
            );
        }

        let lowered = lower(
            "curl --variable body@report.txt --expand-data-raw '{{body}}' https://files.example/",
        );
        let command = &lowered.intents[0];
        assert_eq!(command.affected_paths(), vec!["report.txt".to_string()]);
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.contains(&"report.txt".to_string())
        )));

        for script in [
            "curl --variable body@- --expand-data-raw '{{body}}' https://files.example/",
            "curl --variable body=report.txt --expand-data-raw '{{body}}' https://files.example/",
        ] {
            let lowered = lower(script);
            assert!(
                lowered.intents[0].affected_paths().is_empty(),
                "{script}: {:?}",
                lowered.intents[0].affected_paths()
            );
        }
    }

    #[test]
    fn curl_unresolved_list_and_write_out_expansions_emit_file_markers() {
        for (items, expected_read) in [
            (
                &[
                    "--variable",
                    "list=@urls.txt",
                    "--expand-url",
                    "{{list:trim,trim}}",
                ][..],
                "urls.txt",
            ),
            (
                &[
                    "--variable",
                    "list=@urls.txt",
                    "--expand-url={{list:trim,trim}}",
                ][..],
                "urls.txt",
            ),
            (
                &["--variable", "%LIST", "--expand-url", "{{LIST}}"][..],
                UNRESOLVED_FILE_TARGET,
            ),
            (
                &["--variable", "%LIST", "--expand-url={{LIST}}"][..],
                UNRESOLVED_FILE_TARGET,
            ),
        ] {
            assert_eq!(
                curl_url_list_read_paths(&args(items)),
                vec![expected_read.to_string()],
                "{items:?}"
            );
            assert_eq!(
                download_output_target_details("curl", &args(items)),
                vec![DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        for (items, expected_read) in [
            (
                &[
                    "--variable",
                    "list=@urls.txt",
                    "--expand-url",
                    "{{list:trim,trim}}",
                ][..],
                "urls.txt",
            ),
            (
                &["--variable", "%LIST", "--expand-url", "{{LIST}}"][..],
                UNRESOLVED_FILE_TARGET,
            ),
        ] {
            for prefix in [&[][..], &["--output-dir", "downloads"][..]] {
                let mut raw = args(prefix);
                raw.extend(args(items));
                let expected_write = UNRESOLVED_FILE_TARGET;
                assert_eq!(
                    curl_url_list_read_paths(&raw),
                    vec![expected_read.to_string()],
                    "{raw:?}"
                );
                assert_eq!(
                    download_output_target_details("curl", &raw),
                    vec![DownloadOutputTarget {
                        path: expected_write.to_string(),
                        append: false,
                    }],
                    "{raw:?}"
                );
                let script = format!(
                    "curl {} {}",
                    prefix.join(" "),
                    items
                        .iter()
                        .map(|item| {
                            if item.starts_with("--") {
                                item.to_string()
                            } else {
                                format!("'{item}'")
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                );
                let lowered = lower(&script);
                let command = &lowered.intents[0];
                assert!(command.has_file_write(), "{script}");
                let mut expected_paths = vec![expected_read.to_string()];
                if expected_write != expected_read {
                    expected_paths.push(expected_write.to_string());
                }
                assert_eq!(command.affected_paths(), expected_paths, "{script}");
                assert!(
                    command.effects.iter().any(|effect| matches!(
                        effect,
                        Effect::FileRead { paths }
                            if paths.contains(&expected_read.to_string())
                    )),
                    "{script}: {:?}",
                    command.effects
                );
                assert!(
                    command.effects.iter().any(|effect| matches!(
                        effect,
                        Effect::FileWrite { paths, .. }
                            if paths.contains(&expected_write.to_string())
                    )),
                    "{script}: {:?}",
                    command.effects
                );
            }
        }

        for (items, expected_read) in [
            (
                &[
                    "--variable",
                    "fmt=@format.txt",
                    "--expand-write-out",
                    "{{fmt:trim,trim}}",
                    "https://example.com",
                ][..],
                "format.txt",
            ),
            (
                &[
                    "--variable",
                    "%FMT",
                    "--expand-write-out",
                    "{{FMT}}",
                    "https://example.com",
                ][..],
                UNRESOLVED_FILE_TARGET,
            ),
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                vec![expected_read.to_string()],
                "{items:?}"
            );
            assert_eq!(
                download_output_target_details("curl", &args(items)),
                vec![DownloadOutputTarget {
                    path: UNRESOLVED_FILE_TARGET.to_string(),
                    append: false,
                }],
                "{items:?}"
            );
        }

        for (script, expected_read) in [
            (
                "curl --variable list=@urls.txt --expand-url '{{list:trim,trim}}' https://files.example/",
                "urls.txt",
            ),
            (
                "curl --output-dir downloads --variable %LIST --expand-url '{{LIST}}' https://files.example/",
                UNRESOLVED_FILE_TARGET,
            ),
            (
                "curl --variable fmt=@format.txt --expand-write-out '{{fmt:trim,trim}}' https://files.example/",
                "format.txt",
            ),
            (
                "curl --variable %FMT --expand-write-out '{{FMT}}' https://files.example/",
                UNRESOLVED_FILE_TARGET,
            ),
        ] {
            let lowered = lower(script);
            let command = &lowered.intents[0];
            assert!(command.has_file_write(), "{script}");
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileRead { paths }
                        if paths.contains(&expected_read.to_string())
                )),
                "{script}: {:?}",
                command.effects
            );
        }

        let output_dir = lower(
            "curl --output-dir downloads --variable list=@urls.txt --expand-url '{{list:trim,trim}}' https://files.example/",
        );
        assert_eq!(
            output_dir.intents[0].affected_paths(),
            vec!["urls.txt".to_string(), UNRESOLVED_FILE_TARGET.to_string()]
        );

        // Unresolved expansions that cannot begin with `@` do not add file lists.
        assert!(
            curl_url_list_read_paths(&args(&["--expand-url", "https://{{missing}}"])).is_empty()
        );
        assert!(download_output_target_details(
            "curl",
            &args(&["--expand-url", "https://{{missing}}"])
        )
        .is_empty());
        assert!(curl_input_read_paths(&args(&[
            "--expand-write-out",
            "prefix{{missing}}",
            "https://example.com"
        ]))
        .is_empty());
    }

    #[test]
    fn curl_url_query_and_form_file_operands() {
        for (items, expected) in [
            (&["--url-query", "field@report.txt"][..], "report.txt"),
            (&["--url-query=field@report.txt"][..], "report.txt"),
            (
                &["--expand-url-query", "field@report.txt"][..],
                "report.txt",
            ),
            (&["--expand-url-query=field@report.txt"][..], "report.txt"),
            (&["--url-query", "@report.txt"][..], "report.txt"),
            (
                &[
                    "--variable",
                    "f=report.txt",
                    "--expand-url-query",
                    "field@{{f}}",
                ][..],
                "report.txt",
            ),
            (&["--form", "field=@report.txt"][..], "report.txt"),
            (&["--form=field=@report.txt"][..], "report.txt"),
            (&["--expand-form", "field=@report.txt"][..], "report.txt"),
            (&["--expand-form=field=@report.txt"][..], "report.txt"),
            (&["-F", "field=@report.txt"][..], "report.txt"),
            (&["-Ffield=@report.txt"][..], "report.txt"),
            (&["-sF", "field=@report.txt"][..], "report.txt"),
            (&["-sFfield=@report.txt"][..], "report.txt"),
            (
                &["--form", "field=@report.txt;type=text/plain"][..],
                "report.txt",
            ),
            (
                &[
                    "--form",
                    "field=@report.txt;filename=other.txt;type=text/plain",
                ][..],
                "report.txt",
            ),
            (&["--form", "field=<report.txt"][..], "report.txt"),
            (
                &["--form", "field=<report.txt;type=text/plain"][..],
                "report.txt",
            ),
            (
                &[
                    "--variable",
                    "f=report.txt",
                    "--expand-form",
                    "field=@{{f}}",
                ][..],
                "report.txt",
            ),
            (
                &[
                    "--variable",
                    "f=report.txt",
                    "--expand-form",
                    "field=<{{f}}",
                ][..],
                "report.txt",
            ),
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                vec![expected.to_string()],
                "{items:?}"
            );
        }

        for items in [
            &["--url-query", "field=report.txt"][..],
            &["--url-query", "field=@report.txt"][..],
            &["--url-query=field=@report.txt"][..],
            &["--url-query", "+field@report.txt"][..],
            &["--url-query", "+@report.txt"][..],
            &["--url-query", "@field=value"][..],
            &["--url-query", "field@-"][..],
            &["--url-query", "@-"][..],
            &["--url-query", "field@"][..],
            &["--url-query", "@"][..],
            &["--url-query", "plain"][..],
            &["--url-query=@-"][..],
            &["--form-string", "field=@report.txt"][..],
            &["--form-string", "field=<report.txt"][..],
            &["--form-string=field=@report.txt"][..],
            &["--expand-form-string", "field=@report.txt"][..],
            &["--expand-form-string=field=@report.txt"][..],
            &["--form", "field=@-"][..],
            &["--form", "field=<-"][..],
            &["--form", "field=@"][..],
            &["--form", "field=@;type=text/plain"][..],
            &["--form", "field=literal@report.txt"][..],
            &["--form", "field=plain"][..],
            &["--form", "@report.txt"][..],
            &["-F", "field=@-"][..],
            &["-sFfield=<-"][..],
        ] {
            assert!(
                curl_input_read_paths(&args(items)).is_empty(),
                "{items:?}: {:?}",
                curl_input_read_paths(&args(items))
            );
        }

        for (items, expected) in [
            (
                &["--expand-url-query", "{{missing}}"][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &["--expand-form", "field=@{{missing}}"][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &["--expand-form", "submit=OK;headers=<{{missing}}"][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &["--expand-form", "submit=OK;headers=@{{missing}}"][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &[
                    "--variable",
                    "attr=headers=@headers.txt",
                    "--expand-form",
                    "submit=OK;{{attr:trim,trim}}",
                ][..],
                vec!["headers.txt".to_string()],
            ),
            (
                &[
                    "--variable",
                    "attr=;headers=@headers.txt",
                    "--expand-form",
                    "submit=OK{{attr:trim,trim}}",
                ][..],
                vec!["headers.txt".to_string()],
            ),
            (
                &["--expand-form", "field=literal{{missing}}"][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &["--expand-form", "submit=OK;headers=\"<{{missing}}\""][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &[
                    "--variable",
                    "attr=;headers=@headers.txt",
                    "--expand-form",
                    "submit=OK{{attr:trim,64dec}}",
                ][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &[
                    "--variable",
                    "attr=$FORMAT",
                    "--expand-form",
                    "submit=OK{{attr:trim,trim}}",
                ][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &[
                    "--variable",
                    "attr=;headers=@headers.txt",
                    "--expand-form",
                    "submit=OK{{attr:trim:trim}}",
                ][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &[
                    "--variable",
                    "attr=;headers=@headers.txt",
                    "--expand-form",
                    "submit=OK{{attr:trim,}}",
                ][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
            (
                &[
                    "--variable",
                    "attr=;headers=@headers.txt",
                    "--expand-form",
                    "submit=OK{{attr",
                ][..],
                vec![UNRESOLVED_FILE_TARGET.to_string()],
            ),
        ] {
            assert_eq!(curl_input_read_paths(&args(items)), expected, "{items:?}");
        }
        for items in [
            &["--expand-url-query", "field={{missing}}"][..],
            &["--expand-url-query", "+{{missing}}"][..],
            &[
                "--variable",
                "attr=literal",
                "--expand-form",
                "submit=OK{{attr:trim,trim}}",
            ][..],
            &[
                "--variable",
                "attr=@-",
                "--expand-form",
                "field={{attr:trim,trim}}",
            ][..],
            &[
                "--variable",
                "attr=<-",
                "--expand-form",
                "field={{attr:trim,trim}}",
            ][..],
        ] {
            assert!(
                curl_input_read_paths(&args(items)).is_empty(),
                "{items:?}: {:?}",
                curl_input_read_paths(&args(items))
            );
        }

        let expanded_form = lower(
            "curl --variable 'attr=;headers=@headers.txt' --expand-form 'submit=OK{{attr:trim,trim}}' https://example.org",
        );
        let command = &expanded_form.intents[0];
        assert!(command.intents.iter().any(|intent| matches!(
            intent,
            IntentKind::ReadFiles { targets } if targets == &vec!["headers.txt".to_string()]
        )));
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.contains(&"headers.txt".to_string())
        )));

        let lowered = lower(
            "curl --url-query field@query.txt --form field=@upload.txt --form field=<content.txt https://files.example/",
        );
        let command = &lowered.intents[0];
        for expected in ["query.txt", "upload.txt", "content.txt"] {
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileRead { paths } if paths.contains(&expected.to_string())
                )),
                "{expected}: {:?}",
                command.effects
            );
        }

        let literal = lower(
            "curl --url-query field=@query.txt --form-string field=@upload.txt https://files.example/",
        );
        assert!(
            literal.intents[0].affected_paths().is_empty(),
            "{:?}",
            literal.intents[0].affected_paths()
        );
    }

    #[test]
    fn curl_form_operands_parse_quoted_lists_and_header_files() {
        for (items, expected) in [
            (
                &["-F", "files=@first.txt,second.txt"][..],
                &["first.txt", "second.txt"][..],
            ),
            (
                &["--form", "files=@first.txt,second.txt"][..],
                &["first.txt", "second.txt"][..],
            ),
            (
                &[
                    "-F",
                    "files=@first.txt;type=text/plain,second.txt",
                ][..],
                &["first.txt", "second.txt"][..],
            ),
            (
                &[
                    "-F",
                    "files=@first.txt;filename=\"renamed,one.txt\",second.txt;type=text/html,third.txt;headers=<h1.txt",
                ][..],
                &["first.txt", "second.txt", "third.txt", "h1.txt"][..],
            ),
            (
                &[
                    "-F",
                    "files=@\"first,part.txt\";type=text/plain,\"second;part.txt\";filename=other.txt",
                ][..],
                &["first,part.txt", "second;part.txt"][..],
            ),
            (
                &[
                    "-F",
                    "files=@first.txt;headers=@\"h;1.txt\",second.txt;headers=<\"h,2.txt\"",
                ][..],
                &["first.txt", "h;1.txt", "second.txt", "h,2.txt"][..],
            ),
            (
                &["-Ffiles=@first.txt,second.txt"][..],
                &["first.txt", "second.txt"][..],
            ),
            (
                &[
                    "--variable",
                    "a=first.txt",
                    "--variable",
                    "b=second.txt",
                    "--expand-form",
                    "files=@{{a}},{{b}}",
                ][..],
                &["first.txt", "second.txt"][..],
            ),
            (
                &["--form", "files=@\"first;part.txt\""][..],
                &["first;part.txt"][..],
            ),
            (
                &["--form", "files=@\"first,part.txt\",second.txt"][..],
                &["first,part.txt", "second.txt"][..],
            ),
            (
                &["--form", "submit=OK;headers=@headers.txt"][..],
                &["headers.txt"][..],
            ),
            (
                &["--form", "submit=OK;headers=<headers.txt"][..],
                &["headers.txt"][..],
            ),
            (
                &["--form", "submit=OK;headers=@-"][..],
                &["-"][..],
            ),
            (
                &["--form", "submit=OK;headers=<-"][..],
                &["-"][..],
            ),
            (
                &["-F", "field=OK\\;headers=@headers.txt"][..],
                &["headers.txt"][..],
            ),
            (
                &["--form", "field=\"a;b\";headers=@headers.txt"][..],
                &["headers.txt"][..],
            ),
            (
                &["--form", "files=@\"a\\;b.txt\""][..],
                &["a\\;b.txt"][..],
            ),
            (
                &[
                    "-F",
                    "field=@report.txt;filename=other.txt;type=text/plain;headers=@headers.txt;headers=<extra.txt",
                ][..],
                &["report.txt", "headers.txt", "extra.txt"][..],
            ),
            (
                &["--form", "submit=OK;headers=@\"headers;file.txt\""][..],
                &["headers;file.txt"][..],
            ),
            (
                &["--form", "submit=OK;headers=<\"headers,file.txt\""][..],
                &["headers,file.txt"][..],
            ),
            (
                &["--form", "field=<content.txt;headers=<headers.txt"][..],
                &["content.txt", "headers.txt"][..],
            ),
            (
                &["--form", "field=<\"content;part.txt\";type=text/plain"][..],
                &["content;part.txt"][..],
            ),
            (
                &["-F", "files=@first.txt,-,second.txt"][..],
                &["first.txt", "second.txt"][..],
            ),
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                expected
                    .iter()
                    .map(|path| (*path).to_string())
                    .collect::<Vec<_>>(),
                "{items:?}"
            );
        }

        for items in [
            &["--form-string", "submit=OK;headers=@headers.txt"][..],
            &["--expand-form-string", "files=@first.txt,second.txt"][..],
            &["-F", "field=\"OK;headers=@headers.txt\""][..],
            &["-F", "field=\"OK\\;headers=@headers.txt\""][..],
            &["--form", "submit=OK;headers=<"][..],
            &["--form", "submit=OK;headers=@"][..],
            &["--form", "submit=OK;headers=\"<headers.txt\""][..],
            &["--form", "submit=OK;headers=\"X-Test: <literal>\""][..],
            &[
                "--form",
                "submit=OK;filename=@notfile.txt;type=@nottype.txt",
            ][..],
            &["--form", "field=literal@report.txt"][..],
            &["-F", "files=@-"][..],
            &["-F", "field=<-"][..],
            &["--form", "field=@"][..],
            &["--form", "field=@;type=text/plain"][..],
        ] {
            assert!(
                curl_input_read_paths(&args(items)).is_empty(),
                "{items:?}: {:?}",
                curl_input_read_paths(&args(items))
            );
        }

        let lowered = lower(
            "curl -F 'files=@first.txt,second.txt' -F 'submit=OK;headers=@headers.txt' https://files.example/",
        );
        let command = &lowered.intents[0];
        for expected in ["first.txt", "second.txt", "headers.txt"] {
            assert!(
                command.affected_paths().contains(&expected.to_string()),
                "{expected}: {:?}",
                command.affected_paths()
            );
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileRead { paths } if paths.contains(&expected.to_string())
                )),
                "{expected}: {:?}",
                command.effects
            );
        }
    }

    #[test]
    fn curl_expanded_and_environment_default_variable_sources_emit_reads() {
        for (items, expected) in [
            (
                &[
                    "--variable",
                    "spec=body@report.txt",
                    "--expand-variable",
                    "{{spec}}",
                    "--expand-data-raw",
                    "{{body}}",
                ][..],
                &["report.txt"][..],
            ),
            (
                &[
                    "--variable",
                    "spec=body@report.txt",
                    "--expand-variable={{spec}}",
                ][..],
                &["report.txt"][..],
            ),
            (&["--variable", "%BODY@report.txt"][..], &["report.txt"][..]),
            (
                &[
                    "--variable",
                    "spec=%BODY@report.txt",
                    "--expand-variable",
                    "{{spec}}",
                ][..],
                &["report.txt"][..],
            ),
            (
                &[
                    "--variable",
                    "%BODY@report.txt",
                    "--expand-variable",
                    "%BODY@report.txt",
                ][..],
                &["report.txt"][..],
            ),
            (
                &[
                    "--variable",
                    "spec=body@report.txt",
                    "--expand-variable",
                    "{{spec:trim,trim}}",
                ][..],
                &["report.txt"][..],
            ),
            (
                &[
                    "--variable",
                    "spec=body@report.txt",
                    "--expand-variable",
                    "{{spec:trim:trim}}",
                ][..],
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                &[
                    "--variable",
                    "spec=body@report.txt",
                    "--expand-variable",
                    "{{spec:trim,64dec}}",
                ][..],
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                &[
                    "--variable",
                    "spec=body@report.txt",
                    "--expand-variable",
                    "{{spec:trim,}}",
                ][..],
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                &[
                    "--variable",
                    "spec=%BODY@report.txt",
                    "--expand-variable",
                    "{{spec:trim,trim}}",
                ][..],
                &["report.txt"][..],
            ),
            (
                &["--variable", "%BODY", "--expand-variable", "{{BODY}}"][..],
                &[UNRESOLVED_FILE_TARGET][..],
            ),
            (
                &[
                    "--variable",
                    "prefix=body@",
                    "--expand-variable",
                    "{{prefix:trim,trim}}report.txt",
                ][..],
                &["report.txt"][..],
            ),
            (
                &[
                    "--variable",
                    "spec=YUBi",
                    "--expand-variable",
                    "{{spec:64dec}}",
                ][..],
                &[UNRESOLVED_FILE_TARGET][..],
            ),
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                expected
                    .iter()
                    .map(|path| (*path).to_string())
                    .collect::<Vec<_>>(),
                "{items:?}"
            );
        }

        for items in [
            &["--variable", "spec=body@-", "--expand-variable", "{{spec}}"][..],
            &[
                "--variable",
                "spec=literal",
                "--expand-variable",
                "{{spec}}",
            ][..],
            &[
                "--variable",
                "spec=body=literal",
                "--expand-variable",
                "{{spec}}",
            ][..],
            &[
                "--variable",
                "spec=body=@report.txt",
                "--expand-variable",
                "{{spec}}",
            ][..],
            &["--variable", "%BODY@-"][..],
            &["--variable", "%BODY=literal"][..],
            &["--variable", "%BODY"][..],
            &["--expand-variable", "{{missing}}"][..],
            &[
                "--variable",
                "spec=literal",
                "--expand-variable",
                "{{spec:trim,trim}}",
            ][..],
            &[
                "--variable",
                "spec=body@-",
                "--expand-variable",
                "{{spec:trim,trim}}",
            ][..],
        ] {
            assert!(
                curl_input_read_paths(&args(items)).is_empty(),
                "{items:?}: {:?}",
                curl_input_read_paths(&args(items))
            );
        }

        let lowered = lower(
            "curl --variable spec=body@report.txt --expand-variable '{{spec}}' --expand-data-raw '{{body}}' https://files.example/",
        );
        assert_eq!(
            lowered.intents[0].affected_paths(),
            vec!["report.txt".to_string()]
        );
        assert!(lowered.intents[0].effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.contains(&"report.txt".to_string())
        )));

        let env_default = lower(
            "curl --variable '%BODY@report.txt' --expand-data-raw '{{BODY}}' https://files.example/",
        );
        assert!(
            env_default.intents[0]
                .affected_paths()
                .contains(&"report.txt".to_string()),
            "{:?}",
            env_default.intents[0].affected_paths()
        );
    }

    #[test]
    fn curl_header_file_operands_emit_reads() {
        for (items, expected) in [
            (&["--header", "@headers.txt"][..], "headers.txt"),
            (&["--header=@headers.txt"][..], "headers.txt"),
            (&["-H", "@headers.txt"][..], "headers.txt"),
            (&["-H@headers.txt"][..], "headers.txt"),
            (&["-sH", "@headers.txt"][..], "headers.txt"),
            (&["-sH@headers.txt"][..], "headers.txt"),
            (&["--proxy-header", "@proxy.txt"][..], "proxy.txt"),
            (&["--proxy-header=@proxy.txt"][..], "proxy.txt"),
            (&["--expand-header", "@headers.txt"][..], "headers.txt"),
            (&["--expand-header=@headers.txt"][..], "headers.txt"),
            (&["--expand-proxy-header", "@proxy.txt"][..], "proxy.txt"),
            (
                &["--variable", "h=headers.txt", "--expand-header", "@{{h}}"][..],
                "headers.txt",
            ),
            (
                &["--variable", "h=@headers.txt", "--expand-header", "{{h}}"][..],
                "headers.txt",
            ),
        ] {
            assert_eq!(
                curl_input_read_paths(&args(items)),
                vec![expected.to_string()],
                "{items:?}"
            );
        }

        for items in [
            &["--header", "X-Test: value"][..],
            &["--header", "X-Test: user@example.com"][..],
            &["--header", "X@=literal"][..],
            &["-H", "Accept: */*"][..],
            &["-H", "@-"][..],
            &["--proxy-header", "@-"][..],
            &["--header", "@"][..],
            &[
                "--variable",
                "h=headers.txt",
                "--expand-header",
                "X-Test: {{h}}",
            ][..],
            &["--expand-header", "literal"][..],
        ] {
            assert!(
                curl_input_read_paths(&args(items)).is_empty(),
                "{items:?}: {:?}",
                curl_input_read_paths(&args(items))
            );
        }

        // Unresolved expanded headers that could become `@file` fail closed.
        assert_eq!(
            curl_input_read_paths(&args(&["--expand-header", "@{{missing}}"])),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );
        assert_eq!(
            curl_input_read_paths(&args(&["--expand-header", "{{missing}}"])),
            vec![UNRESOLVED_FILE_TARGET.to_string()]
        );

        let lowered = lower(
            "curl -H @headers.txt --proxy-header=@proxy.txt -sH@extra.txt https://files.example/",
        );
        let command = &lowered.intents[0];
        for expected in ["headers.txt", "proxy.txt", "extra.txt"] {
            assert!(
                command.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileRead { paths } if paths.contains(&expected.to_string())
                )),
                "{expected}: {:?}",
                command.effects
            );
        }
        let literal = lower("curl -H 'X-Test: user@example.com' https://files.example/");
        assert!(
            literal.intents[0].affected_paths().is_empty(),
            "{:?}",
            literal.intents[0].affected_paths()
        );
    }

    #[test]
    fn rewrite_output_targets_deduplicates_many_outputs_in_order() {
        const DISTINCT: usize = 20_000;
        let mut raw_args = Vec::new();
        let mut expected = Vec::new();
        for index in 0..DISTINCT {
            let target = format!("target{index}");
            match index % 3 {
                0 => {
                    raw_args.push("--output".to_string());
                    raw_args.push(target.clone());
                }
                1 => raw_args.push(format!("--output={target}")),
                _ => raw_args.push(format!("-o{target}")),
            }
            expected.push(target);
        }
        for index in (0..DISTINCT).step_by(97) {
            let target = format!("target{index}");
            raw_args.push(format!("-o{target}"));
            raw_args.push("--output".to_string());
            raw_args.push(target);
        }
        raw_args.push("-o-".to_string());
        raw_args.push("--output=-".to_string());

        let mut expected_with_dash = expected.clone();
        expected_with_dash.push("-".to_string());
        let rewrite = rewrite_output_targets("sort", &raw_args, &[]);
        assert_eq!(rewrite, expected_with_dash);
        assert_eq!(
            rewrite_output_targets("shuf", &raw_args, &[]),
            expected_with_dash
        );
        assert_eq!(
            rewrite_output_targets("uniq", &raw_args, &args(&["input", "result"])),
            vec!["result".to_string()]
        );
    }

    #[test]
    fn wget_and_aria2c_output_scans_deduplicate_many_targets_in_order() {
        const DISTINCT: usize = 10_000;

        let mut wget_args = Vec::new();
        let mut wget_expected = Vec::new();
        for index in 0..DISTINCT {
            let target = format!("wget-{index}.txt");
            if index % 2 == 0 {
                wget_args.push("-O".to_string());
                wget_args.push(target.clone());
            } else {
                wget_args.push(format!("--output-document={target}"));
            }
            wget_expected.push(target);
        }
        for index in (0..DISTINCT).step_by(89) {
            wget_args.push("-O".to_string());
            wget_args.push(format!("wget-{index}.txt"));
        }
        let (wget_targets, wget_explicit) = scan_wget_outputs(&wget_args);
        assert!(wget_explicit);
        assert_eq!(wget_targets, wget_expected);

        let mut aria_args = Vec::new();
        let mut aria_expected = Vec::new();
        for index in 0..DISTINCT {
            let target = format!("aria-{index}.bin");
            if index % 2 == 0 {
                aria_args.push("-o".to_string());
                aria_args.push(target.clone());
            } else {
                aria_args.push(format!("--out={target}"));
            }
            aria_expected.push(target);
        }
        for index in (0..DISTINCT).step_by(83) {
            aria_args.push(format!("--out=aria-{index}.bin"));
        }
        let (aria_targets, aria_explicit) = scan_aria2c_outputs(&aria_args);
        assert!(aria_explicit);
        assert_eq!(aria_targets, aria_expected);
    }
}
