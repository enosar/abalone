use std::collections::HashSet;

use super::*;

pub(super) fn strip_git_global_options(raw_args: &[String]) -> Vec<String> {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            return raw_args[i + 1..].to_vec();
        }
        if let Some(consumes_next) = crate::network::git_global_option_arity(arg) {
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        return raw_args[i..].to_vec();
    }
    Vec::new()
}

pub(super) fn git_command_args(
    raw_args: &[String],
    positional: &[String],
) -> (String, Vec<String>) {
    let effective = if raw_args.is_empty() {
        positional.to_vec()
    } else {
        strip_git_global_options(raw_args)
    };
    let subcommand = effective.first().cloned().unwrap_or_default();
    let args = if effective.len() > 1 {
        effective[1..].to_vec()
    } else {
        Vec::new()
    };
    (subcommand, args)
}

fn has_user_qualified_scp(arg: &str) -> bool {
    arg.split_once(':').is_some_and(|(host, _)| {
        !host.starts_with('@') && !host.contains('/') && host.contains('@')
    })
}

pub(super) fn looks_remote_target(arg: &str) -> bool {
    crate::network::has_url_scheme(arg) || arg.starts_with("git@") || has_user_qualified_scp(arg)
}

fn looks_remote_source(arg: &str) -> bool {
    looks_remote_target(arg) || crate::network::split_scp_remote(arg).is_some()
}

fn git_short_output_subcommand(subcommand: &str) -> bool {
    matches!(
        subcommand,
        "diff" | "show" | "log" | "format-patch" | "archive"
    )
}

fn git_long_output_subcommand(subcommand: &str) -> bool {
    matches!(subcommand, "diff" | "show" | "log" | "archive")
}

const GIT_ARCHIVE_LONG_OPTIONS: &[(&str, bool)] = &[
    ("format", true),
    ("prefix", true),
    ("add-file", true),
    ("add-virtual-file", true),
    ("output", true),
    ("worktree-attributes", false),
    ("verbose", false),
    ("mtime", true),
    ("list", false),
    ("remote", true),
    ("exec", true),
    ("compression-level", true),
    ("help", false),
];

fn git_archive_resolve_long_option(flag: &str) -> Option<(&'static str, bool)> {
    if flag.is_empty() {
        return None;
    }
    if let Some(&(name, takes_value)) = GIT_ARCHIVE_LONG_OPTIONS
        .iter()
        .find(|(name, _)| *name == flag)
    {
        return Some((name, takes_value));
    }
    let mut matched = None;
    for &(name, takes_value) in GIT_ARCHIVE_LONG_OPTIONS {
        if name.starts_with(flag) {
            if matched.is_some() {
                return None;
            }
            matched = Some((name, takes_value));
        }
    }
    matched
}

struct GitArchiveScan<'a> {
    outputs: Vec<&'a str>,
    remotes: Vec<&'a str>,
    execs: Vec<&'a str>,
    local_targets: Vec<&'a str>,
    positionals: Vec<&'a str>,
    skipped_ranges: Vec<(usize, usize)>,
}

fn scan_git_archive_args(args: &[String]) -> GitArchiveScan<'_> {
    let mut scan = GitArchiveScan {
        outputs: Vec::new(),
        remotes: Vec::new(),
        execs: Vec::new(),
        local_targets: Vec::new(),
        positionals: Vec::new(),
        skipped_ranges: Vec::new(),
    };
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            for value in &args[index + 1..] {
                scan.local_targets.push(value.as_str());
                scan.positionals.push(value.as_str());
            }
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (flag, inline_value) = match long.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (long, None),
            };
            match git_archive_resolve_long_option(flag) {
                Some(("output", _)) => {
                    if let Some(value) = inline_value {
                        scan.outputs.push(value);
                        index += 1;
                    } else if let Some(value) = args.get(index + 1) {
                        scan.outputs.push(value.as_str());
                        index += 2;
                    } else {
                        index += 1;
                    }
                    continue;
                }
                Some(("remote", _)) => {
                    if let Some(value) = inline_value {
                        scan.remotes.push(value);
                        scan.skipped_ranges.push((index, index + 1));
                        index += 1;
                    } else if let Some(value) = args.get(index + 1) {
                        scan.remotes.push(value.as_str());
                        scan.skipped_ranges.push((index, index + 2));
                        index += 2;
                    } else {
                        scan.remotes.push("");
                        scan.skipped_ranges.push((index, index + 1));
                        index += 1;
                    }
                    continue;
                }
                Some(("exec", _)) => {
                    if let Some(value) = inline_value {
                        scan.execs.push(value);
                        scan.skipped_ranges.push((index, index + 1));
                        index += 1;
                    } else if let Some(value) = args.get(index + 1) {
                        scan.execs.push(value.as_str());
                        scan.skipped_ranges.push((index, index + 2));
                        index += 2;
                    } else {
                        scan.execs.push("");
                        scan.skipped_ranges.push((index, index + 1));
                        index += 1;
                    }
                    continue;
                }
                Some((_, takes_value)) => {
                    if takes_value && inline_value.is_none() && index + 1 < args.len() {
                        index += 2;
                    } else {
                        index += 1;
                    }
                    continue;
                }
                None => {
                    index += 1;
                    continue;
                }
            }
        }
        if arg == "-o" {
            if let Some(value) = args.get(index + 1) {
                scan.outputs.push(value.as_str());
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if let Some(value) = arg.strip_prefix("-o").filter(|value| !value.is_empty()) {
            scan.outputs.push(value);
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            index += 1;
            continue;
        }
        if !looks_remote_target(arg) {
            scan.local_targets.push(arg.as_str());
        }
        scan.positionals.push(arg.as_str());
        index += 1;
    }
    scan
}

pub(super) fn git_archive_exec_override(args: &[String]) -> bool {
    !scan_git_archive_args(args).execs.is_empty()
}

pub(super) fn git_archive_positional_operands(raw_args: &[String]) -> Option<Vec<String>> {
    let effective = strip_git_global_options(raw_args);
    if effective.first().map(String::as_str) != Some("archive") {
        return None;
    }
    let scan = scan_git_archive_args(&effective[1..]);
    let mut operands = Vec::with_capacity(scan.positionals.len() + 1);
    operands.push("archive".to_string());
    operands.extend(scan.positionals.into_iter().map(str::to_string));
    Some(operands)
}

pub(super) fn git_output_targets(subcommand: &str, args: &[String]) -> Vec<String> {
    if subcommand == "archive" {
        let scan = scan_git_archive_args(args);
        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        for value in scan.outputs {
            push_unique_string(&mut targets, &mut seen, value);
        }
        return targets;
    }
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    let short_output = git_short_output_subcommand(subcommand);
    let long_output = git_long_output_subcommand(subcommand);
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if long_output {
            if let Some(value) = arg.strip_prefix("--output=") {
                push_unique_string(&mut targets, &mut seen, value);
                i += 1;
                continue;
            }
            if arg == "--output" {
                if let Some(value) = args.get(i + 1) {
                    push_unique_string(&mut targets, &mut seen, value);
                }
                i += 2;
                continue;
            }
        }
        if subcommand == "format-patch" {
            if let Some(value) = arg.strip_prefix("--output-directory=") {
                push_unique_string(&mut targets, &mut seen, value);
                i += 1;
                continue;
            }
            if arg == "--output-directory" {
                if let Some(value) = args.get(i + 1) {
                    push_unique_string(&mut targets, &mut seen, value);
                }
                i += 2;
                continue;
            }
        }
        if short_output {
            if arg == "-o" {
                if let Some(value) = args.get(i + 1) {
                    push_unique_string(&mut targets, &mut seen, value);
                }
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("-o").filter(|value| !value.is_empty()) {
                push_unique_string(&mut targets, &mut seen, value);
                i += 1;
                continue;
            }
        }
        i += 1;
    }
    targets
}

pub(super) fn git_archive_remotes(args: &[String]) -> Vec<String> {
    scan_git_archive_args(args)
        .remotes
        .into_iter()
        .map(str::to_string)
        .collect()
}

pub(super) fn git_archive_network_args(raw_args: &[String], remotes: &[String]) -> Vec<String> {
    let mut args = Vec::with_capacity(raw_args.len() + remotes.len() + 1);
    let stripped = strip_git_global_options(raw_args);
    let offset = raw_args.len().saturating_sub(stripped.len());
    if offset < raw_args.len() {
        args.extend(raw_args[..=offset].iter().cloned());
        let sub_args = &raw_args[offset + 1..];
        let scan = scan_git_archive_args(sub_args);
        let mut skipped = scan.skipped_ranges.iter().copied().peekable();
        for (index, arg) in sub_args.iter().enumerate() {
            while skipped.peek().is_some_and(|(_, end)| *end <= index) {
                skipped.next();
            }
            if skipped
                .peek()
                .is_some_and(|(start, end)| *start <= index && index < *end)
            {
                continue;
            }
            args.push(arg.clone());
        }
    } else {
        args.extend(raw_args.iter().cloned());
    }
    args.push("--".to_string());
    args.extend(remotes.iter().cloned());
    args
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GitGrepLongArity {
    Flag,
    RequiredValue,
    OptionalInline,
}

use GitGrepLongArity::{
    Flag as GrepFlag, OptionalInline as GrepOptional, RequiredValue as GrepRequired,
};

const GIT_GREP_LONG_OPTIONS: &[(&str, GitGrepLongArity)] = &[
    ("cached", GrepFlag),
    ("no-cached", GrepFlag),
    ("no-index", GrepFlag),
    ("index", GrepFlag),
    ("untracked", GrepFlag),
    ("no-untracked", GrepFlag),
    ("exclude-standard", GrepFlag),
    ("no-exclude-standard", GrepFlag),
    ("recurse-submodules", GrepFlag),
    ("no-recurse-submodules", GrepFlag),
    ("regexp", GrepRequired),
    ("file", GrepRequired),
    ("invert-match", GrepFlag),
    ("no-invert-match", GrepFlag),
    ("ignore-case", GrepFlag),
    ("no-ignore-case", GrepFlag),
    ("word-regexp", GrepFlag),
    ("no-word-regexp", GrepFlag),
    ("text", GrepFlag),
    ("no-text", GrepFlag),
    ("textconv", GrepFlag),
    ("no-textconv", GrepFlag),
    ("recursive", GrepFlag),
    ("no-recursive", GrepFlag),
    ("max-depth", GrepRequired),
    ("extended-regexp", GrepFlag),
    ("no-extended-regexp", GrepFlag),
    ("basic-regexp", GrepFlag),
    ("no-basic-regexp", GrepFlag),
    ("fixed-strings", GrepFlag),
    ("no-fixed-strings", GrepFlag),
    ("perl-regexp", GrepFlag),
    ("no-perl-regexp", GrepFlag),
    ("line-number", GrepFlag),
    ("no-line-number", GrepFlag),
    ("column", GrepFlag),
    ("no-column", GrepFlag),
    ("full-name", GrepFlag),
    ("no-full-name", GrepFlag),
    ("files-with-matches", GrepFlag),
    ("no-files-with-matches", GrepFlag),
    ("name-only", GrepFlag),
    ("no-name-only", GrepFlag),
    ("files-without-match", GrepFlag),
    ("no-files-without-match", GrepFlag),
    ("null", GrepFlag),
    ("no-null", GrepFlag),
    ("only-matching", GrepFlag),
    ("no-only-matching", GrepFlag),
    ("count", GrepFlag),
    ("no-count", GrepFlag),
    ("color", GrepOptional),
    ("no-color", GrepFlag),
    ("break", GrepFlag),
    ("no-break", GrepFlag),
    ("heading", GrepFlag),
    ("no-heading", GrepFlag),
    ("context", GrepRequired),
    ("before-context", GrepRequired),
    ("after-context", GrepRequired),
    ("threads", GrepRequired),
    ("show-function", GrepFlag),
    ("no-show-function", GrepFlag),
    ("function-context", GrepFlag),
    ("no-function-context", GrepFlag),
    ("and", GrepFlag),
    ("or", GrepFlag),
    ("not", GrepFlag),
    ("quiet", GrepFlag),
    ("no-quiet", GrepFlag),
    ("all-match", GrepFlag),
    ("no-all-match", GrepFlag),
    ("open-files-in-pager", GrepOptional),
    ("no-open-files-in-pager", GrepFlag),
    ("ext-grep", GrepFlag),
    ("no-ext-grep", GrepFlag),
    ("max-count", GrepRequired),
];

fn git_grep_resolve_long_option(flag: &str) -> Option<(&'static str, GitGrepLongArity)> {
    if flag.is_empty() {
        return None;
    }
    if let Some(&(name, arity)) = GIT_GREP_LONG_OPTIONS.iter().find(|(name, _)| *name == flag) {
        return Some((name, arity));
    }
    let mut matched: Option<(&'static str, GitGrepLongArity)> = None;
    for &(name, arity) in GIT_GREP_LONG_OPTIONS {
        if name.starts_with(flag) {
            if let Some((previous, _)) = matched {
                if previous != name {
                    return None;
                }
            } else {
                matched = Some((name, arity));
            }
        }
    }
    matched
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GitGrepOptionValue {
    Pattern,
    PatternFile,
    Numeric,
}

struct GitGrepScan<'a> {
    operands: Vec<&'a str>,
    positional: Vec<&'a str>,
    pager_exec: bool,
}

fn push_grep_operand<'a>(scan: &mut GitGrepScan<'a>, value: &'a str) {
    scan.operands.push(value);
    scan.positional.push(value);
}

fn push_grep_option_value<'a>(
    scan: &mut GitGrepScan<'a>,
    kind: GitGrepOptionValue,
    value: &'a str,
    separated: bool,
) {
    if separated && value.starts_with('-') && value != "-" {
        return;
    }
    match kind {
        GitGrepOptionValue::Pattern => push_grep_operand(scan, value),
        GitGrepOptionValue::PatternFile => scan.operands.push(value),
        GitGrepOptionValue::Numeric => {}
    }
}

fn scan_git_grep_args(args: &[String]) -> GitGrepScan<'_> {
    let mut scan = GitGrepScan {
        operands: Vec::new(),
        positional: Vec::new(),
        pager_exec: false,
    };
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            for value in &args[index + 1..] {
                push_grep_operand(&mut scan, value.as_str());
            }
            break;
        }
        if arg.starts_with("--") && arg.len() > 2 {
            let rest = &arg[2..];
            let (flag, inline_value) = match rest.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (rest, None),
            };
            if let Some((name, arity)) = git_grep_resolve_long_option(flag) {
                if name == "open-files-in-pager" {
                    scan.pager_exec = true;
                }
                match arity {
                    GrepRequired => {
                        // Optional pager values must be attached; only the
                        // required options consume the following operand.
                        let kind = match name {
                            "file" => GitGrepOptionValue::PatternFile,
                            "regexp" => GitGrepOptionValue::Pattern,
                            _ => GitGrepOptionValue::Numeric,
                        };
                        if let Some(value) = inline_value {
                            if !value.is_empty() {
                                push_grep_option_value(&mut scan, kind, value, false);
                            }
                            index += 1;
                        } else if let Some(value) = args.get(index + 1) {
                            push_grep_option_value(&mut scan, kind, value.as_str(), true);
                            index += 2;
                        } else {
                            index += 1;
                        }
                        continue;
                    }
                    GrepOptional => {
                        // `--open-files-in-pager` and `--color` accept only an
                        // attached optional value; the next operand stays a
                        // pattern or pathspec.
                        index += 1;
                        continue;
                    }
                    GrepFlag => {
                        index += 1;
                        continue;
                    }
                }
            }
            index += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let body = &arg[1..];
            let mut consumed_next = None;
            for (offset, ch) in body.char_indices() {
                if ch.is_ascii_digit() {
                    // Numeric context shorthand (`-1`, `-12`) can prefix or
                    // appear inside a short option cluster.
                    continue;
                }
                let rest_start = 1 + offset + ch.len_utf8();
                let rest = &arg[rest_start..];
                match ch {
                    'O' => {
                        scan.pager_exec = true;
                        // An attached pager value consumes the remainder;
                        // bare `-O` leaves the next operand untouched.
                        break;
                    }
                    'A' | 'B' | 'C' | 'm' => {
                        if rest.is_empty() {
                            consumed_next = Some(GitGrepOptionValue::Numeric);
                        }
                        break;
                    }
                    'e' => {
                        if rest.is_empty() {
                            consumed_next = Some(GitGrepOptionValue::Pattern);
                        } else {
                            push_grep_option_value(
                                &mut scan,
                                GitGrepOptionValue::Pattern,
                                rest,
                                false,
                            );
                        }
                        break;
                    }
                    'f' => {
                        if rest.is_empty() {
                            consumed_next = Some(GitGrepOptionValue::PatternFile);
                        } else {
                            push_grep_option_value(
                                &mut scan,
                                GitGrepOptionValue::PatternFile,
                                rest,
                                false,
                            );
                        }
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(kind) = consumed_next {
                if let Some(value) = args.get(index + 1) {
                    push_grep_option_value(&mut scan, kind, value.as_str(), true);
                    index += 2;
                } else {
                    index += 1;
                }
            } else {
                index += 1;
            }
            continue;
        }
        if arg == "-" {
            index += 1;
            continue;
        }
        push_grep_operand(&mut scan, arg);
        index += 1;
    }
    scan
}

pub(super) fn git_grep_exec_override(args: &[String]) -> bool {
    scan_git_grep_args(args).pager_exec
}

pub(super) fn git_grep_positional_operands(raw_args: &[String]) -> Option<Vec<String>> {
    let effective = strip_git_global_options(raw_args);
    if effective.first().map(String::as_str) != Some("grep") {
        return None;
    }
    let scan = scan_git_grep_args(&effective[1..]);
    let mut operands = Vec::with_capacity(scan.positional.len() + 1);
    operands.push("grep".to_string());
    operands.extend(scan.positional.into_iter().map(str::to_string));
    Some(operands)
}

pub(super) fn git_local_targets(subcommand: &str, args: &[String], _clone: bool) -> Vec<String> {
    if subcommand == "grep" {
        let scan = scan_git_grep_args(args);
        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        for value in scan.operands {
            if !looks_remote_target(value) {
                push_unique_string(&mut targets, &mut seen, value);
            }
        }
        return targets;
    }
    if subcommand == "archive" {
        let scan = scan_git_archive_args(args);
        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        for value in scan.local_targets {
            push_unique_string(&mut targets, &mut seen, value);
        }
        return targets;
    }
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    let short_output = git_short_output_subcommand(subcommand);
    let long_output = git_long_output_subcommand(subcommand);
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            for value in &args[i + 1..] {
                push_unique_string(&mut targets, &mut seen, value);
            }
            break;
        }
        if long_output && arg == "--output" {
            i += 2;
            continue;
        }
        if short_output && arg == "-o" {
            i += 2;
            continue;
        }
        if subcommand == "format-patch" && arg == "--output-directory" {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if !looks_remote_target(arg) {
            push_unique_string(&mut targets, &mut seen, arg);
        }
        i += 1;
    }
    targets
}

fn git_storage_format_payload(value: &str, allow_reftable: bool) -> Option<String> {
    let (format, payload) = value.split_once("://")?;
    let filesystem_backend = match format {
        "files" => true,
        "reftable" => allow_reftable,
        _ => false,
    };
    if !filesystem_backend || payload.is_empty() {
        return None;
    }
    Some(payload.to_string())
}

pub(super) fn git_clone_targets(args: &[String]) -> Vec<String> {
    let mut non_options = Vec::new();
    let mut extra_targets = Vec::new();
    let mut extra_targets_seen = HashSet::new();
    let mut bare = false;
    let mut mirror = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            non_options.extend(args[i + 1..].iter().cloned());
            break;
        }
        if matches!(arg.as_str(), "--no-bare" | "--no-naked") {
            bare = false;
            i += 1;
            continue;
        }
        if arg == "--no-mirror" {
            mirror = false;
            i += 1;
            continue;
        }
        if let Some(option) = crate::network::git_resolve_long_option(Some("clone"), arg) {
            match option.option {
                "bare" | "naked" => bare = true,
                "no-bare" | "no-naked" => bare = false,
                "mirror" => mirror = true,
                _ => {}
            }
            if matches!(
                option.option,
                "separate-git-dir" | "ref-storage-format" | "ref-format" | "object-storage-format"
            ) {
                let (value, consumed) = match option.inline_value {
                    Some(value) => (Some(value.to_string()), 1),
                    None => (args.get(i + 1).cloned(), 2),
                };
                if let Some(value) = value {
                    match option.option {
                        "separate-git-dir" => {
                            if !value.is_empty() {
                                push_unique_owned(
                                    &mut extra_targets,
                                    &mut extra_targets_seen,
                                    value,
                                );
                            }
                        }
                        "ref-storage-format" | "ref-format" => {
                            if let Some(payload) = git_storage_format_payload(&value, true) {
                                push_unique_owned(
                                    &mut extra_targets,
                                    &mut extra_targets_seen,
                                    payload,
                                );
                            }
                        }
                        "object-storage-format" => {
                            if let Some(payload) = git_storage_format_payload(&value, false) {
                                push_unique_owned(
                                    &mut extra_targets,
                                    &mut extra_targets_seen,
                                    payload,
                                );
                            }
                        }
                        _ => {}
                    }
                }
                i += consumed;
                continue;
            }
            i += if option.takes_value && option.inline_value.is_none() {
                2
            } else {
                1
            };
            continue;
        }
        if matches!(
            arg.as_str(),
            "--depth"
                | "-b"
                | "--branch"
                | "-o"
                | "--origin"
                | "--config"
                | "-c"
                | "--reference"
                | "--reference-if-able"
                | "--template"
                | "--upload-pack"
                | "-u"
                | "--shallow-since"
                | "--shallow-exclude"
                | "--filter"
                | "--jobs"
                | "-j"
                | "--bundle-uri"
                | "--server-option"
                | "--negotiation-tip"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
            let mut consumes_next = false;
            let mut chars = arg[1..].chars();
            while let Some(ch) = chars.next() {
                if crate::network::git_short_option_takes_value(Some("clone"), ch) {
                    consumes_next = chars.next().is_none();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        non_options.push(arg.clone());
        i += 1;
    }
    let destination = non_options
        .get(1)
        .filter(|destination| !destination.is_empty())
        .cloned();
    let destination = destination.or_else(|| {
        let remote = non_options.first()?;
        if !looks_remote_source(remote) {
            return None;
        }
        let no_query = remote.split(['?', '#']).next().unwrap_or(remote);
        let path = if let Some((_, rest)) = crate::network::split_url_scheme(no_query) {
            rest.split_once('/').map(|(_, path)| path)
        } else {
            crate::network::split_scp_remote(no_query).map(|(_, path)| path)
        }?;
        let path = path.trim_end_matches('/');
        if path.is_empty() {
            return None;
        }
        let mut segments = path.rsplit('/');
        let mut file = segments.next().unwrap_or("");
        if file == ".git" {
            file = segments.next().unwrap_or("");
        }
        if file.is_empty() {
            return None;
        }
        let directory = if bare || mirror {
            if file.ends_with(".git") {
                file.to_string()
            } else {
                format!("{file}.git")
            }
        } else {
            file.strip_suffix(".git")
                .filter(|stripped| !stripped.is_empty())
                .unwrap_or(file)
                .to_string()
        };
        if directory.is_empty() {
            None
        } else {
            Some(directory)
        }
    });
    let mut targets = Vec::new();
    let mut targets_seen = HashSet::new();
    push_unique_owned(
        &mut targets,
        &mut targets_seen,
        destination.unwrap_or_else(|| UNRESOLVED_FILE_TARGET.to_string()),
    );
    for target in extra_targets {
        push_unique_owned(&mut targets, &mut targets_seen, target);
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn git_clone_targets_respects_bare_mirror_and_explicit_destination() {
        assert_eq!(
            git_clone_targets(&args(&["https://example.com/project.git"])),
            vec!["project"]
        );
        assert_eq!(
            git_clone_targets(&args(&["--bare", "https://example.com/project.git"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["--mirror", "https://example.com/project.git"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["--bare", "https://example.com/project"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&[
                "--bare",
                "https://example.com/project.git",
                "custom.git"
            ])),
            vec!["custom.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&[
                "--mirror",
                "https://example.com/project.git",
                "explicit-work"
            ])),
            vec!["explicit-work"]
        );
        assert_eq!(
            git_clone_targets(&args(&["host.example:project.git"])),
            vec!["project"]
        );
        assert_eq!(
            git_clone_targets(&args(&["--bare", "host.example:project.git"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["--mirror", "host.example:project.git"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["--bare", "host.example:project"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["host.example:project.git", "custom.git"])),
            vec!["custom.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&[
                "--mirror",
                "host.example:project.git",
                "explicit-work"
            ])),
            vec!["explicit-work"]
        );
        assert_eq!(
            git_clone_targets(&args(&["/tmp/local:path.git", "custom"])),
            vec!["custom"]
        );
        assert!(!looks_remote_target("/tmp/local:path.git"));
        assert!(!looks_remote_target("./host.example:path.git"));
        assert!(looks_remote_source("host.example:project.git"));
        assert!(!looks_remote_target("host.example:project.git"));
    }

    #[test]
    fn git_clone_negated_bare_and_mirror_flags_use_last_value() {
        for (items, expected) in [
            (
                &["--bare", "--no-bare", "https://example.com/project.git"][..],
                "project",
            ),
            (
                &["--no-bare", "--bare", "https://example.com/project.git"][..],
                "project.git",
            ),
            (
                &["--mirror", "--no-mirror", "https://example.com/project.git"][..],
                "project",
            ),
            (
                &["--no-mirror", "--mirror", "https://example.com/project.git"][..],
                "project.git",
            ),
            (
                &["--mirror", "--no-bare", "https://example.com/project.git"][..],
                "project.git",
            ),
            (
                &["--bare", "--no-mirror", "https://example.com/project.git"][..],
                "project.git",
            ),
            (
                &["--bare", "--no-bare", "host.example:project.git"][..],
                "project",
            ),
            (
                &["--mirror", "--no-mirror", "host.example:project.git"][..],
                "project",
            ),
            (
                &[
                    "--mirror",
                    "--no-mirror",
                    "https://host.example/project/.git",
                ][..],
                "project",
            ),
            (
                &[
                    "--bare",
                    "--no-bare",
                    "https://host.example/project.git.git",
                ][..],
                "project.git",
            ),
        ] {
            assert_eq!(git_clone_targets(&args(items)), vec![expected], "{items:?}");
        }

        for (items, expected) in [
            (
                &[
                    "--bare",
                    "--no-bare",
                    "https://example.com/project.git",
                    "custom",
                ][..],
                "custom",
            ),
            (
                &[
                    "--mirror",
                    "--no-mirror",
                    "https://example.com/project.git",
                    "custom.git",
                ][..],
                "custom.git",
            ),
            (
                &[
                    "--no-bare",
                    "--bare",
                    "host.example:project.git",
                    "explicit-work",
                ][..],
                "explicit-work",
            ),
        ] {
            assert_eq!(git_clone_targets(&args(items)), vec![expected], "{items:?}");
        }
    }

    #[test]
    fn git_clone_naked_alias_uses_bare_suffix_and_negation_last_wins() {
        for (items, expected) in [
            (
                &["--naked", "https://example.com/project.git"][..],
                "project.git",
            ),
            (
                &["--naked", "--no-naked", "https://example.com/project.git"][..],
                "project",
            ),
            (
                &["--no-naked", "--naked", "https://example.com/project.git"][..],
                "project.git",
            ),
            (
                &["--bare", "--no-naked", "https://example.com/project.git"][..],
                "project",
            ),
            (
                &["--naked", "--no-bare", "https://example.com/project.git"][..],
                "project",
            ),
            (
                &["--no-naked", "https://example.com/project"][..],
                "project",
            ),
            (
                &["--naked", "https://example.com/project"][..],
                "project.git",
            ),
        ] {
            assert_eq!(git_clone_targets(&args(items)), vec![expected], "{items:?}");
        }

        assert_eq!(
            git_clone_targets(&args(&[
                "--naked",
                "https://example.com/project.git",
                "custom.git"
            ])),
            vec!["custom.git"]
        );
    }

    #[test]
    fn git_scp_path_at_sign_is_not_username_and_keeps_implicit_destination() {
        assert_eq!(
            crate::network::split_scp_remote("blocked.example:group/project@v2.git"),
            Some(("blocked.example", "group/project@v2.git"))
        );
        assert_eq!(
            crate::network::split_scp_remote("git@blocked.example:group/project@v2.git"),
            Some(("blocked.example", "group/project@v2.git"))
        );
        assert_eq!(
            git_clone_targets(&args(&["blocked.example:group/project@v2.git"])),
            vec!["project@v2"]
        );
        assert_eq!(
            git_clone_targets(&args(&["git@blocked.example:group/project@v2.git"])),
            vec!["project@v2"]
        );
    }

    #[test]
    fn git_clone_implicit_destination_handles_dot_git_sources() {
        assert_eq!(
            git_clone_targets(&args(&["https://host.example/project/.git"])),
            vec!["project"]
        );
        assert_eq!(
            git_clone_targets(&args(&["https://host.example/org/project/.git?ref=main"])),
            vec!["project"]
        );
        assert_eq!(
            git_clone_targets(&args(&["https://host.example/project/.git/"])),
            vec!["project"]
        );
        assert_eq!(
            git_clone_targets(&args(&["https://host.example/project.git.git"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["host.example:project/.git"])),
            vec!["project"]
        );
        assert_eq!(
            git_clone_targets(&args(&["host.example:group/project.git.git"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["git@host.example:project/.git"])),
            vec!["project"]
        );
        assert_eq!(
            git_clone_targets(&args(&["--bare", "https://host.example/project/.git"])),
            vec!["project.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["--mirror", "host.example:project.git.git"])),
            vec!["project.git.git"]
        );
        assert_eq!(
            git_clone_targets(&args(&["https://host.example/project/.git", "custom"])),
            vec!["custom"]
        );
        assert_eq!(
            git_clone_targets(&args(&[
                "--bare",
                "host.example:project/.git",
                "custom.git"
            ])),
            vec!["custom.git"]
        );
    }

    #[test]
    fn git_colon_local_paths_are_not_remote_targets() {
        assert_eq!(
            git_local_targets("status", &args(&["notes:2026"]), false),
            vec!["notes:2026"]
        );
        assert_eq!(
            git_clone_targets(&args(&["https://example.com/repo.git", "cache:v1"])),
            vec!["cache:v1"]
        );
        assert!(!looks_remote_target("notes:2026"));
        assert!(!looks_remote_target("cache:v1"));

        let rm = "git rm notes:2026";
        let syntax = abalone_syntax::parse_script(rm, abalone_syntax::ShellDialect::Sh).unwrap();
        let lowered = crate::lower_to_intent(&syntax, abalone_syntax::ShellDialect::Sh);
        let command = &lowered.intents[0];
        assert!(
            matches!(
                command.primary_intent(),
                Some(crate::IntentKind::DeleteFiles { targets, .. })
                    if targets.contains(&"notes:2026".to_string())
            ),
            "{rm}: {:?}",
            command.primary_intent_name()
        );

        let clone = "git clone https://example.com/repo.git cache:v1";
        let syntax = abalone_syntax::parse_script(clone, abalone_syntax::ShellDialect::Sh).unwrap();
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
        assert!(
            write_targets.contains(&"cache:v1".to_string()),
            "{clone}: {write_targets:?}"
        );
        assert_eq!(command.network_domains(), vec!["example.com".to_string()]);
        assert!(command.affected_ports().contains(&443));
        assert!(!command.affected_ports().contains(&22));
    }

    #[test]
    fn git_clone_storage_format_payloads_add_filesystem_targets() {
        for (items, expected) in [
            (
                &[
                    "--object-storage-format",
                    "files:///tmp/objects",
                    "https://files.example/project.git",
                ][..],
                &["project", "/tmp/objects"][..],
            ),
            (
                &[
                    "--object-storage-format=files:///tmp/objects",
                    "https://files.example/project.git",
                ][..],
                &["project", "/tmp/objects"][..],
            ),
            (
                &[
                    "--object-storage-format",
                    "files://tmp/objects",
                    "https://files.example/project.git",
                ][..],
                &["project", "tmp/objects"][..],
            ),
            (
                &[
                    "--object-storage-format=files://",
                    "https://files.example/project.git",
                ][..],
                &["project"][..],
            ),
            (
                &[
                    "--object-storage-format=files",
                    "https://files.example/project.git",
                ][..],
                &["project"][..],
            ),
            (
                &[
                    "--ref-storage-format",
                    "files:///tmp/refs",
                    "https://files.example/project.git",
                ][..],
                &["project", "/tmp/refs"][..],
            ),
            (
                &[
                    "--ref-format=files://tmp/refs",
                    "https://files.example/project.git",
                ][..],
                &["project", "tmp/refs"][..],
            ),
            (
                &[
                    "--ref-storage-format=reftable:///tmp/reftable",
                    "https://files.example/project.git",
                ][..],
                &["project", "/tmp/reftable"][..],
            ),
            (
                &[
                    "--ref-storage-format=reftable",
                    "https://files.example/project.git",
                ][..],
                &["project"][..],
            ),
        ] {
            assert_eq!(git_clone_targets(&args(items)), args(expected), "{items:?}");
        }

        assert_eq!(
            git_clone_targets(&args(&[
                "--bare",
                "--object-storage-format",
                "files:///tmp/objects",
                "https://files.example/project.git",
            ])),
            vec!["project.git", "/tmp/objects"]
        );
        assert_eq!(
            git_clone_targets(&args(&[
                "--separate-git-dir=/restricted/metadata",
                "--object-storage-format=files:///tmp/objects",
                "https://files.example/project.git",
                "worktree",
            ])),
            vec!["worktree", "/restricted/metadata", "/tmp/objects"]
        );
        assert_eq!(
            git_clone_targets(&args(&[
                "--object-storage-format=files:///tmp/objects",
                "https://files.example/project.git",
                "custom",
            ])),
            vec!["custom", "/tmp/objects"]
        );
    }

    #[test]
    fn git_clone_object_storage_payload_is_write_target_without_network_confusion() {
        let script = concat!(
            "git clone --object-storage-format files:///tmp/objects ",
            "https://files.example/project.git"
        );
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
            vec!["project".to_string(), "/tmp/objects".to_string()]
        );
        let paths = command.affected_paths();
        assert!(paths.contains(&"project".to_string()), "{paths:?}");
        assert!(paths.contains(&"/tmp/objects".to_string()), "{paths:?}");
        assert_eq!(command.network_domains(), vec!["files.example".to_string()]);
        assert_eq!(
            command.network_targets(),
            vec!["https://files.example/project.git".to_string()]
        );
    }

    #[test]
    fn git_target_helpers_deduplicate_many_inputs_in_order() {
        const DISTINCT: usize = 2_000;

        let mut output_args = Vec::new();
        let mut expected_outputs = Vec::new();
        for index in 0..DISTINCT {
            let target = format!("out{index}.txt");
            if index % 2 == 0 {
                output_args.push(format!("--output={target}"));
            } else {
                output_args.push("-o".to_string());
                output_args.push(target.clone());
            }
            expected_outputs.push(target);
        }
        for index in (0..DISTINCT).step_by(37) {
            output_args.push(format!("--output=out{index}.txt"));
        }
        assert_eq!(git_output_targets("diff", &output_args), expected_outputs);

        let mut local_args = Vec::new();
        let mut expected_local = Vec::new();
        for index in 0..DISTINCT {
            let target = format!("local{index}.txt");
            local_args.push(target.clone());
            expected_local.push(target);
        }
        for index in (0..DISTINCT).step_by(41) {
            local_args.push(format!("local{index}.txt"));
        }
        local_args.push("git@remote.example:repo.git".to_string());
        assert_eq!(
            git_local_targets("status", &local_args, false),
            expected_local
        );

        let mut clone_args = Vec::new();
        let mut expected_clone = vec!["project".to_string()];
        for index in 0..DISTINCT {
            let metadata = format!("/tmp/meta{index}");
            clone_args.push(format!("--separate-git-dir={metadata}"));
            expected_clone.push(metadata);
            if index % 2 == 0 {
                let payload = format!("files:///tmp/objects{index}");
                clone_args.push(format!("--object-storage-format={payload}"));
                expected_clone.push(format!("/tmp/objects{index}"));
            }
        }
        for index in (0..DISTINCT).step_by(53) {
            clone_args.push(format!("--separate-git-dir=/tmp/meta{index}"));
        }
        clone_args.push("host.example:project.git".to_string());
        assert_eq!(git_clone_targets(&clone_args), expected_clone);

        // Explicit destinations and payload paths deduplicate together while
        // preserving the destination-first order.
        assert_eq!(
            git_clone_targets(&args(&[
                "--separate-git-dir=worktree",
                "host.example:project.git",
                "worktree",
            ])),
            vec!["worktree"]
        );
    }
}
