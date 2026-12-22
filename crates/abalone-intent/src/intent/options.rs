use super::*;

pub(super) fn rewrite_output_targets(
    name: &str,
    raw_args: &[String],
    positional: &[String],
) -> Vec<String> {
    let mut targets = Vec::new();
    match name {
        "sort" | "shuf" => {
            let mut i = 0;
            while i < raw_args.len() {
                let arg = &raw_args[i];
                if arg == "--" {
                    break;
                }
                if arg == "-o" || arg == "--output" {
                    if let Some(value) = raw_args.get(i + 1) {
                        if value != "-" {
                            push_unique(&mut targets, value.clone());
                        }
                    }
                    i += 2;
                    continue;
                }
                if let Some(value) = arg.strip_prefix("--output=") {
                    if value != "-" {
                        push_unique(&mut targets, value.to_string());
                    }
                } else if arg.starts_with("-o") && arg.len() > 2 && !arg.starts_with("--") {
                    let value = &arg[2..];
                    if value != "-" {
                        push_unique(&mut targets, value.to_string());
                    }
                } else if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
                    let mut chars = arg[1..].chars();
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
                                if value != "-" {
                                    push_unique(&mut targets, value);
                                }
                            }
                            break;
                        }
                        let takes_arg = match name {
                            "sort" => matches!(ch, 'k' | 't' | 'S' | 'T' | 'y'),
                            "shuf" => matches!(ch, 'i' | 'n'),
                            _ => false,
                        };
                        if takes_arg {
                            let rest: String = chars.collect();
                            if rest.is_empty() {
                                consumes_next = true;
                            }
                            break;
                        }
                    }
                    if consumes_next {
                        i += 1;
                    }
                }
                i += 1;
            }
        }
        "uniq" if positional.len() >= 2 => {
            if let Some(output) = positional.last() {
                if output != "-" {
                    push_unique(&mut targets, output.clone());
                }
            }
        }
        _ => {}
    }
    targets
}

pub(super) fn derive_download_target(candidate: &str, targets: &mut Vec<String>) {
    let no_query = candidate.split(['?', '#']).next().unwrap_or(candidate);
    let rest = crate::network::split_url_scheme(no_query)
        .map(|(_, rest)| rest)
        .unwrap_or(no_query);
    // The authority ends at the first `/`; `@` after it is part of the path.
    let path = rest.split_once('/').map(|(_, path)| path).unwrap_or("");
    let file = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if !file.is_empty() && !path.is_empty() {
        push_unique(targets, file.to_string());
    } else {
        push_unique(targets, ".".to_string());
    }
}

fn push_output_file(value: &str, targets: &mut Vec<String>) {
    if !value.is_empty() && value != "-" {
        push_unique(targets, value.to_string());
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
];
const CURL_AUX_SHORT: &[char] = &['D', 'c'];

fn extract_curl_write_out_outputs(value: &str, auxiliary: &mut Vec<String>) {
    let mut rest = value;
    while let Some(pos) = rest.find('%') {
        let after_percent = &rest[pos + 1..];
        if let Some(after_escape) = after_percent.strip_prefix('%') {
            rest = after_escape;
            continue;
        }
        if let Some(after_open) = after_percent.strip_prefix("output{") {
            if let Some(close) = after_open.find('}') {
                push_output_file(&after_open[..close], auxiliary);
                rest = &after_open[close + 1..];
                continue;
            }
        }
        rest = after_percent;
    }
}

#[derive(Default)]
struct CurlSegment {
    urls: Vec<String>,
    outputs: Vec<Option<String>>,
    remote_all: bool,
}

fn scan_curl_segments(raw_args: &[String]) -> (Vec<CurlSegment>, Vec<String>) {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for("curl");
    let mut segments = Vec::new();
    let mut current = CurlSegment::default();
    let mut auxiliary = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            for value in &raw_args[i + 1..] {
                if !value.is_empty() {
                    current.urls.push(value.clone());
                }
            }
            break;
        }
        if arg == "--next" || arg == "-:" {
            segments.push(std::mem::take(&mut current));
            i += 1;
            continue;
        }
        if arg == "--url" {
            if let Some(value) = raw_args.get(i + 1) {
                if !value.is_empty() {
                    current.urls.push(value.clone());
                }
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--url=") {
            if !value.is_empty() {
                current.urls.push(value.to_string());
            }
            i += 1;
            continue;
        }
        if arg == "--output" {
            current
                .outputs
                .push(Some(raw_args.get(i + 1).cloned().unwrap_or_default()));
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--output=") {
            current.outputs.push(Some(value.to_string()));
            i += 1;
            continue;
        }
        if arg == "--remote-name" {
            current.outputs.push(None);
            i += 1;
            continue;
        }
        if arg == "--remote-name-all" {
            current.remote_all = true;
            i += 1;
            continue;
        }
        if arg == "--write-out" || arg == "-w" {
            if let Some(value) = raw_args.get(i + 1) {
                extract_curl_write_out_outputs(value, &mut auxiliary);
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--write-out=") {
            extract_curl_write_out_outputs(value, &mut auxiliary);
            i += 1;
            continue;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if CURL_AUX_LONG.contains(&flag) {
                push_output_file(value, &mut auxiliary);
                i += 1;
                continue;
            }
        }
        if CURL_AUX_LONG.contains(&arg.as_str()) {
            if let Some(value) = raw_args.get(i + 1) {
                push_output_file(value, &mut auxiliary);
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
                if ch == 'o' {
                    current
                        .outputs
                        .push(Some(raw_args.get(i + 1).cloned().unwrap_or_default()));
                    i += 2;
                } else if ch == 'O' {
                    current.outputs.push(None);
                    i += 1;
                } else if CURL_AUX_SHORT.contains(&ch) {
                    if let Some(value) = raw_args.get(i + 1) {
                        push_output_file(value, &mut auxiliary);
                    }
                    i += 2;
                } else {
                    i += if short_option_takes_arg("curl", ch) {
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
                    current.outputs.push(Some(value.unwrap_or_default()));
                    break;
                }
                if ch == 'O' {
                    current.outputs.push(None);
                    continue;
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
                        extract_curl_write_out_outputs(&value, &mut auxiliary);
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
                        push_output_file(&value, &mut auxiliary);
                    }
                    break;
                }
                if short_option_takes_arg("curl", ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if !arg.is_empty() {
            current.urls.push(arg.clone());
        }
        i += 1;
    }
    if !current.urls.is_empty() || !current.outputs.is_empty() || current.remote_all {
        segments.push(current);
    }
    (segments, auxiliary)
}

fn scan_auxiliary_outputs(
    name: &str,
    raw_args: &[String],
    long_flags: &[&str],
    short_flags: &[char],
) -> Vec<String> {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for(name);
    let mut targets = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if long_flags.contains(&flag) {
                push_output_file(value, &mut targets);
                i += 1;
                continue;
            }
        }
        if long_flags.contains(&arg.as_str()) {
            if let Some(value) = raw_args.get(i + 1) {
                push_output_file(value, &mut targets);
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
                if short_flags.contains(&ch) {
                    if let Some(value) = raw_args.get(i + 1) {
                        push_output_file(value, &mut targets);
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
                        push_output_file(&value, &mut targets);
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
    targets
}

fn scan_wget_outputs(raw_args: &[String]) -> (Vec<String>, bool) {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for("wget");
    let mut targets = Vec::new();
    let mut explicit = false;
    let mut spider = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-O" || arg == "--output-document" {
            if let Some(value) = raw_args.get(i + 1) {
                push_output_file(value, &mut targets);
                explicit = true;
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--output-document=") {
            push_output_file(value, &mut targets);
            explicit = true;
            i += 1;
            continue;
        }
        if arg == "--spider" {
            spider = true;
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
                if ch == 'O' {
                    if let Some(value) = raw_args.get(i + 1) {
                        push_output_file(value, &mut targets);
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
                        push_output_file(&value, &mut targets);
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
    let mut explicit = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-o" || arg == "--out" {
            if let Some(value) = raw_args.get(i + 1) {
                push_output_file(value, &mut targets);
                explicit = true;
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--out=") {
            push_output_file(value, &mut targets);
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
                        push_output_file(value, &mut targets);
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
                        push_output_file(&value, &mut targets);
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
        if input_option
            && (arg == "-i" || arg == "--input-file" || arg.starts_with("--input-file="))
        {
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

pub(super) fn download_output_targets(name: &str, raw_args: &[String]) -> Vec<String> {
    let mut targets = Vec::new();
    match name {
        "curl" => {
            let (segments, auxiliary) = scan_curl_segments(raw_args);
            for target in auxiliary {
                push_unique(&mut targets, target);
            }
            for segment in segments {
                for path in segment.outputs.iter().flatten() {
                    push_output_file(path, &mut targets);
                }
                for (index, url) in segment.urls.iter().enumerate() {
                    match segment.outputs.get(index) {
                        Some(Some(_)) => {}
                        Some(None) => derive_download_target(url, &mut targets),
                        None if segment.remote_all => derive_download_target(url, &mut targets),
                        None => {}
                    }
                }
                if segment.urls.is_empty() && segment.outputs.iter().any(Option::is_none) {
                    push_unique(&mut targets, ".".to_string());
                }
            }
        }
        "wget" | "wget2" => {
            let (explicit_targets, explicit) = scan_wget_outputs(raw_args);
            for target in explicit_targets {
                push_unique(&mut targets, target);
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
                ],
                &['o', 'a'],
            );
            for target in auxiliary {
                push_unique(&mut targets, target);
            }
            if !explicit {
                let urls = crate::network::download_url_candidates(name, raw_args);
                for url in &urls {
                    derive_download_target(url, &mut targets);
                }
                if urls.is_empty() && has_unresolved_download_source(name, raw_args) {
                    push_unique(&mut targets, ".".to_string());
                }
            }
        }
        "aria2c" => {
            let (explicit_targets, explicit) = scan_aria2c_outputs(raw_args);
            for target in explicit_targets {
                push_unique(&mut targets, target);
            }
            let auxiliary = scan_auxiliary_outputs(
                name,
                raw_args,
                &["--log", "--save-session", "--save-cookies"],
                &[],
            );
            for target in auxiliary {
                push_unique(&mut targets, target);
            }
            if !explicit {
                let urls = crate::network::download_url_candidates(name, raw_args);
                for url in &urls {
                    derive_download_target(url, &mut targets);
                }
                if urls.is_empty() && has_unresolved_download_source(name, raw_args) {
                    push_unique(&mut targets, ".".to_string());
                }
            }
        }
        _ => {}
    }
    targets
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
        assert!(!paths.contains(&".".to_string()));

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
        let mut targets = Vec::new();
        derive_download_target("example.com/releases/file@v2", &mut targets);
        assert_eq!(targets, vec!["file@v2".to_string()]);
    }
}
