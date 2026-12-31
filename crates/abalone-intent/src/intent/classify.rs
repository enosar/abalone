use std::collections::HashSet;

use super::*;

pub(super) fn network_intent_payload(
    operation: NetworkOperation,
    analysis: &NetworkAnalysis,
) -> IntentKind {
    match operation {
        NetworkOperation::Send => IntentKind::NetworkSend {
            targets: analysis.targets.clone(),
            domains: analysis.domains.clone(),
            ip_addresses: analysis.ip_addresses.clone(),
            ports: analysis.ports.clone(),
        },
        NetworkOperation::Receive => IntentKind::NetworkReceive {
            targets: analysis.targets.clone(),
            domains: analysis.domains.clone(),
            ip_addresses: analysis.ip_addresses.clone(),
            ports: analysis.ports.clone(),
        },
        NetworkOperation::Resolve => IntentKind::DnsResolve {
            domains: analysis.domains.clone(),
            ip_addresses: analysis.ip_addresses.clone(),
            ports: analysis.ports.clone(),
            raw_operands: analysis.raw_operands.clone(),
        },
        NetworkOperation::Listen => IntentKind::NetworkListen {
            ports: analysis.bind_ports.clone(),
        },
    }
}

pub(super) fn network_intents_for_catalog(
    catalog_intents: &[CatalogIntent],
    analysis: &NetworkAnalysis,
) -> Vec<IntentKind> {
    let mut intents = Vec::new();
    for catalog_intent in catalog_intents {
        if let Some(operation) = catalog_intent.network_operation() {
            if analysis.operations.contains(&operation) {
                let intent = network_intent_payload(operation, analysis);
                push_unique(&mut intents, intent);
            }
        }
    }
    if analysis.listen
        && !intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::NetworkListen { .. }))
    {
        push_unique(
            &mut intents,
            network_intent_payload(NetworkOperation::Listen, analysis),
        );
    }
    intents
}

pub(super) struct ClassifyOptions<'a> {
    pub(super) install: Option<&'a InstallParse>,
    pub(super) provenanced_network_args: Option<&'a [String]>,
    pub(super) unresolved_network_targets: &'a mut Vec<String>,
    pub(super) dialect: ShellDialect,
}

pub(super) struct ClassifiedIntents {
    /// Final intents including redirect-derived intents.
    pub(super) intents: Vec<IntentKind>,
    /// Command-origin intents captured before redirects are merged, used for
    /// canonical dataflow provenance.
    pub(super) command_intents: Vec<IntentKind>,
}

fn finish_classification(
    command_intents: Vec<IntentKind>,
    redirects: &[RedirectIntent],
) -> ClassifiedIntents {
    let final_intents = apply_redirect_intents(command_intents.clone(), redirects);
    ClassifiedIntents {
        intents: final_intents,
        command_intents,
    }
}

fn find_prefix_scan(raw_args: &[String]) -> (Vec<String>, usize) {
    let mut roots = Vec::new();
    let mut index = 0usize;
    let mut bsd_option_phase = false;
    let mut operands_started = false;
    let mut option_terminated = false;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        if arg == "--" {
            option_terminated = true;
            bsd_option_phase = false;
            index += 1;
            continue;
        }
        if (operands_started || option_terminated) && arg.starts_with('-') {
            break;
        }
        if arg == "-D" {
            index = index.saturating_add(2).min(raw_args.len());
            continue;
        }
        if let Some(level) = arg.strip_prefix("-O") {
            if !level.is_empty() && level.chars().all(|ch| ch.is_ascii_digit()) {
                index += 1;
                continue;
            }
        }
        if arg == "!" || arg == "(" {
            break;
        }
        let bsd_attached_f = bsd_option_phase && arg.starts_with("-f") && arg.len() > 2;
        if matches!(
            arg,
            "-fprint"
                | "-fprint0"
                | "-fprintf"
                | "-fls"
                | "-fstype"
                | "-files0-from"
                | "-false"
                | "-follow"
                | "-flags"
        ) && !bsd_attached_f
        {
            break;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let rest = &arg[1..];
            let mut cursor = 0usize;
            let mut valid = true;
            let mut consume_next = false;
            while cursor < rest.len() {
                let ch = rest.as_bytes()[cursor] as char;
                if matches!(ch, 'H' | 'L' | 'P' | 'E' | 'X' | 'd' | 's' | 'x') {
                    if matches!(ch, 'E' | 'X' | 's' | 'x') {
                        bsd_option_phase = true;
                    }
                    cursor += 1;
                    continue;
                }
                if ch == 'f' {
                    bsd_option_phase = true;
                    let attached = &rest[cursor + 1..];
                    if !attached.is_empty() {
                        roots.push(attached.to_string());
                    } else if let Some(path) = raw_args.get(index + 1) {
                        roots.push(path.clone());
                        consume_next = true;
                    }
                    cursor = rest.len();
                    continue;
                }
                valid = false;
                break;
            }
            if valid {
                index += 1 + usize::from(consume_next);
                continue;
            }
            break;
        }
        roots.push(arg.to_string());
        operands_started = true;
        bsd_option_phase = false;
        index += 1;
    }
    (roots, index)
}

pub(super) fn find_search_roots(raw_args: &[String]) -> Vec<String> {
    find_prefix_scan(raw_args).0
}

fn find_expression_read_files(raw_args: &[String], mut index: usize) -> Vec<String> {
    let mut files = Vec::new();
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        match arg {
            "-exec" | "-execdir" => {
                index += 1;
                let mut previous: Option<&str> = None;
                while index < raw_args.len() {
                    let token = raw_args[index].as_str();
                    index += 1;
                    if token == ";" || (token == "+" && previous == Some("{}")) {
                        break;
                    }
                    previous = Some(token);
                }
            }
            "-ok" | "-okdir" => {
                index += 1;
                while index < raw_args.len() {
                    let token = raw_args[index].as_str();
                    index += 1;
                    if token == ";" {
                        break;
                    }
                }
            }
            "-fprintf" => {
                index = index.saturating_add(3);
            }
            "-fprint" | "-fprint0" | "-fls" => {
                index = index.saturating_add(2);
            }
            "-newer" | "-anewer" | "-cnewer" | "-samefile" | "-Bnewer" | "-mnewer" => {
                if let Some(next) = raw_args.get(index + 1) {
                    files.push(next.clone());
                }
                index = index.saturating_add(2);
            }
            "-files0-from" => {
                if let Some(next) = raw_args.get(index + 1) {
                    if next != "-" {
                        files.push(next.clone());
                    }
                }
                index = index.saturating_add(2);
            }
            _ if arg.starts_with("-newer") && arg.len() == 8 => {
                if !arg.ends_with('t') {
                    if let Some(next) = raw_args.get(index + 1) {
                        files.push(next.clone());
                    }
                }
                index = index.saturating_add(2);
            }
            "-name" | "-iname" | "-path" | "-ipath" | "-regex" | "-iregex" | "-wholename"
            | "-iwholename" | "-lname" | "-ilname" | "-type" | "-xtype" | "-user" | "-group"
            | "-perm" | "-size" | "-links" | "-inum" | "-fstype" | "-flags" | "-regextype"
            | "-printf" | "-context" | "-xattrname" | "-maxdepth" | "-mindepth" | "-used"
            | "-Btime" | "-mtime" | "-atime" | "-ctime" | "-Bmin" | "-mmin" | "-amin" | "-cmin" => {
                index = index.saturating_add(2);
            }
            _ => {
                index += 1;
            }
        }
    }
    files
}

fn awk_operands(raw_args: &[String]) -> (Vec<String>, Vec<String>) {
    let mut programs = Vec::new();
    let mut files = Vec::new();
    let mut explicit_program = false;
    let mut i = 0usize;
    let mut end_options = false;
    let mut positionals = Vec::new();
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options && arg == "--" {
            end_options = true;
            i += 1;
            continue;
        }
        if !end_options && arg.starts_with('-') && arg != "-" {
            if arg == "-F"
                || arg == "--field-separator"
                || arg == "-v"
                || arg == "--assign"
                || arg == "-f"
                || arg == "--file"
            {
                if arg == "-f" || arg == "--file" {
                    explicit_program = true;
                    if let Some(value) = raw_args.get(i + 1) {
                        files.push(value.clone());
                    }
                }
                i += 2;
                continue;
            }
            if arg.starts_with("--file=") || arg == "--file" {
                explicit_program = true;
                if let Some(value) = arg.strip_prefix("--file=") {
                    if !value.is_empty() {
                        files.push(value.to_string());
                    }
                }
                i += 1;
                continue;
            }
            if arg.starts_with("-f") && arg.len() > 2 {
                explicit_program = true;
                files.push(arg[2..].to_string());
                i += 1;
                continue;
            }
            if arg.starts_with("-v") && arg.len() > 2 {
                i += 1;
                continue;
            }
            if arg.starts_with("-F") && arg.len() > 2 {
                i += 1;
                continue;
            }
            i += 1;
            continue;
        }
        positionals.push(arg.clone());
        i += 1;
    }
    for (index, operand) in positionals.into_iter().enumerate() {
        if !explicit_program && index == 0 {
            programs.push(operand);
        } else {
            files.push(operand);
        }
    }
    (programs, files)
}

fn awk_program_has_system_or_pipe(program: &str) -> bool {
    program.contains("system(")
        || program.contains("| getline")
        || program.contains("|getline")
        || program.contains("getline <")
        || program.contains("/dev/tcp/")
        || program.contains("/dev/udp/")
}

fn awk_program_has_getline(program: &str) -> bool {
    program.contains("getline")
}

/// Detect awk output pipes such as `print "x" | "sh"` and gawk `|& "cmd"`.
/// Logical `||` and ordinary comparisons are ignored; context-quoted output
/// pipes are conservatively treated as arbitrary command execution.
fn awk_program_has_command_pipe(program: &str) -> bool {
    let bytes = program.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'|' {
            i += 1;
            continue;
        }
        if bytes.get(i + 1) == Some(&b'|') {
            i += 2;
            continue;
        }
        let mut j = i + 1;
        if bytes.get(j) == Some(&b'&') {
            j += 1;
        }
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if matches!(bytes.get(j), Some(b'"' | b'\'')) {
            return true;
        }
        i += 1;
    }
    false
}

/// Extract literal `getline < "file"` targets from an awk program. Any
/// `getline` route is additionally reported with the unresolved target by the
/// caller because pipe/dynamic stdin reads cannot be resolved statically.
fn awk_program_getline_targets(program: &str) -> Vec<String> {
    let mut targets: Vec<String> = Vec::new();
    for segment in program.split("getline").skip(1) {
        let segment = segment.split([';', '\n', '}']).next().unwrap_or("");
        let Some(lt) = segment.find('<') else {
            continue;
        };
        let after = segment[lt + 1..].trim_start();
        let mut chars = after.chars();
        let Some(quote) = chars.next().filter(|ch| matches!(ch, '"' | '\'')) else {
            continue;
        };
        if let Some(end) = after[1..].find(quote) {
            if end > 0 {
                let target = after[1..1 + end].to_string();
                if !targets.contains(&target) {
                    targets.push(target);
                }
            }
        }
    }
    targets
}

fn awk_program_write_targets(program: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let bytes = program.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'>' && bytes.get(i + 1) != Some(&b'>') && (i == 0 || bytes[i - 1] != b'|') {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                let quote = bytes[j];
                j += 1;
                let start = j;
                while j < bytes.len() && bytes[j] != quote {
                    j += 1;
                }
                if j > start {
                    targets.push(program[start..j].to_string());
                }
                i = j;
                continue;
            }
        }
        if bytes[i] == b'>' && bytes.get(i + 1) == Some(&b'>') {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                let quote = bytes[j];
                j += 1;
                let start = j;
                while j < bytes.len() && bytes[j] != quote {
                    j += 1;
                }
                if j > start {
                    targets.push(program[start..j].to_string());
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    targets
}

fn tar_intents(raw_args: &[String]) -> Vec<IntentKind> {
    let mut arbitrary = false;
    let mut runner = String::from("tar");
    let mut mode_create = false;
    let mut mode_append = false;
    let mut mode_extract = false;
    let mut mode_list = false;
    let mut archive: Option<String> = None;
    let mut destination: Option<String> = None;
    let mut operands = Vec::new();
    let mut i = 0usize;
    let mut old_style = false;
    let mut end_options = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options && arg == "--" {
            end_options = true;
            i += 1;
            continue;
        }
        if !end_options && arg.starts_with("--") {
            let (name, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(n, v)| (n, Some(v)));
            match name {
                "--file" => {
                    if let Some(value) = inline {
                        archive = Some(value.to_string());
                    } else if let Some(value) = raw_args.get(i + 1) {
                        archive = Some(value.clone());
                    }
                    i += if inline.is_some() { 1 } else { 2 };
                    continue;
                }
                "--directory" => {
                    if let Some(value) = inline {
                        destination = Some(value.to_string());
                    } else if let Some(value) = raw_args.get(i + 1) {
                        destination = Some(value.clone());
                    }
                    i += if inline.is_some() { 1 } else { 2 };
                    continue;
                }
                "--to-command" | "--use-compress-program" => {
                    arbitrary = true;
                    runner = if name == "--to-command" {
                        "tar --to-command".to_string()
                    } else {
                        "tar --use-compress-program".to_string()
                    };
                    if let Some(value) = inline {
                        if name == "--to-command" {
                            // command text does not need retention; runner marks execution.
                            let _ = value;
                        }
                    }
                    i += if inline.is_some() { 1 } else { 2 };
                    continue;
                }
                "--checkpoint-action" => {
                    let executes = inline.is_some_and(|v| v.starts_with("exec=") || v == "exec")
                        || raw_args
                            .get(i + 1)
                            .is_some_and(|v| v.starts_with("exec=") || v == "exec");
                    if executes {
                        arbitrary = true;
                        runner = "tar --checkpoint-action=exec".to_string();
                    }
                    i += if inline.is_some() { 1 } else { 2 };
                    continue;
                }
                "--create" => {
                    mode_create = true;
                    i += 1;
                    continue;
                }
                "--extract" => {
                    mode_extract = true;
                    i += 1;
                    continue;
                }
                "--append" | "--update" => {
                    mode_append = true;
                    i += 1;
                    continue;
                }
                "--list" => {
                    mode_list = true;
                    i += 1;
                    continue;
                }
                "--gzip"
                | "--bzip2"
                | "--xz"
                | "--zstd"
                | "--verbose"
                | "--preserve-permissions" => {
                    i += 1;
                    continue;
                }
                _ => {
                    i += 1;
                    continue;
                }
            }
        }
        if !end_options && arg == "-" {
            operands.push(arg.clone());
            i += 1;
            continue;
        }
        if !end_options && arg.starts_with('-') && arg.len() > 1 {
            let letters: Vec<char> = arg[1..].chars().collect();
            let mut j = 0usize;
            while j < letters.len() {
                match letters[j] {
                    'c' => mode_create = true,
                    'x' => mode_extract = true,
                    't' => mode_list = true,
                    'z' | 'j' | 'J' | 'v' | 'p' | 'k' | 'm' | 'P' | 'h' | 'S' => {}
                    'r' | 'u' => mode_append = true,
                    'f' => {
                        if j + 1 < letters.len() {
                            archive = Some(letters[j + 1..].iter().collect());
                            break;
                        } else if let Some(value) = raw_args.get(i + 1) {
                            archive = Some(value.clone());
                            i += 1;
                        }
                    }
                    'C' => {
                        if j + 1 < letters.len() {
                            destination = Some(letters[j + 1..].iter().collect());
                            break;
                        } else if let Some(value) = raw_args.get(i + 1) {
                            destination = Some(value.clone());
                            i += 1;
                        }
                    }
                    'I' => {
                        arbitrary = true;
                        runner = "tar --use-compress-program".to_string();
                        if j + 1 < letters.len() {
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        if !old_style
            && i == 0
            && raw_args.len() > 1
            && arg.chars().all(|ch| ch.is_ascii_alphabetic())
        {
            old_style = true;
            let mut j = 0usize;
            let letters: Vec<char> = arg.chars().collect();
            while j < letters.len() {
                match letters[j] {
                    'c' => mode_create = true,
                    'x' => mode_extract = true,
                    't' => mode_list = true,
                    'r' | 'u' => mode_append = true,
                    'f' => {
                        if let Some(value) = raw_args.get(i + 1) {
                            archive = Some(value.clone());
                            i += 1;
                        }
                    }
                    'C' => {
                        if let Some(value) = raw_args.get(i + 1) {
                            destination = Some(value.clone());
                            i += 1;
                        }
                    }
                    'I' => {
                        arbitrary = true;
                        runner = "tar --use-compress-program".to_string();
                        if raw_args.get(i + 1).is_some() {
                            i += 1;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        operands.push(arg.clone());
        i += 1;
    }
    let mut intents = Vec::new();
    if arbitrary {
        intents.push(IntentKind::ArbitraryExec { runner });
    }
    if !mode_create && !mode_append {
        if let Some(ref archive) = archive {
            intents.push(IntentKind::ReadFiles {
                targets: vec![archive.clone()],
            });
        }
    }
    if mode_append {
        if let Some(archive) = archive.clone() {
            intents.push(IntentKind::WriteFiles {
                targets: vec![archive],
                append: true,
            });
        }
        if !operands.is_empty() {
            intents.push(IntentKind::ReadFiles {
                targets: operands.clone(),
            });
        }
    } else if mode_create {
        let reads: Vec<String> = operands.clone();
        if !reads.is_empty() {
            intents.push(IntentKind::ReadFiles { targets: reads });
        }
        if let Some(archive) = archive.clone() {
            intents.push(IntentKind::WriteFiles {
                targets: vec![archive],
                append: false,
            });
        }
    } else if mode_extract || (!mode_list && !mode_create && !mode_append) {
        let writes = destination.unwrap_or_else(|| ".".to_string());
        intents.push(IntentKind::WriteFiles {
            targets: vec![writes],
            append: false,
        });
    }
    if mode_list && archive.is_none() && !operands.is_empty() {
        intents.push(IntentKind::ReadFiles {
            targets: operands.clone(),
        });
    }
    if intents.is_empty() {
        intents.push(IntentKind::ReadFiles { targets: operands });
    }
    intents
}

fn unzip_intents(raw_args: &[String]) -> Vec<IntentKind> {
    let mut list = false;
    let mut stdout = false;
    let mut test = false;
    let mut destination: Option<String> = None;
    let mut operands = Vec::new();
    let mut i = 0usize;
    let mut end_options = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options && arg == "--" {
            end_options = true;
            i += 1;
            continue;
        }
        if !end_options && arg.starts_with('-') && arg != "-" {
            if arg == "-d" {
                if let Some(value) = raw_args.get(i + 1) {
                    destination = Some(value.clone());
                }
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("-d") {
                if !value.is_empty() {
                    destination = Some(value.to_string());
                    i += 1;
                    continue;
                }
            }
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    'l' => list = true,
                    'p' => stdout = true,
                    't' => test = true,
                    'd' => {
                        let rest: String = chars.collect();
                        if rest.is_empty() {
                            if let Some(value) = raw_args.get(i + 1) {
                                destination = Some(value.clone());
                            }
                            i += 1;
                        } else {
                            destination = Some(rest);
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        operands.push(arg.clone());
        i += 1;
    }
    let mut intents = Vec::new();
    if let Some(archive) = operands.first() {
        intents.push(IntentKind::ReadFiles {
            targets: vec![archive.clone()],
        });
    }
    if !list && !stdout && !test {
        intents.push(IntentKind::WriteFiles {
            targets: vec![destination.unwrap_or_else(|| ".".to_string())],
            append: false,
        });
    }
    intents
}

fn zip_intents(raw_args: &[String]) -> Vec<IntentKind> {
    let mut operands = Vec::new();
    let mut i = 0usize;
    let mut end_options = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options && arg == "--" {
            end_options = true;
            i += 1;
            continue;
        }
        if !end_options && arg.starts_with('-') && arg != "-" {
            if matches!(arg.as_str(), "-x" | "-i" | "--include" | "--exclude") {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        operands.push(arg.clone());
        i += 1;
    }
    let mut intents = Vec::new();
    if let Some(archive) = operands.first() {
        intents.push(IntentKind::WriteFiles {
            targets: vec![archive.clone()],
            append: false,
        });
        if operands.len() > 1 {
            intents.push(IntentKind::ReadFiles {
                targets: operands[1..].to_vec(),
            });
        }
    }
    intents
}

fn compression_intents(name: &str, raw_args: &[String]) -> Vec<IntentKind> {
    let mut decompress = matches!(name, "gunzip" | "bunzip2" | "unxz" | "uncompress");
    let mut test_or_list = false;
    let mut stdout = false;
    let mut operands = Vec::new();
    let mut explicit_output: Option<String> = None;
    let mut i = 0usize;
    let mut end_options = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options && arg == "--" {
            end_options = true;
            i += 1;
            continue;
        }
        if !end_options && (arg == "-o" || arg == "--output") {
            if let Some(value) = raw_args.get(i + 1) {
                explicit_output = Some(value.clone());
                i += 2;
                continue;
            }
        }
        if !end_options {
            if let Some(value) = arg.strip_prefix("--output=") {
                explicit_output = Some(value.to_string());
                i += 1;
                continue;
            }
            if let Some(value) = arg.strip_prefix("-o") {
                if !value.is_empty() {
                    explicit_output = Some(value.to_string());
                    i += 1;
                    continue;
                }
            }
        }
        if !end_options && arg.starts_with("--") {
            if arg == "--decompress" || arg == "--uncompress" {
                decompress = true;
            }
            if arg == "--test" || arg == "--list" {
                test_or_list = true;
            }
            if arg == "--stdout" || arg == "--to-stdout" {
                stdout = true;
            }
            if matches!(arg.as_str(), "--suffix" | "-S") {
                i += 1;
            }
            i += 1;
            continue;
        }
        if !end_options && arg.starts_with('-') && arg != "-" {
            for ch in arg[1..].chars() {
                match ch {
                    'd' => decompress = true,
                    't' | 'l' => test_or_list = true,
                    'c' => stdout = true,
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        operands.push(arg.clone());
        i += 1;
    }
    let mut intents = Vec::new();
    if !operands.is_empty() {
        intents.push(IntentKind::ReadFiles {
            targets: operands.clone(),
        });
    }
    if !test_or_list && !stdout {
        let mut writes = Vec::new();
        if let Some(output) = &explicit_output {
            writes.push(output.clone());
        }
        for operand in &operands {
            if explicit_output.is_some() {
                break;
            }
            let output = if decompress {
                let suffixes: &[&str] = match name {
                    "gunzip" | "gzip" => &[".gz", ".Z"],
                    "bunzip2" | "bzip2" => &[".bz2"],
                    "unxz" | "xz" => &[".xz", ".lzma"],
                    "zstd" => &[".zst"],
                    "uncompress" | "compress" => &[".Z"],
                    _ => &[],
                };
                suffixes
                    .iter()
                    .find_map(|suffix| operand.strip_suffix(suffix))
                    .map(str::to_string)
            } else {
                let suffix = match name {
                    "gzip" => ".gz",
                    "bzip2" => ".bz2",
                    "xz" => ".xz",
                    "zstd" => ".zst",
                    "compress" => ".Z",
                    _ => "",
                };
                Some(format!("{operand}{suffix}"))
            };
            if let Some(output) = output {
                if !writes.contains(&output) {
                    writes.push(output);
                }
            }
        }
        if !writes.is_empty() {
            intents.push(IntentKind::WriteFiles {
                targets: writes,
                append: false,
            });
        }
    }
    if intents.is_empty() {
        intents.push(IntentKind::ReadFiles { targets: operands });
    }
    intents
}

fn cpio_intents(raw_args: &[String]) -> Vec<IntentKind> {
    let mut list = false;
    let mut create = false;
    let mut extract = false;
    let mut archive: Option<String> = None;
    let mut i = 0usize;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "-t" || arg == "--list" {
            list = true;
            i += 1;
            continue;
        }
        if arg == "-o" || arg == "--create" {
            create = true;
            i += 1;
            continue;
        }
        if arg == "-i" || arg == "--extract" {
            extract = true;
            i += 1;
            continue;
        }
        if arg == "-F" || arg == "--file" {
            if let Some(value) = raw_args.get(i + 1) {
                archive = Some(value.clone());
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--file=") {
            archive = Some(value.to_string());
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    't' => list = true,
                    'o' => create = true,
                    'i' => extract = true,
                    _ => {}
                }
            }
            if arg.contains('F') && raw_args.get(i + 1).is_some() && !arg.ends_with("F") {
                archive = Some(raw_args[i + 1].clone());
                i += 1;
            }
        }
        i += 1;
    }
    let mut intents = Vec::new();
    if let Some(archive) = archive {
        if create {
            intents.push(IntentKind::WriteFiles {
                targets: vec![archive],
                append: false,
            });
        } else {
            intents.push(IntentKind::ReadFiles {
                targets: vec![archive],
            });
        }
    }
    if (extract || (!list && !create)) && !list {
        intents.push(IntentKind::WriteFiles {
            targets: vec![".".to_string()],
            append: false,
        });
    }
    if intents.is_empty() {
        intents.push(IntentKind::ReadFiles {
            targets: Vec::new(),
        });
    }
    intents
}

/// Separate `sed` file operands from inline script expressions and `-f`
/// script files. The first positional is a script only when no `-e`/`-f`
/// option supplied one; `-f` files are read inputs, not destinations.
fn sed_file_operands(raw_args: &[String]) -> (Vec<String>, Vec<String>) {
    let mut files = Vec::new();
    let mut script_files = Vec::new();
    let mut has_explicit_script = false;
    let mut positionals = Vec::new();
    let mut end_options = false;
    let mut i = 0usize;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options && arg == "--" {
            end_options = true;
            i += 1;
            continue;
        }
        if !end_options && arg.starts_with("--") {
            let (name, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(name, value)| (name, Some(value)));
            match name {
                "--expression" => {
                    has_explicit_script = true;
                    i += if inline.is_some() { 1 } else { 2 };
                }
                "--file" => {
                    has_explicit_script = true;
                    if let Some(value) = inline {
                        if !value.is_empty() {
                            script_files.push(value.to_string());
                        }
                        i += 1;
                    } else {
                        if let Some(value) = raw_args.get(i + 1) {
                            script_files.push(value.clone());
                        }
                        i += 2;
                    }
                }
                "--line-length" => {
                    i += if inline.is_some() { 1 } else { 2 };
                }
                _ => i += 1,
            }
            continue;
        }
        if !end_options && arg.starts_with('-') && arg != "-" {
            let short = &arg[1..];
            let mut consumed_next = false;
            for (offset, ch) in short.char_indices() {
                let rest = &short[offset + ch.len_utf8()..];
                match ch {
                    'e' => {
                        has_explicit_script = true;
                        if rest.is_empty() {
                            consumed_next = true;
                        }
                        break;
                    }
                    'f' => {
                        has_explicit_script = true;
                        if rest.is_empty() {
                            consumed_next = true;
                            if let Some(value) = raw_args.get(i + 1) {
                                script_files.push(value.clone());
                            }
                        } else {
                            script_files.push(rest.to_string());
                        }
                        break;
                    }
                    'l' => {
                        if rest.is_empty() {
                            consumed_next = true;
                        }
                        break;
                    }
                    'i' => break,
                    _ => {}
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        positionals.push(arg.clone());
        i += 1;
    }
    for (index, operand) in positionals.into_iter().enumerate() {
        if !has_explicit_script && index == 0 {
            continue;
        }
        files.push(operand);
    }
    (files, script_files)
}

pub(super) fn classify_intents(
    name: &str,
    flags: &[String],
    positional: &[String],
    raw_args: &[String],
    redirects: &[RedirectIntent],
    entry: Option<&CatalogEntry>,
    options: ClassifyOptions<'_>,
) -> ClassifiedIntents {
    let encoded_network_args = options.provenanced_network_args.unwrap_or(raw_args);
    let catalog_intents = entry.map(|e| e.intents).unwrap_or(&[]);
    let default_port = entry.and_then(|e| e.default_port);

    // `env` without a delegated command (or with `-S` split-string) is handled here;
    // delegated wrapper commands are resolved iteratively before classification.
    if name == "env" {
        let parsed = parse_env_raw(raw_args);
        if parsed.has_split {
            return finish_classification(
                vec![IntentKind::ArbitraryExec {
                    runner: "env -S".to_string(),
                }],
                redirects,
            );
        }
        if parsed.ambiguous {
            return finish_classification(
                vec![IntentKind::ArbitraryExec {
                    runner: "env".to_string(),
                }],
                redirects,
            );
        }
        if parsed.command.is_none() && !parsed.keys.is_empty() {
            return finish_classification(
                vec![IntentKind::SystemInspect, IntentKind::VariableAssignment],
                redirects,
            );
        }
    }

    // `trap` arguments are `[action] signal_spec ...` rather than simple
    // positional operands: a command action schedules shell execution, `-` or
    // an absent action resets, an empty action ignores, and `-p`/`-l`/`-P`/`-L`
    // inspect existing handlers. Only the resolved shell builtin has this
    // grammar; external `/path/trap` or wrapped `env trap` fallbacks have no
    // catalog entry and must follow the normal external-command/unknown path.
    if name == "trap" && entry.is_some_and(|entry| entry.family == CoreutilFamily::ShellBuiltin) {
        return classify_trap_intents(raw_args, redirects);
    }

    if name == "command"
        && raw_args.iter().any(|arg| {
            matches!(arg.as_str(), "-v" | "-V" | "--version")
                || (!arg.starts_with("--")
                    && arg.starts_with('-')
                    && arg[1..].chars().any(|ch| matches!(ch, 'v' | 'V')))
        })
    {
        return finish_classification(vec![IntentKind::SystemInspect], redirects);
    }
    if name == "exec" && raw_args.is_empty() {
        return finish_classification(vec![IntentKind::ControlFlowCheck], redirects);
    }

    // Command-specific dynamic intent overrides.
    if name == "find" {
        let mut intents = Vec::new();
        let has_predicate = |predicates: &[&str]| {
            raw_args
                .iter()
                .any(|arg| predicates.contains(&arg.as_str()))
        };
        if has_predicate(&["-exec", "-execdir", "-ok", "-okdir"]) {
            intents.push(IntentKind::ArbitraryExec {
                runner: "find -exec".to_string(),
            });
        }
        let (mut find_search_roots, find_expression_start) = find_prefix_scan(raw_args);
        let find_files0_from = raw_args
            .iter()
            .any(|arg| arg == "-files0-from" || arg.starts_with("-files0-from="));
        if find_search_roots.is_empty() && !find_files0_from {
            find_search_roots.push(".".to_string());
        }
        let find_read_targets: Vec<String> = {
            let mut seen: HashSet<String> = HashSet::new();
            let mut targets = Vec::new();
            for target in find_search_roots
                .iter()
                .cloned()
                .chain(find_expression_read_files(raw_args, find_expression_start))
            {
                if seen.insert(target.clone()) {
                    targets.push(target);
                }
            }
            targets
        };
        if has_predicate(&["-delete"]) {
            intents.push(IntentKind::DeleteFiles {
                targets: find_search_roots.clone(),
                recursive: true,
                force: false,
            });
        }
        let mut write_targets = Vec::new();
        let mut write_targets_seen: HashSet<&str> = HashSet::new();
        for (index, arg) in raw_args.iter().enumerate() {
            if matches!(arg.as_str(), "-fprint" | "-fprint0" | "-fprintf" | "-fls") {
                if let Some(target) = raw_args.get(index + 1) {
                    push_unique_str(&mut write_targets, &mut write_targets_seen, target);
                }
            }
        }
        if !write_targets.is_empty() {
            intents.push(IntentKind::WriteFiles {
                targets: write_targets,
                append: false,
            });
        }
        if intents.is_empty() {
            intents.push(IntentKind::ReadFiles {
                targets: find_read_targets.clone(),
            });
        } else {
            push_unique(
                &mut intents,
                IntentKind::ReadFiles {
                    targets: find_read_targets.clone(),
                },
            );
        }
        return finish_classification(intents, redirects);
    }

    if matches!(name, "awk" | "gawk" | "nawk" | "mawk") {
        let (program_texts, file_targets) = awk_operands(raw_args);
        let mut intents = vec![IntentKind::ArbitraryExec {
            runner: format!("{name} program"),
        }];
        let mut read_targets = file_targets;
        let mut write_targets = Vec::new();
        let mut system_seen = false;
        let mut getline_seen = false;
        let mut output_pipe_seen = false;
        for program in &program_texts {
            let command_pipe = awk_program_has_command_pipe(program);
            if awk_program_has_system_or_pipe(program) || command_pipe {
                intents.insert(
                    0,
                    IntentKind::ArbitraryExec {
                        runner: format!("{name} system/pipe"),
                    },
                );
            }
            if program.contains("system(") {
                system_seen = true;
            }
            if command_pipe {
                output_pipe_seen = true;
            }
            if awk_program_has_getline(program) {
                getline_seen = true;
                for target in awk_program_getline_targets(program) {
                    if !read_targets.contains(&target) {
                        read_targets.push(target);
                    }
                }
            }
            for target in awk_program_write_targets(program) {
                if !write_targets.contains(&target) {
                    write_targets.push(target);
                }
            }
        }
        if (getline_seen || output_pipe_seen)
            && !read_targets.contains(&UNRESOLVED_FILE_TARGET.to_string())
        {
            read_targets.push(UNRESOLVED_FILE_TARGET.to_string());
        }
        if (system_seen || output_pipe_seen)
            && !write_targets.contains(&UNRESOLVED_FILE_TARGET.to_string())
        {
            write_targets.push(UNRESOLVED_FILE_TARGET.to_string());
        }
        if !read_targets.is_empty() {
            intents.push(IntentKind::ReadFiles {
                targets: read_targets,
            });
        }
        if !write_targets.is_empty() {
            intents.push(IntentKind::WriteFiles {
                targets: write_targets,
                append: false,
            });
        }
        return finish_classification(intents, redirects);
    }

    if matches!(
        name,
        "mount"
            | "umount"
            | "mkfs"
            | "mkfs.ext4"
            | "mkfs.minix"
            | "mkfs.vfat"
            | "mkfs.xfs"
            | "fdisk"
            | "losetup"
            | "mkswap"
            | "swapon"
            | "swapoff"
            | "fsck"
            | "fsck_ffs"
            | "fsck.minix"
            | "fsck_msdosfs"
            | "tunefs"
            | "newfs"
            | "newfs_msdos"
            | "mkdosfs"
    ) {
        let bulk_mutating = matches!(name, "mount" | "umount")
            && flags.iter().any(|flag| {
                matches!(
                    flag.as_str(),
                    "-a" | "--all" | "-f" | "--fake" | "--force" | "--move" | "--bind" | "--rbind"
                ) || (name == "umount" && matches!(flag.as_str(), "-l" | "--lazy"))
            });
        let read_only = !bulk_mutating
            && flags.iter().any(|flag| {
                matches!(
                    flag.as_str(),
                    "-l" | "--list" | "-n" | "--no-act" | "-p" | "--print"
                )
            })
            && positional.is_empty();
        let mut intents = Vec::new();
        if read_only {
            intents.push(IntentKind::SystemInspect);
            if !positional.is_empty() {
                intents.push(IntentKind::ReadFiles {
                    targets: positional.to_vec(),
                });
            }
        } else if positional.is_empty()
            && matches!(name, "mount" | "umount")
            && !flags.iter().any(|flag| {
                matches!(
                    flag.as_str(),
                    "-a" | "--all"
                        | "-f"
                        | "--fake"
                        | "-l"
                        | "--lazy"
                        | "--force"
                        | "--move"
                        | "--bind"
                        | "--rbind"
                )
            })
        {
            intents.push(IntentKind::SystemInspect);
        } else {
            intents.push(IntentKind::PrivilegeEscalation);
            let targets: Vec<String> = if positional.is_empty() {
                vec![UNRESOLVED_FILE_TARGET.to_string()]
            } else {
                positional.to_vec()
            };
            if matches!(
                name,
                "mount"
                    | "mkfs"
                    | "mkfs.ext4"
                    | "mkfs.minix"
                    | "mkfs.vfat"
                    | "mkfs.xfs"
                    | "mkswap"
                    | "newfs"
                    | "newfs_msdos"
                    | "mkdosfs"
            ) {
                intents.push(IntentKind::WriteFiles {
                    targets,
                    append: false,
                });
            } else {
                intents.push(IntentKind::ModifyFiles {
                    targets,
                    recursive: false,
                });
            }
            if matches!(
                name,
                "fdisk"
                    | "losetup"
                    | "fsck"
                    | "fsck_ffs"
                    | "fsck.minix"
                    | "fsck_msdosfs"
                    | "tunefs"
            ) && !positional.is_empty()
            {
                intents.push(IntentKind::ReadFiles {
                    targets: positional.to_vec(),
                });
            }
        }
        return finish_classification(intents, redirects);
    }

    if name == "tar" {
        return finish_classification(tar_intents(raw_args), redirects);
    }
    if name == "unzip" {
        return finish_classification(unzip_intents(raw_args), redirects);
    }
    if name == "zip" {
        return finish_classification(zip_intents(raw_args), redirects);
    }
    if matches!(
        name,
        "gzip"
            | "gunzip"
            | "bzip2"
            | "bunzip2"
            | "xz"
            | "unxz"
            | "zstd"
            | "uncompress"
            | "compress"
    ) {
        return finish_classification(compression_intents(name, raw_args), redirects);
    }
    if name == "cpio" {
        return finish_classification(cpio_intents(raw_args), redirects);
    }

    if matches!(name, "rm" | "unlink" | "rmdir" | "shred") {
        return finish_classification(
            vec![IntentKind::DeleteFiles {
                targets: positional.to_vec(),
                recursive: recursive_flag(flags),
                force: force_flag(flags),
            }],
            redirects,
        );
    }

    if matches!(
        name,
        "chmod" | "chown" | "chgrp" | "chflags" | "chcon" | "setfacl" | "chattr"
    ) {
        return finish_classification(
            vec![IntentKind::ModifyFiles {
                targets: positional.to_vec(),
                recursive: recursive_flag(flags),
            }],
            redirects,
        );
    }

    if name == "dd" {
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        let mut dynamic_operand = false;
        for arg in raw_args {
            if let Some(path) = arg.strip_prefix("if=") {
                if !path.is_empty() {
                    reads.push(path.to_string());
                }
            } else if let Some(path) = arg.strip_prefix("of=") {
                if !path.is_empty() {
                    writes.push(path.to_string());
                }
            } else if arg.contains('$')
                || arg.contains('`')
                || arg.contains("<(")
                || arg.contains(">(")
                || arg.contains("{{")
                || arg.contains("}}")
            {
                dynamic_operand = true;
            }
        }
        let mut intents = Vec::new();
        if !reads.is_empty() {
            intents.push(IntentKind::ReadFiles { targets: reads });
        }
        if !writes.is_empty() {
            intents.push(IntentKind::WriteFiles {
                targets: writes,
                append: false,
            });
        }
        if dynamic_operand {
            intents.push(IntentKind::ExternalCommand);
        }
        return finish_classification(intents, redirects);
    }

    if name == "sed" {
        let (in_place, sandboxed) = sed_option_flags(raw_args);
        let print_only = !in_place && sed_print_only_script(raw_args);
        let (sed_files, sed_script_files) = sed_file_operands(raw_args);
        let mut read_targets = sed_script_files;
        for path in &sed_files {
            if !read_targets.contains(path) {
                read_targets.push(path.clone());
            }
        }
        let mut intents = Vec::new();
        if in_place {
            intents.push(IntentKind::WriteFiles {
                targets: sed_files.clone(),
                append: false,
            });
        }
        if !sandboxed && !print_only {
            intents.push(IntentKind::ArbitraryExec {
                runner: "sed".to_string(),
            });
            if !in_place {
                intents.push(IntentKind::WriteFiles {
                    targets: sed_files,
                    append: false,
                });
            }
        }
        if !read_targets.is_empty() {
            push_unique(
                &mut intents,
                IntentKind::ReadFiles {
                    targets: read_targets,
                },
            );
        }
        return finish_classification(intents, redirects);
    }

    if name == "journalctl" && raw_args.iter().any(|arg| arg.starts_with("--vacuum")) {
        return finish_classification(
            vec![IntentKind::DeleteFiles {
                targets: vec![UNRESOLVED_FILE_TARGET.to_string()],
                recursive: false,
                force: true,
            }],
            redirects,
        );
    }

    if name == "systemctl" {
        let subcommand = positional
            .iter()
            .find(|arg| !arg.starts_with('-'))
            .map(String::as_str)
            .unwrap_or("");
        let intents = if matches!(
            subcommand,
            "status"
                | "is-active"
                | "is-enabled"
                | "is-failed"
                | "is-system-running"
                | "show"
                | "cat"
                | "help"
                | "list-units"
                | "list-unit-files"
                | "list-sockets"
                | "list-timers"
                | "list-jobs"
                | "list-dependencies"
                | "list-machines"
                | "list-automounts"
                | "list-paths"
        ) || (subcommand.is_empty()
            && raw_args.iter().any(|arg| arg == "--version"))
        {
            vec![IntentKind::SystemInspect]
        } else if subcommand.is_empty() {
            vec![IntentKind::ExternalCommand]
        } else {
            vec![IntentKind::ProcessControl {
                targets: positional.to_vec(),
                signal: Some(subcommand.to_string()),
            }]
        };
        return finish_classification(intents, redirects);
    }

    if matches!(name, "python" | "python3") {
        if let Some((reads, writes)) = python_json_tool_targets(raw_args) {
            let mut intents = vec![IntentKind::TextOutput];
            if !reads.is_empty() {
                intents.push(IntentKind::ReadFiles { targets: reads });
            }
            if !writes.is_empty() {
                intents.push(IntentKind::WriteFiles {
                    targets: writes,
                    append: false,
                });
            }
            return finish_classification(intents, redirects);
        }
    }

    if matches!(name, "kill" | "pkill" | "killall") {
        return finish_classification(
            vec![IntentKind::ProcessControl {
                targets: positional.to_vec(),
                signal: flags.first().cloned(),
            }],
            redirects,
        );
    }

    if name == "git" {
        let (mut subcommand, sub_positional) = git_command_args(raw_args, positional);
        if subcommand.is_empty()
            && raw_args
                .iter()
                .any(|arg| matches!(arg.as_str(), "--version" | "-v" | "--help" | "-h"))
        {
            subcommand = "version".to_string();
        }
        let branch_mutating = sub_positional.iter().any(|arg| {
            matches!(
                arg.as_str(),
                "-d" | "-D"
                    | "--delete"
                    | "-m"
                    | "-M"
                    | "--move"
                    | "-c"
                    | "-C"
                    | "--copy"
                    | "-f"
                    | "--force"
                    | "-u"
                    | "--set-upstream-to"
                    | "--unset-upstream"
                    | "-t"
                    | "--track"
                    | "--edit-description"
            )
        });
        let branch_list_requested = sub_positional.iter().any(|arg| {
            matches!(
                arg.as_str(),
                "-l" | "--list"
                    | "-a"
                    | "--all"
                    | "-r"
                    | "--remotes"
                    | "-v"
                    | "-vv"
                    | "--verbose"
                    | "--show-current"
                    | "--contains"
                    | "--no-contains"
                    | "--merged"
                    | "--no-merged"
            )
        });
        let branch_has_operands = sub_positional.iter().any(|arg| !arg.starts_with('-'));
        let branch_read = subcommand == "branch"
            && !branch_mutating
            && (branch_list_requested || !branch_has_operands);
        let mut intents = Vec::new();
        if branch_read || matches!(subcommand.as_str(), "version" | "help") {
            if branch_read {
                intents.push(IntentKind::ReadFiles {
                    targets: vec![".git".to_string()],
                });
            } else {
                intents.push(IntentKind::SystemInspect);
            }
            if git_execution_override(raw_args) {
                intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
                intents.insert(
                    0,
                    IntentKind::ArbitraryExec {
                        runner: "git execution override".to_string(),
                    },
                );
            }
            return finish_classification(intents, redirects);
        }
        match subcommand.as_str() {
            "status" | "log" | "diff" | "show" | "blame" | "grep" | "rev-parse" | "ls-files"
            | "describe" => {
                let output_targets = git_output_targets(&subcommand, &sub_positional);
                let read_targets = git_local_targets(&subcommand, &sub_positional, false);
                if !output_targets.is_empty() {
                    intents.push(IntentKind::WriteFiles {
                        targets: output_targets,
                        append: false,
                    });
                }
                intents.push(IntentKind::ReadFiles {
                    targets: read_targets,
                });
            }
            "rm" => {
                let targets = git_local_targets(&subcommand, &sub_positional, false);
                intents.push(IntentKind::DeleteFiles {
                    targets: targets.clone(),
                    recursive: true,
                    force: force_flag(flags),
                });
                intents.push(IntentKind::ModifyFiles {
                    targets,
                    recursive: false,
                });
            }
            "remote" => {
                let action_index = sub_positional.iter().position(|arg| !arg.starts_with('-'));
                let action = action_index
                    .map(|index| sub_positional[index].as_str())
                    .unwrap_or("");
                let has_network_ops = match action {
                    "update" | "prune" => true,
                    "show" => !sub_positional
                        .iter()
                        .any(|arg| arg == "-n" || arg == "--no-query"),
                    "add" => action_index.is_some_and(|index| {
                        git_remote_add_requests_fetch(&sub_positional[index + 1..])
                    }),
                    _ => false,
                };
                if matches!(action, "" | "get-url") {
                    intents.push(IntentKind::ReadFiles {
                        targets: git_local_targets(&subcommand, &sub_positional, false),
                    });
                } else if matches!(action, "show") {
                    if has_network_ops {
                        let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                        let analysis = analyze_network(
                            name,
                            flags,
                            &sub_positional,
                            encoded_network_args,
                            &ops,
                            default_port,
                        );
                        intents.extend(network_intents_for_catalog(
                            &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                            &analysis,
                        ));
                    }
                    intents.push(IntentKind::ReadFiles {
                        targets: git_local_targets(&subcommand, &sub_positional, false),
                    });
                } else if matches!(action, "update" | "prune") || has_network_ops {
                    let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                    let analysis = analyze_network(
                        name,
                        flags,
                        &sub_positional,
                        encoded_network_args,
                        &ops,
                        default_port,
                    );
                    intents.extend(network_intents_for_catalog(
                        &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                        &analysis,
                    ));
                    intents.push(IntentKind::WriteFiles {
                        targets: vec![".git/config".to_string()],
                        append: false,
                    });
                } else {
                    intents.push(IntentKind::WriteFiles {
                        targets: vec![".git/config".to_string()],
                        append: false,
                    });
                }
            }
            "submodule" => {
                let action = sub_positional
                    .iter()
                    .find(|arg| !arg.starts_with('-'))
                    .map(String::as_str)
                    .unwrap_or("");
                if action == "foreach" {
                    intents.push(IntentKind::ArbitraryExec {
                        runner: "git submodule foreach".to_string(),
                    });
                }
                if matches!(action, "add" | "update" | "sync" | "foreach") {
                    let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                    let analysis = analyze_network(
                        name,
                        flags,
                        &sub_positional,
                        encoded_network_args,
                        &ops,
                        default_port,
                    );
                    intents.extend(network_intents_for_catalog(
                        &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                        &analysis,
                    ));
                }
                intents.push(IntentKind::WriteFiles {
                    targets: vec![UNRESOLVED_FILE_TARGET.to_string()],
                    append: false,
                });
            }
            "clone" | "fetch" | "pull" | "push" | "ls-remote" => {
                let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                let analysis = analyze_network(
                    name,
                    flags,
                    &sub_positional,
                    encoded_network_args,
                    &ops,
                    default_port,
                );
                intents.extend(network_intents_for_catalog(
                    &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                    &analysis,
                ));
                match subcommand.as_str() {
                    "clone" => {
                        intents.push(IntentKind::WriteFiles {
                            targets: git_clone_targets(&sub_positional),
                            append: false,
                        });
                    }
                    "fetch" | "pull" => {
                        intents.push(IntentKind::WriteFiles {
                            targets: vec![".git".to_string()],
                            append: false,
                        });
                    }
                    "ls-remote" => {}
                    _ => {}
                }
            }
            "config" => {
                let parsed = parse_git_config_args(&sub_positional);
                let target = parsed
                    .file
                    .unwrap_or_else(|| parsed.scope.unwrap_or(".git/config").to_string());
                let read_only = if parsed.write_mode {
                    false
                } else if parsed.read_mode {
                    true
                } else {
                    parsed.operands.len() <= 1
                };
                if read_only {
                    intents.push(IntentKind::ReadFiles {
                        targets: vec![target],
                    });
                } else {
                    intents.push(IntentKind::WriteFiles {
                        targets: vec![target],
                        append: false,
                    });
                }
            }
            _ => {
                let archive_remotes = if subcommand == "archive" {
                    git_archive_remotes(&sub_positional)
                } else {
                    Vec::new()
                };
                let lfs_remote = subcommand == "lfs"
                    && vcs_subcommand("git-lfs", &sub_positional)
                        .is_some_and(|sub| vcs_subcommand_is_remote("git-lfs", sub));
                if lfs_remote
                    || !archive_remotes.is_empty()
                    || sub_positional.iter().any(|arg| looks_remote_target(arg))
                {
                    let ops = [NetworkOperation::Send, NetworkOperation::Receive];
                    let archive_args = (!archive_remotes.is_empty())
                        .then(|| git_archive_network_args(raw_args, &archive_remotes));
                    let network_args = archive_args.as_deref().unwrap_or(encoded_network_args);
                    let mut analysis = analyze_network(
                        name,
                        flags,
                        &sub_positional,
                        network_args,
                        &ops,
                        default_port,
                    );
                    if !archive_remotes.is_empty() {
                        register_git_archive_remote_evidence(&mut analysis, &archive_remotes);
                    }
                    intents.extend(network_intents_for_catalog(
                        &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
                        &analysis,
                    ));
                }
                let output_targets = git_output_targets(&subcommand, &sub_positional);
                let mut targets = git_local_targets(&subcommand, &sub_positional, false);
                if targets.is_empty() {
                    targets = output_targets;
                } else {
                    let mut targets_seen: HashSet<String> = targets.iter().cloned().collect();
                    for target in output_targets {
                        if !targets_seen.contains(&target) {
                            targets_seen.insert(target.clone());
                            targets.push(target);
                        }
                    }
                }
                if targets.is_empty() {
                    targets.push(UNRESOLVED_FILE_TARGET.to_string());
                }
                intents.push(IntentKind::WriteFiles {
                    targets,
                    append: false,
                });
            }
        }
        let mut result = finish_classification(intents, redirects);
        if git_execution_override(raw_args) {
            result
                .intents
                .retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
            result.intents.insert(
                0,
                IntentKind::ArbitraryExec {
                    runner: "git execution override".to_string(),
                },
            );
            result
                .command_intents
                .retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
            result.command_intents.insert(
                0,
                IntentKind::ArbitraryExec {
                    runner: "git execution override".to_string(),
                },
            );
        }
        return result;
    }

    let svn_filtered_args = (name == "svn").then(|| strip_svn_sensitive_raw_args(raw_args));
    let filtered_positional = if let Some(filtered) = svn_filtered_args.as_deref() {
        svn_destination_and_positional_operands(filtered)
    } else if matches!(
        name,
        "gpg"
            | "gpg2"
            | "openssl"
            | "ssh-keygen"
            | "ansible-vault"
            | "poetry"
            | "uv"
            | "checkov"
            | "npm"
            | "pnpm"
            | "cargo"
            | "pip"
            | "pip3"
            | "pipx"
            | "mapfile"
            | "readarray"
    ) {
        strip_sensitive_operands(name, raw_args, positional)
    } else if matches!(name, "scp" | "sftp" | "rsync") {
        project_transfer_operands(name, raw_args)
    } else {
        positional.to_vec()
    };
    let positional = filtered_positional.as_slice();
    let mut network_operations = Vec::new();
    let mut network_operations_seen = HashSet::new();
    for catalog_intent in catalog_intents {
        if let Some(operation) = catalog_intent.network_operation() {
            push_unique_owned(
                &mut network_operations,
                &mut network_operations_seen,
                operation,
            );
        }
    }
    if vcs_network_is_conditional(name) && !vcs_network_requested(name, flags, raw_args, positional)
    {
        network_operations.clear();
    }
    let openssl_s_client = name == "openssl" && openssl_subcommand(raw_args) == Some("s_client");
    if openssl_s_client {
        push_unique_owned(
            &mut network_operations,
            &mut network_operations_seen,
            NetworkOperation::Send,
        );
        push_unique_owned(
            &mut network_operations,
            &mut network_operations_seen,
            NetworkOperation::Receive,
        );
    }
    let openssl_s_client_endpoint_args =
        openssl_s_client.then(|| openssl_s_client_endpoints(raw_args));
    let sensitive_network_args = if (name == "ansible-vault"
        && ansible_vault_encrypt_string(raw_args))
        || (name == "poetry" && poetry_sensitive_network_mode(raw_args))
    {
        Some(Vec::new())
    } else if name == "uv" && uv_publish_mode(raw_args) {
        Some(uv_publish_network_args(raw_args))
    } else if name == "uv" && uv_auth_mode(raw_args) {
        Some(uv_filtered_raw_args(raw_args))
    } else if name == "checkov" {
        Some(strip_checkov_sensitive_raw_args(raw_args))
    } else if name == "npm" || name == "pnpm" {
        Some(strip_npm_sensitive_raw_args(raw_args))
    } else if name == "vault" {
        Some(strip_vault_sensitive_raw_args(raw_args))
    } else if name == "cargo" {
        Some(strip_cargo_sensitive_raw_args(raw_args))
    } else if matches!(name, "pip" | "pip3" | "pipx") {
        Some(pip_network_raw_args(raw_args))
    } else {
        None
    };
    let network_raw_args = openssl_s_client_endpoint_args
        .as_deref()
        .or(sensitive_network_args.as_deref())
        .or(svn_filtered_args.as_deref())
        .unwrap_or(encoded_network_args);
    let mut analysis = analyze_network(
        name,
        flags,
        positional,
        network_raw_args,
        &network_operations,
        default_port,
    );
    if let Some(endpoints) = openssl_s_client_endpoint_args.as_deref() {
        register_openssl_s_client_endpoints(&mut analysis, endpoints);
    }
    if matches!(name, "pip" | "pip3" | "pipx") {
        let mut targets_seen: HashSet<String> = analysis.targets.iter().cloned().collect();
        for value in pip_index_values(raw_args) {
            let value = pip_sanitized_url(&value);
            if is_dynamic_value(&value) && targets_seen.insert(value.clone()) {
                analysis.targets.push(value);
            }
        }
    }
    options.unresolved_network_targets.clear();
    options
        .unresolved_network_targets
        .extend(super::effects::collect_unresolved_network_targets(
            &analysis.targets,
        ));

    let transfer_like = matches!(
        name,
        "cp" | "mv" | "ln" | "link" | "scp" | "sftp" | "rsync" | "rclone"
    );
    let mut install_directory = false;
    let (read_targets, write_targets) = if matches!(name, "split" | "csplit") {
        split_file_targets(name, raw_args, positional)
    } else if let Some(parsed) = options.install {
        if parsed.directory {
            install_directory = true;
            let mut writes = parsed.operands.clone();
            if let Some(target) = &parsed.target_directory {
                if !writes.contains(target) {
                    writes.push(target.clone());
                }
            }
            (Vec::new(), writes)
        } else if let Some(target) = &parsed.target_directory {
            (parsed.operands.clone(), vec![target.clone()])
        } else if parsed.operands.len() >= 2 {
            let split = parsed.operands.len() - 1;
            (
                parsed.operands[..split].to_vec(),
                vec![parsed.operands[split].clone()],
            )
        } else {
            (parsed.operands.clone(), parsed.operands.clone())
        }
    } else if transfer_like && positional.len() >= 2 {
        (
            positional[..positional.len() - 1].to_vec(),
            vec![positional[positional.len() - 1].clone()],
        )
    } else {
        (positional.to_vec(), positional.to_vec())
    };

    let mut intents = Vec::new();
    if name == "rsync"
        && flags
            .iter()
            .any(|flag| flag == "--del" || flag.starts_with("--delete"))
    {
        intents.push(IntentKind::DeleteFiles {
            targets: write_targets.clone(),
            recursive: true,
            force: true,
        });
    }
    for catalog_intent in catalog_intents {
        match catalog_intent {
            CatalogIntent::ReadFiles => {
                if !install_directory {
                    push_unique(
                        &mut intents,
                        IntentKind::ReadFiles {
                            targets: read_targets.clone(),
                        },
                    );
                }
            }
            CatalogIntent::WriteFiles => {
                push_unique(
                    &mut intents,
                    IntentKind::WriteFiles {
                        targets: write_targets.clone(),
                        append: append_flag(name, flags),
                    },
                );
            }
            CatalogIntent::ModifyFiles => {
                push_unique(
                    &mut intents,
                    IntentKind::ModifyFiles {
                        targets: positional.to_vec(),
                        recursive: recursive_flag(flags),
                    },
                );
            }
            CatalogIntent::DeleteFiles => {
                push_unique(
                    &mut intents,
                    IntentKind::DeleteFiles {
                        targets: positional.to_vec(),
                        recursive: recursive_flag(flags),
                        force: force_flag(flags),
                    },
                );
            }
            CatalogIntent::NetworkSend
            | CatalogIntent::NetworkReceive
            | CatalogIntent::DnsResolve
            | CatalogIntent::NetworkListen => {
                if let Some(operation) = catalog_intent.network_operation() {
                    if analysis.operations.contains(&operation) {
                        push_unique(&mut intents, network_intent_payload(operation, &analysis));
                    }
                }
            }
            CatalogIntent::ProcessControl => {
                push_unique(
                    &mut intents,
                    IntentKind::ProcessControl {
                        targets: positional.to_vec(),
                        signal: flags.first().cloned(),
                    },
                );
            }
            CatalogIntent::PrivilegeEscalation => {
                push_unique(&mut intents, IntentKind::PrivilegeEscalation);
            }
            CatalogIntent::ArbitraryExec => {
                push_unique(
                    &mut intents,
                    IntentKind::ArbitraryExec {
                        runner: name.to_string(),
                    },
                );
            }
            CatalogIntent::SystemInspect => {
                push_unique(&mut intents, IntentKind::SystemInspect);
            }
            CatalogIntent::TextOutput => {
                push_unique(&mut intents, IntentKind::TextOutput);
            }
            CatalogIntent::ControlFlowCheck => {
                push_unique(&mut intents, IntentKind::ControlFlowCheck);
            }
            CatalogIntent::VariableAssignment => {
                push_unique(&mut intents, IntentKind::VariableAssignment);
            }
            CatalogIntent::ExternalCommand => {
                push_unique(&mut intents, IntentKind::ExternalCommand);
            }
        }
    }

    if matches!(name, "tcpsvd" | "udpsvd")
        && crate::network::tcpsvd_program_operand(raw_args).is_none()
    {
        // Service supervisors run the supplied PROG operand only when it is
        // present; help and no-program forms keep their listener and network
        // evidence without reporting arbitrary execution.
        intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
    }

    // BusyBox program launchers expose operand-dependent execution: keep the
    // non-execution inspection/control intent for help, usage-error, and
    // non-launching modes without claiming that a program ran.
    if name == "openvt" && !openvt_launches_program(raw_args) {
        intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
    }
    if name == "inotifyd" && !inotifyd_launches_program(raw_args) {
        intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
    }
    if name == "start-stop-daemon" && !start_stop_daemon_launches_program(raw_args) {
        intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
    }
    if name == "fc" {
        let bash_builtin = options.dialect == ShellDialect::Bash
            && entry.is_some_and(|entry| entry.family == CoreutilFamily::ShellBuiltin);
        if !bash_builtin || !fc_launches_command(raw_args) {
            intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
        }
    }

    if matches!(name, "proxychains" | "torsocks") && !proxy_launcher_command_present(name, raw_args)
    {
        // No delegated command (bare invocation, help, or torsocks library
        // management) keeps the launcher's network/inspection evidence without
        // reporting arbitrary execution.
        intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
    }

    if name == "curl" {
        let url_list_read_targets = curl_url_list_read_paths(raw_args);
        if !url_list_read_targets.is_empty() {
            push_unique(
                &mut intents,
                IntentKind::ReadFiles {
                    targets: url_list_read_targets,
                },
            );
        }
        let input_read_targets = curl_input_read_paths(raw_args);
        if !input_read_targets.is_empty() {
            push_unique(
                &mut intents,
                IntentKind::ReadFiles {
                    targets: input_read_targets,
                },
            );
        }
    }

    if openssl_s_client {
        intents.extend(network_intents_for_catalog(
            &[CatalogIntent::NetworkSend, CatalogIntent::NetworkReceive],
            &analysis,
        ));
    }

    if intents.is_empty() {
        intents.push(IntentKind::ExternalCommand);
    }

    let mut output_targets = Vec::new();
    let mut append_targets = Vec::new();
    let mut output_seen = HashSet::new();
    let mut append_seen = HashSet::new();
    for target in download_output_target_details(name, raw_args) {
        if target.append {
            if append_seen.insert(target.path.clone()) {
                append_targets.push(target.path);
            }
        } else if output_seen.insert(target.path.clone()) {
            output_targets.push(target.path);
        }
    }
    if name == "ssh" {
        for path in crate::network::ssh_log_targets(raw_args) {
            if !append_seen.contains(&path) {
                append_seen.insert(path.clone());
                append_targets.push(path);
            }
        }
    }
    if !output_targets.is_empty() {
        push_unique(
            &mut intents,
            IntentKind::WriteFiles {
                targets: output_targets,
                append: false,
            },
        );
    }
    if !append_targets.is_empty() {
        push_unique(
            &mut intents,
            IntentKind::WriteFiles {
                targets: append_targets,
                append: true,
            },
        );
    }
    let rewrite_targets = rewrite_output_targets(name, raw_args, positional);
    if !rewrite_targets.is_empty() {
        push_unique(
            &mut intents,
            IntentKind::WriteFiles {
                targets: rewrite_targets,
                append: false,
            },
        );
    }

    if analysis.listen
        && !intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::NetworkListen { .. }))
    {
        push_unique(
            &mut intents,
            network_intent_payload(NetworkOperation::Listen, &analysis),
        );
    }

    let execution_runner = match name {
        "nc" | "ncat" | "netcat" => nc_exec_runner(name, raw_args),
        "socat" => socat_exec_runner(raw_args),
        "nice" | "nohup" | "setsid" | "taskset" | "ssh-agent" | "ionice" | "chrt"
            if launcher_command_present(name, raw_args) =>
        {
            Some(format!("{name} delegated command"))
        }
        "mapfile" | "readarray" if mapfile_callback(raw_args) => Some(format!("{name} callback")),
        "pylint" if pylint_init_hook(raw_args) => Some("pylint --init-hook".to_string()),
        _ => None,
    };
    let command_intents = intents.clone();
    let mut intents = apply_redirect_intents(intents, redirects);
    if let Some(parsed) = options.install {
        if parsed.stripping && !parsed.strip_programs.is_empty() {
            let mut runner_seen: HashSet<String> = intents
                .iter()
                .filter_map(|intent| match intent {
                    IntentKind::ArbitraryExec { runner } => Some(runner.clone()),
                    _ => None,
                })
                .collect();
            let mut strip_intents =
                Vec::with_capacity(parsed.strip_programs.len().saturating_add(intents.len()));
            for program in &parsed.strip_programs {
                let runner = format!("install --strip-program {program}");
                if runner_seen.insert(runner.clone()) {
                    strip_intents.push(IntentKind::ArbitraryExec { runner });
                }
            }
            strip_intents.extend(intents);
            intents = strip_intents;
        }
    }
    if let Some(runner) = execution_runner {
        if matches!(
            name,
            "nice" | "nohup" | "setsid" | "taskset" | "ssh-agent" | "ionice" | "chrt"
        ) {
            intents.retain(|intent| {
                !matches!(
                    intent,
                    IntentKind::ArbitraryExec { .. } | IntentKind::ProcessControl { .. }
                )
            });
        } else {
            intents.retain(|intent| !matches!(intent, IntentKind::ArbitraryExec { .. }));
        }
        intents.insert(0, IntentKind::ArbitraryExec { runner });
    }
    ClassifiedIntents {
        intents,
        command_intents,
    }
}

struct GitConfigParse {
    operands: Vec<String>,
    file: Option<String>,
    scope: Option<&'static str>,
    read_mode: bool,
    write_mode: bool,
}

/// Classify the modern `git config <subcommand>` action grammar.
/// Returns `Some(true)` for read actions and `Some(false)` for write actions.
fn git_config_subcommand_action(arg: &str) -> Option<bool> {
    match arg {
        "get" | "list" => Some(true),
        "set" | "unset" | "rename-section" | "remove-section" | "edit" => Some(false),
        _ => None,
    }
}

fn parse_git_config_args(args: &[String]) -> GitConfigParse {
    let mut parsed = GitConfigParse {
        operands: Vec::new(),
        file: None,
        scope: None,
        read_mode: false,
        write_mode: false,
    };
    let mut index = 0usize;
    let mut end_options = false;
    let mut operands_started = false;
    let mut action_checked = false;
    while index < args.len() {
        let arg = &args[index];
        if end_options || operands_started {
            parsed.operands.push(arg.clone());
            index += 1;
            continue;
        }
        if arg == "--" {
            end_options = true;
            index += 1;
            continue;
        }
        match arg.as_str() {
            "--global" => {
                parsed.scope = Some("~/.gitconfig");
                index += 1;
                continue;
            }
            "--local" => {
                parsed.scope = Some(".git/config");
                index += 1;
                continue;
            }
            "--system" => {
                parsed.scope = Some("/etc/gitconfig");
                index += 1;
                continue;
            }
            "--worktree" => {
                parsed.scope = Some(".git/config.worktree");
                index += 1;
                continue;
            }
            "--file" | "-f" => {
                if let Some(value) = args.get(index + 1) {
                    if !value.is_empty() {
                        parsed.file = Some(value.clone());
                    }
                    index += 2;
                } else {
                    index += 1;
                }
                continue;
            }
            "--blob" | "--type" | "--default" | "--comment" | "--value" | "--url" => {
                index += if args.get(index + 1).is_some() { 2 } else { 1 };
                continue;
            }
            "--get" | "--get-all" | "--get-regexp" | "--get-urlmatch" | "--get-color"
            | "--get-colorbool" | "--list" | "-l" => {
                parsed.read_mode = true;
                index += 1;
                continue;
            }
            "--add" | "--replace-all" | "--unset" | "--unset-all" | "--unset-value"
            | "--rename-section" | "--remove-section" | "--edit" | "-e" => {
                parsed.write_mode = true;
                index += 1;
                continue;
            }
            _ => {}
        }
        if let Some(value) = arg.strip_prefix("--file=") {
            if !value.is_empty() {
                parsed.file = Some(value.to_string());
            }
            index += 1;
            continue;
        }
        if arg.starts_with("-f") && arg.len() > 2 && !arg.starts_with("--") {
            let value = &arg[2..];
            if !value.is_empty() {
                parsed.file = Some(value.to_string());
            }
            index += 1;
            continue;
        }
        if arg.starts_with("--blob=")
            || arg.starts_with("--type=")
            || arg.starts_with("--default=")
            || arg.starts_with("--comment=")
            || arg.starts_with("--value=")
            || arg.starts_with("--url=")
        {
            index += 1;
            continue;
        }
        // Other flags (scope/display/type modifiers, `--fixed-value`, etc.)
        // are not config key/value operands.
        if arg.starts_with('-') && arg != "-" {
            index += 1;
            continue;
        }
        if !action_checked {
            action_checked = true;
            // Modern `git config <subcommand>` syntax is recognized before
            // the legacy operand-count heuristic so action names and their
            // operands are never mistaken for legacy keys or values.
            if let Some(read_action) = git_config_subcommand_action(arg) {
                if read_action {
                    parsed.read_mode = true;
                } else {
                    parsed.write_mode = true;
                }
                index += 1;
                continue;
            }
        }
        parsed.operands.push(arg.clone());
        operands_started = true;
        index += 1;
    }
    parsed
}

fn trap_inspection_option(arg: &str) -> bool {
    let Some(short) = arg.strip_prefix('-') else {
        return false;
    };
    !short.is_empty() && short.chars().all(|ch| matches!(ch, 'p' | 'P' | 'l' | 'L'))
}

fn classify_trap_intents(raw_args: &[String], redirects: &[RedirectIntent]) -> ClassifiedIntents {
    let mut index = 0;
    let mut inspection = false;
    let mut end_options = false;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        if !end_options {
            if arg == "--" {
                end_options = true;
                index += 1;
                continue;
            }
            if trap_inspection_option(arg) {
                inspection = true;
                index += 1;
                continue;
            }
        }
        break;
    }
    if inspection {
        return finish_classification(vec![IntentKind::SystemInspect], redirects);
    }
    let args = &raw_args[index..];
    if args.is_empty() {
        return finish_classification(vec![IntentKind::SystemInspect], redirects);
    }
    let action = args[0].as_str();
    // POSIX/Bash treat an unsigned decimal first operand as a list of signal
    // conditions to reset, so `trap 2 15` resets both signals rather than
    // installing "2" as a handler. The shell IR strips quoting, and a static
    // decimal literal such as `trap '2' SIG` is still a signal number under
    // shell semantics; command-bearing handlers contain non-digit text such as
    // `'echo 2'` and remain executable actions.
    if !action.is_empty() && action.bytes().all(|byte| byte.is_ascii_digit()) {
        return finish_classification(
            vec![IntentKind::ProcessControl {
                targets: args.to_vec(),
                signal: None,
            }],
            redirects,
        );
    }
    if action == "-" || action.is_empty() {
        return finish_classification(
            vec![IntentKind::ProcessControl {
                targets: args[1..].to_vec(),
                signal: None,
            }],
            redirects,
        );
    }
    if args.len() == 1 {
        // A lone operand without an action is a signal reset, not a handler.
        return finish_classification(
            vec![IntentKind::ProcessControl {
                targets: args.to_vec(),
                signal: None,
            }],
            redirects,
        );
    }
    let mut intents = vec![IntentKind::ArbitraryExec {
        runner: "trap".to_string(),
    }];
    let signals = args[1..].to_vec();
    if !signals.is_empty() {
        intents.push(IntentKind::ProcessControl {
            targets: signals,
            signal: None,
        });
    }
    finish_classification(intents, redirects)
}

// BusyBox `openvt` validates its leading options and then always launches a
// program: the explicit PROG operand or, when absent, the default shell.
fn openvt_launches_program(raw_args: &[String]) -> bool {
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            return true;
        }
        if arg.starts_with("--") {
            // `--help` is informational; unknown long options are rejected
            // before any VT is opened or program is spawned.
            return false;
        }
        if arg.starts_with('-') && arg != "-" {
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    'w' | 's' | 'l' | 'f' | 'v' => {}
                    'c' => {
                        let value = if chars.peek().is_some() {
                            chars.collect::<String>()
                        } else {
                            index += 1;
                            let Some(value) = raw_args.get(index) else {
                                return false;
                            };
                            value.clone()
                        };
                        let Ok(vtno) = value.parse::<u32>() else {
                            return false;
                        };
                        if !(1..=63).contains(&vtno) {
                            return false;
                        }
                        break;
                    }
                    _ => return false,
                }
            }
            index += 1;
            continue;
        }
        // The first non-option token is the program; its own trailing flags
        // are not openvt options.
        return true;
    }
    // With no PROG operand BusyBox falls back to launching the login shell.
    true
}

// BusyBox `inotifyd PROG FILE[:MASK]...` requires a program operand and at
// least one watch operand; PROG `-` reports events on stdout instead of
// spawning a program.
fn inotifyd_launches_program(raw_args: &[String]) -> bool {
    let Some(program) = raw_args.first() else {
        return false;
    };
    if program == "--help" || program == "-" {
        return false;
    }
    if raw_args.len() < 2 {
        return false;
    }
    // Every watch needs a non-empty path; BusyBox adds all watches before
    // entering its event loop, and an empty path dies during setup.
    raw_args[1..].iter().all(|watch| {
        let path = watch.split(':').next().unwrap_or(watch);
        !path.is_empty()
    })
}

// BusyBox `start-stop-daemon` runs a program only in start mode (`-S` /
// `--start`) when an executable is supplied by `-x`/`--exec`, `-a`/`--startas`,
// or the first positional operand. Stop mode (`-K` / `--stop`) only signals
// matching processes, and `-x` there is only a process match criterion.
fn start_stop_daemon_launches_program(raw_args: &[String]) -> bool {
    let mut index = 0usize;
    let mut end_options = false;
    let mut start = false;
    let mut stop = false;
    let mut has_exec = false;
    let mut has_startas = false;
    let mut operands = 0usize;

    while index < raw_args.len() {
        let arg = &raw_args[index];
        if !end_options && arg == "--" {
            end_options = true;
            index += 1;
            continue;
        }
        if !end_options && arg.starts_with("--") {
            let long = &arg[2..];
            let (name, inline) = long
                .split_once('=')
                .map_or((long, None), |(name, value)| (name, Some(value)));
            match name {
                "start" | "stop" | "background" | "quiet" | "test" | "make-pidfile" | "oknodo"
                | "verbose" => {
                    if inline.is_some() {
                        return false;
                    }
                    match name {
                        "start" => start = true,
                        "stop" => stop = true,
                        _ => {}
                    }
                    index += 1;
                }
                "exec" | "startas" | "user" | "name" | "signal" | "chuid" | "pidfile"
                | "nicelevel" | "retry" => {
                    if inline.is_some() {
                        index += 1;
                    } else if raw_args.get(index + 1).is_some() {
                        index += 2;
                    } else {
                        return false;
                    }
                    match name {
                        "exec" => has_exec = true,
                        "startas" => has_startas = true,
                        _ => {}
                    }
                }
                _ => return false,
            }
            continue;
        }
        if !end_options && arg.starts_with('-') && arg != "-" {
            let mut chars = arg[1..].chars().peekable();
            let mut consumed_next = false;
            while let Some(ch) = chars.next() {
                match ch {
                    'S' => start = true,
                    'K' => stop = true,
                    'b' | 'q' | 't' | 'm' | 'o' | 'v' => {}
                    'x' | 'a' | 'u' | 'n' | 's' | 'c' | 'p' | 'N' | 'R' => {
                        if chars.peek().is_none() {
                            if raw_args.get(index + 1).is_none() {
                                return false;
                            }
                            consumed_next = true;
                        }
                        match ch {
                            'x' => has_exec = true,
                            'a' => has_startas = true,
                            _ => {}
                        }
                        break;
                    }
                    _ => return false,
                }
            }
            index += if consumed_next { 2 } else { 1 };
            continue;
        }
        operands += 1;
        index += 1;
    }

    if start && stop {
        return false;
    }
    if stop || !start {
        return false;
    }
    has_exec || has_startas || operands > 0
}

// Bash `fc` lists history only for `-l` without `-s`; `-s` re-executes an
// entry (taking precedence over `-l`), while default and `-e` edit modes open
// an editor and then re-execute the edited entry. Help and option errors do
// not launch anything.
fn fc_launches_command(raw_args: &[String]) -> bool {
    if raw_args.first().is_some_and(|arg| arg == "--help") {
        return false;
    }
    let mut list = false;
    let mut reexec = false;
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            return false;
        }
        let mut chars = arg[1..].chars().peekable();
        let mut consumed_next = false;
        while let Some(ch) = chars.next() {
            match ch {
                'l' => list = true,
                'n' | 'r' => {}
                's' => reexec = true,
                'e' => {
                    if chars.peek().is_none() {
                        if raw_args.get(index + 1).is_some() {
                            consumed_next = true;
                        } else {
                            return false;
                        }
                    }
                    break;
                }
                _ => return false,
            }
        }
        index += if consumed_next { 2 } else { 1 };
    }
    reexec || !list
}

struct MapfileParse {
    operands: Vec<String>,
    callback: bool,
}

fn parse_mapfile_args(raw_args: &[String]) -> MapfileParse {
    let mut parsed = MapfileParse {
        operands: Vec::new(),
        callback: false,
    };
    let mut index = 0usize;
    let mut end_options = false;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if !end_options {
            if arg == "--" {
                end_options = true;
                index += 1;
                continue;
            }
            if arg.starts_with("--") && arg.len() > 2 {
                let long = &arg[2..];
                let (name, inline) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                if name == "callback" {
                    if let Some(value) = inline {
                        if !value.is_empty() {
                            parsed.callback = true;
                        }
                        index += 1;
                    } else if let Some(value) = raw_args.get(index + 1) {
                        if !value.is_empty() {
                            parsed.callback = true;
                        }
                        index += 2;
                    } else {
                        index += 1;
                    }
                    continue;
                }
                if matches!(
                    name,
                    "delim" | "count" | "origin" | "skip" | "fd" | "quantum"
                ) {
                    index += if inline.is_some() {
                        1
                    } else if raw_args.get(index + 1).is_some() {
                        2
                    } else {
                        1
                    };
                    continue;
                }
                index += 1;
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                let short = &arg[1..];
                let mut consumed_next = false;
                for (offset, ch) in short.char_indices() {
                    let rest = &short[offset + ch.len_utf8()..];
                    match ch {
                        // `-t` is a boolean flag; its following token is still
                        // a positional array name, not an option value.
                        't' => continue,
                        'C' => {
                            if rest.is_empty() {
                                if let Some(value) = raw_args.get(index + 1) {
                                    if !value.is_empty() {
                                        parsed.callback = true;
                                    }
                                    consumed_next = true;
                                }
                            } else {
                                parsed.callback = true;
                            }
                            break;
                        }
                        'd' | 'n' | 'O' | 's' | 'u' | 'c' => {
                            if rest.is_empty() && raw_args.get(index + 1).is_some() {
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
        }
        parsed.operands.push(arg.clone());
        index += 1;
    }
    parsed
}

pub(super) fn mapfile_operands(raw_args: &[String]) -> Vec<String> {
    parse_mapfile_args(raw_args).operands
}

fn mapfile_callback(raw_args: &[String]) -> bool {
    parse_mapfile_args(raw_args).callback
}

fn python_json_tool_targets(raw_args: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    let mut module = false;
    let mut json_tool = false;
    let mut targets = Vec::new();
    let mut end_options = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options && arg == "--" {
            end_options = true;
            i += 1;
            continue;
        }
        if !end_options && matches!(arg.as_str(), "-c" | "-m" | "-W" | "-X") {
            if arg == "-c" {
                return None;
            }
            let next = raw_args.get(i + 1)?;
            if arg == "-m" {
                if module || next != "json.tool" {
                    return None;
                }
                module = true;
                json_tool = true;
            }
            i += 2;
            continue;
        }
        if !end_options && arg.starts_with('-') && arg != "-" {
            if !matches!(
                arg.as_str(),
                "-I" | "-S" | "-s" | "-v" | "-q" | "-B" | "-u" | "-E"
            ) {
                return None;
            }
            i += 1;
            continue;
        }
        if json_tool {
            targets.push(arg.clone());
        } else {
            return None;
        }
        i += 1;
    }
    if !(module && json_tool) {
        return None;
    }
    if targets.len() <= 1 {
        return Some((targets, Vec::new()));
    }
    let writes = targets.split_off(1);
    Some((targets, writes))
}

fn sed_script_is_print_only(script: &str) -> bool {
    !script.is_empty()
        && script.chars().all(|ch| {
            ch.is_ascii_digit()
                || matches!(
                    ch,
                    ',' | ';' | '$' | 'p' | 'd' | 'q' | '=' | 'l' | 'n' | ' ' | '\t'
                )
        })
}

fn sed_print_only_script(raw_args: &[String]) -> bool {
    let mut script: Option<String> = None;
    let mut i = 0;
    let mut end_options = false;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options {
            if arg == "--" {
                end_options = true;
                i += 1;
                continue;
            }
            if matches!(arg.as_str(), "-f" | "--file") || arg.starts_with("--file=") {
                return false;
            }
            if matches!(arg.as_str(), "-e" | "--expression") {
                let Some(value) = raw_args.get(i + 1) else {
                    return false;
                };
                if !sed_script_is_print_only(value) {
                    return false;
                }
                script = Some(value.clone());
                i += 2;
                continue;
            }
            if let Some(value) = arg.strip_prefix("--expression=") {
                if !sed_script_is_print_only(value) {
                    return false;
                }
                script = Some(value.to_string());
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                if arg.starts_with("--") {
                    if !matches!(
                        arg.as_str(),
                        "--quiet" | "--silent" | "--regexp-extended" | "--posix"
                    ) {
                        return false;
                    }
                    i += 1;
                    continue;
                }
                let mut chars = arg[1..].chars();
                while let Some(ch) = chars.next() {
                    match ch {
                        'n' | 'E' | 'r' | 's' | 'u' | 'z' => {}
                        'e' => {
                            let rest: String = chars.collect();
                            let value = if rest.is_empty() {
                                let Some(value) = raw_args.get(i + 1) else {
                                    return false;
                                };
                                i += 1;
                                value.clone()
                            } else {
                                rest
                            };
                            if !sed_script_is_print_only(&value) {
                                return false;
                            }
                            script = Some(value);
                            break;
                        }
                        _ => return false,
                    }
                }
                i += 1;
                continue;
            }
        }
        if script.is_none() {
            if !sed_script_is_print_only(arg) {
                return false;
            }
            script = Some(arg.clone());
        }
        i += 1;
    }
    script.is_some()
}

fn sed_option_flags(raw_args: &[String]) -> (bool, bool) {
    let mut in_place = false;
    let mut sandbox = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "--sandbox" {
            sandbox = true;
            i += 1;
            continue;
        }
        if arg == "--in-place" || arg.starts_with("--in-place=") {
            in_place = true;
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-e" | "--expression" | "-f" | "--file" | "-l" | "--line-length"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with("--expression=")
            || arg.starts_with("--file=")
            || arg.starts_with("--line-length=")
        {
            i += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" && !arg.starts_with("--") {
            let mut consumes_next = false;
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    'i' => {
                        in_place = true;
                        if chars.peek().is_some() {
                            break;
                        }
                    }
                    'e' | 'f' | 'l' => {
                        let rest: String = chars.collect();
                        consumes_next = rest.is_empty();
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    (in_place, sandbox)
}

fn nc_exec_runner(name: &str, raw_args: &[String]) -> Option<String> {
    use crate::network::{short_option_takes_arg, value_flags_for};
    let value_flags = value_flags_for(name);
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "--exec"
            || arg == "--sh-exec"
            || arg == "--lua-exec"
            || (name == "ncat" && (arg == "-e" || arg == "-c"))
            || (name != "ncat" && arg == "-e")
        {
            return Some(format!("{name} executable option"));
        }
        if arg.starts_with("--exec=")
            || arg.starts_with("--sh-exec=")
            || arg.starts_with("--lua-exec=")
        {
            return Some(format!("{name} executable option"));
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
                let is_exec = ch == 'e' || (name == "ncat" && ch == 'c');
                if is_exec {
                    return Some(format!("{name} executable option"));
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
                if ch == 'e' || (name == "ncat" && ch == 'c') {
                    return Some(format!("{name} executable option"));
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
    None
}

fn git_long_option_optional_inline(option: &str) -> bool {
    matches!(option, "rebase" | "force-with-lease" | "recurse-submodules")
}

fn git_global_short_cluster_override(arg: &str) -> Option<(bool, bool)> {
    let option = arg.strip_prefix('-')?;
    if option.is_empty() || option.starts_with('-') {
        return None;
    }
    let mut chars = option.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            'c' => return Some((true, false)),
            'C' => return Some((false, chars.peek().is_none())),
            'p' | 'P' | 'v' | 'h' => {}
            _ => return Some((false, false)),
        }
    }
    Some((false, false))
}

fn git_subcommand_short_cluster_override(subcommand: &str, arg: &str) -> Option<(bool, bool)> {
    let option = arg.strip_prefix('-')?;
    if option.is_empty() || option.starts_with('-') {
        return None;
    }
    let mut chars = option.chars().peekable();
    while let Some(ch) = chars.next() {
        if subcommand == "clone" && matches!(ch, 'c' | 'u') {
            return Some((true, false));
        }
        if crate::network::git_short_option_takes_optional_value(Some(subcommand), ch) {
            return Some((false, false));
        }
        if git_subcommand_short_option_takes_value(subcommand, ch) {
            return Some((false, chars.peek().is_none()));
        }
    }
    Some((false, false))
}

fn git_subcommand_short_option_takes_value(subcommand: &str, ch: char) -> bool {
    match subcommand {
        "clone" => matches!(ch, 'b' | 'o' | 'j' | 'u' | 'c'),
        "fetch" => matches!(ch, 'j' | 'o'),
        "pull" => matches!(ch, 's' | 'X' | 'j' | 'o'),
        "push" | "ls-remote" => ch == 'o',
        _ => false,
    }
}

fn git_execution_override(raw_args: &[String]) -> bool {
    let mut i = 0;
    let mut subcommand = None;
    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        if arg == "--" {
            i += 1;
            if i < raw_args.len() {
                subcommand = Some(raw_args[i].as_str());
                i += 1;
            }
            break;
        }
        if let Some((override_option, consumes_next)) = git_global_short_cluster_override(arg) {
            if override_option {
                return true;
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if arg.starts_with("--") {
            if let Some(option) = crate::network::git_resolve_long_option(None, arg) {
                if matches!(option.option, "config-env" | "exec-path") {
                    return true;
                }
                let consumes_next = option.takes_value
                    && option.inline_value.is_none()
                    && !git_long_option_optional_inline(option.option);
                i += if consumes_next { 2 } else { 1 };
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        subcommand = Some(arg);
        i += 1;
        break;
    }
    let Some(subcommand) = subcommand else {
        return false;
    };
    if subcommand == "archive" {
        return git_archive_exec_override(&raw_args[i..]);
    }
    if subcommand == "grep" {
        return git_grep_exec_override(&raw_args[i..]);
    }
    if !matches!(
        subcommand,
        "clone" | "fetch" | "ls-remote" | "pull" | "push"
    ) {
        return false;
    }
    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg.starts_with("--") {
            if let Some(option) = crate::network::git_resolve_long_option(Some(subcommand), arg) {
                let is_override = match subcommand {
                    "clone" => matches!(option.option, "config" | "upload-pack"),
                    "fetch" | "ls-remote" | "pull" => option.option == "upload-pack",
                    "push" => matches!(option.option, "receive-pack" | "exec"),
                    _ => false,
                };
                if is_override {
                    return true;
                }
                let consumes_next = option.takes_value
                    && option.inline_value.is_none()
                    && !git_long_option_optional_inline(option.option);
                i += if consumes_next { 2 } else { 1 };
            } else {
                i += 1;
            }
            continue;
        }
        let mut consumes_next = false;
        if let Some((override_option, consumes)) =
            git_subcommand_short_cluster_override(subcommand, arg)
        {
            if override_option {
                return true;
            }
            consumes_next = consumes;
        }
        i += if consumes_next { 2 } else { 1 };
    }
    false
}

fn git_remote_add_long_option(flag: &str) -> Option<&'static str> {
    if flag.is_empty() {
        return None;
    }
    let mut matched = None;
    for option in ["fetch", "track", "master"] {
        if option.starts_with(flag) {
            if matched.is_some() {
                return None;
            }
            matched = Some(option);
        }
    }
    matched
}

fn register_git_archive_remote_evidence(analysis: &mut NetworkAnalysis, remotes: &[String]) {
    const UNRESOLVED_ARCHIVE_REMOTE: &str = "unknown.invalid/unresolved";
    let mut targets_seen: HashSet<String> = analysis.targets.iter().cloned().collect();
    let mut domains_seen: HashSet<String> = analysis.domains.iter().cloned().collect();
    let mut ip_addresses_seen: HashSet<String> = analysis.ip_addresses.iter().cloned().collect();
    let mut ports_seen: HashSet<u16> = analysis.ports.iter().copied().collect();
    let push_unresolved = |analysis: &mut NetworkAnalysis, targets_seen: &mut HashSet<String>| {
        if targets_seen.insert(UNRESOLVED_ARCHIVE_REMOTE.to_string()) {
            analysis.targets.push(UNRESOLVED_ARCHIVE_REMOTE.to_string());
        }
    };
    for remote in remotes {
        if remote.is_empty() {
            push_unresolved(analysis, &mut targets_seen);
            continue;
        }
        let has_scheme = crate::network::has_url_scheme(remote);
        let scp_host = if has_scheme {
            None
        } else {
            crate::network::split_scp_remote(remote).map(|(host, _)| host)
        };
        if has_scheme {
            if targets_seen.insert(remote.clone()) {
                analysis.targets.push(remote.clone());
                push_unresolved(analysis, &mut targets_seen);
            }
            continue;
        }
        if let Some(host) = scp_host {
            if targets_seen.insert(remote.clone()) {
                analysis.targets.push(remote.clone());
            }
            let clean = host.trim_matches(['[', ']']).trim_end_matches('.');
            if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
                let ip = ip.to_string();
                if ip_addresses_seen.insert(ip.clone()) {
                    analysis.ip_addresses.push(ip);
                }
            } else if !clean.is_empty() {
                let domain = clean.to_ascii_lowercase();
                if domains_seen.insert(domain.clone()) {
                    analysis.domains.push(domain);
                }
            }
            if ports_seen.insert(22) {
                analysis.ports.push(22);
            }
            continue;
        }
        if targets_seen.insert(remote.clone()) {
            analysis.targets.push(remote.clone());
        }
        if !is_dynamic_value(remote) {
            push_unresolved(analysis, &mut targets_seen);
        }
    }
}

fn git_remote_add_requests_fetch(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (flag, inline_value) = match long.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (long, None),
            };
            match git_remote_add_long_option(flag) {
                Some("fetch") if inline_value.is_none() => return true,
                Some("track" | "master") => {
                    i += if inline_value.is_some() { 1 } else { 2 };
                }
                _ => i += 1,
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                match ch {
                    'f' => return true,
                    't' | 'm' => {
                        consumes_next = chars.peek().is_none();
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    false
}

fn vcs_network_is_conditional(name: &str) -> bool {
    matches!(
        name,
        "cvs" | "fossil" | "git-lfs" | "hg" | "hub" | "jj" | "svn" | "tea"
    )
}

fn vcs_remote_operand(arg: &str) -> bool {
    if let Some((scheme, _)) = crate::network::split_url_scheme(arg) {
        return !scheme.eq_ignore_ascii_case("file");
    }
    is_cvs_remote_root(arg) || crate::network::split_scp_remote(arg).is_some()
}

fn is_cvs_remote_root(arg: &str) -> bool {
    const REMOTE_PREFIXES: &[&str] = &[
        ":pserver:",
        ":ext:",
        ":extssh:",
        ":gserver:",
        ":kserver:",
        ":ssh:",
    ];
    let bytes = arg.as_bytes();
    REMOTE_PREFIXES.iter().any(|prefix| {
        bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    })
}

fn vcs_network_requested(
    name: &str,
    flags: &[String],
    raw_args: &[String],
    positional: &[String],
) -> bool {
    if positional.iter().any(|arg| vcs_remote_operand(arg)) {
        return true;
    }
    if name == "cvs" && raw_args.iter().any(|arg| is_cvs_remote_root(arg)) {
        return true;
    }
    if name == "svn"
        && flags
            .iter()
            .any(|flag| matches!(flag.as_str(), "-u" | "--show-updates"))
    {
        return true;
    }
    if name == "jj" && jj_git_network_requested(raw_args) {
        return true;
    }
    vcs_subcommand(name, raw_args)
        .is_some_and(|subcommand| vcs_subcommand_is_remote(name, subcommand))
}

fn jj_git_network_requested(raw_args: &[String]) -> bool {
    let mut operands: Vec<&str> = Vec::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        if arg == "--" {
            operands.extend(raw_args[index + 1..].iter().map(String::as_str));
            break;
        }
        if arg.starts_with('-') && arg != "-" {
            index += if vcs_global_option_takes_value("jj", arg) {
                2
            } else {
                1
            };
            continue;
        }
        operands.push(arg);
        if operands.len() == 2 {
            break;
        }
        index += 1;
    }
    matches!(
        operands.as_slice(),
        ["git", subcommand] if matches!(*subcommand, "fetch" | "push" | "pull" | "sync")
    )
}

fn vcs_subcommand<'a>(name: &str, raw_args: &'a [String]) -> Option<&'a str> {
    let mut index = 0;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        if arg == "--" {
            return raw_args.get(index + 1).map(String::as_str);
        }
        if arg.starts_with('-') && arg != "-" {
            index += if vcs_global_option_takes_value(name, arg) {
                2
            } else {
                1
            };
            continue;
        }
        return Some(arg);
    }
    None
}

fn vcs_global_option_takes_value(name: &str, arg: &str) -> bool {
    if arg.contains('=') {
        return false;
    }
    if crate::network::value_flags_for(name).contains(&arg) {
        return true;
    }
    let options: &[&str] = match name {
        "hg" => &[
            "-R",
            "--repository",
            "--cwd",
            "--config",
            "--encoding",
            "--encodingmode",
        ],
        "cvs" => &["-d"],
        "fossil" => &["-R", "--repository", "--user", "--admin-user"],
        "git-lfs" | "hub" | "tea" => &["-c", "--config"],
        _ => &[],
    };
    options.contains(&arg)
}

fn vcs_subcommand_is_remote(name: &str, subcommand: &str) -> bool {
    match name {
        "hg" => matches!(
            subcommand,
            "pull" | "push" | "fetch" | "incoming" | "in" | "outgoing" | "out"
        ),
        "svn" => matches!(
            subcommand,
            "update" | "up" | "commit" | "ci" | "switch" | "sw" | "import"
        ),
        "cvs" => matches!(
            subcommand,
            "checkout"
                | "co"
                | "update"
                | "up"
                | "commit"
                | "ci"
                | "status"
                | "st"
                | "diff"
                | "di"
                | "log"
                | "tag"
                | "rtag"
                | "export"
                | "import"
                | "login"
                | "logout"
                | "annotate"
                | "ann"
                | "rannotate"
                | "rdiff"
                | "rlog"
                | "rls"
                | "history"
                | "passwd"
                | "admin"
        ),
        "fossil" => matches!(subcommand, "sync" | "pull" | "push"),
        "git-lfs" => matches!(
            subcommand,
            "fetch"
                | "pull"
                | "push"
                | "locks"
                | "lock"
                | "unlock"
                | "pre-push"
                | "post-checkout"
                | "post-commit"
                | "post-merge"
        ),
        "hub" => matches!(
            subcommand,
            "clone"
                | "fetch"
                | "pull"
                | "push"
                | "api"
                | "browse"
                | "issue"
                | "issues"
                | "pr"
                | "pull-request"
                | "ci"
                | "ci-status"
                | "release"
                | "compare"
                | "fork"
                | "create"
                | "delete"
                | "remote"
                | "sync"
        ),
        "tea" => matches!(
            subcommand,
            "clone"
                | "fetch"
                | "pull"
                | "push"
                | "api"
                | "open"
                | "login"
                | "logout"
                | "whoami"
                | "issue"
                | "issues"
                | "pr"
                | "prs"
                | "pulls"
                | "release"
                | "releases"
                | "milestone"
                | "milestones"
                | "label"
                | "labels"
                | "notification"
                | "notifications"
                | "repo"
                | "repos"
                | "org"
                | "orgs"
                | "hook"
                | "hooks"
                | "wiki"
                | "comment"
                | "edit"
                | "close"
                | "reopen"
                | "merge"
                | "checkout"
                | "co"
        ),
        _ => false,
    }
}

fn proxy_launcher_command_present(name: &str, raw_args: &[String]) -> bool {
    match name {
        "proxychains" => proxychains_command_present(raw_args),
        "torsocks" => torsocks_command_present(raw_args),
        _ => false,
    }
}

fn proxychains_command_present(raw_args: &[String]) -> bool {
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        if arg == "--" {
            return raw_args.get(index + 1).is_some();
        }
        if arg == "-" {
            return true;
        }
        if let Some(rest) = arg.strip_prefix("--") {
            let (flag, inline) = rest
                .split_once('=')
                .map_or((rest, false), |(flag, _)| (flag, true));
            match flag {
                "help" | "version" => return false,
                "config" => {
                    index += if inline || raw_args.get(index + 1).is_none() {
                        1
                    } else {
                        2
                    };
                    continue;
                }
                _ => {
                    index += 1;
                    continue;
                }
            }
        }
        if let Some(body) = arg.strip_prefix('-') {
            let mut consumed_next = false;
            for (offset, ch) in body.char_indices() {
                let rest = &body[offset + ch.len_utf8()..];
                match ch {
                    'h' | 'V' => return false,
                    'f' => {
                        if rest.is_empty() && raw_args.get(index + 1).is_some() {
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
        return true;
    }
    false
}

fn torsocks_library_token(arg: &str) -> bool {
    matches!(arg, "on" | "off" | "show" | "sh")
}

fn torsocks_command_present(raw_args: &[String]) -> bool {
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = raw_args[index].as_str();
        if arg == "--" {
            return raw_args
                .get(index + 1)
                .is_some_and(|value| !torsocks_library_token(value));
        }
        if arg == "-" {
            return true;
        }
        if let Some(rest) = arg.strip_prefix("--") {
            let (flag, inline) = rest
                .split_once('=')
                .map_or((rest, false), |(flag, _)| (flag, true));
            match flag {
                "help" | "version" => return false,
                "shell" => return true,
                "user" | "pass" | "address" | "port" => {
                    if !inline && raw_args.get(index + 1).is_none() {
                        return false;
                    }
                    index += if inline { 1 } else { 2 };
                    continue;
                }
                _ => {
                    index += 1;
                    continue;
                }
            }
        }
        if let Some(body) = arg.strip_prefix('-') {
            let mut consumed_next = false;
            for (offset, ch) in body.char_indices() {
                let rest = &body[offset + ch.len_utf8()..];
                match ch {
                    'h' => return false,
                    'u' | 'p' | 'a' | 'P' => {
                        if rest.is_empty() && raw_args.get(index + 1).is_some() {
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
        if torsocks_library_token(arg) {
            return false;
        }
        return true;
    }
    false
}

fn launcher_command_present(name: &str, raw_args: &[String]) -> bool {
    if name == "taskset" {
        return taskset_command_present(raw_args);
    }
    if name == "ssh-agent" {
        return ssh_agent_command_present(raw_args);
    }
    if name == "ionice" {
        return ionice_command_present(raw_args);
    }
    if name == "chrt" {
        return chrt_command_present(raw_args);
    }
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            return i + 1 < raw_args.len();
        }
        match name {
            "nice" => {
                if matches!(arg.as_str(), "-n" | "--adjustment") {
                    i += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    i += 1;
                    continue;
                }
                return true;
            }
            "nohup" | "setsid" => {
                if arg.starts_with('-') {
                    i += 1;
                    continue;
                }
                return true;
            }
            _ => return false,
        }
    }
    false
}

fn taskset_command_present(raw_args: &[String]) -> bool {
    let mut pid_mode = false;
    let mut index = 0usize;
    let mut end_options = false;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if !end_options {
            if arg == "--" {
                end_options = true;
                index += 1;
                continue;
            }
            if arg.starts_with("--") {
                let name = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
                if name == "--pid" {
                    pid_mode = true;
                }
                index += 1;
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                for ch in arg[1..].chars() {
                    if ch == 'p' {
                        pid_mode = true;
                    }
                }
                index += 1;
                continue;
            }
        }
        // First non-option operand is the mask (or PID with `-p`). Stop
        // option parsing here so flags belonging to the delegated command
        // (`taskset 1 mkdir -p work`) are never treated as taskset options.
        break;
    }
    if pid_mode {
        return false;
    }
    // `taskset mask command...` requires a command after the mask operand.
    index < raw_args.len() && raw_args.get(index + 1).is_some()
}

fn ssh_agent_command_present(raw_args: &[String]) -> bool {
    let mut control = false;
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            return !control && raw_args.get(index + 1).is_some();
        }
        if arg.starts_with("--") {
            index += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let short = &arg[1..];
            let mut consumed_next = false;
            for (offset, ch) in short.char_indices() {
                let rest = &short[offset + ch.len_utf8()..];
                match ch {
                    'a' | 'A' | 'E' | 'O' | 'P' | 't' => {
                        if rest.is_empty() && raw_args.get(index + 1).is_some() {
                            consumed_next = true;
                        }
                        break;
                    }
                    'k' | 'l' => control = true,
                    'c' | 's' | 'D' | 'd' | 'T' | 'u' | 'V' => {}
                    _ => {}
                }
            }
            index += if consumed_next { 2 } else { 1 };
            continue;
        }
        // First non-option operand is the delegated command. Its own flags
        // (for example `sh -lc ...`) are not ssh-agent options.
        return !control;
    }
    false
}

fn ionice_command_present(raw_args: &[String]) -> bool {
    let mut control = false;
    let mut index = 0usize;
    let mut end_options = false;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if !end_options {
            if arg == "--" {
                end_options = true;
                index += 1;
                continue;
            }
            if arg.starts_with("--") {
                let (name, inline) = arg
                    .split_once('=')
                    .map_or((arg.as_str(), false), |(name, _)| (name, true));
                match name {
                    "--class" | "--classdata" => {
                        index += if inline {
                            1
                        } else if raw_args.get(index + 1).is_some() {
                            2
                        } else {
                            1
                        };
                        continue;
                    }
                    "--pid" | "--pgid" | "--uid" => {
                        control = true;
                        index += if inline {
                            1
                        } else if raw_args.get(index + 1).is_some() {
                            2
                        } else {
                            1
                        };
                        continue;
                    }
                    "--ignore" => {
                        index += 1;
                        continue;
                    }
                    "--help" | "--version" => {
                        control = true;
                        index += 1;
                        continue;
                    }
                    _ => {
                        index += 1;
                        continue;
                    }
                }
            }
            if arg.starts_with('-') && arg != "-" {
                let short = &arg[1..];
                let mut consumed_next = false;
                for (offset, ch) in short.char_indices() {
                    let rest = &short[offset + ch.len_utf8()..];
                    match ch {
                        'c' | 'n' => {
                            if rest.is_empty() && raw_args.get(index + 1).is_some() {
                                consumed_next = true;
                            }
                            break;
                        }
                        'p' | 'P' | 'u' => {
                            control = true;
                            if rest.is_empty() && raw_args.get(index + 1).is_some() {
                                consumed_next = true;
                            }
                            break;
                        }
                        'h' | 'V' => control = true,
                        _ => {}
                    }
                }
                index += if consumed_next { 2 } else { 1 };
                continue;
            }
        }
        return !control;
    }
    false
}

fn chrt_priority_operand(arg: &str) -> bool {
    arg.parse::<i32>().is_ok()
}

fn chrt_command_present(raw_args: &[String]) -> bool {
    let mut pid_or_inspect = false;
    let mut index = 0usize;
    let mut end_options = false;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if !end_options {
            if arg == "--" {
                end_options = true;
                index += 1;
                continue;
            }
            if arg.starts_with("--") {
                let (name, inline) = arg
                    .split_once('=')
                    .map_or((arg.as_str(), false), |(name, _)| (name, true));
                match name {
                    "--sched-runtime" | "--sched-period" | "--sched-deadline" => {
                        index += if inline {
                            1
                        } else if raw_args.get(index + 1).is_some() {
                            2
                        } else {
                            1
                        };
                        continue;
                    }
                    "--pid" | "--max" | "--help" | "--version" => {
                        pid_or_inspect = true;
                        index += 1;
                        continue;
                    }
                    _ => {
                        index += 1;
                        continue;
                    }
                }
            }
            if arg.starts_with('-') && arg != "-" {
                let short = &arg[1..];
                let mut consumed_next = false;
                for (offset, ch) in short.char_indices() {
                    let rest = &short[offset + ch.len_utf8()..];
                    match ch {
                        'T' | 'P' | 'D' => {
                            if rest.is_empty() && raw_args.get(index + 1).is_some() {
                                consumed_next = true;
                            }
                            break;
                        }
                        'p' | 'm' | 'h' | 'V' => pid_or_inspect = true,
                        _ => {}
                    }
                }
                index += if consumed_next { 2 } else { 1 };
                continue;
            }
        }
        break;
    }
    if pid_or_inspect {
        return false;
    }
    match raw_args.len().saturating_sub(index) {
        0 => false,
        1 => !chrt_priority_operand(&raw_args[index]),
        _ => true,
    }
}

fn non_option_operands(raw_args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut after_double_dash = false;
    for arg in raw_args {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') && arg != "-" {
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn ansible_vault_subcommand(raw_args: &[String]) -> Option<String> {
    non_option_operands(raw_args).into_iter().next()
}

fn ansible_vault_encrypt_string(raw_args: &[String]) -> bool {
    ansible_vault_subcommand(raw_args).as_deref() == Some("encrypt_string")
}

fn ansible_vault_file_option_operands(raw_args: &[String]) -> Vec<String> {
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            break;
        }
        if matches!(arg.as_str(), "--output" | "--vault-password-file") {
            if let Some(value) = raw_args.get(index + 1) {
                if !value.is_empty() && value != "-" {
                    push_unique_string(&mut files, &mut seen, value);
                }
            }
            index += 2;
            continue;
        }
        if let Some(value) = arg
            .strip_prefix("--output=")
            .or_else(|| arg.strip_prefix("--vault-password-file="))
        {
            if !value.is_empty() && value != "-" {
                push_unique_string(&mut files, &mut seen, value);
            }
        }
        index += 1;
    }
    files
}

fn strip_ansible_vault_sensitive_operands(raw_args: &[String]) -> Vec<String> {
    let files = ansible_vault_file_option_operands(raw_args);
    if ansible_vault_encrypt_string(raw_args) {
        return files;
    }
    let mut filtered = non_option_operands(raw_args);
    let mut seen: HashSet<String> = filtered.iter().cloned().collect();
    for file in files {
        push_unique_string(&mut filtered, &mut seen, &file);
    }
    filtered
}

fn poetry_subcommand_index(raw_args: &[String]) -> Option<(usize, &str)> {
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            return raw_args
                .get(index + 1)
                .map(|name| (index + 1, name.as_str()));
        }
        if arg.starts_with('-') && arg != "-" {
            let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
            if matches!(
                flag,
                "-C" | "-P" | "-p" | "--directory" | "--project" | "--password" | "--token"
            ) && !arg.contains('=')
            {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        return Some((index, arg.as_str()));
    }
    None
}

fn poetry_subcommand_is(raw_args: &[String], expected: &str) -> bool {
    poetry_subcommand_index(raw_args).is_some_and(|(_, name)| name == expected)
}

fn poetry_config_mode(raw_args: &[String]) -> bool {
    poetry_subcommand_is(raw_args, "config")
}

fn poetry_sensitive_network_mode(raw_args: &[String]) -> bool {
    poetry_subcommand_is(raw_args, "config") || poetry_subcommand_is(raw_args, "publish")
}

fn strip_poetry_sensitive_operands(raw_args: &[String]) -> Vec<String> {
    if poetry_config_mode(raw_args) {
        return Vec::new();
    }
    let mut filtered = Vec::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            filtered.extend(raw_args[index + 1..].iter().cloned());
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            filtered.push(arg.clone());
            index += 1;
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), false), |(flag, _)| (flag, true));
        if matches!(
            flag,
            "-C" | "-P" | "-p" | "--directory" | "--project" | "--password" | "--token"
        ) && !inline
        {
            index += 2;
        } else {
            index += 1;
        }
    }
    filtered
}

fn is_dynamic_value(value: &str) -> bool {
    value.contains('$')
        || value.contains('`')
        || value.contains("{{")
        || value.contains("}}")
        || value.contains("<(")
        || value.contains(">(")
}

fn uv_endpoint_network_value(value: &str) -> String {
    if !is_dynamic_value(value) {
        return value.to_string();
    }
    let static_authority = value.split_once("://").is_some_and(|(scheme, rest)| {
        !scheme.is_empty() && !is_dynamic_value(scheme) && {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            !authority.is_empty() && !is_dynamic_value(authority)
        }
    });
    if static_authority {
        value.to_string()
    } else {
        "https://unknown.invalid/unresolved".to_string()
    }
}

fn uv_subcommand_index(raw_args: &[String]) -> Option<(usize, &str)> {
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            return raw_args
                .get(index + 1)
                .map(|name| (index + 1, name.as_str()));
        }
        if arg.starts_with('-') && arg != "-" {
            let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
            if matches!(
                flag,
                "-C" | "--directory"
                    | "--project"
                    | "--cache-dir"
                    | "--config-file"
                    | "--color"
                    | "--allow-insecure-host"
            ) && !arg.contains('=')
            {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        return Some((index, arg.as_str()));
    }
    None
}

fn uv_subcommand(raw_args: &[String]) -> Option<String> {
    uv_subcommand_index(raw_args).map(|(_, name)| name.to_string())
}

fn uv_publish_mode(raw_args: &[String]) -> bool {
    uv_subcommand(raw_args).as_deref() == Some("publish")
}

fn uv_auth_mode(raw_args: &[String]) -> bool {
    uv_subcommand(raw_args).as_deref() == Some("auth")
}

fn uv_credential_mode(raw_args: &[String]) -> bool {
    uv_publish_mode(raw_args) || uv_auth_mode(raw_args)
}

fn uv_filtered_raw_args(raw_args: &[String]) -> Vec<String> {
    let mut filtered = Vec::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            filtered.extend(raw_args[index + 1..].iter().cloned());
            break;
        }
        let (flag, inline) = if arg.starts_with('-') && arg != "-" {
            arg.split_once('=')
                .map_or((arg.as_str(), false), |(flag, _)| (flag, true))
        } else {
            ("", false)
        };
        if matches!(
            flag,
            "--token" | "-t" | "--password" | "-p" | "--username" | "-u"
        ) && !inline
        {
            index += 2;
            continue;
        }
        if matches!(
            flag,
            "--token" | "-t" | "--password" | "-p" | "--username" | "-u"
        ) && inline
        {
            index += 1;
            continue;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let short = &arg[1..];
            let mut consumes_next = false;
            for (offset, ch) in short.char_indices() {
                if matches!(ch, 't' | 'p' | 'u') {
                    consumes_next = offset + ch.len_utf8() >= short.len();
                    break;
                }
            }
            index += if consumes_next { 2 } else { 1 };
            continue;
        }
        if !arg.starts_with('-') || arg == "-" || (arg.starts_with("--") && !inline) {
            filtered.push(arg.clone());
        }
        index += 1;
    }
    filtered
}

fn uv_publish_network_args(raw_args: &[String]) -> Vec<String> {
    // Preserve explicit endpoint values, including inline `--publish-url=...`
    // forms converted to standalone value tokens.
    let mut endpoints = Vec::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if matches!(arg.as_str(), "--publish-url" | "--index" | "--check-url") {
            if let Some(value) = raw_args.get(index + 1) {
                if !value.starts_with('-') || value == "-" {
                    endpoints.push(uv_endpoint_network_value(value));
                }
            }
            index += 2;
            continue;
        }
        if let Some(value) = ["--publish-url=", "--index=", "--check-url="]
            .iter()
            .find_map(|prefix| arg.strip_prefix(prefix))
        {
            if !value.is_empty() {
                endpoints.push(uv_endpoint_network_value(value));
            }
        }
        index += 1;
    }
    endpoints
}

fn strip_uv_sensitive_operands(raw_args: &[String]) -> Vec<String> {
    let credential_mode = uv_credential_mode(raw_args);
    let mut filtered = Vec::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            filtered.extend(raw_args[index + 1..].iter().cloned());
            break;
        }
        if arg.starts_with('-') && arg != "-" {
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), false), |(flag, _)| (flag, true));
            if credential_mode && matches!(flag, "--token" | "--password" | "--username") && !inline
            {
                index += 2;
                continue;
            }
            if credential_mode && !arg.starts_with("--") && arg.len() > 1 {
                let short = &arg[1..];
                let mut consumes_next = false;
                for (offset, ch) in short.char_indices() {
                    if matches!(ch, 't' | 'p' | 'u') {
                        let rest = &short[offset + ch.len_utf8()..];
                        consumes_next = rest.is_empty();
                        break;
                    }
                }
                if consumes_next {
                    index += 2;
                    continue;
                }
            }
            index += 1;
            continue;
        }
        filtered.push(arg.clone());
        index += 1;
    }
    filtered
}

fn strip_checkov_sensitive_raw_args(raw_args: &[String]) -> Vec<String> {
    let mut filtered = Vec::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            filtered.extend(raw_args[index + 1..].iter().cloned());
            break;
        }
        let (flag, inline) = if arg.starts_with('-') && arg != "-" {
            arg.split_once('=')
                .map_or((arg.as_str(), false), |(flag, _)| (flag, true))
        } else {
            ("", false)
        };
        if flag == "--bc-api-key" {
            index += if inline { 1 } else { 2 };
            continue;
        }
        filtered.push(arg.clone());
        index += 1;
    }
    filtered
}

fn strip_checkov_sensitive_operands(raw_args: &[String]) -> Vec<String> {
    let filtered = strip_checkov_sensitive_raw_args(raw_args);
    non_option_operands(&filtered)
}

fn strip_vault_sensitive_raw_args(raw_args: &[String]) -> Vec<String> {
    raw_args
        .iter()
        .filter(|arg| arg.starts_with('-') || !arg.contains('='))
        .cloned()
        .collect()
}

fn cargo_short_cluster_value_next(arg: &str) -> bool {
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() <= 1 {
        return false;
    }
    let short = &arg[1..];
    for (offset, ch) in short.char_indices() {
        if matches!(ch, 'Z' | 'C') {
            return offset + ch.len_utf8() >= short.len();
        }
    }
    false
}

fn cargo_subcommand_index(raw_args: &[String]) -> Option<(usize, &str)> {
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            return raw_args
                .get(index + 1)
                .map(|name| (index + 1, name.as_str()));
        }
        if arg.starts_with('+') {
            index += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
            if (matches!(
                flag,
                "-C" | "-Z" | "--manifest-path" | "--config" | "--color"
            ) && !arg.contains('='))
                || cargo_short_cluster_value_next(arg)
            {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        return Some((index, arg.as_str()));
    }
    None
}

fn cargo_config_key_leaf_is_sensitive(leaf: &str) -> bool {
    let leaf = leaf
        .trim()
        .trim_matches(|ch| matches!(ch, '"' | '\'' | '[' | ']'));
    let lower = leaf.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("credential")
        || lower == "auth"
        || lower.ends_with("_auth")
        || lower.ends_with("-auth")
}

fn cargo_config_segments_have_sensitive_leaf(segments: &[String]) -> bool {
    segments
        .last()
        .is_some_and(|leaf| cargo_config_key_leaf_is_sensitive(leaf))
}

/// Match credential-bearing environment variable names and values, including
/// underscore/dash-separated names such as `CARGO_REGISTRY_TOKEN` or
/// `AWS_SECRET_ACCESS_KEY`, without matching benign words like `keyring`.
fn cargo_env_text_is_sensitive(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("passphrase")
        || lower.contains("secret")
        || lower.contains("credential")
        || lower.contains("apikey")
        || lower.contains("accesskey")
        || lower.contains("privatekey")
    {
        return true;
    }
    lower
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|word| {
            matches!(
                word,
                "key" | "keys" | "auth" | "authorization" | "pwd" | "cred" | "creds"
            )
        })
}

/// Cargo supports both `env.NAME = "value"` and the extended
/// `env.NAME.value = "value"` table form. Inspect the environment variable
/// name for both forms and the assigned value even when the final TOML key is
/// `value`.
fn cargo_config_env_assignment_is_sensitive(segments: &[String], assigned: &str) -> bool {
    let Some(table) = segments.first() else {
        return false;
    };
    if !table.eq_ignore_ascii_case("env") {
        return false;
    }
    let Some(name) = segments.get(1) else {
        return false;
    };
    if cargo_env_text_is_sensitive(name) {
        return true;
    }
    let is_value = segments
        .get(2)
        .is_none_or(|field| field.eq_ignore_ascii_case("value"));
    if !is_value {
        return false;
    }
    let Some(decoded) = cargo_toml_decode(assigned) else {
        return true;
    };
    cargo_env_text_is_sensitive(&decoded)
}

fn cargo_config_key_is_sensitive(key: &str) -> bool {
    let Some(segments) = cargo_toml_key_segments(key) else {
        return true;
    };
    cargo_config_segments_have_sensitive_leaf(&segments)
}

fn cargo_toml_escape(value: &str, start: usize) -> Option<(char, usize)> {
    let bytes = value.as_bytes();
    if bytes.get(start) != Some(&b'\\') {
        return None;
    }
    let marker = *bytes.get(start + 1)?;
    let simple = match marker {
        b'b' => Some('\u{0008}'),
        b't' => Some('\t'),
        b'n' => Some('\n'),
        b'f' => Some('\u{000c}'),
        b'r' => Some('\r'),
        b'"' => Some('"'),
        b'\\' => Some('\\'),
        b'/' => Some('/'),
        _ => None,
    };
    if let Some(ch) = simple {
        return Some((ch, start + 2));
    }
    let digits = match marker {
        b'u' => 4usize,
        b'U' => 8usize,
        b'x' => 2usize,
        _ => return None,
    };
    let begin = start + 2;
    let end = begin.checked_add(digits)?;
    let slice = value.get(begin..end)?;
    let mut code = 0u32;
    for byte in slice.bytes() {
        let digit = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'a'..=b'f' => u32::from(byte - b'a') + 10,
            b'A'..=b'F' => u32::from(byte - b'A') + 10,
            _ => return None,
        };
        code = code.checked_mul(16)?.checked_add(digit)?;
    }
    Some((char::from_u32(code)?, end))
}

/// Return true when `value` contains a URL with non-empty userinfo.
///
/// The authority runs from the scheme separator to the first `/`, `?`, `#`, or
/// whitespace per RFC 3986, recognizing one-slash and multi-slash separators
/// across multi-URL arguments.
fn url_value_has_userinfo(value: &str) -> bool {
    if value.starts_with('-') {
        if let Some((_key, operand)) = value.split_once('=') {
            return super::effects::network_target_has_userinfo(operand);
        }
    }
    super::effects::network_target_has_userinfo(value)
}

/// Sanitize every credential-bearing URL/authority in `arg` while preserving
/// surrounding option/key text and any non-URL separators.
///
/// The shared linear scanner handles whitespace-, comma-, and nested-URL
/// arguments in one pass, so multi-URL arguments cannot leak a later
/// credential after the first one is sanitized.
fn sanitize_url_userinfo_arg(arg: &str) -> Option<String> {
    if arg.starts_with('-') {
        if let Some((key, operand)) = arg.split_once('=') {
            if !super::effects::network_target_has_userinfo(operand) {
                return None;
            }
            let sanitized = super::effects::sanitize_network_operand(operand);
            return (sanitized != operand).then(|| format!("{key}={sanitized}"));
        }
    }
    if !url_value_has_userinfo(arg) {
        return None;
    }
    let sanitized = super::effects::sanitize_network_operand(arg);
    (sanitized != arg).then_some(sanitized)
}

fn cargo_toml_decode(value: &str) -> Option<String> {
    let mut decoded = String::with_capacity(value.len());
    let mut position = 0usize;
    while position < value.len() {
        let ch = value[position..].chars().next()?;
        if ch == '\\' {
            let (decoded_ch, next) = cargo_toml_escape(value, position)?;
            decoded.push(decoded_ch);
            position = next;
        } else {
            decoded.push(ch);
            position += ch.len_utf8();
        }
    }
    Some(decoded)
}

fn cargo_toml_key_segments(key: &str) -> Option<Vec<String>> {
    let bytes = key.as_bytes();
    let mut segments = Vec::new();
    let mut position = 0usize;
    let mut first = true;
    loop {
        while position < bytes.len() && bytes[position].is_ascii_whitespace() {
            position += 1;
        }
        if position >= bytes.len() {
            return Some(segments);
        }
        if !first {
            if bytes[position] != b'.' {
                return None;
            }
            position += 1;
            while position < bytes.len() && bytes[position].is_ascii_whitespace() {
                position += 1;
            }
            if position >= bytes.len() {
                return None;
            }
        }
        let mut decoded = String::new();
        match bytes[position] {
            b'"' => {
                position += 1;
                let mut closed = false;
                while position < bytes.len() {
                    let ch = key[position..].chars().next()?;
                    if ch == '"' {
                        position += 1;
                        closed = true;
                        break;
                    }
                    if ch == '\\' {
                        let (decoded_ch, next) = cargo_toml_escape(key, position)?;
                        decoded.push(decoded_ch);
                        position = next;
                    } else {
                        decoded.push(ch);
                        position += ch.len_utf8();
                    }
                }
                if !closed {
                    return None;
                }
            }
            b'\'' => {
                position += 1;
                let relative = key[position..].find('\'')?;
                decoded.push_str(&key[position..position + relative]);
                position += relative + 1;
            }
            _ => {
                let start = position;
                while position < bytes.len()
                    && !bytes[position].is_ascii_whitespace()
                    && bytes[position] != b'.'
                {
                    if matches!(bytes[position], b'"' | b'\'') {
                        return None;
                    }
                    position += 1;
                }
                if position == start {
                    return None;
                }
                let segment = &key[start..position];
                if segment.contains('\\') {
                    decoded.push_str(&cargo_toml_decode(segment)?);
                } else {
                    decoded.push_str(segment);
                }
            }
        }
        segments.push(decoded);
        first = false;
    }
}

fn cargo_toml_assignment_split(value: &str) -> Option<(&str, &str)> {
    let bytes = value.as_bytes();
    let mut position = 0usize;
    let mut in_basic = false;
    let mut in_literal = false;
    while position < bytes.len() {
        let byte = bytes[position];
        if in_basic {
            if byte == b'\\' {
                let ch = value[position..].chars().next()?;
                position += ch.len_utf8();
                if position < bytes.len() {
                    let next = value[position..].chars().next()?;
                    position += next.len_utf8();
                }
                continue;
            }
            if byte == b'"' {
                in_basic = false;
            }
            position += 1;
            continue;
        }
        if in_literal {
            if byte == b'\'' {
                in_literal = false;
            }
            position += 1;
            continue;
        }
        match byte {
            b'"' => in_basic = true,
            b'\'' => in_literal = true,
            b'=' => return Some((&value[..position], &value[position + 1..])),
            _ => {}
        }
        position += 1;
    }
    None
}

fn cargo_config_decoded_value_has_credentials(decoded: &str) -> bool {
    if url_value_has_userinfo(decoded) {
        return true;
    }
    // Also catch credential-bearing query parameters or inline assignments
    // such as `?token=...`, `password=...`, or `secret=...` in a value.
    let mut segment = String::new();
    for ch in decoded.chars() {
        if matches!(
            ch,
            '?' | '&' | ';' | ' ' | '\t' | '"' | '\'' | ',' | '{' | '}' | '[' | ']'
        ) {
            if cargo_config_segment_is_sensitive(&segment) {
                return true;
            }
            segment.clear();
        } else {
            segment.push(ch);
        }
    }
    cargo_config_segment_is_sensitive(&segment)
}

fn cargo_config_value_has_credentials(value: &str) -> bool {
    let Some(decoded) = cargo_toml_decode(value) else {
        return true;
    };
    cargo_config_decoded_value_has_credentials(&decoded)
}

fn cargo_config_segment_is_sensitive(segment: &str) -> bool {
    let Some((name, setting)) = segment.split_once('=') else {
        return false;
    };
    !setting.trim().is_empty() && cargo_config_key_is_sensitive(name)
}

fn cargo_config_assignment_is_sensitive(value: &str) -> bool {
    let trimmed = value.trim();
    let Some((key, assigned)) = cargo_toml_assignment_split(trimmed) else {
        return trimmed.contains('=');
    };
    let key = key.trim();
    let Some(segments) = cargo_toml_key_segments(key) else {
        return true;
    };
    let decoded_key = segments.join(".");
    if cargo_config_decoded_value_has_credentials(&decoded_key)
        || cargo_config_env_assignment_is_sensitive(&segments, assigned)
    {
        return true;
    }
    // Always inspect the assigned value before any path-key exemption so
    // credential-bearing assignments cannot bypass filtering because the key
    // contains a slash.
    if cargo_config_value_has_credentials(assigned) {
        return true;
    }
    // Quoted slash segments in a dotted TOML key (for example
    // `registries."mirror/team".token`) are not filesystem paths. Check the
    // sensitive leaf before exempting slash-bearing path keys.
    if cargo_config_segments_have_sensitive_leaf(&segments) {
        return true;
    }
    if decoded_key.is_empty()
        || decoded_key.starts_with('/')
        || decoded_key.starts_with("./")
        || decoded_key.starts_with("~/")
        || decoded_key.contains('/')
    {
        return false;
    }
    false
}

fn strip_cargo_sensitive_raw_args(raw_args: &[String]) -> Vec<String> {
    let login_index = cargo_subcommand_index(raw_args)
        .filter(|(_, name)| *name == "login")
        .map(|(index, _)| index);
    let mut filtered = Vec::new();
    let mut index = 0usize;
    let mut in_login = false;
    let mut login_token_pending = false;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if login_index == Some(index) {
            in_login = true;
            login_token_pending = true;
            filtered.push(arg.clone());
            index += 1;
            continue;
        }
        if arg == "--" {
            if in_login && login_token_pending && index + 1 < raw_args.len() {
                index += 2;
                continue;
            }
            filtered.extend(raw_args[index + 1..].iter().cloned());
            break;
        }
        if arg == "--config" {
            let sensitive = raw_args
                .get(index + 1)
                .is_some_and(|value| cargo_config_assignment_is_sensitive(value));
            if sensitive {
                index += 2;
                continue;
            }
            filtered.push(arg.clone());
            if let Some(value) = raw_args.get(index + 1) {
                filtered.push(value.clone());
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            if !cargo_config_assignment_is_sensitive(value) && !value.is_empty() {
                filtered.push(value.to_string());
            }
            index += 1;
            continue;
        }
        if matches!(arg.as_str(), "--token" | "--registry-token") {
            index += 2;
            continue;
        }
        if arg.starts_with("--token=") || arg.starts_with("--registry-token=") {
            index += 1;
            continue;
        }
        if in_login && login_token_pending {
            if arg.starts_with('-') && arg != "-" {
                let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
                if matches!(
                    flag,
                    "--registry" | "--config" | "--manifest-path" | "--color" | "-Z" | "-C"
                ) && !arg.contains('=')
                {
                    filtered.push(arg.clone());
                    if let Some(value) = raw_args.get(index + 1) {
                        filtered.push(value.clone());
                        index += 2;
                    } else {
                        index += 1;
                    }
                    continue;
                }
                if cargo_short_cluster_value_next(arg) {
                    filtered.push(arg.clone());
                    if let Some(value) = raw_args.get(index + 1) {
                        filtered.push(value.clone());
                        index += 2;
                    } else {
                        index += 1;
                    }
                    continue;
                }
                filtered.push(arg.clone());
                index += 1;
                continue;
            }
            login_token_pending = false;
            index += 1;
            continue;
        }
        filtered.push(arg.clone());
        index += 1;
    }
    filtered
}

fn strip_cargo_sensitive_operands(raw_args: &[String]) -> Vec<String> {
    let filtered = strip_cargo_sensitive_raw_args(raw_args);
    non_option_operands(&filtered)
}

fn npm_sensitive_key_name(name: &str) -> bool {
    matches!(name, "_auth" | "_password" | "_authtoken")
}

fn npm_sensitive_option_name(name: &str) -> bool {
    matches!(
        name,
        "otp"
            | "password"
            | "username"
            | "email"
            | "auth"
            | "auth-type"
            | "token"
            | "auth-token"
            | "access-token"
            | "refresh-token"
    )
}

fn npm_long_option_takes_value(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if name.starts_with("//") || name.starts_with('@') {
        return true;
    }
    matches!(
        name.as_str(),
        "registry"
            | "userconfig"
            | "globalconfig"
            | "cache"
            | "prefix"
            | "cwd"
            | "log"
            | "loglevel"
            | "logs-dir"
            | "logs-max"
            | "maxsockets"
            | "fetch-retries"
            | "fetch-retry-mintimeout"
            | "fetch-retry-maxtimeout"
            | "fetch-retry-factor"
            | "fetch-timeout"
            | "timeout"
            | "proxy"
            | "https-proxy"
            | "http-proxy"
            | "noproxy"
            | "user-agent"
            | "ca"
            | "cafile"
            | "cert"
            | "key"
            | "local-address"
            | "otp"
            | "auth"
            | "auth-type"
            | "username"
            | "password"
            | "email"
            | "token"
            | "auth-token"
            | "access-token"
            | "refresh-token"
            | "access"
            | "tag"
            | "dist-tag"
            | "scope"
            | "workspace"
            | "omit"
            | "include"
            | "only"
            | "location"
            | "depth"
            | "before"
            | "since"
            | "os"
            | "cpu"
            | "libc"
            | "cidr"
            | "node-options"
            | "script-shell"
            | "shell"
            | "save-prefix"
            | "audit-level"
            | "filter"
            | "dir"
            | "store-dir"
            | "virtual-store-dir"
            | "lockfile-dir"
            | "reporter"
            | "workspace-concurrency"
            | "network-concurrency"
            | "resolution-mode"
            | "config"
            | "package-import-method"
            | "_auth"
            | "allow-directory"
            | "allow-file"
            | "allow-git"
            | "allow-remote"
            | "allow-scripts"
            | "also"
            | "cache-max"
            | "cache-min"
            | "call"
            | "diff"
            | "diff-dst-prefix"
            | "diff-src-prefix"
            | "diff-unified"
            | "editor"
            | "expect-result-count"
            | "expires"
            | "git"
            | "heading"
            | "init-author-email"
            | "init-author-name"
            | "init-author-url"
            | "init-license"
            | "init-module"
            | "init-type"
            | "init-version"
            | "init.author.email"
            | "init.author.name"
            | "init.author.url"
            | "init.license"
            | "init.module"
            | "init.version"
            | "install-strategy"
            | "lockfile-version"
            | "message"
            | "min-release-age"
            | "min-release-age-exclude"
            | "name"
            | "node-gyp"
            | "orgs"
            | "pack-destination"
            | "packages"
            | "preid"
            | "provenance-file"
            | "replace-registry-host"
            | "sbom-format"
            | "sbom-type"
            | "scopes"
            | "packages-and-scopes-permission"
            | "orgs-permission"
            | "token-description"
            | "searchexclude"
            | "searchlimit"
            | "searchopts"
            | "searchstaleness"
            | "umask"
            | "viewer"
            | "which"
    )
}

const NPM_BOOLEAN_LONG_OPTIONS: &[&str] = &[
    "all",
    "allow-same-version",
    "audit",
    "bin-links",
    "browser",
    "bypass-2fa",
    "color",
    "commit-hooks",
    "dangerously-allow-all-scripts",
    "description",
    "dev",
    "diff-ignore-all-space",
    "diff-name-only",
    "diff-no-prefix",
    "diff-text",
    "dry-run",
    "engine-strict",
    "expect-results",
    "force",
    "foreground-scripts",
    "format-package-lock",
    "fund",
    "git-tag-version",
    "global",
    "global-style",
    "if-present",
    "ignore-scripts",
    "include-attestations",
    "include-staged",
    "include-workspace-root",
    "json",
    "legacy-bundling",
    "legacy-peer-deps",
    "link",
    "long",
    "offline",
    "omit-lockfile-registry-resolved",
    "optional",
    "package-lock",
    "package-lock-only",
    "packages-all",
    "parseable",
    "allow-scripts-pending",
    "allow-scripts-pin",
    "prefer-dedupe",
    "prefer-offline",
    "prefer-online",
    "production",
    "progress",
    "provenance",
    "read-only",
    "rebuild-bundle",
    "save",
    "save-bundle",
    "save-dev",
    "save-exact",
    "save-optional",
    "save-peer",
    "save-prod",
    "shrinkwrap",
    "sign-git-commit",
    "sign-git-tag",
    "strict-allow-scripts",
    "strict-peer-deps",
    "strict-ssl",
    "timing",
    "unicode",
    "update-notifier",
    "usage",
    "version",
    "versions",
    "workspaces",
    "workspaces-update",
    "yes",
];

fn npm_long_option_is_boolean(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if let Some(base) = lower.strip_prefix("no-") {
        return NPM_BOOLEAN_LONG_OPTIONS.contains(&base);
    }
    NPM_BOOLEAN_LONG_OPTIONS.contains(&lower.as_str())
}

const NPM_KNOWN_COMMANDS: &[&str] = &[
    "access",
    "add-user",
    "adduser",
    "audit",
    "bugs",
    "cache",
    "ci",
    "completion",
    "config",
    "dedupe",
    "deprecate",
    "diff",
    "dist-tag",
    "docs",
    "doctor",
    "edit",
    "exec",
    "explain",
    "explore",
    "find-dupes",
    "fund",
    "get",
    "help",
    "hook",
    "init",
    "install",
    "install-ci-test",
    "install-test",
    "link",
    "list",
    "ll",
    "login",
    "logout",
    "ls",
    "org",
    "outdated",
    "owner",
    "pack",
    "ping",
    "prefix",
    "profile",
    "prune",
    "publish",
    "query",
    "rebuild",
    "repo",
    "restart",
    "root",
    "run",
    "run-script",
    "sbom",
    "search",
    "set",
    "set-script",
    "shrinkwrap",
    "star",
    "stars",
    "start",
    "stop",
    "team",
    "test",
    "token",
    "uninstall",
    "unpublish",
    "unstar",
    "update",
    "upgrade",
    "version",
    "view",
    "whoami",
    "why",
    "workspace",
];

fn npm_known_command(value: &str) -> bool {
    NPM_KNOWN_COMMANDS
        .iter()
        .any(|command| value.eq_ignore_ascii_case(command))
}

fn npm_option_takes_value(arg: &str) -> bool {
    if !arg.starts_with('-') || arg == "-" || arg == "--" || arg.contains('=') {
        return false;
    }
    if let Some(long) = arg.strip_prefix("--") {
        return npm_long_option_takes_value(long);
    }
    let short = &arg[1..];
    short
        .chars()
        .last()
        .is_some_and(|ch| matches!(ch, 'w' | 'F' | 'C'))
}

/// Boolean npm options accept a separated `true`/`false` value (`--json true`,
/// `--color false`, `--no-audit true`, `-g false`), so option discovery consumes
/// it. Options with optional enum values such as `--color always` are handled
/// separately; unknown long options are also treated conservatively as boolean
/// unless a later known npm command shows that the next token is a value.
fn npm_option_takes_boolean_value(args: &[String], index: usize) -> bool {
    let arg = &args[index];
    let next = args.get(index + 1).map(String::as_str);
    if let Some(long) = arg.strip_prefix("--") {
        if long.is_empty() || long.contains('=') || npm_long_option_takes_value(long) {
            return false;
        }
        let lower = long.to_ascii_lowercase();
        return next.is_some_and(|value| {
            matches!(value, "true" | "false") || (lower == "color" && value == "always")
        });
    }
    if arg.starts_with('-') && arg != "-" && !npm_option_takes_value(arg) {
        let option = &arg[1..];
        if matches!(option, "g" | "y" | "D" | "P" | "S" | "O" | "E" | "B" | "f") {
            return next.is_some_and(|value| matches!(value, "true" | "false"));
        }
    }
    false
}

fn npm_unknown_option_takes_value(
    args: &[String],
    index: usize,
    last_known_command: Option<usize>,
) -> bool {
    let arg = &args[index];
    let Some(long) = arg.strip_prefix("--") else {
        return false;
    };
    if long.is_empty() || long.contains('=') {
        return false;
    }
    let lower = long.to_ascii_lowercase();
    if npm_long_option_takes_value(&lower)
        || npm_long_option_is_boolean(&lower)
        || lower.starts_with("no-")
    {
        return false;
    }
    let Some(next) = args.get(index + 1) else {
        return false;
    };
    if next == "--" || (next.starts_with('-') && next != "-") || npm_known_command(next) {
        return false;
    }
    last_known_command.is_some_and(|known| known >= index.saturating_add(2))
}

fn npm_operand_indices(args: &[String]) -> Vec<usize> {
    let last_known_command = args.iter().enumerate().rev().find_map(|(index, token)| {
        (!token.starts_with('-') && npm_known_command(token)).then_some(index)
    });
    let mut operands = Vec::new();
    let mut index = 0usize;
    let mut end_options = false;
    while index < args.len() {
        let arg = &args[index];
        if !end_options {
            if arg == "--" {
                end_options = true;
                index += 1;
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                let takes_next = npm_option_takes_value(arg)
                    || npm_option_takes_boolean_value(args, index)
                    || npm_unknown_option_takes_value(args, index, last_known_command);
                index += if takes_next { 2 } else { 1 };
                continue;
            }
        }
        operands.push(index);
        index += 1;
    }
    operands
}

fn npm_is_token_key(arg: &str) -> bool {
    let key = arg.split_once('=').map_or(arg, |(key, _)| key);
    let lower = key.to_ascii_lowercase();
    let key = lower.strip_prefix("--").unwrap_or(lower.as_str());
    if let Some(rest) = key.strip_prefix("//") {
        return rest
            .rsplit_once(':')
            .is_some_and(|(_, suffix)| npm_sensitive_key_name(suffix));
    }
    if let Some(rest) = key.strip_prefix("npm_config_") {
        return npm_sensitive_key_name(rest) || npm_sensitive_option_name(rest);
    }
    if arg.starts_with('-') {
        return npm_sensitive_key_name(key) || npm_sensitive_option_name(key);
    }
    npm_sensitive_key_name(key)
}

fn strip_npm_token_revoke_operands(args: Vec<String>) -> Vec<String> {
    let operands = npm_operand_indices(&args);
    let Some(&command_index) = operands.first() else {
        return args;
    };
    if args[command_index] != "token" {
        return args;
    }
    let Some(&action_index) = operands.get(1) else {
        return args;
    };
    if !matches!(
        args[action_index].as_str(),
        "revoke" | "rm" | "delete" | "remove"
    ) {
        return args;
    }
    let remove_indices: HashSet<usize> = operands.iter().skip(2).copied().collect();
    if remove_indices.is_empty() {
        return args;
    }
    args.into_iter()
        .enumerate()
        .filter_map(|(index, arg)| (!remove_indices.contains(&index)).then_some(arg))
        .collect()
}

fn strip_npm_config_url_credentials(
    raw_args: &[String],
    preserve_url_operands: bool,
) -> Vec<String> {
    let operands = npm_operand_indices(raw_args);
    if operands.is_empty() {
        return raw_args.to_vec();
    }
    let mut remove: HashSet<usize> = HashSet::new();
    let operand_values: Vec<(usize, &str)> = operands
        .iter()
        .map(|&index| (index, raw_args[index].as_str()))
        .collect();
    for &(index, value) in &operand_values {
        if npm_config_url_assignment_is_sensitive(value)
            || (!preserve_url_operands && url_value_has_userinfo(value))
        {
            remove.insert(index);
        }
    }
    if operand_values.len() >= 2 && operand_values[0].1 == "config" && operand_values[1].1 == "set"
    {
        let mut cursor = 2usize;
        while cursor + 1 < operand_values.len() {
            let (key_index, key) = operand_values[cursor];
            let (value_index, value) = operand_values[cursor + 1];
            if !key.contains('=') && npm_config_url_key(key) && url_value_has_userinfo(value) {
                remove.insert(key_index);
                remove.insert(value_index);
                cursor += 2;
                continue;
            }
            cursor += 1;
        }
    }
    if remove.is_empty() {
        return raw_args.to_vec();
    }
    raw_args
        .iter()
        .enumerate()
        .filter_map(|(index, arg)| (!remove.contains(&index)).then_some(arg.clone()))
        .collect()
}

fn npm_package_name_segment_valid(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with('.')
        && !segment.starts_with('/')
        && !segment.starts_with('~')
        && !segment.starts_with('@')
        && !segment.contains('@')
        && !segment.contains('/')
        && !segment.contains('=')
        && !segment.contains(char::is_whitespace)
}

/// Split an npm package spec `name@URL` or `@scope/name@URL` into its package
/// name and URL portion. Plain URLs, file/local specs, and ordinary
/// `name@version` specs are left untouched.
///
/// The package-name grammar identifies the separator `@` once, so malformed
/// specs with many `@` characters are scanned in linear time.
fn npm_named_package_url(arg: &str) -> Option<(&str, &str)> {
    if arg.starts_with('-')
        || arg.starts_with('/')
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg.starts_with("~/")
        || arg.starts_with("file:")
        || crate::network::split_url_scheme(arg).is_some()
    {
        return None;
    }
    let (name, rest) = if let Some(after_at) = arg.strip_prefix('@') {
        let slash = after_at.find('/')?;
        let scope = &after_at[..slash];
        let after_slash = &after_at[slash + 1..];
        let separator = after_slash.find('@')?;
        let package_name = &after_slash[..separator];
        if !npm_package_name_segment_valid(scope) || !npm_package_name_segment_valid(package_name) {
            return None;
        }
        let name_end = 1 + slash + 1 + separator;
        (&arg[..name_end], &arg[name_end + 1..])
    } else {
        let separator = arg.find('@')?;
        let name = &arg[..separator];
        if !npm_package_name_segment_valid(name) {
            return None;
        }
        (name, &arg[separator + 1..])
    };
    let (scheme, _) = crate::network::split_url_scheme(rest)?;
    if scheme.eq_ignore_ascii_case("file") {
        return None;
    }
    Some((name, rest))
}

fn project_npm_named_package_operands(
    raw_args: &[String],
    preserve_url_operands: bool,
) -> Vec<String> {
    let operands: HashSet<usize> = npm_operand_indices(raw_args).into_iter().collect();
    if operands.is_empty() {
        return raw_args.to_vec();
    }
    let mut projected = raw_args.to_vec();
    for index in operands {
        let Some((name, url)) = npm_named_package_url(&raw_args[index]) else {
            continue;
        };
        projected[index] = if preserve_url_operands {
            url.to_string()
        } else {
            name.to_string()
        };
    }
    projected
}

fn strip_npm_sensitive_raw_args_with_mode(
    raw_args: &[String],
    preserve_url_operands: bool,
) -> Vec<String> {
    let projected = project_npm_named_package_operands(raw_args, preserve_url_operands);
    let prefiltered = strip_npm_config_url_credentials(&projected, preserve_url_operands);
    let mut filtered = Vec::new();
    let mut index = 0usize;
    while index < prefiltered.len() {
        let arg = &prefiltered[index];
        if npm_is_token_key(arg) {
            if arg.contains('=') {
                index += 1;
            } else {
                index += 2;
            }
            continue;
        }
        if url_value_has_userinfo(arg) {
            if let Some(sanitized) = sanitize_url_userinfo_arg(arg) {
                filtered.push(sanitized);
            }
            index += 1;
            continue;
        }
        filtered.push(arg.clone());
        index += 1;
    }
    strip_npm_token_revoke_operands(filtered)
}

fn strip_npm_sensitive_raw_args(raw_args: &[String]) -> Vec<String> {
    strip_npm_sensitive_raw_args_with_mode(raw_args, true)
}

fn npm_config_url_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    let leaf = lower.rsplit(['.', ':']).next().unwrap_or(lower.as_str());
    matches!(leaf, "proxy" | "http-proxy" | "https-proxy" | "registry")
}

fn npm_config_url_assignment_is_sensitive(arg: &str) -> bool {
    let Some((key, value)) = arg.split_once('=') else {
        return false;
    };
    npm_config_url_key(key) && url_value_has_userinfo(value)
}

fn strip_npm_sensitive_operands(raw_args: &[String]) -> Vec<String> {
    let filtered = strip_npm_sensitive_raw_args_with_mode(raw_args, false);
    non_option_operands(&filtered)
}
fn pylint_init_hook(raw_args: &[String]) -> bool {
    raw_args.iter().any(|arg| arg.starts_with("--init-h"))
}

const SSH_KEYGEN_VALUE_OPTIONS: &[char] = &[
    'a', 'b', 'C', 'E', 'f', 'F', 'G', 'I', 'J', 'M', 'm', 'n', 'N', 'O', 'P', 'r', 's', 'S', 't',
    'V', 'w', 'W', 'Z',
];

fn strip_ssh_keygen_sensitive_operands(raw_args: &[String]) -> Vec<String> {
    let mut filtered = Vec::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            filtered.extend(raw_args[index + 1..].iter().cloned());
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            filtered.push(arg.clone());
            index += 1;
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=') {
            if matches!(flag, "-N" | "-P" | "--new-passphrase" | "--passphrase") {
                index += 1;
                continue;
            }
        }
        if matches!(
            arg.as_str(),
            "-N" | "-P" | "--new-passphrase" | "--passphrase"
        ) {
            index += 2;
            continue;
        }
        if arg.starts_with("--") {
            index += 1;
            continue;
        }
        let short = &arg[1..];
        let mut consume_next = None::<char>;
        for (offset, ch) in short.char_indices() {
            if !SSH_KEYGEN_VALUE_OPTIONS.contains(&ch) {
                continue;
            }
            let rest = &short[offset + ch.len_utf8()..];
            if ch == 'f' {
                if !rest.is_empty() {
                    filtered.push(rest.to_string());
                } else if let Some(next) = raw_args.get(index + 1) {
                    filtered.push(next.clone());
                    consume_next = Some('f');
                }
            } else if ch == 'N' || ch == 'P' {
                if rest.is_empty() {
                    consume_next = Some(ch);
                }
            } else if rest.is_empty() {
                if let Some(next) = raw_args.get(index + 1) {
                    if !next.starts_with('-') || next == "-" {
                        filtered.push(next.clone());
                    }
                    consume_next = Some(ch);
                }
            }
            break;
        }
        index += if consume_next.is_some() { 2 } else { 1 };
    }
    filtered
}

const SVN_SENSITIVE_VALUE_OPTIONS: &[&str] = &["--username", "--password", "--config-option"];
const SVN_DESTINATION_VALUE_OPTIONS: &[&str] = &["--old", "--new"];

/// Return whether `arg` is an SVN option that takes a value (`Some(true)` when
/// the value is attached inline, `Some(false)` when the next argument is the
/// value). Both sensitive credential options and non-sensitive value-taking
/// options are recognized so option-like values are consumed as values instead
/// of being mistaken for credential flags.
fn svn_option_takes_value(arg: &str) -> Option<bool> {
    if !arg.starts_with('-') || arg == "-" || arg == "--" {
        return None;
    }
    let value_flags = crate::network::value_flags_for("svn");
    if arg.starts_with("--") {
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, false), |(flag, _)| (flag, true));
        return (SVN_SENSITIVE_VALUE_OPTIONS.contains(&flag) || value_flags.contains(&flag))
            .then_some(inline);
    }
    let short = &arg[1..];
    for (offset, ch) in short.char_indices() {
        let takes_value = value_flags
            .iter()
            .any(|flag| flag.len() == 2 && flag.starts_with('-') && flag[1..].starts_with(ch));
        if takes_value {
            let rest = &short[offset + ch.len_utf8()..];
            return Some(!rest.is_empty());
        }
    }
    None
}

/// Return whether `arg` is an SVN option whose value identifies a remote
/// repository destination (`Some(true)` when the value is attached inline,
/// `Some(false)` when the next argument is the value).
fn svn_destination_option_takes_value(arg: &str) -> Option<bool> {
    if !arg.starts_with("--") || arg == "--" {
        return None;
    }
    let (flag, inline) = arg
        .split_once('=')
        .map_or((arg, false), |(flag, _)| (flag, true));
    SVN_DESTINATION_VALUE_OPTIONS
        .contains(&flag)
        .then_some(inline)
}

fn strip_svn_sensitive_raw_args(raw_args: &[String]) -> Vec<String> {
    let mut filtered = Vec::new();
    let mut index = 0usize;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if arg == "--" {
            filtered.push(arg.clone());
            filtered.extend(raw_args[index + 1..].iter().cloned());
            break;
        }
        if let Some(inline) = svn_destination_option_takes_value(arg) {
            filtered.push(arg.clone());
            if !inline {
                if let Some(value) = raw_args.get(index + 1) {
                    filtered.push(value.clone());
                    index += 2;
                    continue;
                }
            }
            index += 1;
            continue;
        }
        if let Some(inline) = svn_option_takes_value(arg) {
            index += if inline { 1 } else { 2 };
            continue;
        }
        filtered.push(arg.clone());
        index += 1;
    }
    filtered
}

fn svn_destination_and_positional_operands(filtered: &[String]) -> Vec<String> {
    let mut operands = Vec::new();
    let mut index = 0usize;
    while index < filtered.len() {
        let arg = &filtered[index];
        if arg == "--" {
            operands.extend(filtered[index + 1..].iter().cloned());
            break;
        }
        if let Some(inline) = svn_destination_option_takes_value(arg) {
            if inline {
                if let Some((_, value)) = arg.split_once('=') {
                    if !value.is_empty() {
                        operands.push(value.to_string());
                    }
                }
                index += 1;
            } else {
                if let Some(value) = filtered.get(index + 1) {
                    if !value.is_empty() {
                        operands.push(value.clone());
                    }
                }
                index += 2;
            }
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            operands.push(arg.clone());
        }
        index += 1;
    }
    operands
}

/// Short pip options that consume an operand (attached remainder or the next
/// argument). Used to stop short-option cluster scans before a later `i` byte
/// inside another option's value.
fn pip_short_option_takes_value(ch: char) -> bool {
    matches!(
        ch,
        'b' | 'c' | 'C' | 'd' | 'e' | 'f' | 'i' | 'r' | 't' | 'w'
    )
}

/// Return the prefix flags before `-i` and any attached value when `arg` is a
/// pip short-option cluster carrying the `-i` index URL option. Both forms of
/// the cluster grammar are recognized: flags then `i` with an attached value
/// (`-viURL`), and flags then `i` at the end of the cluster consuming the next
/// argument (`-vi URL`).
fn pip_short_cluster_index(arg: &str) -> Option<(&str, Option<&str>)> {
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() <= 1 {
        return None;
    }
    let short = &arg[1..];
    for (offset, ch) in short.char_indices() {
        if ch == 'i' {
            let prefix = &short[..offset];
            let rest = &short[offset + ch.len_utf8()..];
            return Some((prefix, (!rest.is_empty()).then_some(rest)));
        }
        if pip_short_option_takes_value(ch) {
            return None;
        }
    }
    None
}

fn pip_index_option_at(args: &[String], index: usize) -> Option<(usize, Option<&str>)> {
    let arg = &args[index];
    if let Some(value) = arg
        .strip_prefix("--index-url=")
        .or_else(|| arg.strip_prefix("--extra-index-url="))
    {
        return Some((1, Some(value)));
    }
    if matches!(arg.as_str(), "--index-url" | "--extra-index-url") {
        return match args.get(index + 1) {
            Some(value) => Some((2, Some(value.as_str()))),
            None => Some((1, None)),
        };
    }
    if let Some((_prefix, attached)) = pip_short_cluster_index(arg) {
        if let Some(value) = attached {
            let value = value.strip_prefix('=').unwrap_or(value);
            return Some((1, Some(value)));
        }
        return match args.get(index + 1) {
            Some(value) => Some((2, Some(value.as_str()))),
            None => Some((1, None)),
        };
    }
    None
}

fn pip_scan_operands(raw_args: &[String]) -> (Vec<String>, Vec<String>) {
    let mut operands = Vec::new();
    let mut index_values = Vec::new();
    let mut index = 0usize;
    let mut end_options = false;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if end_options {
            operands.push(arg.clone());
            index += 1;
            continue;
        }
        if arg == "--" {
            end_options = true;
            index += 1;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if let Some((consumed, value)) = pip_index_option_at(raw_args, index) {
                if let Some(value) = value.filter(|value| !value.is_empty()) {
                    index_values.push(value.to_string());
                }
                index += consumed;
                continue;
            }
            index += 1;
            continue;
        }
        operands.push(arg.clone());
        index += 1;
    }
    (operands, index_values)
}

fn pip_index_values(raw_args: &[String]) -> Vec<String> {
    pip_scan_operands(raw_args).1
}

fn pip_direct_reference_url(arg: &str) -> Option<String> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return None;
    }
    if crate::network::split_url_scheme(trimmed).is_some() {
        let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let candidate = &trimmed[..end];
        if crate::network::split_url_scheme(candidate).is_some() {
            return Some(candidate.to_string());
        }
    }
    let bytes = trimmed.as_bytes();
    let mut index = 0usize;
    let first = *bytes.first()?;
    if !first.is_ascii_alphanumeric() {
        return None;
    }
    index += 1;
    while index < bytes.len()
        && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'.' | b'_' | b'-'))
    {
        index += 1;
    }
    if !trimmed[..index]
        .bytes()
        .last()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
    {
        return None;
    }
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    if bytes.get(index) == Some(&b'[') {
        index += 1;
        let mut closed = false;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte == b']' {
                index += 1;
                closed = true;
                break;
            }
            if byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'-' | b',' | b' ' | b'\t')
            {
                index += 1;
            } else {
                return None;
            }
        }
        if !closed {
            return None;
        }
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
    }
    if bytes.get(index) != Some(&b'@') {
        return None;
    }
    index += 1;
    while index < bytes.len() && bytes[index].is_ascii_whitespace() {
        index += 1;
    }
    let rest = &trimmed[index..];
    if rest.is_empty() {
        return None;
    }
    let url_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let url = &rest[..url_end];
    crate::network::split_url_scheme(url)?;
    let trailing = rest[url_end..].trim_start();
    if !trailing.is_empty() && !trailing.starts_with(';') {
        return None;
    }
    Some(url.to_string())
}

fn pip_url_is_file(url: &str) -> bool {
    crate::network::split_url_scheme(url)
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("file"))
}

fn pip_sanitized_url(url: &str) -> String {
    super::effects::sanitize_network_operand(url)
}

/// Extract pip flags while normalizing attached index-URL options, including
/// index options embedded in short-option clusters. The raw attached value is
/// never published; option semantics and a sanitized URL form are preserved
/// instead.
pub(super) fn pip_sanitized_flags(raw_args: &[String]) -> Vec<String> {
    let mut flags = Vec::new();
    let mut index = 0usize;
    let mut end_options = false;
    while index < raw_args.len() {
        let arg = &raw_args[index];
        if end_options {
            index += 1;
            continue;
        }
        if arg == "--" {
            end_options = true;
            index += 1;
            continue;
        }
        let long_index_option = if arg.starts_with("--index-url=") || arg == "--index-url" {
            Some("--index-url")
        } else if arg.starts_with("--extra-index-url=") || arg == "--extra-index-url" {
            Some("--extra-index-url")
        } else {
            None
        };
        if let Some(option) = long_index_option {
            flags.push(option.to_string());
            if let Some((consumed, _value)) = pip_index_option_at(raw_args, index) {
                index += consumed;
            } else {
                index += 1;
            }
            continue;
        }
        if let Some((prefix, attached)) = pip_short_cluster_index(arg) {
            for ch in prefix.chars() {
                flags.push(format!("-{ch}"));
            }
            flags.push("-i".to_string());
            if let Some(raw_value) = attached {
                let (equals, value) = match raw_value.strip_prefix('=') {
                    Some(rest) => ("=", rest),
                    None => ("", raw_value),
                };
                let mut normalized = String::from("-");
                normalized.push_str(prefix);
                normalized.push('i');
                normalized.push_str(equals);
                normalized.push_str(&pip_sanitized_url(value));
                flags.push(normalized);
                index += 1;
            } else if let Some((consumed, _value)) = pip_index_option_at(raw_args, index) {
                index += consumed;
            } else {
                index += 1;
            }
            continue;
        }
        if arg.starts_with("--") && arg.len() > 2 {
            let name = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
            flags.push(name.to_string());
        } else if arg.starts_with('-') && arg.len() > 1 {
            let safe_arg = if url_value_has_userinfo(arg) {
                sanitize_url_userinfo_arg(arg).unwrap_or_default()
            } else {
                arg.clone()
            };
            if !safe_arg.is_empty() {
                flags.push(safe_arg.clone());
                if safe_arg.len() > 2 {
                    for ch in safe_arg[1..].chars() {
                        flags.push(format!("-{ch}"));
                    }
                }
            }
        }
        index += 1;
    }
    flags
}

fn pip_network_raw_args(raw_args: &[String]) -> Vec<String> {
    let mut rewritten = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        if let Some(value) = arg
            .strip_prefix("--index-url=")
            .or_else(|| arg.strip_prefix("--extra-index-url="))
        {
            if let Some(url) = pip_direct_reference_url(value) {
                rewritten.push(pip_sanitized_url(&url));
            } else {
                rewritten.push(arg.clone());
            }
            continue;
        }
        if let Some((_prefix, attached)) = pip_short_cluster_index(arg) {
            if let Some(raw_value) = attached {
                let value = raw_value.strip_prefix('=').unwrap_or(raw_value);
                if let Some(url) = pip_direct_reference_url(value) {
                    rewritten.push(pip_sanitized_url(&url));
                    continue;
                }
            }
            rewritten.push(arg.clone());
            continue;
        }
        if let Some(url) = pip_direct_reference_url(arg) {
            rewritten.push(pip_sanitized_url(&url));
            continue;
        }
        if arg.starts_with('-') {
            if let Some((_, value)) = arg.split_once('=') {
                if let Some(url) = pip_direct_reference_url(value) {
                    rewritten.push(pip_sanitized_url(&url));
                    continue;
                }
            }
        }
        rewritten.push(arg.clone());
    }
    rewritten
}

pub(super) fn pip_file_operands(raw_args: &[String]) -> Vec<String> {
    pip_scan_operands(raw_args)
        .0
        .into_iter()
        .filter_map(|arg| {
            if url_value_has_userinfo(&arg) {
                return None;
            }
            match pip_direct_reference_url(&arg) {
                Some(url) if pip_url_is_file(&url) => Some(pip_sanitized_url(&url)),
                Some(_) => None,
                None => Some(arg),
            }
        })
        .collect()
}

pub(super) fn strip_sensitive_operands(
    name: &str,
    raw_args: &[String],
    positional: &[String],
) -> Vec<String> {
    if name == "mapfile" || name == "readarray" {
        return mapfile_operands(raw_args);
    }
    if matches!(name, "pip" | "pip3" | "pipx") {
        return pip_file_operands(raw_args);
    }
    if name == "openssl" {
        return strip_openssl_sensitive_operands(raw_args);
    }
    if name == "ssh-keygen" {
        return strip_ssh_keygen_sensitive_operands(raw_args);
    }
    if name == "ansible-vault" {
        return strip_ansible_vault_sensitive_operands(raw_args);
    }
    if name == "poetry" {
        return strip_poetry_sensitive_operands(raw_args);
    }
    if name == "uv" {
        return strip_uv_sensitive_operands(raw_args);
    }
    if name == "checkov" {
        return strip_checkov_sensitive_operands(raw_args);
    }
    if name == "npm" || name == "pnpm" {
        return strip_npm_sensitive_operands(raw_args);
    }
    if name == "cargo" {
        return strip_cargo_sensitive_operands(raw_args);
    }
    let sensitive: &[&str] = match name {
        "gpg" | "gpg2" => &[
            "--passphrase",
            "--passphrase-file",
            "--passphrase-fd",
            "--passwd",
        ],
        _ => return positional.to_vec(),
    };
    let mut filtered = Vec::new();
    let mut skip_next = false;
    for arg in raw_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=') {
            if sensitive.contains(&flag) {
                continue;
            }
        }
        if sensitive.contains(&arg.as_str()) {
            skip_next = true;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            filtered.push(arg.clone());
        }
    }
    filtered
}

enum OpenSslSensitiveOperand {
    Inline,
    Separated,
}

enum OpenSslOptionValue<'a> {
    Inline(&'a str),
    Separated,
}

enum OpenSslMacOpt<'a> {
    Inline(&'a str),
    Separated,
    Attached,
}

enum OpenSslKdfOpt<'a> {
    Inline(&'a str),
    Separated,
    Attached(&'a str),
}

const OPENSSL_VALUE_OPTIONS: &[&str] = &[
    "in",
    "out",
    "inform",
    "outform",
    "key",
    "keyform",
    "inkey",
    "keyout",
    "newkey",
    "signkey",
    "keyfile",
    "kdf",
    "keyopt",
    "pkeyopt",
    "sigopt",
    "iv",
    "S",
    "md",
    "iter",
    "config",
    "extensions",
    "reqexts",
    "extfile",
    "addext",
    "copy_extensions",
    "subj",
    "days",
    "set_serial",
    "serial",
    "name",
    "section",
    "nameopt",
    "certopt",
    "certfile",
    "CA",
    "CAkey",
    "CAfile",
    "CApath",
    "CAstore",
    "verifyCAfile",
    "verifyCApath",
    "verifyCAstore",
    "requestCAfile",
    "requestCAPath",
    "requestCAstore",
    "cert",
    "untrusted",
    "trusted",
    "CRLfile",
    "CRL",
    "CRLform",
    "provider",
    "provider-path",
    "provider-prop",
    "provparam",
    "propquery",
    "rand",
    "writerand",
    "engine",
    "paramfile",
    "algorithm",
    "bufsize",
    "mac",
    "macalg",
    "signature",
    "outdir",
    "infiles",
    "spkac",
    "crldays",
    "crlhours",
    "crlexts",
    "startdate",
    "enddate",
    "policy",
    "purpose",
    "verify_depth",
    "verify_hostname",
    "verify_email",
    "verify_ip",
    "attime",
    "cert_chain",
    "certform",
    "chainCAfile",
    "chainCApath",
    "chainCAstore",
    "crl",
    "sess_out",
    "sess_in",
    "status_file",
    "msgfile",
    "keylogfile",
    "ctlogfile",
    "psk_session",
    "ssl_config",
    "early_data",
    "expected-rpks",
    "xcert",
    "xchain",
    "xkey",
    "xcertform",
    "xkeyform",
    "dane_tlsa_rrdata",
    "use_srtp",
    "srp_strength",
    "nextprotoneg",
    "named_curve",
    "record_padding",
    "maxfraglen",
    "max_send_frag",
    "split_send_frag",
    "max_pipelines",
    "read_buf",
    "mtu",
    "auth_level",
    "client_cert_type",
    "server_cert_type",
    "ech_config_list",
    "ech_outer_alpn",
    "ech_grease_suite",
    "ech_grease_type",
    "ech_outer_sni",
    "ech_select",
    "unix",
];

const OPENSSL_S_CLIENT_DEFAULT_PORT: u16 = 4433;
const OPENSSL_S_CLIENT_SYNTHESIZED_ENDPOINT_MAX_BYTES: usize = 64 * 1024;

const OPENSSL_S_CLIENT_DISCARD_OPTIONS: &[&str] = &[
    "cipher",
    "ciphers",
    "ciphersuites",
    "curves",
    "groups",
    "sigalgs",
    "client_sigalgs",
    "servername",
    "dane_tlsa_domain",
    "dane_tlsa_rrset",
    "dane_tlsa_data",
    "dane_tlsa_rrdata",
    "verify",
    "verify_depth",
    "verify_hostname",
    "verify_email",
    "verify_ip",
    "verify_name",
    "name",
    "nameopt",
    "certopt",
    "inform",
    "outform",
    "keyform",
    "certform",
    "CRLform",
    "xcertform",
    "xkeyform",
    "policy",
    "purpose",
    "attime",
    "auth_level",
    "starttls",
    "xmpphost",
    "xmppdomain",
    "xmppuser",
    "alpn",
    "nextprotoneg",
    "serverinfo",
    "num_tickets",
    "min_protocol",
    "max_protocol",
    "record_size_limit",
    "record_padding",
    "named_curve",
    "maxfraglen",
    "max_send_frag",
    "split_send_frag",
    "max_pipelines",
    "read_buf",
    "mtu",
    "keymatexport",
    "keymatexportlen",
    "srpuser",
    "srppass",
    "srp_strength",
    "psk_identity",
    "psk_identity_hint",
    "id_prefix",
    "engine",
    "provider",
    "provider-prop",
    "provparam",
    "propquery",
    "ssl_config",
    "use_srtp",
    "client_cert_type",
    "server_cert_type",
    "ech_config_list",
    "ech_outer_alpn",
    "ech_grease_suite",
    "ech_grease_type",
    "ech_outer_sni",
    "ech_select",
    "bind",
];

fn openssl_subcommand_index(raw_args: &[String]) -> Option<usize> {
    let mut candidates = raw_args
        .iter()
        .enumerate()
        .filter(|(_, arg)| !arg.starts_with('-') || arg.as_str() == "-");
    match candidates.next() {
        Some((_, arg)) if arg.as_str() == "openssl" => candidates.next().map(|(index, _)| index),
        Some((index, _)) => Some(index),
        None => None,
    }
}

fn openssl_subcommand(raw_args: &[String]) -> Option<&str> {
    openssl_subcommand_index(raw_args).and_then(|index| raw_args.get(index).map(String::as_str))
}

fn openssl_endpoint_option<'a>(arg: &'a str, option_name: &str) -> Option<OpenSslOptionValue<'a>> {
    let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    if option.is_empty() {
        return None;
    }
    if option == option_name {
        return Some(OpenSslOptionValue::Separated);
    }
    let rest = option.strip_prefix(option_name)?;
    if let Some(value) = rest.strip_prefix('=') {
        return Some(OpenSslOptionValue::Inline(value));
    }
    if rest.is_empty() || rest.starts_with('_') {
        return None;
    }
    Some(OpenSslOptionValue::Inline(rest))
}

enum OpenSslSClientEndpointOption<'a> {
    Connect(OpenSslOptionValue<'a>),
    Proxy(OpenSslOptionValue<'a>),
    Host(OpenSslOptionValue<'a>),
    Port(OpenSslOptionValue<'a>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenSslSClientEndpointKind {
    Destination,
    Proxy,
}

struct OpenSslSClientEndpoint {
    value: String,
    kind: OpenSslSClientEndpointKind,
}

fn openssl_s_client_endpoint_option(arg: &str) -> Option<OpenSslSClientEndpointOption<'_>> {
    if let Some(value) = openssl_endpoint_option(arg, "connect") {
        return Some(OpenSslSClientEndpointOption::Connect(value));
    }
    if let Some(value) = openssl_endpoint_option(arg, "proxy") {
        return Some(OpenSslSClientEndpointOption::Proxy(value));
    }
    if let Some(value) = openssl_endpoint_option(arg, "host") {
        return Some(OpenSslSClientEndpointOption::Host(value));
    }
    openssl_endpoint_option(arg, "port").map(OpenSslSClientEndpointOption::Port)
}

fn openssl_endpoint_value(
    raw_args: &[String],
    index: usize,
    value: OpenSslOptionValue<'_>,
) -> (Option<String>, usize) {
    match value {
        OpenSslOptionValue::Inline(value) => {
            if value.is_empty() {
                (None, 1)
            } else {
                (Some(value.to_string()), 1)
            }
        }
        OpenSslOptionValue::Separated => match raw_args.get(index + 1) {
            Some(value) => {
                let value = (!value.is_empty()).then(|| value.clone());
                (value, 2)
            }
            None => (None, 1),
        },
    }
}

fn openssl_named_option_value<'a>(
    arg: &'a str,
    option_names: &[&str],
) -> Option<OpenSslOptionValue<'a>> {
    let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    if option.is_empty() {
        return None;
    }
    let (flag, value) = match option.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (option, None),
    };
    if !option_names.contains(&flag) {
        return None;
    }
    Some(match value {
        Some(value) => OpenSslOptionValue::Inline(value),
        None => OpenSslOptionValue::Separated,
    })
}

fn openssl_s_client_discard_option(arg: &str) -> Option<OpenSslOptionValue<'_>> {
    openssl_named_option_value(arg, OPENSSL_S_CLIENT_DISCARD_OPTIONS)
}

fn openssl_value_option_consumed(
    raw_args: &[String],
    index: usize,
    value: OpenSslOptionValue<'_>,
) -> usize {
    match value {
        OpenSslOptionValue::Inline(_) => 1,
        OpenSslOptionValue::Separated => {
            if raw_args.get(index + 1).is_some() {
                2
            } else {
                1
            }
        }
    }
}

fn openssl_sensitive_option_consumed(
    raw_args: &[String],
    index: usize,
    operand: OpenSslSensitiveOperand,
) -> usize {
    match operand {
        OpenSslSensitiveOperand::Inline => 1,
        OpenSslSensitiveOperand::Separated => {
            if raw_args.get(index + 1).is_some() {
                2
            } else {
                1
            }
        }
    }
}

fn openssl_s_client_normalize_explicit_service(value: &str) -> Option<String> {
    if let Some(rest) = value.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            if let Some(explicit) = after
                .strip_prefix(':')
                .filter(|service| !service.is_empty())
            {
                return Some(
                    explicit
                        .parse::<u16>()
                        .map_or_else(|_| value.to_string(), |port| format!("[{host}]:{port}")),
                );
            }
        }
    } else if let Some((host, explicit)) = value.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') && !explicit.is_empty() {
            return Some(
                explicit
                    .parse::<u16>()
                    .map_or_else(|_| value.to_string(), |port| format!("{host}:{port}")),
            );
        }
    }
    None
}

fn openssl_s_client_endpoint_service(endpoint: &str) -> Option<&str> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() || endpoint.contains("://") {
        return None;
    }
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (_, after) = rest.split_once(']')?;
        return after
            .strip_prefix(':')
            .filter(|service| !service.is_empty());
    }
    let (host, service) = endpoint.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') || service.is_empty() {
        return None;
    }
    Some(service)
}

fn openssl_s_client_append_service(value: &str, service: impl std::fmt::Display) -> String {
    if !value.starts_with('[') && value.parse::<std::net::Ipv6Addr>().is_ok() {
        return format!("[{value}]:{service}");
    }
    let host = value.strip_suffix(':').unwrap_or(value);
    format!("{host}:{service}")
}

fn openssl_s_client_normalize_endpoint(value: &str, port: Option<u16>) -> String {
    let value = value.trim();
    if value.is_empty() || value.contains("://") {
        return value.to_string();
    }
    if let Some(explicit) = openssl_s_client_normalize_explicit_service(value) {
        return explicit;
    }
    openssl_s_client_append_service(value, port.unwrap_or(OPENSSL_S_CLIENT_DEFAULT_PORT))
}

fn openssl_s_client_normalize_endpoint_service(value: &str, service: &str) -> String {
    let value = value.trim();
    if value.is_empty() || value.contains("://") {
        return value.to_string();
    }
    if let Some(explicit) = openssl_s_client_normalize_explicit_service(value) {
        return explicit;
    }
    openssl_s_client_append_service(value, service)
}

fn openssl_s_client_endpoint_host(endpoint: &str) -> Option<&str> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return None;
    }
    if let Some((_, rest)) = crate::network::split_url_scheme(endpoint) {
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.is_empty() {
            return None;
        }
        let host_part = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        if let Some(rest) = host_part.strip_prefix('[') {
            let (host, _) = rest.split_once(']')?;
            return (!host.is_empty()).then_some(host);
        }
        if let Some((host, _)) = host_part.rsplit_once(':') {
            if !host.is_empty() && !host.contains(':') {
                return Some(host);
            }
            return None;
        }
        return (!host_part.is_empty()).then_some(host_part);
    }
    let (host, service) = if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        (host, after.strip_prefix(':')?)
    } else {
        let (host, service) = endpoint.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        (host, service)
    };
    if host.is_empty() || service.is_empty() {
        return None;
    }
    Some(host)
}

fn register_openssl_s_client_endpoints(analysis: &mut NetworkAnalysis, endpoints: &[String]) {
    let previous_targets = std::mem::take(&mut analysis.targets);
    let previous_domains = std::mem::take(&mut analysis.domains);
    let previous_ip_addresses = std::mem::take(&mut analysis.ip_addresses);
    let mut targets_seen: HashSet<String> = HashSet::new();
    let mut domains_seen: HashSet<String> = HashSet::new();
    let mut ip_addresses_seen: HashSet<String> = HashSet::new();
    for endpoint in endpoints {
        let Some(host) = openssl_s_client_endpoint_host(endpoint) else {
            continue;
        };
        match crate::network::classify_network_target(host) {
            crate::vocab::NetworkTargetKind::Domain => {
                let domain = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
                let target = endpoint.trim().to_string();
                if targets_seen.insert(target.clone()) {
                    analysis.targets.push(target);
                }
                if domains_seen.insert(domain.clone()) {
                    analysis.domains.push(domain);
                }
            }
            crate::vocab::NetworkTargetKind::IpAddress => {
                let address = host
                    .parse::<std::net::IpAddr>()
                    .map_or_else(|_| host.to_string(), |address| address.to_string());
                let target = endpoint.trim().to_string();
                if targets_seen.insert(target.clone()) {
                    analysis.targets.push(target);
                }
                if ip_addresses_seen.insert(address.clone()) {
                    analysis.ip_addresses.push(address);
                }
            }
            _ => {}
        }
    }
    for target in previous_targets {
        if targets_seen.insert(target.clone()) {
            analysis.targets.push(target);
        }
    }
    for domain in previous_domains {
        if domains_seen.insert(domain.clone()) {
            analysis.domains.push(domain);
        }
    }
    for address in previous_ip_addresses {
        if ip_addresses_seen.insert(address.clone()) {
            analysis.ip_addresses.push(address);
        }
    }
}

fn openssl_s_client_endpoints(raw_args: &[String]) -> Vec<String> {
    let Some(subcommand_index) = openssl_subcommand_index(raw_args) else {
        return Vec::new();
    };
    let mut endpoints: Vec<OpenSslSClientEndpoint> = Vec::new();
    let mut host_endpoint: Option<String> = None;
    let mut host_insert_index: Option<usize> = None;
    let mut port: Option<u16> = None;
    let mut unix_socket_mode = false;
    let mut i = subcommand_index + 1;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            for value in &raw_args[i + 1..] {
                if !value.trim().is_empty() {
                    endpoints.push(OpenSslSClientEndpoint {
                        value: value.clone(),
                        kind: OpenSslSClientEndpointKind::Destination,
                    });
                }
            }
            break;
        }
        if openssl_named_option_value(arg, &["unix"]).is_some() {
            unix_socket_mode = true;
        }
        if let Some(option) = openssl_s_client_endpoint_option(arg) {
            let kind = if matches!(&option, OpenSslSClientEndpointOption::Proxy(_)) {
                OpenSslSClientEndpointKind::Proxy
            } else {
                OpenSslSClientEndpointKind::Destination
            };
            match option {
                OpenSslSClientEndpointOption::Connect(value)
                | OpenSslSClientEndpointOption::Proxy(value) => {
                    let (value, consumed) = openssl_endpoint_value(raw_args, i, value);
                    if let Some(value) = value {
                        if !value.trim().is_empty() {
                            endpoints.push(OpenSslSClientEndpoint { value, kind });
                        }
                    }
                    i += consumed;
                    continue;
                }
                OpenSslSClientEndpointOption::Host(value) => {
                    let (value, consumed) = openssl_endpoint_value(raw_args, i, value);
                    if let Some(value) = value {
                        if !value.trim().is_empty() {
                            if host_insert_index.is_none() {
                                host_insert_index = Some(endpoints.len());
                            }
                            host_endpoint = Some(value);
                        }
                    }
                    i += consumed;
                    continue;
                }
                OpenSslSClientEndpointOption::Port(value) => {
                    let (value, consumed) = openssl_endpoint_value(raw_args, i, value);
                    if let Some(value) = value {
                        if let Ok(port_value) = value.parse::<u16>() {
                            port = Some(port_value);
                        }
                    }
                    i += consumed;
                    continue;
                }
            }
        }
        if let Some(operand) = openssl_sensitive_operand(arg) {
            i += openssl_sensitive_option_consumed(raw_args, i, operand);
            continue;
        }
        if let Some(value) = openssl_s_client_discard_option(arg) {
            i += openssl_value_option_consumed(raw_args, i, value);
            continue;
        }
        if let Some(value) = openssl_value_option(Some("s_client"), arg) {
            i += openssl_value_option_consumed(raw_args, i, value);
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            i += 1;
            continue;
        }
        if !arg.trim().is_empty() {
            endpoints.push(OpenSslSClientEndpoint {
                value: arg.clone(),
                kind: OpenSslSClientEndpointKind::Destination,
            });
        }
        i += 1;
    }
    if let Some(host) = host_endpoint {
        let index = host_insert_index
            .unwrap_or(endpoints.len())
            .min(endpoints.len());
        endpoints.insert(
            index,
            OpenSslSClientEndpoint {
                value: host,
                kind: OpenSslSClientEndpointKind::Destination,
            },
        );
    }
    if !unix_socket_mode
        && !endpoints
            .iter()
            .any(|endpoint| endpoint.kind == OpenSslSClientEndpointKind::Destination)
    {
        endpoints.push(OpenSslSClientEndpoint {
            value: "localhost".to_string(),
            kind: OpenSslSClientEndpointKind::Destination,
        });
    }
    let destination_service = endpoints
        .iter()
        .filter(|endpoint| endpoint.kind == OpenSslSClientEndpointKind::Destination)
        .find_map(|endpoint| {
            let normalized = openssl_s_client_normalize_endpoint(&endpoint.value, port);
            openssl_s_client_endpoint_service(&normalized).map(str::to_string)
        });
    let mut synthesized_bytes = 0usize;
    let mut normalized = Vec::with_capacity(endpoints.len());
    for endpoint in &endpoints {
        let normalized_endpoint = match endpoint.kind {
            OpenSslSClientEndpointKind::Proxy
                if openssl_s_client_endpoint_service(&endpoint.value).is_none() =>
            {
                let mut inherited = None;
                if let Some(service) = destination_service.as_deref() {
                    let fits_budget = endpoint
                        .value
                        .trim()
                        .len()
                        .checked_add(service.len())
                        .and_then(|bytes| bytes.checked_add(3))
                        .and_then(|bytes| synthesized_bytes.checked_add(bytes))
                        .is_some_and(|next| {
                            next <= OPENSSL_S_CLIENT_SYNTHESIZED_ENDPOINT_MAX_BYTES
                        });
                    if fits_budget {
                        let candidate =
                            openssl_s_client_normalize_endpoint_service(&endpoint.value, service);
                        if let Some(next) = synthesized_bytes.checked_add(candidate.len()) {
                            if next <= OPENSSL_S_CLIENT_SYNTHESIZED_ENDPOINT_MAX_BYTES {
                                synthesized_bytes = next;
                                inherited = Some(candidate);
                            }
                        }
                    }
                }
                inherited
                    .unwrap_or_else(|| openssl_s_client_normalize_endpoint(&endpoint.value, port))
            }
            _ => openssl_s_client_normalize_endpoint(&endpoint.value, port),
        };
        if !normalized_endpoint.is_empty() {
            normalized.push(normalized_endpoint);
        }
    }
    normalized
}

fn openssl_kdfopt(arg: &str) -> Option<OpenSslKdfOpt<'_>> {
    let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    let rest = option.strip_prefix("kdfopt")?;
    if rest.is_empty() {
        return Some(OpenSslKdfOpt::Separated);
    }
    if let Some(value) = rest.strip_prefix('=') {
        return Some(OpenSslKdfOpt::Inline(value));
    }
    Some(OpenSslKdfOpt::Attached(rest))
}

fn openssl_kdfopt_value_is_secret(value: &str) -> bool {
    let Some((name, _)) = value.split_once(':').or_else(|| value.split_once('=')) else {
        return true;
    };
    let name = name.trim().to_ascii_lowercase();
    matches!(name.as_str(), "key" | "hexkey") || name.contains("pass") || name.contains("secret")
}

fn openssl_passwd_salt_option<'a>(arg: &'a str) -> Option<OpenSslOptionValue<'a>> {
    let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    if option == "salt" {
        return Some(OpenSslOptionValue::Separated);
    }
    if let Some(value) = option.strip_prefix("salt=") {
        return Some(OpenSslOptionValue::Inline(value));
    }
    let value = option.strip_prefix("salt")?;
    if value.is_empty() {
        None
    } else {
        Some(OpenSslOptionValue::Inline(value))
    }
}

fn openssl_macopt(arg: &str) -> Option<OpenSslMacOpt<'_>> {
    let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    let rest = option.strip_prefix("macopt")?;
    if rest.is_empty() {
        return Some(OpenSslMacOpt::Separated);
    }
    if let Some(value) = rest.strip_prefix('=') {
        return Some(OpenSslMacOpt::Inline(value));
    }
    Some(OpenSslMacOpt::Attached)
}

fn openssl_macopt_value_is_secret(value: &str) -> bool {
    let Some((name, _)) = value.split_once(':').or_else(|| value.split_once('=')) else {
        return true;
    };
    let name = name.trim().to_ascii_lowercase();
    !matches!(
        name.as_str(),
        "digest"
            | "cipher"
            | "size"
            | "custom"
            | "properties"
            | "engine"
            | "xof"
            | "iv"
            | "hexiv"
            | "nonce"
    )
}

fn strip_openssl_sensitive_operands(raw_args: &[String]) -> Vec<String> {
    let subcommand = openssl_subcommand(raw_args);
    let subcommand_index = openssl_subcommand_index(raw_args);
    let passwd = subcommand == Some("passwd");
    let mut passwd_passwords_only = false;
    let mut filtered = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if passwd_passwords_only {
            i += 1;
            continue;
        }
        if passwd && arg == "--" && subcommand_index.is_some_and(|index| i > index) {
            passwd_passwords_only = true;
            i += 1;
            continue;
        }
        if let Some(kdfopt) = openssl_kdfopt(arg) {
            match kdfopt {
                OpenSslKdfOpt::Inline(value) => {
                    if !value.is_empty() && !openssl_kdfopt_value_is_secret(value) {
                        filtered.push(value.to_string());
                    }
                    i += 1;
                }
                OpenSslKdfOpt::Attached(value) => {
                    if !value.is_empty() && !openssl_kdfopt_value_is_secret(value) {
                        filtered.push(value.to_string());
                    }
                    i += 1;
                }
                OpenSslKdfOpt::Separated => {
                    if let Some(value) = raw_args.get(i + 1) {
                        if !value.is_empty() && !openssl_kdfopt_value_is_secret(value) {
                            filtered.push(value.clone());
                        }
                    }
                    i += 2;
                }
            }
            continue;
        }
        if let Some(macopt) = openssl_macopt(arg) {
            match macopt {
                OpenSslMacOpt::Inline(value) => {
                    if !openssl_macopt_value_is_secret(value) && !value.is_empty() {
                        filtered.push(value.to_string());
                    }
                    i += 1;
                }
                OpenSslMacOpt::Attached => {
                    i += 1;
                }
                OpenSslMacOpt::Separated => {
                    if let Some(value) = raw_args.get(i + 1) {
                        if !openssl_macopt_value_is_secret(value) {
                            filtered.push(value.clone());
                        }
                    }
                    i += 2;
                }
            }
            continue;
        }
        if subcommand == Some("passwd") {
            if let Some(salt) = openssl_passwd_salt_option(arg) {
                i += match salt {
                    OpenSslOptionValue::Separated => 2,
                    OpenSslOptionValue::Inline(_) => 1,
                };
                continue;
            }
        }
        match openssl_sensitive_operand(arg) {
            Some(OpenSslSensitiveOperand::Inline) => {
                i += 1;
                continue;
            }
            Some(OpenSslSensitiveOperand::Separated) => {
                i += 2;
                continue;
            }
            None => {}
        }
        if subcommand == Some("s_client") {
            if let Some(endpoint) = openssl_s_client_endpoint_option(arg) {
                let value = match endpoint {
                    OpenSslSClientEndpointOption::Connect(value)
                    | OpenSslSClientEndpointOption::Proxy(value)
                    | OpenSslSClientEndpointOption::Host(value)
                    | OpenSslSClientEndpointOption::Port(value) => value,
                };
                let (_, consumed) = openssl_endpoint_value(raw_args, i, value);
                i += consumed;
                continue;
            }
            if let Some(discard) = openssl_s_client_discard_option(arg) {
                i += openssl_value_option_consumed(raw_args, i, discard);
                continue;
            }
        }
        if let Some(value_option) = openssl_value_option(subcommand, arg) {
            match value_option {
                OpenSslOptionValue::Separated => {
                    if let Some(value) = raw_args.get(i + 1) {
                        filtered.push(value.clone());
                    }
                    i += 2;
                    continue;
                }
                OpenSslOptionValue::Inline(value) => {
                    if !value.is_empty() {
                        filtered.push(value.to_string());
                    }
                    i += 1;
                    continue;
                }
            }
        }
        // Option-like tokens are never positional targets unless they are the
        // consumed value of an ordinary value-taking option above. This keeps
        // attached credentials (`-ksecret`, `-Khex`, `-passinpass:...`) out of
        // file effects and actions. `openssl passwd` takes passwords as bare
        // positional operands after options, so only the subcommand token and
        // recognized option values (such as `-in file`) are preserved.
        // `openssl s_client` takes its positional connection target after
        // options, so those bare targets are endpoints rather than files.
        if !arg.starts_with('-') || arg == "-" {
            if passwd {
                if subcommand_index.is_some_and(|index| i <= index) {
                    filtered.push(arg.clone());
                } else {
                    passwd_passwords_only = true;
                }
            } else if subcommand == Some("s_client") {
                if subcommand_index.is_some_and(|index| i <= index) {
                    filtered.push(arg.clone());
                }
            } else {
                filtered.push(arg.clone());
            }
        }
        i += 1;
    }
    filtered
}

fn openssl_value_option<'a>(
    subcommand: Option<&str>,
    arg: &'a str,
) -> Option<OpenSslOptionValue<'a>> {
    let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    if option.is_empty() {
        return None;
    }
    let (flag, value) = match option.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (option, None),
    };
    if matches!(subcommand, Some("x509"))
        && matches!(flag, "serial" | "startdate" | "enddate" | "purpose")
    {
        return None;
    }
    if !OPENSSL_VALUE_OPTIONS.contains(&flag) {
        return None;
    }
    Some(match value {
        Some(value) => OpenSslOptionValue::Inline(value),
        None => OpenSslOptionValue::Separated,
    })
}

fn openssl_sensitive_operand(arg: &str) -> Option<OpenSslSensitiveOperand> {
    // OpenSSL accepts both single- and double-dash spellings for its options.
    let option = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    if option.is_empty() {
        return None;
    }
    let (flag, has_equals) = match option.split_once('=') {
        Some((flag, _)) => (flag, true),
        None => (option, false),
    };
    if matches!(
        flag,
        "passin"
            | "passout"
            | "pass"
            | "password"
            | "proxy_pass"
            | "proxy_user"
            | "k"
            | "K"
            | "hmac"
            | "psk"
    ) {
        return Some(if has_equals {
            OpenSslSensitiveOperand::Inline
        } else {
            OpenSslSensitiveOperand::Separated
        });
    }
    if has_equals {
        return None;
    }
    if matches!(flag, "psk_identity" | "psk_identity_hint" | "psk_session") {
        return None;
    }
    if [
        "passin",
        "passout",
        "pass",
        "password",
        "proxy_pass",
        "proxy_user",
        "hmac",
        "psk",
    ]
    .iter()
    .any(|prefix| flag.starts_with(prefix) && flag.len() > prefix.len())
    {
        return Some(OpenSslSensitiveOperand::Inline);
    }
    None
}

fn socat_exec_runner(raw_args: &[String]) -> Option<String> {
    for arg in raw_args {
        for part in arg.split(',') {
            let lower = part.to_ascii_lowercase();
            if lower.starts_with("exec:")
                || lower.starts_with("system:")
                || lower.starts_with("shell:")
            {
                return Some("socat exec".to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use abalone_syntax::{parse_script, ShellDialect};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_passwords_and_keys() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&["enc", "-k", "s3cret", "-K", "deadbeef", "-in", "plain.txt"]),
            &args(&["enc", "s3cret", "deadbeef", "plain.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "plain.txt"]));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&["enc", "-ks3cret", "-Kdeadbeef", "-in", "plain.txt"]),
            &args(&["enc", "plain.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "plain.txt"]));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "enc",
                "--k",
                "s3cret",
                "--K=deadbeef",
                "--passin",
                "pass:secret",
                "--passout=pass:out",
                "--kattached",
                "--Kattached",
                "-in",
                "plain.txt",
            ]),
            &args(&["enc", "plain.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "plain.txt"]));
    }

    #[test]
    fn strip_sensitive_operands_keeps_openssl_key_and_kdf_options() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&["req", "-key", "server.key", "-kdf", "PBKDF2", "req.cnf"]),
            &args(&["req", "server.key", "PBKDF2", "req.cnf"]),
        );
        assert_eq!(filtered, args(&["req", "server.key", "PBKDF2", "req.cnf"]));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "req",
                "--key",
                "server.key",
                "--keyform",
                "PEM",
                "--kdf",
                "PBKDF2",
                "--keepalive",
                "req.cnf",
            ]),
            &args(&["req", "server.key", "PEM", "PBKDF2", "req.cnf"]),
        );
        assert_eq!(
            filtered,
            args(&["req", "server.key", "PEM", "PBKDF2", "req.cnf"])
        );

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "req",
                "--key=server.key",
                "--keyform=PEM",
                "--kdf=PBKDF2",
                "req.cnf",
            ]),
            &args(&["req", "req.cnf"]),
        );
        assert_eq!(
            filtered,
            args(&["req", "server.key", "PEM", "PBKDF2", "req.cnf"])
        );
    }

    #[test]
    fn strip_sensitive_operands_preserves_pass_options_and_gpg() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "enc",
                "-passin",
                "pass:secret",
                "-passout=pass:out",
                "-pass",
                "inline",
                "-in",
                "plain.txt",
            ]),
            &args(&["enc", "plain.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "plain.txt"]));

        let filtered = strip_sensitive_operands(
            "gpg",
            &args(&[
                "--passphrase",
                "secret",
                "--passphrase=inline",
                "-o",
                "out.gpg",
                "in.txt",
            ]),
            &args(&["out.gpg", "in.txt"]),
        );
        assert_eq!(filtered, args(&["out.gpg", "in.txt"]));
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_password_options() {
        for raw in [
            &[
                "pkcs12",
                "-password",
                "pass:MARKER",
                "-in",
                "cert.p12",
                "-out",
                "cert.pem",
            ][..],
            &[
                "pkcs12",
                "--password",
                "pass:MARKER",
                "-in",
                "cert.p12",
                "-out",
                "cert.pem",
            ][..],
            &[
                "pkcs12",
                "-password=pass:MARKER",
                "-in",
                "cert.p12",
                "-out",
                "cert.pem",
            ][..],
            &[
                "pkcs12",
                "--password=pass:MARKER",
                "-in",
                "cert.p12",
                "-out",
                "cert.pem",
            ][..],
            &[
                "pkcs12",
                "-passwordpass:MARKER",
                "-in",
                "cert.p12",
                "-out",
                "cert.pem",
            ][..],
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert_eq!(
                filtered,
                args(&["pkcs12", "cert.p12", "cert.pem"]),
                "unexpected filtered operands for {raw:?}"
            );
        }
    }

    #[test]
    fn strip_sensitive_operands_respects_openssl_option_arity() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "enc",
                "-aes-256-cbc",
                "-out",
                "--k",
                "--k",
                "secret",
                "-in",
                "input.txt",
            ]),
            &args(&["enc", "--k", "secret", "input.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "--k", "input.txt"]));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "enc",
                "-aes-256-cbc",
                "-out",
                "file",
                "-k",
                "secret",
                "-in",
                "input.txt",
            ]),
            &args(&["enc", "--k", "secret", "input.txt"]),
        );
        assert_eq!(filtered, args(&["enc", "file", "input.txt"]));
    }

    #[test]
    fn strip_sensitive_operands_uses_exact_openssl_value_option_arity() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-keyout",
                "-passout",
                "-passout",
                "pass:MARKER",
                "-subj",
                "/CN=test",
                "-out",
                "req.pem",
            ]),
            &args(&["req", "req.pem"]),
        );
        assert_eq!(
            filtered,
            args(&["req", "rsa:2048", "-passout", "/CN=test", "req.pem"])
        );
        assert!(filtered.iter().all(|arg| !arg.contains("MARKER")));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "req", "-keyout", "key.pem", "-out", "req.pem", "-subj", "/CN=test",
            ]),
            &args(&["req", "req.pem"]),
        );
        assert_eq!(filtered, args(&["req", "key.pem", "req.pem", "/CN=test"]));

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "req",
                "-keyout=-passout",
                "-out=req.pem",
                "-pkeyopt=rsa_padding_mode:oaep",
                "-addext=subjectAltName=DNS:example.com",
                "-passout=pass:MARKER",
            ]),
            &args(&["req"]),
        );
        assert_eq!(
            filtered,
            args(&[
                "req",
                "-passout",
                "req.pem",
                "rsa_padding_mode:oaep",
                "subjectAltName=DNS:example.com",
            ])
        );
        assert!(filtered.iter().all(|arg| !arg.contains("MARKER")));
    }

    #[test]
    fn strip_sensitive_operands_keeps_openssl_file_targets_without_credentials() {
        for (raw, expected) in [
            (
                &["enc", "-out", "req.pem", "-k", "secret", "-in", "input.txt"][..],
                &["enc", "req.pem", "input.txt"][..],
            ),
            (
                &[
                    "pkcs12",
                    "--password",
                    "pass:MARKER",
                    "-in",
                    "cert.p12",
                    "-out",
                    "cert.pem",
                ][..],
                &["pkcs12", "cert.p12", "cert.pem"][..],
            ),
            (
                &[
                    "enc",
                    "-ksecret",
                    "-Kdeadbeef",
                    "-passinpass:MARKER",
                    "-in",
                    "input.txt",
                ][..],
                &["enc", "input.txt"][..],
            ),
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert_eq!(
                filtered,
                args(expected),
                "unexpected filtered operands for {raw:?}"
            );
            assert!(filtered
                .iter()
                .all(|arg| !arg.contains("MARKER") && !arg.contains("secret")));
        }
    }

    #[test]
    fn git_execution_override_is_subcommand_aware() {
        let overrides = [
            &[
                "clone",
                "--config",
                "core.sshCommand=echo",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--config=core.sshCommand=echo",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--upload-pack",
                "/tmp/up",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--upload-pack=/tmp/up",
                "https://example.com/repo.git",
            ][..],
            &["clone", "-u", "/tmp/up", "https://example.com/repo.git"][..],
            &["clone", "-u/tmp/up", "https://example.com/repo.git"][..],
            &[
                "clone",
                "-c",
                "core.sshCommand=echo",
                "https://example.com/repo.git",
            ][..],
            &[
                "-c",
                "core.sshCommand=echo",
                "clone",
                "https://example.com/repo.git",
            ][..],
            &[
                "-ccore.sshCommand=echo",
                "clone",
                "https://example.com/repo.git",
            ][..],
            &["--config-env", "core.sshCommand=EVIL", "status"][..],
            &["--config-env=core.sshCommand=EVIL", "status"][..],
            &["--exec-path", "/tmp/evil", "status"][..],
            &["--exec-path=/tmp/evil", "status"][..],
            &["-C", "/repo", "-c", "core.sshCommand=echo", "status"][..],
            &["--git-dir=/repo", "-cx=y", "status"][..],
            &[
                "--work-tree",
                "/w",
                "--namespace",
                "ns",
                "--super-prefix",
                "p/",
                "-c",
                "x=y",
                "status",
            ][..],
            &["fetch", "--upload-pack=/tmp/helper", "/local/repo"][..],
            &["fetch", "--upload-pack", "/tmp/helper", "/local/repo"][..],
            &["pull", "--upload-pack=/tmp/helper", "origin"][..],
            &["ls-remote", "--upload-pack", "/tmp/helper", "origin"][..],
            &["push", "--receive-pack=/tmp/helper", "origin", "main"][..],
            &["push", "--receive-pack", "/tmp/helper", "origin", "main"][..],
            &["push", "--exec=/tmp/helper", "origin", "main"][..],
            &["push", "--exec", "/tmp/helper", "origin", "main"][..],
            &["fetch", "--upload-p=/tmp/helper", "/local/repo"][..],
            &["fetch", "--upload-p", "/tmp/helper", "/local/repo"][..],
            &["pull", "--upload-p=/tmp/helper", "origin"][..],
            &["ls-remote", "--upload-p", "/tmp/helper", "origin"][..],
            &["push", "--receive-p=/tmp/helper", "origin", "main"][..],
            &["push", "--receive-p", "/tmp/helper", "origin", "main"][..],
            &["push", "--exe=/tmp/helper", "origin", "main"][..],
            &["push", "--exe", "/tmp/helper", "origin", "main"][..],
            &[
                "clone",
                "--conf",
                "core.sshCommand=echo",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--conf=core.sshCommand=echo",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--upload-p",
                "/tmp/up",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "--upload-p=/tmp/up",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "-qc",
                "core.sshCommand=/tmp/helper",
                "git@host.example:repo.git",
            ][..],
            &["clone", "-qu", "helper", "https://example.com/repo.git"][..],
            &["--config-e=core.sshCommand=EVIL", "status"][..],
            &["--config-e", "core.sshCommand=EVIL", "status"][..],
            &["--exec-p=/tmp/evil", "status"][..],
            &["--exec-p", "/tmp/evil", "status"][..],
        ];
        for case in overrides {
            assert!(
                git_execution_override(&args(case)),
                "expected execution override for {case:?}"
            );
        }

        let non_overrides = [
            &["status", "-uno"][..],
            &["push", "-u", "origin", "main"][..],
            &["push", "-qu", "origin", "main"][..],
            &["fetch", "-u", "origin"][..],
            &["pull", "-u", "origin"][..],
            &["fetch", "-u", "--depth", "1", "origin"][..],
            &["fetch", "-qo", "--upload-pack=/tmp/helper", "origin"][..],
            &[
                "clone",
                "-qo",
                "--upload-pack=/tmp/helper",
                "https://example.com/repo.git",
            ][..],
            &["clone", "-bconfig", "https://example.com/repo.git"][..],
            &["clone", "-bu", "helper", "https://example.com/repo.git"][..],
            &["clone", "--dep", "1", "https://example.com/repo.git"][..],
            &["clone", "--bran", "main", "https://example.com/repo.git"][..],
            &["fetch", "--refm", "refs/heads/*:refs/remotes/*", "origin"][..],
            &["push", "--rep", "origin", "main"][..],
            &["push", "--", "--receive-pack=/tmp/helper", "origin", "main"][..],
            &[
                "clone",
                "--depth",
                "1",
                "--branch",
                "main",
                "https://example.com/repo.git",
            ][..],
            &[
                "clone",
                "-b",
                "main",
                "-o",
                "upstream",
                "https://example.com/repo.git",
            ][..],
            &["clone", "--", "-u", "/tmp/up"][..],
            &["status", "--config-env=core.sshCommand=EVIL"][..],
            &["status", "-c", "x=y"][..],
            &["-C", "/repo", "status", "-uno"][..],
            &[
                "--git-dir",
                "/repo",
                "clone",
                "-b",
                "main",
                "https://example.com/repo.git",
            ][..],
            &["status", "--", "-c", "x=y"][..],
            &["--", "-c", "x=y", "status"][..],
        ];
        for case in non_overrides {
            assert!(
                !git_execution_override(&args(case)),
                "expected no execution override for {case:?}"
            );
        }
    }

    #[test]
    fn openssl_double_dash_credentials_do_not_leak_into_actions_or_paths() {
        for script in [
            "openssl enc --k secret -in input.txt -out output.enc",
            "openssl enc --k=secret -in input.txt -out output.enc",
            "openssl enc --passin pass:secret -in input.txt -out output.enc",
            "openssl enc --passout=pass:secret -in input.txt -out output.enc",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                command
                    .describe_actions()
                    .iter()
                    .all(|action| !action.contains("secret")),
                "secret leaked in action description for {script:?}"
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .all(|path| !path.contains("secret")),
                "secret leaked in affected paths for {script:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("secret")),
                "secret leaked in effects for {script:?}"
            );
        }
    }

    #[test]
    fn openssl_password_options_do_not_leak_into_actions_or_paths() {
        for script in [
            "openssl pkcs12 -password pass:MARKER -in cert.p12 -out cert.pem",
            "openssl pkcs12 --password pass:MARKER -in cert.p12 -out cert.pem",
            "openssl pkcs12 -password=pass:MARKER -in cert.p12 -out cert.pem",
            "openssl pkcs12 --password=pass:MARKER -in cert.p12 -out cert.pem",
            "openssl enc -aes-256-cbc -out --k --k secret -in input.txt",
            "openssl enc -aes-256-cbc -out file -k secret -in input.txt",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let leaked = |text: &str| text.contains("MARKER") || text.contains("secret");

            assert!(
                command
                    .describe_actions()
                    .iter()
                    .all(|action| !leaked(action)),
                "credential leaked in action description for {script:?}"
            );
            assert!(
                command.affected_paths().iter().all(|path| !leaked(path)),
                "credential leaked in affected paths for {script:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !leaked(&format!("{effect:?}"))),
                "credential leaked in effects for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !leaked(&format!("{intent:?}"))),
                "credential leaked in intents for {script:?}"
            );
        }
    }

    #[test]
    fn openssl_keyout_option_arity_keeps_option_like_target_without_password_leak() {
        let script = "openssl req -new -newkey rsa:2048 -keyout -passout -passout pass:MARKER -subj /CN=test -out req.pem";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        let leaked = |text: &str| text.contains("MARKER");
        let actions = command.describe_actions();
        let paths = command.affected_paths();

        assert!(
            actions.iter().all(|action| !leaked(action)),
            "password leaked in action descriptions for {script:?}: {actions:?}"
        );
        assert!(
            paths.iter().all(|path| !leaked(path)),
            "password leaked in affected paths for {script:?}: {paths:?}"
        );
        assert!(
            command
                .effects
                .iter()
                .all(|effect| !leaked(&format!("{effect:?}"))),
            "password leaked in effects for {script:?}"
        );
        assert!(
            command
                .intents
                .iter()
                .all(|intent| !leaked(&format!("{intent:?}"))),
            "password leaked in intents for {script:?}"
        );
        assert!(
            paths.iter().any(|path| path == "-passout"),
            "option-like filename target missing from paths for {script:?}: {paths:?}"
        );
        assert!(
            paths.iter().any(|path| path == "req.pem"),
            "output filename target missing from paths for {script:?}: {paths:?}"
        );
        assert!(
            actions
                .iter()
                .any(|action| action.contains("-passout") && action.contains("req.pem")),
            "file targets missing from action descriptions for {script:?}: {actions:?}"
        );
    }

    #[test]
    fn git_fetch_upload_pack_override_becomes_arbitrary_exec() {
        let script = "git fetch --upload-pack=/tmp/helper /local/repo";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        assert!(matches!(
            command.primary_intent(),
            Some(IntentKind::ArbitraryExec { runner }) if runner == "git execution override"
        ));
    }

    #[test]
    fn git_pull_attached_rebase_mode_keeps_following_override() {
        assert!(git_execution_override(&args(&[
            "pull",
            "-rmerges",
            "--upload-pack=/tmp/helper",
            "origin",
        ])));
        assert!(!git_execution_override(&args(&[
            "pull", "-rmerges", "origin",
        ])));

        let script = "git pull -rmerges --upload-pack=/tmp/helper origin";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        assert!(
            matches!(
                command.primary_intent(),
                Some(IntentKind::ArbitraryExec { runner }) if runner == "git execution override"
            ),
            "expected git execution override for {script:?}"
        );

        let script = "git pull -rmerges origin";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        assert!(
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "unexpected arbitrary_exec intent for {script:?}"
        );
    }

    #[test]
    fn git_pull_attached_signing_key_keeps_following_override() {
        for attached in ["-Skeys", "-S1234567C"] {
            assert!(git_execution_override(&args(&[
                "pull",
                attached,
                "--upload-pack=/tmp/helper",
                "origin",
            ])));
            assert!(!git_execution_override(&args(&[
                "pull", attached, "origin"
            ])));

            let script = format!("git pull {attached} --upload-pack=/tmp/helper origin");
            let syntax = parse_script(&script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(
                matches!(
                    command.primary_intent(),
                    Some(IntentKind::ArbitraryExec { runner }) if runner == "git execution override"
                ),
                "expected git execution override for {script:?}"
            );
        }

        let script = "git pull -Skeys https://repo.example:8443/project.git";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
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
            !command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
            "unexpected arbitrary_exec intent for {script:?}"
        );
    }

    #[test]
    fn git_abbreviated_and_clustered_overrides_become_arbitrary_exec() {
        for script in [
            "git fetch --upload-p=/tmp/helper /local/repo",
            "git clone --conf core.sshCommand=/tmp/helper https://example.com/repo.git",
            "git clone -qc core.sshCommand=/tmp/helper git@host.example:repo.git",
            "git clone -qu helper https://example.com/repo.git",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(
                matches!(
                    command.primary_intent(),
                    Some(IntentKind::ArbitraryExec { runner }) if runner == "git execution override"
                ),
                "expected git execution override for {script:?}"
            );
        }

        for script in [
            "git push -u origin main",
            "git fetch -u origin",
            "git status -uno",
            "git clone --dep 1 https://example.com/repo.git",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(
                !command
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
                "unexpected arbitrary_exec intent for {script:?}"
            );
        }
    }

    #[test]
    fn git_clone_separate_git_dir_adds_write_target() {
        let cases: [(&str, &[&str]); 5] = [
            (
                "git clone --separate-git-dir=/restricted/metadata https://example.com/org/repo.git",
                &["repo", "/restricted/metadata"],
            ),
            (
                "git clone --separate-git-dir /restricted/metadata https://example.com/org/repo.git",
                &["repo", "/restricted/metadata"],
            ),
            (
                "git clone --separate-git-dir=/restricted/metadata https://example.com/org/repo.git worktree",
                &["worktree", "/restricted/metadata"],
            ),
            (
                "git clone --separate-git-dir /restricted/metadata https://example.com/org/repo.git worktree",
                &["worktree", "/restricted/metadata"],
            ),
            (
                "git clone --separate-git-dir=repo https://example.com/org/repo.git",
                &["repo"],
            ),
        ];
        for (script, expected) in cases {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let write_targets = command
                .intents
                .iter()
                .find_map(|intent| match intent {
                    IntentKind::WriteFiles { targets, .. } => Some(targets.clone()),
                    _ => None,
                })
                .expect("clone write targets");
            assert_eq!(
                write_targets,
                args(expected),
                "unexpected clone write targets for {script:?}"
            );
        }
    }

    #[test]
    fn launcher_delegated_command_drops_process_control_credentials() {
        for script in [
            "nohup curl -u token https://example.com",
            "nice curl -u token https://example.com",
            "setsid curl -u token https://example.com",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                !command
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
                "launcher should classify delegated command, not arbitrary_exec: {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::ProcessControl { .. })),
                "launcher should preserve its process_control intent: {script:?}"
            );
            assert!(
                command
                    .describe_actions()
                    .iter()
                    .all(|action| !action.contains("token")),
                "token leaked in action description for {script:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("token")),
                "token leaked in effects for {script:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, Effect::ProcessSignal { .. })),
                "launcher process signal effect should remain visible: {script:?}"
            );
        }
    }

    #[test]
    fn strip_sensitive_operands_handles_openssl_x509_boolean_arity() {
        for flag in ["-serial", "--serial", "-startdate", "-enddate", "-purpose"] {
            let raw = args(&["x509", flag, "-passin", "pass:MARKER", "-in", "cert.pem"]);
            let filtered = strip_sensitive_operands("openssl", &raw, &args(&[]));
            assert_eq!(
                filtered,
                args(&["x509", "cert.pem"]),
                "unexpected filtered operands for {flag:?}"
            );
            assert!(filtered.iter().all(|arg| !arg.contains("MARKER")));
        }

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "verify",
                "-purpose",
                "sslclient",
                "-passin",
                "pass:MARKER",
                "cert.pem",
            ]),
            &args(&[]),
        );
        assert_eq!(filtered, args(&["verify", "sslclient", "cert.pem"]));
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_hmac_and_macopts() {
        for raw in [
            &["dgst", "-sha256", "-hmac", "MARKER", "file.txt"][..],
            &["dgst", "-sha256", "--hmac", "MARKER", "file.txt"][..],
            &["dgst", "-sha256", "-hmac=MARKER", "file.txt"][..],
            &["dgst", "-sha256", "--hmac=MARKER", "file.txt"][..],
            &["dgst", "-sha256", "-hmacMARKER", "file.txt"][..],
            &["dgst", "-sha256", "-macopt", "key:MARKER", "file.txt"][..],
            &["dgst", "-sha256", "--macopt", "key:MARKER", "file.txt"][..],
            &["dgst", "-sha256", "-macopt=key:MARKER", "file.txt"][..],
            &["dgst", "-sha256", "--macopt=key:MARKER", "file.txt"][..],
            &["dgst", "-sha256", "-macoptkey:MARKER", "file.txt"][..],
            &["dgst", "-sha256", "-macopt", "hexkey:MARKER", "file.txt"][..],
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert_eq!(
                filtered,
                args(&["dgst", "file.txt"]),
                "unexpected filtered operands for {raw:?}"
            );
        }

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "dgst",
                "-sha256",
                "-macopt",
                "digest:SHA256",
                "-hmac",
                "MARKER",
                "-macalg",
                "SHA256",
                "file.txt",
            ]),
            &args(&[]),
        );
        assert_eq!(
            filtered,
            args(&["dgst", "digest:SHA256", "SHA256", "file.txt"])
        );
    }

    #[test]
    fn openssl_x509_boolean_options_do_not_leak_passwords() {
        for script in [
            "openssl x509 -serial -passin pass:MARKER -in cert.pem",
            "openssl x509 -startdate -passin pass:MARKER -in cert.pem",
            "openssl x509 -enddate -passin pass:MARKER -in cert.pem",
            "openssl x509 -purpose -passin pass:MARKER -in cert.pem",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let actions = command.describe_actions();
            let paths = command.affected_paths();

            assert!(
                actions.iter().all(|action| !action.contains("MARKER")),
                "password leaked in action description for {script:?}: {actions:?}"
            );
            assert!(
                paths.iter().all(|path| !path.contains("MARKER")),
                "password leaked in affected paths for {script:?}: {paths:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("MARKER")),
                "password leaked in effects for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains("MARKER")),
                "password leaked in intents for {script:?}"
            );
            assert!(
                paths.iter().any(|path| path == "cert.pem"),
                "input path missing for {script:?}: {paths:?}"
            );
        }
    }

    #[test]
    fn openssl_hmac_and_macopts_do_not_leak_into_actions_or_paths() {
        for script in [
            "openssl dgst -sha256 -hmac MARKER file.txt",
            "openssl dgst -sha256 --hmac=MARKER file.txt",
            "openssl dgst -sha256 -macopt key:MARKER file.txt",
            "openssl dgst -sha256 --macopt=key:MARKER file.txt",
            "openssl dgst -sha256 -macoptkey:MARKER file.txt",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let actions = command.describe_actions();
            let paths = command.affected_paths();

            assert!(
                actions.iter().all(|action| !action.contains("MARKER")),
                "secret leaked in action description for {script:?}: {actions:?}"
            );
            assert!(
                paths.iter().all(|path| !path.contains("MARKER")),
                "secret leaked in affected paths for {script:?}: {paths:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("MARKER")),
                "secret leaked in effects for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains("MARKER")),
                "secret leaked in intents for {script:?}"
            );
            assert!(
                paths.iter().any(|path| path == "file.txt"),
                "input path missing for {script:?}: {paths:?}"
            );
        }
    }

    #[test]
    fn git_clone_server_option_consumes_separator_before_override() {
        let raw = args(&[
            "clone",
            "--serv",
            "--",
            "--upload-pack=/tmp/helper",
            "/local/repo",
        ]);
        assert!(git_execution_override(&raw));

        let script = "git clone --serv -- --upload-pack=/tmp/helper /local/repo";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        assert!(
            matches!(
                command.primary_intent(),
                Some(IntentKind::ArbitraryExec { runner }) if runner == "git execution override"
            ),
            "expected git execution override for {script:?}"
        );
        assert!(command.effects.iter().any(|effect| matches!(
            effect,
            Effect::ProcessExec { runner } if runner == "git execution override"
        )));

        for script in [
            "git pull --rebase --upload-pack=/tmp/helper origin",
            "git push --force-with-lease --receive-pack=/tmp/helper origin main",
            "git clone --recurse-submodules --upload-pack=/tmp/helper /local/repo",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(
                matches!(
                    command.primary_intent(),
                    Some(IntentKind::ArbitraryExec { runner }) if runner == "git execution override"
                ),
                "expected git execution override for {script:?}"
            );
        }

        for script in [
            "git status -uno",
            "git push -u origin main",
            "git fetch -u origin",
            "git pull --rebase origin",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(
                !command
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
                "unexpected arbitrary_exec intent for {script:?}"
            );
        }
    }

    #[test]
    fn launcher_without_command_keeps_process_control() {
        for script in ["nohup", "nice", "setsid"] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(matches!(
                command.primary_intent(),
                Some(IntentKind::ProcessControl { .. })
            ));
            assert!(!command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })));
        }
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_passwd_positional_passwords() {
        for (raw, expected) in [
            (&["passwd", "-6", "MARKER"][..], &["passwd"][..]),
            (&["passwd", "-5", "MARKER"][..], &["passwd"][..]),
            (&["passwd", "-1", "MARKER"][..], &["passwd"][..]),
            (&["passwd", "-apr1", "MARKER"][..], &["passwd"][..]),
            (
                &["passwd", "-6", "-salt", "SALT", "MARKER"][..],
                &["passwd"][..],
            ),
            (
                &["passwd", "-6", "-salt=SALT", "MARKER"][..],
                &["passwd"][..],
            ),
            (
                &["passwd", "-6", "-saltSALT", "MARKER"][..],
                &["passwd"][..],
            ),
            (&["passwd", "-salt", "-in", "MARKER"][..], &["passwd"][..]),
            (
                &[
                    "passwd",
                    "-6",
                    "-salt",
                    "SALT",
                    "-in",
                    "passwords.txt",
                    "MARKER",
                ][..],
                &["passwd", "passwords.txt"][..],
            ),
            (
                &["openssl", "passwd", "-6", "MARKER"][..],
                &["openssl", "passwd"][..],
            ),
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert_eq!(
                filtered,
                args(expected),
                "unexpected filtered operands for {raw:?}"
            );
            assert!(filtered.iter().all(|arg| !arg.contains("MARKER")));
        }
    }

    #[test]
    fn openssl_passwd_positional_secrets_do_not_leak() {
        for (script, expected_file) in [
            ("openssl passwd -6 MARKER", None),
            ("openssl passwd -apr1 MARKER", None),
            ("openssl passwd -6 -salt SALT MARKER", None),
            (
                "openssl passwd -6 -in passwords.txt MARKER",
                Some("passwords.txt"),
            ),
            (
                "openssl passwd -6 -salt SALT -in passwords.txt MARKER",
                Some("passwords.txt"),
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let actions = command.describe_actions();
            let paths = command.affected_paths();

            assert!(
                actions.iter().all(|action| !action.contains("MARKER")),
                "password leaked in action description for {script:?}: {actions:?}"
            );
            assert!(
                paths.iter().all(|path| !path.contains("MARKER")),
                "password leaked in affected paths for {script:?}: {paths:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("MARKER")),
                "password leaked in effects for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains("MARKER")),
                "password leaked in intents for {script:?}"
            );
            if let Some(file) = expected_file {
                assert!(
                    paths.iter().any(|path| path == file),
                    "input file missing from paths for {script:?}: {paths:?}"
                );
            }
        }
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_kdfopts() {
        for raw in [
            &["kdf", "-keylen", "32", "-kdfopt", "pass:MARKER", "PBKDF2"][..],
            &["kdf", "-keylen", "32", "--kdfopt", "pass:MARKER", "PBKDF2"][..],
            &["kdf", "-keylen", "32", "-kdfopt=pass:MARKER", "PBKDF2"][..],
            &["kdf", "-keylen", "32", "--kdfopt=pass:MARKER", "PBKDF2"][..],
            &["kdf", "-keylen", "32", "-kdfoptpass:MARKER", "PBKDF2"][..],
            &[
                "kdf",
                "-keylen",
                "32",
                "-kdfopt",
                "hexpass:MARKER",
                "PBKDF2",
            ][..],
            &["kdf", "-keylen", "32", "-kdfopt", "key:MARKER", "PBKDF2"][..],
            &["kdf", "-keylen", "32", "-kdfopt", "hexkey:MARKER", "PBKDF2"][..],
            &["kdf", "-keylen", "32", "-kdfopt", "secret:MARKER", "PBKDF2"][..],
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert!(
                filtered.iter().all(|arg| !arg.contains("MARKER")),
                "secret leaked in filtered operands for {raw:?}: {filtered:?}"
            );
            assert!(
                filtered.iter().any(|arg| arg == "PBKDF2"),
                "algorithm missing from filtered operands for {raw:?}: {filtered:?}"
            );
        }

        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "kdf",
                "-keylen",
                "32",
                "-kdfopt",
                "salt:salty",
                "-kdfopt=digest:SHA256",
                "-kdfoptcipher:AES-256-CBC",
                "-kdfopt",
                "iter:1000",
                "-kdfopt",
                "pass:MARKER",
                "PBKDF2",
            ]),
            &args(&[]),
        );
        assert_eq!(
            filtered,
            args(&[
                "kdf",
                "32",
                "salt:salty",
                "digest:SHA256",
                "cipher:AES-256-CBC",
                "iter:1000",
                "PBKDF2",
            ])
        );
    }

    #[test]
    fn openssl_kdfopts_do_not_leak_into_actions_or_paths() {
        for script in [
            "openssl kdf -keylen 32 -kdfopt pass:MARKER -kdfopt salt:salty PBKDF2",
            "openssl kdf -keylen 32 --kdfopt=pass:MARKER PBKDF2",
            "openssl kdf -keylen 32 -kdfoptkey:MARKER PBKDF2",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let actions = command.describe_actions();
            let paths = command.affected_paths();

            assert!(
                actions.iter().all(|action| !action.contains("MARKER")),
                "secret leaked in action description for {script:?}: {actions:?}"
            );
            assert!(
                paths.iter().all(|path| !path.contains("MARKER")),
                "secret leaked in affected paths for {script:?}: {paths:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("MARKER")),
                "secret leaked in effects for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains("MARKER")),
                "secret leaked in intents for {script:?}"
            );
            assert!(
                paths.iter().any(|path| path == "PBKDF2"),
                "algorithm missing from paths for {script:?}: {paths:?}"
            );
        }
    }

    #[test]
    fn git_remote_add_clustered_fetch_option_arity() {
        assert!(git_remote_add_requests_fetch(&args(&[
            "-ft",
            "main",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(git_remote_add_requests_fetch(&args(&[
            "-f",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(git_remote_add_requests_fetch(&args(&[
            "-t",
            "main",
            "-f",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(git_remote_add_requests_fetch(&args(&[
            "--fetch",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(git_remote_add_requests_fetch(&args(&[
            "-ftmain",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(!git_remote_add_requests_fetch(&args(&[
            "-tf",
            "main",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(!git_remote_add_requests_fetch(&args(&[
            "-t",
            "main",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(!git_remote_add_requests_fetch(&args(&[
            "-t",
            "--fetch",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(!git_remote_add_requests_fetch(&args(&[
            "--track",
            "--fetch",
            "origin",
            "https://blocked.example/repo.git",
        ])));
        assert!(!git_remote_add_requests_fetch(&args(&[
            "--",
            "-f",
            "origin",
            "https://blocked.example/repo.git",
        ])));
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_psk_options() {
        for raw in [
            &[
                "s_client",
                "-connect",
                "host.example:443",
                "-psk",
                "MARKER",
                "-in",
                "input.pem",
            ][..],
            &[
                "s_client",
                "-connect",
                "host.example:443",
                "--psk",
                "MARKER",
                "-in",
                "input.pem",
            ][..],
            &[
                "s_client",
                "-connect",
                "host.example:443",
                "-psk=MARKER",
                "-in",
                "input.pem",
            ][..],
            &[
                "s_client",
                "-connect",
                "host.example:443",
                "--psk=MARKER",
                "-in",
                "input.pem",
            ][..],
            &[
                "s_client",
                "-connect",
                "host.example:443",
                "-pskMARKER",
                "-in",
                "input.pem",
            ][..],
            &[
                "s_client",
                "-connect",
                "host.example:443",
                "--pskMARKER",
                "-in",
                "input.pem",
            ][..],
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert_eq!(
                filtered,
                args(&["s_client", "input.pem"]),
                "unexpected filtered operands for {raw:?}"
            );
            assert!(filtered.iter().all(|arg| !arg.contains("MARKER")));
        }
    }

    #[test]
    fn openssl_s_client_connect_emits_network_intents_without_psk_leak() {
        for (script, expected_file) in [
            ("openssl s_client -connect host.example:443", None),
            (
                "openssl s_client -connect host.example:443 -psk MARKER",
                None,
            ),
            (
                "openssl s_client -connect host.example:443 --psk MARKER",
                None,
            ),
            (
                "openssl s_client -connect host.example:443 -psk=MARKER",
                None,
            ),
            (
                "openssl s_client -connect host.example:443 --psk=MARKER",
                None,
            ),
            (
                "openssl s_client -connect host.example:443 -pskMARKER",
                None,
            ),
            (
                "openssl s_client -connect host.example:443 --pskMARKER",
                None,
            ),
            (
                "openssl s_client -connect host.example:443 -psk MARKER -in input.pem",
                Some("input.pem"),
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let actions = command.describe_actions();
            let paths = command.affected_paths();

            let mut saw_send = false;
            let mut saw_receive = false;
            for intent in &command.intents {
                let (seen, domains, ports) = match intent {
                    IntentKind::NetworkSend { domains, ports, .. } => {
                        (&mut saw_send, domains, ports)
                    }
                    IntentKind::NetworkReceive { domains, ports, .. } => {
                        (&mut saw_receive, domains, ports)
                    }
                    _ => continue,
                };
                *seen = true;
                assert!(
                    domains.iter().any(|domain| domain == "host.example"),
                    "network domain missing for {script:?}: {domains:?}"
                );
                assert!(
                    ports.contains(&443),
                    "network port missing for {script:?}: {ports:?}"
                );
            }
            assert!(
                saw_send && saw_receive,
                "expected network_send and network_receive intents for {script:?}: {:?}",
                command.intents
            );
            assert!(
                command.has_network_effect(),
                "expected network effect for {script:?}"
            );
            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == "host.example:443"),
                "network target missing for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command.affected_ports().contains(&443),
                "network port missing from effects for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                actions.iter().all(|action| !action.contains("MARKER")),
                "psk leaked in action description for {script:?}: {actions:?}"
            );
            assert!(
                paths.iter().all(|path| !path.contains("MARKER")),
                "psk leaked in affected paths for {script:?}: {paths:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("MARKER")),
                "psk leaked in effects for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains("MARKER")),
                "psk leaked in intents for {script:?}"
            );
            if let Some(file) = expected_file {
                assert!(
                    paths.iter().any(|path| path == file),
                    "input file missing from paths for {script:?}: {paths:?}"
                );
            }
        }
    }

    #[test]
    fn openssl_s_client_endpoints_normalize_connection_targets() {
        for (raw, expected) in [
            (
                &["openssl", "s_client", "-connect", "host.example:443"][..],
                &["host.example:443"][..],
            ),
            (
                &["openssl", "s_client", "-connect", "example.org:https"][..],
                &["example.org:https"][..],
            ),
            (
                &["openssl", "s_client", "-connect", "blocked.example"][..],
                &["blocked.example:4433"][..],
            ),
            (
                &["openssl", "s_client", "-connect=blocked.example"][..],
                &["blocked.example:4433"][..],
            ),
            (
                &["openssl", "s_client", "-connect=blocked.example:8443"][..],
                &["blocked.example:8443"][..],
            ),
            (
                &["openssl", "s_client", "--connect=blocked.example:8443"][..],
                &["blocked.example:8443"][..],
            ),
            (
                &["openssl", "s_client", "-connectblocked.example:8443"][..],
                &["blocked.example:8443"][..],
            ),
            (
                &["openssl", "s_client", "--connectblocked.example:8443"][..],
                &["blocked.example:8443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-host",
                    "blocked.example",
                    "-port",
                    "8443",
                ][..],
                &["blocked.example:8443"][..],
            ),
            (
                &["openssl", "s_client", "-host", "blocked.example"][..],
                &["blocked.example:4433"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "--host=blocked.example",
                    "--port=8443",
                ][..],
                &["blocked.example:8443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-port",
                    "8443",
                    "-connect",
                    "blocked.example",
                ][..],
                &["blocked.example:8443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-connect",
                    "blocked.example",
                    "-port",
                    "8443",
                ][..],
                &["blocked.example:8443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-port",
                    "8443",
                    "-host",
                    "blocked.example",
                ][..],
                &["blocked.example:8443"][..],
            ),
            (
                &["openssl", "s_client", "-port", "8443", "positional.example"][..],
                &["positional.example:8443"][..],
            ),
            (
                &["openssl", "s_client", "positional.example", "-port", "8443"][..],
                &["positional.example:8443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-port",
                    "8443",
                    "-connect",
                    "blocked.example:9443",
                ][..],
                &["blocked.example:9443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-msg",
                    "-msgfile",
                    "trace.log",
                    "-connect",
                    "host.example:443",
                ][..],
                &["host.example:443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-msgfile=trace.log",
                    "-connect",
                    "host.example:443",
                ][..],
                &["host.example:443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-psk_identity",
                    "customer.example",
                    "-psk",
                    "01234567",
                    "-connect",
                    "host.example:443",
                ][..],
                &["host.example:443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-psk_identity_hint",
                    "hint.example",
                    "-connect",
                    "host.example:443",
                ][..],
                &["host.example:443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-psk_session",
                    "session.pem",
                    "-connect",
                    "host.example:443",
                ][..],
                &["host.example:443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-psksecret",
                    "-connect",
                    "host.example:443",
                ][..],
                &["host.example:443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-in",
                    "input.pem",
                    "positional.example:9443",
                ][..],
                &["positional.example:9443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "-in",
                    "input.pem",
                    "positional.example",
                ][..],
                &["host.example:443", "positional.example:4433"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-pass",
                    "pass:1234",
                    "-cipher",
                    "HIGH",
                    "positional.example",
                ][..],
                &["positional.example:4433"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "-pass",
                    "pass:1234",
                ][..],
                &["host.example:443"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "-proxy",
                    "proxy.example:8080",
                    "-proxy_pass",
                    "pass:1234",
                ][..],
                &["host.example:443", "proxy.example:8080"][..],
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "--connect=host.example:443",
                    "--proxy=proxy.example:8080",
                    "--proxy_pass=pass:1234",
                ][..],
                &["host.example:443", "proxy.example:8080"][..],
            ),
        ] {
            let endpoints = openssl_s_client_endpoints(&args(raw));
            assert_eq!(
                endpoints,
                args(expected),
                "unexpected endpoints for {raw:?}"
            );
            assert!(endpoints.iter().all(|endpoint| !endpoint.contains("pass")));
        }
    }

    #[test]
    fn openssl_s_client_hostname_host_port_and_positional_targets_emit_network() {
        for (script, expected_endpoint, expected_domain, expected_port) in [
            (
                "openssl s_client -connect blocked.example",
                "blocked.example:4433",
                "blocked.example",
                4433u16,
            ),
            (
                "openssl s_client -connect=blocked.example:8443",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client --connect=blocked.example",
                "blocked.example:4433",
                "blocked.example",
                4433,
            ),
            (
                "openssl s_client -connectblocked.example:8443",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client -host blocked.example -port 8443",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client --host=blocked.example --port=8443",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client -host blocked.example",
                "blocked.example:4433",
                "blocked.example",
                4433,
            ),
            (
                "openssl s_client -port 8443 -connect blocked.example",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client -connect blocked.example -port 8443",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client -port 8443 -host blocked.example",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client -port 8443 blocked.example",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client blocked.example -port 8443",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client -port 8443 -connect blocked.example:9443",
                "blocked.example:9443",
                "blocked.example",
                9443,
            ),
            (
                "openssl s_client blocked.example",
                "blocked.example:4433",
                "blocked.example",
                4433,
            ),
            (
                "openssl s_client blocked.example:8443",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
            (
                "openssl s_client -in input.pem blocked.example",
                "blocked.example:4433",
                "blocked.example",
                4433,
            ),
            (
                "openssl s_client -pass pass:1234 -cipher HIGH blocked.example:8443",
                "blocked.example:8443",
                "blocked.example",
                8443,
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();

            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == expected_endpoint),
                "network target missing for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == expected_domain),
                "network domain missing for {script:?}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&expected_port),
                "network port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                command.has_network_effect(),
                "expected network effect for {script:?}"
            );
            assert!(
                paths.iter().all(|path| path != expected_endpoint
                    && !path.contains(expected_domain)
                    && !path.contains("blocked.example")
                    && !path.contains("1234")),
                "endpoint or credential leaked into paths for {script:?}: {paths:?}"
            );
            assert!(
                command.intents.iter().all(|intent| {
                    let debug = format!("{intent:?}");
                    !debug.contains("pass:1234") && !debug.contains("HIGH")
                }),
                "endpoint/credential operands leaked into intents for {script:?}: {:?}",
                command.intents
            );
        }
    }

    #[test]
    fn openssl_s_client_service_names_preserve_host_without_default_port() {
        for (script, expected_endpoint, expected_domain) in [
            (
                "openssl s_client -connect example.org:https",
                "example.org:https",
                "example.org",
            ),
            (
                "openssl s_client -host example.org:https",
                "example.org:https",
                "example.org",
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == expected_endpoint),
                "network endpoint missing for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == expected_domain),
                "network domain missing for {script:?}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().is_empty(),
                "unexpected numeric port for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                command.has_network_effect(),
                "expected network effect for {script:?}"
            );
        }
    }

    #[test]
    fn openssl_s_client_portless_proxy_inherits_destination_service() {
        assert_eq!(
            openssl_s_client_endpoints(&args(&[
                "openssl",
                "s_client",
                "-connect",
                "api.example:8443",
                "-proxy",
                "proxy.example",
            ])),
            args(&["api.example:8443", "proxy.example:8443"])
        );
        assert_eq!(
            openssl_s_client_endpoints(&args(&[
                "openssl",
                "s_client",
                "-proxy",
                "proxy.example",
                "-connect",
                "api.example:8443",
            ])),
            args(&["proxy.example:8443", "api.example:8443"])
        );

        for script in [
            "openssl s_client -connect api.example:8443 -proxy proxy.example",
            "openssl s_client -proxy proxy.example -connect api.example:8443",
            "openssl s_client --connect=api.example:8443 --proxy=proxy.example",
            "openssl s_client --proxy=proxy.example --connect=api.example:8443",
            "openssl s_client -host api.example -port 8443 -proxy proxy.example",
            "openssl s_client -proxy proxy.example -host api.example -port 8443",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let targets = command.network_targets();
            let domains = command.network_domains();
            let ports = command.affected_ports();

            assert!(
                targets.iter().any(|target| target == "api.example:8443"),
                "destination endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                targets.iter().any(|target| target == "proxy.example:8443"),
                "proxy endpoint did not inherit 8443 for {script:?}: {targets:?}"
            );
            assert!(
                targets.iter().all(|target| target != "proxy.example:4433"),
                "proxy endpoint kept default 4433 for {script:?}: {targets:?}"
            );
            for domain in ["api.example", "proxy.example"] {
                assert!(
                    domains.iter().any(|candidate| candidate.as_str() == domain),
                    "domain {domain} missing for {script:?}: {domains:?}"
                );
            }
            assert!(
                ports.contains(&8443),
                "inherited port 8443 missing for {script:?}: {ports:?}"
            );
            assert!(
                !ports.contains(&4433),
                "default port 4433 leaked for {script:?}: {ports:?}"
            );
        }
    }

    #[test]
    fn openssl_s_client_proxy_port_override_and_default_without_connect() {
        for (script, expected_targets, expected_ports) in [
            (
                "openssl s_client -connect api.example:8443 -proxy proxy.example:9443",
                &["api.example:8443", "proxy.example:9443"][..],
                &[8443u16, 9443][..],
            ),
            (
                "openssl s_client -proxy proxy.example:9443 -connect api.example:8443",
                &["proxy.example:9443", "api.example:8443"][..],
                &[8443u16, 9443][..],
            ),
            (
                "openssl s_client -connect api.example -proxy proxy.example:9443",
                &["api.example:4433", "proxy.example:9443"][..],
                &[4433u16, 9443][..],
            ),
            (
                "openssl s_client -proxy proxy.example:9443 -connect api.example",
                &["proxy.example:9443", "api.example:4433"][..],
                &[4433u16, 9443][..],
            ),
            (
                "openssl s_client -proxy proxy.example",
                &["proxy.example:4433"][..],
                &[4433u16][..],
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let targets = command.network_targets();
            let ports = command.affected_ports();

            for expected in expected_targets {
                assert!(
                    targets.iter().any(|target| target == expected),
                    "network target {expected} missing for {script:?}: {targets:?}"
                );
            }
            for expected in expected_ports {
                assert!(
                    ports.contains(expected),
                    "network port {expected} missing for {script:?}: {ports:?}"
                );
            }
            assert_eq!(
                ports.len(),
                expected_ports.len(),
                "unexpected affected ports for {script:?}: {ports:?}"
            );
        }
    }

    #[test]
    fn openssl_s_client_portless_proxy_inherits_named_service() {
        let script = "openssl s_client -connect api.example:https -proxy proxy.example";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");

        assert_eq!(
            openssl_s_client_endpoints(&args(&[
                "openssl",
                "s_client",
                "-connect",
                "api.example:https",
                "-proxy",
                "proxy.example",
            ])),
            args(&["api.example:https", "proxy.example:https"])
        );
        for target in ["api.example:https", "proxy.example:https"] {
            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|candidate| candidate == target),
                "named-service target {target} missing for {script:?}: {:?}",
                command.network_targets()
            );
        }
        for domain in ["api.example", "proxy.example"] {
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|candidate| candidate.as_str() == domain),
                "domain {domain} missing for {script:?}: {:?}",
                command.network_domains()
            );
        }
        assert!(
            command.affected_ports().is_empty(),
            "unexpected numeric port for named services in {script:?}: {:?}",
            command.affected_ports()
        );
    }

    #[test]
    fn openssl_s_client_service_inheritance_is_bounded() {
        let service = "s".repeat(4096);
        let connect = format!("api.example:{service}");
        let mut raw = args(&["openssl", "s_client", "-connect", &connect]);
        const PROXIES: usize = 512;
        for index in 0..PROXIES {
            raw.push("-proxy".to_string());
            raw.push(format!("proxy{index}.example"));
        }

        let endpoints = openssl_s_client_endpoints(&raw);
        assert_eq!(endpoints.len(), PROXIES + 1);
        assert!(
            endpoints.iter().any(|endpoint| endpoint == &connect),
            "destination host evidence lost"
        );
        for index in 0..PROXIES {
            let prefix = format!("proxy{index}.example:");
            assert!(
                endpoints
                    .iter()
                    .any(|endpoint| endpoint.starts_with(&prefix)),
                "proxy host evidence lost at {index}"
            );
        }

        let inherited_copies = endpoints
            .iter()
            .filter(|endpoint| endpoint.contains(&service))
            .count();
        assert!(inherited_copies < PROXIES);
        assert!(
            inherited_copies * service.len() <= OPENSSL_S_CLIENT_SYNTHESIZED_ENDPOINT_MAX_BYTES,
            "service copies bypassed the synthesis budget: {inherited_copies}"
        );
        let total_bytes: usize = endpoints.iter().map(String::len).sum();
        assert!(
            total_bytes
                <= OPENSSL_S_CLIENT_SYNTHESIZED_ENDPOINT_MAX_BYTES
                    + service.len()
                    + endpoints.len() * 32,
            "aggregate endpoint output was not bounded: {total_bytes} bytes"
        );
        assert!(
            endpoints
                .iter()
                .any(|endpoint| endpoint == "proxy511.example:4433"),
            "exhausted budget did not retain default-service proxy host"
        );
    }

    #[test]
    fn openssl_s_client_zero_padded_numeric_ports_are_canonicalized() {
        let padded = format!("{}80", "0".repeat(4096));
        let padded_endpoint = format!("example.org:{padded}");
        assert_eq!(
            openssl_s_client_endpoints(&args(&[
                "openssl",
                "s_client",
                "-connect",
                &padded_endpoint,
                "-connect",
                "other.example",
            ])),
            args(&["example.org:80", "other.example:4433"])
        );

        for (script, expected_targets) in [
            (
                format!(
                    "openssl s_client -connect example.org:{padded} -connect other.example:{padded}"
                ),
                args(&["example.org:80", "other.example:80"]),
            ),
            (
                format!("openssl s_client -port {padded} example.org other.example"),
                args(&["example.org:80", "other.example:80"]),
            ),
            (
                format!("openssl s_client -connect [2001:db8::1]:{padded}"),
                args(&["[2001:db8::1]:80"]),
            ),
        ] {
            let syntax = parse_script(&script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert_eq!(command.network_targets(), expected_targets);
            assert_eq!(command.affected_ports(), vec![80]);
            assert!(
                command
                    .network_targets()
                    .iter()
                    .all(|target| target.len() < padded.len() && !target.contains(&padded)),
                "padded port leaked into targets for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains(&padded)),
                "padded port leaked into effects for {script:?}: {:?}",
                command.effects
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains(&padded)),
                "padded port leaked into intents for {script:?}: {:?}",
                command.intents
            );
        }
    }

    #[test]
    fn openssl_s_client_service_endpoints_preserve_order_and_deduplicate_many_hosts() {
        let count = 256usize;
        let mut script = String::from("openssl s_client");
        let mut expected_targets = Vec::new();
        let mut expected_domains = Vec::new();
        for index in 0..count {
            let endpoint = format!("host{index}.example:https");
            script.push_str(" -connect ");
            script.push_str(&endpoint);
            expected_targets.push(endpoint);
            expected_domains.push(format!("host{index}.example"));
        }
        for index in (0..count).rev() {
            script.push_str(" -connect host");
            script.push_str(&index.to_string());
            script.push_str(".example:https");
        }
        script.push_str(" -connect 192.0.2.1:https -connect 192.0.2.1:https");
        expected_targets.push("192.0.2.1:https".to_string());

        let syntax = parse_script(&script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");

        assert_eq!(command.network_targets(), expected_targets);
        assert_eq!(command.network_domains(), expected_domains);
        assert_eq!(command.network_ip_addresses(), vec!["192.0.2.1"]);
        assert!(command.affected_ports().is_empty());
        assert!(command.has_network_effect());
    }

    #[test]
    fn openssl_s_client_mixed_service_endpoints_preserve_encounter_order() {
        let script = "openssl s_client -connect a.example:443 -connect b.example:https -connect a.example:443 -connect c.example:8443 -connect b.example:https -connect d.example:http -connect c.example:8443";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");

        assert_eq!(
            command.network_targets(),
            args(&[
                "a.example:443",
                "b.example:https",
                "c.example:8443",
                "d.example:http",
            ]),
            "mixed endpoint targets reordered for {script:?}"
        );
        assert_eq!(
            command.network_domains(),
            args(&["a.example", "b.example", "c.example", "d.example"]),
            "mixed endpoint domains reordered for {script:?}"
        );
        let ports = command.affected_ports();
        assert!(
            ports.contains(&443) && ports.contains(&8443),
            "numeric endpoint ports missing for {script:?}: {ports:?}"
        );
        assert_eq!(
            ports.len(),
            2,
            "unexpected endpoint ports for {script:?}: {ports:?}"
        );
    }

    #[test]
    fn openssl_s_client_endpoints_and_proxy_user_do_not_become_file_operands() {
        for (script, expected_endpoints, expected_files, forbidden) in [
            (
                "openssl s_client -connect blocked.example -proxy_user USERMARKER -in input.pem -cert cert.pem -key key.pem -out out.pem -pass pass:PASSMARKER -proxy_pass pass:PROXYMARKER -psk PSKMARKER",
                &["blocked.example:4433"][..],
                &["input.pem", "cert.pem", "key.pem", "out.pem"][..],
                &[
                    "blocked.example",
                    "USERMARKER",
                    "PASSMARKER",
                    "PROXYMARKER",
                    "PSKMARKER",
                ][..],
            ),
            (
                "openssl s_client -host host.example -port 8443 -proxy_user USERMARKER -cert cert.pem -key key.pem positional.example:9443",
                &["host.example:8443", "positional.example:9443"][..],
                &["cert.pem", "key.pem"][..],
                &[
                    "host.example",
                    "positional.example",
                    "8443",
                    "9443",
                    "USERMARKER",
                ][..],
            ),
            (
                "openssl s_client --host=h2.example --port=7443 --proxy_user=USERMARKER -in=input.pem -cert=cert.pem --key=key.pem -out=out.pem p.example",
                &["h2.example:7443", "p.example:7443"][..],
                &["input.pem", "cert.pem", "key.pem", "out.pem"][..],
                &["h2.example", "p.example", "7443", "USERMARKER"][..],
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();
            let actions = command.describe_actions();

            for &endpoint in expected_endpoints {
                assert!(
                    command
                        .network_targets()
                        .iter()
                        .any(|target| target == endpoint),
                    "network target {endpoint} missing for {script:?}: {:?}",
                    command.network_targets()
                );
            }
            for &file in expected_files {
                assert!(
                    paths.iter().any(|path| path == file),
                    "file operand {file} missing from paths for {script:?}: {paths:?}"
                );
            }
            for &token in forbidden {
                assert!(
                    paths.iter().all(|path| !path.contains(token)),
                    "endpoint or credential {token} leaked into paths for {script:?}: {paths:?}"
                );
                assert!(
                    actions.iter().all(|action| {
                        !(action.starts_with("read file") || action.starts_with("write file"))
                            || !action.contains(token)
                    }),
                    "endpoint or credential {token} leaked into file actions for {script:?}: {actions:?}"
                );
                assert!(
                    command.effects.iter().all(|effect| match effect {
                        Effect::FileRead { paths } | Effect::FileWrite { paths, .. } => {
                            paths.iter().all(|path| !path.contains(token))
                        }
                        _ => true,
                    }),
                    "endpoint or credential {token} leaked into file effects for {script:?}: {:?}",
                    command.effects
                );
                assert!(
                    command.intents.iter().all(|intent| match intent {
                        IntentKind::ReadFiles { targets }
                        | IntentKind::WriteFiles { targets, .. } => {
                            targets.iter().all(|target| !target.contains(token))
                        }
                        _ => true,
                    }),
                    "endpoint or credential {token} leaked into file intents for {script:?}: {:?}",
                    command.intents
                );
                if token.contains("MARKER") {
                    assert!(
                        actions.iter().all(|action| !action.contains(token)),
                        "credential {token} leaked into actions for {script:?}: {actions:?}"
                    );
                    assert!(
                        command
                            .effects
                            .iter()
                            .all(|effect| !format!("{effect:?}").contains(token)),
                        "credential {token} leaked into effects for {script:?}"
                    );
                    assert!(
                        command
                            .intents
                            .iter()
                            .all(|intent| !format!("{intent:?}").contains(token)),
                        "credential {token} leaked into intents for {script:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn openssl_s_client_psk_exact_options_precede_attached_prefix() {
        let filtered = strip_sensitive_operands(
            "openssl",
            &args(&[
                "s_client",
                "-psk_identity",
                "customer.example",
                "-psk",
                "01234567",
                "-psk_session",
                "session.pem",
                "-connect",
                "host.example:443",
            ]),
            &args(&[]),
        );
        assert_eq!(filtered, args(&["s_client", "session.pem"]));

        for (script, expected_file) in [
            (
                "openssl s_client -psk_identity customer.example -psk 01234567 -connect host.example:443",
                None,
            ),
            (
                "openssl s_client -psk_identity_hint hint.example -connect host.example:443",
                None,
            ),
            (
                "openssl s_client -psk_session session.pem -connect host.example:443",
                Some("session.pem"),
            ),
            (
                "openssl s_client -psksecret -connect host.example:443",
                None,
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let targets = command.network_targets();
            let domains = command.network_domains();
            let paths = command.affected_paths();

            assert!(
                targets.iter().any(|target| target == "host.example:443"),
                "expected connect endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                command.affected_ports().contains(&443),
                "expected connect port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                !command.affected_ports().contains(&4433),
                "PSK option operand became a default-port endpoint for {script:?}: {:?}",
                command.affected_ports()
            );
            for forbidden in [
                "customer.example",
                "hint.example",
                "01234567",
                "psksecret",
                "session.pem",
            ] {
                assert!(
                    targets.iter().all(|target| !target.contains(forbidden)),
                    "PSK operand {forbidden} leaked into network targets for {script:?}: {targets:?}"
                );
                assert!(
                    domains.iter().all(|domain| !domain.contains(forbidden)),
                    "PSK operand {forbidden} leaked into network domains for {script:?}: {domains:?}"
                );
            }
            for forbidden in ["customer.example", "hint.example", "01234567", "psksecret"] {
                assert!(
                    paths.iter().all(|path| !path.contains(forbidden)),
                    "PSK operand {forbidden} leaked into paths for {script:?}: {paths:?}"
                );
            }
            if let Some(file) = expected_file {
                assert!(
                    paths.iter().any(|path| path == file),
                    "PSK session file {file} missing from paths for {script:?}: {paths:?}"
                );
            }
        }
    }

    #[test]
    fn openssl_s_client_diagnostic_file_options_become_file_operands_not_endpoints() {
        for script in [
            "openssl s_client -msg -msgfile trace.log -connect host.example:443",
            "openssl s_client -msg -connect host.example:443 -msgfile trace.log",
            "openssl s_client -msg -msgfile=trace.log -connect host.example:443",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();
            let targets = command.network_targets();
            let domains = command.network_domains();
            let ports = command.affected_ports();

            assert!(
                paths.iter().any(|path| path == "trace.log"),
                "diagnostic file missing from paths for {script:?}: {paths:?}"
            );
            assert!(
                targets.iter().any(|target| target == "host.example:443"),
                "connect endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                targets.iter().all(|target| !target.contains("trace.log")),
                "diagnostic file leaked into network targets for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().all(|domain| !domain.contains("trace.log")),
                "diagnostic file leaked into network domains for {script:?}: {domains:?}"
            );
            assert!(
                !ports.contains(&4433),
                "diagnostic file became a default-port endpoint for {script:?}: {ports:?}"
            );
        }
    }

    #[test]
    fn openssl_s_client_credentials_do_not_leak_into_network_targets_or_effects() {
        for (script, expected_domain, expected_port, expected_file) in [
            (
                "openssl s_client -connect host.example:443 -pass pass:1234",
                "host.example",
                443u16,
                None,
            ),
            (
                "openssl s_client --connect=blocked.example:8443 -pass pass:1234",
                "blocked.example",
                8443,
                None,
            ),
            (
                "openssl s_client -connect=blocked.example:8443 -pass pass:1234",
                "blocked.example",
                8443,
                None,
            ),
            (
                "openssl s_client -connectblocked.example:8443 --pass=pass:1234",
                "blocked.example",
                8443,
                None,
            ),
            (
                "openssl s_client --connectblocked.example:8443 -pass pass:1234",
                "blocked.example",
                8443,
                None,
            ),
            (
                "openssl s_client -connect host.example:443 -pass pass:1234 -in input.pem",
                "host.example",
                443,
                Some("input.pem"),
            ),
            (
                "openssl s_client --connect=blocked.example:8443 -pass pass:1234 -in input.pem",
                "blocked.example",
                8443,
                Some("input.pem"),
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let actions = command.describe_actions();
            let paths = command.affected_paths();

            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == &format!("{expected_domain}:{expected_port}")),
                "network target missing for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == expected_domain),
                "network domain missing for {script:?}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&expected_port),
                "network port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                !command.affected_ports().contains(&1234),
                "credential-shaped port leaked for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                command
                    .network_targets()
                    .iter()
                    .all(|target| !target.contains("pass") && !target.contains("1234")),
                "credential leak in network targets for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .all(|domain| domain != "pass" && !domain.contains("1234")),
                "credential leak in network domains for {script:?}: {:?}",
                command.network_domains()
            );
            let forbidden = ["pass", "pass:1234", "1234"];
            assert!(
                actions
                    .iter()
                    .all(|action| forbidden.iter().all(|token| !action.contains(token))),
                "credential leaked in actions for {script:?}: {actions:?}"
            );
            assert!(
                paths
                    .iter()
                    .all(|path| forbidden.iter().all(|token| !path.contains(token))),
                "credential leaked in paths for {script:?}: {paths:?}"
            );
            assert!(
                command.effects.iter().all(|effect| {
                    let debug = format!("{effect:?}");
                    forbidden.iter().all(|token| !debug.contains(token))
                }),
                "credential leaked in effects for {script:?}: {:?}",
                command.effects
            );
            assert!(
                command.intents.iter().all(|intent| {
                    let debug = format!("{intent:?}");
                    forbidden.iter().all(|token| !debug.contains(token))
                }),
                "credential leaked in intents for {script:?}: {:?}",
                command.intents
            );
            if let Some(file) = expected_file {
                assert!(
                    paths.iter().any(|path| path == file),
                    "input file missing from paths for {script:?}: {paths:?}"
                );
            }
        }
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_proxy_pass_options() {
        for (raw, _expected) in [
            (
                &[
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "-proxy_pass",
                    "pass:MARKER",
                    "-in",
                    "input.pem",
                ][..],
                &["s_client", "host.example:443", "input.pem"][..],
            ),
            (
                &[
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "--proxy_pass",
                    "pass:MARKER",
                    "-in",
                    "input.pem",
                ][..],
                &["s_client", "host.example:443", "input.pem"][..],
            ),
            (
                &[
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "-proxy_pass=pass:MARKER",
                    "-in",
                    "input.pem",
                ][..],
                &["s_client", "host.example:443", "input.pem"][..],
            ),
            (
                &[
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "--proxy_pass=pass:MARKER",
                    "-in",
                    "input.pem",
                ][..],
                &["s_client", "host.example:443", "input.pem"][..],
            ),
            (
                &[
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "-proxy_passpass:MARKER",
                    "-in",
                    "input.pem",
                ][..],
                &["s_client", "host.example:443", "input.pem"][..],
            ),
            (
                &[
                    "s_client",
                    "-connect",
                    "host.example:443",
                    "--proxy_passpass:MARKER",
                    "-in",
                    "input.pem",
                ][..],
                &["s_client", "host.example:443", "input.pem"][..],
            ),
            (
                &[
                    "s_client",
                    "-connect=host.example:443",
                    "-proxy_pass",
                    "pass:MARKER",
                    "-in",
                    "input.pem",
                ][..],
                &["s_client", "host.example:443", "input.pem"][..],
            ),
            (
                &[
                    "s_client",
                    "--connect=blocked.example:8443",
                    "-proxy_pass=pass:MARKER",
                    "-in",
                    "input.pem",
                ][..],
                &["s_client", "blocked.example:8443", "input.pem"][..],
            ),
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert_eq!(
                filtered,
                args(&["s_client", "input.pem"]),
                "unexpected filtered operands for {raw:?}"
            );
            assert!(filtered.iter().all(|arg| !arg.contains("MARKER")));
            assert!(filtered.iter().all(|arg| !arg.contains("host.example")));
            assert!(filtered.iter().all(|arg| !arg.contains("blocked.example")));
        }
    }

    #[test]
    fn openssl_proxy_pass_credentials_do_not_leak_into_actions_or_paths() {
        for (script, expected_endpoint, expected_domain, expected_port, expected_file) in [
            (
                "openssl s_client -connect host.example:443 -proxy_pass pass:MARKER -in input.pem",
                "host.example:443",
                "host.example",
                443u16,
                "input.pem",
            ),
            (
                "openssl s_client --proxy_pass=pass:MARKER -connect=blocked.example:8443 -in input.pem",
                "blocked.example:8443",
                "blocked.example",
                8443,
                "input.pem",
            ),
            (
                "openssl s_client -connect host.example:443 --proxy_passpass:MARKER -in input.pem",
                "host.example:443",
                "host.example",
                443,
                "input.pem",
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let actions = command.describe_actions();
            let paths = command.affected_paths();

            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == expected_endpoint),
                "endpoint missing for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == expected_domain),
                "domain missing for {script:?}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&expected_port),
                "port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                paths.iter().all(|path| path != expected_endpoint
                    && !path.contains(expected_domain)),
                "endpoint operand leaked into paths for {script:?}: {paths:?}"
            );
            assert!(
                paths.iter().any(|path| path == expected_file),
                "input file missing from paths for {script:?}: {paths:?}"
            );
            assert!(
                actions.iter().all(|action| !action.contains("MARKER")),
                "proxy password leaked in actions for {script:?}: {actions:?}"
            );
            assert!(
                paths.iter().all(|path| !path.contains("MARKER")),
                "proxy password leaked in paths for {script:?}: {paths:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("MARKER")),
                "proxy password leaked in effects for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains("MARKER")),
                "proxy password leaked in intents for {script:?}"
            );
        }
    }

    #[test]
    fn strip_sensitive_operands_filters_openssl_passwd_after_double_dash_and_password() {
        for (raw, expected) in [
            (&["passwd", "-6", "--", "-in=MARKER"][..], &["passwd"][..]),
            (
                &["passwd", "-6", "--", "-in=MARKER", "-salt", "SALT"][..],
                &["passwd"][..],
            ),
            (
                &["openssl", "passwd", "-6", "--", "-in=MARKER"][..],
                &["openssl", "passwd"][..],
            ),
            (
                &["passwd", "-6", "-in", "passwords.txt", "MARKER"][..],
                &["passwd", "passwords.txt"][..],
            ),
            (
                &[
                    "passwd",
                    "-6",
                    "-in",
                    "passwords.txt",
                    "MARKER",
                    "-in",
                    "later.txt",
                ][..],
                &["passwd", "passwords.txt"][..],
            ),
            (
                &["passwd", "-6", "MARKER", "-in", "later.txt"][..],
                &["passwd"][..],
            ),
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert_eq!(
                filtered,
                args(expected),
                "unexpected filtered operands for {raw:?}"
            );
            assert!(filtered.iter().all(|arg| !arg.contains("MARKER")));
        }
    }

    #[test]
    fn openssl_passwd_double_dash_and_password_operands_do_not_leak() {
        for (script, expected_file) in [
            ("openssl passwd -6 -- -in=MARKER", None),
            ("openssl passwd -6 -in file MARKER", Some("file")),
            ("openssl passwd -6 -in=file MARKER", Some("file")),
            ("openssl passwd -6 MARKER -in=file", None),
            (
                "openssl passwd -6 -in file MARKER -in later.txt",
                Some("file"),
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let actions = command.describe_actions();
            let paths = command.affected_paths();

            assert!(
                actions
                    .iter()
                    .all(|action| !action.contains("MARKER") && !action.contains("--")),
                "password or -- leaked in action description for {script:?}: {actions:?}"
            );
            assert!(
                paths
                    .iter()
                    .all(|path| !path.contains("MARKER") && path != "--"),
                "password or -- leaked in affected paths for {script:?}: {paths:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains("MARKER")),
                "password leaked in effects for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains("MARKER")),
                "password leaked in intents for {script:?}"
            );
            if let Some(file) = expected_file {
                assert!(
                    paths.iter().any(|path| path == file),
                    "input file missing from paths for {script:?}: {paths:?}"
                );
            }
        }
    }

    #[test]
    fn openssl_s_client_psk_identity_leading_dash_operand_does_not_leak() {
        let raw = args(&[
            "openssl",
            "s_client",
            "-psk_identity",
            "-psk",
            "-psk",
            "MARKER",
            "-connect",
            "host.example:443",
        ]);
        let filtered = strip_sensitive_operands("openssl", &raw, &args(&[]));
        assert_eq!(filtered, args(&["openssl", "s_client"]));
        assert_eq!(
            openssl_s_client_endpoints(&raw),
            args(&["host.example:443"])
        );

        let script = "openssl s_client -psk_identity -psk -psk MARKER -connect host.example:443";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        let actions = command.describe_actions();
        let paths = command.affected_paths();

        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == "host.example:443"),
            "expected connect endpoint missing for {script:?}: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_domains()
                .iter()
                .any(|domain| domain == "host.example"),
            "expected connect domain missing for {script:?}: {:?}",
            command.network_domains()
        );
        assert!(
            command.affected_ports().contains(&443),
            "expected connect port missing for {script:?}: {:?}",
            command.affected_ports()
        );
        assert!(
            !command.affected_ports().contains(&4433),
            "PSK operand became a default-port endpoint for {script:?}: {:?}",
            command.affected_ports()
        );
        for forbidden in ["MARKER", "-psk"] {
            assert!(
                command
                    .network_targets()
                    .iter()
                    .all(|target| !target.contains(forbidden)),
                "PSK operand {forbidden} leaked into network targets for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .all(|domain| !domain.contains(forbidden)),
                "PSK operand {forbidden} leaked into network domains for {script:?}: {:?}",
                command.network_domains()
            );
            assert!(
                paths.iter().all(|path| !path.contains(forbidden)),
                "PSK operand {forbidden} leaked into paths for {script:?}: {paths:?}"
            );
            assert!(
                actions.iter().all(|action| !action.contains(forbidden)),
                "PSK operand {forbidden} leaked into actions for {script:?}: {actions:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains(forbidden)),
                "PSK operand {forbidden} leaked into effects for {script:?}: {:?}",
                command.effects
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains(forbidden)),
                "PSK operand {forbidden} leaked into intents for {script:?}: {:?}",
                command.intents
            );
        }
    }

    #[test]
    fn openssl_s_client_defaults_to_localhost_tcp_endpoint() {
        assert_eq!(
            openssl_s_client_endpoints(&args(&["openssl", "s_client"])),
            args(&["localhost:4433"])
        );
        assert_eq!(
            openssl_s_client_endpoints(&args(&["openssl", "s_client", "-port", "8443"])),
            args(&["localhost:8443"])
        );
        assert_eq!(
            openssl_s_client_endpoints(&args(&[
                "openssl",
                "s_client",
                "-unix",
                "/tmp/openssl.sock",
            ])),
            args(&[])
        );
        assert_eq!(
            openssl_s_client_endpoints(&args(&[
                "openssl",
                "s_client",
                "-unix=/tmp/openssl.sock",
                "-port",
                "8443",
            ])),
            args(&[])
        );

        for (script, expected_endpoint, expected_port) in [
            ("openssl s_client", "localhost:4433", 4433u16),
            ("openssl s_client -port 8443", "localhost:8443", 8443),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                command
                    .network_targets()
                    .iter()
                    .any(|target| target == expected_endpoint),
                "default endpoint missing for {script:?}: {:?}",
                command.network_targets()
            );
            assert!(
                command
                    .network_domains()
                    .iter()
                    .any(|domain| domain == "localhost"),
                "default domain missing for {script:?}: {:?}",
                command.network_domains()
            );
            assert!(
                command.affected_ports().contains(&expected_port),
                "default port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                command.has_network_effect(),
                "expected network effect for {script:?}"
            );
        }

        let script = "openssl s_client -unix /tmp/openssl.sock";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        assert!(
            command
                .network_targets()
                .iter()
                .all(|target| !target.contains("localhost")),
            "unix socket mode gained a TCP endpoint for {script:?}: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_domains()
                .iter()
                .all(|domain| domain != "localhost"),
            "unix socket mode gained a localhost domain for {script:?}: {:?}",
            command.network_domains()
        );
        assert!(
            !command.affected_ports().contains(&4433),
            "unix socket mode gained a default TCP port for {script:?}: {:?}",
            command.affected_ports()
        );
    }

    #[test]
    fn openssl_s_client_bind_is_local_and_not_a_remote_endpoint() {
        for raw in [
            &[
                "openssl",
                "s_client",
                "-bind",
                "127.0.0.1:9000",
                "-connect",
                "host.example:443",
            ][..],
            &[
                "openssl",
                "s_client",
                "--bind=127.0.0.1:9000",
                "-connect",
                "host.example:443",
            ][..],
        ] {
            assert_eq!(
                openssl_s_client_endpoints(&args(raw)),
                args(&["host.example:443"])
            );
            assert_eq!(
                strip_sensitive_operands("openssl", &args(raw), &args(&[])),
                args(&["openssl", "s_client"])
            );
        }

        let script = "openssl s_client -bind 127.0.0.1:9000 -connect host.example:443";
        let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        let paths = command.affected_paths();

        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == "host.example:443"),
            "remote endpoint missing for {script:?}: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_targets()
                .iter()
                .all(|target| !target.contains("127.0.0.1") && !target.contains("9000")),
            "local bind leaked into network targets for {script:?}: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_domains()
                .iter()
                .any(|domain| domain == "host.example"),
            "remote domain missing for {script:?}: {:?}",
            command.network_domains()
        );
        assert!(
            command
                .network_domains()
                .iter()
                .all(|domain| !domain.contains("127.0.0.1")),
            "local bind leaked into network domains for {script:?}: {:?}",
            command.network_domains()
        );
        assert!(
            command.affected_ports().contains(&443),
            "remote port missing for {script:?}: {:?}",
            command.affected_ports()
        );
        assert!(
            !command.affected_ports().contains(&9000),
            "local bind port leaked into remote ports for {script:?}: {:?}",
            command.affected_ports()
        );
        assert!(
            paths.iter().all(|path| !path.contains("127.0.0.1")),
            "local bind leaked into paths for {script:?}: {paths:?}"
        );
    }

    #[test]
    fn openssl_s_client_verification_ca_options_are_paths_not_endpoints() {
        for (script, expected_path) in [
            (
                "openssl s_client -verifyCAfile trust.pem -connect host.example:443",
                "trust.pem",
            ),
            (
                "openssl s_client -verifyCAfile=trust.pem -connect host.example:443",
                "trust.pem",
            ),
            (
                "openssl s_client -verifyCApath trustdir -connect host.example:443",
                "trustdir",
            ),
            (
                "openssl s_client --verifyCApath=trustdir -connect host.example:443",
                "trustdir",
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();
            let targets = command.network_targets();
            let domains = command.network_domains();

            assert!(
                paths.iter().any(|path| path == expected_path),
                "verification path {expected_path} missing for {script:?}: {paths:?}"
            );
            assert!(
                targets.iter().any(|target| target == "host.example:443"),
                "connect endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().any(|domain| domain == "host.example"),
                "connect domain missing for {script:?}: {domains:?}"
            );
            assert!(
                targets
                    .iter()
                    .all(|target| !target.contains("trust.pem") && !target.contains("trustdir")),
                "verification path leaked into network targets for {script:?}: {targets:?}"
            );
            assert!(
                domains
                    .iter()
                    .all(|domain| domain != "trust.pem" && domain != "trustdir"),
                "verification path leaked into network domains for {script:?}: {domains:?}"
            );
            assert!(
                !command.affected_ports().contains(&4433),
                "verification path became a default-port endpoint for {script:?}: {:?}",
                command.affected_ports()
            );
        }
    }

    #[test]
    fn openssl_s_client_writerand_and_keylogfile_are_paths_not_endpoints() {
        for (raw, expected_path) in [
            (
                &[
                    "openssl",
                    "s_client",
                    "-writerand",
                    "rand.pem",
                    "-connect",
                    "host.example:443",
                ][..],
                "rand.pem",
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "--writerand=rand.pem",
                    "--connect=host.example:443",
                ][..],
                "rand.pem",
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "-keylogfile",
                    "keys.log",
                    "-connect",
                    "host.example:443",
                ][..],
                "keys.log",
            ),
        ] {
            let filtered = strip_sensitive_operands("openssl", &args(raw), &args(&[]));
            assert_eq!(
                filtered,
                args(&[raw[0], "s_client", expected_path]),
                "unexpected filtered operands for {raw:?}"
            );
            assert_eq!(
                openssl_s_client_endpoints(&args(raw)),
                args(&["host.example:443"]),
                "unexpected endpoints for {raw:?}"
            );

            let script = raw.join(" ");
            let syntax = parse_script(&script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();
            let targets = command.network_targets();
            let domains = command.network_domains();

            assert!(
                paths.iter().any(|path| path == expected_path),
                "file path {expected_path} missing for {script:?}: {paths:?}"
            );
            assert!(
                command.intents.iter().any(|intent| matches!(
                    intent,
                    IntentKind::WriteFiles { targets, .. }
                        if targets.iter().any(|target| target == expected_path)
                )),
                "append/write target {expected_path} missing for {script:?}: {:?}",
                command.intents
            );
            assert!(
                targets.iter().any(|target| target == "host.example:443"),
                "connect endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().any(|domain| domain == "host.example"),
                "connect domain missing for {script:?}: {domains:?}"
            );
            assert!(
                targets.iter().all(|target| !target.contains(expected_path)),
                "file path leaked into network targets for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().all(|domain| !domain.contains(expected_path)),
                "file path leaked into network domains for {script:?}: {domains:?}"
            );
            assert!(
                command.affected_ports().contains(&443),
                "connect port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                !command.affected_ports().contains(&4433),
                "file path became a default-port endpoint for {script:?}: {:?}",
                command.affected_ports()
            );
        }
    }

    #[test]
    fn openssl_s_client_writerand_leading_dash_operand_does_not_leak_marker() {
        let marker = ["MARK", "ER"].concat();
        for (raw, operand) in [
            (
                &[
                    "openssl",
                    "s_client",
                    "-writerand",
                    "-psk",
                    "-psk",
                    "MARKER",
                    "-connect",
                    "host.example:443",
                ][..],
                "-psk",
            ),
            (
                &[
                    "openssl",
                    "s_client",
                    "--writerand",
                    "--psk",
                    "--psk",
                    "MARKER",
                    "--connect",
                    "host.example:443",
                ][..],
                "--psk",
            ),
        ] {
            let script = raw.join(" ");
            let syntax = parse_script(&script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();
            let targets = command.network_targets();
            let domains = command.network_domains();
            let actions = command.describe_actions();

            assert!(
                paths.iter().any(|path| path == operand),
                "writerand operand {operand} missing from paths for {script:?}: {paths:?}"
            );
            assert!(
                targets.iter().any(|target| target == "host.example:443"),
                "connect endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().any(|domain| domain == "host.example"),
                "connect domain missing for {script:?}: {domains:?}"
            );
            assert!(
                command.affected_ports().contains(&443),
                "connect port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                !command.affected_ports().contains(&4433),
                "PSK marker became a default-port endpoint for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                paths.iter().all(|path| !path.contains(&marker)),
                "PSK marker leaked into paths for {script:?}: {paths:?}"
            );
            assert!(
                targets.iter().all(|target| !target.contains(&marker)),
                "PSK marker leaked into network targets for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().all(|domain| !domain.contains(&marker)),
                "PSK marker leaked into network domains for {script:?}: {domains:?}"
            );
            assert!(
                actions.iter().all(|action| !action.contains(&marker)),
                "PSK marker leaked into actions for {script:?}: {actions:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains(&marker)),
                "PSK marker leaked into effects for {script:?}: {:?}",
                command.effects
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains(&marker)),
                "PSK marker leaked into intents for {script:?}: {:?}",
                command.intents
            );
        }
    }

    #[test]
    fn openssl_s_client_request_cafile_leading_dash_operand_does_not_leak_marker() {
        let marker = ["MARK", "ER"].concat();
        for (option, psk, connect, operand) in [
            ("-requestCAfile", "-psk", "-connect", "-psk"),
            ("--requestCAfile", "--psk", "--connect", "--psk"),
            ("-requestCAPath", "-psk", "-connect", "-psk"),
        ] {
            let raw = args(&[
                "openssl",
                "s_client",
                option,
                psk,
                psk,
                marker.as_str(),
                connect,
                "host.example:443",
            ]);
            let filtered = strip_sensitive_operands("openssl", &raw, &args(&[]));
            assert_eq!(
                filtered,
                args(&["openssl", "s_client", operand]),
                "unexpected filtered operands for {option:?}"
            );
            assert_eq!(
                openssl_s_client_endpoints(&raw),
                args(&["host.example:443"]),
                "unexpected endpoints for {option:?}"
            );

            let script = raw.join(" ");
            let syntax = parse_script(&script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();
            let targets = command.network_targets();
            let domains = command.network_domains();
            let actions = command.describe_actions();

            assert!(
                paths.iter().any(|path| path == operand),
                "request CA operand {operand} missing from paths for {script:?}: {paths:?}"
            );
            assert!(
                command.intents.iter().any(|intent| matches!(
                    intent,
                    IntentKind::ReadFiles { targets }
                        if targets.iter().any(|target| target == operand)
                )),
                "request CA read target {operand} missing for {script:?}: {:?}",
                command.intents
            );
            assert!(
                targets.iter().any(|target| target == "host.example:443"),
                "connect endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().any(|domain| domain == "host.example"),
                "connect domain missing for {script:?}: {domains:?}"
            );
            assert!(
                command.affected_ports().contains(&443),
                "connect port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                !command.affected_ports().contains(&4433),
                "PSK marker became a default-port endpoint for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                paths.iter().all(|path| !path.contains(&marker)),
                "PSK marker leaked into paths for {script:?}: {paths:?}"
            );
            assert!(
                targets.iter().all(|target| !target.contains(&marker)),
                "PSK marker leaked into network targets for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().all(|domain| !domain.contains(&marker)),
                "PSK marker leaked into network domains for {script:?}: {domains:?}"
            );
            assert!(
                actions.iter().all(|action| !action.contains(&marker)),
                "PSK marker leaked into actions for {script:?}: {actions:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains(&marker)),
                "PSK marker leaked into effects for {script:?}: {:?}",
                command.effects
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains(&marker)),
                "PSK marker leaked into intents for {script:?}: {:?}",
                command.intents
            );
        }
    }

    #[test]
    fn openssl_s_client_request_cafile_and_provider_paths_are_paths_not_endpoints() {
        for (script, expected_path) in [
            (
                "openssl s_client -requestCAfile trust.pem -connect host.example:443",
                "trust.pem",
            ),
            (
                "openssl s_client --requestCAfile=trust.pem --connect=host.example:443",
                "trust.pem",
            ),
            (
                "openssl s_client -requestCAPath trustdir -connect host.example:443",
                "trustdir",
            ),
            (
                "openssl s_client --requestCAPath=trustdir --connect=host.example:443",
                "trustdir",
            ),
            (
                "openssl s_client -provider-path /opt/prov -connect host.example:443",
                "/opt/prov",
            ),
            (
                "openssl s_client --provider-path=/opt/prov --connect=host.example:443",
                "/opt/prov",
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();
            let targets = command.network_targets();
            let domains = command.network_domains();

            assert!(
                paths.iter().any(|path| path == expected_path),
                "path {expected_path} missing for {script:?}: {paths:?}"
            );
            assert!(
                command.intents.iter().any(|intent| matches!(
                    intent,
                    IntentKind::ReadFiles { targets }
                        if targets.iter().any(|target| target == expected_path)
                )),
                "read target {expected_path} missing for {script:?}: {:?}",
                command.intents
            );
            assert!(
                targets.iter().any(|target| target == "host.example:443"),
                "connect endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().any(|domain| domain == "host.example"),
                "connect domain missing for {script:?}: {domains:?}"
            );
            assert!(
                command.affected_ports().contains(&443),
                "connect port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                !command.affected_ports().contains(&4433),
                "path {expected_path} became a default-port endpoint for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                targets.iter().all(|target| !target.contains(expected_path)),
                "path {expected_path} leaked into network targets for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().all(|domain| !domain.contains(expected_path)),
                "path {expected_path} leaked into network domains for {script:?}: {domains:?}"
            );
        }

        for (script, discarded) in [
            (
                "openssl s_client -provider provider1 -connect host.example:443",
                "provider1",
            ),
            (
                "openssl s_client --provider=provider1 --connect=host.example:443",
                "provider1",
            ),
            (
                "openssl s_client -provider-prop prop=value -connect host.example:443",
                "prop=value",
            ),
            (
                "openssl s_client --provider-prop=prop=value --connect=host.example:443",
                "prop=value",
            ),
            (
                "openssl s_client -provparam provider1 -connect host.example:443",
                "provider1",
            ),
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let paths = command.affected_paths();
            let targets = command.network_targets();
            let domains = command.network_domains();
            let actions = command.describe_actions();

            assert!(
                targets.iter().any(|target| target == "host.example:443"),
                "connect endpoint missing for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().any(|domain| domain == "host.example"),
                "connect domain missing for {script:?}: {domains:?}"
            );
            assert!(
                command.affected_ports().contains(&443),
                "connect port missing for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                !command.affected_ports().contains(&4433),
                "provider operand became a default-port endpoint for {script:?}: {:?}",
                command.affected_ports()
            );
            assert!(
                paths.iter().all(|path| !path.contains(discarded)),
                "provider operand {discarded} leaked into paths for {script:?}: {paths:?}"
            );
            assert!(
                targets.iter().all(|target| !target.contains(discarded)),
                "provider operand {discarded} leaked into network targets for {script:?}: {targets:?}"
            );
            assert!(
                domains.iter().all(|domain| !domain.contains(discarded)),
                "provider operand {discarded} leaked into network domains for {script:?}: {domains:?}"
            );
            assert!(
                actions.iter().all(|action| !action.contains(discarded)),
                "provider operand {discarded} leaked into actions for {script:?}: {actions:?}"
            );
            assert!(
                command
                    .effects
                    .iter()
                    .all(|effect| !format!("{effect:?}").contains(discarded)),
                "provider operand {discarded} leaked into effects for {script:?}: {:?}",
                command.effects
            );
            assert!(
                command
                    .intents
                    .iter()
                    .all(|intent| !format!("{intent:?}").contains(discarded)),
                "provider operand {discarded} leaked into intents for {script:?}: {:?}",
                command.intents
            );
        }
    }

    #[test]
    fn openssl_s_client_xchain_build_boolean_does_not_consume_psk_option() {
        let marker = ["MARK", "ER"].concat();
        let script =
            format!("openssl s_client -xchain_build -psk {marker} -connect host.example:443");
        let raw = args(&[
            "openssl",
            "s_client",
            "-xchain_build",
            "-psk",
            marker.as_str(),
            "-connect",
            "host.example:443",
        ]);

        let filtered = strip_sensitive_operands("openssl", &raw, &args(&[]));
        assert_eq!(
            filtered,
            args(&["openssl", "s_client"]),
            "unexpected filtered operands for xchain_build script"
        );
        assert!(
            filtered.iter().all(|arg| !arg.contains(&marker)),
            "PSK marker leaked into filtered operands: {filtered:?}"
        );
        assert_eq!(
            openssl_s_client_endpoints(&raw),
            args(&["host.example:443"]),
            "unexpected endpoints for xchain_build script"
        );

        let syntax = parse_script(&script, ShellDialect::Sh).expect("parse should succeed");
        let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
        let command = lowered.intents.first().expect("lowered command intent");
        let paths = command.affected_paths();
        let targets = command.network_targets();
        let domains = command.network_domains();
        let actions = command.describe_actions();

        assert!(
            domains.iter().any(|domain| domain == "host.example"),
            "connect domain missing for {script:?}: {domains:?}"
        );
        assert!(
            targets.iter().any(|target| target == "host.example:443"),
            "connect endpoint missing for {script:?}: {targets:?}"
        );
        assert!(
            paths.iter().all(|path| !path.contains(&marker)),
            "PSK marker leaked into paths for {script:?}: {paths:?}"
        );
        assert!(
            targets.iter().all(|target| !target.contains(&marker)),
            "PSK marker leaked into network targets for {script:?}: {targets:?}"
        );
        assert!(
            domains.iter().all(|domain| !domain.contains(&marker)),
            "PSK marker leaked into network domains for {script:?}: {domains:?}"
        );
        assert!(
            actions.iter().all(|action| !action.contains(&marker)),
            "PSK marker leaked into actions for {script:?}: {actions:?}"
        );
        assert!(
            command
                .effects
                .iter()
                .all(|effect| !format!("{effect:?}").contains(&marker)),
            "PSK marker leaked into effects for {script:?}: {:?}",
            command.effects
        );
        assert!(
            command
                .intents
                .iter()
                .all(|intent| !format!("{intent:?}").contains(&marker)),
            "PSK marker leaked into intents for {script:?}: {:?}",
            command.intents
        );
    }

    #[test]
    fn ssh_e_log_option_writes_append_target_not_remote_command() {
        for script in [
            "ssh -E session.log host.example",
            "ssh -Esession.log host.example",
            "ssh -E session.log host.example echo message",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                command.intents.iter().any(|intent| matches!(
                    intent,
                    IntentKind::WriteFiles { targets, append: true }
                        if targets.iter().any(|target| target == "session.log")
                )),
                "expected append write of session.log for {script:?}: {:?}",
                command.intents
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .any(|path| path == "session.log"),
                "expected session.log in affected paths for {script:?}: {:?}",
                command.affected_paths()
            );
        }

        for script in [
            "ssh host echo -E remote.log",
            "ssh host.example echo -E remote.log",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                command.intents.iter().all(|intent| match intent {
                    IntentKind::WriteFiles { targets, .. } => {
                        targets.iter().all(|target| target != "remote.log")
                    }
                    _ => true,
                }),
                "remote command -E leaked into write targets for {script:?}: {:?}",
                command.intents
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .all(|path| path != "remote.log"),
                "remote command -E leaked into affected paths for {script:?}: {:?}",
                command.affected_paths()
            );
        }
    }

    #[test]
    fn curl_url_list_files_are_read_without_output_dir_relocation() {
        for script in [
            "curl --url @urls.txt",
            "curl --url=@urls.txt",
            "curl --output-dir downloads --url @urls.txt",
            "curl --url=@urls.txt --output-dir downloads",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let mut read_targets = Vec::new();
            for intent in &command.intents {
                if let IntentKind::ReadFiles { targets } = intent {
                    read_targets.extend(targets.iter().map(String::as_str));
                }
            }
            assert!(
                read_targets.contains(&"urls.txt"),
                "expected ReadFiles target urls.txt for {script:?}: {:?}",
                command.intents
            );
            assert!(
                read_targets
                    .iter()
                    .all(|target| *target != "downloads/urls.txt"),
                "output-dir relocated read target for {script:?}: {read_targets:?}"
            );
            let paths = command.affected_paths();
            assert!(
                paths.iter().any(|path| path == "urls.txt"),
                "expected urls.txt in affected paths for {script:?}: {paths:?}"
            );
        }

        for script in [
            "curl --url @-",
            "curl --url=@-",
            "curl --output-dir downloads --url @-",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(
                command.intents.iter().all(|intent| match intent {
                    IntentKind::ReadFiles { targets } =>
                        targets.iter().all(|target| target != "-" && target != "@-"),
                    _ => true,
                }),
                "stdin URL list must not be a ReadFiles target for {script:?}: {:?}",
                command.intents
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .all(|path| path != "-" && path != "downloads/-"),
                "stdin URL list leaked into affected paths for {script:?}: {:?}",
                command.affected_paths()
            );
        }
    }

    #[test]
    fn curl_expanded_url_list_files_are_read_without_output_dir_relocation() {
        for script in [
            "curl --variable list=@urls.txt --expand-url '{{list}}'",
            "curl --variable list=@urls.txt --expand-url={{list}}",
            "curl --output-dir downloads --variable list=@urls.txt --expand-url '{{list}}'",
            "curl --variable list=@urls.txt --expand-url '{{list}}' --output-dir downloads",
            "curl --expand-url @urls.txt",
            "curl --expand-url=@urls.txt",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let mut read_targets = Vec::new();
            for intent in &command.intents {
                if let IntentKind::ReadFiles { targets } = intent {
                    read_targets.extend(targets.iter().map(String::as_str));
                }
            }
            assert!(
                read_targets.contains(&"urls.txt"),
                "expected ReadFiles target urls.txt for {script:?}: {:?}",
                command.intents
            );
            assert!(
                read_targets
                    .iter()
                    .all(|target| *target != "downloads/urls.txt"),
                "output-dir relocated read target for {script:?}: {read_targets:?}"
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .any(|path| path == "urls.txt"),
                "expected urls.txt in affected paths for {script:?}: {:?}",
                command.affected_paths()
            );
        }

        for script in [
            "curl --variable list=@- --expand-url '{{list}}'",
            "curl --variable list=@- --expand-url={{list}}",
            "curl --output-dir downloads --variable list=@- --expand-url '{{list}}'",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            assert!(
                command.intents.iter().all(|intent| match intent {
                    IntentKind::ReadFiles { targets } =>
                        targets.iter().all(|target| target != "-" && target != "@-"),
                    _ => true,
                }),
                "stdin URL list must not be a ReadFiles target for {script:?}: {:?}",
                command.intents
            );
            assert!(
                command
                    .affected_paths()
                    .iter()
                    .all(|path| path != "-" && path != "@-" && path != "downloads/-"),
                "stdin URL list leaked into affected paths for {script:?}: {:?}",
                command.affected_paths()
            );
        }
    }

    #[test]
    fn git_remote_add_clustered_fetch_requests_network() {
        for script in [
            "git remote add -ft main origin https://blocked.example/repo.git",
            "git remote add -f origin https://blocked.example/repo.git",
            "git remote add --fetch origin https://blocked.example/repo.git",
            "git remote add -t main -f origin https://blocked.example/repo.git",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");
            let domains = command.network_domains();
            let ports = command.affected_ports();

            assert!(
                command.has_network_effect(),
                "expected network effect for {script:?}"
            );
            assert!(
                domains.iter().any(|domain| domain == "blocked.example"),
                "network domain missing for {script:?}: {domains:?}"
            );
            assert!(
                ports.contains(&443),
                "network port missing for {script:?}: {ports:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::NetworkSend { .. })),
                "expected network_send intent for {script:?}"
            );
            assert!(
                command
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::NetworkReceive { .. })),
                "expected network_receive intent for {script:?}"
            );
            assert!(
                !command
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
                "unexpected arbitrary_exec intent for {script:?}"
            );
        }

        for script in [
            "git remote add -tf main origin https://blocked.example/repo.git",
            "git remote add -t main origin https://blocked.example/repo.git",
            "git remote add -- -f origin https://blocked.example/repo.git",
        ] {
            let syntax = parse_script(script, ShellDialect::Sh).expect("parse should succeed");
            let lowered = crate::lower_to_intent(&syntax, ShellDialect::Sh);
            let command = lowered.intents.first().expect("lowered command intent");

            assert!(
                !command.has_network_effect(),
                "unexpected network effect for {script:?}"
            );
            assert!(
                !command.intents.iter().any(|intent| matches!(
                    intent,
                    IntentKind::NetworkSend { .. } | IntentKind::NetworkReceive { .. }
                )),
                "unexpected network intent for {script:?}"
            );
        }
    }
}
