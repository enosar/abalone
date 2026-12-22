use std::collections::HashSet;

use super::*;

pub(super) fn flags_from_raw(raw_args: &[String]) -> Vec<String> {
    let mut flags = Vec::new();
    for arg in raw_args {
        if arg == "--" {
            break;
        }
        if arg.starts_with("--") && arg.len() > 2 {
            let name = arg.split('=').next().unwrap_or(arg);
            flags.push(name.to_string());
        } else if arg.starts_with('-') && arg.len() > 1 {
            flags.push(arg.clone());
            if arg.len() > 2 {
                for ch in arg[1..].chars() {
                    flags.push(format!("-{ch}"));
                }
            }
        }
    }
    flags
}

pub(super) fn positional_from_raw(raw_args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut after_double_dash = false;
    for arg in raw_args {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if after_double_dash || !arg.starts_with('-') || arg == "-" {
            out.push(arg.clone());
        }
    }
    out
}

pub(super) fn is_valid_assignment_name(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) struct EnvParse {
    pub(super) keys: Vec<String>,
    /// Command name and the index of the first argument after it in the parsed slice.
    pub(super) command: Option<(String, usize)>,
    pub(super) has_split: bool,
    pub(super) ambiguous: bool,
}

pub(super) fn parse_env_raw(raw_args: &[String]) -> EnvParse {
    let mut keys = Vec::new();
    let mut keys_seen: HashSet<&str> = HashSet::new();
    let mut has_split = false;
    let mut ambiguous = false;
    let mut end_options = false;
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !end_options {
            if arg == "--" {
                end_options = true;
                i += 1;
                continue;
            }
            if arg == "-" {
                i += 1;
                continue;
            }
            if arg.starts_with("--") {
                if matches!(arg.as_str(), "--unset" | "--chdir") {
                    i += 2;
                    continue;
                }
                if arg == "--split-string" {
                    has_split = true;
                    i += 2;
                    continue;
                }
                if arg.starts_with("--split-string=") {
                    has_split = true;
                    i += 1;
                    continue;
                }
                if matches!(
                    arg.as_str(),
                    "--ignore-environment"
                        | "--null"
                        | "--debug"
                        | "--list-signal-handling"
                        | "--block-signal"
                        | "--default-signal"
                        | "--ignore-signal"
                ) || arg.starts_with("--unset=")
                    || arg.starts_with("--chdir=")
                {
                    i += 1;
                    continue;
                }
                // Unknown long option: conservatively force arbitrary execution.
                ambiguous = true;
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                let mut chars = arg[1..].chars();
                let mut consumes_next = false;
                while let Some(ch) = chars.next() {
                    match ch {
                        'i' | '0' => {}
                        'u' | 'C' => {
                            let rest: String = chars.collect();
                            consumes_next = rest.is_empty();
                            break;
                        }
                        'S' => {
                            has_split = true;
                            let rest: String = chars.collect();
                            consumes_next = rest.is_empty();
                            break;
                        }
                        _ => {
                            ambiguous = true;
                            let rest: String = chars.collect();
                            consumes_next = rest.is_empty();
                            break;
                        }
                    }
                }
                i += if consumes_next { 2 } else { 1 };
                continue;
            }
        }
        if arg.contains('=') {
            let key = arg.split('=').next().unwrap_or(arg);
            if is_valid_assignment_name(key) {
                push_unique_str(&mut keys, &mut keys_seen, key);
            }
            i += 1;
            continue;
        }
        return EnvParse {
            keys,
            command: Some((arg.clone(), i + 1)),
            has_split,
            ambiguous,
        };
    }
    EnvParse {
        keys,
        command: None,
        has_split,
        ambiguous,
    }
}

pub(super) enum BusyboxParse {
    Applet { name: String, next: usize },
    Unresolved,
    Standalone,
}

pub(super) fn parse_busybox_raw(raw_args: &[String]) -> BusyboxParse {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    let Some(applet) = raw_args.get(i) else {
        return BusyboxParse::Standalone;
    };
    let dynamic = applet.contains('$')
        || applet.contains('`')
        || applet.contains("<(")
        || applet.contains(">(");
    let base = applet.rsplit('/').next().unwrap_or(applet);
    if dynamic || base == "busybox" || !catalog::BUSYBOX_APPLETS.contains(&base) {
        return BusyboxParse::Unresolved;
    }
    BusyboxParse::Applet {
        name: base.to_string(),
        next: i + 1,
    }
}

pub(super) struct WrapperResolution {
    pub(super) delegated_program: Option<String>,
    pub(super) flags: Vec<String>,
    pub(super) positional: Vec<String>,
    pub(super) raw_args: Vec<String>,
    pub(super) env_keys: Vec<String>,
    pub(super) unresolved_runner: Option<String>,
}

pub(super) fn resolve_wrappers(name: &str, raw_args: &[String]) -> Option<WrapperResolution> {
    let mut current_name = name.to_string();
    let mut current: &[String] = raw_args;
    let mut env_keys = Vec::new();
    let mut env_keys_seen: HashSet<String> = HashSet::new();
    let mut resolved = false;
    let mut unresolved_runner = None;
    loop {
        if current_name == "busybox" {
            match parse_busybox_raw(current) {
                BusyboxParse::Applet { name, next } => {
                    current_name = name;
                    current = &current[next..];
                    resolved = true;
                    continue;
                }
                BusyboxParse::Unresolved => {
                    unresolved_runner = Some("busybox".to_string());
                    resolved = true;
                    break;
                }
                BusyboxParse::Standalone => break,
            }
        }
        if current_name == "env" {
            let parsed = parse_env_raw(current);
            for key in parsed.keys {
                if !env_keys_seen.contains(&key) {
                    env_keys_seen.insert(key.clone());
                    env_keys.push(key);
                }
            }
            if parsed.has_split {
                unresolved_runner = Some("env -S".to_string());
                resolved = true;
                break;
            }
            if parsed.ambiguous {
                unresolved_runner = Some("env".to_string());
                resolved = true;
                break;
            }
            if let Some((command_name, next)) = parsed.command {
                let base = command_name
                    .rsplit('/')
                    .next()
                    .unwrap_or(&command_name)
                    .to_string();
                current_name = base;
                current = &current[next..];
                resolved = true;
                continue;
            }
            break;
        }
        break;
    }
    if !resolved {
        return None;
    }
    Some(WrapperResolution {
        delegated_program: Some(current_name),
        flags: flags_from_raw(current),
        positional: positional_from_raw(current),
        raw_args: current.to_vec(),
        env_keys,
        unresolved_runner,
    })
}
