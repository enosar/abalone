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

pub(super) fn busybox_install_targets(raw_args: &[String]) -> Option<Vec<String>> {
    let index = raw_args
        .iter()
        .position(|arg| arg == "--install" || arg.starts_with("--install="))?;
    if let Some(directory) = raw_args[index].strip_prefix("--install=") {
        if !directory.is_empty() {
            return Some(vec![directory.to_string()]);
        }
    }
    let mut i = index + 1;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            if let Some(directory) = raw_args.get(i + 1).filter(|arg| !arg.is_empty()) {
                return Some(vec![(*directory).clone()]);
            }
            break;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(vec![arg.clone()]);
    }
    Some(vec![".".to_string()])
}

pub(super) fn parse_busybox_raw(raw_args: &[String]) -> Option<(String, usize)> {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "--install" || arg.starts_with("--install=") {
            // Installer mode uses the remaining argument as an installation
            // directory, not as an applet name; preserve the original invocation.
            return None;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    let applet = raw_args.get(i)?;
    let base = applet.rsplit('/').next()?;
    if base.is_empty() {
        return None;
    }
    // Repeated `busybox` operands are consumed iteratively and unknown applets
    // are reported separately by resolve_wrappers for conservative treatment.
    Some((base.to_string(), i + 1))
}

pub(super) struct WrapperResolution {
    pub(super) delegated_program: Option<String>,
    /// Unrecognized BusyBox applet operand, handled as an unmodeled external command.
    pub(super) unknown_applet: Option<String>,
    /// BusyBox installer destinations when `--install` is active.
    pub(super) installer_targets: Option<Vec<String>>,
    /// Wrapper chain names in resolution order, including intermediates.
    pub(super) programs: Vec<String>,
    pub(super) flags: Vec<String>,
    pub(super) positional: Vec<String>,
    pub(super) raw_args: Vec<String>,
    pub(super) env_keys: Vec<String>,
    pub(super) unresolved_runner: Option<String>,
}

pub(super) fn resolve_wrappers(name: &str, raw_args: &[String]) -> Option<WrapperResolution> {
    let mut current_name = name.to_string();
    let mut programs = vec![current_name.clone()];
    let mut current: &[String] = raw_args;
    let mut env_keys = Vec::new();
    let mut env_keys_seen: HashSet<String> = HashSet::new();
    let mut resolved = false;
    let mut unresolved_runner = None;
    let mut unknown_applet = None;
    let mut installer_targets = None;
    loop {
        if current_name == "busybox" {
            if let Some((applet, next)) = parse_busybox_raw(current) {
                if applet == "busybox" {
                    current = &current[next..];
                    resolved = true;
                    continue;
                }
                if !catalog::BUSYBOX_APPLETS.contains(&applet.as_str()) {
                    unknown_applet = Some(applet);
                    // Retain the unrecognized applet as an operand for Cedar
                    // args/positional context without importing catalog behavior.
                    current = &current[next - 1..];
                    resolved = true;
                    break;
                }
                current_name = applet;
                programs.push(current_name.clone());
                current = &current[next..];
                resolved = true;
                continue;
            }
            if let Some(targets) = busybox_install_targets(current) {
                installer_targets = Some(targets);
                resolved = true;
            }
            break;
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
                programs.push(current_name.clone());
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
    let delegated_program = (unknown_applet.is_none()
        && (installer_targets.is_none() || programs.len() > 1))
        .then_some(current_name);
    Some(WrapperResolution {
        delegated_program,
        unknown_applet,
        installer_targets,
        programs,
        flags: flags_from_raw(current),
        positional: positional_from_raw(current),
        raw_args: current.to_vec(),
        env_keys,
        unresolved_runner,
    })
}
