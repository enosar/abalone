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
    Dynamic,
    Standalone,
    Install { targets: Vec<String> },
}

fn busybox_install_targets(destination: Option<String>, uncertain: bool) -> Vec<String> {
    let mut targets = vec![destination.unwrap_or_else(|| UNRESOLVED_FILE_TARGET.to_string())];
    if uncertain
        && !targets
            .iter()
            .any(|target| target == UNRESOLVED_FILE_TARGET)
    {
        targets.push(UNRESOLVED_FILE_TARGET.to_string());
    }
    targets
}

fn parse_busybox_install_operands(args: &[String]) -> (Option<String>, bool) {
    let mut destination = None;
    let mut uncertain = false;
    let mut end_options = false;
    for arg in args {
        if !end_options && arg == "--" {
            end_options = true;
            continue;
        }
        if !end_options && arg == "-s" {
            continue;
        }
        if !end_options && arg.starts_with("--") && arg.len() > 2 {
            // Unknown installer long option: keep the modeled destination when
            // present, but mark the result as conservative.
            uncertain = true;
            continue;
        }
        if destination.is_none() {
            destination = Some(if arg.is_empty() {
                ".".to_string()
            } else {
                arg.clone()
            });
        } else {
            // BusyBox accepts at most one destination directory. Extra
            // operands are unmodeled; report conservative write evidence.
            uncertain = true;
        }
    }
    if destination.is_none() {
        // The implicit `.` destination is conservative evidence.
        uncertain = true;
    }
    (destination, uncertain)
}

fn parse_busybox_install_equals(value: &str, rest: &[String]) -> Vec<String> {
    let destination = if value.is_empty() {
        UNRESOLVED_FILE_TARGET.to_string()
    } else {
        value.to_string()
    };
    let mut uncertain = value.is_empty();
    for arg in rest {
        if arg == "-s" || arg == "--" {
            continue;
        }
        uncertain = true;
    }
    busybox_install_targets(Some(destination), uncertain)
}

pub(super) fn parse_busybox_raw(raw_args: &[String]) -> BusyboxParse {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "--install" {
            let (destination, uncertain) = parse_busybox_install_operands(&raw_args[i + 1..]);
            return BusyboxParse::Install {
                targets: busybox_install_targets(destination, uncertain),
            };
        }
        if let Some(value) = arg.strip_prefix("--install=") {
            return BusyboxParse::Install {
                targets: parse_busybox_install_equals(value, &raw_args[i + 1..]),
            };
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
    if dynamic {
        return BusyboxParse::Dynamic;
    }
    if base.is_empty() {
        return BusyboxParse::Standalone;
    }
    // Repeated `busybox` operands are consumed iteratively and unknown applets
    // are reported separately by resolve_wrappers for conservative treatment.
    BusyboxParse::Applet {
        name: base.to_string(),
        next: i + 1,
    }
}

fn take_wrapper_option_value(
    current: &[String],
    index: usize,
    value_options: &[&str],
) -> Option<usize> {
    let arg = current.get(index)?;
    if let Some((name, _)) = arg.split_once('=') {
        return value_options.contains(&name).then_some(1);
    }
    if value_options.contains(&arg.as_str()) {
        return current.get(index + 1).map(|_| 2);
    }
    None
}

fn wrapper_command_after_options(
    current: &[String],
    value_options: &[&str],
    short_value_chars: &str,
    skip_positional: usize,
    reject_lookup: bool,
) -> Option<(String, usize)> {
    let mut i = 0;
    let mut skip_positional = skip_positional;
    while i < current.len() {
        let arg = &current[i];
        if arg == "--" {
            i += 1;
            if skip_positional > 0 {
                i = (i + skip_positional).min(current.len());
            }
            break;
        }
        if reject_lookup
            && (matches!(arg.as_str(), "--version")
                || (!arg.starts_with("--")
                    && arg.starts_with('-')
                    && arg[1..].chars().any(|ch| matches!(ch, 'v' | 'V'))))
        {
            return None;
        }
        if arg.starts_with("--") {
            if let Some(step) = take_wrapper_option_value(current, i, value_options) {
                i += step;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if short_value_chars.contains(ch) {
                    consumes_next = chars.peek().is_none();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        if skip_positional > 0 {
            skip_positional -= 1;
            i += 1;
            continue;
        }
        let command = current.get(i)?.clone();
        return Some((command, i + 1));
    }
    let command = current.get(i)?.clone();
    Some((command, i + 1))
}

fn wrapper_leading_control_flag(
    current: &[String],
    short_chars: &str,
    long_flags: &[&str],
    value_options: &[&str],
    short_value_chars: &str,
) -> bool {
    let mut i = 0usize;
    while i < current.len() {
        let arg = &current[i];
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        if arg.starts_with("--") {
            let name = arg.split('=').next().unwrap_or(arg);
            if long_flags.contains(&name) {
                return true;
            }
            if value_options.contains(&name) && !arg.contains('=') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let short = &arg[1..];
        let mut consumes_next = false;
        for (offset, ch) in short.char_indices() {
            if short_chars.contains(ch) {
                return true;
            }
            if short_value_chars.contains(ch) {
                consumes_next = offset + ch.len_utf8() == short.len();
                break;
            }
        }
        i += if consumes_next { 2 } else { 1 };
    }
    false
}

fn wrapper_inner_command(name: &str, current: &[String]) -> Option<(String, usize)> {
    match name {
        "sudo" | "doas" => wrapper_command_after_options(
            current,
            &[
                "--user",
                "--group",
                "--host",
                "--prompt",
                "--close-from",
                "--role",
                "--type",
                "--command-timeout",
                "--other-user",
                "--chdir",
            ],
            "ughpCrtTU",
            0,
            false,
        ),
        "timeout" => {
            wrapper_command_after_options(current, &["--signal", "--kill-after"], "sk", 1, false)
        }
        "nohup" | "setsid" => wrapper_command_after_options(current, &[], "", 0, false),
        "time" => wrapper_command_after_options(
            current,
            &[
                "--format",
                "--output",
                "--append",
                "--portability",
                "--verbose",
            ],
            "fo",
            0,
            false,
        ),
        "nice" => wrapper_command_after_options(current, &["--adjustment"], "n", 0, false),
        "command" => wrapper_command_after_options(current, &[], "", 0, true),
        "watch" => {
            wrapper_command_after_options(current, &["--interval", "--equexit"], "n", 0, false)
        }
        "flock" => wrapper_command_after_options(
            current,
            &["--timeout", "--conflict-exit-code"],
            "wE",
            1,
            false,
        ),
        "systemd-run" => wrapper_command_after_options(
            current,
            &[
                "--unit",
                "--property",
                "--setenv",
                "--description",
                "--machine",
                "--host",
                "--working-directory",
                "--slice",
                "--timer-property",
                "--uid",
                "--gid",
                "--nice",
                "--service-type",
            ],
            "upEMH",
            0,
            false,
        ),
        "xargs" => wrapper_command_after_options(
            current,
            &[
                "--arg-file",
                "--delimiter",
                "--eof",
                "--replace",
                "--max-lines",
                "--max-args",
                "--max-procs",
                "--max-chars",
            ],
            "adEILnPs",
            0,
            false,
        ),
        "exec" => wrapper_command_after_options(current, &[], "a", 0, false),
        "stdbuf" => wrapper_command_after_options(
            current,
            &["--input", "--output", "--error"],
            "ioe",
            0,
            false,
        ),
        "builtin" => wrapper_command_after_options(current, &[], "", 0, false),
        "taskset" => {
            if wrapper_leading_control_flag(current, "p", &["--pid"], &["--cpu-list"], "c") {
                return None;
            }
            let mut i = 0usize;
            let mut has_cpu_list = false;
            while i < current.len() {
                let arg = &current[i];
                if arg == "--" {
                    i += 1;
                    break;
                }
                if arg.starts_with("--") {
                    if arg == "--cpu-list" {
                        has_cpu_list = true;
                        i += 2;
                    } else if arg.starts_with("--cpu-list=") {
                        has_cpu_list = true;
                        i += 1;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if arg.starts_with('-') && arg != "-" {
                    if arg[1..].chars().any(|ch| ch == 'c') {
                        has_cpu_list = true;
                        let consumes_next = arg.ends_with('c');
                        i += if consumes_next { 2 } else { 1 };
                        continue;
                    }
                    i += 1;
                    continue;
                }
                break;
            }
            if !has_cpu_list {
                // `taskset MASK COMMAND...`: skip the mask operand.
                current.get(i)?;
                i += 1;
            }
            let command = current.get(i)?.clone();
            Some((command, i + 1))
        }
        "ionice" => {
            if wrapper_leading_control_flag(
                current,
                "pPuhV",
                &["--pid", "--pgid", "--uid", "--help", "--version"],
                &["--class", "--classdata"],
                "cn",
            ) {
                return None;
            }
            wrapper_command_after_options(current, &["--class", "--classdata"], "cn", 0, false)
        }
        "chrt" => {
            if wrapper_leading_control_flag(
                current,
                "pmhV",
                &["--pid", "--max", "--help", "--version"],
                &["--sched-runtime", "--sched-period", "--sched-deadline"],
                "TPD",
            ) {
                return None;
            }
            wrapper_command_after_options(
                current,
                &["--sched-runtime", "--sched-period", "--sched-deadline"],
                "TPD",
                1,
                false,
            )
        }
        "kubectl" => {
            let value_flags = [
                "--kubeconfig",
                "--context",
                "--namespace",
                "-n",
                "--cluster",
                "--user",
                "--server",
                "-s",
                "--token",
                "--as",
                "--as-group",
                "--api-group",
                "--certificate-authority",
                "--client-certificate",
                "--client-key",
                "--request-timeout",
                "--tls-server-name",
                "--cache-dir",
                "--profile",
                "--profile-output",
                "-v",
            ];
            let mut i = 0;
            while i < current.len() {
                let arg = &current[i];
                if arg == "--" {
                    i += 1;
                    break;
                }
                if value_flags.contains(&arg.as_str()) {
                    i += 2;
                } else if arg.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            if current.get(i).map(String::as_str) != Some("exec") {
                return None;
            }
            i += 1;
            let rest = &current[i..];
            wrapper_command_after_options(
                rest,
                &[
                    "--container",
                    "--namespace",
                    "--filename",
                    "--env",
                    "--pod-running-timeout",
                ],
                "cnf",
                1,
                false,
            )
            .map(|(command, next)| (command, i + next))
        }
        "docker" | "podman" => {
            let global_value_flags = [
                "-H",
                "--host",
                "--context",
                "-c",
                "--config",
                "--log-level",
                "-l",
                "--tlscacert",
                "--tlscert",
                "--tlskey",
                "--url",
                "--connection",
                "--identity",
                "--root",
                "--runroot",
                "--storage-driver",
                "--storage-opt",
                "--namespace",
                "--events-backend",
            ];
            let mut i = 0;
            while i < current.len() && current[i] != "exec" && current[i] != "container" {
                let arg = &current[i];
                if arg == "--" {
                    i += 1;
                    break;
                }
                if global_value_flags.contains(&arg.as_str()) {
                    i += 2;
                } else if arg.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            if current.get(i).map(String::as_str) == Some("container") {
                i += 1;
            }
            let subcommand = current.get(i).map(String::as_str)?;
            if subcommand == "exec" {
                i += 1;
                let rest = &current[i..];
                return wrapper_command_after_options(
                    rest,
                    &[
                        "--user",
                        "--workdir",
                        "--env",
                        "--env-file",
                        "--detach-keys",
                    ],
                    "uwe",
                    1,
                    false,
                )
                .map(|(command, next)| (command, i + next));
            }
            if subcommand == "run" {
                i += 1;
                let mut explicit_entrypoint: Option<String> = None;
                let run_value_flags = [
                    "-v",
                    "--volume",
                    "-p",
                    "--publish",
                    "-e",
                    "--env",
                    "--env-file",
                    "--name",
                    "--network",
                    "--net",
                    "--user",
                    "-u",
                    "--workdir",
                    "-w",
                    "--entrypoint",
                    "--label",
                    "-l",
                    "--mount",
                    "--device",
                    "--cap-add",
                    "--cap-drop",
                    "--security-opt",
                    "--restart",
                    "--memory",
                    "-m",
                    "--cpus",
                    "--cpu-shares",
                    "--ulimit",
                    "--add-host",
                    "--hostname",
                    "-h",
                    "--pid",
                    "--ipc",
                    "--log-driver",
                    "--log-opt",
                    "--tmpfs",
                    "--volumes-from",
                    "--platform",
                    "--pull",
                    "--runtime",
                    "--gpus",
                    "--dns",
                    "--dns-search",
                    "--dns-opt",
                    "--link",
                    "--expose",
                    "--health-cmd",
                    "--stop-signal",
                    "--stop-timeout",
                    "--shm-size",
                    "--sysctl",
                    "--group-add",
                    "--userns",
                    "--uts",
                    "--cgroupns",
                ];
                while i < current.len() {
                    let arg = &current[i];
                    if arg == "--" {
                        i += 1;
                        break;
                    }
                    if arg == "--entrypoint" {
                        explicit_entrypoint = current.get(i + 1).cloned().filter(|v| !v.is_empty());
                        i += 2;
                        continue;
                    }
                    if let Some(value) = arg.strip_prefix("--entrypoint=") {
                        explicit_entrypoint = (!value.is_empty()).then(|| value.to_string());
                        i += 1;
                        continue;
                    }
                    if run_value_flags.contains(&arg.as_str()) {
                        i += 2;
                    } else if arg.starts_with("--") {
                        i += 1;
                    } else if arg.starts_with('-') && arg != "-" {
                        let short = &arg[1..];
                        let mut consumes_next = false;
                        for (offset, ch) in short.char_indices() {
                            if matches!(ch, 'v' | 'p' | 'e' | 'u' | 'w' | 'l' | 'm' | 'h') {
                                if offset + ch.len_utf8() == short.len() {
                                    consumes_next = true;
                                }
                                break;
                            }
                        }
                        i += if consumes_next { 2 } else { 1 };
                    } else {
                        break;
                    }
                }
                // First positional after options is the image; remaining
                // operands are the container command.
                current.get(i)?;
                i += 1;
                if let Some(entrypoint) = explicit_entrypoint {
                    return Some((entrypoint, i));
                }
                let command = current.get(i)?.clone();
                return Some((command, i + 1));
            }
            None
        }
        _ => None,
    }
}

pub(super) struct WrapperResolution {
    pub(super) delegated_program: Option<String>,
    /// Literal delegated executable path before wrapper basename normalization.
    pub(super) delegated_path: Option<String>,
    /// Raw argument slices for wrapper-specific network analysis (docker/
    /// podman global options before `exec`, including after outer wrappers).
    pub(super) network_segments: Vec<(String, Vec<String>)>,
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
    let mut network_segments = Vec::new();
    let mut delegated_path: Option<String> = None;
    let mut iterations = 0usize;
    loop {
        iterations += 1;
        if iterations > 16 {
            unresolved_runner = Some(current_name.clone());
            resolved = true;
            break;
        }
        if matches!(current_name.as_str(), "docker" | "podman" | "kubectl") {
            let suffix_bytes = current
                .iter()
                .map(|arg| arg.len().saturating_add(8))
                .sum::<usize>();
            if network_segments.len() < 8 && suffix_bytes <= 1_048_576 {
                network_segments.push((current_name.clone(), current.to_vec()));
            } else if network_segments.len() >= 8 || suffix_bytes > 1_048_576 {
                unresolved_runner = Some(current_name.clone());
                resolved = true;
                break;
            }
        }
        if current_name == "busybox" {
            match parse_busybox_raw(current) {
                BusyboxParse::Applet { name, next } => {
                    if name == "busybox" {
                        current = &current[next..];
                        resolved = true;
                        continue;
                    }
                    if !catalog::BUSYBOX_APPLETS.contains(&name.as_str()) {
                        unknown_applet = Some(name);
                        // Retain the unrecognized applet as an operand for Cedar
                        // args/positional context without importing catalog behavior.
                        current = &current[next - 1..];
                        resolved = true;
                        break;
                    }
                    let stop_after_applet = matches!(name.as_str(), "taskset" | "ionice" | "chrt");
                    current_name = name;
                    programs.push(current_name.clone());
                    current = &current[next..];
                    resolved = true;
                    if stop_after_applet {
                        break;
                    }
                    continue;
                }
                BusyboxParse::Dynamic => {
                    unresolved_runner = Some("busybox".to_string());
                    resolved = true;
                    break;
                }
                BusyboxParse::Install { targets } => {
                    installer_targets = Some(targets);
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
                delegated_path = Some(command_name.clone());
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
        if let Some((command_name, next)) = wrapper_inner_command(&current_name, current) {
            delegated_path = Some(command_name.clone());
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
    if !resolved {
        return None;
    }
    let delegated_program = ((unknown_applet.is_none() || programs.len() > 1)
        && (installer_targets.is_none() || programs.len() > 1))
        .then_some(current_name);
    Some(WrapperResolution {
        delegated_program,
        delegated_path,
        network_segments,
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
