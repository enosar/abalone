use super::*;

pub(super) fn strip_git_global_options(raw_args: &[String]) -> Vec<String> {
    let mut effective = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if !effective.is_empty() {
            effective.extend(raw_args[i..].iter().cloned());
            break;
        }
        if arg == "--" {
            effective.extend(raw_args[i + 1..].iter().cloned());
            break;
        }
        if matches!(
            arg.as_str(),
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--exec-path"
                | "--config-env"
                | "--super-prefix"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with("--git-dir=")
            || arg.starts_with("--work-tree=")
            || arg.starts_with("--namespace=")
            || arg.starts_with("--exec-path=")
            || arg.starts_with("--config-env=")
            || arg.starts_with("--super-prefix=")
            || (arg.starts_with("-C") && arg.len() > 2)
            || (arg.starts_with("-c") && arg.len() > 2)
            || (arg.starts_with('-') && arg != "-")
        {
            i += 1;
            continue;
        }
        effective.push(arg.clone());
        i += 1;
    }
    effective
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

pub(super) fn looks_remote_target(arg: &str) -> bool {
    crate::network::has_url_scheme(arg)
        || arg.starts_with("git@")
        || (arg.contains('@') && arg.contains(':'))
}

pub(super) fn git_output_targets(args: &[String]) -> Vec<String> {
    let mut targets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if let Some(value) = arg.strip_prefix("--output=") {
            if value != "-" {
                push_unique(&mut targets, value.to_string());
            }
        } else if matches!(arg.as_str(), "--output" | "-o") {
            if let Some(value) = args.get(i + 1) {
                if value != "-" {
                    push_unique(&mut targets, value.clone());
                }
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    targets
}

pub(super) fn git_local_targets(args: &[String], _clone: bool) -> Vec<String> {
    let mut targets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            for value in &args[i + 1..] {
                push_unique(&mut targets, value.clone());
            }
            break;
        }
        if matches!(arg.as_str(), "--output" | "-o") {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if !looks_remote_target(arg) {
            push_unique(&mut targets, arg.clone());
        }
        i += 1;
    }
    targets
}

pub(super) fn git_clone_targets(args: &[String]) -> Vec<String> {
    let mut non_options = Vec::new();
    let mut separate_git_dirs = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            non_options.extend(args[i + 1..].iter().cloned());
            break;
        }
        if let Some(option) = crate::network::git_resolve_long_option(Some("clone"), arg) {
            if option.option == "separate-git-dir" {
                let (value, consumed) = match option.inline_value {
                    Some(value) => (Some(value.to_string()), 1),
                    None => (args.get(i + 1).cloned(), 2),
                };
                if let Some(git_dir) = value {
                    if !git_dir.is_empty() {
                        push_unique(&mut separate_git_dirs, git_dir);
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
    let destination = if let Some(destination) = non_options.get(1) {
        if !looks_remote_target(destination) {
            Some(destination.clone())
        } else {
            None
        }
    } else {
        None
    };
    let destination = destination.or_else(|| {
        let remote = non_options.first()?;
        if !looks_remote_target(remote) {
            return None;
        }
        let no_query = remote.split(['?', '#']).next().unwrap_or(remote);
        let path = if let Some((_, rest)) = crate::network::split_url_scheme(no_query) {
            rest.split_once('/').map(|(_, path)| path)
        } else if let Some((authority, path)) = no_query.split_once(':') {
            if authority.contains('@') && !path.is_empty() {
                Some(path)
            } else {
                None
            }
        } else {
            None
        }?;
        let file = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let directory = file.trim_end_matches(".git");
        if directory.is_empty() {
            None
        } else {
            Some(directory.to_string())
        }
    });
    let mut targets = Vec::new();
    push_unique(&mut targets, destination.unwrap_or_else(|| ".".to_string()));
    for git_dir in separate_git_dirs {
        push_unique(&mut targets, git_dir);
    }
    targets
}
