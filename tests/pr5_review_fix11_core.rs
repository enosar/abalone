use std::time::{Duration, Instant};

use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, ScriptEvaluation,
    ShellDialect,
};

fn lower_with(script: &str, dialect: ShellDialect) -> CommandIntent {
    let syntax = parse_script(script, dialect)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    let mut intents = lower_to_intent(&syntax, dialect).intents;
    assert_eq!(intents.len(), 1, "{script}: {intents:?}");
    intents.remove(0)
}

fn lower(script: &str) -> CommandIntent {
    lower_with(script, ShellDialect::Sh)
}

fn assert_forbidden_absent(
    command: &CommandIntent,
    evaluation: &ScriptEvaluation,
    forbidden: &[&str],
    script: &str,
) {
    let effects = format!("{:?}", command.effects);
    let intents = format!("{:?}", command.intents);
    let actions = command.describe_actions().join(" ");
    let all_actions = evaluation.all_actions.join(" ");
    let paths = command.affected_paths();
    for value in forbidden {
        for (label, text) in [
            ("effects", effects.as_str()),
            ("intents", intents.as_str()),
            ("actions", actions.as_str()),
            ("all_actions", all_actions.as_str()),
        ] {
            assert!(
                !text.contains(value),
                "{script}: {value:?} leaked into {label}: {text}"
            );
        }
        assert!(
            paths.iter().all(|path| !path.contains(value)),
            "{script}: {value:?} leaked into affected paths: {paths:?}"
        );
        for evaluated in &evaluation.commands {
            assert!(
                evaluated
                    .actions
                    .iter()
                    .all(|action| !action.contains(value)),
                "{script}: {value:?} leaked into evaluated actions: {:?}",
                evaluated.actions
            );
            assert!(
                evaluated
                    .affected_paths
                    .iter()
                    .all(|path| !path.contains(value)),
                "{script}: {value:?} leaked into evaluated affected paths: {:?}",
                evaluated.affected_paths
            );
            assert!(
                !format!("{:?}", evaluated.effects).contains(value),
                "{script}: {value:?} leaked into evaluated effects: {:?}",
                evaluated.effects
            );
            assert!(
                !format!("{:?}", evaluated.intents).contains(value),
                "{script}: {value:?} leaked into evaluated intents: {:?}",
                evaluated.intents
            );
        }
    }
}

fn read_targets(command: &CommandIntent) -> Vec<String> {
    command
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ReadFiles { targets } => Some(targets.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn write_targets(command: &CommandIntent) -> Vec<String> {
    command
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::WriteFiles { targets, .. } => Some(targets.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn cargo_toml_escaped_colon_and_credentials_are_filtered_after_decode() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        format!(
            r#"cargo --config='http.proxy="http\u003a//alice:{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config=http.proxy="http\u003a\u002f\u002falice:{secret}@proxy.example:8080" fetch"#
        ),
        format!(
            r#"cargo --config='http.proxy="http\u003a//alice:abc\u002c{secret}@proxy.example:8080"' --config net.offline=true fetch"#
        ),
        format!(
            r#"cargo --config='http.proxy="http\u003a//alice:abc\q{secret}@proxy.example:8080"' fetch"#
        ),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret], script);
    }

    let mixed = lower(&cases[2]);
    assert!(
        mixed
            .affected_paths()
            .contains(&"net.offline=true".to_string()),
        "benign config was lost after credential filtering: {:?}",
        mixed.affected_paths()
    );

    for script in [
        r#"cargo --config 'http.proxy="http://proxy.example:8080"' fetch"#,
        r#"cargo --config 'http.proxy="http://proxy\u002eexample:8080"' fetch"#,
        "cargo --config net.offline=true fetch",
    ] {
        let command = lower(script);
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path.contains("http.proxy") || path == "net.offline=true"),
            "{script}: benign config was lost: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn url_userinfo_detector_handles_apostrophes_punctuation_and_multiple_at_signs() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let scripts = [
        format!(r#"npm config set "proxy=http://alice:abc'{secret}@proxy.example:8080""#),
        format!(r#"pnpm config set "https-proxy=http://alice:abc'{secret}@proxy.example:8080""#),
        format!(r#"npm config set 'proxy=http://alice:p@ss:{secret}@proxy.example:8080'"#),
        format!(
            r#"cargo --config "http.proxy=\"http://alice:abc'{secret}@proxy.example:8080\"" fetch"#
        ),
        format!(
            r#"cargo --config 'http.proxy="http://alice:p@ss:{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"pip config set global.index-url "http://alice:abc'{secret}@index.example/simple""#
        ),
        format!(
            r#"pip3 config set global.index-url=http://alice:p@ss:{secret}@index.example/simple"#
        ),
    ];
    for script in &scripts {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret], script);
    }

    // RFC 3986 sub-delimiters inside userinfo must not terminate the authority
    // scan before the `@` separator.
    let punctuation =
        format!(r#"npm config set "proxy=http://alice:!&'()*+,;={secret}@proxy.example:8080""#);
    let command = lower(&punctuation);
    let evaluation = engine.evaluate(&punctuation, ShellDialect::Sh).unwrap();
    assert_forbidden_absent(&command, &evaluation, &[secret], &punctuation);

    let cargo_punctuation = format!(
        r#"cargo --config "http.proxy=\"http://alice:!&'()*+,;={secret}@proxy.example:8080\"" fetch"#
    );
    let command = lower(&cargo_punctuation);
    let evaluation = engine
        .evaluate(&cargo_punctuation, ShellDialect::Sh)
        .unwrap();
    assert_forbidden_absent(&command, &evaluation, &[secret], &cargo_punctuation);

    // Ordinary config URLs without userinfo stay intact.
    for (script, expected) in [
        (
            "npm config set proxy=http://proxy.example:8080",
            "proxy=http://proxy.example:8080",
        ),
        (
            "pnpm config set registry=https://registry.example.org/",
            "registry=https://registry.example.org/",
        ),
        (
            "cargo --config 'http.proxy=\"http://proxy.example:8080\"' fetch",
            "http.proxy",
        ),
        (
            "pip config set global.index-url=https://index.example/simple",
            "global.index-url=https://index.example/simple",
        ),
    ] {
        let command = lower(script);
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path.contains(expected)),
            "{script}: ordinary config was over-filtered: {:?}",
            command.affected_paths()
        );
    }

    // Credential-bearing option URLs are sanitized for network evidence and do
    // not leak through positional/file targets.
    let option_url =
        format!(r#"npm install --registry "http://alice:abc'{secret}@registry.example.org" demo"#);
    let command = lower(&option_url);
    let evaluation = engine.evaluate(&option_url, ShellDialect::Sh).unwrap();
    assert_forbidden_absent(&command, &evaluation, &[secret], &option_url);
    assert!(
        command
            .network_domains()
            .contains(&"registry.example.org".to_string()),
        "{option_url}: sanitized registry endpoint was lost: {:?}",
        command.effects
    );
}

#[test]
fn npm_option_arity_consumes_heading_and_global_option_values() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let marker = "npm_TOKENMARKER";
    let scripts = [
        format!("npm --heading demo token revoke {marker}"),
        format!("npm --heading=demo token revoke {marker}"),
        format!("npm --userconfig /tmp/npmrc token revoke {marker}"),
        format!("npm --prefix /tmp/prefix token revoke {marker}"),
        format!("npm --cache /tmp/npm-cache token revoke {marker}"),
        format!("npm --loglevel verbose token revoke {marker}"),
        format!("npm --workspaces false token revoke {marker}"),
        format!("npm --workspaces true token revoke {marker}"),
        format!("npm --workspaces token revoke {marker}"),
        format!("npm --color always token revoke {marker}"),
        format!("npm --future-option demo token revoke {marker}"),
        format!("pnpm --heading demo token revoke {marker}"),
        format!("npm --heading demo --registry https://registry.example.org token revoke {marker}"),
    ];
    for script in &scripts {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &["TOKENMARKER"], script);
        assert!(
            command.affected_paths().iter().any(|path| path == "token"),
            "{script}: token command operand was lost: {:?}",
            command.affected_paths()
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "revoke"),
            "{script}: revoke action operand was lost: {:?}",
            command.affected_paths()
        );
    }
    let registry = lower(&scripts[12]);
    assert!(
        registry
            .network_domains()
            .contains(&"registry.example.org".to_string()),
        "registry endpoint was lost: {:?}",
        registry.effects
    );
}

#[test]
fn git_archive_remote_repositories_emit_network_evidence_and_unknown_dynamic_remotes() {
    let cases = [
        (
            "git archive --remote=ssh://git.example:2222/repo.git HEAD",
            "ssh://git.example:2222/repo.git",
            "git.example",
            2222,
        ),
        (
            "git archive --remote ssh://git.example:2222/repo.git HEAD",
            "ssh://git.example:2222/repo.git",
            "git.example",
            2222,
        ),
        (
            "git archive --remote=https://git.example/repo.git HEAD",
            "https://git.example/repo.git",
            "git.example",
            443,
        ),
        (
            "git archive --remote=git://git.example/repo.git HEAD",
            "git://git.example/repo.git",
            "git.example",
            9418,
        ),
        (
            "git archive --remote=git@git.example:team/repo.git HEAD",
            "git@git.example:team/repo.git",
            "git.example",
            22,
        ),
        (
            "git archive --remote=git.example:team/repo.git HEAD",
            "git.example:team/repo.git",
            "git.example",
            22,
        ),
    ];
    for (script, url, domain, port) in cases {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(command.has_network_send(), "{script}");
        assert!(command.has_network_receive(), "{script}");
        assert!(
            command.network_targets().iter().any(|target| target == url),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_domains()
                .iter()
                .any(|value| value == domain),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.affected_ports().contains(&port),
            "{script}: {:?}",
            command.affected_ports()
        );
        assert!(
            !command.has_unknown(),
            "{script}: static archive remote was marked unknown: {:?}",
            command.effects
        );
    }

    for script in [
        "git archive --remote=ssh://git.example:2222/repo.git -o archive.tar HEAD",
        "git archive --remote=ssh://git.example:2222/repo.git --output=archive.tar HEAD",
        "git archive -o archive.tar HEAD",
    ] {
        let command = lower(script);
        assert!(
            write_targets(&command)
                .iter()
                .any(|target| target == "archive.tar"),
            "{script}: archive output file was lost: {:?}",
            command.intents
        );
    }

    let remote_output =
        lower("git archive --remote=ssh://git.example:2222/repo.git -o archive.tar HEAD");
    assert!(
        remote_output
            .network_targets()
            .contains(&"ssh://git.example:2222/repo.git".to_string()),
        "{:?}",
        remote_output.effects
    );

    for (script, expected_target) in [
        (r#"git archive --remote="$REMOTE" HEAD"#, "$REMOTE"),
        (r#"git archive --remote "$REMOTE" HEAD"#, "$REMOTE"),
        ("git archive --remote= HEAD", "unknown.invalid/unresolved"),
    ] {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command.has_unknown(),
            "{script}: dynamic/unknown remote must be unknown: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == expected_target),
            "{script}: {:?}",
            command.network_targets()
        );
    }

    let substituted = "git archive --remote=$(git config remote.origin.url) HEAD";
    let syntax = parse_script(substituted, ShellDialect::Sh).unwrap();
    let intents = lower_to_intent(&syntax, ShellDialect::Sh).intents;
    let archive = intents.last().expect("archive command");
    assert_eq!(archive.program, "git");
    assert!(
        archive.has_network_effect() && archive.has_unknown(),
        "{substituted}: dynamic command-substitution remote must be unknown: {:?}",
        archive.effects
    );
    assert!(
        archive
            .network_targets()
            .iter()
            .any(|target| target == "$(...)"),
        "{substituted}: {:?}",
        archive.network_targets()
    );
}

#[test]
fn dynamic_scheme_parenthesis_scanning_is_bounded_and_preserves_sanitization() {
    const FRAGMENTS: usize = 100_000;
    let raw = "$( ".repeat(FRAGMENTS);
    let script = format!("curl -o '{raw}' https://origin.example/file");
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let start = Instant::now();
    let command = lower(&script);
    let actions = command.describe_actions();
    let evaluation = engine.evaluate(&script, ShellDialect::Sh).unwrap();
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "repeated unmatched parenthesis fragments took {elapsed:?}"
    );
    assert!(
        actions.iter().any(|action| action.contains(&raw)),
        "sanitizer changed ordinary local path semantics"
    );
    assert!(evaluation.allowed);
    assert!(
        command.affected_paths().iter().any(|path| path == &raw),
        "structured path target changed"
    );

    let dynamic_script = format!(
        "curl -o '{} $SCHEME://alice:TOKENMARKER@files.example/report' https://origin.example/file",
        "$( ".repeat(20_000)
    );
    let command = lower(&dynamic_script);
    let actions = command.describe_actions().join(" ");
    assert!(
        !actions.contains("alice") && !actions.contains("TOKENMARKER"),
        "dynamic scheme credentials leaked: {actions}"
    );
    assert!(
        actions.contains("files.example") && actions.contains("report"),
        "dynamic scheme sanitization lost the destination: {actions}"
    );
}

#[test]
fn pip_dynamic_index_destinations_survive_as_unknown_network_evidence() {
    let dynamic_cases = [
        r#"pip install -i"$INDEX" demo"#,
        r#"pip install -i "$INDEX" demo"#,
        r#"pip3 install --index-url="$INDEX" demo"#,
        r#"pip install --index-url "$INDEX" demo"#,
        r#"pip install --extra-index-url=$INDEX demo"#,
        r#"pipx install --extra-index-url "$INDEX" demo"#,
    ];
    for script in dynamic_cases {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command.has_unknown(),
            "{script}: unresolved explicit index destination must be unknown: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target == "$INDEX"),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "demo"),
            "{script}: package operand was lost: {:?}",
            command.affected_paths()
        );
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| path != "$INDEX" && !path.contains("INDEX")),
            "{script}: dynamic index operand leaked into file targets: {:?}",
            command.affected_paths()
        );
        assert!(
            command.positional_args.iter().all(|arg| arg != "$INDEX"),
            "{script}: dynamic index operand remained positional: {:?}",
            command.positional_args
        );
    }

    for (script, target, domain, port) in [
        (
            "pip install --index-url https://packages.example:8443/simple demo",
            "https://packages.example:8443/simple",
            "packages.example",
            8443,
        ),
        (
            "pip install --index-url=https://packages.example/simple demo",
            "https://packages.example/simple",
            "packages.example",
            443,
        ),
        (
            "pip3 install -ihttps://packages.example:8443/simple demo",
            "https://packages.example:8443/simple",
            "packages.example",
            8443,
        ),
        (
            "pipx install --extra-index-url https://extra.example/simple demo",
            "https://extra.example/simple",
            "extra.example",
            443,
        ),
    ] {
        let command = lower(script);
        assert!(
            command.has_network_effect(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            !command.has_unknown(),
            "{script}: static index destination was marked unknown: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|value| value == target),
            "{script}: {:?}",
            command.network_targets()
        );
        assert!(
            command
                .network_domains()
                .iter()
                .any(|value| value == domain),
            "{script}: {:?}",
            command.network_domains()
        );
        assert!(
            command.affected_ports().contains(&port),
            "{script}: {:?}",
            command.affected_ports()
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "demo"),
            "{script}: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn sort_and_shuf_consume_separated_option_operands_before_output_options() {
    let cases = [
        "sort -T -- -o report input",
        "sort --temporary-directory -- -o report input",
        "sort -T- -o report input",
        "sort -k 1,1 -o report input",
        "sort --key -- -o report input",
        "sort -k1,1 -o report input",
        "sort -rk1,1 -o report input",
        "sort -t : -o report input",
        "sort -S 1M -o report input",
        "sort -o - input",
        "sort -T -- -o - input",
        "sort -T -- --output=report input",
        "shuf -i 1-5 -o report input",
        "shuf -i -- -o report input",
        "shuf -n 3 -o report input",
        "shuf --input-range 1-5 --output=report input",
        "shuf -zo - input",
    ];
    for script in cases {
        let command = lower(script);
        let expected = if script.ends_with("- input") || script.contains("-o - input") {
            "-"
        } else {
            "report"
        };
        let writes = write_targets(&command);
        assert!(
            writes.iter().any(|target| target == expected),
            "{script}: expected write target {expected:?}, got {writes:?}"
        );
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == expected)
            )),
            "{script}: write effect missing: {:?}",
            command.effects
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "input"),
            "{script}: input operand was lost: {:?}",
            command.affected_paths()
        );
    }

    for script in ["sort -- -o report input", "shuf -- --output=report input"] {
        let command = lower(script);
        assert!(
            write_targets(&command)
                .iter()
                .all(|target| target != "report"),
            "{script}: option after terminator became output: {:?}",
            command.intents
        );
    }
}

#[test]
fn git_short_output_handling_is_subcommand_aware() {
    for script in [
        "git grep -o needle README.md",
        "git grep --only-matching needle README.md",
        "git grep -n -o needle README.md",
        "git grep --output=needle README.md",
    ] {
        let command = lower(script);
        assert!(
            !command.has_file_write(),
            "{script}: grep matching option became a file write: {:?}",
            command.effects
        );
        assert!(
            write_targets(&command).is_empty(),
            "{script}: unexpected write targets: {:?}",
            command.intents
        );
        assert!(
            read_targets(&command)
                .iter()
                .any(|target| target == "README.md"),
            "{script}: read target was lost: {:?}",
            command.intents
        );
    }

    for (script, expected) in [
        ("git diff -o patch.diff", "patch.diff"),
        ("git diff --output patch.diff", "patch.diff"),
        ("git diff --output=patch.diff", "patch.diff"),
        ("git show -o patch.diff", "patch.diff"),
        ("git show --output -", "-"),
        ("git log --output=-", "-"),
        ("git archive -o archive.tar HEAD", "archive.tar"),
        ("git format-patch -o outdir HEAD", "outdir"),
    ] {
        let command = lower(script);
        assert!(
            write_targets(&command)
                .iter()
                .any(|target| target == expected),
            "{script}: expected write target {expected:?}, got {:?}",
            write_targets(&command)
        );
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == expected)
            )),
            "{script}: write effect missing: {:?}",
            command.effects
        );
    }
}
