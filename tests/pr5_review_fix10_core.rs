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
fn npm_token_revoke_consumes_separated_boolean_option_values() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let cases: &[(&str, &[&str])] = &[
        (
            "npm --json true token revoke npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm --json false token revoke npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm token revoke --json true npm_FIRST npm_TOKENMARKER",
            &["FIRST", "TOKENMARKER"],
        ),
        (
            "npm --color false token revoke npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm --color true token revoke --no-audit true npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm --no-color false token revoke npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "pnpm --json true token revoke npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
        (
            "npm --json true token revoke --registry https://registry.example.org npm_TOKENMARKER",
            &["TOKENMARKER"],
        ),
    ];
    for (script, forbidden) in cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, forbidden, script);
    }

    for script in [
        "npm --json true token revoke npm_TOKENMARKER",
        "npm --color false token revoke npm_TOKENMARKER",
        "npm --no-audit true token revoke npm_TOKENMARKER",
    ] {
        let command = lower(script);
        assert!(
            command
                .flags
                .iter()
                .any(|flag| flag == "--json" || flag == "--color" || flag == "--no-audit"),
            "{script}: boolean option was not preserved: {:?}",
            command.flags
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "token"),
            "{script}: token command operand was lost: {:?}",
            command.affected_paths()
        );
    }

    let with_registry = lower(
        "npm --json true token revoke --registry https://registry.example.org npm_TOKENMARKER",
    );
    assert!(
        with_registry
            .network_domains()
            .iter()
            .any(|domain| domain == "registry.example.org"),
        "{:?}",
        with_registry.effects
    );
}

#[test]
fn npm_proxy_credential_assignments_are_filtered_but_benign_config_remains() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        format!("npm config set proxy=http://alice:{secret}@proxy.example:8080"),
        format!("npm config set https-proxy=http://alice:{secret}@proxy.example:8080"),
        format!("npm config set http-proxy=http://alice:{secret}@proxy.example:8080"),
        format!("npm config set registry=https://alice:{secret}@registry.example.org/"),
        format!("npm config set proxy http://alice:{secret}@proxy.example:8080"),
        format!("pnpm config set proxy=http://alice:{secret}@proxy.example:8080"),
        format!("pnpm config set https-proxy http://alice:{secret}@proxy.example:8080"),
        format!("npm config set @scope:registry=https://alice:{secret}@registry.example.org/"),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret], script);
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains('@')),
            "{script}: credential assignment became a path: {:?}",
            command.affected_paths()
        );
    }

    let mixed = lower(&format!(
        "npm config set proxy=http://alice:{secret}@proxy.example:8080 registry=https://registry.example.org/"
    ));
    let evaluation = engine.evaluate(
        &format!(
            "npm config set proxy=http://alice:{secret}@proxy.example:8080 registry=https://registry.example.org/"
        ),
        ShellDialect::Sh,
    )
    .unwrap();
    assert_forbidden_absent(&mixed, &evaluation, &[secret], "mixed npm config");
    let paths = mixed.affected_paths();
    assert!(
        paths.contains(&"registry=https://registry.example.org/".to_string()),
        "benign registry assignment was lost: {paths:?}"
    );
    assert!(
        paths.iter().all(|path| !path.contains("proxy=")),
        "credential proxy assignment remained: {paths:?}"
    );

    for script in [
        "npm config set proxy=http://proxy.example:8080",
        "npm config set registry=https://registry.example.org/",
        "npm config set //registry.example.org/:always-auth=true",
    ] {
        let command = lower(script);
        assert!(
            command
                .affected_paths()
                .iter()
                .any(|path| path.contains('=')),
            "{script}: benign config assignment was lost: {:?}",
            command.affected_paths()
        );
    }
}

#[test]
fn cargo_proxy_toml_escapes_cannot_hide_url_credentials() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let secret = "TOKENMARKER";
    let cases = [
        format!(
            r#"cargo --config='http.proxy="http://alice:abc\u002c{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config 'http.proxy="http://alice:abc\u002c{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config='http.proxy="http://alice:{secret}\u0040proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config='http.proxy="http://alice:{secret}\U00000040proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config='http.proxy="http://alice:{secret}\x40proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config 'http.proxy="http://alice:abc\"{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config 'http.proxy="http://alice:abc\\{secret}@proxy.example:8080"' fetch"#
        ),
        format!(
            r#"cargo --config='http.proxy="http://alice:abc\u002c{secret}@proxy.example:8080"' --config net.offline=true fetch"#
        ),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret], script);
    }

    let mixed = lower(&format!(
        r#"cargo --config='http.proxy="http://alice:abc\u002c{secret}@proxy.example:8080"' --config net.offline=true fetch"#
    ));
    assert!(
        mixed
            .affected_paths()
            .contains(&"net.offline=true".to_string()),
        "{:?}",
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
fn file_target_sanitizer_redacts_dynamic_scheme_credentials() {
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let scripts = [
        r#"curl -o "$URL_SCHEME://alice:TOKENMARKER@files.example/report" https://origin.example/file"#,
        r#"curl -o '$URL_SCHEME://alice:TOKENMARKER@files.example/report' https://origin.example/file"#,
        r#"curl -o '${URL_SCHEME}://alice:TOKENMARKER@files.example/report' https://origin.example/file"#,
        r#"curl -o '`URL_SCHEME`://alice:TOKENMARKER@files.example/report' https://origin.example/file"#,
        r#"curl -o '{{scheme}}://alice:TOKENMARKER@files.example/report' https://origin.example/file"#,
        r#"curl -o '{{scheme}}_v1://alice:TOKENMARKER@files.example/report' https://origin.example/file"#,
        r#"curl -o 'http{{S}}://alice:TOKENMARKER@files.example/report' https://origin.example/file"#,
    ];
    for script in scripts {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        for effect in &command.effects {
            let description = effect.describe();
            assert!(
                !description.contains("alice") && !description.contains("TOKENMARKER"),
                "{script}: credentials leaked in effect description: {description}"
            );
            if matches!(effect, Effect::FileRead { .. } | Effect::FileWrite { .. }) {
                assert!(
                    description.contains("files.example") && description.contains("report"),
                    "{script}: sanitized destination was lost: {description}"
                );
            }
        }
        for action in command
            .describe_actions()
            .into_iter()
            .chain(evaluation.all_actions.iter().cloned())
        {
            assert!(
                !action.contains("alice") && !action.contains("TOKENMARKER"),
                "{script}: credentials leaked in action: {action}"
            );
        }
        assert!(
            !command.affected_paths().is_empty(),
            "{script}: structured path evidence was lost"
        );
    }

    let ordinary =
        lower(r#"curl -o '/srv/alice@files.example/report' https://origin.example/file"#);
    let actions = ordinary.describe_actions().join(" ");
    assert!(
        actions.contains("/srv/alice@files.example/report"),
        "ordinary local path was over-redacted: {actions}"
    );
}

#[test]
fn sort_and_shuf_record_literal_dash_output_files() {
    let cases = [
        "sort -o - input",
        "sort --output - input",
        "sort --output=- input",
        "sort -o- input",
        "sort -uo - input",
        "shuf -o - input",
        "shuf --output - input",
        "shuf --output=- input",
        "shuf -o- input",
        "shuf -zo - input",
    ];
    for script in cases {
        let command = lower(script);
        let writes = write_targets(&command);
        assert!(
            writes.iter().any(|target| target == "-"),
            "{script}: literal dash output was not recorded: {writes:?}"
        );
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == "-")
            )),
            "{script}: literal dash output effect missing: {:?}",
            command.effects
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "input"),
            "{script}: input operand was lost: {:?}",
            command.affected_paths()
        );
    }

    for script in ["uniq input -", "curl -o - https://origin.example/file"] {
        let command = lower(script);
        assert!(
            !write_targets(&command).iter().any(|target| target == "-"),
            "{script}: stdout dash sentinel became a write target: {:?}",
            command.intents
        );
    }
}

#[test]
fn git_output_records_literal_dash_filenames() {
    let cases = [
        "git diff --output=-",
        "git diff --output -",
        "git diff -o -",
        "git log --output=-",
        "git show --output -",
    ];
    for script in cases {
        let command = lower(script);
        assert!(
            write_targets(&command).iter().any(|target| target == "-"),
            "{script}: literal dash output was not recorded: {:?}",
            command.intents
        );
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::FileWrite { paths, .. } if paths.iter().any(|path| path == "-")
            )),
            "{script}: literal dash output effect missing: {:?}",
            command.effects
        );
    }

    for (script, expected) in [
        ("git diff --output=patch.diff", "patch.diff"),
        ("git diff --output patch.diff", "patch.diff"),
        ("git diff -o patch.diff", "patch.diff"),
    ] {
        let command = lower(script);
        assert!(
            write_targets(&command)
                .iter()
                .any(|target| target == expected),
            "{script}: ordinary git output was lost: {:?}",
            command.intents
        );
    }
}

#[test]
fn pip_attached_index_urls_preserve_network_evidence_and_redact_credentials() {
    let secret = "TOKENMARKER";
    let engine = Abalone::from_cedar_policy("permit(principal, action, resource);").unwrap();
    let cases = [
        "pip install -ihttps://packages.example/simple demo".to_string(),
        "pip install -ihttps://packages.example:8443/simple demo".to_string(),
        format!("pip install -ihttps://alice:{secret}@packages.example:8443/simple demo"),
        format!("pip install -i https://alice:{secret}@packages.example:8443/simple demo"),
        format!(
            "pip3 install --index-url=https://alice:{secret}@packages.example:8443/simple demo"
        ),
        format!(
            "pip3 install --index-url https://alice:{secret}@packages.example:8443/simple demo"
        ),
        format!(
            "pip install --extra-index-url=https://alice:{secret}@extra.example:9443/simple demo"
        ),
        format!(
            "pip install --extra-index-url https://alice:{secret}@extra.example:9443/simple demo"
        ),
    ];
    for script in &cases {
        let command = lower(script);
        let evaluation = engine.evaluate(script, ShellDialect::Sh).unwrap();
        assert_forbidden_absent(&command, &evaluation, &[secret], script);
        let expected_domain = if script.contains("extra.example") {
            "extra.example"
        } else {
            "packages.example"
        };
        assert!(
            command
                .network_domains()
                .iter()
                .any(|domain| domain == expected_domain),
            "{script}: index domain was lost: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .any(|target| target.contains(expected_domain)),
            "{script}: index target was lost: {:?}",
            command.network_targets()
        );
        assert!(
            command.affected_paths().iter().any(|path| path == "demo"),
            "{script}: package operand was lost: {:?}",
            command.affected_paths()
        );
    }

    let attached_port = lower("pip install -ihttps://packages.example:8443/simple demo");
    assert!(
        attached_port.affected_ports().contains(&8443),
        "{:?}",
        attached_port.effects
    );
    let attached_destination = lower("pip install -ihttps://packages.example/simple demo");
    assert!(
        attached_destination
            .network_targets()
            .contains(&"https://packages.example/simple".to_string()),
        "{:?}",
        attached_destination.network_targets()
    );
    assert!(
        attached_destination
            .positional_args
            .iter()
            .any(|arg| arg == "demo"),
        "{:?}",
        attached_destination.positional_args
    );
}

#[test]
fn install_repeated_strip_programs_are_deduplicated_in_order_without_quadratic_scans() {
    const COUNT: usize = 10_000;
    let mut args = Vec::with_capacity(COUNT + 2);
    args.push("--strip-program=/bin/strip0".to_string());
    for index in 1..COUNT {
        args.push(format!("--strip-program=/bin/strip{index}"));
    }
    args.push("--strip-program=/bin/strip0".to_string());
    let script = format!("install -s {} source destination", args.join(" "));
    let command = lower(&script);

    let runners: Vec<&str> = command
        .intents
        .iter()
        .filter_map(|intent| match intent {
            IntentKind::ArbitraryExec { runner } => Some(runner.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(runners.len(), COUNT, "strip programs were not deduplicated");
    assert_eq!(runners[0], "install --strip-program /bin/strip0");
    assert_eq!(runners[1], "install --strip-program /bin/strip1");
    assert_eq!(
        runners[COUNT - 1],
        format!("install --strip-program /bin/strip{}", COUNT - 1)
    );
    let unique: std::collections::HashSet<&str> = runners.iter().copied().collect();
    assert_eq!(unique.len(), COUNT, "execution evidence repeated a runner");
    let exec_effects: Vec<&str> = command
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::ProcessExec { runner } => Some(runner.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(exec_effects, runners);
    assert_eq!(read_targets(&command), vec!["source".to_string()]);
    assert_eq!(write_targets(&command), vec!["destination".to_string()]);
}
