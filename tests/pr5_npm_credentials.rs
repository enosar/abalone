use abalone::{lower_to_intent, parse_script, CommandIntent, ShellDialect};

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    lower_to_intent(&syntax, ShellDialect::Sh)
        .intents
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no command lowered for {script:?}"))
}

#[test]
fn npm_and_pnpm_config_credentials_are_filtered_inline_and_separated() {
    let marker = "TOKENMARKER";
    for manager in ["npm", "pnpm"] {
        for key in ["_auth", "_password", "_authToken"] {
            for scoped_key in [format!("//registry.example.org/:{key}"), key.to_string()] {
                for assignment in [
                    format!("{scoped_key}={marker}"),
                    format!("{scoped_key} {marker}"),
                    format!("--{scoped_key}={marker}"),
                ] {
                    let script = format!("{manager} config set {assignment}");
                    let command = lower(&script);
                    let actions = command.describe_actions().join(" ");
                    let intents = format!("{:?}", command.intents);
                    let effects = format!("{:?}", command.effects);
                    let paths = command.affected_paths();
                    for value in [actions.as_str(), intents.as_str(), effects.as_str()] {
                        assert!(
                            !value.contains(marker),
                            "{script}: leaked credential in {value}"
                        );
                    }
                    assert!(
                        paths.iter().all(|path| !path.contains(marker)),
                        "{script}: {paths:?}"
                    );
                    assert!(
                        command
                            .network_targets()
                            .iter()
                            .all(|target| !target.contains(marker)),
                        "{script}: {:?}",
                        command.network_targets()
                    );
                    assert!(
                        command
                            .network_domains()
                            .iter()
                            .all(|domain| !domain.contains(marker)),
                        "{script}: {:?}",
                        command.network_domains()
                    );
                }
            }
        }
    }
}

#[test]
fn npm_and_pnpm_credential_filtering_preserves_non_sensitive_keys_and_network() {
    for manager in ["npm", "pnpm"] {
        let non_sensitive_key =
            format!("{manager} config set //registry.example.org/:always-auth=true");
        let command = lower(&non_sensitive_key);
        let actions = command.describe_actions().join(" ");
        let paths = command.affected_paths();
        assert!(
            actions.contains("//registry.example.org/:always-auth=true")
                && paths.contains(&"//registry.example.org/:always-auth=true".to_string()),
            "{non_sensitive_key}: actions={actions:?} paths={paths:?}"
        );

        let install = format!(
            "{manager} install --registry https://registry.example.org --//registry.example.org/:_auth={marker} example-pkg",
            marker = "TOKENMARKER"
        );
        let command = lower(&install);
        assert!(
            command.has_network_effect(),
            "{install}: {:?}",
            command.effects
        );
        let domains = command.network_domains();
        assert!(
            domains
                .iter()
                .any(|domain| domain == "registry.example.org"),
            "{install}: {domains:?}"
        );
        let targets = command.network_targets();
        assert!(
            targets.contains(&"https://registry.example.org".to_string()),
            "{install}: {targets:?}"
        );
        let actions = command.describe_actions().join(" ");
        assert!(!actions.contains("TOKENMARKER"), "{install}: {actions}");
        assert!(!format!("{:?}", command.effects).contains("TOKENMARKER"));
        assert!(!format!("{:?}", command.intents).contains("TOKENMARKER"));
        assert!(
            command
                .affected_paths()
                .iter()
                .all(|path| !path.contains("TOKENMARKER")),
            "{install}: {:?}",
            command.affected_paths()
        );
        assert!(
            targets.iter().all(|target| !target.contains("TOKENMARKER")),
            "{install}: {targets:?}"
        );
        assert!(
            domains.iter().all(|domain| !domain.contains("TOKENMARKER")),
            "{install}: {domains:?}"
        );
    }
}
