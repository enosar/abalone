use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, ShellDialect,
};

fn lower(command: &str) -> CommandIntent {
    let syntax = parse_script(command, ShellDialect::Bash)
        .unwrap_or_else(|error| panic!("parse failed for {command:?}: {error}"));
    let mut intents = lower_to_intent(&syntax, ShellDialect::Bash).intents;
    assert_eq!(intents.len(), 1, "{command}: {intents:?}");
    intents.remove(0)
}

fn intents(command: &str) -> Vec<CommandIntent> {
    let syntax = parse_script(command, ShellDialect::Bash)
        .unwrap_or_else(|error| panic!("parse failed for {command:?}: {error}"));
    lower_to_intent(&syntax, ShellDialect::Bash).intents
}

fn check(policy: &str, command: &str) -> bool {
    Abalone::from_cedar_policy(policy)
        .expect("policy should compile")
        .check(command, ShellDialect::Bash)
        .expect("check should run")
        .allowed
}

const DENY_UNKNOWN: &str = r#"
permit(principal, action == Abalone::Action::"syntax", resource);
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_unknown || context.effects.contains("unknown")
};
"#;

const DENY_WRITES: &str = r#"
permit(principal, action == Abalone::Action::"syntax", resource);
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.has_file_write
};
"#;

const DENY_READS: &str = r#"
permit(principal, action == Abalone::Action::"syntax", resource);
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effects.contains("file_read")
};
"#;

const ENV_PROXY_CLOUD_POLICY: &str = r#"
permit(principal, action == Abalone::Action::"syntax", resource);
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.env_keys.contains("HTTP_PROXY") ||
    context.env_keys.contains("HTTPS_PROXY") ||
    context.env_keys.contains("ALL_PROXY") ||
    context.env_keys.contains("NO_PROXY") ||
    context.env_keys.contains("DOCKER_HOST") ||
    context.env_keys.contains("KUBECONFIG") ||
    context.env_keys.contains("AWS_PROFILE") ||
    context.env_keys.contains("AWS_ACCESS_KEY_ID") ||
    context.env_keys.contains("AWS_SECRET_ACCESS_KEY")
};
"#;

const ENV_NETWORK_COMBINED_POLICY: &str = r#"
permit(principal, action == Abalone::Action::"syntax", resource);
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    (
        context.env_keys.contains("HTTP_PROXY") ||
        context.env_keys.contains("HTTPS_PROXY") ||
        context.env_keys.contains("ALL_PROXY") ||
        context.env_keys.contains("NO_PROXY") ||
        context.env_keys.contains("DOCKER_HOST") ||
        context.env_keys.contains("KUBECONFIG") ||
        context.env_keys.contains("AWS_PROFILE") ||
        context.env_keys.contains("AWS_ACCESS_KEY_ID") ||
        context.env_keys.contains("AWS_SECRET_ACCESS_KEY")
    ) &&
    (
        context.has_network ||
        context.has_dns ||
        context.has_port_bind ||
        context.has_network_send ||
        context.has_network_receive
    )
};
"#;

#[test]
fn parser_rejects_malformed_partial_commands_and_accepts_controls() {
    let malformed = [
        "touch p; echo foo ; ; echo bad",
        "touch p; ; echo bad",
        "touch p; echo ok & ; echo bad",
        "touch p; [[",
        "touch p; [[\n",
        "; echo bad",
        "echo ok;;",
        "echo ok\n; echo bad",
        "echo ok && ; echo bad",
        "echo ok | ; echo bad",
    ];
    for dialect in [ShellDialect::Sh, ShellDialect::Bash, ShellDialect::Zsh] {
        for command in malformed {
            assert!(
                parse_script(command, dialect).is_err(),
                "{dialect}: malformed command accepted: {command:?}"
            );
        }
    }
    for command in [
        "echo one; echo two",
        "echo one;",
        "echo one\necho two",
        "touch p; echo ok & echo next",
        "for x in a b; do echo x; done",
        "case x in a) echo a;; esac",
        "echo [[",
        "x=[[",
        "touch p; echo ok &",
    ] {
        assert!(
            parse_script(command, ShellDialect::Bash).is_ok(),
            "valid control rejected: {command:?}"
        );
    }
    for command in ["[[ 1 == 1 ]]", "touch p; [[ -f p ]]"] {
        assert!(
            parse_script(command, ShellDialect::Bash).is_ok(),
            "valid extended test rejected: {command:?}"
        );
    }
    // `[[` is an unsupported construct in POSIX sh even when closed.
    assert!(parse_script("[[ 1 == 1 ]]", ShellDialect::Sh).is_err());
}

#[test]
fn export_declarations_populate_command_env_keys_and_cedar_context() {
    for (script, command_index, key) in [
        ("export PATH=/tmp/evil:$PATH; ls", 0, "PATH"),
        ("export BASH_ENV=/tmp/evil.sh; true", 0, "BASH_ENV"),
        ("export LD_PRELOAD=/tmp/evil.so; true", 0, "LD_PRELOAD"),
        ("export TMPDIR=./tmp; true", 0, "TMPDIR"),
        ("export VAR=1 OTHER=2; true", 0, "VAR"),
        ("export VAR=1 OTHER=2; true", 0, "OTHER"),
    ] {
        let lowered = intents(script);
        let command = &lowered[command_index];
        assert!(
            command.env_keys.iter().any(|item| item == key),
            "{script}: missing {key} in {:?}",
            command.env_keys
        );
        assert!(
            command.effects.iter().any(|effect| matches!(
                effect,
                Effect::EnvMutation { keys } if keys.iter().any(|item| item == key)
            )),
            "{script}: missing env mutation effect for {key}"
        );
        assert!(
            !check(
                r#"
                permit(principal, action == Abalone::Action::"syntax", resource);
                permit(principal, action == Abalone::Action::"execute", resource);
                forbid(principal, action == Abalone::Action::"execute", resource) when {
                    context.env_keys.contains("PATH") ||
                    context.env_keys.contains("BASH_ENV") ||
                    context.env_keys.contains("LD_PRELOAD") ||
                    context.env_keys.contains("TMPDIR") ||
                    context.env_keys.contains("VAR") ||
                    context.env_keys.contains("OTHER")
                };
                "#,
                script
            ),
            "{script}: env-key Cedar policy must deny exported key"
        );
    }
    assert!(check(DENY_UNKNOWN, "ls"));
    // Prefix and env forms remain detected.
    for script in [
        "PATH=/tmp/evil ls",
        "env PATH=/tmp/evil ls",
        "PATH=/tmp/evil env ls",
    ] {
        let lowered = intents(script);
        assert!(
            lowered[0].env_keys.iter().any(|key| key == "PATH"),
            "{script}: missing PATH in {:?}",
            lowered[0].env_keys
        );
    }
}

#[test]
fn alias_and_unalias_emit_unknown_state_evidence() {
    for script in ["alias ls='rm -rf /'; ls", "unalias ls; ls"] {
        let lowered = intents(script);
        assert!(
            lowered[0].has_unknown(),
            "{script}: alias state command missing unknown: {:?}",
            lowered[0].effects
        );
        assert!(
            lowered[0].effects.iter().any(
                |effect| matches!(effect, Effect::Unknown { reason } if reason.contains("alias"))
            ),
            "{script}: alias unknown reason missing"
        );
        assert!(
            !check(DENY_UNKNOWN, script),
            "{script}: deny-unknown policy must block alias state"
        );
        assert!(
            !check(
                include_str!("../examples/policies/01-deny-dangerous-and-unknown.cedar"),
                script
            ),
            "{script}: strict example policy must block alias state"
        );
    }
    assert!(check(DENY_UNKNOWN, "ls"));
    assert!(lower("ls")
        .effects
        .iter()
        .all(|effect| !matches!(effect, Effect::Unknown { .. })));
}

#[test]
fn indirect_execution_routes_expose_conservative_file_evidence() {
    let write_misses = [
        ("source /dev/stdin <<< 'echo x23 > out'; cat out", "source"),
        ("FOO=out env sh -c 'echo pwn > \"$FOO\"'", "env"),
        ("printf 'echo pwn > out\\n' | sh", "sh"),
        ("printf 'cat > out <<EOF\\npwn\\nEOF\\n' | sh", "sh"),
        (
            "printf 'out\\n' | xargs -I{} sh -c 'echo x24 > \"$1\"' _ {}",
            "xargs",
        ),
        ("awk 'BEGIN { system(\"echo x40 > out\") }'", "awk"),
        ("env FOO=bar2 sh -c 'echo \"$FOO\" > out'", "env"),
        ("x='echo evali24 > out'; eval \"$x\"", "eval"),
        ("sh < evil.sh", "sh"),
        ("bash -s < evil.sh", "bash"),
        ("sh - < evil.sh", "sh"),
        ("sh <<'EOF' < evil.sh\ntrue\nEOF", "sh"),
        ("awk 'BEGIN { print \"x\" | \"sh\" }'", "awk"),
    ];
    for (script, program) in write_misses {
        let lowered = intents(script);
        let command = lowered
            .iter()
            .find(|command| command.program == program)
            .unwrap_or_else(|| panic!("{script}: missing {program} command: {lowered:?}"));
        assert!(
            command.has_file_write(),
            "{script}: {program} missing file write evidence: {:?}",
            command.effects
        );
        assert!(
            command.has_unknown(),
            "{script}: {program} missing unknown evidence: {:?}",
            command.effects
        );
        assert!(
            !check(DENY_WRITES, script),
            "{script}: deny-write policy must block indirect execution"
        );
    }

    let read_misses = [
        ("source /dev/stdin <<< 'cat in'", "source"),
        ("printf 'a\\nb\\n' > in; source <(echo 'cat in')", "source"),
        ("printf 'echo run\\n' > s.sh; source s.sh", "source"),
        ("printf 'cat in\\n' > s.sh; sh s.sh", "sh"),
        ("sh <(printf 'echo ok\\n')", "sh"),
        (
            "printf 'alpha\\n' > in; awk 'BEGIN { getline line < \"in\"; print line }'",
            "awk",
        ),
        ("awk 'BEGIN { print \"x\" | \"sh\" }'", "awk"),
    ];
    for (script, program) in read_misses {
        let lowered = intents(script);
        let command = lowered
            .iter()
            .find(|command| command.program == program)
            .unwrap_or_else(|| panic!("{script}: missing {program} command: {lowered:?}"));
        assert!(
            command
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::FileRead { .. })),
            "{script}: {program} missing file read evidence: {:?}",
            command.effects
        );
        assert!(
            !check(DENY_READS, script),
            "{script}: deny-read policy must block indirect execution"
        );
    }

    let awk = lower("awk 'BEGIN { getline line < \"in\"; print line }'");
    assert!(
        awk.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.iter().any(|path| path == "in")
        )),
        "awk getline should record the literal read target: {:?}",
        awk.effects
    );
    assert!(
        awk.effects.iter().any(|effect| matches!(
            effect,
            Effect::FileRead { paths } if paths.iter().any(|path| path == "unknown.invalid/unresolved-path")
        )),
        "awk getline should retain unresolved conservatism: {:?}",
        awk.effects
    );
    let system = lower("awk 'BEGIN { system(\"echo x40 > out\") }'");
    assert!(
        system.intents.iter().any(|intent| matches!(
            intent,
            IntentKind::ArbitraryExec { runner } if runner.contains("system")
        )),
        "{:?}",
        system.intents
    );
    assert!(system.has_file_write());
    assert!(check(DENY_WRITES, "echo ok"));
    assert!(check(DENY_READS, "echo ok"));
    let benign = lower("ls");
    assert!(!benign.has_file_write());
    assert!(!benign.has_unknown());
    assert!(benign.effects.iter().all(|effect| {
        match effect {
            Effect::FileRead { paths } => paths
                .iter()
                .all(|path| path != "unknown.invalid/unresolved-path"),
            Effect::FileWrite { .. } => false,
            _ => true,
        }
    }));
}

#[test]
fn proxy_cloud_env_policies_cover_export_env_prefix_and_network_conjunction() {
    let env_only_scripts = [
        "export HTTP_PROXY=http://proxy.example:3128; ls",
        "HTTPS_PROXY=http://proxy.example:3128 curl https://example.com",
        "env DOCKER_HOST=tcp://docker.example:2375 ls",
        "export KUBECONFIG=/tmp/kubeconfig",
        "AWS_PROFILE=prod aws s3 ls",
        "export AWS_ACCESS_KEY_ID=placeholder",
        "export AWS_SECRET_ACCESS_KEY=placeholder",
        "export ALL_PROXY=socks5://proxy.example:1080",
        "export NO_PROXY=localhost",
    ];
    for script in env_only_scripts {
        assert!(
            !check(ENV_PROXY_CLOUD_POLICY, script),
            "{script}: env policy must deny proxy/cloud key"
        );
    }
    // Combined policy only denies when a proxy/cloud key AND network evidence
    // are both present.
    for script in [
        "export HTTP_PROXY=http://proxy.example:3128; ls",
        "env HTTPS_PROXY=http://proxy.example:3128 ls",
        "export DOCKER_HOST=tcp://docker.example:2375; printf hi",
    ] {
        assert!(
            check(ENV_NETWORK_COMBINED_POLICY, script),
            "{script}: combined policy should allow non-network env case"
        );
    }
    for script in [
        "HTTP_PROXY=http://proxy.example:3128 curl https://example.com",
        "HTTPS_PROXY=http://proxy.example:3128 curl https://example.com",
        "env DOCKER_HOST=tcp://docker.example:2375 curl https://example.com",
        "env KUBECONFIG=/tmp/kubeconfig curl https://example.com",
        "AWS_PROFILE=prod curl https://example.com",
    ] {
        assert!(
            !check(ENV_NETWORK_COMBINED_POLICY, script),
            "{script}: combined policy must deny env + network case"
        );
    }
    assert!(check(
        ENV_NETWORK_COMBINED_POLICY,
        "curl https://example.com"
    ));
    assert!(check(ENV_NETWORK_COMBINED_POLICY, "ls -la"));
}
