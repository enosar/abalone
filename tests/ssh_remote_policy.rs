use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, ShellDialect, ValidationSpec,
};

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh).expect("script should parse");
    let lowered = lower_to_intent(&syntax, ShellDialect::Sh);
    assert_eq!(lowered.intents.len(), 1, "{script:?}: {lowered:?}");
    lowered.intents.into_iter().next().unwrap()
}

fn check(policy: &str, script: &str) -> bool {
    Abalone::from_cedar_policy(policy)
        .expect("policy should compile")
        .check(script, ShellDialect::Sh)
        .expect("check should run")
        .allowed
}

const HOST_PATH_POLICY: &str = r#"
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effective_program == "ssh" &&
    (
        context.remote_hosts.contains("prod") ||
        context.remote_hosts.contains("staging") ||
        context.remote_hosts.contains("prod_db")
    ) &&
    context.affected_paths.contains("/etc/passwd")
};
"#;

#[test]
fn lowers_inline_ssh_remote_command_effects_and_transport_hosts() {
    for script in [
        "ssh user@prod cat /etc/passwd",
        "ssh user@prod 'cat /etc/passwd'",
        "ssh user@prod \"cat /etc/passwd | grep root\"",
    ] {
        let command = lower(script);
        assert!(
            command.remote_hosts.contains(&"prod".to_string()),
            "{script:?}: {:?}",
            command.remote_hosts
        );
        assert!(
            command
                .affected_paths()
                .contains(&"/etc/passwd".to_string()),
            "{script:?}: {:?}",
            command.affected_paths()
        );
        assert!(
            command.intent_names().contains(&"read_files"),
            "{script:?}: {:?}",
            command.intent_names()
        );
        assert!(
            command.affected_ports().contains(&22),
            "{script:?}: {:?}",
            command.affected_ports()
        );
        assert!(command.network_targets().contains(&"user@prod".to_string()));
    }

    let quoted_write = lower("ssh user@prod 'echo root:x:0:0 > /etc/passwd'");
    assert!(quoted_write
        .affected_paths()
        .contains(&"/etc/passwd".to_string()));
    assert!(quoted_write.has_file_write());
    assert!(quoted_write.intent_names().contains(&"write_files"));

    let no_remote_command = lower("ssh user@prod");
    assert!(no_remote_command.remote_hosts.is_empty());
    assert!(no_remote_command.affected_paths().is_empty());
    let empty_remote_command = lower("ssh user@prod ''");
    assert!(empty_remote_command.remote_hosts.is_empty());
    assert!(empty_remote_command.affected_paths().is_empty());

    // Subsystem/config/no-command modes do not execute an inline shell command.
    for script in [
        "ssh -s user@prod sftp",
        "ssh -o SessionType=subsystem user@prod sftp",
        "ssh -o '\"SessionType\" subsystem' user@prod sftp",
        "ssh -G user@prod cat /etc/passwd",
        "ssh -N user@prod cat /etc/passwd",
        "ssh -o SessionType=none user@prod cat /etc/passwd",
        "ssh -o '\"SessionType\" none' user@prod cat /etc/passwd",
        "ssh -W internal.example:22 user@prod cat /etc/passwd",
        "ssh -O check user@prod cat /etc/passwd",
        "ssh -Q cipher user@prod cat /etc/passwd",
        "ssh -V user@prod cat /etc/passwd",
        "ssh -Z -S none user@prod cat /etc/passwd",
    ] {
        let command = lower(script);
        assert!(command.remote_hosts.is_empty(), "{script:?}: {command:?}");
        assert!(
            !command
                .affected_paths()
                .contains(&"/etc/passwd".to_string()),
            "{script:?}: {:?}",
            command.affected_paths()
        );
    }

    // Default SessionType executes remotely; OpenSSH uses the first SessionType value.
    for script in [
        "ssh -o SessionType=default user@prod cat /etc/passwd",
        "ssh -o SessionType=default -o SessionType=none user@prod cat /etc/passwd",
    ] {
        let command = lower(script);
        assert!(
            command.remote_hosts.contains(&"prod".to_string()),
            "{script:?}: {command:?}"
        );
        assert!(
            command
                .affected_paths()
                .contains(&"/etc/passwd".to_string()),
            "{script:?}: {:?}",
            command.affected_paths()
        );
    }
    let first_none =
        lower("ssh -o SessionType=none -o SessionType=default user@prod cat /etc/passwd");
    assert!(first_none.remote_hosts.is_empty(), "{first_none:?}");
    assert!(first_none.affected_paths().is_empty(), "{first_none:?}");

    let wrapped = lower("env ssh user@prod cat /etc/passwd");
    assert!(wrapped.remote_hosts.contains(&"prod".to_string()));
    assert!(wrapped
        .affected_paths()
        .contains(&"/etc/passwd".to_string()));
}

#[test]
fn ssh_dynamic_option_operands_do_not_erase_known_transport_evidence() {
    for (script, host, touches_passwd) in [
        (
            "ssh -i \"-${PROFILE}.pem\" prod 'cat /etc/passwd'",
            "prod",
            true,
        ),
        (
            "ssh -i \"-${PROFILE}.pem\" dev cat /etc/hosts",
            "dev",
            false,
        ),
    ] {
        let command = lower(script);
        assert!(
            command.has_unknown(),
            "{script:?}: dynamic option value should stay policy-visible as Unknown"
        );
        assert_eq!(command.remote_hosts, vec![host.to_string()], "{script:?}");
        assert_eq!(
            command
                .affected_paths()
                .contains(&"/etc/passwd".to_string()),
            touches_passwd,
            "{script:?}: {:?}",
            command.affected_paths()
        );
        if touches_passwd {
            assert!(
                !check(HOST_PATH_POLICY, script),
                "{script:?}: known host/path should still be blocked despite dynamic option value"
            );
        } else {
            assert!(
                check(HOST_PATH_POLICY, script),
                "{script:?}: unrelated host/path remains allowed under HOST_PATH_POLICY"
            );
        }
    }
}

#[test]
fn ssh_remote_host_policy_blocks_listed_host_and_protected_path() {
    // Unquoted and quoted forms produce the same policy-visible remote evidence.
    assert!(!check(HOST_PATH_POLICY, "ssh user@prod cat /etc/passwd"));
    assert!(!check(HOST_PATH_POLICY, "ssh user@prod 'cat /etc/passwd'"));
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh user@prod \"cat /etc/passwd | grep root\""
    ));
    assert!(!check(HOST_PATH_POLICY, "ssh user@staging cat /etc/passwd"));
    assert!(!check(
        HOST_PATH_POLICY,
        "env ssh user@prod cat /etc/passwd"
    ));
    assert!(!check(
        HOST_PATH_POLICY,
        "/usr/bin/ssh user@prod cat /etc/passwd"
    ));
    assert!(!check(
        HOST_PATH_POLICY,
        "env /usr/bin/ssh user@prod cat /etc/passwd"
    ));
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -o HostName=prod user@alias cat /etc/passwd"
    ));
    // SSH config aliases need not be DNS-valid names.
    assert!(!check(HOST_PATH_POLICY, "ssh user@prod_db cat /etc/passwd"));
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -o HostName=Prod_DB user@alias cat /etc/passwd"
    ));
    // OpenSSH takes the host after the last @, even with path-like userinfo.
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -l alice team/user@prod cat /etc/passwd"
    ));
    // Quoted OpenSSH configuration keywords still supply HostName.
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -o '\"HostName\" prod' dev cat /etc/passwd"
    ));
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -o=HostName=prod dev cat /etc/passwd"
    ));
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -o 'Host\"Name\" prod' dev cat /etc/passwd"
    ));
    // HostName %h/%% tokens expand from the destination host.
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -o HostName=pro%h d cat /etc/passwd"
    ));
    let templated = lower("ssh -o HostName=pro%h d cat /etc/passwd");
    assert!(templated.remote_hosts.contains(&"prod".to_string()));
    assert!(lower("ssh -o HostName=%x d cat /etc/passwd").has_unknown());
    // SSH URIs use last-@ userinfo even with path-like usernames.
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -l alice ssh://team/user@prod cat /etc/passwd"
    ));
    let uri_user = lower("ssh -l alice ssh://team/user@prod cat /etc/passwd");
    assert_eq!(uri_user.remote_hosts, vec!["prod".to_string()]);

    // Different host, unrelated path, local command, and no remote command stay allowed.
    assert!(check(HOST_PATH_POLICY, "ssh user@dev cat /etc/passwd"));
    assert!(check(HOST_PATH_POLICY, "ssh user@prod cat /etc/hosts"));
    assert!(check(HOST_PATH_POLICY, "cat /etc/passwd"));
    assert!(check(HOST_PATH_POLICY, "ssh user@prod ls -la"));
    assert!(check(HOST_PATH_POLICY, "ssh user@prod"));
    assert!(check(
        HOST_PATH_POLICY,
        "cat /etc/passwd | ssh user@prod cat /etc/hosts"
    ));

    // Userinfo expansions can contain delimiters without losing the SSH destination host.
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh \"${LOGIN#prefix}@prod\" cat /etc/passwd"
    ));
    let expanded_user = lower("ssh \"${LOGIN#prefix}@prod\" cat /etc/passwd");
    assert_eq!(expanded_user.remote_hosts, vec!["prod".to_string()]);
    assert!(expanded_user
        .affected_paths()
        .contains(&"/etc/passwd".to_string()));

    // Plain SSH destinations preserve their complete static alias; only ssh:// URIs are URL-normalized.
    let http_alias = lower("ssh http://prod cat /etc/passwd");
    assert_eq!(http_alias.remote_hosts, vec!["http://prod".to_string()]);
    assert!(check(HOST_PATH_POLICY, "ssh http://prod cat /etc/passwd"));
    let slash_alias = lower("ssh prod/host cat /etc/passwd");
    assert_eq!(slash_alias.remote_hosts, vec!["prod/host".to_string()]);
    assert!(check(HOST_PATH_POLICY, "ssh prod/host cat /etc/passwd"));
    let colon_alias = lower("ssh user@prod:2222 cat /etc/passwd");
    assert_eq!(colon_alias.remote_hosts, vec!["prod:2222".to_string()]);
    let rooted_alias = lower("ssh prod. cat /etc/passwd");
    assert_eq!(rooted_alias.remote_hosts, vec!["prod.".to_string()]);
    let rooted_template = lower("ssh -o HostName=pro%h prod. cat /etc/passwd");
    assert!(
        rooted_template
            .remote_hosts
            .contains(&"proprod.".to_string()),
        "{rooted_template:?}"
    );
    let bracketed_alias = lower("ssh '[::1]' cat /etc/passwd");
    assert_eq!(bracketed_alias.remote_hosts, vec!["[::1]".to_string()]);
    let bracketed_template = lower("ssh -o HostName=pro%h '[::1]' cat /etc/passwd");
    assert!(
        bracketed_template
            .remote_hosts
            .contains(&"pro[::1]".to_string()),
        "{bracketed_template:?}"
    );
    let ssh_uri = lower("ssh ssh://user@prod:2222 cat /etc/passwd");
    assert_eq!(ssh_uri.remote_hosts, vec!["prod".to_string()]);
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh ssh://user@prod:2222 cat /etc/passwd"
    ));
    let empty_port_uri = lower("ssh ssh://prod: cat /etc/passwd");
    assert_eq!(empty_port_uri.remote_hosts, vec!["prod".to_string()]);
    assert!(!check(HOST_PATH_POLICY, "ssh ssh://prod: cat /etc/passwd"));
    let service_port_uri = lower("ssh ssh://prod:ssh cat /etc/passwd");
    assert_eq!(service_port_uri.remote_hosts, vec!["prod".to_string()]);
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh ssh://prod:ssh cat /etc/passwd"
    ));
    let dotted_join = lower("ssh -o HostName=%hexample.com prod. cat /etc/passwd");
    assert!(
        dotted_join
            .remote_hosts
            .contains(&"prod.example.com".to_string()),
        "{dotted_join:?}"
    );

    // SSH forwarding destinations are network domains, not SSH transport hosts.
    let forwarded = lower("ssh -L 8080:internal.example:80 user@prod cat /etc/passwd");
    assert!(forwarded.remote_hosts.contains(&"prod".to_string()));
    assert!(!forwarded
        .remote_hosts
        .contains(&"internal.example".to_string()));
    assert!(forwarded
        .network_domains()
        .contains(&"internal.example".to_string()));
    assert!(forwarded
        .affected_paths()
        .contains(&"/etc/passwd".to_string()));

    // Jump hosts are not the SSH destination host; HostName overrides are.
    let jumped = lower("ssh -J bastion.example user@prod cat /etc/passwd");
    assert_eq!(jumped.remote_hosts, vec!["prod".to_string()]);
    let host_override = lower("ssh -o HostName=actual.example alias cat /etc/passwd");
    assert!(host_override.remote_hosts.contains(&"alias".to_string()));
    assert!(host_override
        .remote_hosts
        .contains(&"actual.example".to_string()));
}

#[test]
fn remote_network_domains_do_not_become_ssh_transport_hosts() {
    let command = lower("ssh user@dev \"curl https://prod.example/ && cat /etc/passwd\"");
    assert_eq!(command.remote_hosts, vec!["dev".to_string()]);
    assert!(command
        .network_domains()
        .contains(&"prod.example".to_string()));
    assert!(command
        .affected_paths()
        .contains(&"/etc/passwd".to_string()));

    let policy = r#"
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.program == "ssh" &&
    context.remote_hosts.contains("prod.example") &&
    context.affected_paths.contains("/etc/passwd")
};
"#;
    assert!(check(
        policy,
        "ssh user@dev \"curl https://prod.example/ && cat /etc/passwd\""
    ));
    assert!(!check(policy, "ssh user@prod.example \"cat /etc/passwd\""));
}

#[test]
fn remote_command_intents_tags_args_and_fail_closed_unknowns_are_policy_visible() {
    let remote_openssl = lower("ssh user@prod openssl version");
    assert!(remote_openssl.tag_names().contains(&"cryptography"));
    let tag_policy = r#"
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effective_program == "ssh" &&
    context.tags.contains("cryptography")
};
"#;
    assert!(!check(tag_policy, "ssh user@prod openssl version"));
    assert!(check(tag_policy, "ssh user@prod ls -la"));

    let quoted_args = lower("ssh user@prod 'cat /etc/passwd'");
    assert!(quoted_args
        .positional_args
        .contains(&"/etc/passwd".to_string()));
    assert!(quoted_args.flags.is_empty());

    // A malformed remote shell command must not silently look harmless.
    let malformed = lower("ssh user@prod 'echo \"unterminated'");
    assert!(malformed.has_unknown(), "{malformed:?}");
    assert!(malformed.remote_hosts.contains(&"prod".to_string()));
    let unknown_policy = r#"
permit(principal, action == Abalone::Action::"execute", resource);
forbid(principal, action == Abalone::Action::"execute", resource) when {
    context.effective_program == "ssh" && context.has_unknown
};
"#;
    assert!(!check(
        unknown_policy,
        "ssh user@prod 'echo \"unterminated'"
    ));

    // Dynamic remote program text is unresolved and fails closed through the SSH-specific branch.
    let dynamic = lower("ssh user@prod \"$CMD /etc/passwd\"");
    assert!(dynamic.has_unknown(), "{dynamic:?}");
    assert!(dynamic.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("SSH remote command program is dynamic")
    )));
    assert!(dynamic.remote_hosts.contains(&"prod".to_string()));

    // Dynamic or missing transport host attribution is unresolved and fails closed.
    let dynamic_host = lower("ssh \"$HOST\" cat /etc/passwd");
    assert!(dynamic_host.has_unknown(), "{dynamic_host:?}");
    assert!(dynamic_host.remote_hosts.is_empty());
    let dynamic_hostname = lower("ssh -o HostName=\"$HOST\" alias cat /etc/passwd");
    assert!(dynamic_hostname.has_unknown(), "{dynamic_hostname:?}");
    assert!(dynamic_hostname.remote_hosts.contains(&"alias".to_string()));
    for script in [
        "ssh -o \"$OPT\" dev cat /etc/passwd",
        "ssh -o\"$OPT\" dev cat /etc/passwd",
        "ssh -o HostName=\"$HOST\" dev cat /etc/passwd",
        "ssh -oSessionType=\"$MODE\" dev cat /etc/passwd",
        "ssh -o User=\"$USER\" dev cat /etc/passwd",
    ] {
        let command = lower(script);
        assert!(command.has_unknown(), "{script:?}: {command:?}");
    }
    for script in [
        "ssh -o \"$OPT\" -oSessionType=none prod cat /etc/passwd",
        "ssh -oUser=$USER -oSessionType=none prod cat /etc/passwd",
        "ssh -o User=$USER -o SessionType=none prod cat /etc/passwd",
    ] {
        let unresolved_suppression = lower(script);
        assert!(
            unresolved_suppression.has_unknown(),
            "{script:?}: {unresolved_suppression:?}"
        );
        assert!(
            unresolved_suppression
                .affected_paths()
                .contains(&"/etc/passwd".to_string()),
            "{script:?}: {:?}",
            unresolved_suppression.affected_paths()
        );
        assert!(!check(HOST_PATH_POLICY, script));
    }
    let quoted_boundary =
        lower("ssh -o '\"SessionType\"default' -o SessionType=none prod cat /etc/passwd");
    assert!(quoted_boundary
        .affected_paths()
        .contains(&"/etc/passwd".to_string()));
    assert!(!check(
        HOST_PATH_POLICY,
        "ssh -o '\"SessionType\"default' -o SessionType=none prod cat /etc/passwd"
    ));
    for script in [
        "ssh -o '==SessionType=none' prod cat /etc/passwd",
        "ssh -o 'SessionType=\"none' prod cat /etc/passwd",
        "ssh -o 'SessionType=none extra' prod cat /etc/passwd",
        "ssh -i\"$HOME/.ssh/id_ed25519\" prod 'cat /etc/passwd'",
        "ssh -vi\"$HOME/.ssh/id_ed25519\" prod 'cat /etc/passwd'",
    ] {
        let command = lower(script);
        assert!(command.has_unknown(), "{script:?}: {command:?}");
        assert_eq!(command.remote_hosts, vec!["prod".to_string()]);
        assert!(command
            .affected_paths()
            .contains(&"/etc/passwd".to_string()));
        assert!(!check(HOST_PATH_POLICY, script));
    }
    let ambiguous_option = lower("ssh -\"$V\" prod cat /etc/passwd");
    assert!(ambiguous_option.has_unknown(), "{ambiguous_option:?}");

    // Exactly 8 nested remote commands are analyzed; 9 fail closed at the depth limit.
    let eight_nested = nested_ssh(8);
    let eight = lower(&eight_nested);
    assert!(!eight.has_unknown(), "{eight:?}");
    assert!(eight.affected_paths().contains(&"/etc/passwd".to_string()));
    let nine = lower(&nested_ssh(9));
    assert!(nine.has_unknown(), "{nine:?}");
    assert!(nine.effects.iter().any(|effect| matches!(
        effect,
        Effect::Unknown { reason } if reason.contains("SSH remote command nesting limit exceeded")
    )));
}

fn nested_ssh(levels: usize) -> String {
    let mut script = "cat /etc/passwd".to_string();
    for index in 0..levels {
        script = format!("ssh user@host{index} {script}");
    }
    script
}

#[test]
fn merged_remote_deletion_flags_score_independently_of_order() {
    let engine = Abalone::from_cedar_policy(
        r#"permit(principal, action == Abalone::Action::"execute", resource);"#,
    )
    .expect("policy should compile");
    let forward = engine
        .score("ssh user@prod 'rm a; rm -r -f b'", ShellDialect::Sh)
        .unwrap()
        .score();
    let reverse = engine
        .score("ssh user@prod 'rm -r -f b; rm a'", ShellDialect::Sh)
        .unwrap()
        .score();
    assert_eq!(forward, reverse);

    let threshold = Abalone::new(
        ValidationSpec::from_policy(
            r#"permit(principal, action == Abalone::Action::"execute", resource);"#,
        )
        .with_max_risk_score(90),
    )
    .expect("threshold policy should compile");
    assert!(
        !threshold
            .check("ssh user@prod 'rm a; rm -r -f b'", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
    assert!(
        !threshold
            .check("ssh user@prod 'rm -r -f b; rm a'", ShellDialect::Sh)
            .unwrap()
            .allowed
    );
}
