use std::collections::HashSet;
use std::error::Error;
use std::str::FromStr;

use abalone::catalog::{
    available_flavors, lookup_catalog_entry, lookup_catalog_entry_with_flavor,
    lookup_non_coreutil_risk, CatalogIntent,
};
use abalone::error::{AbaloneError, ParseError, PermissionParseError};
use abalone::{
    classify_network_target, lower_to_intent, parse_script, Abalone, CommandIntent, CoreutilFamily,
    DynamicKind, Effect, EnvironmentFlavor, IntentHints, IntentKind, IntentVerb, IrProgram, IrWord,
    IrWordPart, NetworkOperation, NetworkTargetKind, ShellDialect, SourceSpan, ValidationSpec,
    VarExpansion,
};

#[test]
fn complexity_scoring_visits_nested_word_scopes_without_inherited_redirect_duplication() {
    for script in [
        "A=$B printf x",
        "printf \"${A:-$B}\"",
        "printf x > \"$OUTPUT\"",
        "for item in \"$ITEMS\"; do printf x; done",
        "case \"$VALUE\" in x) printf x;; esac",
        "trap 'printf \"$VALUE\"' EXIT",
        "trap \"$HANDLER\" EXIT",
    ] {
        let syntax = parse_script(script, ShellDialect::Bash).unwrap();
        let program = lower_to_intent(&syntax, ShellDialect::Bash);
        let risk = abalone::score_intent_program(&program);
        assert!(
            risk.factors
                .iter()
                .any(|factor| factor.category == "complexity_expansion" && factor.points >= 2),
            "{script}: {risk:?}"
        );
    }
    for script in [
        "{ printf x; printf x; } < input",
        "(printf x; printf x) < input",
    ] {
        let syntax = parse_script(script, ShellDialect::Bash).unwrap();
        let program = lower_to_intent(&syntax, ShellDialect::Bash);
        let risk = abalone::score_intent_program(&program);
        let redirect_points: u8 = risk
            .factors
            .iter()
            .filter(|factor| factor.category == "complexity_redirect")
            .map(|factor| factor.points)
            .sum();
        assert_eq!(redirect_points, 3, "{script}: {risk:?}");
    }
}

#[test]
fn shell_dialect_and_ir_dynamic_analysis_cover_all_constructs() {
    for (text, dialect) in [
        ("sh", ShellDialect::Sh),
        ("bash", ShellDialect::Bash),
        ("zsh", ShellDialect::Zsh),
        ("dash", ShellDialect::Dash),
        ("ash", ShellDialect::Ash),
        ("ksh", ShellDialect::Ksh),
        ("mksh", ShellDialect::Mksh),
        ("fish", ShellDialect::Fish),
    ] {
        assert_eq!(dialect.as_str(), text);
        assert_eq!(dialect.to_string(), text);
        assert_eq!(
            ShellDialect::from_str(&text.to_uppercase()).unwrap(),
            dialect
        );
    }
    assert_eq!("ksh93".parse::<ShellDialect>().unwrap(), ShellDialect::Ksh);

    let invalid = IrProgram::from_canonical_json("{not json").unwrap_err();
    assert!(invalid.to_string().contains("invalid canonical IR JSON"));

    let rich = r#"
        # comment
        X=$Y
        A=${B:-fallback}
        export D=$E
        $CMD arg
        echo 'single' $'ansi\n' "dq $DQ" $((ARITH)) $(echo CMD) `echo BT` > $OUT
        cat <(echo PSIN) >(cat PSOUT)
        function f() { if [[ -n $K ]]; then (( M += $L )); else echo no; fi; }
        for item in $FOR1 $FOR2; do echo $item; done
        select pick in a b; do echo $PICK; done
        while [ -n $W ]; do echo $W; done
        until false; do echo $U; done
        repeat $COUNT do echo $R; done
        case $WORD in $PAT) echo hi;; esac
        ( echo $SUB )
        { echo $BRACE; }
    "#;
    let program = parse_script(rich, ShellDialect::Zsh).unwrap();
    let dynamic = program.collect_dynamic_expressions();
    let roles: HashSet<&str> = dynamic.iter().map(|d| d.role.as_str()).collect();
    for role in [
        "env_assignment",
        "program",
        "arg",
        "redirect_target",
        "extended_test",
        "arithmetic_cmd",
        "for_item",
        "case_word",
        "case_pattern",
        "repeat_count",
    ] {
        assert!(roles.contains(role), "missing dynamic role `{role}`");
    }
    assert!(dynamic.iter().any(|d| {
        matches!(
            &d.kind,
            DynamicKind::VariableExpansion {
                name,
                has_modifier
            } if name == "B" && *has_modifier
        )
    }));
    assert!(dynamic
        .iter()
        .any(|d| matches!(d.kind, DynamicKind::ArithmeticExpansion { .. })));
    assert!(dynamic
        .iter()
        .any(|d| matches!(d.kind, DynamicKind::CommandSubstitution)));
    assert!(dynamic.iter().any(|d| {
        matches!(
            d.kind,
            DynamicKind::ProcessSubstitution { is_output: false }
        )
    }));
    assert!(dynamic
        .iter()
        .any(|d| { matches!(d.kind, DynamicKind::ProcessSubstitution { is_output: true }) }));
    assert!(dynamic.iter().any(
        |d| matches!(&d.kind, DynamicKind::VariableExpansion { name, .. } if name == "DQ")
            && d.quoted
    ));
    let canonical = program.canonical_serialize();
    assert_eq!(IrProgram::from_canonical_json(&canonical).unwrap(), program);

    let static_word = IrWord::literal("plain");
    assert!(static_word.is_fully_static());
    assert!(!static_word.has_variable());
    assert!(!static_word.has_command_sub());
    let variable_word = IrWord {
        parts: vec![IrWordPart::DoubleQuoted(vec![IrWordPart::Variable(
            VarExpansion {
                name: "X".to_string(),
                braced: false,
                modifier: None,
                suffix: None,
            },
        )])],
    };
    assert!(!variable_word.is_fully_static());
    assert!(variable_word.has_variable());
    assert!(!variable_word.has_command_sub());
    let sub_word = IrWord {
        parts: vec![IrWordPart::CommandSub(Box::new(program.clone()))],
    };
    assert!(!sub_word.is_fully_static());
    assert!(sub_word.has_command_sub());
    let filled = IrWord {
        parts: vec![IrWordPart::ProcessSub {
            is_output: false,
            program: Box::new(program.clone()),
        }],
    };
    assert!(!filled.is_fully_static());
    assert!(filled.has_command_sub());
    assert!(IrWordPart::Literal("x".to_string()).is_static());
    assert!(IrWordPart::SingleQuoted("x".to_string()).is_static());
    assert!(IrWordPart::AnsiCQuoted("x".to_string()).is_static());
    assert!(!IrWordPart::Arithmetic("1+1".to_string()).is_static());
    assert!(IrWordPart::Variable(VarExpansion {
        name: "X".to_string(),
        braced: false,
        modifier: None,
        suffix: None,
    })
    .has_variable());
    assert!(!IrWordPart::Literal("x".to_string()).has_command_sub());

    let flags_script = parse_script("ls -- -x", ShellDialect::Sh).unwrap();
    let lowered = lower_to_intent(&flags_script, ShellDialect::Sh);
    assert!(lowered.intents[0].flags.is_empty());
    assert!(lowered.intents[0]
        .positional_args
        .contains(&"-x".to_string()));
}

#[test]
fn parser_handles_edge_syntax_and_reports_errors() {
    for valid in [
        "echo hi &",
        "! echo no",
        "echo a |& cat",
        "echo a >&2",
        "cat <&0",
        "echo hi 2>&1",
        "cmd 2>/dev/null",
        "cmd &> out",
        "cmd &>> out",
        "cat <<< hi",
        "cat <(echo hi)",
        "cat >(cat)",
        "echo x<(echo hi)",
        "echo ${VAR:-def} ${VAR:=set} ${VAR:?err} ${VAR:+alt}",
        "f() ( echo hi )",
        "function f if true; then echo hi; fi",
        "function f() ( echo hi )",
        "for x; do echo $x; done",
        "select x; do echo $x; done",
        "case x in (a) echo;; b|c) echo;;& d) echo;& esac",
        "cat <<EOF\nhi\nEOF\n",
        "cat <<EOF\nhi\nEOF",
        "cat <<-EOF\n\thi\n\tEOF\n",
        "cat <<-EOF\nhi\n\tEOF\n",
    ] {
        assert!(
            parse_script(valid, ShellDialect::Bash).is_ok(),
            "expected valid Bash syntax: {valid:?}"
        );
    }
    let select_do = parse_script("select x in do; do rm \"$x\"; done", ShellDialect::Bash).unwrap();
    let lowered = lower_to_intent(&select_do, ShellDialect::Bash);
    assert!(lowered.intents.iter().any(|intent| {
        intent.program == "rm"
            && intent
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::DeleteFiles { .. }))
    }));
    for dialect in [ShellDialect::Sh, ShellDialect::Ash, ShellDialect::Bash] {
        let ir = parse_script("repeat() { echo ok; }; repeat", dialect).unwrap();
        assert!(!ir.statements.is_empty());
    }
    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        for script in [
            "[[ -e <(touch marker) ]]",
            "[[ -e <\\\n(touch marker) ]]",
            "[[ -e <(true; # )\ntouch marker\n) ]]",
        ] {
            let ir = parse_script(script, dialect)
                .unwrap_or_else(|err| panic!("{dialect} should parse {script:?}: {err}"));
            let lowered = lower_to_intent(&ir, dialect);
            let touch = lowered
                .intents
                .iter()
                .find(|intent| intent.program == "touch")
                .unwrap_or_else(|| panic!("nested touch intent missing for {script:?}"));
            assert!(
                touch.intents.iter().any(|kind| matches!(
                    kind,
                    IntentKind::WriteFiles { targets, .. }
                        if targets.iter().any(|target| target == "marker")
                )),
                "nested write intent missing for {script:?}: {:?}",
                touch.intents
            );
            assert!(
                touch.effects.iter().any(|effect| matches!(
                    effect,
                    Effect::FileWrite { paths, .. }
                        if paths.iter().any(|path| path == "marker")
                )),
                "nested write effect missing for {script:?}: {:?}",
                touch.effects
            );
        }
    }
    for dialect in [ShellDialect::Sh, ShellDialect::Ash] {
        let ir = parse_script("select() { echo ok; }; select", dialect).unwrap();
        assert!(!ir.statements.is_empty());
    }
    for script in ["repeat 3 { echo hi; }", "repeat 3 echo hi"] {
        let ir = parse_script(script, ShellDialect::Zsh).unwrap();
        let lowered = lower_to_intent(&ir, ShellDialect::Zsh);
        assert_eq!(lowered.intents[0].program, "echo");
    }

    for bad in [
        "",
        "\0",
        "echo hi\\",
        "echo 'unterminated",
        "cat <<EOF\nno delimiter",
        "cat <<EOF\n",
        "if echo hi; fi",
        "if true; then echo; else echo",
        "if true; then echo",
        "for 1 in a; do echo; done",
        "for x in a | b; do echo; done",
        "for x; echo hi",
        "for x in a; do echo",
        "select 1 in a; do echo; done",
        "select x in a | b; do echo; done",
        "select x; echo hi",
        "select x in a; do echo",
        "while echo; echo; done",
        "while echo; do echo",
        "until echo; do echo",
        "case; in",
        "case x y",
        "case x in | echo;; esac",
        "case x in a echo esac",
        "function () { echo; }",
        "function f( { echo; }",
        "function f echo",
        "f() echo",
        "{ echo;",
        "( echo;",
        "echo >",
        "&& echo",
        "echo |",
        "[[ unclosed",
    ] {
        assert!(
            parse_script(bad, ShellDialect::Bash).is_err(),
            "expected Bash parse error: {bad:?}"
        );
    }
    for bad in ["cat <<< hi\n", "case x in a) echo;;& b) echo;; esac"] {
        assert!(
            parse_script(bad, ShellDialect::Sh).is_err(),
            "expected POSIX parse error: {bad:?}"
        );
    }
    assert!(parse_script("repeat ; do echo; done", ShellDialect::Zsh).is_err());
    assert!(parse_script("repeat 3 do echo", ShellDialect::Zsh).is_err());
    assert!(parse_script("repeat 3 { echo hi; }", ShellDialect::Bash).is_err());
}

#[test]
fn network_classification_and_analysis_cover_edge_targets() {
    assert_eq!(
        classify_network_target("user@host"),
        NetworkTargetKind::Host
    );
    assert_eq!(
        classify_network_target("example.com:443"),
        NetworkTargetKind::Domain
    );
    assert_eq!(
        classify_network_target("192.0.2.1:443"),
        NetworkTargetKind::IpAddress
    );
    assert_eq!(
        classify_network_target("[2001:db8::1]"),
        NetworkTargetKind::IpAddress
    );
    assert_eq!(
        classify_network_target("example.com."),
        NetworkTargetKind::Domain
    );
    assert_eq!(
        classify_network_target("bad_host!"),
        NetworkTargetKind::Host
    );
    assert_eq!(classify_network_target("-"), NetworkTargetKind::Host);
    assert_eq!(
        classify_network_target("example.com"),
        NetworkTargetKind::Domain
    );
    assert_eq!(
        classify_network_target("http://example.com"),
        NetworkTargetKind::Url
    );
    assert_eq!(
        classify_network_target("192.0.2.1"),
        NetworkTargetKind::IpAddress
    );
    assert_eq!(classify_network_target(""), NetworkTargetKind::Host);
    assert_eq!(NetworkTargetKind::Domain.as_str(), "domain");
    assert_eq!(NetworkTargetKind::IpAddress.as_str(), "ip_address");
    assert_eq!(NetworkTargetKind::Url.as_str(), "url");
    assert_eq!(NetworkTargetKind::Host.as_str(), "host");

    let lower = |script: &str| {
        let syntax = parse_script(script, ShellDialect::Bash).unwrap();
        lower_to_intent(&syntax, ShellDialect::Bash)
    };

    let ipv6_url = lower(r#"curl "http://[2001:db8::1]:8443/x""#);
    let cmd = &ipv6_url.intents[0];
    assert!(cmd
        .network_ip_addresses()
        .contains(&"2001:db8::1".to_string()));
    assert!(cmd.affected_ports().contains(&8443));
    assert!(cmd.has_network_send());
    assert!(cmd.has_network_receive());

    let implicit_url = lower("curl -s .hidden example.com:8080/path");
    let cmd = &implicit_url.intents[0];
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(cmd.affected_ports().contains(&8080));

    let auth_url = lower("wget https://user:pass@example.net/x?token=secret");
    let cmd = &auth_url.intents[0];
    assert!(cmd.network_domains().contains(&"example.net".to_string()));
    assert!(cmd.has_file_write());
    assert!(cmd.effect_categories().contains(&"file_write"));
    let actions = cmd.describe_actions().join(" ");
    assert!(!actions.contains("user:pass"));
    assert!(!actions.contains("token=secret"));
    assert!(cmd
        .network_targets()
        .iter()
        .any(|t| t.contains("user:pass")));

    let multiple = lower("curl https://allowed.example blocked.example/path");
    let cmd = &multiple.intents[0];
    assert!(cmd
        .network_domains()
        .contains(&"allowed.example".to_string()));
    assert!(cmd
        .network_domains()
        .contains(&"blocked.example".to_string()));

    let mixed_schemes = lower("curl https://example.com http://example.org");
    let cmd = &mixed_schemes.intents[0];
    assert!(cmd.affected_ports().contains(&443));
    assert!(cmd.affected_ports().contains(&80));

    let canonical = lower("dig ExAmPlE.COM @2001:0db8::0001");
    let cmd = &canonical.intents[0];
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(cmd
        .network_ip_addresses()
        .contains(&"2001:db8::1".to_string()));

    let ipv6_user = lower("scp file user@[2001:db8::1]:/tmp/file");
    let cmd = &ipv6_user.intents[0];
    assert!(cmd
        .network_ip_addresses()
        .contains(&"2001:db8::1".to_string()));

    let dig = lower("dig +short -p 5353 @1.1.1.1 example.org AAAA");
    let cmd = &dig.intents[0];
    assert!(cmd.network_domains().contains(&"example.org".to_string()));
    assert!(!cmd.network_domains().contains(&"AAAA".to_string()));
    assert!(cmd.network_ip_addresses().contains(&"1.1.1.1".to_string()));
    assert!(cmd.affected_ports().contains(&5353));
    assert!(cmd.has_dns_resolve());
    assert!(cmd.intents.iter().any(|kind| matches!(
        kind,
        IntentKind::DnsResolve { ports, .. } if ports.contains(&5353)
    )));

    let whois = lower("whois example.com");
    assert!(whois.intents[0].has_dns_resolve());
    assert!(whois.intents[0].affected_ports().contains(&43));

    let getent = lower("getent hosts example.com");
    let cmd = &getent.intents[0];
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(!cmd.network_domains().contains(&"hosts".to_string()));
    assert!(cmd.affected_ports().contains(&53));

    let ssh_direct = lower("ssh user@example.com:2222");
    let cmd = &ssh_direct.intents[0];
    assert!(cmd
        .network_targets()
        .contains(&"user@example.com:2222".to_string()));
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(cmd.affected_ports().contains(&2222));

    let ssh_flags = lower("ssh -p2222 -L 8080:internal.example:80 bastion.example");
    let cmd = &ssh_flags.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.has_port_bind());
    assert!(cmd.affected_ports().contains(&2222));
    assert!(cmd.affected_ports().contains(&8080));
    assert!(cmd.affected_ports().contains(&80));
    assert!(cmd
        .network_domains()
        .contains(&"internal.example".to_string()));
    assert!(cmd
        .network_domains()
        .contains(&"bastion.example".to_string()));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports.contains(&8080) && !ports.contains(&80)
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, .. } if ports.contains(&80) && !ports.contains(&8080)
    )));

    let socat = lower("socat TCP-LISTEN:8080,reuseaddr,fork TCP:example.com:80");
    let cmd = &socat.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.affected_ports().contains(&8080));
    assert!(cmd.affected_ports().contains(&80));
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::PortBind { ports } if ports == &vec![8080]
    )));
    assert!(cmd.effects.iter().any(|effect| matches!(
        effect,
        Effect::Network { ports, outbound, listen, .. } if ports == &vec![80] && *outbound && *listen
    )));

    let listener = lower("nc -l 8080");
    assert!(listener.intents[0].has_network_listen());
    assert!(listener.intents[0].has_port_bind());
    assert!(listener.intents[0].affected_ports().contains(&8080));

    let option_port = lower("nc --port=9000 example.com");
    assert!(option_port.intents[0].affected_ports().contains(&9000));

    let python = lower("python3 -m http.server 8000");
    assert!(python.intents[0].has_network_listen());
    assert!(python.intents[0].has_port_bind());
    assert!(python.intents[0].affected_ports().contains(&8000));

    let docker = lower("docker run -p 8080:80 nginx");
    let cmd = &docker.intents[0];
    assert!(cmd.has_network_listen());
    assert!(cmd.has_port_bind());
    assert!(cmd.has_network_effect());
    assert!(cmd.affected_ports().contains(&8080));

    let ping = lower("ping -c 1 - 8080 example.com");
    assert!(ping.intents[0]
        .network_domains()
        .contains(&"example.com".to_string()));

    let rsync = lower("rsync example.com::module");
    assert!(rsync.intents[0]
        .network_domains()
        .contains(&"example.com".to_string()));

    let nc = lower("nc host 9000");
    assert!(nc.intents[0].affected_ports().contains(&9000));
}

#[test]
fn intent_vocabulary_and_effect_descriptions_cover_all_variants() {
    let cases: Vec<(IntentKind, &str, IntentVerb, Option<NetworkOperation>)> = vec![
        (
            IntentKind::ReadFiles {
                targets: Vec::new(),
            },
            "read_files",
            IntentVerb::Read,
            None,
        ),
        (
            IntentKind::WriteFiles {
                targets: Vec::new(),
                append: false,
            },
            "write_files",
            IntentVerb::Write,
            None,
        ),
        (
            IntentKind::ModifyFiles {
                targets: Vec::new(),
                recursive: false,
            },
            "modify_files",
            IntentVerb::Modify,
            None,
        ),
        (
            IntentKind::DeleteFiles {
                targets: Vec::new(),
                recursive: false,
                force: false,
            },
            "delete_files",
            IntentVerb::Delete,
            None,
        ),
        (
            IntentKind::NetworkSend {
                targets: Vec::new(),
                domains: Vec::new(),
                ip_addresses: Vec::new(),
                ports: Vec::new(),
            },
            "network_send",
            IntentVerb::Send,
            Some(NetworkOperation::Send),
        ),
        (
            IntentKind::NetworkReceive {
                targets: Vec::new(),
                domains: Vec::new(),
                ip_addresses: Vec::new(),
                ports: Vec::new(),
            },
            "network_receive",
            IntentVerb::Receive,
            Some(NetworkOperation::Receive),
        ),
        (
            IntentKind::DnsResolve {
                domains: Vec::new(),
                ip_addresses: Vec::new(),
                ports: Vec::new(),
                raw_operands: Vec::new(),
            },
            "dns_resolve",
            IntentVerb::Resolve,
            Some(NetworkOperation::Resolve),
        ),
        (
            IntentKind::NetworkListen { ports: Vec::new() },
            "network_listen",
            IntentVerb::Listen,
            Some(NetworkOperation::Listen),
        ),
        (
            IntentKind::ProcessControl {
                targets: Vec::new(),
                signal: None,
            },
            "process_control",
            IntentVerb::Signal,
            None,
        ),
        (
            IntentKind::PrivilegeEscalation,
            "privilege_escalation",
            IntentVerb::Elevate,
            None,
        ),
        (
            IntentKind::ArbitraryExec {
                runner: "sh".to_string(),
            },
            "arbitrary_exec",
            IntentVerb::Execute,
            None,
        ),
        (
            IntentKind::SystemInspect,
            "system_inspect",
            IntentVerb::Inspect,
            None,
        ),
        (
            IntentKind::TextOutput,
            "text_output",
            IntentVerb::Output,
            None,
        ),
        (
            IntentKind::ControlFlowCheck,
            "control_flow_check",
            IntentVerb::Check,
            None,
        ),
        (
            IntentKind::VariableAssignment,
            "variable_assignment",
            IntentVerb::Assign,
            None,
        ),
        (
            IntentKind::ExternalCommand,
            "external_command",
            IntentVerb::Execute,
            None,
        ),
    ];
    for (kind, name, verb, op) in cases {
        assert_eq!(kind.as_str(), name);
        assert_eq!(kind.verb(), verb);
        assert_eq!(kind.network_operation(), op);
    }

    let effects = vec![
        (Effect::FileRead { paths: vec![] }, "file_read", "stdin"),
        (
            Effect::FileRead {
                paths: vec!["a".to_string()],
            },
            "file_read",
            "a",
        ),
        (
            Effect::FileWrite {
                paths: vec![],
                append: false,
            },
            "file_write",
            "write file(s)",
        ),
        (
            Effect::FileWrite {
                paths: vec![],
                append: true,
            },
            "file_write",
            "append file(s)",
        ),
        (
            Effect::FileDelete {
                paths: vec![],
                recursive: false,
            },
            "file_delete",
            "delete file(s)",
        ),
        (
            Effect::FileDelete {
                paths: vec!["x".to_string()],
                recursive: true,
            },
            "file_delete",
            "(recursive)",
        ),
        (
            Effect::FileMetadata { paths: vec![] },
            "file_metadata",
            "modify file permissions/metadata",
        ),
        (
            Effect::FileMetadata {
                paths: vec!["m".to_string()],
            },
            "file_metadata",
            "m",
        ),
        (
            Effect::Network {
                targets: vec![],
                domains: vec![],
                ip_addresses: vec![],
                raw_operands: vec![],
                ports: vec![],
                operations: vec![],
                outbound: false,
                listen: false,
            },
            "network",
            "unspecified target",
        ),
        (
            Effect::Network {
                targets: vec!["t".to_string()],
                domains: vec!["d.example".to_string()],
                ip_addresses: vec!["192.0.2.1".to_string()],
                raw_operands: vec![],
                ports: vec![443],
                operations: vec![NetworkOperation::Send, NetworkOperation::Receive],
                outbound: true,
                listen: false,
            },
            "network",
            "port(s) 443",
        ),
        (
            Effect::Network {
                targets: vec![],
                domains: vec![],
                ip_addresses: vec![],
                raw_operands: vec![],
                ports: vec![],
                operations: vec![],
                outbound: true,
                listen: true,
            },
            "network",
            "outbound+listen",
        ),
        (
            Effect::Network {
                targets: vec![],
                domains: vec![],
                ip_addresses: vec![],
                raw_operands: vec![],
                ports: vec![],
                operations: vec![],
                outbound: false,
                listen: true,
            },
            "network",
            "listen",
        ),
        (
            Effect::PortBind {
                ports: vec![80, 443],
            },
            "port_bind",
            "80, 443",
        ),
        (
            Effect::ProcessSignal {
                targets: vec![],
                signal: None,
            },
            "process_signal",
            "SIGTERM",
        ),
        (
            Effect::ProcessSignal {
                targets: vec!["1".to_string()],
                signal: Some("SIGKILL".to_string()),
            },
            "process_signal",
            "SIGKILL",
        ),
        (
            Effect::ProcessExec {
                runner: "sh".to_string(),
            },
            "process_exec",
            "sh",
        ),
        (Effect::PrivilegeChange, "privilege_change", "elevate"),
        (
            Effect::EnvMutation {
                keys: vec!["PATH".to_string()],
            },
            "env_mutation",
            "PATH",
        ),
        (Effect::SystemRead, "system_read", "inspect"),
    ];
    for (effect, category, expected) in effects {
        assert_eq!(effect.category(), category);
        assert!(
            effect.describe().contains(expected),
            "effect description for {category} missing `{expected}`: {}",
            effect.describe()
        );
    }

    let command = CommandIntent {
        program: "demo".to_string(),
        family: CoreutilFamily::External,
        intents: vec![
            IntentKind::ReadFiles {
                targets: vec!["in".to_string()],
            },
            IntentKind::ReadFiles {
                targets: vec!["dup".to_string()],
            },
            IntentKind::WriteFiles {
                targets: vec!["out".to_string()],
                append: false,
            },
            IntentKind::NetworkSend {
                targets: vec!["t".to_string()],
                domains: vec!["d.example".to_string()],
                ip_addresses: vec!["192.0.2.1".to_string()],
                ports: vec![443],
            },
            IntentKind::DnsResolve {
                domains: vec!["d.example".to_string()],
                ip_addresses: Vec::new(),
                ports: vec![53],
                raw_operands: Vec::new(),
            },
            IntentKind::NetworkReceive {
                targets: vec!["t".to_string()],
                domains: Vec::new(),
                ip_addresses: Vec::new(),
                ports: vec![443],
            },
            IntentKind::NetworkListen { ports: vec![8080] },
        ],
        flavor: EnvironmentFlavor::Gnu,
        delegated_program: None,
        remote_hosts: Vec::new(),
        tags: Default::default(),
        effects: vec![
            Effect::FileRead {
                paths: vec!["in".to_string()],
            },
            Effect::FileWrite {
                paths: vec!["out".to_string()],
                append: false,
            },
            Effect::FileMetadata {
                paths: vec!["meta".to_string()],
            },
            Effect::FileDelete {
                paths: vec!["gone".to_string()],
                recursive: false,
            },
            Effect::Network {
                targets: vec!["t".to_string()],
                domains: vec!["d.example".to_string()],
                ip_addresses: vec!["192.0.2.1".to_string()],
                raw_operands: vec![],
                ports: vec![443],
                operations: vec![
                    NetworkOperation::Send,
                    NetworkOperation::Resolve,
                    NetworkOperation::Receive,
                    NetworkOperation::Listen,
                ],
                outbound: true,
                listen: true,
            },
            Effect::PortBind { ports: vec![8080] },
            Effect::ProcessSignal {
                targets: vec!["1".to_string()],
                signal: None,
            },
            Effect::ProcessExec {
                runner: "sh".to_string(),
            },
        ],
        flags: vec!["-x".to_string()],
        positional_args: vec!["arg".to_string()],
        env_keys: vec!["K".to_string()],
        redirects: Vec::new(),
        variables_used: vec!["V".to_string()],
        has_variable: true,
        has_command_sub: false,
        in_pipeline: false,
        in_conditional: false,
        in_subshell: false,
        in_background: false,
    };
    assert_eq!(command.primary_intent_name(), "read_files");
    assert!(command.primary_intent().is_some());
    assert_eq!(
        command.intent_names(),
        vec![
            "read_files",
            "write_files",
            "network_send",
            "dns_resolve",
            "network_receive",
            "network_listen"
        ]
    );
    assert_eq!(
        command.verbs(),
        vec![
            IntentVerb::Read,
            IntentVerb::Write,
            IntentVerb::Send,
            IntentVerb::Resolve,
            IntentVerb::Receive,
            IntentVerb::Listen
        ]
    );
    assert_eq!(command.affected_paths(), vec!["in", "out", "meta", "gone"]);
    assert_eq!(command.affected_ports(), vec![443, 8080]);
    assert_eq!(command.network_targets(), vec!["t"]);
    assert_eq!(command.network_domains(), vec!["d.example"]);
    assert_eq!(command.network_ip_addresses(), vec!["192.0.2.1"]);
    assert_eq!(
        command.network_operations(),
        vec![
            NetworkOperation::Send,
            NetworkOperation::Resolve,
            NetworkOperation::Receive,
            NetworkOperation::Listen
        ]
    );
    assert!(command.has_network_effect());
    assert!(command.has_port_bind());
    assert!(command.has_dns_resolve());
    assert!(command.has_network_send());
    assert!(command.has_network_receive());
    assert!(command.has_network_listen());
    assert!(!command.describe_actions().is_empty());
    assert_eq!(
        command.effect_categories(),
        vec![
            "file_read",
            "file_write",
            "file_metadata",
            "file_delete",
            "network",
            "port_bind",
            "process_signal",
            "process_exec"
        ]
    );

    let empty = CommandIntent {
        intents: Vec::new(),
        effects: Vec::new(),
        ..command
    };
    assert!(empty.primary_intent().is_none());
    assert_eq!(empty.primary_intent_name(), "external_command");
    assert_eq!(
        empty.describe_actions(),
        vec!["run `demo` (external_command)".to_string()]
    );

    let syntax = parse_script("tee -a out.txt", ShellDialect::Sh).unwrap();
    let tee = lower_to_intent(&syntax, ShellDialect::Sh);
    assert!(tee.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::WriteFiles { append: true, .. })));

    for script in [
        "touch a > out",
        "touch a >> out",
        "touch a < in",
        "touch a 2>&1",
    ] {
        let syntax = parse_script(script, ShellDialect::Sh).unwrap();
        let lowered = lower_to_intent(&syntax, ShellDialect::Sh);
        assert!(!lowered.intents[0].intents.is_empty());
    }
}

#[test]
fn catalog_metadata_and_vocabulary_strings_are_complete() {
    let expected_flavors = [
        (EnvironmentFlavor::Auto, "auto"),
        (EnvironmentFlavor::Gnu, "gnu"),
        (EnvironmentFlavor::Bsd, "bsd"),
        (EnvironmentFlavor::BusyBox, "busybox"),
    ];
    for (flavor, text) in expected_flavors {
        assert_eq!(flavor.as_str(), text);
        assert_eq!(flavor.to_string(), text);
        assert_eq!(EnvironmentFlavor::from_str(text).unwrap(), flavor);
    }
    assert!(EnvironmentFlavor::Auto.is_auto());
    assert!(!EnvironmentFlavor::Gnu.is_auto());
    assert!("plan9".parse::<EnvironmentFlavor>().is_err());
    let hints = IntentHints::new().with_flavor(EnvironmentFlavor::Bsd);
    assert_eq!(hints.flavor, EnvironmentFlavor::Bsd);

    let catalog_intents = [
        (CatalogIntent::ReadFiles, "read_files", None),
        (CatalogIntent::WriteFiles, "write_files", None),
        (CatalogIntent::ModifyFiles, "modify_files", None),
        (CatalogIntent::DeleteFiles, "delete_files", None),
        (
            CatalogIntent::NetworkSend,
            "network_send",
            Some(NetworkOperation::Send),
        ),
        (
            CatalogIntent::NetworkReceive,
            "network_receive",
            Some(NetworkOperation::Receive),
        ),
        (
            CatalogIntent::DnsResolve,
            "dns_resolve",
            Some(NetworkOperation::Resolve),
        ),
        (
            CatalogIntent::NetworkListen,
            "network_listen",
            Some(NetworkOperation::Listen),
        ),
        (CatalogIntent::ProcessControl, "process_control", None),
        (
            CatalogIntent::PrivilegeEscalation,
            "privilege_escalation",
            None,
        ),
        (CatalogIntent::ArbitraryExec, "arbitrary_exec", None),
        (CatalogIntent::SystemInspect, "system_inspect", None),
        (CatalogIntent::TextOutput, "text_output", None),
        (CatalogIntent::ControlFlowCheck, "control_flow_check", None),
        (
            CatalogIntent::VariableAssignment,
            "variable_assignment",
            None,
        ),
        (CatalogIntent::ExternalCommand, "external_command", None),
    ];
    for (intent, name, op) in catalog_intents {
        assert_eq!(intent.as_str(), name);
        assert_eq!(intent.network_operation(), op);
    }

    let curl = lookup_catalog_entry("curl").unwrap();
    assert_eq!(
        curl.network_operations(),
        vec![NetworkOperation::Send, NetworkOperation::Receive]
    );
    assert!(curl.network_capable());
    let ls = lookup_catalog_entry("ls").unwrap();
    assert!(ls.network_operations().is_empty());
    assert!(!ls.network_capable());

    assert_eq!(
        available_flavors("ls"),
        vec![
            EnvironmentFlavor::Gnu,
            EnvironmentFlavor::Bsd,
            EnvironmentFlavor::BusyBox
        ]
    );
    assert!(available_flavors("git").is_empty());
    assert!(available_flavors("/bin/ls").contains(&EnvironmentFlavor::Gnu));
    assert_eq!(lookup_catalog_entry("/bin/ls").unwrap().name, "ls");
    assert!(lookup_catalog_entry("definitely-not-a-real-command").is_none());
    assert_eq!(
        lookup_catalog_entry_with_flavor("ls", EnvironmentFlavor::Auto)
            .unwrap()
            .flavor,
        EnvironmentFlavor::Gnu
    );
    let echo_auto = lookup_catalog_entry_with_flavor("echo", EnvironmentFlavor::Auto).unwrap();
    assert_eq!(echo_auto.flavor, EnvironmentFlavor::Auto);
    assert_eq!(echo_auto.family, CoreutilFamily::ShellBuiltin);
    let echo_gnu = lookup_catalog_entry_with_flavor("echo", EnvironmentFlavor::Gnu).unwrap();
    assert_eq!(echo_gnu.flavor, EnvironmentFlavor::Gnu);
    assert_eq!(echo_gnu.family, CoreutilFamily::ShellBuiltin);
    assert_eq!(
        lookup_catalog_entry_with_flavor("git", EnvironmentFlavor::BusyBox)
            .unwrap()
            .flavor,
        EnvironmentFlavor::Auto
    );
    assert_eq!(lookup_non_coreutil_risk("curl"), Some(30));
    assert!(lookup_non_coreutil_risk("definitely-not-a-real-command").is_none());
}

#[test]
fn error_formatting_and_validation_spec_edges_are_reported() {
    let plain = ParseError::new("plain problem", None);
    assert_eq!(plain.to_string(), "plain problem");
    let positioned = ParseError::new("positioned problem", Some(4));
    assert_eq!(positioned.to_string(), "positioned problem (at byte 4)");
    let spanned = ParseError::with_span(
        "spanned problem",
        SourceSpan {
            start: 2,
            end: 5,
            line: 3,
            column: 4,
        },
    );
    assert!(spanned.to_string().contains("at line 3, col 4"));
    let blank_err = parse_script("", ShellDialect::Sh).unwrap_err();
    assert!(blank_err.to_string().contains("empty shell script"));
    assert!(blank_err.span.is_some());
    let empty_err = parse_script(";", ShellDialect::Sh).unwrap_err();
    assert!(empty_err.span.is_some());
    assert!(empty_err.to_string().contains("no executable statements"));

    let parse_error: AbaloneError = empty_err.into();
    assert!(parse_error.to_string().contains("shell parse error"));
    assert!(parse_error.source().is_some());
    let policy_error = Abalone::from_cedar_policy("not a cedar policy").unwrap_err();
    assert!(policy_error
        .to_string()
        .contains("cedar specification error"));
    assert!(policy_error.source().is_none());
    let permission_error = PermissionParseError::new(3, "bad permission");
    assert_eq!(permission_error.to_string(), "line 3: bad permission");
    let violation = abalone::ValidationViolation::new("rule", "detail");
    assert_eq!(violation.to_string(), "rule: detail");

    let spec = ValidationSpec::from_policy("permit(principal, action, resource);")
        .with_max_risk_score(255)
        .with_require_syntax_permit(true)
        .with_principal(r#"Abalone::Principal::"agent""#);
    assert_eq!(spec.max_risk_score, Some(99));
    assert!(spec.require_syntax_permit);
    assert_eq!(spec.principal, r#"Abalone::Principal::"agent""#);
    let engine = Abalone::new(spec).unwrap();
    assert!(format!("{engine:?}").contains("max_risk_score"));

    let schema_error = Abalone::new(
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_schema("not a schema"),
    )
    .unwrap_err();
    assert!(schema_error.to_string().contains("invalid Cedar schema"));
    let entities_error = Abalone::new(
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_entities_json("{not json}"),
    )
    .unwrap_err();
    assert!(entities_error
        .to_string()
        .contains("invalid Cedar entities JSON"));
    let principal_error = Abalone::new(
        ValidationSpec::from_policy("permit(principal, action, resource);")
            .with_principal("not a uid"),
    )
    .unwrap_err();
    assert!(principal_error.to_string().contains("invalid principal"));

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.intent == "read_files"
        };
    "#;
    let engine =
        Abalone::new(ValidationSpec::from_policy(policy).with_require_syntax_permit(true)).unwrap();
    let denied = engine.check("ls", ShellDialect::Sh).unwrap();
    assert!(!denied.allowed);
    assert!(denied.violations.iter().any(|violation| {
        violation.rule == "cedar_syntax_deny" && violation.detail.contains("no matching permit")
    }));

    let syntax_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource) when {
            context.dialect == "bash" &&
            context.has_pipe &&
            context.has_and_or &&
            context.has_if &&
            context.has_loop &&
            context.has_case &&
            context.has_function &&
            context.has_arithmetic &&
            context.has_extended_test &&
            context.has_process_sub &&
            context.has_heredoc &&
            context.has_subshell &&
            context.has_brace_group &&
            context.has_background &&
            context.has_negation &&
            context.has_variable &&
            context.has_command_sub &&
            context.has_redirect
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine =
        Abalone::new(ValidationSpec::from_policy(syntax_policy).with_require_syntax_permit(true))
            .unwrap();
    let script = r#"
        echo $V | cat
        true && false
        if true; then echo hi; fi
        for x in $ITEMS; do echo $x; done
        case $V in *) echo hi;; esac
        f() { echo hi; }
        (( x += 1 ))
        [[ -f x ]]
        cat <(echo ps)
        cat <<EOF
hi
EOF
        ( echo sub )
        { echo brace; }
        echo bg &
        ! echo neg
        echo $(echo sub)
        echo hi > out
    "#;
    let result = engine.check(script, ShellDialect::Bash).unwrap();
    assert!(result.violations.is_empty(), "{:?}", result.violations);
    assert!(result.allowed);
    assert!(result.intent_ir.intents.len() > 5);

    // Nested loops inside command substitutions are syntax-visible.
    let nested_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        forbid(principal, action == Abalone::Action::"syntax", resource) when {
            context.has_loop
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(nested_policy)).unwrap();
    assert!(engine.check("echo hi", ShellDialect::Bash).unwrap().allowed);
    let nested = engine
        .check("echo $(for x in a; do echo $x; done)", ShellDialect::Bash)
        .unwrap();
    assert!(!nested.allowed);
    assert!(nested
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_syntax_deny"));

    // Cedar evaluation errors are fail-closed even alongside matching permits.
    let execute_error_policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource);
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.does_not_exist == "x"
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(execute_error_policy)).unwrap();
    let result = engine.check("ls", ShellDialect::Sh).unwrap();
    assert!(!result.allowed);
    assert!(result
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_evaluation"));
    let syntax_error_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"syntax", resource) when {
            context.missing_field == 1
        };
        permit(principal, action == Abalone::Action::"execute", resource);
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(syntax_error_policy)).unwrap();
    let result = engine.check("ls", ShellDialect::Sh).unwrap();
    assert!(!result.allowed);
    assert!(result
        .violations
        .iter()
        .any(|violation| violation.rule == "cedar_syntax_evaluation"));
}

#[test]
fn redirects_wrappers_git_and_multi_actions_survive_lowering() {
    let lower = |script: &str, dialect: ShellDialect| {
        let syntax = parse_script(script, dialect).unwrap();
        lower_to_intent(&syntax, dialect)
    };
    let no_external = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("external_command")
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_external)).unwrap();
    for script in [
        "mystery-tool > out",
        "mystery-tool < in",
        "mystery-tool >> out",
    ] {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(!result.allowed, "unexpected allow for {script}");
        let lowered = lower(script, ShellDialect::Sh);
        assert_eq!(lowered.intents[0].primary_intent_name(), "external_command");
    }
    let redirected_unknown = lower("mystery-tool < in", ShellDialect::Sh);
    assert!(redirected_unknown.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ReadFiles { .. })));

    let no_write = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.has_file_write
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(no_write)).unwrap();
    for script in [
        "X=1 > out",
        "X=1 >> out",
        "if true; then echo hi; fi > out",
        "{ echo hi; } > out",
        "for x in a; do echo $x; done > out",
    ] {
        let result = engine.check(script, ShellDialect::Bash).unwrap();
        assert!(!result.allowed, "write redirect allowed for {script}");
        let lowered = lower(script, ShellDialect::Bash);
        assert!(lowered
            .intents
            .iter()
            .any(|intent| intent.effect_categories().contains(&"file_write")));
    }
    let compound = lower("{ echo hi; } > out", ShellDialect::Bash);
    assert!(compound
        .intents
        .iter()
        .any(|intent| intent.program == ":redirect"
            && intent
                .intents
                .iter()
                .any(|kind| matches!(kind, IntentKind::WriteFiles { .. }))));
    let assignment = lower("X=1 > out", ShellDialect::Sh);
    assert_eq!(
        assignment.intents[0].primary_intent_name(),
        "variable_assignment"
    );
    assert!(assignment.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::WriteFiles { .. })));

    let find_both = lower("find . -delete -exec rm {} \\;", ShellDialect::Sh);
    let intents = &find_both.intents[0].intents;
    assert!(intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ArbitraryExec { .. })));
    assert!(intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::DeleteFiles { .. })));
    assert!(intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ReadFiles { .. })));

    let sed = lower("sed -i 's/a/b/' file.txt", ShellDialect::Sh);
    assert!(sed.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::WriteFiles { .. })));
    assert!(sed.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ReadFiles { .. })));

    let git_clone = lower("git clone https://example.com/repo.git", ShellDialect::Sh);
    let cmd = &git_clone.intents[0];
    assert!(cmd.has_network_send());
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(cmd.has_file_write());
    assert!(cmd
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::WriteFiles { .. })));

    let git_fetch = lower(
        "git -C repo fetch https://example.com/repo.git",
        ShellDialect::Sh,
    );
    let cmd = &git_fetch.intents[0];
    assert!(cmd.has_network_send());
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(cmd.has_file_write());

    let git_remote_add = lower(
        "git remote add origin https://example.com/repo.git",
        ShellDialect::Sh,
    );
    assert!(git_remote_add.intents[0].has_file_write());
    let git_remote_list = lower("git remote -v", ShellDialect::Sh);
    assert!(git_remote_list.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ReadFiles { .. })));
    let git_remote_update = lower("git remote update", ShellDialect::Sh);
    assert!(git_remote_update.intents[0].has_network_effect());
    assert!(git_remote_update.intents[0].has_file_write());

    let busybox_rm = lower("busybox rm -f /tmp/x", ShellDialect::Sh);
    assert_eq!(busybox_rm.intents[0].primary_intent_name(), "delete_files");
    assert!(busybox_rm.intents[0].has_file_delete());
    let busybox_wget = lower("busybox wget http://example.com/file.txt", ShellDialect::Sh);
    assert!(busybox_wget.intents[0].has_network_receive());
    assert!(busybox_wget.intents[0]
        .network_domains()
        .contains(&"example.com".to_string()));

    let env_rm = lower("env FOO=1 rm /tmp/x", ShellDialect::Sh);
    assert!(env_rm.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::DeleteFiles { .. })));
    assert!(env_rm.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::VariableAssignment)));
    let env_plain = lower("env FOO=1", ShellDialect::Sh);
    assert!(env_plain.intents[0]
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::VariableAssignment)));

    let curl_out = lower("curl -o out.txt https://example.com/file", ShellDialect::Sh);
    let cmd = &curl_out.intents[0];
    assert!(cmd.has_file_write());
    assert!(cmd.affected_paths().contains(&"out.txt".to_string()));
    assert!(cmd.network_domains().contains(&"example.com".to_string()));
    assert!(!cmd.network_domains().contains(&"out.txt".to_string()));
    let curl_upper = lower("curl -O https://example.com/file.txt", ShellDialect::Sh);
    assert!(curl_upper.intents[0].has_file_write());
    assert!(curl_upper.intents[0]
        .affected_paths()
        .contains(&"file.txt".to_string()));
    let wget_out = lower("wget -O out.bin https://example.com/file", ShellDialect::Sh);
    assert!(wget_out.intents[0].has_file_write());
    assert!(wget_out.intents[0]
        .affected_paths()
        .contains(&"out.bin".to_string()));
}

#[test]
fn dialect_builtin_fallback_prevents_builtin_intent_bypass() {
    let lower = |script: &str, dialect: ShellDialect| {
        let syntax = parse_script(script, dialect).unwrap();
        lower_to_intent(&syntax, dialect)
    };

    let bash_print = lower("print hi", ShellDialect::Bash);
    let command = &bash_print.intents[0];
    assert_eq!(command.family, CoreutilFamily::External);
    assert_eq!(command.primary_intent_name(), "external_command");
    assert!(command
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ExternalCommand)));
    assert!(!command
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::TextOutput)));
    assert!(command.has_unknown());
    assert!(command
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::Unknown { reason } if reason.contains("print"))));
    assert!(abalone::score_intent_program(&bash_print).score() >= 40);

    let zsh_print = lower("print hi", ShellDialect::Zsh);
    let command = &zsh_print.intents[0];
    assert_eq!(command.family, CoreutilFamily::ShellBuiltin);
    assert_eq!(command.primary_intent_name(), "text_output");
    assert!(command
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::TextOutput)));
    assert!(!command.has_unknown());

    let bash_printf = lower("printf hi", ShellDialect::Bash);
    assert_eq!(bash_printf.intents[0].family, CoreutilFamily::ShellBuiltin);
    assert_eq!(bash_printf.intents[0].primary_intent_name(), "text_output");
    assert!(!bash_printf.intents[0].has_unknown());

    let external_echo = lower("/bin/echo hi", ShellDialect::Sh);
    let command = &external_echo.intents[0];
    assert_eq!(command.family, CoreutilFamily::External);
    assert!(command
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::TextOutput)));
    assert!(!command
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::ExternalCommand)));
    assert!(!command.has_unknown());

    for dialect in [ShellDialect::Bash, ShellDialect::Zsh] {
        let env_print = lower("env print hi", dialect);
        let command = &env_print.intents[0];
        assert_eq!(command.delegated_program.as_deref(), Some("print"));
        assert!(command
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::ExternalCommand)));
        assert!(!command
            .intents
            .iter()
            .any(|kind| matches!(kind, IntentKind::TextOutput)));
        assert!(command.has_unknown());
        assert!(abalone::score_intent_program(&env_print).score() >= 40);
    }
    let env_echo = lower("env echo hi", ShellDialect::Sh);
    let command = &env_echo.intents[0];
    assert_eq!(command.delegated_program.as_deref(), Some("echo"));
    assert!(command
        .intents
        .iter()
        .any(|kind| matches!(kind, IntentKind::TextOutput)));
    assert!(!command.has_unknown());

    let text_only = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            ["text_output"].containsAll(context.intents)
        };
    "#;
    let engine = Abalone::from_cedar_policy(text_only).unwrap();
    assert!(
        !engine
            .check("print hi", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
    assert!(engine.check("print hi", ShellDialect::Zsh).unwrap().allowed);
    assert!(
        engine
            .check("printf hi", ShellDialect::Bash)
            .unwrap()
            .allowed
    );
}

#[test]
fn dialect_builtin_resolution_and_catalog_metadata_are_precise() {
    let lower = |script: &str, dialect: ShellDialect| {
        let syntax = parse_script(script, dialect).unwrap();
        lower_to_intent(&syntax, dialect)
    };
    assert_eq!(
        lower("echo hi", ShellDialect::Sh).intents[0].family,
        CoreutilFamily::ShellBuiltin
    );
    assert_eq!(
        lower("/bin/echo hi", ShellDialect::Sh).intents[0].family,
        CoreutilFamily::External
    );
    assert_eq!(
        lower("print hi", ShellDialect::Bash).intents[0].family,
        CoreutilFamily::External
    );
    assert_eq!(
        lower("print hi", ShellDialect::Zsh).intents[0].family,
        CoreutilFamily::ShellBuiltin
    );
    assert_eq!(
        lower("local x", ShellDialect::Sh).intents[0].family,
        CoreutilFamily::External
    );
    assert_eq!(
        lower("local x", ShellDialect::Ash).intents[0].family,
        CoreutilFamily::ShellBuiltin
    );

    for name in [
        "run-parts",
        "start-stop-daemon",
        "mkfs.minix",
        "mkfs.vfat",
        "fsck.minix",
        "add-shell",
        "remove-shell",
    ] {
        assert!(
            lookup_catalog_entry(name).is_some(),
            "missing canonical BusyBox applet `{name}`"
        );
    }
    for stale in [
        "run_parts",
        "start_stop_daemon",
        "mkfs_minix",
        "mkfs_vfat",
        "fsck_minix",
        "authors",
        "maintainer",
    ] {
        assert!(
            lookup_catalog_entry(stale).is_none(),
            "stale BusyBox entry `{stale}` still cataloged"
        );
    }
    assert!(available_flavors("run-parts").contains(&EnvironmentFlavor::BusyBox));
    let iptables = lookup_catalog_entry("iptables").unwrap();
    assert!(iptables.network_capable());
    let uvicorn = lower("uvicorn app:app", ShellDialect::Sh);
    assert!(uvicorn.intents[0].has_network_listen());
    assert!(uvicorn.intents[0].has_port_bind());
    assert!(uvicorn.intents[0].affected_ports().contains(&8000));

    let kill = lower("kill -9 123", ShellDialect::Sh);
    assert!(
        abalone::score_intent_program(&kill).score() >= 53,
        "kill -9 risk: {:?}",
        abalone::score_intent_program(&kill)
    );
    let curl_k = lower("curl -k https://example.com", ShellDialect::Sh);
    assert!(abalone::score_intent_program(&curl_k)
        .factors
        .iter()
        .any(|factor| factor.category == "dangerous_flag" && factor.reason.contains("-k")));

    let repeated = format!("curl {}https://example.com", "-k ".repeat(9000));
    let repeated_ir = lower(&repeated, ShellDialect::Sh);
    let score = abalone::score_intent_program(&repeated_ir);
    assert_eq!(score.score(), 99);

    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            context.intents.containsAll(["network_send", "network_receive"]) &&
            context.verbs.containsAll(["send", "receive"]) &&
            context.network_operations.containsAll(["send", "receive"]) &&
            context.domains.contains("example.com") &&
            context.ip_addresses.contains("192.0.2.1") &&
            context.flavor == "bsd" &&
            context.environment_flavor == "bsd"
        };
    "#;
    let engine = Abalone::new(ValidationSpec::from_policy(policy)).unwrap();
    let hints = IntentHints::new().with_flavor(EnvironmentFlavor::Bsd);
    let script = "nc example.com 192.0.2.1";
    let checked = engine
        .check_with_hints(script, ShellDialect::Sh, hints)
        .unwrap();
    assert!(checked.allowed, "{:?}", checked.violations);
    let evaluated = engine
        .evaluate_with_hints(script, ShellDialect::Sh, hints)
        .unwrap();
    assert!(evaluated.allowed);
    assert_eq!(evaluated.commands[0].flavor, EnvironmentFlavor::Bsd);
}
