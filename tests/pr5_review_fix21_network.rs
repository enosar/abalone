use abalone::catalog::{lookup_catalog_entry, CatalogIntent};
use abalone::{
    lower_to_intent, parse_script, Abalone, CommandIntent, Effect, IntentKind, NetworkOperation,
    ShellDialect,
};

const LISTENER_UNRESOLVED_MARKER: &str = "unknown.invalid/unresolved-listener-port";
const SSH_FORWARD_UNRESOLVED_MARKER: &str = "unknown.invalid/unresolved-ssh-forward";

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    lower_to_intent(&syntax, ShellDialect::Sh)
        .intents
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no command lowered for {script:?}"))
}

fn bind_ports(command: &CommandIntent) -> Vec<u16> {
    let mut ports = Vec::new();
    for effect in &command.effects {
        if let Effect::PortBind { ports: bound } = effect {
            for &port in bound {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

fn network_ports(command: &CommandIntent) -> Vec<u16> {
    let mut ports = Vec::new();
    for effect in &command.effects {
        if let Effect::Network { ports: remote, .. } = effect {
            for &port in remote {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

fn assert_ports_present(
    command: &CommandIntent,
    script: &str,
    expected: &[u16],
    forbidden: &[u16],
) {
    let ports = command.affected_ports();
    for port in expected {
        assert!(
            ports.contains(port),
            "{script}: missing port {port}: {ports:?}"
        );
    }
    for port in forbidden {
        assert!(
            !ports.contains(port),
            "{script}: unexpected port {port}: {ports:?}"
        );
    }
}

fn assert_has_process_exec(command: &CommandIntent, script: &str) {
    assert!(
        command
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
        "{script}: missing arbitrary_exec intent: {:?}",
        command.intents
    );
    assert!(
        command
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
        "{script}: missing process_exec effect: {:?}",
        command.effects
    );
}

fn assert_no_process_exec(command: &CommandIntent, script: &str) {
    assert!(
        !command
            .intents
            .iter()
            .any(|intent| matches!(intent, IntentKind::ArbitraryExec { .. })),
        "{script}: unexpected arbitrary_exec intent: {:?}",
        command.intents
    );
    assert!(
        !command
            .effects
            .iter()
            .any(|effect| matches!(effect, Effect::ProcessExec { .. })),
        "{script}: unexpected process_exec effect: {:?}",
        command.effects
    );
}

fn assert_unresolved_listener(command: &CommandIntent, script: &str) {
    assert!(
        command.has_network_listen(),
        "{script}: missing listener evidence: {:?}",
        command.effects
    );
    assert!(
        command.has_unknown(),
        "{script}: expected unresolved network evidence in {:?}",
        command.effects
    );
    assert!(
        command.effects.iter().any(|effect| matches!(
            effect,
            Effect::Unknown { reason } if reason.contains("unresolved network")
        )),
        "{script}: {:?}",
        command.effects
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target == LISTENER_UNRESOLVED_MARKER),
        "{script}: unresolved listener marker missing: {:?}",
        command.network_targets()
    );
    assert_ports_present(command, script, &[], &[0, 8000]);
}

fn assert_no_listener_unknown(command: &CommandIntent, script: &str) {
    assert!(
        !command.has_unknown(),
        "{script}: unexpected unknown effects: {:?}",
        command.effects
    );
    assert!(
        command
            .network_targets()
            .iter()
            .all(|target| target != LISTENER_UNRESOLVED_MARKER
                && !target.contains("unknown.invalid")),
        "{script}: unexpected unresolved marker: {:?}",
        command.network_targets()
    );
}

#[test]
fn supervisor_program_operands_emit_execution_while_preserving_network_evidence() {
    for name in ["tcpsvd", "udpsvd"] {
        let entry = lookup_catalog_entry(name).unwrap_or_else(|| panic!("missing {name} catalog"));
        assert!(
            entry.intents.contains(&CatalogIntent::ArbitraryExec),
            "{name}: catalog entry should declare execution capability"
        );
        assert!(
            entry
                .network_operations()
                .contains(&NetworkOperation::Listen),
            "{name}: catalog entry lost listener capability"
        );
    }

    let scripts = [
        "tcpsvd 0.0.0.0 8080 /bin/prog",
        "udpsvd 0.0.0.0 8080 /bin/prog",
        "tcpsvd -vE 0.0.0.0 8080 ./prog",
        "tcpsvd -h -vE 0.0.0.0 8080 /bin/prog",
        "tcpsvd -c 5 -C 10:busy -b 10 -u nobody -l host -i /srv -t 5 -T 10 0.0.0.0 8080 /bin/prog --flag",
        "tcpsvd -vEu nobody 0.0.0.0 8080 /bin/prog",
        "tcpsvd -- 0.0.0.0 8080 /bin/prog",
        "busybox tcpsvd 0.0.0.0 8080 /bin/prog",
        "busybox udpsvd -vE 0.0.0.0 8080 /bin/prog",
        "env tcpsvd -vE 0.0.0.0 8080 /bin/prog",
        "env busybox udpsvd -vE 0.0.0.0 8080 /bin/prog",
        "/usr/bin/tcpsvd 0.0.0.0 8080 /bin/prog",
        "tcpsvd 0.0.0.0 8080 $PROG",
    ];
    for script in scripts {
        let command = lower(script);
        assert_has_process_exec(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: execution classification dropped listener evidence: {:?}",
            command.effects
        );
        assert!(
            command
                .intents
                .iter()
                .any(|intent| matches!(intent, IntentKind::NetworkListen { .. })),
            "{script}: missing network_listen intent: {:?}",
            command.intents
        );
        assert_eq!(
            command.primary_intent_name(),
            "arbitrary_exec",
            "{script}: {:?}",
            command.intents
        );
        assert_ports_present(&command, script, &[8080], &[0]);
    }
}

#[test]
fn supervisor_no_program_and_help_forms_do_not_report_execution() {
    for script in [
        "tcpsvd",
        "udpsvd",
        "tcpsvd 0.0.0.0 8080",
        "udpsvd -vE 0.0.0.0 8080",
        "tcpsvd -h",
        "tcpsvd -c 5 0.0.0.0 8080",
        "busybox tcpsvd 0.0.0.0 8080",
        "env tcpsvd 0.0.0.0 8080",
        "tcpsvd --help",
        "udpsvd --help",
        "tcpsvd --help 0.0.0.0 8080 /bin/prog",
        "udpsvd -vE --help 0.0.0.0 8080 /bin/prog",
        "busybox tcpsvd --help",
        "env busybox udpsvd --help",
    ] {
        let command = lower(script);
        assert_no_process_exec(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: listener evidence must survive non-execution forms: {:?}",
            command.effects
        );
        if script.contains("8080") && !script.contains("--help") {
            assert_ports_present(&command, script, &[8080], &[0]);
        }
    }
}

#[test]
fn supervisor_execution_is_denied_by_arbitrary_exec_policy() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"execute", resource) when {
            !context.intents.contains("arbitrary_exec")
        };
    "#;
    let engine = Abalone::from_cedar_policy(policy).unwrap();
    let execution_scripts = [
        "tcpsvd 0.0.0.0 8080 /bin/prog",
        "udpsvd 0.0.0.0 8080 /bin/prog",
        "busybox tcpsvd 0.0.0.0 8080 /bin/prog",
        "env tcpsvd -vE 0.0.0.0 8080 /bin/prog",
        "env busybox udpsvd 0.0.0.0 8080 /bin/prog",
    ];
    for script in execution_scripts {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            !result.allowed,
            "{script}: arbitrary_exec policy must deny supervisor program execution"
        );
        let command = &result.intent_ir.intents[0];
        assert_has_process_exec(command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
    }

    for script in [
        "tcpsvd 0.0.0.0 8080",
        "udpsvd --help",
        "busybox tcpsvd 0.0.0.0 8080",
        "env tcpsvd --help",
    ] {
        let result = engine.check(script, ShellDialect::Sh).unwrap();
        assert!(
            result.allowed,
            "{script}: non-execution supervisor form should satisfy execution policy"
        );
    }
}

fn assert_unresolved_ssh_forward(command: &CommandIntent, script: &str, expected_bind: &[u16]) {
    assert!(
        command.has_network_listen(),
        "{script}: missing listener evidence: {:?}",
        command.effects
    );
    assert!(
        command.has_unknown(),
        "{script}: expected unresolved forwarding evidence: {:?}",
        command.effects
    );
    assert!(
        command
            .network_targets()
            .iter()
            .any(|target| target == SSH_FORWARD_UNRESOLVED_MARKER),
        "{script}: unresolved SSH forward marker missing: {:?}",
        command.network_targets()
    );
    let bound = bind_ports(command);
    assert!(
        !bound.contains(&0),
        "{script}: ephemeral port 0 must not be recorded as a definite bind: {bound:?}"
    );
    assert_eq!(bound, expected_bind, "{script}: static bind ports changed");
    assert_ports_present(command, script, &[], &[0]);
    assert!(
        command
            .network_domains()
            .iter()
            .any(|domain| domain == "gateway.example"),
        "{script}: forwarding destination host lost: {:?}",
        command.network_domains()
    );
}

#[test]
fn ssh_ephemeral_forward_ports_are_unresolved_and_preserve_evidence() {
    for (script, remote_port, expected_bind) in [
        (
            "ssh -R 0:localhost:8080 gateway.example",
            Some(8080),
            vec![],
        ),
        ("ssh -R0:localhost:8080 gateway.example", Some(8080), vec![]),
        (
            "ssh -R 0:db.example:5432 gateway.example",
            Some(5432),
            vec![],
        ),
        (
            "ssh -o 'RemoteForward 0 db.example:5432' gateway.example",
            Some(5432),
            vec![],
        ),
        (
            "ssh -L 0:localhost:8080 gateway.example",
            Some(8080),
            vec![],
        ),
        ("ssh -L0:localhost:8080 gateway.example", Some(8080), vec![]),
        (
            "ssh -o 'LocalForward 0 db.example:5432' gateway.example",
            Some(5432),
            vec![],
        ),
        ("ssh -D 0 gateway.example", None, vec![]),
        ("ssh -D0 gateway.example", None, vec![]),
        ("ssh -o 'DynamicForward 0' gateway.example", None, vec![]),
        (
            "env ssh -R 0:localhost:8080 gateway.example",
            Some(8080),
            vec![],
        ),
        (
            "ssh -R 0:localhost:8080 -R 9000:db.example:5432 gateway.example",
            Some(8080),
            vec![9000],
        ),
        (
            "ssh -L 0:localhost:8080 -L 8443:db.example:443 gateway.example",
            Some(8080),
            vec![8443],
        ),
        (
            "ssh -R 0:localhost:8080 -L 8443:db.example:443 -D 1080 gateway.example",
            Some(8080),
            vec![8443, 1080],
        ),
    ] {
        let command = lower(script);
        assert_unresolved_ssh_forward(&command, script, &expected_bind);
        let ports = network_ports(&command);
        if let Some(port) = remote_port {
            assert!(
                ports.contains(&port) || command.affected_ports().contains(&port),
                "{script}: remote/destination port {port} lost: {ports:?}"
            );
        }
        assert!(
            command.affected_ports().contains(&22),
            "{script}: default SSH transport port lost: {:?}",
            command.affected_ports()
        );
    }
}

#[test]
fn ssh_static_nonzero_forward_ports_remain_definite() {
    for (script, expected_bind) in [
        ("ssh -R 9000:db.example:5432 gateway.example", 9000),
        ("ssh -R9000:db.example:5432 gateway.example", 9000),
        ("ssh -L 8080:db.example:80 gateway.example", 8080),
        ("ssh -L8080:db.example:80 gateway.example", 8080),
        ("ssh -D 1080 gateway.example", 1080),
        ("ssh -D1080 gateway.example", 1080),
        (
            "ssh -o 'RemoteForward 9000 db.example:5432' gateway.example",
            9000,
        ),
        (
            "ssh -o 'LocalForward 8080 db.example:80' gateway.example",
            8080,
        ),
        ("ssh -o 'DynamicForward 1080' gateway.example", 1080),
        ("env ssh -R 9000:db.example:5432 gateway.example", 9000),
    ] {
        let command = lower(script);
        assert!(
            !command.has_unknown(),
            "{script}: unexpected unknown effects: {:?}",
            command.effects
        );
        assert!(
            command
                .network_targets()
                .iter()
                .all(|target| target != SSH_FORWARD_UNRESOLVED_MARKER),
            "{script}: unexpected unresolved forward marker: {:?}",
            command.network_targets()
        );
        assert!(
            command.has_network_listen(),
            "{script}: missing listener evidence: {:?}",
            command.effects
        );
        assert_eq!(
            bind_ports(&command),
            vec![expected_bind],
            "{script}: static bind port changed"
        );
        assert_ports_present(&command, script, &[expected_bind, 22], &[0]);
        assert!(
            command
                .network_domains()
                .iter()
                .any(|domain| domain == "gateway.example"),
            "{script}: destination host lost: {:?}",
            command.network_domains()
        );
    }
}

#[test]
fn python_http_server_parses_python_integer_port_syntax() {
    for (script, expected) in [
        ("python -m http.server 8_080", 8080),
        ("python3 -m http.server ' 8_080 '", 8080),
        ("python -m http.server ' 8080 '", 8080),
        ("python -m http.server +8080", 8080),
        ("python -m http.server 08080", 8080),
        ("python -m http.server 0_8_0_8_0", 8080),
        ("python -m http.server --bind 127.0.0.1 8_080", 8080),
        ("env python3 -m http.server ' 8_080 '", 8080),
        ("env python -m http.server 8_080", 8080),
    ] {
        let command = lower(script);
        assert_no_listener_unknown(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: missing listener evidence: {:?}",
            command.effects
        );
        assert_ports_present(&command, script, &[expected], &[0, 8000]);
    }
}

#[test]
fn python_http_server_explicit_zero_and_invalid_operands_are_unresolved() {
    for script in [
        "python -m http.server ' 0 '",
        "python3 -m http.server ' 0 '",
        "python -m http.server 0_0",
        "python -m http.server 00_0",
        "python -m http.server +0",
        "python -m http.server --bind 127.0.0.1 ' 0 '",
        "env python3 -m http.server ' 0 '",
        "python -m http.server 0x1f90",
        "python -m http.server abc",
        "python -m http.server 65536",
        "python -m http.server -1",
        "python -m http.server 8__080",
        "python -m http.server 8080_",
        "python -m http.server _8080",
        "python -m http.server ' '",
        "python -m http.server ''",
        "python -m http.server -- -1",
        "python -m http.server -- 0",
        "env python -m http.server 0x1f90",
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
    }

    for script in [
        "python -m http.server",
        "python3 -m http.server",
        "python -m http.server --bind 127.0.0.1",
        "python -m http.server -d /srv",
        "env python3 -m http.server",
        "env python -m http.server --bind 127.0.0.1",
    ] {
        let command = lower(script);
        assert_no_listener_unknown(&command, script);
        assert_ports_present(&command, script, &[8000], &[0]);
    }
}
