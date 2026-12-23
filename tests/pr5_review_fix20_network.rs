use abalone::{lower_to_intent, parse_script, CommandIntent, Effect, ShellDialect};

const LISTENER_UNRESOLVED_MARKER: &str = "unknown.invalid/unresolved-listener-port";

fn lower(script: &str) -> CommandIntent {
    let syntax = parse_script(script, ShellDialect::Sh)
        .unwrap_or_else(|error| panic!("parse failed for {script:?}: {error}"));
    lower_to_intent(&syntax, ShellDialect::Sh)
        .intents
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no command lowered for {script:?}"))
}

fn assert_no_unknown(command: &CommandIntent, script: &str) {
    assert!(!command.has_unknown(), "{script}: {:?}", command.effects);
    assert!(
        command.network_targets().iter().all(|target| {
            !target.contains("unknown.invalid")
                && !target.contains("unresolved")
                && !target.contains('$')
        }),
        "{script}: {:?}",
        command.network_targets()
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
}

fn assert_no_listener_marker(command: &CommandIntent, script: &str) {
    assert!(
        command
            .network_targets()
            .iter()
            .all(|target| target != LISTENER_UNRESOLVED_MARKER),
        "{script}: unexpected unresolved listener marker: {:?}",
        command.network_targets()
    );
}

fn assert_listen_without_unknown(command: &CommandIntent, script: &str) {
    assert_no_unknown(command, script);
    assert_no_listener_marker(command, script);
    assert!(
        command.has_network_listen(),
        "{script}: missing listener evidence: {:?}",
        command.effects
    );
}

fn assert_listen_without_port_unknown(command: &CommandIntent, script: &str) {
    assert_no_listener_marker(command, script);
    assert!(
        command.has_network_listen(),
        "{script}: missing listener evidence: {:?}",
        command.effects
    );
}

fn assert_ports(command: &CommandIntent, script: &str, expected: &[u16], forbidden: &[u16]) {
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

#[test]
fn httpd_foreground_flag_preserves_static_and_missing_ports() {
    for script in [
        "busybox httpd -f -p8080",
        "busybox httpd -f -p 8080",
        "httpd -f -p 8080",
        "httpd -f -p8080",
        "httpd -p8080 -f",
        "httpd -fp8080",
        "httpd -fp 8080",
        "httpd -f -p 127.0.0.1:8080",
        "env httpd -f -p 8080",
        "env busybox httpd -f -p 8080",
        "env busybox httpd -fp8080",
        "busybox httpd -fv -p8080",
        "busybox httpd -vf -p 8080",
        "httpd -i -f -p8080",
        "httpd -f -v -p8080",
        "httpd -f -h /srv -p8080",
        "busybox httpd -f -c /etc/httpd.conf -p8080",
    ] {
        let command = lower(script);
        assert_listen_without_unknown(&command, script);
        assert_ports(&command, script, &[8080], &[80]);
    }

    for script in [
        "busybox httpd -f",
        "httpd -f",
        "httpd -f -v",
        "httpd -fv",
        "httpd -f -c /etc/httpd.conf",
        "busybox httpd -fc /etc/httpd.conf",
        "env busybox httpd -f",
        "env httpd -f -h /srv",
    ] {
        let command = lower(script);
        assert_listen_without_unknown(&command, script);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: missing httpd port must not invent a default: {:?}",
            command.affected_ports()
        );
    }
}

#[test]
fn httpd_foreground_flag_keeps_dynamic_ports_unresolved() {
    for script in [
        r#"busybox httpd -f -p"$PORT""#,
        r#"busybox httpd -f -p "$PORT""#,
        r#"httpd -f -p"$PORT""#,
        r#"httpd -f -p "$PORT""#,
        r#"httpd -fp"$PORT""#,
        r#"httpd -fp "$PORT""#,
        r#"httpd -p"$PORT" -f"#,
        r#"httpd -f -p '${PORT}'"#,
        r#"httpd -f -p '{{PORT}}'"#,
        r#"busybox httpd -fv -p"$PORT""#,
        r#"env httpd -f -p"$PORT""#,
        r#"env busybox httpd -f -p "$PORT""#,
        r#"env busybox httpd -fp "$PORT""#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[], &[80, 8000]);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: dynamic httpd port must not invent a bind port: {:?}",
            command.affected_ports()
        );
    }
}

#[test]
fn httpd_value_options_do_not_fabricate_bind_ports() {
    for flag in [
        "-h", "-c", "-C", "-e", "-E", "-u", "-r", "-d", "-m", "-M", "-K", "-D", "-k",
    ] {
        let script = format!("busybox httpd -f {flag} 8080 -p9090");
        let command = lower(&script);
        assert_listen_without_unknown(&command, &script);
        assert_ports(&command, &script, &[9090], &[8080]);

        let wrapped = format!("env busybox httpd -f {flag}8080 -p 9090");
        let command = lower(&wrapped);
        assert_listen_without_unknown(&command, &wrapped);
        assert_ports(&command, &wrapped, &[9090], &[8080]);
    }

    for script in [
        "busybox httpd -f -h /srv -c /etc/httpd.conf",
        "httpd -f -h /srv -e encoded",
        "httpd -f -u nobody -r realm",
    ] {
        let command = lower(script);
        assert_listen_without_unknown(&command, script);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: option values must not become bind ports: {:?}",
            command.affected_ports()
        );
    }
}

#[test]
fn explicit_zero_python_http_server_port_is_unresolved() {
    for script in [
        "python -m http.server 0",
        "python3 -m http.server 0",
        "python -m http.server 00",
        "python -m http.server --bind 127.0.0.1 0",
        r#"python -m http.server --bind "$HOST" 0"#,
        "python -m http.server --bind=127.0.0.1 0",
        r#"python3 -m http.server -b "$HOST" 0"#,
        "python -m http.server --directory /srv 0",
        r#"python -m http.server -d "$DIR" 0"#,
        "env python -m http.server 0",
        r#"env python3 -m http.server --bind "$HOST" 0"#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[], &[0, 8000]);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: explicit port 0 must not invent a default or fixed port: {:?}",
            command.affected_ports()
        );
    }
}

#[test]
fn python_http_server_absent_and_nonzero_ports_keep_existing_semantics() {
    for script in [
        "python -m http.server",
        "python3 -m http.server",
        "python -m http.server --bind 127.0.0.1",
        "python -m http.server --bind 0",
        "python -m http.server -b 0",
        "python -m http.server -d /srv",
        "env python3 -m http.server",
    ] {
        let command = lower(script);
        assert_listen_without_unknown(&command, script);
        assert_ports(&command, script, &[8000], &[0]);
    }

    // A dynamic bind address is unrelated to the listener-port default; the
    // absent port still defaults to 8000 without an unresolved-port marker.
    for script in [
        r#"python -m http.server --bind "$HOST""#,
        r#"env python -m http.server --bind "$HOST""#,
    ] {
        let command = lower(script);
        assert_listen_without_port_unknown(&command, script);
        assert_ports(&command, script, &[8000], &[0]);
    }

    for (script, expected) in [
        ("python -m http.server 8080", 8080),
        ("python3 -m http.server 8081", 8081),
        ("python -m http.server --bind 127.0.0.1 8082", 8082),
        ("env python3 -m http.server 8085", 8085),
        ("env python3 -m http.server --bind 127.0.0.1 8086", 8086),
    ] {
        let command = lower(script);
        assert_listen_without_unknown(&command, script);
        assert_ports(&command, script, &[expected], &[0, 8000]);
    }

    for (script, expected) in [
        (r#"python -m http.server --bind "$HOST" 8083"#, 8083),
        (r#"python -m http.server -b "$HOST" 8084"#, 8084),
    ] {
        let command = lower(script);
        assert_listen_without_port_unknown(&command, script);
        assert_ports(&command, script, &[expected], &[0, 8000]);
    }
}

#[test]
fn explicit_zero_ports_for_other_listeners_are_unresolved() {
    for script in [
        "nc -l 0",
        "nc -l -p 0",
        "nc -l -p0",
        "nc -l -p 00",
        "ncat -l --port 0",
        "busybox nc -l -p 0",
        "nc --listen --port 0 example.com",
        "httpd -f -p 0",
        "httpd -f -p0",
        "busybox httpd -fp0",
        "env busybox httpd -f -p 0",
        "tcpsvd 0.0.0.0 0 /bin/prog",
        "udpsvd -vE 0.0.0.0 0 /bin/prog",
        "env tcpsvd 0.0.0.0 0 /bin/prog",
        "gunicorn -b :0 app:app",
        "gunicorn --bind=127.0.0.1:0 app:app",
        "env gunicorn -b [::1]:0 app:app",
        "uvicorn --port 0 app:app",
        "uvicorn --port=0 app:app",
        "env uvicorn --port 0 app:app",
        "redis-server --port 0",
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[], &[0, 80, 8000, 6379]);
        if script.contains("example.com") {
            assert_ports(&command, script, &[], &[0]);
        }
    }

    let socat = lower("socat TCP-LISTEN:0 TCP:example.com:80");
    assert_unresolved_listener(&socat, "socat TCP-LISTEN:0 TCP:example.com:80");
    assert_ports(&socat, "socat TCP-LISTEN:0 TCP:example.com:80", &[80], &[0]);
}

#[test]
fn other_listener_static_ports_and_defaults_remain_unchanged() {
    for (script, expected) in [
        ("nc -l 4444", 4444),
        ("nc -l -p 4444", 4444),
        ("busybox nc -l -p 4444", 4444),
        ("httpd -f -p 8080", 8080),
        ("tcpsvd 0.0.0.0 8080 /bin/prog", 8080),
        ("udpsvd 0.0.0.0 8080 /bin/prog", 8080),
        ("gunicorn -b :8080 app:app", 8080),
        ("socat TCP-LISTEN:8080 TCP:example.com:80", 8080),
    ] {
        let command = lower(script);
        assert_listen_without_port_unknown(&command, script);
        assert_ports(&command, script, &[expected], &[0]);
    }

    for (script, expected) in [
        ("python -m http.server", 8000),
        ("gunicorn app:app", 8000),
        ("uvicorn app:app", 8000),
    ] {
        let command = lower(script);
        assert_listen_without_port_unknown(&command, script);
        assert_ports(&command, script, &[expected], &[0]);
    }
}
