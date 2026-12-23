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
fn static_and_absent_httpd_listener_ports_are_unchanged() {
    for script in [
        "httpd -p 8080",
        "httpd -p8080",
        "httpd -p 127.0.0.1:8080",
        "busybox httpd -p 8080",
        "busybox httpd -p8080",
        "env httpd -p 8080",
        "env busybox httpd -p 8080",
        "busybox httpd -p 127.0.0.1:8080",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_no_listener_marker(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert_ports(&command, script, &[8080], &[80]);
    }

    for script in ["httpd", "busybox httpd", "env httpd", "env busybox httpd"] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_no_listener_marker(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert!(
            command.affected_ports().is_empty(),
            "{script}: absent httpd port must not invent a default: {:?}",
            command.affected_ports()
        );
    }

    for script in [
        "python -m http.server 8000",
        "python -m http.server --bind 127.0.0.1 8080",
        "python -m http.server --bind 127.0.0.1",
        "python -m http.server",
        "env python3 -m http.server 8080",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_no_listener_marker(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        let expected = if script.contains("8080") { 8080 } else { 8000 };
        assert_ports(&command, script, &[expected], &[]);
    }

    let nginx = lower("nginx");
    assert_no_unknown(&nginx, "nginx");
    assert_no_listener_marker(&nginx, "nginx");
    assert_ports(&nginx, "nginx", &[80], &[]);

    for script in [
        "dnsd",
        "dnsd -p 5353",
        "dnsd -p5353",
        "busybox dnsd -p 5353",
        "env busybox dnsd -p 5353",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_no_listener_marker(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        let expected = if script.contains("5353") { 5353 } else { 53 };
        assert_ports(&command, script, &[expected], &[]);
    }

    for script in [
        "nc -l 4444",
        "nc -l -p 4444",
        "nc -lp 4444",
        "nc --listen --port 4444",
        "ncat -l -p 4444",
        "netcat -l 4444",
        "busybox nc -l -p 4444",
        "env nc -l -p 4444",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_no_listener_marker(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert_ports(&command, script, &[4444], &[]);
    }

    let non_listener = lower("nc --port=9000 example.com");
    assert_no_unknown(&non_listener, "nc --port=9000 example.com");
    assert_no_listener_marker(&non_listener, "nc --port=9000 example.com");
    assert_ports(&non_listener, "nc --port=9000 example.com", &[9000], &[]);

    for script in [
        "tcpsvd 0.0.0.0 8080 /bin/prog",
        "tcpsvd -vE 0.0.0.0 8080 /bin/prog",
        "udpsvd 0.0.0.0 8080 /bin/prog",
        "env tcpsvd -vE 0.0.0.0 8080 /bin/prog",
    ] {
        let command = lower(script);
        assert_no_unknown(&command, script);
        assert_no_listener_marker(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert_ports(&command, script, &[8080], &[]);
    }

    for (script, expected, forbidden) in [
        ("gunicorn app:app", 8000, 8080),
        ("gunicorn -b :8080 app:app", 8080, 8000),
        ("gunicorn --bind :8080 app:app", 8080, 8000),
        ("gunicorn --bind=127.0.0.1:8080 app:app", 8080, 8000),
        ("gunicorn -b [::1]:8080 app:app", 8080, 8000),
    ] {
        let command = lower(script);
        assert_no_listener_marker(&command, script);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
        assert_ports(&command, script, &[expected], &[forbidden]);
    }
}

#[test]
fn dynamic_httpd_listener_ports_are_unresolved_without_default_bind() {
    for script in [
        r#"httpd -p"$PORT""#,
        r#"httpd -p$PORT"#,
        r#"httpd -p "$PORT""#,
        r#"httpd "-p$PORT""#,
        r#"httpd -p '${PORT}'"#,
        r#"httpd -p '{{PORT}}'"#,
        r#"busybox httpd -p"$PORT""#,
        r#"busybox httpd -p$PORT"#,
        r#"busybox httpd -p "$PORT""#,
        r#"busybox httpd "-p$PORT""#,
        r#"busybox httpd -p '${PORT}'"#,
        r#"env httpd -p"$PORT""#,
        r#"env httpd -p "$PORT""#,
        r#"env busybox httpd -p"$PORT""#,
        r#"env busybox httpd -p "$PORT""#,
        r#"env busybox httpd "-p$PORT""#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[], &[80]);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: dynamic httpd port must not invent a bind port: {:?}",
            command.affected_ports()
        );
    }

    for script in [
        r#"httpd -p 8080 -p"$PORT""#,
        r#"busybox httpd -p 8080 -p "$PORT""#,
        r#"env httpd -p"$PORT" -p 8080"#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[8080], &[80]);
    }
}

#[test]
fn dynamic_python_http_server_ports_suppress_default_without_inventing_port() {
    for script in [
        r#"python -m http.server "$PORT""#,
        r#"python -m http.server $PORT"#,
        r#"python3 -m http.server "$PORT""#,
        r#"python -m http.server "80$PORT""#,
        r#"python -m http.server --bind 127.0.0.1 "$PORT""#,
        r#"python -m http.server --bind "$HOST" "$PORT""#,
        r#"python -m http.server -b "$HOST" "$PORT""#,
        r#"python -m http.server --bind "$HOST" --directory /srv "$PORT""#,
        r#"env python -m http.server "$PORT""#,
        r#"env python3 -m http.server --bind "$HOST" "$PORT""#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[], &[8000]);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: dynamic http.server port must not invent a default: {:?}",
            command.affected_ports()
        );
    }

    for script in [
        r#"python -m http.server --bind "$HOST" 8080"#,
        r#"python -m http.server -d "$DIR" 8081"#,
    ] {
        let command = lower(script);
        assert_no_listener_marker(&command, script);
        let expected = if script.contains("8080") { 8080 } else { 8081 };
        assert_ports(&command, script, &[expected], &[8000]);
    }

    for script in [
        r#"python -m http.server --bind "$HOST""#,
        r#"python -m http.server -d "$DIR""#,
        r#"python -m http.server -p "$VERSION""#,
    ] {
        let command = lower(script);
        assert_no_listener_marker(&command, script);
        assert_ports(&command, script, &[8000], &[]);
    }
}

#[test]
fn dynamic_nc_listener_ports_keep_listener_evidence_without_inventing_port() {
    for script in [
        r#"nc -l "$PORT""#,
        r#"nc -l $PORT"#,
        r#"nc -l -p "$PORT""#,
        r#"nc -l -p$PORT"#,
        r#"nc -l "-p$PORT""#,
        r#"nc -lp "$PORT""#,
        r#"nc --listen --port "$PORT""#,
        r#"nc --listen --port="$PORT""#,
        r#"ncat -l -p "$PORT""#,
        r#"netcat -l "$PORT""#,
        r#"busybox nc -l -p "$PORT""#,
        r#"env nc -l -p "$PORT""#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: dynamic listener port must not invent a bind port: {:?}",
            command.affected_ports()
        );
    }

    let static_with_host = lower(r#"nc -l "$HOST" 4444"#);
    assert_no_listener_marker(&static_with_host, r#"nc -l "$HOST" 4444"#);
    assert_ports(&static_with_host, r#"nc -l "$HOST" 4444"#, &[4444], &[]);

    let non_listener = lower(r#"nc -p "$PORT" example.com"#);
    assert_no_listener_marker(&non_listener, r#"nc -p "$PORT" example.com"#);
    assert!(
        !non_listener.has_network_listen(),
        "non-listening nc must not become a listener: {:?}",
        non_listener.effects
    );
}

#[test]
fn dynamic_socat_and_dnsd_listener_ports_are_unresolved() {
    for script in [
        r#"socat TCP-LISTEN:"$PORT" TCP:example.com:80"#,
        r#"socat TCP-LISTEN:$PORT TCP:example.com:80"#,
        r#"env socat TCP-LISTEN:"$PORT" TCP:example.com:80"#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[80], &[]);
        assert!(
            command.affected_ports().iter().all(|port| *port == 80),
            "{script}: dynamic socat listen port must not invent a bind port: {:?}",
            command.affected_ports()
        );
    }

    for script in [
        r#"dnsd -p"$PORT""#,
        r#"dnsd -p "$PORT""#,
        r#"busybox dnsd -p"$PORT""#,
        r#"busybox dnsd -p "$PORT""#,
        r#"env dnsd -p"$PORT""#,
        r#"env busybox dnsd -p "$PORT""#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[], &[53]);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: dynamic dnsd port must not invent default 53: {:?}",
            command.affected_ports()
        );
    }

    for script in [
        r#"gunicorn app:app -b :"$PORT""#,
        r#"gunicorn --bind :"$PORT" app:app"#,
        r#"gunicorn --bind=":$PORT" app:app"#,
        r#"gunicorn -b 127.0.0.1:"$PORT" app:app"#,
        r#"gunicorn -b "$BIND" app:app"#,
        r#"gunicorn -b :8080 -b :"$PORT" app:app"#,
        r#"env gunicorn -b :"$PORT" app:app"#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert_ports(&command, script, &[], &[8000]);
        if script.contains("8080") {
            assert_ports(&command, script, &[8080], &[]);
        }
    }

    for script in [
        r#"tcpsvd 0.0.0.0 "$PORT" /bin/prog"#,
        r#"tcpsvd -vE 0.0.0.0 "$PORT" /bin/prog"#,
        r#"udpsvd 0.0.0.0 "$PORT" /bin/prog"#,
        r#"env tcpsvd -vE 0.0.0.0 "$PORT" /bin/prog"#,
    ] {
        let command = lower(script);
        assert_unresolved_listener(&command, script);
        assert!(
            command.affected_ports().is_empty(),
            "{script}: {:?}",
            command.affected_ports()
        );
    }
}

#[test]
fn non_port_listener_options_keep_default_bind_ports() {
    for script in [
        "nginx -p /etc/nginx",
        r#"nginx -p "$PREFIX""#,
        "haproxy -p /run/haproxy.pid",
        r#"haproxy -p "$PIDFILE""#,
    ] {
        let command = lower(script);
        assert_no_listener_marker(&command, script);
        assert_ports(&command, script, &[80], &[]);
        assert!(
            command.has_network_listen(),
            "{script}: {:?}",
            command.effects
        );
    }

    for script in ["nginx -p /etc/nginx", "haproxy -p /run/haproxy.pid"] {
        let command = lower(script);
        assert_no_unknown(&command, script);
    }
}
