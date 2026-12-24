use abalone::{
    lower_to_intent, network_request_model_inventory, parse_script, Abalone,
    NetworkPayloadCategory, NetworkRequestDirection, NetworkRequestOccurrence, ShellDialect,
};

fn requests(script: &str) -> Vec<NetworkRequestOccurrence> {
    let syntax =
        parse_script(script, ShellDialect::Bash).unwrap_or_else(|e| panic!("{script:?}: {e}"));
    lower_to_intent(&syntax, ShellDialect::Bash).network_requests
}

fn check(policy: &str, script: &str) -> bool {
    Abalone::from_cedar_policy(policy)
        .expect("policy compiles")
        .check(script, ShellDialect::Bash)
        .expect("check runs")
        .allowed
}

#[test]
fn issue11_http_requests_direction_method_payload_and_url_length() {
    let reqs = requests("curl https://example.com/data");
    assert_eq!(reqs.len(), 1);
    let get = &reqs[0];
    assert_eq!(get.program, "curl");
    assert_eq!(get.delegated_program, "");
    assert_eq!(get.host, "example.com");
    assert_eq!(get.method, "GET");
    assert_eq!(get.direction, NetworkRequestDirection::Receive);
    assert!(get.payloads.is_empty());
    assert_eq!(get.url_bytes, Some("https://example.com/data".len()));
    assert!(!get.unresolved);

    let reqs = requests("curl -X POST -d @payload.json 'https://example.com/api?x=1'");
    assert_eq!(reqs.len(), 1);
    let post = &reqs[0];
    assert_eq!(post.method, "POST");
    assert_eq!(post.direction, NetworkRequestDirection::Send);
    assert_eq!(post.host, "example.com");
    assert!(post.payloads.contains(&NetworkPayloadCategory::Body));
    assert!(post.payloads.contains(&NetworkPayloadCategory::File));
    assert!(post.payloads.contains(&NetworkPayloadCategory::UrlQuery));
    assert!(post
        .payload_sources
        .contains(&"file:payload.json".to_string()));
    assert!(post.payload_sources.contains(&"url".to_string()));
    assert!(post.flags.iter().any(|flag| flag == "-X"));
    assert!(post.flags.iter().any(|flag| flag == "-d"));

    let reqs = requests("curl -T file.bin https://example.com/upload");
    assert_eq!(reqs[0].method, "PUT");
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Send);
    assert_eq!(reqs[0].payloads, vec![NetworkPayloadCategory::File]);
    assert_eq!(reqs[0].payload_sources, vec!["file:file.bin".to_string()]);

    let reqs = requests("curl --data-binary @- https://example.com/upload");
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::Body));
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::Stdin));
    assert!(reqs[0].payload_sources.contains(&"stdin".to_string()));

    let reqs = requests("curl -F 'upload=@/tmp/a.bin' https://example.com/form");
    assert_eq!(reqs[0].method, "POST");
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::Form));
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::File));

    let reqs = requests(
        "curl -H 'X-Test: 1' -b cookies.txt -u '$CURL_USER:$CURL_PASS' https://example.com/",
    );
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::Header));
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::Cookie));
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::Auth));
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Receive);
}

#[test]
fn issue11_multiple_urls_duplicates_next_and_proxy_exclusion() {
    let reqs = requests(
        "curl https://a.example/x https://b.example/y https://a.example/x --next -X POST -d @f https://c.example/z",
    );
    assert_eq!(reqs.len(), 4, "{reqs:?}");
    assert_eq!(
        reqs.iter().map(|r| r.host.as_str()).collect::<Vec<_>>(),
        vec!["a.example", "b.example", "a.example", "c.example"]
    );
    assert!(reqs[0].payloads.is_empty());
    assert!(reqs[1].payloads.is_empty());
    assert_eq!(reqs[1].method, "GET");
    assert_eq!(reqs[2].host, "a.example");
    assert_eq!(reqs[3].method, "POST");
    assert!(reqs[3].payloads.contains(&NetworkPayloadCategory::Body));
    assert!(reqs[3].payloads.contains(&NetworkPayloadCategory::File));
    assert!(reqs[0].payloads.is_empty());

    let reqs = requests("curl --proxy http://proxy.example:8080 https://target.example/path");
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].host, "target.example");
    let reqs = requests("curl --dns-servers 192.0.2.53 https://target.example/path");
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].host, "target.example");
    let reqs = requests("wget https://example.com/file");
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Receive);
    let reqs = requests("wget --post-file=payload https://example.com/upload");
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Send);
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::File));
}

#[test]
fn issue11_dynamic_unresolved_and_wrappers() {
    let reqs = requests("curl \"$URL\"");
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].unresolved, "{reqs:?}");
    assert_eq!(reqs[0].url_bytes, None);
    assert_eq!(reqs[0].host, "");

    let reqs = requests("env curl https://example.com/data");
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].program, "env");
    assert_eq!(reqs[0].delegated_program, "curl");
    assert_eq!(reqs[0].canonical_program(), "curl");
    assert_eq!(reqs[0].host, "example.com");
}

#[test]
fn issue11_transfer_remote_and_dns_requests() {
    let reqs = requests("scp file.txt user@host.example:/tmp/out");
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].host, "host.example");
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Send);
    assert!(reqs[0].payloads.contains(&NetworkPayloadCategory::File));
    assert!(reqs[0]
        .payload_sources
        .contains(&"file:file.txt".to_string()));

    let reqs = requests("scp user@host.example:/tmp/in file.txt");
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].host, "host.example");
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Receive);

    let reqs = requests("rsync -av src/ host.example:/dest/");
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].host, "host.example");
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Send);

    let reqs = requests("dig @192.0.2.53 example.com A");
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Resolve);
    assert_eq!(reqs[0].host, "example.com");

    let reqs = requests("ssh user@host.example uptime");
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].host, "host.example");
    assert_eq!(reqs[0].direction, NetworkRequestDirection::Bidirectional);
}

#[test]
fn issue11_cedar_request_projection_and_url_cap_boundaries() {
    let policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.network_request_matches.contains({
                program: "curl",
                delegated_program: "",
                host: "example.com",
                method: "POST",
                direction: "send"
            })
        };
    "#;
    assert!(check(policy, "curl https://example.com/"));
    assert!(!check(policy, "curl -X POST https://example.com/"));

    let payload_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.network_payloads.contains("file") &&
            context.network_payloads.contains("body") &&
            context.network_payload_matches.contains({
                program: "curl",
                delegated_program: "",
                payload: "file",
                source: "file:secret.txt"
            })
        };
    "#;
    assert!(check(payload_policy, "curl https://example.com/"));
    assert!(!check(
        payload_policy,
        "curl -d @secret.txt https://example.com/"
    ));

    let cap_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.network_max_url_length > 40
        };
    "#;
    let under = format!(
        "curl https://example.com/{}",
        "a".repeat(40 - "https://example.com/".len())
    );
    let over = format!(
        "curl https://example.com/{}",
        "a".repeat(41 - "https://example.com/".len())
    );
    assert!(check(cap_policy, &under), "{under}");
    assert!(!check(cap_policy, &over), "{over}");

    let wrapper_policy = r#"
        permit(principal, action == Abalone::Action::"syntax", resource);
        permit(principal, action == Abalone::Action::"execute", resource);
        forbid(principal, action == Abalone::Action::"execute", resource) when {
            context.network_request_matches.contains({
                program: "env",
                delegated_program: "curl",
                host: "example.com",
                method: "GET",
                direction: "receive"
            })
        };
    "#;
    assert!(!check(wrapper_policy, "env curl https://example.com/"));
}

#[test]
fn issue11_catalog_network_coverage_inventory_has_no_unmapped_entries() {
    let inventory = network_request_model_inventory();
    assert!(!inventory.is_empty());
    for (name, family) in &inventory {
        assert!(
            matches!(
                *family,
                "http" | "transfer" | "dns" | "remote" | "conservative_fallback"
            ),
            "unmapped network command {name}: {family}"
        );
    }
    let fallback: Vec<&str> = inventory
        .iter()
        .filter(|(_, family)| *family == "conservative_fallback")
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        !fallback.is_empty(),
        "explicit conservative fallback should document remaining commands"
    );
}
