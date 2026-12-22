//! Command option scanning and scheme defaults for network analysis.

use super::ports::DOCKER_RUN_VALUE_FLAGS;

const DOCKER_BASIC_VALUE_FLAGS: &[&str] = &["-p", "--publish", "-v", "--volume", "-e", "--env"];
const DOCKER_BUILD_VALUE_FLAGS: &[&str] = &[
    "-t",
    "--tag",
    "-f",
    "--file",
    "--target",
    "--build-arg",
    "--label",
    "--network",
    "--progress",
    "--platform",
    "--output",
    "-o",
    "--secret",
    "--ssh",
    "--add-host",
    "--cache-from",
    "--cache-to",
    "--iidfile",
    "--metadata-file",
    "--build-context",
    "--builder",
    "--ulimit",
    "--shm-size",
    "--memory",
    "-m",
    "--cpus",
    "--attest",
    "--call",
    "--annotation",
    "--no-cache-filter",
    "--allow",
    "--security-opt",
    "--isolation",
    "--target",
];

// Resolve Docker's subcommand-aware value options. In particular, `--pull`
// takes a value for `docker run` but is Boolean for `docker build`.
pub(super) fn docker_value_flags(raw_args: &[String]) -> &'static [&'static str] {
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            return raw_args
                .get(i + 1)
                .map_or(DOCKER_BASIC_VALUE_FLAGS, |sub| docker_flags_for_sub(sub));
        }
        if matches!(
            arg.as_str(),
            "-H" | "--host"
                | "--context"
                | "-c"
                | "--config"
                | "--log-level"
                | "-l"
                | "--tlscacert"
                | "--tlscert"
                | "--tlskey"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if arg == "container" {
            if let Some(next) = raw_args.get(i + 1) {
                return docker_flags_for_sub(next);
            }
            return DOCKER_BASIC_VALUE_FLAGS;
        }
        return docker_flags_for_sub(arg);
    }
    DOCKER_BASIC_VALUE_FLAGS
}

fn docker_flags_for_sub(sub: &str) -> &'static [&'static str] {
    match sub {
        "run" | "create" => DOCKER_RUN_VALUE_FLAGS,
        "build" => DOCKER_BUILD_VALUE_FLAGS,
        _ => DOCKER_BASIC_VALUE_FLAGS,
    }
}

pub(crate) fn value_flags_for(name: &str) -> &'static [&'static str] {
    match name {
        "curl" => &[
            "-o",
            "--output",
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "--data-urlencode",
            "--data-ascii",
            "-H",
            "--header",
            "-u",
            "--user",
            "-U",
            "--proxy-user",
            "--proxy-pass",
            "--proxy-password",
            "--proxy-tlsuser",
            "--proxy-tlspassword",
            "--oauth2-bearer",
            "--netrc-file",
            "--libcurl",
            "--hsts",
            "--alt-svc",
            "-X",
            "--request",
            "--request-target",
            "-A",
            "--user-agent",
            "-e",
            "--referer",
            "-b",
            "--cookie",
            "-c",
            "--cookie-jar",
            "-F",
            "--form",
            "--form-string",
            "-T",
            "--upload-file",
            "-x",
            "--proxy",
            "--preproxy",
            "-K",
            "--config",
            "-m",
            "--max-time",
            "-w",
            "--write-out",
            "-r",
            "--range",
            "-E",
            "--cert",
            "--cert-type",
            "--key",
            "--key-type",
            "--pass",
            "--cacert",
            "--capath",
            "-C",
            "--continue-at",
            "-D",
            "--dump-header",
            "-Q",
            "--quote",
            "-t",
            "--telnet-option",
            "-Y",
            "--speed-limit",
            "-y",
            "--speed-time",
            "-z",
            "--time-cond",
            "-P",
            "--ftp-port",
            "--url",
            "--url-query",
            "--resolve",
            "--connect-to",
            "--connect-timeout",
            "--max-redirs",
            "--max-filesize",
            "--retry",
            "--retry-delay",
            "--retry-max-time",
            "--limit-rate",
            "--local-port",
            "--interface",
            "--dns-servers",
            "--noproxy",
            "--proto",
            "--proto-redir",
            "--proto-default",
            "--doh-url",
            "--unix-socket",
            "--abstract-unix-socket",
            "--ciphers",
            "--tls-max",
            "--pinnedpubkey",
            "--pubkey",
            "--engine",
            "--proxy-cacert",
            "--proxy-cert",
            "--proxy-key",
            "--proxy-header",
            "--socks4",
            "--socks4a",
            "--socks5",
            "--socks5-hostname",
            "--socks5-gssapi-service",
            "--aws-sigv4",
            "--login-options",
            "--mail-auth",
            "--mail-from",
            "--mail-rcpt",
            "--ftp-account",
            "--ftp-alternative-to-user",
            "--ftp-method",
            "--hostpubmd5",
            "--hostpubsha256",
            "--krb",
            "--delegation",
            "--service-name",
            "--proxy-service-name",
            "--variable",
            "--haproxy-clientip",
            "--tlsuser",
            "--tlspassword",
            "--tlsauthtype",
            "--trace",
            "--trace-ascii",
            "--stderr",
            "--output-dir",
            "--etag-save",
            "--etag-compare",
            "--create-file-mode",
            "--expect100-timeout",
            "--happy-eyeballs-timeout-ms",
            "--keepalive-time",
            "--tftp-blksize",
            "--json",
            "--http-version",
        ],
        "wget" | "wget2" => &[
            "-O",
            "--output-document",
            "-P",
            "--directory-prefix",
            "-o",
            "--output-file",
            "-a",
            "--append-output",
            "--header",
            "-U",
            "--user-agent",
            "-e",
            "--execute",
            "--user",
            "--password",
            "--http-user",
            "--http-password",
            "--ftp-user",
            "--ftp-password",
            "--proxy-user",
            "--proxy-password",
            "--post-data",
            "--post-file",
            "--body-data",
            "--body-file",
            "--method",
            "--referer",
            "-i",
            "--input-file",
            "--load-cookies",
            "--save-cookies",
            "--ca-certificate",
            "--certificate",
            "--private-key",
            "--ca-directory",
            "-t",
            "--tries",
            "-T",
            "--timeout",
            "-w",
            "--wait",
            "--waitretry",
            "--limit-rate",
            "-Q",
            "--quota",
            "-l",
            "--level",
            "-A",
            "--accept",
            "-R",
            "--reject",
            "-D",
            "--domains",
            "--exclude-domains",
            "-I",
            "--include-directories",
            "-X",
            "--exclude-directories",
            "--bind-address",
            "--dns-timeout",
            "--connect-timeout",
            "--read-timeout",
            "-B",
            "--base",
            "--restrict-file-names",
            "--local-encoding",
            "--remote-encoding",
            "--hsts-file",
            "--warc-file",
            "--warc-header",
            "--warc-max-size",
            "--warc-dedup",
            "--progress",
            "--config",
        ],
        "aria2c" => &[
            "-o",
            "--out",
            "-d",
            "--dir",
            "-i",
            "--input-file",
            "-s",
            "--split",
            "-x",
            "--max-connection-per-server",
            "-j",
            "--max-concurrent-downloads",
            "--header",
            "--user",
            "--password",
            "--http-user",
            "--http-passwd",
            "--ftp-user",
            "--ftp-passwd",
            "--checksum",
            "--log",
            "--save-session",
            "--load-cookies",
            "--save-cookies",
            "--referer",
            "--user-agent",
            "--proxy",
            "--all-proxy",
            "--http-proxy",
            "--https-proxy",
            "--ftp-proxy",
            "--listen-port",
            "--max-overall-download-limit",
            "--max-download-limit",
            "--rpc-secret",
            "--rpc-user",
            "--rpc-passwd",
            "--all-proxy-user",
            "--all-proxy-passwd",
            "--http-proxy-user",
            "--http-proxy-passwd",
            "--https-proxy-user",
            "--https-proxy-passwd",
            "--ftp-proxy-user",
            "--ftp-proxy-passwd",
        ],
        "http" | "https" | "xh" => &[
            "-o",
            "--output",
            "-H",
            "--header",
            "-u",
            "--user",
            "-a",
            "--auth",
            "-A",
            "--auth-type",
        ],
        "ssh" | "mosh" => &[
            "-p", "-i", "-l", "-o", "-F", "-L", "-R", "-D", "-J", "-b", "-c", "-e", "-m", "-E",
            "-S", "-w", "-Q", "-W",
        ],
        "nc" | "ncat" | "netcat" => &[
            "-p", "-s", "-w", "-x", "-X", "-e", "-c", "-i", "-O", "-T", "-I", "-q",
        ],
        "ping" | "ping6" => &["-c", "-i", "-w", "-W", "-s", "-t", "-T", "-l", "-Q", "-p"],
        "dig" | "host" | "nslookup" => &["-p", "-P", "-t", "-c", "-b", "-q", "-x"],
        "scp" | "sftp" => &["-P", "-i", "-o", "-F", "-l", "-S", "-c", "-J", "-b"],
        "rsync" | "rclone" => &[
            "-e",
            "--rsh",
            "--exclude",
            "--include",
            "--filter",
            "--files-from",
            "--password-file",
            "--port",
            "--config",
        ],
        "tcpdump" | "tshark" => &["-i", "-r", "-w", "-c", "-s", "-f", "-F", "-T", "-Y"],
        "docker" => DOCKER_RUN_VALUE_FLAGS,
        "kubectl" => &[
            "-n",
            "--namespace",
            "--context",
            "--kubeconfig",
            "--token",
            "-o",
            "--output",
        ],
        _ => &[],
    }
}

pub(super) fn url_scheme_port(raw: &str) -> Option<u16> {
    let (scheme, _) = super::targets::split_url_scheme(raw)?;
    if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else {
        None
    }
}

pub(super) fn curl_short_char_takes_arg(ch: char) -> bool {
    matches!(
        ch,
        'o' | 'd'
            | 'H'
            | 'u'
            | 'U'
            | 'X'
            | 'A'
            | 'e'
            | 'b'
            | 'c'
            | 'F'
            | 'T'
            | 'x'
            | 'K'
            | 'm'
            | 'w'
            | 'r'
            | 'E'
            | 'C'
            | 'D'
            | 'Q'
            | 't'
            | 'Y'
            | 'y'
            | 'z'
            | 'P'
    )
}

pub(crate) fn short_option_takes_arg(name: &str, ch: char) -> bool {
    match name {
        "curl" => curl_short_char_takes_arg(ch),
        "wget" | "wget2" => matches!(
            ch,
            'O' | 'P'
                | 'o'
                | 'a'
                | 'U'
                | 'e'
                | 't'
                | 'T'
                | 'w'
                | 'Q'
                | 'l'
                | 'A'
                | 'R'
                | 'D'
                | 'I'
                | 'X'
                | 'B'
                | 'i'
        ),
        "aria2c" => matches!(ch, 'o' | 'd' | 'i' | 's' | 'x' | 'j'),
        "ssh" | "mosh" => matches!(
            ch,
            'p' | 'i'
                | 'l'
                | 'o'
                | 'F'
                | 'L'
                | 'R'
                | 'D'
                | 'J'
                | 'b'
                | 'c'
                | 'e'
                | 'm'
                | 'E'
                | 'S'
                | 'w'
                | 'Q'
                | 'W'
        ),
        "nc" | "ncat" | "netcat" => matches!(
            ch,
            'p' | 's' | 'w' | 'x' | 'X' | 'e' | 'c' | 'i' | 'O' | 'T' | 'I' | 'q'
        ),
        "scp" | "sftp" => matches!(ch, 'P' | 'i' | 'o' | 'F' | 'l' | 'S' | 'c' | 'J' | 'b'),
        "dig" | "host" | "nslookup" => matches!(ch, 'p' | 'P' | 't' | 'c' | 'b' | 'q' | 'x'),
        "ping" | "ping6" => matches!(
            ch,
            'c' | 'i' | 'w' | 'W' | 's' | 't' | 'T' | 'l' | 'Q' | 'p'
        ),
        "docker" => matches!(
            ch,
            'p' | 'e' | 'u' | 'v' | 'w' | 'h' | 'l' | 'm' | 'a' | 'c' | 'H'
        ),
        "httpd" => matches!(ch, 'p' | 'f' | 'C' | 'e'),
        "http" | "https" | "xh" => matches!(ch, 'o' | 'H' | 'u' | 'a' | 'A'),
        "rsync" | "rclone" => matches!(ch, 'e' | 'f' | 'T' | 'B'),
        _ => false,
    }
}

fn cluster_takes_next(name: &str, arg: &str) -> bool {
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() <= 2 {
        return false;
    }
    let mut chars = arg[1..].chars().peekable();
    while let Some(ch) = chars.next() {
        if short_option_takes_arg(name, ch) {
            return chars.peek().is_none();
        }
    }
    false
}

pub(super) fn bare_url_port(name: &str, default_port: Option<u16>) -> Option<u16> {
    match name {
        "curl" | "wget" | "wget2" | "aria2c" | "http" => Some(80),
        "https" => Some(443),
        _ => default_port,
    }
}

pub(super) fn candidate_target_args<'a>(name: &str, raw_args: &'a [String]) -> Vec<&'a str> {
    let value_flags = if name == "docker" {
        docker_value_flags(raw_args)
    } else {
        value_flags_for(name)
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            for value in &raw_args[i + 1..] {
                out.push(value.as_str());
            }
            break;
        }
        if arg.starts_with('-') && arg != "-" {
            let takes_next = if arg.starts_with("--") {
                !arg.contains('=')
                    && (value_flags.contains(&arg.as_str())
                        || matches!(arg.as_str(), "--port" | "--dport" | "--sport"))
            } else if arg.len() == 2 {
                value_flags.contains(&arg.as_str())
            } else {
                cluster_takes_next(name, arg)
            };
            i += if takes_next { 2 } else { 1 };
            continue;
        }
        out.push(arg.as_str());
        i += 1;
    }
    out
}

pub(super) fn destination_option_values(raw_args: &[String], name: &str) -> Vec<String> {
    let value_flags = if name == "docker" {
        docker_value_flags(raw_args)
    } else {
        value_flags_for(name)
    };
    let mut values = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "--url" && name == "curl" {
            if let Some(value) = raw_args.get(i + 1) {
                values.push(value.clone());
            }
            i += 2;
            continue;
        }
        if arg == "--server" && name == "kubectl" {
            if let Some(value) = raw_args.get(i + 1) {
                values.push(value.clone());
            }
            i += 2;
            continue;
        }
        if name == "docker" && (arg == "-H" || arg == "--host") {
            if let Some(value) = raw_args.get(i + 1) {
                values.push(value.clone());
            }
            i += 2;
            continue;
        }
        if name == "docker" && arg.starts_with("-H") && arg.len() > 2 {
            let value = arg[2..].strip_prefix('=').unwrap_or(&arg[2..]);
            if !value.is_empty() {
                values.push(value.to_string());
            }
            i += 1;
            continue;
        }
        if matches!(name, "dig" | "host" | "nslookup") && (arg == "-q" || arg == "-x") {
            if let Some(value) = raw_args.get(i + 1) {
                values.push(value.clone());
            }
            i += 2;
            continue;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            let captured = match (name, flag) {
                ("curl", "--url") => Some(value),
                ("kubectl", "--server") => Some(value),
                ("docker", "--host") => Some(value),
                ("dig" | "host" | "nslookup", "--query") => Some(value),
                _ => None,
            };
            if let Some(value) = captured {
                values.push(value.to_string());
                i += 1;
                continue;
            }
        }
        if matches!(name, "dig" | "host" | "nslookup")
            && !arg.starts_with("--")
            && arg.len() > 2
            && (arg.starts_with("-q") || arg.starts_with("-x"))
        {
            values.push(arg[2..].to_string());
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                i += if short_option_takes_arg(name, ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if short_option_takes_arg(name, ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    values
}

pub(super) fn scheme_default_port(name: &str, raw_args: &[String]) -> Option<u16> {
    match name {
        "http" => Some(80),
        "https" => Some(443),
        _ => raw_args.iter().find_map(|arg| url_scheme_port(arg)),
    }
}

pub(super) fn curl_connection_overrides(raw_args: &[String]) -> (Vec<String>, Vec<String>) {
    let value_flags = value_flags_for("curl");
    let mut resolves = Vec::new();
    let mut connect_tos = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some(value) = arg.strip_prefix("--resolve=") {
            resolves.push(value.to_string());
            i += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--connect-to=") {
            connect_tos.push(value.to_string());
            i += 1;
            continue;
        }
        if arg == "--resolve" || arg == "--connect-to" {
            if let Some(value) = raw_args.get(i + 1) {
                if arg == "--resolve" {
                    resolves.push(value.clone());
                } else {
                    connect_tos.push(value.clone());
                }
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                i += if short_option_takes_arg("curl", ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if short_option_takes_arg("curl", ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    (resolves, connect_tos)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CurlEndpointOption {
    pub(super) value: String,
    pub(super) default_port: Option<u16>,
}

fn is_curl_proxy_option(flag: &str) -> bool {
    matches!(
        flag,
        "--proxy" | "--preproxy" | "--socks4" | "--socks4a" | "--socks5" | "--socks5-hostname"
    )
}

fn curl_proxy_default_port(value: &str) -> u16 {
    match super::targets::split_url_scheme(value) {
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("https") => 443,
        _ => 1080,
    }
}

fn curl_doh_default_port(value: &str) -> u16 {
    match super::targets::split_url_scheme(value) {
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("http") => 80,
        _ => 443,
    }
}

fn push_curl_endpoint(endpoints: &mut Vec<CurlEndpointOption>, value: &str, default_port: u16) {
    if value.is_empty() {
        return;
    }
    endpoints.push(CurlEndpointOption {
        value: value.to_string(),
        default_port: Some(default_port),
    });
}

pub(super) fn curl_explicit_endpoints(raw_args: &[String]) -> Vec<CurlEndpointOption> {
    let value_flags = value_flags_for("curl");
    let mut endpoints = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if is_curl_proxy_option(flag) {
                push_curl_endpoint(&mut endpoints, value, curl_proxy_default_port(value));
                i += 1;
                continue;
            }
            if flag == "--doh-url" {
                push_curl_endpoint(&mut endpoints, value, curl_doh_default_port(value));
                i += 1;
                continue;
            }
        }
        if is_curl_proxy_option(arg) {
            if let Some(value) = raw_args.get(i + 1) {
                push_curl_endpoint(&mut endpoints, value, curl_proxy_default_port(value));
            }
            i += 2;
            continue;
        }
        if arg == "--doh-url" {
            if let Some(value) = raw_args.get(i + 1) {
                push_curl_endpoint(&mut endpoints, value, curl_doh_default_port(value));
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                if ch == 'x' {
                    if let Some(value) = raw_args.get(i + 1) {
                        push_curl_endpoint(&mut endpoints, value, curl_proxy_default_port(value));
                    }
                    i += 2;
                    continue;
                }
                i += if short_option_takes_arg("curl", ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if ch == 'x' {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        consumes_next = true;
                        if let Some(value) = raw_args.get(i + 1) {
                            push_curl_endpoint(
                                &mut endpoints,
                                value,
                                curl_proxy_default_port(value),
                            );
                        }
                    } else {
                        let value = rest.strip_prefix('=').unwrap_or(&rest);
                        push_curl_endpoint(&mut endpoints, value, curl_proxy_default_port(value));
                    }
                    break;
                }
                if short_option_takes_arg("curl", ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    endpoints
}

fn push_curl_dns_server_entries(servers: &mut Vec<String>, value: &str) {
    for entry in split_resolve_addresses(value) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (host, _) = super::targets::parse_host_port(entry);
        let host = host.trim_matches(['[', ']']);
        if super::targets::classify_host(host).is_some() {
            servers.push(entry.to_string());
        }
    }
}

pub(super) fn curl_dns_servers(raw_args: &[String]) -> Vec<String> {
    let value_flags = value_flags_for("curl");
    let mut servers = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some(value) = arg.strip_prefix("--dns-servers=") {
            push_curl_dns_server_entries(&mut servers, value);
            i += 1;
            continue;
        }
        if arg == "--dns-servers" {
            if let Some(value) = raw_args.get(i + 1) {
                push_curl_dns_server_entries(&mut servers, value);
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                i += if short_option_takes_arg("curl", ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if short_option_takes_arg("curl", ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    servers
}

pub(super) fn aria2c_proxy_endpoints(raw_args: &[String]) -> Vec<String> {
    const ARIA2C_PROXY_FLAGS: &[&str] = &[
        "--all-proxy",
        "--http-proxy",
        "--https-proxy",
        "--ftp-proxy",
    ];
    let value_flags = value_flags_for("aria2c");
    let mut endpoints = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if arg == "--" {
            break;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if ARIA2C_PROXY_FLAGS.contains(&flag) {
                if !value.is_empty() {
                    endpoints.push(value.to_string());
                }
                i += 1;
                continue;
            }
        }
        if ARIA2C_PROXY_FLAGS.contains(&arg.as_str()) {
            if let Some(value) = raw_args.get(i + 1) {
                if !value.is_empty() {
                    endpoints.push(value.clone());
                }
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && value_flags.contains(&arg.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                i += if short_option_takes_arg("aria2c", ch) {
                    2
                } else {
                    1
                };
                continue;
            }
            let mut chars = arg[1..].chars().peekable();
            let mut consumes_next = false;
            while let Some(ch) = chars.next() {
                if short_option_takes_arg("aria2c", ch) {
                    let rest: String = chars.collect();
                    consumes_next = rest.is_empty();
                    break;
                }
            }
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    endpoints
}

pub(super) fn docker_daemon_endpoint_port(raw: &str) -> Option<u16> {
    if let Some((scheme, _)) = super::targets::split_url_scheme(raw) {
        let (host, explicit_port) = super::targets::parse_url_host_port(raw)?;
        if super::targets::classify_host(&host).is_none() {
            return None;
        }
        if explicit_port.is_some() {
            return explicit_port;
        }
        if scheme.eq_ignore_ascii_case("ssh") {
            Some(22)
        } else if scheme.eq_ignore_ascii_case("http") {
            Some(80)
        } else if scheme.eq_ignore_ascii_case("https") {
            Some(443)
        } else {
            None
        }
    } else {
        let end = raw.find(['/', '?', '#']).unwrap_or(raw.len());
        let (host, port) = super::targets::parse_host_port(&raw[..end]);
        if super::targets::classify_host(&host).is_some() {
            port
        } else {
            None
        }
    }
}

fn strip_host_brackets(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let inner = rest.strip_suffix(']')?.trim();
        if inner.is_empty() {
            None
        } else {
            Some(inner)
        }
    } else if trimmed.is_empty() || trimmed.contains(['[', ']']) {
        None
    } else {
        Some(trimmed)
    }
}

fn split_resolve_addresses(raw: &str) -> Vec<&str> {
    let mut addresses = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                addresses.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    addresses.push(&raw[start..]);
    addresses
}

fn split_resolve_fields(spec: &str) -> Option<(&str, &str, &str)> {
    let mut depth = 0usize;
    let mut first_colon = None;
    for (idx, ch) in spec.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => {
                first_colon = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let first = first_colon?;
    let host = &spec[..first];
    let rest = &spec[first + 1..];
    let (port, addresses) = rest.split_once(':')?;
    Some((host, port, addresses))
}

pub(super) fn parse_curl_resolve(spec: &str) -> Option<(u16, Vec<String>)> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let (host, port, raw_addresses) = split_resolve_fields(spec)?;
    if host.trim().is_empty() {
        return None;
    }
    let port = port.trim().parse::<u16>().ok()?;
    let mut addresses = Vec::new();
    for raw in split_resolve_addresses(raw_addresses) {
        let Some(address) = strip_host_brackets(raw) else {
            continue;
        };
        if super::targets::classify_host(address).is_some() {
            addresses.push(address.to_string());
        }
    }
    if addresses.is_empty() {
        return None;
    }
    Some((port, addresses))
}

pub(super) fn parse_curl_connect_to(spec: &str) -> Option<(Option<String>, Option<u16>)> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let fields = super::ports::split_colon_fields(spec);
    if fields.len() != 4 {
        return None;
    }
    let port1 = fields[1].trim();
    if !port1.is_empty() && port1.parse::<u16>().is_err() {
        return None;
    }
    let port2_raw = fields[3].trim();
    let port2 = if port2_raw.is_empty() {
        None
    } else {
        Some(port2_raw.parse::<u16>().ok()?)
    };
    let host2_raw = fields[2].trim();
    let host2 = if host2_raw.is_empty() {
        None
    } else {
        let host = strip_host_brackets(host2_raw)?;
        if super::targets::classify_host(host).is_some() {
            Some(host.to_string())
        } else {
            return None;
        }
    };
    if host2.is_none() && port2.is_none() {
        return None;
    }
    Some((host2, port2))
}
