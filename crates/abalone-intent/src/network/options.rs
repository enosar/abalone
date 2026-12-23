//! Command option scanning and scheme defaults for network analysis.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use super::ports::{split_colon_fields, DOCKER_RUN_VALUE_FLAGS};

const DOCKER_BASIC_VALUE_FLAGS: &[&str] = &["-p", "--publish", "-v", "--volume", "-e", "--env"];

// BusyBox `httpd` option arity: `-i`, `-f` (foreground), and `-v` are
// Boolean, while `-c`/`-h`/`-p`/`-u`/`-r`/`-e`/`-d`/`-m`/`-M`/`-K` take
// values. `-C` (configuration directive), `-D` (macro definition), `-E`
// (error log), and `-k` (signal) take values in the GNU/BSD Apache-family
// spellings as well and do not conflict with the BusyBox foreground mode.
const HTTPD_VALUE_FLAGS: &[&str] = &[
    "-p", "-c", "-C", "-e", "-E", "-h", "-u", "-r", "-d", "-m", "-M", "-K", "-D", "-k",
];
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
        "run" | "create" | "exec" => DOCKER_RUN_VALUE_FLAGS,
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
            "--proxy1.0",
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
            "--rate",
            "--parallel-max",
            "--parallel-max-host",
            "--local-port",
            "--interface",
            "--dns-servers",
            "--dns-interface",
            "--dns-ipv4-addr",
            "--dns-ipv6-addr",
            "--noproxy",
            "--proto",
            "--proto-redir",
            "--proto-default",
            "--doh-url",
            "--unix-socket",
            "--abstract-unix-socket",
            "--ciphers",
            "--tls13-ciphers",
            "--proxy-ciphers",
            "--proxy-tls13-ciphers",
            "--curves",
            "--proxy-capath",
            "--crlfile",
            "--proxy-crlfile",
            "--tls-max",
            "--pinnedpubkey",
            "--proxy-pinnedpubkey",
            "--pubkey",
            "--engine",
            "--proxy-cacert",
            "--proxy-cert",
            "--proxy-cert-type",
            "--proxy-key",
            "--proxy-key-type",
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
            "--trace-config",
            "--stderr",
            "--output-dir",
            "--etag-save",
            "--etag-compare",
            "--create-file-mode",
            "--expect100-timeout",
            "--happy-eyeballs-timeout-ms",
            "--keepalive-time",
            "--keepalive-cnt",
            "--tftp-blksize",
            "--json",
            "--http-version",
            "--ech",
            "--egd-file",
            "--ftp-ssl-ccc-mode",
            "--httpsig-algo",
            "--httpsig-headers",
            "--httpsig-key",
            "--httpsig-keyid",
            "--ip-tos",
            "--ipfs-gateway",
            "--knownhosts",
            "--proxy-tlsauthtype",
            "--random-file",
            "--sasl-authzid",
            "--sigalgs",
            "--ssl-sessions",
            "--upload-flags",
            "--vlan-priority",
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
            "--http-passwd",
            "--ftp-user",
            "--ftp-password",
            "--proxy-user",
            "--proxy-password",
            "--proxy-passwd",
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
            "-l",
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
            "-a",
            "--auth",
            "-A",
            "--auth-type",
            "-p",
            "--print",
            "-P",
            "--history-print",
            "-s",
            "--style",
            "--pretty",
            "--raw",
            "--boundary",
            "--format-options",
            "--response-charset",
            "--response-mime",
            "--timeout",
            "--proxy",
            "--verify",
            "--cert",
            "--cert-key",
            "--cert-key-pass",
            "--proxy-cert",
            "--proxy-cert-key",
            "--proxy-cert-key-pass",
            "--ciphers",
            "--ssl",
            "--max-redirects",
            "--session",
            "--session-read-only",
            "--resolve",
            "--interface",
            "--unix-socket",
            "--http-version",
            "--generate",
        ],
        "ssh" | "mosh" => &[
            "-p", "-i", "-l", "-o", "-F", "-L", "-R", "-D", "-J", "-b", "-c", "-e", "-m", "-E",
            "-S", "-w", "-Q", "-W", "-B", "-I", "-O", "-P",
        ],
        "nc" | "ncat" | "netcat" => &[
            "-p", "-s", "-w", "-x", "-X", "-e", "-c", "-i", "-O", "-T", "-I", "-q",
        ],
        "ping" | "ping6" => &["-c", "-i", "-w", "-W", "-s", "-t", "-T", "-l", "-Q", "-p"],
        "dig" | "host" | "nslookup" => &["-p", "-P", "-t", "-c", "-b", "-q", "-x", "--query"],
        "dnsd" => &["-p", "-c", "-t", "-i"],
        "httpd" => HTTPD_VALUE_FLAGS,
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
        "jj" => &[
            "-R",
            "--repository",
            "--config",
            "--config-toml",
            "--config-file",
            "--at-operation",
            "--at-time",
            "--color",
        ],
        "svn" => &[
            "-r",
            "--revision",
            "-c",
            "--change",
            "-m",
            "--message",
            "-F",
            "--file",
            "--encoding",
            "--editor-cmd",
            "--targets",
            "--depth",
            "--set-depth",
            "--changelist",
            "--accept",
            "-l",
            "--limit",
            "-t",
            "--transaction",
            "-x",
            "--extensions",
            "--diff-cmd",
            "--diff3-cmd",
            "--old",
            "--new",
            "--with-revprop",
            "--strip",
            "--native-eol",
            "--search",
            "--search-and",
            "--show-item",
            "--username",
            "--password",
            "--config-dir",
            "--config-option",
            "--trust-server-cert-failures",
        ],
        _ => &[],
    }
}

pub(super) fn url_scheme_port(raw: &str) -> Option<u16> {
    let (scheme, _) = super::targets::split_url_scheme(raw)?;
    if super::targets::url_port_field_is_dynamic(raw) {
        return None;
    }
    protocol_default_port(scheme)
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
        "aria2c" => matches!(ch, 'o' | 'd' | 'i' | 's' | 'x' | 'j' | 'l'),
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
                | 'B'
                | 'I'
                | 'O'
                | 'P'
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
        "httpd" => HTTPD_VALUE_FLAGS
            .iter()
            .any(|flag| flag.len() == 2 && flag.ends_with(ch)),
        "dnsd" => matches!(ch, 'p' | 'c' | 't' | 'i'),
        "http" | "https" | "xh" => matches!(ch, 'o' | 'a' | 'A' | 'p' | 'P' | 's'),
        "rsync" | "rclone" => matches!(ch, 'e' | 'f' | 'T' | 'B'),
        _ => false,
    }
}

pub(super) fn is_http_tool(name: &str) -> bool {
    matches!(name, "http" | "https" | "xh")
}

pub(super) fn is_http_method_token(arg: &str) -> bool {
    !arg.is_empty() && arg.bytes().all(|byte| byte.is_ascii_alphabetic())
}

const WGET_LONG_OPTIONS: &[(&str, bool)] = &[
    ("accept", true),
    ("accept-regex", true),
    ("adjust-extension", false),
    ("append-output", true),
    ("ask-password", false),
    ("auth-no-challenge", false),
    ("background", false),
    ("backup-converted", false),
    ("backups", false),
    ("base", true),
    ("bind-address", true),
    ("body-data", true),
    ("body-file", true),
    ("ca-certificate", true),
    ("ca-directory", true),
    ("certificate", true),
    ("certificate-type", true),
    ("ciphers", true),
    ("compression", true),
    ("config", true),
    ("connect-timeout", true),
    ("content-disposition", false),
    ("content-on-error", false),
    ("continue", false),
    ("convert-file-only", false),
    ("convert-links", false),
    ("crl-file", true),
    ("cut-dirs", true),
    ("debug", false),
    ("default-page", true),
    ("delete-after", false),
    ("directory-prefix", true),
    ("dns-timeout", true),
    ("domains", true),
    ("exclude-directories", true),
    ("exclude-domains", true),
    ("execute", true),
    ("follow-ftp", false),
    ("follow-tags", true),
    ("force-directories", false),
    ("force-html", false),
    ("ftp-password", true),
    ("ftp-user", true),
    ("ftps-clear-data-connection", false),
    ("ftps-fallback-to-ftp", false),
    ("ftps-implicit", false),
    ("ftps-resume-ssl", false),
    ("header", true),
    ("help", false),
    ("hsts-file", true),
    ("http-password", true),
    ("http-passwd", true),
    ("http-user", true),
    ("https-only", false),
    ("ignore-case", false),
    ("ignore-length", false),
    ("ignore-tags", true),
    ("include-directories", true),
    ("inet4-only", false),
    ("inet6-only", false),
    ("input-file", true),
    ("keep-session-cookies", false),
    ("level", true),
    ("limit-rate", true),
    ("load-cookies", true),
    ("local-encoding", true),
    ("max-redirect", true),
    ("method", true),
    ("mirror", false),
    ("no-cache", false),
    ("no-check-certificate", false),
    ("no-clobber", false),
    ("no-config", false),
    ("no-cookies", false),
    ("no-directories", false),
    ("no-dns-cache", false),
    ("no-glob", false),
    ("no-host-directories", false),
    ("no-hsts", false),
    ("no-http-keep-alive", false),
    ("no-if-modified-since", false),
    ("no-iri", false),
    ("no-netrc", false),
    ("no-parent", false),
    ("no-passive-ftp", false),
    ("no-proxy", false),
    ("no-remove-listing", false),
    ("no-spider", false),
    ("no-use-server-timestamps", false),
    ("no-verbose", false),
    ("no-warc-compression", false),
    ("no-warc-digests", false),
    ("no-warc-keep-log", false),
    ("output-document", true),
    ("output-file", true),
    ("page-requisites", false),
    ("passive-ftp", false),
    ("password", true),
    ("pinnedpubkey", true),
    ("post-data", true),
    ("post-file", true),
    ("prefer-family", true),
    ("preserve-permissions", false),
    ("private-key", true),
    ("private-key-type", true),
    ("progress", true),
    ("protocol-directories", false),
    ("proxy-password", true),
    ("proxy-passwd", true),
    ("proxy-user", true),
    ("quiet", false),
    ("quota", true),
    ("random-file", true),
    ("random-wait", false),
    ("read-timeout", true),
    ("recursive", false),
    ("referer", true),
    ("regex-type", true),
    ("reject", true),
    ("reject-regex", true),
    ("rejected-log", true),
    ("relative", false),
    ("remote-encoding", true),
    ("report-speed", true),
    ("restrict-file-names", true),
    ("retr-symlinks", false),
    ("retry-connrefused", false),
    ("retry-on-host-error", false),
    ("retry-on-http-error", true),
    ("save-cookies", true),
    ("save-headers", false),
    ("secure-protocol", true),
    ("server-response", false),
    ("show-progress", false),
    ("span-hosts", false),
    ("spider", false),
    ("start-pos", true),
    ("strict-comments", false),
    ("timeout", true),
    ("timestamping", false),
    ("tries", true),
    ("trust-server-names", false),
    ("unlink", false),
    ("use-askpass", true),
    ("user", true),
    ("user-agent", true),
    ("verbose", false),
    ("version", false),
    ("wait", true),
    ("waitretry", true),
    ("warc-cdx", false),
    ("warc-dedup", true),
    ("warc-file", true),
    ("warc-header", true),
    ("warc-max-size", true),
    ("warc-tempdir", true),
    ("xattr", false),
];

pub(crate) fn wget_long_option_takes_value(flag: &str) -> Option<bool> {
    if let Some(&(_, takes_value)) = WGET_LONG_OPTIONS.iter().find(|(name, _)| *name == flag) {
        return Some(takes_value);
    }
    let mut matched = None;
    for &(name, takes_value) in WGET_LONG_OPTIONS {
        if name.starts_with(flag) {
            if matched.is_some() {
                return None;
            }
            matched = Some(takes_value);
        }
    }
    matched
}

/// Canonicalize a curl `--expand-<option>` argument to its underlying
/// `--<option>` spelling while preserving any inline `=value` suffix.
pub(crate) fn canonical_curl_option(arg: &str) -> Cow<'_, str> {
    let Some(rest) = arg.strip_prefix("--expand-") else {
        return Cow::Borrowed(arg);
    };
    let (flag, inline_value) = match rest.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (rest, None),
    };
    if flag.is_empty() {
        return Cow::Borrowed(arg);
    }
    match inline_value {
        Some(value) => Cow::Owned(format!("--{flag}={value}")),
        None => Cow::Owned(format!("--{flag}")),
    }
}

const CURL_VARIABLE_MAX_VALUE_BYTES: usize = 64 * 1024;
const CURL_EXPANSION_MAX_ITERATIONS: usize = 1024;
const CURL_EXPANSION_MAX_WORK_BYTES: usize = 4 * 1024 * 1024;
const CURL_EXPANSION_OVERFLOW_MARKER: &str = "{{curl-expansion-overflow}}";
const CURL_UNRESOLVED_PATH: &str = "/unresolved-curl-expansion";
const CURL_OVERFLOW_PREFIX_BYTES: usize = 4096;
const CURL_OVERFLOW_RECOVERY_MAX_BYTES: usize = 128 * 1024;

/// Static curl variables assigned with `--variable name=value`.
///
/// Only literal `name=value` assignments are resolved. Assignments backed by
/// the environment, a file, a heredoc, or shell expansion are treated as
/// unresolved and invalidate any previous static value so effect-bearing
/// expansions fail closed. This mirrors the minimal parser in
/// `intent::options`; both scanners must resolve the same subset.
#[derive(Default)]
struct CurlVariables {
    values: HashMap<String, String>,
    work: Cell<usize>,
    recovery: Cell<usize>,
}

struct CurlExpansion {
    value: String,
    unresolved: bool,
    known_authority: Option<String>,
    /// Bounded expanded text accumulated before an expansion overflow, plus a
    /// bounded prefix of the rejected chunk for delimiter-aware recovery.
    expanded_prefix: Option<String>,
}

impl CurlVariables {
    fn observe(&mut self, assignment: &str, expanded: bool) {
        let stripped = assignment.strip_prefix('%').unwrap_or(assignment);
        let name_end = curl_variable_name_end(stripped);
        let raw_name = &stripped[..name_end];
        let suffix = &stripped[name_end..];
        let resolved_name = if raw_name.contains("{{") {
            let name_expansion = self.resolve(raw_name);
            if name_expansion.unresolved {
                // The assignment target is not statically known; drop every
                // previously known binding so stale destinations cannot survive.
                // Replace storage so retained capacity cannot amplify repeated
                // assignments into quadratic work.
                self.values = HashMap::new();
                return;
            }
            if name_expansion.value.is_empty() {
                self.values = HashMap::new();
                return;
            }
            Some(name_expansion.value)
        } else {
            None
        };
        let effective_name = resolved_name.as_deref().unwrap_or(raw_name);
        if effective_name.is_empty() {
            return;
        }
        // `effective_name` can itself be a whole resolved assignment (for
        // example `{{def}}` expanding to `url=https://[2001:db8::1]/report[0]`).
        // Defer range detection until the assignment has been split at its
        // earliest `=`/`@`/`<<` separator so brackets in the value are not
        // mistaken for a ranged variable name.
        let normalized;
        let assignment = if resolved_name.is_some() {
            let prefix = if assignment.starts_with('%') { "%" } else { "" };
            normalized = format!("{prefix}{effective_name}{suffix}");
            normalized.as_str()
        } else {
            assignment
        };
        let resolved;
        let assignment = if expanded {
            let expansion = self.resolve(assignment);
            if expansion.unresolved {
                if let Some(name) = curl_variable_assignment_name(assignment) {
                    self.invalidate_name(name);
                }
                return;
            }
            resolved = expansion.value;
            resolved.as_str()
        } else {
            assignment
        };
        if let Some((name, value)) = static_curl_variable(assignment) {
            if let Some(base) = curl_variable_ranged_base(name) {
                self.invalidate_name(name);
                if base != name {
                    self.values.remove(base);
                }
            } else {
                self.values.insert(name.to_string(), value.to_string());
            }
        } else if let Some(name) = curl_variable_assignment_name(assignment) {
            self.invalidate_name(name);
        }
    }

    fn invalidate_name(&mut self, name: &str) {
        self.values.remove(name);
        if let Some(base) = curl_variable_ranged_base(name) {
            self.values.remove(base);
        }
    }

    fn resolve(&self, input: &str) -> CurlExpansion {
        let mut out = String::with_capacity(input.len().min(CURL_VARIABLE_MAX_VALUE_BYTES));
        let mut unresolved = false;
        let mut rest = input;
        let mut iterations = 0usize;
        while let Some(open) = rest.find("{{") {
            if open > 0 {
                let literal = &rest[..open];
                if !self.append_expansion(&mut out, literal) {
                    return self.overflow(out, literal);
                }
            }
            if iterations >= CURL_EXPANSION_MAX_ITERATIONS {
                return self.overflow(out, &rest[open..]);
            }
            iterations += 1;
            let after_open = &rest[open + 2..];
            let Some(close) = after_open.find("}}") else {
                let remainder = &rest[open..];
                if !self.charge_work(after_open.len()) {
                    return self.overflow(out, remainder);
                }
                if !self.append_expansion(&mut out, remainder) {
                    return self.overflow(out, remainder);
                }
                rest = "";
                break;
            };
            let expression = &after_open[..close];
            let resolved = match expression.split_once(':') {
                Some((name, transforms)) if curl_variable_transforms_are_trims(transforms) => {
                    self.values.get(name).map(|source| (source, true))
                }
                Some(_) => None,
                None => self.values.get(expression).map(|source| (source, false)),
            };
            if let Some((source, trim)) = resolved {
                if !self.charge_work(source.len()) {
                    return self.overflow(out, source);
                }
                // `trim` is idempotent, so a supported chain of `trim`
                // transformations composes to a single trim without rescanning
                // the source for every chain segment.
                let value = if trim {
                    curl_trim_ascii_whitespace(source)
                } else {
                    source.as_str()
                };
                if !self.append_expansion(&mut out, value) {
                    return self.overflow(out, value);
                }
            } else {
                unresolved = true;
                if !self.append_expansion(&mut out, "{{") {
                    return self.overflow(out, "{{");
                }
                if !self.append_expansion(&mut out, expression) {
                    return self.overflow(out, expression);
                }
                if !self.append_expansion(&mut out, "}}") {
                    return self.overflow(out, "}}");
                }
            }
            rest = &after_open[close + 2..];
        }
        if !self.append_expansion(&mut out, rest) {
            return self.overflow(out, rest);
        }
        if out.contains("{{") {
            unresolved = true;
        }
        CurlExpansion {
            value: out,
            unresolved,
            known_authority: None,
            expanded_prefix: None,
        }
    }

    fn overflow(&self, partial: String, rejected: &str) -> CurlExpansion {
        let rejected_prefix = curl_bounded_overflow_prefix(rejected);
        if !self.charge_recovery(partial.len().saturating_add(rejected_prefix.len())) {
            return CurlExpansion {
                value: CURL_EXPANSION_OVERFLOW_MARKER.to_string(),
                unresolved: true,
                known_authority: None,
                expanded_prefix: None,
            };
        }
        let known_authority = curl_overflow_known_authority(&partial, rejected_prefix);
        let expanded_prefix = if partial.is_empty() && rejected_prefix.is_empty() {
            None
        } else {
            let mut prefix = partial;
            prefix.push_str(rejected_prefix);
            Some(prefix)
        };
        CurlExpansion {
            value: CURL_EXPANSION_OVERFLOW_MARKER.to_string(),
            unresolved: true,
            known_authority,
            expanded_prefix,
        }
    }

    fn charge_recovery(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let Some(next_recovery) = self.recovery.get().checked_add(bytes) else {
            return false;
        };
        if next_recovery > CURL_OVERFLOW_RECOVERY_MAX_BYTES {
            return false;
        }
        if !crate::budget::consume_synthesis_budget(bytes) {
            return false;
        }
        self.recovery.set(next_recovery);
        true
    }

    fn charge_work(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let Some(next_work) = self.work.get().checked_add(bytes) else {
            return false;
        };
        if next_work > CURL_EXPANSION_MAX_WORK_BYTES {
            return false;
        }
        if !crate::budget::consume_synthesis_budget(bytes) {
            return false;
        }
        self.work.set(next_work);
        true
    }

    fn append_expansion(&self, out: &mut String, text: &str) -> bool {
        if text.is_empty() {
            return true;
        }
        let Some(new_len) = out.len().checked_add(text.len()) else {
            return false;
        };
        if new_len > CURL_VARIABLE_MAX_VALUE_BYTES {
            return false;
        }
        if !self.charge_work(text.len()) {
            return false;
        }
        out.push_str(text);
        true
    }
}

fn static_curl_variable(assignment: &str) -> Option<(&str, &str)> {
    let (name, value) = assignment.split_once('=')?;
    if name.is_empty()
        || name.starts_with('%')
        || name.contains(['@', '<'])
        || value.len() > CURL_VARIABLE_MAX_VALUE_BYTES
        || value.contains(['$', '`'])
    {
        return None;
    }
    Some((name, value))
}

fn curl_variable_name_end(assignment: &str) -> usize {
    [
        assignment.find('='),
        assignment.find('@'),
        assignment.find("<<"),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(assignment.len())
}

fn curl_variable_assignment_name(assignment: &str) -> Option<&str> {
    let assignment = assignment.strip_prefix('%').unwrap_or(assignment);
    let name = &assignment[..curl_variable_name_end(assignment)];
    (!name.is_empty()).then_some(name)
}

fn curl_variable_transforms_are_trims(transforms: &str) -> bool {
    !transforms.is_empty() && transforms.split(',').all(|transform| transform == "trim")
}

/// Curl's `trim` transformation uses C-locale `isspace`: only ASCII
/// space/tab/newline/vertical-tab/form-feed/carriage-return are trimmed.
fn curl_trim_ascii_whitespace(value: &str) -> &str {
    value.trim_matches(|ch: char| matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r'))
}

fn curl_variable_ranged_base(name: &str) -> Option<&str> {
    let open = name.find('[')?;
    let base = &name[..open];
    if base.is_empty() || !name.ends_with(']') {
        return None;
    }
    Some(base)
}

fn curl_option_parts(arg: &str) -> Option<(&str, Option<&str>, bool)> {
    let (flag, inline_value) = match arg.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (arg, None),
    };
    let rest = flag.strip_prefix("--")?;
    let (name, expanded) = match rest.strip_prefix("expand-") {
        Some(name) => (name, true),
        None => (rest, false),
    };
    if name.is_empty() {
        return None;
    }
    Some((name, inline_value, expanded))
}

fn curl_option_expanded(arg: &str) -> bool {
    curl_option_parts(arg).is_some_and(|(_, _, expanded)| expanded)
}

fn observe_curl_variables(
    variables: &mut CurlVariables,
    raw_args: &[String],
    index: &mut usize,
    raw_arg: &str,
) -> bool {
    let Some((name, inline_value, expanded)) = curl_option_parts(raw_arg) else {
        return false;
    };
    if name != "variable" {
        return false;
    }
    let (value, consumed) = match inline_value {
        Some(value) => (Some(value), 1),
        None => (raw_args.get(*index + 1).map(String::as_str), 2),
    };
    if let Some(value) = value {
        variables.observe(value, expanded);
    }
    *index += consumed;
    true
}

fn resolve_curl_value(value: &str, expanded: bool, variables: &CurlVariables) -> CurlExpansion {
    if expanded {
        variables.resolve(value)
    } else {
        CurlExpansion {
            value: value.to_string(),
            unresolved: false,
            known_authority: None,
            expanded_prefix: None,
        }
    }
}

/// Normalize curl's accepted one-, two-, or three-slash URL separators for
/// curl-specific authority recovery. Canonical two-slash URLs are returned
/// unchanged.
fn curl_normalized_url(value: &str) -> Cow<'_, str> {
    super::normalize_curl_url(value).map_or(Cow::Borrowed(value), Cow::Owned)
}

/// A syntactically valid placeholder for an unresolved expanded value. Using
/// `.invalid` keeps the target conservative while still making it visible to
/// policy and action reporting instead of silently dropping the effect.
fn curl_fail_closed_target(value: &str) -> String {
    let normalized = curl_normalized_url(value);
    let scheme =
        super::targets::split_url_scheme(normalized.as_ref()).map_or("http", |(scheme, _)| scheme);
    format!("{scheme}://unknown.invalid{CURL_UNRESOLVED_PATH}")
}

/// Split a URL authority's userinfo at the last `@` that is not part of an
/// unresolved `{{...}}` placeholder. Returns the host portion and the userinfo
/// prefix when present so recovered destinations can omit credentials.
fn authority_host_part(authority: &str) -> (&str, Option<&str>) {
    let bytes = authority.as_bytes();
    let mut depth = 0usize;
    let mut last_at = None;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' if bytes.get(index + 1) == Some(&b'{') => {
                depth += 1;
                index += 2;
                continue;
            }
            b'}' if bytes.get(index + 1) == Some(&b'}') && depth > 0 => {
                depth -= 1;
                index += 2;
                continue;
            }
            b'@' if depth == 0 => last_at = Some(index),
            _ => {}
        }
        index += 1;
    }
    match last_at {
        Some(index) => (&authority[index + 1..], Some(&authority[..index])),
        None => (authority, None),
    }
}

/// Parse the static host portion of a URL authority independently of an
/// unresolved port field. Returns the host display text (bracketed for IPv6)
/// and any statically known port; a trailing empty explicit port marker or a
/// port containing placeholder syntax yields `None` for the port while
/// preserving the validated host. Malformed nonempty ports still reject the
/// authority.
fn static_authority_host_port(authority: &str) -> Option<(String, Option<u16>)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }
    if super::targets::parse_ip_literal(authority).is_some() {
        return Some((authority.to_string(), None));
    }
    let (host, port_field) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port_field = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (format!("[{host}]"), port_field)
    } else {
        let bytes = authority.as_bytes();
        let mut depth = 0usize;
        let mut colon = None;
        let mut index = 0usize;
        while index < bytes.len() {
            match bytes[index] {
                b'{' if bytes.get(index + 1) == Some(&b'{') => {
                    depth += 1;
                    index += 2;
                    continue;
                }
                b'}' if bytes.get(index + 1) == Some(&b'}') && depth > 0 => {
                    depth -= 1;
                    index += 2;
                    continue;
                }
                b':' if depth == 0 => {
                    colon = Some(index);
                    break;
                }
                _ => {}
            }
            index += 1;
        }
        match colon {
            Some(index) => (
                authority[..index].to_string(),
                Some(&authority[index + 1..]),
            ),
            None => (authority.to_string(), None),
        }
    };
    let host_clean = host.trim_matches(['[', ']']);
    if host_clean.is_empty() || host_clean.contains("{{") || host_clean.contains("}}") {
        return None;
    }
    super::targets::classify_host(host_clean)?;
    let port = match port_field {
        None | Some("") => None,
        Some(field) if field.contains("{{") || field.contains("}}") => None,
        Some(field) => Some(field.parse::<u16>().ok()?),
    };
    Some((host, port))
}

fn format_static_authority_host_port(host: &str, port: Option<u16>) -> String {
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

/// Preserve a static `scheme://authority` prefix from a partially expanded
/// value while its path/query contains an unresolved placeholder. The known
/// host and any static port stay visible next to an explicit unresolved
/// marker. Userinfo is split off and omitted so unresolved userinfo
/// placeholders or credentials are never exposed, while a static `host:port`
/// after the delimiter is kept. An unresolved port leaves the validated host
/// visible without copying placeholder text. A scheme-less value keeps its
/// validated authority when it is terminated by a path/query/fragment
/// delimiter, when unresolved userinfo precedes a complete static
/// `host:port` authority, or, for a complete operand, when the host is
/// independently validated despite an unresolved port.
fn curl_static_partial_target(value: &str) -> Option<String> {
    curl_static_partial_target_inner(value, true)
}

/// Recover a scheme-less authority that ends with an empty explicit port
/// marker before a path/query/fragment delimiter. Without this check,
/// `repo.example:/{{missing}}` would be normalized as a one-slash URL whose
/// scheme is `repo.example`, losing the known host. Host-like validation keeps
/// genuine one-slash schemes such as `https:/{{missing}}` from being mistaken
/// for hosts.
pub(super) fn curl_schemeless_empty_port_host(value: &str) -> Option<String> {
    let end = value.find(['/', '?', '#']).unwrap_or(value.len());
    let authority = &value[..end];
    if !authority.ends_with(':') {
        return None;
    }
    let (host_part, _) = authority_host_part(authority);
    let without_port = host_part.strip_suffix(':')?;
    let host_like = without_port.contains('.')
        || without_port.eq_ignore_ascii_case("localhost")
        || super::targets::parse_ip_literal(without_port).is_some();
    if !host_like {
        return None;
    }
    let (host, port) = static_authority_host_port(host_part)?;
    if port.is_some() {
        return None;
    }
    Some(format_static_authority_host_port(&host, port))
}

fn curl_schemeless_empty_port_target(value: &str, complete: bool) -> Option<String> {
    let delimiter = value.find(['/', '?', '#']);
    if delimiter.is_none() && !complete {
        return None;
    }
    let authority = curl_schemeless_empty_port_host(value)?;
    Some(format!("{authority}{CURL_UNRESOLVED_PATH}"))
}

fn curl_static_partial_target_inner(value: &str, complete: bool) -> Option<String> {
    let original = value;
    if let Some(target) = curl_schemeless_empty_port_target(original, complete) {
        return Some(target);
    }
    let normalized = curl_normalized_url(value);
    let value = normalized.as_ref();
    if let Some((scheme, rest)) = super::targets::split_url_scheme(value) {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        if !authority.is_empty() {
            let (host_part, _) = authority_host_part(authority);
            if let Some((host, port)) = static_authority_host_port(host_part) {
                let authority = format_static_authority_host_port(&host, port);
                let target = format!("{scheme}://{authority}{CURL_UNRESOLVED_PATH}");
                if let Some((host, _)) = super::targets::parse_url_host_port(&target) {
                    if super::targets::classify_host(&host).is_some() {
                        return Some(target);
                    }
                }
            }
        }
        return curl_schemeless_empty_port_target(original, complete);
    }
    if let Some(target) = curl_schemeless_empty_port_target(original, complete) {
        return Some(target);
    }
    let delimiter = value.find(['/', '?', '#']);
    let end = delimiter.unwrap_or(value.len());
    let authority = &value[..end];
    if authority.is_empty() {
        return None;
    }
    // Match the destination collector: strip userinfo from a scheme-less
    // authority before validating the host, while omitting it from the
    // reported target. Without a path delimiter, only unresolved userinfo or a
    // complete operand leaves a complete static host (and recoverable port)
    // behind; prefixes from tainted partial expansions remain rejected.
    let (host_part, userinfo) = authority_host_part(authority);
    let unresolved_userinfo = userinfo.is_some_and(|user| user.contains("{{"));
    if delimiter.is_none() && !complete && !unresolved_userinfo {
        return None;
    }
    let (host, port) = static_authority_host_port(host_part)?;
    let authority = format_static_authority_host_port(&host, port);
    Some(format!("{authority}{CURL_UNRESOLVED_PATH}"))
}

/// Extract a static authority from a prefix emitted before an expansion
/// overflow. The authority must be terminated by a path/query/fragment
/// delimiter so a partially expanded authority is never mistaken for static.
fn curl_static_partial_prefix_target(prefix: &str) -> Option<String> {
    let original = prefix;
    if let Some(target) = curl_schemeless_empty_port_target(original, false) {
        return Some(target);
    }
    let normalized = curl_normalized_url(prefix);
    let prefix = normalized.as_ref();
    if let Some((_, rest)) = super::targets::split_url_scheme(prefix) {
        if rest.find(['/', '?', '#']).is_none() {
            return curl_schemeless_empty_port_target(original, false);
        }
    }
    curl_static_partial_target_inner(prefix, false)
}

fn curl_bounded_overflow_prefix(rejected: &str) -> &str {
    if rejected.is_empty() {
        return rejected;
    }
    let mut end = rejected.len().min(CURL_OVERFLOW_PREFIX_BYTES);
    while end > 0 && !rejected.is_char_boundary(end) {
        end -= 1;
    }
    &rejected[..end]
}

/// Recover the authority from an overflowed expansion. The delimiter that
/// ends the authority may have been in the rejected chunk (for example the
/// `/` after `https://{{host}}`), or the rejected substitution itself may
/// start with `host:port/`. Inspect a bounded prefix of the rejected text so
/// authority recovery stays cheap and never treats an unterminated authority
/// as static.
fn curl_overflow_known_authority(partial: &str, rejected_prefix: &str) -> Option<String> {
    if let Some(known) = curl_static_partial_prefix_target(partial) {
        return Some(known);
    }
    if rejected_prefix.is_empty() {
        return None;
    }
    let mut combined = String::with_capacity(partial.len() + rejected_prefix.len());
    combined.push_str(partial);
    combined.push_str(rejected_prefix);
    curl_static_partial_prefix_target(&combined)
}

/// Expand a value into one or more fail-closed destination targets. When an
/// unresolved placeholder leaves a static scheme and authority intact, return
/// both that known target and the generic unknown marker so callers retain the
/// blocked host/port evidence without losing the unresolved effect.
fn curl_resolved_targets(resolved: &CurlExpansion, source: &str) -> Vec<String> {
    if !resolved.unresolved {
        return vec![resolved.value.clone()];
    }
    let fallback = curl_fail_closed_target(&resolved.value);
    match resolved
        .known_authority
        .clone()
        .or_else(|| curl_static_partial_target(&resolved.value))
        .or_else(|| curl_static_partial_target(source))
    {
        Some(known) => vec![known, fallback],
        None => vec![fallback],
    }
}

/// `curl --url @file` and `--url @-` load an unknown URL list whose contents
/// are unavailable to static analysis.
fn is_curl_url_list_operand(value: &str) -> bool {
    value.starts_with('@') && value.len() > 1
}

/// Return destination targets for a curl URL option operand, keeping the
/// unresolved fail-closed marker for external URL lists (`@file`/`@-`).
fn curl_url_operand_targets(resolved: &CurlExpansion, source: &str) -> Vec<String> {
    if is_curl_url_list_operand(&resolved.value) {
        return vec![curl_fail_closed_target(&resolved.value)];
    }
    curl_resolved_targets(resolved, source)
}

pub(crate) fn long_option_takes_value(name: &str, value_flags: &[&str], arg: &str) -> bool {
    if arg.contains('=') {
        return false;
    }
    let Some(flag) = arg.strip_prefix("--") else {
        return false;
    };
    if flag.is_empty() {
        return false;
    }
    let canonical: Cow<'_, str> = if name == "curl" {
        canonical_curl_option(arg)
    } else {
        Cow::Borrowed(arg)
    };
    if value_flags.contains(&canonical.as_ref()) {
        return true;
    }
    if name == "curl" && flag.starts_with("expand-") {
        return true;
    }
    if matches!(name, "wget" | "wget2") {
        return wget_long_option_takes_value(flag).unwrap_or(false);
    }
    false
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

enum CurlShortClusterEnd<'a> {
    /// The cluster ended without a separator or value-taking option.
    End,
    /// A `:` transfer separator ended the cluster; trailing characters are ignored.
    Separator,
    /// A value-taking short option stopped the cluster at `flag`; `rest` is its inline value.
    Value { flag: char, rest: &'a str },
}

/// Split a curl short-option cluster at the first `:` transfer separator or
/// value-taking option. A `:` ends the cluster immediately, ignoring any
/// remaining characters, while an option seen first consumes the remaining
/// characters as its inline value.
fn curl_short_cluster_end(arg: &str) -> CurlShortClusterEnd<'_> {
    let rest = arg.strip_prefix('-').unwrap_or(arg);
    for (index, ch) in rest.char_indices() {
        if ch == ':' {
            return CurlShortClusterEnd::Separator;
        }
        if short_option_takes_arg("curl", ch) {
            return CurlShortClusterEnd::Value {
                flag: ch,
                rest: &rest[index + ch.len_utf8()..],
            };
        }
    }
    CurlShortClusterEnd::End
}

/// Walk a curl short-option cluster, calling `on_separator` when a `:`
/// transfer separator is encountered before any value-taking option consumes
/// the remainder of the argument. Curl stops parsing the cluster at that
/// separator, ignoring any remaining characters and consuming no next
/// argument. Returns whether the cluster consumes the following argument as
/// its option value.
pub(super) fn walk_curl_short_cluster(arg: &str, on_separator: &mut dyn FnMut()) -> bool {
    match curl_short_cluster_end(arg) {
        CurlShortClusterEnd::Separator => {
            on_separator();
            false
        }
        CurlShortClusterEnd::Value { rest, .. } => rest.is_empty(),
        CurlShortClusterEnd::End => false,
    }
}

fn normalize_package_transport_protocol(protocol: &str) -> &str {
    if protocol.eq_ignore_ascii_case("git+ssh") || protocol.eq_ignore_ascii_case("ssh+git") {
        "ssh"
    } else if protocol.eq_ignore_ascii_case("git+https") {
        "https"
    } else if protocol.eq_ignore_ascii_case("git+http") {
        "http"
    } else if protocol.eq_ignore_ascii_case("git+file") {
        "file"
    } else {
        protocol
    }
}

fn protocol_default_port(protocol: &str) -> Option<u16> {
    let protocol = protocol.trim();
    let protocol = normalize_package_transport_protocol(protocol);
    if protocol.eq_ignore_ascii_case("http") || protocol.eq_ignore_ascii_case("ws") {
        Some(80)
    } else if protocol.eq_ignore_ascii_case("https") || protocol.eq_ignore_ascii_case("wss") {
        Some(443)
    } else if protocol.eq_ignore_ascii_case("ftp") {
        Some(21)
    } else if protocol.eq_ignore_ascii_case("ftps") {
        Some(990)
    } else if protocol.eq_ignore_ascii_case("ssh")
        || protocol.eq_ignore_ascii_case("scp")
        || protocol.eq_ignore_ascii_case("sftp")
    {
        Some(22)
    } else if protocol.eq_ignore_ascii_case("git") {
        Some(9418)
    } else if protocol.eq_ignore_ascii_case("tftp") {
        Some(69)
    } else if protocol.eq_ignore_ascii_case("telnet") {
        Some(23)
    } else if protocol.eq_ignore_ascii_case("gopher") || protocol.eq_ignore_ascii_case("gophers") {
        Some(70)
    } else if protocol.eq_ignore_ascii_case("dict") {
        Some(2628)
    } else if protocol.eq_ignore_ascii_case("ldap") {
        Some(389)
    } else if protocol.eq_ignore_ascii_case("ldaps") {
        Some(636)
    } else if protocol.eq_ignore_ascii_case("imap") {
        Some(143)
    } else if protocol.eq_ignore_ascii_case("imaps") {
        Some(993)
    } else if protocol.eq_ignore_ascii_case("pop3") {
        Some(110)
    } else if protocol.eq_ignore_ascii_case("pop3s") {
        Some(995)
    } else if protocol.eq_ignore_ascii_case("smtp") {
        Some(25)
    } else if protocol.eq_ignore_ascii_case("smtps") {
        Some(465)
    } else if protocol.eq_ignore_ascii_case("nntp") {
        Some(119)
    } else if protocol.eq_ignore_ascii_case("rsync") {
        Some(873)
    } else if protocol.eq_ignore_ascii_case("smb") || protocol.eq_ignore_ascii_case("smbs") {
        Some(445)
    } else if protocol.eq_ignore_ascii_case("rtsp") {
        Some(554)
    } else if protocol.eq_ignore_ascii_case("mqtt") {
        Some(1883)
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum CurlProtoDefaultState {
    #[default]
    Absent,
    Port(u16),
    Unresolved,
}

impl CurlProtoDefaultState {
    pub(super) fn port(self) -> Option<u16> {
        match self {
            Self::Port(port) => Some(port),
            Self::Absent | Self::Unresolved => None,
        }
    }

    pub(super) fn is_unresolved(self) -> bool {
        matches!(self, Self::Unresolved)
    }
}

fn curl_proto_default_state(resolved: &CurlExpansion) -> CurlProtoDefaultState {
    let value = resolved.value.trim();
    if resolved.unresolved || curl_value_has_dynamic_marker(value) {
        return CurlProtoDefaultState::Unresolved;
    }
    match protocol_default_port(value) {
        Some(port) => CurlProtoDefaultState::Port(port),
        None => CurlProtoDefaultState::Unresolved,
    }
}

fn flush_curl_destinations(
    pending: &mut Vec<String>,
    proto_default: CurlProtoDefaultState,
    out: &mut Vec<(String, CurlProtoDefaultState)>,
) {
    for value in pending.drain(..) {
        out.push((value, proto_default));
    }
}

/// Walk all curl arguments once, carrying `--variable` state across `--next`
/// and `-:` segment separators while resetting transfer-local `--proto-default`
/// state per segment. Returns each `--url`/`--expand-url` destination together
/// with its transfer segment's protocol default state.
pub(super) fn curl_destination_entries(
    raw_args: &[String],
) -> Vec<(String, CurlProtoDefaultState)> {
    let value_flags = value_flags_for("curl");
    let mut out = Vec::new();
    let mut pending = Vec::new();
    let mut variables = CurlVariables::default();
    let mut proto_default = CurlProtoDefaultState::Absent;
    let mut i = 0;
    while i < raw_args.len() {
        let raw_arg = &raw_args[i];
        let canonical = canonical_curl_option(raw_arg);
        let arg = canonical.as_ref();
        if arg == "--" {
            break;
        }
        if observe_curl_variables(&mut variables, raw_args, &mut i, raw_arg) {
            continue;
        }
        if arg == "--next" || arg == "-:" {
            flush_curl_destinations(&mut pending, proto_default, &mut out);
            proto_default = CurlProtoDefaultState::Absent;
            i += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--proto-default=") {
            let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
            proto_default = curl_proto_default_state(&resolved);
            i += 1;
            continue;
        }
        if arg == "--proto-default" {
            if let Some(value) = raw_args.get(i + 1) {
                let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
                proto_default = curl_proto_default_state(&resolved);
            }
            i += 2;
            continue;
        }
        if arg == "--url" {
            if let Some(value) = raw_args.get(i + 1) {
                let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
                pending.extend(curl_url_operand_targets(&resolved, value));
            }
            i += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--url=") {
            let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
            pending.extend(curl_url_operand_targets(&resolved, value));
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            if long_option_takes_value("curl", value_flags, raw_arg) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let consumes_next = walk_curl_short_cluster(arg, &mut || {
                flush_curl_destinations(&mut pending, proto_default, &mut out);
                proto_default = CurlProtoDefaultState::Absent;
            });
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    flush_curl_destinations(&mut pending, proto_default, &mut out);
    out
}

/// Walk curl arguments once for positional URL operands, carrying `--variable`
/// state across `--next`/`-:` separators while resetting the transfer-local
/// `--proto-default` per segment. Returns each positional destination with its
/// segment's protocol default state.
pub(super) fn curl_positional_destination_entries(
    raw_args: &[String],
) -> Vec<(String, CurlProtoDefaultState)> {
    let value_flags = value_flags_for("curl");
    let mut out = Vec::new();
    let mut pending = Vec::new();
    let mut variables = CurlVariables::default();
    let mut proto_default = CurlProtoDefaultState::Absent;
    let mut i = 0;
    while i < raw_args.len() {
        let raw_arg = &raw_args[i];
        let canonical = canonical_curl_option(raw_arg);
        let arg = canonical.as_ref();
        if arg == "--" {
            for value in &raw_args[i + 1..] {
                pending.push(value.clone());
            }
            break;
        }
        if observe_curl_variables(&mut variables, raw_args, &mut i, raw_arg) {
            continue;
        }
        if arg == "--next" || arg == "-:" {
            flush_curl_destinations(&mut pending, proto_default, &mut out);
            proto_default = CurlProtoDefaultState::Absent;
            i += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--proto-default=") {
            let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
            proto_default = curl_proto_default_state(&resolved);
            i += 1;
            continue;
        }
        if arg == "--proto-default" {
            if let Some(value) = raw_args.get(i + 1) {
                let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
                proto_default = curl_proto_default_state(&resolved);
            }
            i += 2;
            continue;
        }
        if arg == "--url" {
            i += 2;
            continue;
        }
        if arg.starts_with("--url=") {
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            let takes_next = long_option_takes_value("curl", value_flags, raw_arg)
                || (!raw_arg.contains('=') && matches!(arg, "--port" | "--dport" | "--sport"));
            i += if takes_next { 2 } else { 1 };
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let consumes_next = walk_curl_short_cluster(arg, &mut || {
                flush_curl_destinations(&mut pending, proto_default, &mut out);
                proto_default = CurlProtoDefaultState::Absent;
            });
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        pending.push(raw_arg.clone());
        i += 1;
    }
    flush_curl_destinations(&mut pending, proto_default, &mut out);
    out
}

/// Compatibility projection used by destination-scanner unit tests that only
/// assert resolved port defaults. Production analysis uses the richer entries
/// to preserve unresolved protocol defaults.
#[cfg(test)]
pub(super) fn curl_destination_values(raw_args: &[String]) -> Vec<(String, Option<u16>)> {
    curl_destination_entries(raw_args)
        .into_iter()
        .map(|(value, state)| (value, state.port()))
        .collect()
}

#[cfg(test)]
pub(super) fn curl_positional_destination_values(
    raw_args: &[String],
) -> Vec<(String, Option<u16>)> {
    curl_positional_destination_entries(raw_args)
        .into_iter()
        .map(|(value, state)| (value, state.port()))
        .collect()
}

pub(super) fn curl_proto_default_port(raw_args: &[String]) -> Option<u16> {
    let value_flags = value_flags_for("curl");
    let mut protocol: Option<String> = None;
    let mut variables = CurlVariables::default();
    let mut i = 0;
    while i < raw_args.len() {
        let raw_arg = &raw_args[i];
        let canonical = canonical_curl_option(raw_arg);
        let arg = canonical.as_ref();
        if arg == "--" {
            break;
        }
        if observe_curl_variables(&mut variables, raw_args, &mut i, raw_arg) {
            continue;
        }
        if arg == "--next" || arg == "-:" {
            protocol = None;
            i += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--proto-default=") {
            let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
            protocol = Some(resolved.value.trim().to_string());
            i += 1;
            continue;
        }
        if arg == "--proto-default" {
            if let Some(value) = raw_args.get(i + 1) {
                let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
                protocol = Some(resolved.value.trim().to_string());
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if long_option_takes_value("curl", value_flags, raw_arg) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let consumes_next = walk_curl_short_cluster(arg, &mut || {
                protocol = None;
            });
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    protocol.as_deref().and_then(protocol_default_port)
}

pub(super) fn bare_url_port(
    name: &str,
    default_port: Option<u16>,
    curl_proto_default: Option<u16>,
) -> Option<u16> {
    match name {
        "curl" => curl_proto_default.or(Some(80)),
        "wget" | "wget2" | "aria2c" | "http" => Some(80),
        "https" => Some(443),
        _ => default_port,
    }
}

/// Recognize npm/pnpm registry options, including scoped configuration keys
/// such as `--@scope:registry`. Credentials (`--//host/:_auth`) do not match.
fn is_npm_registry_flag(flag: &str) -> bool {
    let Some(rest) = flag.strip_prefix("--") else {
        return false;
    };
    let lower = rest.to_ascii_lowercase();
    lower == "registry"
        || (lower.starts_with('@')
            && lower.len() > ":registry".len()
            && lower.ends_with(":registry"))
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
        let raw_arg = &raw_args[i];
        let canonical;
        let arg = if name == "curl" {
            canonical = canonical_curl_option(raw_arg);
            canonical.as_ref()
        } else {
            raw_arg.as_str()
        };
        if arg == "--" {
            for value in &raw_args[i + 1..] {
                out.push(value.as_str());
            }
            break;
        }
        if matches!(name, "npm" | "pnpm") {
            if let Some((flag, value)) = raw_arg.split_once('=') {
                if is_npm_registry_flag(flag) {
                    if !value.is_empty() {
                        out.push(value);
                    }
                    i += 1;
                    continue;
                }
            } else if is_npm_registry_flag(raw_arg) {
                if let Some(value) = raw_args.get(i + 1) {
                    if !value.is_empty() && (!value.starts_with('-') || value == "-") {
                        out.push(value.as_str());
                        i += 2;
                        continue;
                    }
                }
                i += 1;
                continue;
            }
        }
        if matches!(name, "dig" | "host" | "nslookup") {
            if arg == "--query" {
                i += 2;
                continue;
            }
            if arg.starts_with("--query=") {
                i += 1;
                continue;
            }
        }
        if arg.starts_with('-') && arg != "-" {
            let takes_next = if arg.starts_with("--") {
                long_option_takes_value(name, value_flags, raw_arg)
                    || (!raw_arg.contains('=') && matches!(arg, "--port" | "--dport" | "--sport"))
            } else if name == "curl" {
                walk_curl_short_cluster(arg, &mut || {})
            } else if arg.len() == 2 {
                value_flags.contains(&arg)
            } else {
                cluster_takes_next(name, arg)
            };
            i += if takes_next { 2 } else { 1 };
            continue;
        }
        out.push(raw_arg.as_str());
        i += 1;
    }
    if is_http_tool(name) && out.len() > 1 && is_http_method_token(out[0]) {
        out.remove(0);
    }
    if is_http_tool(name) {
        // HTTPie operands after the first destination are request items
        // (`name=value`, `name:=json`, `Header:value`) or file inputs; they
        // are not network destinations and must not feed rejected-host
        // fallback or destination-port parsing.
        out.truncate(out.len().min(1));
    }
    out
}

/// Project positional operands for transfer clients, excluding values consumed
/// by transport options (`-P`, `--port`, `-o`, rsync option operands, etc.) so
/// they cannot leak into file targets or unresolved positional evidence.
pub(crate) fn transfer_operand_args(name: &str, raw_args: &[String]) -> Vec<String> {
    candidate_target_args(name, raw_args)
        .into_iter()
        .map(str::to_string)
        .collect()
}

// BIND nslookup parses its options as one `-` token with an attached
// `name=value` spelling (case-insensitive prefix), unlike dig's `-q name`
// query-name option. These switches select the record type, never the queried
// host, so they must not fall through to attached `-q` query-name extraction.
fn is_nslookup_query_type_option(arg: &str) -> bool {
    let Some(body) = arg.strip_prefix('-') else {
        return false;
    };
    if body.starts_with('-') || !body.contains('=') {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    ["querytype=", "query=", "type=", "qu=", "ty=", "q="]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

pub(super) fn destination_option_values(raw_args: &[String], name: &str) -> Vec<String> {
    let value_flags = if name == "docker" {
        docker_value_flags(raw_args)
    } else {
        value_flags_for(name)
    };
    let raw_args = if name == "docker" {
        let end = super::ports::docker_option_scan_end(raw_args).min(raw_args.len());
        &raw_args[..end]
    } else {
        raw_args
    };
    let mut values = Vec::new();
    let mut variables = CurlVariables::default();
    let mut i = 0;
    while i < raw_args.len() {
        let raw_arg = &raw_args[i];
        let canonical;
        let arg = if name == "curl" {
            canonical = canonical_curl_option(raw_arg);
            canonical.as_ref()
        } else {
            raw_arg.as_str()
        };
        if arg == "--" {
            break;
        }
        if matches!(name, "npm" | "pnpm") && is_npm_registry_flag(arg) {
            if let Some(value) = raw_args.get(i + 1) {
                if !value.is_empty() && (!value.starts_with('-') || value == "-") {
                    values.push(value.clone());
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if name == "nslookup" && is_nslookup_query_type_option(arg) {
            i += 1;
            continue;
        }
        if name == "curl" && observe_curl_variables(&mut variables, raw_args, &mut i, raw_arg) {
            continue;
        }
        if arg == "--url" && name == "curl" {
            if let Some(value) = raw_args.get(i + 1) {
                let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
                values.extend(curl_url_operand_targets(&resolved, value));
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
        if name == "svn" && matches!(arg, "--old" | "--new") {
            if let Some(value) = raw_args.get(i + 1) {
                if !value.is_empty() {
                    values.push(value.clone());
                }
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
        if matches!(name, "dig" | "host" | "nslookup")
            && (arg == "-q" || arg == "-x" || arg == "--query")
        {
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
                ("svn", "--old" | "--new") => Some(value),
                ("npm" | "pnpm", flag) if is_npm_registry_flag(flag) && !value.is_empty() => {
                    Some(value)
                }
                ("dig" | "host" | "nslookup", "--query") => Some(value),
                _ => None,
            };
            if let Some(value) = captured {
                if name == "curl" {
                    let resolved =
                        resolve_curl_value(value, curl_option_expanded(raw_arg), &variables);
                    values.extend(curl_url_operand_targets(&resolved, value));
                } else if name != "svn" || !value.is_empty() {
                    values.push(value.to_string());
                }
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
            if long_option_takes_value(name, value_flags, raw_arg) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let consumes_next = if name == "curl" {
                walk_curl_short_cluster(arg, &mut || {})
            } else if arg.len() == 2 {
                let ch = arg[1..].chars().next().unwrap();
                short_option_takes_arg(name, ch)
            } else {
                let mut chars = arg[1..].chars().peekable();
                let mut consumes_next = false;
                while let Some(ch) = chars.next() {
                    if short_option_takes_arg(name, ch) {
                        let rest: String = chars.collect();
                        consumes_next = rest.is_empty();
                        break;
                    }
                }
                consumes_next
            };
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
        _ => raw_args
            .iter()
            .find_map(|arg| url_scheme_port(arg))
            .or_else(|| {
                if name == "curl" {
                    curl_proto_default_port(raw_args)
                } else {
                    None
                }
            }),
    }
}

fn static_connect_to_host(field: &str) -> Option<String> {
    let field = field.trim();
    if field.is_empty() {
        return None;
    }
    let (host_part, _) = authority_host_part(field);
    if host_part.contains("{{") || host_part.contains("}}") {
        return None;
    }
    let host = strip_host_brackets(host_part)?;
    super::targets::classify_host(host).map(|_| host.to_string())
}

fn static_connect_to_port(field: &str) -> Option<u16> {
    let field = field.trim();
    if field.is_empty() || field.contains("{{") || field.contains("}}") {
        return None;
    }
    field.parse::<u16>().ok()
}

fn format_connect_to_host(host: Option<&str>) -> String {
    match host {
        Some(host) if host.contains(':') => format!("[{host}]"),
        Some(host) => host.to_string(),
        None => String::new(),
    }
}

type CurlConnectToRecovery = (Option<String>, Option<u16>, Option<String>, Option<u16>);

fn curl_connect_to_recovery(value: &str) -> Option<CurlConnectToRecovery> {
    let (fields, len, has_tail) = split_colon_fields(value);
    if len != 4 || has_tail {
        return None;
    }
    let parsed = (
        static_connect_to_host(fields[0].0),
        static_connect_to_port(fields[1].0),
        static_connect_to_host(fields[2].0),
        static_connect_to_port(fields[3].0),
    );
    (parsed.0.is_some() || parsed.1.is_some() || parsed.2.is_some() || parsed.3.is_some())
        .then_some(parsed)
}

/// Recover fields from a bounded prefix. Only fields terminated by a colon
/// inside the prefix are trusted, since the trailing field may have been cut
/// at the recovery budget boundary.
fn curl_connect_to_prefix_recovery(prefix: &str) -> Option<CurlConnectToRecovery> {
    let (fields, _, _) = split_colon_fields(prefix);
    let terminated = |index: usize| {
        fields
            .get(index)
            .filter(|(_, terminated)| *terminated)
            .map(|(field, _)| *field)
    };
    let parsed = (
        terminated(0).and_then(static_connect_to_host),
        terminated(1).and_then(static_connect_to_port),
        terminated(2).and_then(static_connect_to_host),
        terminated(3).and_then(static_connect_to_port),
    );
    (parsed.0.is_some() || parsed.1.is_some() || parsed.2.is_some() || parsed.3.is_some())
        .then_some(parsed)
}

/// Recover static connect-to fields from the original source using the same
/// bounded size cap as expanded values. When the source had to be truncated,
/// only fields terminated by a colon inside the prefix are trusted.
fn curl_connect_to_source_recovery(source: &str) -> Option<CurlConnectToRecovery> {
    let (prefix, truncated) = curl_expansion_fallback_prefix(source);
    if truncated {
        curl_connect_to_prefix_recovery(prefix)
    } else {
        curl_connect_to_recovery(prefix)
    }
}

fn merge_curl_connect_to_recovery(
    primary: Option<CurlConnectToRecovery>,
    fallback: Option<CurlConnectToRecovery>,
) -> Option<CurlConnectToRecovery> {
    match (primary, fallback) {
        (None, fallback) => fallback,
        (primary, None) => primary,
        (Some((host1, port1, host2, port2)), Some((s_host1, s_port1, s_host2, s_port2))) => {
            let merged = (
                host1.or(s_host1),
                port1.or(s_port1),
                host2.or(s_host2),
                port2.or(s_port2),
            );
            (merged.0.is_some() || merged.1.is_some() || merged.2.is_some() || merged.3.is_some())
                .then_some(merged)
        }
    }
}

/// Recover independently known fields from an unresolved `--connect-to`
/// expansion (`host:port:connect-to-host:connect-to-port`). Statically known
/// backend host/port fields are preserved in a normalized spec alongside the
/// generic unresolved marker endpoint so neither evidence is lost. Placeholder
/// text (including unresolved userinfo or credentials) is never copied into
/// the recovered specs.
fn curl_connect_to_specs(resolved: &CurlExpansion, source: &str) -> Vec<String> {
    if !resolved.unresolved {
        return vec![resolved.value.clone()];
    }
    let mut specs = Vec::new();
    let value_recovered = curl_connect_to_recovery(&resolved.value);
    let prefix_recovered = resolved
        .expanded_prefix
        .as_deref()
        .filter(|prefix| !prefix.is_empty())
        .and_then(curl_connect_to_prefix_recovery);
    let source_recovered = curl_connect_to_source_recovery(source);
    let parsed = merge_curl_connect_to_recovery(
        merge_curl_connect_to_recovery(value_recovered, prefix_recovered),
        source_recovered,
    );
    if let Some((host1, port1, host2, port2)) = parsed {
        specs.push(format!(
            "{}:{}:{}:{}",
            format_connect_to_host(host1.as_deref()),
            port1.map(|port| port.to_string()).unwrap_or_default(),
            format_connect_to_host(host2.as_deref()),
            port2.map(|port| port.to_string()).unwrap_or_default(),
        ));
    }
    specs.push("unknown.invalid:443:unknown.invalid:443".to_string());
    specs
}

fn static_resolve_host(field: &str) -> Option<String> {
    let field = field.trim();
    static_connect_to_host(field.strip_prefix('+').unwrap_or(field))
}

fn static_resolve_address(field: &str) -> Option<String> {
    let field = field.trim();
    if field.is_empty() || field.contains("{{") || field.contains("}}") {
        return None;
    }
    let address = strip_host_brackets(field)?;
    super::targets::classify_host(address).map(|_| address.to_string())
}

fn format_resolve_spec(host: Option<&str>, port: Option<u16>, addresses: &[String]) -> String {
    let host = format_connect_to_host(Some(host.unwrap_or("unknown.invalid")));
    let port = port.map_or_else(|| 443.to_string(), |port| port.to_string());
    let addresses = if addresses.is_empty() {
        "unknown.invalid".to_string()
    } else {
        addresses
            .iter()
            .map(|address| format_connect_to_host(Some(address)))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!("{host}:{port}:{addresses}")
}

/// Inspect an unresolved `--resolve` value, recovering static fields and
/// deduplicating addresses with order-preserving hash membership. When
/// `truncated` is set, the final comma-delimited address token may have been
/// cut by the fallback size cap, so it is discarded instead of being mistaken
/// for complete static evidence.
fn parse_curl_resolve_recovery(
    value: &str,
    truncated: bool,
) -> Option<(Option<String>, Option<u16>, Vec<String>)> {
    let value = value.trim();
    let (host, port, raw_addresses) = split_resolve_fields(value)?;
    let host = static_resolve_host(host);
    let port = static_connect_to_port(port);
    let mut raw_addresses = split_resolve_addresses(raw_addresses);
    if truncated {
        raw_addresses.pop();
    }
    let mut addresses = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_addresses {
        if let Some(address) = static_resolve_address(raw) {
            if seen.insert(address.clone()) {
                addresses.push(address);
            }
        }
    }
    (host.is_some() || port.is_some() || !addresses.is_empty()).then_some((host, port, addresses))
}

/// Bound the original-source fallback scan to the same size cap used for
/// expanded values. Oversized sources fail closed to the unresolved marker and
/// at most this bounded prefix of static fields.
fn curl_expansion_fallback_prefix(source: &str) -> (&str, bool) {
    if source.len() <= CURL_VARIABLE_MAX_VALUE_BYTES {
        return (source, false);
    }
    let mut end = CURL_VARIABLE_MAX_VALUE_BYTES;
    while !source.is_char_boundary(end) {
        end -= 1;
    }
    (&source[..end], true)
}

fn merge_curl_resolve_recovery(
    expanded: Option<(Option<String>, Option<u16>, Vec<String>)>,
    source: Option<(Option<String>, Option<u16>, Vec<String>)>,
) -> Option<(Option<String>, Option<u16>, Vec<String>)> {
    match (expanded, source) {
        (None, source) => source,
        (expanded, None) => expanded,
        (Some((host, port, addresses)), Some((source_host, source_port, source_addresses))) => {
            let host = host.or(source_host);
            let port = port.or(source_port);
            let mut merged = Vec::with_capacity(addresses.len() + source_addresses.len());
            let mut seen = HashSet::with_capacity(addresses.len() + source_addresses.len());
            for address in addresses.into_iter().chain(source_addresses) {
                if seen.insert(address.clone()) {
                    merged.push(address);
                }
            }
            (host.is_some() || port.is_some() || !merged.is_empty()).then_some((host, port, merged))
        }
    }
}

/// Recover independently known fields from an unresolved `--resolve`
/// expansion (`[+]host:port:address[,address...]`). Validated addresses,
/// static hosts, and ports are preserved in a normalized spec alongside the
/// generic unresolved marker endpoint so neither evidence is lost. Placeholder
/// text (including unresolved userinfo or credentials) and transient `+`
/// markers are never copied into the recovered specs.
fn curl_resolve_specs(resolved: &CurlExpansion, source: &str) -> Vec<String> {
    if !resolved.unresolved {
        return vec![resolved.value.clone()];
    }
    let mut specs = Vec::new();
    let mut parsed = parse_curl_resolve_recovery(&resolved.value, false);
    if parsed.is_none() {
        let expanded = resolved
            .expanded_prefix
            .as_deref()
            .filter(|prefix| !prefix.is_empty())
            .and_then(|prefix| parse_curl_resolve_recovery(prefix, true));
        let (source, truncated) = curl_expansion_fallback_prefix(source);
        let source_recovered = parse_curl_resolve_recovery(source, truncated);
        parsed = merge_curl_resolve_recovery(expanded, source_recovered);
    }
    if let Some((host, port, addresses)) = parsed {
        let spec = format_resolve_spec(host.as_deref(), port, &addresses);
        if spec != "unknown.invalid:443:unknown.invalid" {
            specs.push(spec);
        }
    }
    specs.push("unknown.invalid:443:unknown.invalid".to_string());
    specs
}

fn curl_value_has_dynamic_marker(value: &str) -> bool {
    value.contains('$')
        || value.contains('`')
        || value.contains("{{")
        || value.contains("}}")
        || value.contains("<(")
        || value.contains(">(")
}

fn mark_dynamic_unresolved(mut resolved: CurlExpansion) -> CurlExpansion {
    if curl_value_has_dynamic_marker(&resolved.value) {
        resolved.unresolved = true;
    }
    resolved
}

pub(super) fn curl_connection_overrides(raw_args: &[String]) -> (Vec<String>, Vec<String>) {
    let value_flags = value_flags_for("curl");
    let mut resolves = Vec::new();
    let mut connect_tos = Vec::new();
    let mut variables = CurlVariables::default();
    let mut i = 0;
    while i < raw_args.len() {
        let raw_arg = &raw_args[i];
        let canonical = canonical_curl_option(raw_arg);
        let arg = canonical.as_ref();
        if arg == "--" {
            break;
        }
        if observe_curl_variables(&mut variables, raw_args, &mut i, raw_arg) {
            continue;
        }
        if let Some(value) = arg.strip_prefix("--resolve=") {
            let resolved = mark_dynamic_unresolved(resolve_curl_value(
                value,
                curl_option_expanded(raw_arg),
                &variables,
            ));
            resolves.extend(curl_resolve_specs(&resolved, value));
            i += 1;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--connect-to=") {
            let resolved = mark_dynamic_unresolved(resolve_curl_value(
                value,
                curl_option_expanded(raw_arg),
                &variables,
            ));
            connect_tos.extend(curl_connect_to_specs(&resolved, value));
            i += 1;
            continue;
        }
        if arg == "--resolve" || arg == "--connect-to" {
            if let Some(value) = raw_args.get(i + 1) {
                let resolved = mark_dynamic_unresolved(resolve_curl_value(
                    value,
                    curl_option_expanded(raw_arg),
                    &variables,
                ));
                if arg == "--resolve" {
                    resolves.extend(curl_resolve_specs(&resolved, value));
                } else {
                    connect_tos.extend(curl_connect_to_specs(&resolved, value));
                }
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if long_option_takes_value("curl", value_flags, raw_arg) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let consumes_next = walk_curl_short_cluster(arg, &mut || {});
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
        "--proxy"
            | "--proxy1.0"
            | "--preproxy"
            | "--socks4"
            | "--socks4a"
            | "--socks5"
            | "--socks5-hostname"
    )
}

fn curl_proxy_default_port(value: &str) -> u16 {
    let normalized = curl_normalized_url(value);
    match super::targets::split_url_scheme(normalized.as_ref()) {
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("https") => 443,
        _ => 1080,
    }
}

fn curl_doh_default_port(value: &str) -> u16 {
    let normalized = curl_normalized_url(value);
    match super::targets::split_url_scheme(normalized.as_ref()) {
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

fn push_curl_resolved_endpoint(
    endpoints: &mut Vec<CurlEndpointOption>,
    raw_arg: &str,
    value: &str,
    variables: &CurlVariables,
    proxy: bool,
) {
    let resolved = resolve_curl_value(value, curl_option_expanded(raw_arg), variables);
    for target in curl_resolved_targets(&resolved, value) {
        let default_port = if proxy {
            curl_proxy_default_port(&target)
        } else {
            curl_doh_default_port(&target)
        };
        push_curl_endpoint(endpoints, &target, default_port);
    }
}

pub(super) fn curl_explicit_endpoints(raw_args: &[String]) -> Vec<CurlEndpointOption> {
    let value_flags = value_flags_for("curl");
    let mut endpoints = Vec::new();
    let mut variables = CurlVariables::default();
    let mut i = 0;
    while i < raw_args.len() {
        let raw_arg = &raw_args[i];
        let canonical = canonical_curl_option(raw_arg);
        let arg = canonical.as_ref();
        if arg == "--" {
            break;
        }
        if observe_curl_variables(&mut variables, raw_args, &mut i, raw_arg) {
            continue;
        }
        if let Some((flag, value)) = arg.split_once('=') {
            if is_curl_proxy_option(flag) {
                push_curl_resolved_endpoint(&mut endpoints, raw_arg, value, &variables, true);
                i += 1;
                continue;
            }
            if flag == "--doh-url" || flag == "--ipfs-gateway" {
                push_curl_resolved_endpoint(&mut endpoints, raw_arg, value, &variables, false);
                i += 1;
                continue;
            }
        }
        if is_curl_proxy_option(arg) {
            if let Some(value) = raw_args.get(i + 1) {
                push_curl_resolved_endpoint(&mut endpoints, raw_arg, value, &variables, true);
            }
            i += 2;
            continue;
        }
        if arg == "--doh-url" || arg == "--ipfs-gateway" {
            if let Some(value) = raw_args.get(i + 1) {
                push_curl_resolved_endpoint(&mut endpoints, raw_arg, value, &variables, false);
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if long_option_takes_value("curl", value_flags, raw_arg) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let consumes_next = match curl_short_cluster_end(arg) {
                CurlShortClusterEnd::Separator | CurlShortClusterEnd::End => false,
                CurlShortClusterEnd::Value { flag: 'x', rest } => {
                    if rest.is_empty() {
                        if let Some(value) = raw_args.get(i + 1) {
                            push_curl_endpoint(
                                &mut endpoints,
                                value,
                                curl_proxy_default_port(value),
                            );
                        }
                        true
                    } else {
                        let value = rest.strip_prefix('=').unwrap_or(rest);
                        push_curl_endpoint(&mut endpoints, value, curl_proxy_default_port(value));
                        false
                    }
                }
                CurlShortClusterEnd::Value { rest, .. } => rest.is_empty(),
            };
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    endpoints
}

fn split_dns_server_host_port(entry: &str) -> Option<(&str, Option<&str>)> {
    let bytes = entry.as_bytes();
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut colon = None;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' if bytes.get(index + 1) == Some(&b'{') => {
                brace_depth += 1;
                index += 2;
                continue;
            }
            b'}' if bytes.get(index + 1) == Some(&b'}') && brace_depth > 0 => {
                brace_depth -= 1;
                index += 2;
                continue;
            }
            b'[' if brace_depth == 0 => bracket_depth += 1,
            b']' if brace_depth == 0 => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if brace_depth == 0 && bracket_depth == 0 => {
                if colon.is_some() {
                    return None;
                }
                colon = Some(index);
            }
            _ => {}
        }
        index += 1;
    }
    Some(match colon {
        Some(pos) => (&entry[..pos], Some(&entry[pos + 1..])),
        None => (entry, None),
    })
}

#[derive(Default)]
struct CurlDnsServers {
    entries: Vec<String>,
    seen: HashSet<String>,
    default_ports: HashSet<String>,
}

impl CurlDnsServers {
    fn push_with_default(&mut self, entry: String, default_port: bool) {
        if entry.is_empty() {
            return;
        }
        if default_port {
            self.default_ports.insert(entry.clone());
        }
        if self.seen.insert(entry.clone()) {
            self.entries.push(entry);
        }
    }

    fn push(&mut self, entry: String) {
        self.push_with_default(entry, false);
    }

    fn push_unresolved_marker(&mut self) {
        self.push("unknown.invalid".to_string());
    }
}

fn push_curl_dns_server_entry(servers: &mut CurlDnsServers, entry: &str, recover_unresolved: bool) {
    let entry = entry.trim();
    if entry.is_empty() {
        return;
    }
    let dynamic = recover_unresolved && curl_value_has_dynamic_marker(entry);
    if dynamic {
        if let Some((host_field, port_field)) = split_dns_server_host_port(entry) {
            let host = static_resolve_address(host_field);
            let port = port_field.and_then(static_connect_to_port);
            if let Some(host) = host {
                let mut recovered = format_connect_to_host(Some(&host));
                if let Some(port) = port {
                    recovered.push(':');
                    recovered.push_str(&port.to_string());
                }
                servers.push(recovered);
            } else if let Some(port) = port {
                servers.push(format!("unknown.invalid:{port}"));
            }
        }
        return;
    }
    let (host, port) = super::targets::parse_host_port(entry);
    let host = host.trim_matches(['[', ']']);
    if super::targets::classify_host(host).is_some() {
        servers.push_with_default(entry.to_string(), port.is_none());
    }
}

fn push_curl_dns_server_entries(
    servers: &mut CurlDnsServers,
    value: &str,
    recover_unresolved: bool,
) {
    for entry in split_resolve_addresses(value) {
        push_curl_dns_server_entry(servers, entry, recover_unresolved);
    }
}

/// Recover a complete host field from the final comma-delimited entry of a
/// size-capped fallback prefix. The trailing field was potentially cut, so only
/// host fields terminated by a delimiter within the prefix are trusted.
fn push_curl_dns_server_truncated_entry(servers: &mut CurlDnsServers, entry: &str) {
    let entry = entry.trim();
    if entry.is_empty() {
        return;
    }
    let host = match split_dns_server_host_port(entry) {
        Some((host_field, Some(_))) => static_resolve_address(host_field),
        // A closed bracketed IPv6 literal is terminated even without a port.
        Some((_, None)) if entry.starts_with('[') && entry.ends_with(']') => {
            static_resolve_address(entry)
        }
        _ => None,
    };
    if let Some(host) = host {
        servers.push(format_connect_to_host(Some(&host)));
    }
}

/// Recover static DNS-server entries from a bounded prefix. When `truncated`
/// is set, the final comma-delimited entry may have been cut mid-field, so
/// only its independently terminated host field is recovered.
fn push_curl_dns_server_prefix_recovery(
    servers: &mut CurlDnsServers,
    prefix: &str,
    truncated: bool,
) {
    let mut entries = split_resolve_addresses(prefix);
    let truncated_entry = if truncated { entries.pop() } else { None };
    for entry in entries {
        push_curl_dns_server_entry(servers, entry, true);
    }
    if let Some(entry) = truncated_entry {
        push_curl_dns_server_truncated_entry(servers, entry);
    }
}

/// Recover static DNS-server fields from the bounded expanded prefix and
/// original source when expansion overflows, keeping the unresolved marker.
/// The expanded prefix preserves variable-derived resolvers; the source
/// fallback preserves static entries beyond the overflow point. A trailing
/// entry that may have been cut mid-field is only trusted for independently
/// terminated host fields (including closed bracketed IPv6 literals).
/// Entries are deduplicated in order against the accumulated server list.
fn push_curl_dns_server_expansion(
    servers: &mut CurlDnsServers,
    resolved: &CurlExpansion,
    source: &str,
) {
    if resolved.value == CURL_EXPANSION_OVERFLOW_MARKER {
        if let Some(prefix) = resolved
            .expanded_prefix
            .as_deref()
            .filter(|p| !p.is_empty())
        {
            push_curl_dns_server_prefix_recovery(servers, prefix, true);
        }
        let (prefix, truncated) = curl_expansion_fallback_prefix(source);
        push_curl_dns_server_prefix_recovery(servers, prefix, truncated);
    } else {
        push_curl_dns_server_entries(servers, &resolved.value, resolved.unresolved);
    }
    if resolved.unresolved {
        servers.push_unresolved_marker();
    }
}

fn collect_curl_dns_servers(raw_args: &[String]) -> CurlDnsServers {
    let value_flags = value_flags_for("curl");
    let mut servers = CurlDnsServers::default();
    let mut variables = CurlVariables::default();
    let mut i = 0;
    while i < raw_args.len() {
        let raw_arg = &raw_args[i];
        let canonical = canonical_curl_option(raw_arg);
        let arg = canonical.as_ref();
        if arg == "--" {
            break;
        }
        if observe_curl_variables(&mut variables, raw_args, &mut i, raw_arg) {
            continue;
        }
        if let Some(value) = arg.strip_prefix("--dns-servers=") {
            let resolved = mark_dynamic_unresolved(resolve_curl_value(
                value,
                curl_option_expanded(raw_arg),
                &variables,
            ));
            push_curl_dns_server_expansion(&mut servers, &resolved, value);
            i += 1;
            continue;
        }
        if arg == "--dns-servers" {
            if let Some(value) = raw_args.get(i + 1) {
                let resolved = mark_dynamic_unresolved(resolve_curl_value(
                    value,
                    curl_option_expanded(raw_arg),
                    &variables,
                ));
                push_curl_dns_server_expansion(&mut servers, &resolved, value);
            }
            i += 2;
            continue;
        }
        if arg.starts_with("--") {
            if long_option_takes_value("curl", value_flags, raw_arg) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            let consumes_next = walk_curl_short_cluster(arg, &mut || {});
            i += if consumes_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    servers
}

#[cfg(test)]
pub(super) fn curl_dns_servers(raw_args: &[String]) -> Vec<String> {
    collect_curl_dns_servers(raw_args).entries
}

pub(super) fn curl_dns_server_endpoints(raw_args: &[String]) -> Vec<(String, bool)> {
    let servers = collect_curl_dns_servers(raw_args);
    servers
        .entries
        .into_iter()
        .map(|entry| {
            let default_port = servers.default_ports.contains(&entry);
            (entry, default_port)
        })
        .collect()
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
    if super::targets::endpoint_malformed_port(raw) {
        return None;
    }
    if let Some((scheme, _)) = super::targets::split_url_scheme(raw) {
        let (host, explicit_port) = super::targets::parse_url_host_port(raw)?;
        super::targets::classify_host(&host)?;
        if explicit_port.is_some() {
            return explicit_port;
        }
        if scheme.eq_ignore_ascii_case("ssh") {
            Some(22)
        } else if scheme.eq_ignore_ascii_case("http") {
            Some(80)
        } else if scheme.eq_ignore_ascii_case("https") {
            Some(443)
        } else if scheme.eq_ignore_ascii_case("tcp") {
            Some(2375)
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
    let bytes = raw.as_bytes();
    let mut addresses = Vec::new();
    let mut depth = 0usize;
    let mut brace_depth = 0usize;
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' if bytes.get(index + 1) == Some(&b'{') => {
                brace_depth += 1;
                index += 2;
                continue;
            }
            b'}' if bytes.get(index + 1) == Some(&b'}') && brace_depth > 0 => {
                brace_depth -= 1;
                index += 2;
                continue;
            }
            b'[' if brace_depth == 0 => depth += 1,
            b']' if brace_depth == 0 => depth = depth.saturating_sub(1),
            b',' if depth == 0 && brace_depth == 0 => {
                addresses.push(&raw[start..index]);
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    addresses.push(&raw[start..]);
    addresses
}

fn split_resolve_fields(spec: &str) -> Option<(&str, &str, &str)> {
    let bytes = spec.as_bytes();
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut colons = [0usize; 2];
    let mut found = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' if bytes.get(index + 1) == Some(&b'{') => {
                brace_depth += 1;
                index += 2;
                continue;
            }
            b'}' if bytes.get(index + 1) == Some(&b'}') && brace_depth > 0 => {
                brace_depth -= 1;
                index += 2;
                continue;
            }
            b'[' if brace_depth == 0 => bracket_depth += 1,
            b']' if brace_depth == 0 => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if brace_depth == 0 && bracket_depth == 0 => {
                if found < colons.len() {
                    colons[found] = index;
                }
                found += 1;
                if found == colons.len() {
                    return Some((
                        &spec[..colons[0]],
                        &spec[colons[0] + 1..colons[1]],
                        &spec[colons[1] + 1..],
                    ));
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

pub(super) fn parse_curl_resolve(spec: &str) -> Option<(Option<String>, u16, Vec<String>)> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let (host, port, raw_addresses) = split_resolve_fields(spec)?;
    let host = host.trim();
    let host = host.strip_prefix('+').unwrap_or(host);
    let host = if host == "*" {
        None
    } else if super::targets::classify_host(host).is_some() {
        Some(host.to_string())
    } else {
        return None;
    };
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
    Some((host, port, addresses))
}

pub(super) fn parse_curl_connect_to(spec: &str) -> Option<(Option<String>, Option<u16>)> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let (fields, len, has_tail) = split_colon_fields(spec);
    if len != 4 || has_tail {
        return None;
    }
    let port1 = fields[1].0.trim();
    if !port1.is_empty() && port1.parse::<u16>().is_err() {
        return None;
    }
    let port2_raw = fields[3].0.trim();
    let port2 = if port2_raw.is_empty() {
        None
    } else {
        Some(port2_raw.parse::<u16>().ok()?)
    };
    let host2_raw = fields[2].0.trim();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wget_long_option_prefix_resolution_rejects_ambiguity() {
        let flags = value_flags_for("wget");
        assert!(long_option_takes_value("wget", flags, "--passw"));
        assert!(long_option_takes_value("wget", flags, "--password"));
        assert!(long_option_takes_value("wget", flags, "--ciphe"));
        assert!(!long_option_takes_value("wget", flags, "--pass"));
        assert!(!long_option_takes_value("wget", flags, "--h"));
        assert!(!long_option_takes_value("wget", flags, "--quiet"));
        assert!(!long_option_takes_value("wget", flags, "--spid"));
        assert!(!long_option_takes_value("wget", flags, "--passw=secret"));
        assert_eq!(wget_long_option_takes_value("passw"), Some(true));
        assert_eq!(wget_long_option_takes_value("quiet"), Some(false));
        assert_eq!(wget_long_option_takes_value("pass"), None);
        assert!(crate::network::long_option_takes_value(
            "wget", flags, "--passw"
        ));
        assert_eq!(
            crate::network::wget_long_option_takes_value("passw"),
            Some(true)
        );
    }

    #[test]
    fn curl_expand_options_canonicalize_to_base_options() {
        assert_eq!(canonical_curl_option("--expand-url"), "--url");
        assert_eq!(
            canonical_curl_option("--expand-proxy=http://proxy.example:8080"),
            "--proxy=http://proxy.example:8080"
        );
        assert_eq!(canonical_curl_option("--expand-proxy1.0"), "--proxy1.0");
        assert_eq!(
            canonical_curl_option("--expand-proxy1.0=http://proxy.example:8080"),
            "--proxy1.0=http://proxy.example:8080"
        );
        assert_eq!(
            canonical_curl_option("--expand-header=blocked.example:8443"),
            "--header=blocked.example:8443"
        );
        assert_eq!(canonical_curl_option("--expand-url=a=b"), "--url=a=b");
        assert_eq!(canonical_curl_option("--url"), "--url");
        assert_eq!(canonical_curl_option("--expand-"), "--expand-");
        assert_eq!(canonical_curl_option("--expand-=value"), "--expand-=value");
    }

    #[test]
    fn curl_value_and_expand_options_take_arguments() {
        let flags = value_flags_for("curl");
        for flag in [
            "--rate",
            "--proxy1.0",
            "--proxy-cert-type",
            "--proxy-key-type",
            "--proxy-pinnedpubkey",
            "--parallel-max",
            "--parallel-max-host",
            "--keepalive-cnt",
            "--crlfile",
            "--proxy-crlfile",
            "--ip-tos",
            "--dns-interface",
            "--dns-ipv4-addr",
            "--dns-ipv6-addr",
            "--httpsig-key",
            "--httpsig-algo",
            "--httpsig-headers",
            "--httpsig-keyid",
            "--ssl-sessions",
        ] {
            assert!(flags.contains(&flag), "{flag}");
            assert!(long_option_takes_value("curl", flags, flag), "{flag}");
            let inline = format!("{flag}=value");
            assert!(!long_option_takes_value("curl", flags, &inline), "{inline}");
        }
        for flag in [
            "--expand-url",
            "--expand-header",
            "--expand-data",
            "--expand-proxy",
            "--expand-proxy1.0",
            "--expand-user",
            "--expand-variable",
            "--expand-output",
            "--expand-upload-file",
            "--expand-cert",
            "--expand-key",
        ] {
            assert!(long_option_takes_value("curl", flags, flag), "{flag}");
            let inline = format!("{flag}=value");
            assert!(!long_option_takes_value("curl", flags, &inline), "{inline}");
        }
    }

    #[test]
    fn httpie_cert_key_password_options_take_arguments() {
        for name in ["http", "https", "xh"] {
            let flags = value_flags_for(name);
            for flag in [
                "--cert-key-pass",
                "--proxy-cert",
                "--proxy-cert-key",
                "--proxy-cert-key-pass",
            ] {
                assert!(flags.contains(&flag), "{name}: {flag}");
            }
        }
    }

    #[test]
    fn url_scheme_port_maps_supported_schemes() {
        for (url, port) in [
            ("http://files.example/report", 80),
            ("https://files.example/report", 443),
            ("ftp://files.example/report", 21),
            ("ftps://files.example/report", 990),
            ("ssh://host.example/project.git", 22),
            ("sftp://host.example/project", 22),
            ("git://host.example/project.git", 9418),
            ("ws://host.example/socket", 80),
            ("wss://host.example/socket", 443),
            ("telnet://host.example", 23),
            ("smtp://mail.example", 25),
            ("smtps://mail.example", 465),
            ("imap://mail.example", 143),
            ("imaps://mail.example", 993),
            ("pop3://mail.example", 110),
            ("pop3s://mail.example", 995),
            ("ldap://dir.example", 389),
            ("ldaps://dir.example", 636),
            ("rsync://host.example/module", 873),
            ("tftp://host.example/file", 69),
            ("dict://dict.example/def", 2628),
            ("nntp://news.example/group", 119),
            ("gopher://gopher.example", 70),
        ] {
            assert_eq!(url_scheme_port(url), Some(port), "{url}");
        }
        assert_eq!(url_scheme_port("FTP://files.example/report"), Some(21));
        assert_eq!(url_scheme_port("custom://files.example/report"), None);
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn curl_static_variables_resolve_expanded_network_options() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let proxy = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--variable",
                "proxy=http://s3cr3t:p4ss@blocked.example:8080",
                "--expand-proxy1.0",
                "{{proxy}}",
                "https://allowed.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(proxy.domains.contains(&"blocked.example".to_string()));
        assert!(proxy.domains.contains(&"allowed.example".to_string()));
        assert!(proxy.ports.contains(&8080), "{:?}", proxy.ports);
        assert!(proxy.ports.contains(&443), "{:?}", proxy.ports);
        assert!(proxy
            .targets
            .iter()
            .any(|target| target.contains("blocked.example")));
        assert!(!proxy
            .domains
            .iter()
            .any(|domain| domain.contains("s3cr3t") || domain.contains("p4ss")));

        let trimmed = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--variable=url=  https://files.example/report  ",
                "--expand-url",
                "{{url:trim}}",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(trimmed.domains.contains(&"files.example".to_string()));
        assert!(trimmed.ports.contains(&443), "{:?}", trimmed.ports);
        assert!(trimmed
            .targets
            .contains(&"https://files.example/report".to_string()));

        let unresolved = analyze_network(
            "curl",
            &[],
            &[],
            &args(&["--expand-url", "{{missing}}"]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(!unresolved.targets.is_empty());
        assert!(unresolved
            .targets
            .iter()
            .any(|target| target.contains("unknown.invalid")));
        assert!(unresolved.domains.contains(&"unknown.invalid".to_string()));
        assert!(unresolved.ports.contains(&80), "{:?}", unresolved.ports);

        let unresolved_proxy = analyze_network(
            "curl",
            &[],
            &[],
            &args(&[
                "--expand-proxy1.0",
                "{{missing}}",
                "https://allowed.example",
            ]),
            &[NetworkOperation::Send],
            None,
        );
        assert!(unresolved_proxy
            .domains
            .contains(&"unknown.invalid".to_string()));
        assert!(unresolved_proxy
            .domains
            .contains(&"allowed.example".to_string()));
        assert!(!unresolved_proxy.targets.is_empty());
    }

    #[test]
    fn curl_trim_chains_resolve_expanded_network_destinations() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let trimmed_chain = args(&[
            "--variable=url=  https://files.example:8443/report  ",
            "--expand-url",
            "{{url:trim,trim}}",
        ]);
        assert_eq!(
            curl_destination_values(&trimmed_chain),
            vec![("https://files.example:8443/report".to_string(), None)]
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &trimmed_chain,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.domains.contains(&"files.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .contains(&"https://files.example:8443/report".to_string()));
        assert!(!analysis.domains.contains(&"unknown.invalid".to_string()));

        for items in [
            &[
                "--variable",
                "url=https://blocked.example:8443",
                "--expand-url",
                "{{url:trim,64dec}}",
            ][..],
            &[
                "--variable",
                "url=https://blocked.example:8443",
                "--expand-url",
                "{{url:trim:trim}}",
            ][..],
            &[
                "--variable",
                "url=https://blocked.example:8443",
                "--expand-url",
                "{{url:trim,}}",
            ][..],
            &[
                "--variable",
                "url=$URL",
                "--expand-url",
                "{{url:trim,trim}}",
            ][..],
            &["--expand-url", "{{missing:trim,trim}}"][..],
        ] {
            let raw = args(items);
            let values = curl_destination_values(&raw);
            assert_eq!(values.len(), 1, "{items:?}: {values:?}");
            assert!(
                values[0].0.contains("unknown.invalid") && values[0].0.contains("unresolved"),
                "{items:?}: {values:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{items:?}: {:?}",
                analysis.domains
            );
            assert!(
                !analysis.domains.contains(&"blocked.example".to_string()),
                "{items:?}: {:?}",
                analysis.domains
            );
        }
    }

    #[test]
    fn curl_trim_resolution_uses_ascii_whitespace_only() {
        let mut variables = CurlVariables::default();
        let nbsp = '\u{00a0}';
        variables.observe(&format!("value={nbsp}report.txt{nbsp}"), false);
        let resolved = variables.resolve("{{value:trim}}");
        assert_eq!(resolved.value, format!("{nbsp}report.txt{nbsp}"));
        assert!(!resolved.unresolved);

        let ascii = " \t\n\r\x0b\x0c";
        variables.observe(&format!("value={ascii}report.txt{ascii}"), false);
        let resolved = variables.resolve("{{value:trim}}");
        assert_eq!(resolved.value, "report.txt");
        assert!(!resolved.unresolved);
    }

    #[test]
    fn docker_option_scan_end_handles_trailing_value_flags_without_panic() {
        for items in [
            &["run", "--name"][..],
            &["run", "-p"][..],
            &["run", "--publish"][..],
            &["container", "run", "--name"][..],
        ] {
            let raw = args(items);
            assert!(
                destination_option_values(&raw, "docker").is_empty(),
                "{items:?}"
            );
        }

        let raw = args(&[
            "run",
            "--name",
            "container",
            "--host",
            "tcp://daemon.example:2375",
        ]);
        assert_eq!(
            destination_option_values(&raw, "docker"),
            vec!["tcp://daemon.example:2375".to_string()]
        );
    }

    #[test]
    fn curl_variable_expansion_is_bounded() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let mut raw = args(&["--variable", "x=ab"]);
        for _ in 0..20 {
            raw.extend(args(&["--expand-variable", "x={{x}}{{x}}"]));
        }
        raw.extend(args(&[
            "--expand-url",
            "{{x}}",
            "--variable",
            "ok=https://allowed.example:8443",
            "--expand-url",
            "{{ok}}",
        ]));
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert!(
            analysis
                .targets
                .iter()
                .any(|target| target.contains("unknown.invalid")),
            "{:?}",
            analysis.targets
        );
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));
        assert!(analysis.domains.contains(&"allowed.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);

        let mut variables = CurlVariables::default();
        variables.observe("x=ab", false);
        for _ in 0..20 {
            variables.observe("x={{x}}{{x}}", true);
        }
        let resolved = variables.resolve("{{x}}");
        assert!(resolved.unresolved);
        assert!(resolved.value.len() <= CURL_VARIABLE_MAX_VALUE_BYTES);
    }

    #[test]
    fn curl_destination_values_carry_variables_across_segments() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for separator in ["--next", "-:"] {
            let raw = args(&[
                "--variable",
                "url=https://blocked.example:8443",
                "https://allowed.example",
                separator,
                "--expand-url",
                "{{url}}",
            ]);
            assert_eq!(
                curl_destination_values(&raw),
                vec![("https://blocked.example:8443".to_string(), None)],
                "{separator}"
            );

            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"blocked.example".to_string()),
                "{separator}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"allowed.example".to_string()),
                "{separator}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{separator}: {:?}",
                analysis.ports
            );
        }

        let proto = args(&[
            "--variable",
            "host=first.example/a",
            "--proto-default",
            "https",
            "--expand-url",
            "{{host}}",
            "--next",
            "--proto-default",
            "http",
            "--expand-url",
            "{{host}}",
        ]);
        assert_eq!(
            curl_destination_values(&proto),
            vec![
                ("first.example/a".to_string(), Some(443)),
                ("first.example/a".to_string(), Some(80)),
            ]
        );
    }

    #[test]
    fn curl_partial_unresolved_expansion_preserves_known_authority() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let raw = args(&["--expand-url", "https://blocked.example:8443/{{missing}}"]);
        assert_eq!(
            destination_option_values(&raw, "curl"),
            vec![
                "https://blocked.example:8443/unresolved-curl-expansion".to_string(),
                "https://unknown.invalid/unresolved-curl-expansion".to_string(),
            ]
        );
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert!(analysis.domains.contains(&"blocked.example".to_string()));
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("blocked.example") && target.contains("8443")));
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("unknown.invalid") && target.contains("unresolved")));
    }

    #[test]
    fn curl_schemeless_unresolved_authority_is_preserved() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let unresolved = args(&[
            "--proto-default",
            "https",
            "--expand-url",
            "files.example:8443/{{missing}}",
        ]);
        let values = curl_destination_values(&unresolved);
        assert!(
            values
                .iter()
                .any(|(value, _)| value == "files.example:8443/unresolved-curl-expansion"),
            "{values:?}"
        );
        assert!(
            values
                .iter()
                .any(|(value, _)| value.contains("unknown.invalid") && value.contains("unresolved")),
            "{values:?}"
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &unresolved,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.domains.contains(&"files.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("files.example") && target.contains("8443")));

        let huge = "a".repeat(CURL_VARIABLE_MAX_VALUE_BYTES - 1024);
        let oversized = args(&[
            "--proto-default",
            "https",
            "--variable",
            &format!("huge={huge}"),
            "--expand-url",
            "files.example:8443/{{huge}}{{huge}}",
        ]);
        let values = curl_destination_values(&oversized);
        assert!(
            values
                .iter()
                .any(|(value, _)| value == "files.example:8443/unresolved-curl-expansion"),
            "{values:?}"
        );
        assert!(
            values
                .iter()
                .any(|(value, _)| value.contains("unknown.invalid") && value.contains("unresolved")),
            "{values:?}"
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &oversized,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.domains.contains(&"files.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("files.example") && target.contains("8443")));
    }

    #[test]
    fn curl_schemeless_userinfo_unresolved_and_overflow_authority_is_preserved() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let unresolved = args(&[
            "--proto-default",
            "https",
            "--expand-url",
            "alice@files.example:8443/{{missing}}",
        ]);
        let values = curl_destination_values(&unresolved);
        assert!(
            values
                .iter()
                .any(|(value, _)| value.contains("files.example:8443/unresolved-curl-expansion")),
            "{values:?}"
        );
        assert!(
            values
                .iter()
                .any(|(value, _)| value.contains("unknown.invalid") && value.contains("unresolved")),
            "{values:?}"
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &unresolved,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.domains.contains(&"files.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("files.example") && target.contains("8443")));

        let huge = "a".repeat(CURL_VARIABLE_MAX_VALUE_BYTES - 1024);
        let oversized = args(&[
            "--proto-default",
            "https",
            "--variable",
            &format!("huge={huge}"),
            "--expand-url",
            "alice@files.example:8443/{{huge}}{{huge}}",
        ]);
        let values = curl_destination_values(&oversized);
        assert!(
            values
                .iter()
                .any(|(value, _)| value.contains("files.example:8443/unresolved-curl-expansion")),
            "{values:?}"
        );
        assert!(
            values
                .iter()
                .any(|(value, _)| value.contains("unknown.invalid") && value.contains("unresolved")),
            "{values:?}"
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &oversized,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.domains.contains(&"files.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("files.example") && target.contains("8443")));
    }

    #[test]
    fn curl_unmatched_placeholders_charge_work_once_and_fail_closed() {
        let small = CurlVariables::default();
        let resolved = small.resolve("files.example/{{unclosed");
        assert!(resolved.unresolved);
        assert_eq!(resolved.value, "files.example/{{unclosed");
        assert!(small.work.get() <= CURL_EXPANSION_MAX_WORK_BYTES);

        let variables = CurlVariables::default();
        let input = "{".repeat(CURL_EXPANSION_MAX_WORK_BYTES + 16);
        let resolved = variables.resolve(&input);
        assert!(resolved.unresolved);
        assert_eq!(resolved.value, CURL_EXPANSION_OVERFLOW_MARKER);
        assert!(variables.work.get() <= CURL_EXPANSION_MAX_WORK_BYTES);
    }

    #[test]
    fn curl_ranged_variable_assignment_invalidates_base() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let raw = args(&[
            "--variable",
            "url=https://allowed.example",
            "--variable",
            "url[0-]=https://blocked.example:8443",
            "--expand-url",
            "{{url}}",
        ]);
        let values = curl_destination_values(&raw);
        assert_eq!(values.len(), 1, "{values:?}");
        assert!(values[0].0.contains("unknown.invalid"), "{values:?}");
        assert!(
            !values
                .iter()
                .any(|(value, _)| value.contains("allowed.example")),
            "{values:?}"
        );
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));
        assert!(!analysis.domains.contains(&"allowed.example".to_string()));

        let expanded_name = args(&[
            "--variable",
            "name=url[0-]",
            "--variable",
            "url=https://allowed.example",
            "--expand-variable",
            "{{name}}=https://blocked.example:8443",
            "--expand-url",
            "{{url}}",
        ]);
        let values = curl_destination_values(&expanded_name);
        assert_eq!(values.len(), 1, "{values:?}");
        assert!(values[0].0.contains("unknown.invalid"), "{values:?}");
        assert!(
            !values
                .iter()
                .any(|(value, _)| value.contains("allowed.example")),
            "{values:?}"
        );

        let bracketed = args(&[
            "--variable",
            "def=url=https://[2001:db8::1]/report[0]",
            "--expand-variable",
            "{{def}}",
            "--expand-url",
            "{{url}}",
        ]);
        assert_eq!(
            curl_destination_values(&bracketed),
            vec![("https://[2001:db8::1]/report[0]".to_string(), None)]
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &bracketed,
            &[NetworkOperation::Send],
            None,
        );
        assert!(
            analysis
                .targets
                .contains(&"https://[2001:db8::1]/report[0]".to_string()),
            "{:?}",
            analysis.targets
        );
        assert!(
            analysis.ip_addresses.contains(&"2001:db8::1".to_string()),
            "{:?}",
            analysis.ip_addresses
        );
        assert!(!analysis.domains.contains(&"unknown.invalid".to_string()));
    }

    #[test]
    fn curl_expanded_assignment_names_resolve_and_fail_closed() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let resolved = args(&[
            "--variable",
            "name=url",
            "--variable",
            "url=https://allowed.example",
            "--expand-variable",
            "{{name}}=https://blocked.example:8443/report",
            "--expand-url",
            "{{url}}",
        ]);
        assert_eq!(
            curl_destination_values(&resolved),
            vec![("https://blocked.example:8443/report".to_string(), None)]
        );

        for assignment in [
            "--expand-variable {{name}}=https://blocked.example/{{missing}}",
            "--variable {{name}}=https://blocked.example/{{missing}}",
        ] {
            let (option, value) = assignment.split_once(' ').unwrap();
            let raw = args(&[
                "--variable",
                "name=url",
                "--variable",
                "url=https://allowed.example",
                option,
                value,
                "--expand-url",
                "{{url}}",
            ]);
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{assignment}: {:?}",
                analysis.domains
            );
            assert!(
                !analysis.domains.contains(&"allowed.example".to_string()),
                "{assignment}: {:?}",
                analysis.domains
            );
        }

        let unresolved_name = args(&[
            "--variable",
            "url=https://allowed.example",
            "--expand-variable",
            "{{unknown}}=https://blocked.example",
            "--expand-url",
            "{{url}}",
        ]);
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &unresolved_name,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));
        assert!(!analysis.domains.contains(&"allowed.example".to_string()));
    }

    #[test]
    fn curl_expansion_overflow_preserves_known_authority() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let huge = "a".repeat(CURL_VARIABLE_MAX_VALUE_BYTES - 1024);
        let raw = args(&[
            "--variable",
            &format!("huge={huge}"),
            "--expand-url",
            "https://blocked.example:8443/{{huge}}{{huge}}",
        ]);
        let values = curl_destination_values(&raw);
        assert!(
            values
                .iter()
                .any(|(value, _)| value == "https://blocked.example:8443/unresolved-curl-expansion"),
            "{values:?}"
        );
        assert!(
            values
                .iter()
                .any(|(value, _)| value.contains("unknown.invalid") && value.contains("unresolved")),
            "{values:?}"
        );
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert!(analysis.domains.contains(&"blocked.example".to_string()));
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("blocked.example") && target.contains("8443")));
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("unknown.invalid") && target.contains("unresolved")));

        let chained = args(&[
            "--variable",
            &format!("huge={huge}"),
            "--variable",
            "base=https://blocked.example:8443/",
            "--expand-url",
            "{{base}}{{huge}}{{huge}}",
        ]);
        let values = curl_destination_values(&chained);
        assert!(
            values
                .iter()
                .any(|(value, _)| value == "https://blocked.example:8443/unresolved-curl-expansion"),
            "{values:?}"
        );
        assert!(
            values
                .iter()
                .any(|(value, _)| value.contains("unknown.invalid") && value.contains("unresolved")),
            "{values:?}"
        );
        let analysis = analyze_network("curl", &[], &[], &chained, &[NetworkOperation::Send], None);
        assert!(analysis.domains.contains(&"blocked.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
    }

    #[test]
    fn curl_proto_default_applies_to_earlier_positional_urls() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let destination = "files.example/report";
        for raw in [
            args(&[destination, "--proto-default", "https"]),
            args(&[destination, "--proto-default=https"]),
            args(&[destination, "--expand-proto-default", "https"]),
            args(&[
                "--variable",
                "proto=https",
                destination,
                "--expand-proto-default",
                "{{proto}}",
            ]),
        ] {
            assert_eq!(
                curl_positional_destination_values(&raw),
                vec![(destination.to_string(), Some(443))],
                "{raw:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert_eq!(
                analysis.domains,
                vec!["files.example".to_string()],
                "{raw:?}"
            );
            assert_eq!(analysis.ports, vec![443], "{raw:?}");
            assert_eq!(analysis.targets, vec![destination.to_string()], "{raw:?}");
        }

        // Without --proto-default positional URLs keep the HTTP default port.
        let plain = args(&[destination]);
        assert_eq!(
            curl_positional_destination_values(&plain),
            vec![(destination.to_string(), None)]
        );
        let analysis = analyze_network("curl", &[], &[], &plain, &[NetworkOperation::Send], None);
        assert_eq!(analysis.ports, vec![80], "{plain:?}");
    }

    #[test]
    fn curl_overflow_recovers_authority_from_rejected_chunk() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let overflow = "a".repeat(CURL_VARIABLE_MAX_VALUE_BYTES);
        let raw = args(&[
            "--variable",
            "host=blocked.example:8443",
            "--expand-url",
            &format!("https://{{{{host}}}}/{overflow}"),
        ]);
        let values = curl_destination_values(&raw);
        assert!(
            values
                .iter()
                .any(|(value, _)| value == "https://blocked.example:8443/unresolved-curl-expansion"),
            "{values:?}"
        );
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert!(analysis.domains.contains(&"blocked.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("blocked.example")
                && target.contains("8443")
                && target.contains("unresolved")));

        let prefix = "files.example:8443/";
        let mut substitution = String::from(prefix);
        substitution.push_str(&"b".repeat(CURL_VARIABLE_MAX_VALUE_BYTES - prefix.len()));
        assert_eq!(substitution.len(), CURL_VARIABLE_MAX_VALUE_BYTES);
        let raw = args(&[
            "--variable",
            &format!("x={substitution}"),
            "--expand-url",
            "https://{{x}}",
        ]);
        let values = curl_destination_values(&raw);
        assert!(
            values
                .iter()
                .any(|(value, _)| value == "https://files.example:8443/unresolved-curl-expansion"),
            "{values:?}"
        );
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert!(analysis.domains.contains(&"files.example".to_string()));
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis
            .targets
            .iter()
            .any(|target| target.contains("files.example")
                && target.contains("8443")
                && target.contains("unresolved")));
    }

    #[test]
    fn curl_trim_expansion_charges_work_budget() {
        for expression in ["{{space:trim}}", "{{space:trim,trim}}"] {
            let mut variables = CurlVariables::default();
            let spaces = " ".repeat(CURL_VARIABLE_MAX_VALUE_BYTES);
            variables.observe(&format!("space={spaces}"), false);
            let mut overflowed = false;
            for _ in 0..(CURL_EXPANSION_MAX_WORK_BYTES / CURL_VARIABLE_MAX_VALUE_BYTES + 2) {
                let resolved = variables.resolve(expression);
                if resolved.unresolved {
                    assert_eq!(resolved.value, CURL_EXPANSION_OVERFLOW_MARKER);
                    overflowed = true;
                    break;
                }
                assert!(resolved.value.is_empty());
            }
            assert!(overflowed, "{expression}");
            assert!(variables.work.get() <= CURL_EXPANSION_MAX_WORK_BYTES);
        }
    }

    #[test]
    fn curl_dynamic_and_reassigned_variables_fail_closed() {
        for reassignment in [
            "url=$URL",
            "url=https://user@$HOST",
            "url@values.txt",
            "url=`printf x`",
            "%url",
        ] {
            let raw = args(&[
                "--variable",
                "url=https://blocked.example:8443",
                "--expand-url",
                "{{url}}",
                "--variable",
                reassignment,
                "--expand-url",
                "{{url}}",
            ]);
            let values = curl_destination_values(&raw);
            assert_eq!(values.len(), 2, "{reassignment}: {values:?}");
            assert_eq!(
                values[0],
                ("https://blocked.example:8443".to_string(), None),
                "{reassignment}"
            );
            assert!(
                values[1].0.contains("unknown.invalid"),
                "{reassignment}: {values:?}"
            );
        }
    }

    #[test]
    fn curl_ipfs_gateway_registers_explicit_endpoint() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let gateway = "http://gateway.example:8080";
        for raw in [
            args(&["--ipfs-gateway", gateway, "ipfs://bafybeigagd5nmnn2iys2f3"]),
            args(&[
                "--ipfs-gateway=http://gateway.example:8080",
                "ipfs://bafybeigagd5nmnn2iys2f3",
            ]),
            args(&[
                "--expand-ipfs-gateway",
                gateway,
                "ipfs://bafybeigagd5nmnn2iys2f3",
            ]),
            args(&[
                "--variable",
                "gw=http://gateway.example:8080",
                "--expand-ipfs-gateway",
                "{{gw}}",
                "ipfs://bafybeigagd5nmnn2iys2f3",
            ]),
        ] {
            let endpoints = curl_explicit_endpoints(&raw);
            assert_eq!(endpoints.len(), 1, "{raw:?}: {endpoints:?}");
            assert_eq!(endpoints[0].value, gateway, "{raw:?}");
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"gateway.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8080),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        let credentialed = args(&[
            "--ipfs-gateway",
            "http://s3cr3t:p4ss@gateway.example:8080",
            "ipfs://bafybeigagd5nmnn2iys2f3",
        ]);
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &credentialed,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.domains.contains(&"gateway.example".to_string()));
        assert!(analysis.ports.contains(&8080));
        assert!(!analysis
            .domains
            .iter()
            .any(|domain| domain.contains("s3cr3t") || domain.contains("p4ss")));
    }

    #[test]
    fn curl_url_list_operands_keep_unresolved_network_evidence() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for items in [
            &["--url", "@urls.txt"][..],
            &["--url=@urls.txt"][..],
            &["--url", "@-"][..],
            &["--url=@-"][..],
        ] {
            let raw = args(items);
            let values = curl_destination_values(&raw);
            assert!(
                values.iter().any(|(value, _)| {
                    value.contains("unknown.invalid") && value.contains("unresolved")
                }),
                "{items:?}: {values:?}"
            );
            let option_values = destination_option_values(&raw, "curl");
            assert!(
                option_values
                    .iter()
                    .any(|value| value.contains("unknown.invalid")),
                "{items:?}: {option_values:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                !analysis.targets.is_empty(),
                "{items:?}: {:?}",
                analysis.targets
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{items:?}: {:?}",
                analysis.domains
            );
        }

        let literal = args(&["--url", "https://example.com/report"]);
        assert_eq!(
            curl_destination_values(&literal),
            vec![("https://example.com/report".to_string(), None)]
        );
        assert_eq!(
            destination_option_values(&literal, "curl"),
            vec!["https://example.com/report".to_string()]
        );
    }

    #[test]
    fn curl_clustered_colon_resets_transfer_proto_default() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for separator in ["-s:", "-sO:", "-O:"] {
            let raw = args(&[
                "--proto-default",
                "https",
                "first.example/a",
                separator,
                "second.example/b",
            ]);
            assert_eq!(
                curl_positional_destination_values(&raw),
                vec![
                    ("first.example/a".to_string(), Some(443)),
                    ("second.example/b".to_string(), None),
                ],
                "{separator}"
            );
            assert_eq!(curl_proto_default_port(&raw), None, "{separator}");
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"first.example".to_string()),
                "{separator}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"second.example".to_string()),
                "{separator}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&443),
                "{separator}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&80),
                "{separator}: {:?}",
                analysis.ports
            );
        }

        let urls = args(&[
            "--proto-default",
            "https",
            "--url",
            "first.example/a",
            "-s:",
            "--url",
            "second.example/b",
        ]);
        assert_eq!(
            curl_destination_values(&urls),
            vec![
                ("first.example/a".to_string(), Some(443)),
                ("second.example/b".to_string(), None),
            ]
        );

        let attached = args(&[
            "--proto-default",
            "https",
            "first.example/a",
            "-w%output{a:b}",
            "second.example/b",
        ]);
        assert_eq!(
            curl_positional_destination_values(&attached),
            vec![
                ("first.example/a".to_string(), Some(443)),
                ("second.example/b".to_string(), Some(443)),
            ]
        );
    }

    #[test]
    fn curl_unresolved_userinfo_preserves_static_host_and_port() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for raw in [
            args(&[
                "--variable",
                "u=alice",
                "--expand-url",
                "https://{{u:url}}@files.example:8443/report",
            ]),
            args(&[
                "--variable",
                "u=alice",
                "--proto-default",
                "https",
                "--expand-url",
                "{{u:url}}@files.example:8443/report",
            ]),
            args(&[
                "--expand-url",
                "https://alice@files.example:8443/{{missing}}",
            ]),
        ] {
            let values = curl_destination_values(&raw);
            assert!(
                values.iter().any(|(value, _)| {
                    value.contains("files.example:8443/unresolved-curl-expansion")
                }),
                "{raw:?}: {values:?}"
            );
            assert!(
                values.iter().any(|(value, _)| {
                    value.contains("unknown.invalid") && value.contains("unresolved")
                }),
                "{raw:?}: {values:?}"
            );
            for (value, _) in &values {
                assert!(
                    !value.contains("u:url") && !value.contains("alice"),
                    "{raw:?}: {value}"
                );
            }
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"files.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.iter().any(|target| {
                    target.contains("files.example")
                        && target.contains("8443")
                        && target.contains("unresolved")
                }),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert!(
                analysis
                    .targets
                    .iter()
                    .any(|target| target.contains("unknown.invalid")),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert!(
                analysis
                    .targets
                    .iter()
                    .all(|target| !target.contains("u:url") && !target.contains("alice")),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert!(
                analysis
                    .domains
                    .iter()
                    .all(|domain| !domain.contains("u:url") && !domain.contains("alice")),
                "{raw:?}: {:?}",
                analysis.domains
            );
        }
    }

    #[test]
    fn curl_unresolved_userinfo_ipfs_gateway_preserves_static_host_and_port() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for gateway in [
            "http://{{u:url}}@gateway.example:8443",
            "{{u:url}}@gateway.example:8443",
        ] {
            let raw = args(&[
                "--variable",
                "u=alice",
                "--expand-ipfs-gateway",
                gateway,
                "ipfs://bafybeigagd5nmnn2iys2f3",
            ]);
            let endpoints = curl_explicit_endpoints(&raw);
            assert!(
                endpoints.iter().any(|endpoint| {
                    endpoint
                        .value
                        .contains("gateway.example:8443/unresolved-curl-expansion")
                }),
                "{gateway}: {endpoints:?}"
            );
            assert!(
                endpoints
                    .iter()
                    .any(|endpoint| endpoint.value.contains("unknown.invalid")),
                "{gateway}: {endpoints:?}"
            );
            assert!(
                endpoints
                    .iter()
                    .all(|endpoint| !endpoint.value.contains("u:url")
                        && !endpoint.value.contains("alice")),
                "{gateway}: {endpoints:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"gateway.example".to_string()),
                "{gateway}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{gateway}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.iter().any(|target| {
                    target.contains("gateway.example")
                        && target.contains("8443")
                        && target.contains("unresolved")
                }),
                "{gateway}: {:?}",
                analysis.targets
            );
            assert!(
                analysis
                    .targets
                    .iter()
                    .all(|target| !target.contains("u:url") && !target.contains("alice")),
                "{gateway}: {:?}",
                analysis.targets
            );
        }
    }

    #[test]
    fn curl_expand_connect_to_unresolved_preserves_known_backend_fields() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for raw in [
            args(&[
                "--expand-connect-to",
                "{{h:url}}:443:backend.example:8443",
                "https://front.example",
            ]),
            args(&[
                "--expand-connect-to={{h:url}}:443:backend.example:8443",
                "https://front.example",
            ]),
        ] {
            let (_, connect_tos) = curl_connection_overrides(&raw);
            assert!(
                connect_tos
                    .iter()
                    .any(|spec| { spec.contains("backend.example") && spec.ends_with(":8443") }),
                "{raw:?}: {connect_tos:?}"
            );
            assert!(
                connect_tos
                    .iter()
                    .any(|spec| spec.contains("unknown.invalid")),
                "{raw:?}: {connect_tos:?}"
            );
            assert!(
                connect_tos.iter().all(|spec| !spec.contains("h:url")),
                "{raw:?}: {connect_tos:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"backend.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.contains(&"backend.example".to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
        }

        let port_only = args(&[
            "--expand-connect-to",
            "front.example:443:{{h:url}}:8443",
            "https://front.example",
        ]);
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &port_only,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));
        assert!(analysis
            .domains
            .iter()
            .all(|domain| !domain.contains("h:url")));

        let credentialed = args(&[
            "--expand-connect-to",
            "front.example:443:{{u:url}}@backend.example:8443",
            "https://front.example",
        ]);
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &credentialed,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.domains.contains(&"backend.example".to_string()));
        assert!(analysis.ports.contains(&8443));
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));
        assert!(analysis
            .domains
            .iter()
            .all(|domain| !domain.contains("u:url")));
        assert!(analysis
            .targets
            .iter()
            .all(|target| !target.contains("u:url")));
    }

    #[test]
    fn curl_colon_cluster_preserves_following_override_and_endpoint_options() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for raw in [
            args(&[
                "-s:o",
                "--connect-to",
                "second.example:443:backend.example:8443",
                "https://second.example",
            ]),
            args(&[
                "-s:o-",
                "--connect-to",
                "second.example:443:backend.example:8443",
                "https://second.example",
            ]),
            args(&[
                "-s:o",
                "--connect-to=second.example:443:backend.example:8443",
                "https://second.example",
            ]),
        ] {
            let (_, connect_tos) = curl_connection_overrides(&raw);
            assert!(
                connect_tos
                    .iter()
                    .any(|spec| spec.contains("backend.example") && spec.ends_with(":8443")),
                "{raw:?}: {connect_tos:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"second.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"backend.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        for raw in [
            args(&[
                "-s:o",
                "--resolve",
                "allowed.example:443:blocked.example",
                "https://allowed.example",
            ]),
            args(&[
                "-s:o",
                "--resolve=allowed.example:443:blocked.example",
                "https://allowed.example",
            ]),
        ] {
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"blocked.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&443),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        for raw in [
            args(&[
                "-s:o",
                "--proxy",
                "http://proxy.example",
                "https://allowed.example",
            ]),
            args(&[
                "-s:o",
                "--proxy=http://proxy.example",
                "https://allowed.example",
            ]),
        ] {
            let endpoints = curl_explicit_endpoints(&raw);
            assert!(
                endpoints
                    .iter()
                    .any(|endpoint| endpoint.value == "http://proxy.example"
                        && endpoint.default_port == Some(1080)),
                "{raw:?}: {endpoints:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"proxy.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&1080),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                !analysis.ports.contains(&80),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        let explicit_proxy = args(&[
            "-s:o",
            "--proxy",
            "http://proxy.example:8080",
            "https://allowed.example",
        ]);
        let endpoints = curl_explicit_endpoints(&explicit_proxy);
        assert!(
            endpoints
                .iter()
                .any(|endpoint| endpoint.value == "http://proxy.example:8080"),
            "{endpoints:?}"
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &explicit_proxy,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.ports.contains(&8080), "{:?}", analysis.ports);
        assert!(analysis.ports.contains(&443), "{:?}", analysis.ports);
        assert!(!analysis.ports.contains(&1080), "{:?}", analysis.ports);
        assert!(!analysis.ports.contains(&80), "{:?}", analysis.ports);

        for raw in [
            args(&[
                "-s:o",
                "--doh-url",
                "https://doh.example:8443/dns-query",
                "https://allowed.example",
            ]),
            args(&[
                "-s:o",
                "--doh-url=https://doh.example:8443/dns-query",
                "https://allowed.example",
            ]),
        ] {
            let endpoints = curl_explicit_endpoints(&raw);
            assert!(
                endpoints.iter().any(|endpoint| {
                    endpoint.value == "https://doh.example:8443/dns-query"
                        && endpoint.default_port == Some(443)
                }),
                "{raw:?}: {endpoints:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"doh.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        for raw in [
            args(&[
                "-s:o",
                "--dns-servers",
                "192.0.2.53:5353",
                "https://allowed.example",
            ]),
            args(&[
                "-s:o",
                "--dns-servers=192.0.2.53:5353",
                "https://allowed.example",
            ]),
        ] {
            assert_eq!(
                curl_dns_servers(&raw),
                vec!["192.0.2.53:5353".to_string()],
                "{raw:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.53".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.ports.contains(&5353),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        let mut separators = 0usize;
        assert!(!walk_curl_short_cluster("-o:file", &mut || {
            separators += 1;
        }));
        assert_eq!(separators, 0);
        assert!(!walk_curl_short_cluster(
            "-xhttp://proxy.example:8080",
            &mut || {
                separators += 1;
            }
        ));
        assert_eq!(separators, 0);
        for raw in [
            args(&["-xhttp://proxy.example:8080", "https://allowed.example"]),
            args(&["-sxhttp://proxy.example:8080", "https://allowed.example"]),
        ] {
            let endpoints = curl_explicit_endpoints(&raw);
            assert_eq!(endpoints.len(), 1, "{raw:?}: {endpoints:?}");
            assert_eq!(endpoints[0].value, "http://proxy.example:8080", "{raw:?}");
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"proxy.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8080),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                !analysis.ports.contains(&80),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }

        let trailing = args(&["-s:o-", "-O", "https://files.example/report"]);
        assert_eq!(
            candidate_target_args("curl", &trailing),
            vec!["https://files.example/report"]
        );
        assert!(destination_option_values(&trailing, "curl").is_empty());
        let destination = args(&["-s:o", "--url", "https://files.example/report"]);
        assert_eq!(
            destination_option_values(&destination, "curl"),
            vec!["https://files.example/report".to_string()]
        );
        assert_eq!(
            curl_positional_destination_values(&trailing),
            vec![("https://files.example/report".to_string(), None)]
        );
        let (resolves, connect_tos) = curl_connection_overrides(&trailing);
        assert!(resolves.is_empty(), "{resolves:?}");
        assert!(connect_tos.is_empty(), "{connect_tos:?}");
        assert!(curl_explicit_endpoints(&trailing).is_empty());
        assert!(curl_dns_servers(&trailing).is_empty());
    }

    #[test]
    fn curl_expand_resolve_unresolved_preserves_known_addresses_and_ports() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for raw in [
            args(&[
                "--expand-resolve",
                "{{h:url}}:443:192.0.2.7",
                "https://front.example",
            ]),
            args(&[
                "--expand-resolve={{h:url}}:443:192.0.2.7",
                "https://front.example",
            ]),
            args(&[
                "--expand-resolve",
                "+{{h:url}}:443:192.0.2.7",
                "https://front.example",
            ]),
        ] {
            let (resolves, _) = curl_connection_overrides(&raw);
            assert!(
                resolves
                    .iter()
                    .any(|spec| spec.contains("192.0.2.7") && spec.contains(":443:")),
                "{raw:?}: {resolves:?}"
            );
            assert!(
                resolves.iter().any(|spec| spec.contains("unknown.invalid")),
                "{raw:?}: {resolves:?}"
            );
            assert!(
                resolves.iter().all(|spec| !spec.contains("h:url")),
                "{raw:?}: {resolves:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.7".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.ports.contains(&443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.contains(&"192.0.2.7".to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis
                    .targets
                    .iter()
                    .all(|target| !target.contains("h:url")),
                "{raw:?}: {:?}",
                analysis.targets
            );
        }

        for raw in [
            args(&[
                "--expand-resolve",
                "front.example:8443:[2001:db8::1],192.0.2.7,{{missing}}",
                "https://allowed.example",
            ]),
            args(&[
                "--expand-resolve=+front.example:8443:[2001:db8::1],192.0.2.7,{{missing}}",
                "https://allowed.example",
            ]),
        ] {
            let (resolves, _) = curl_connection_overrides(&raw);
            assert!(
                resolves.iter().any(|spec| {
                    spec.contains("front.example:8443")
                        && spec.contains("[2001:db8::1]")
                        && spec.contains("192.0.2.7")
                }),
                "{raw:?}: {resolves:?}"
            );
            assert!(
                resolves.iter().all(|spec| !spec.contains("missing")),
                "{raw:?}: {resolves:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ip_addresses.contains(&"2001:db8::1".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.7".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
        }

        let port_only = args(&[
            "--expand-resolve",
            "front.example:{{p:url}}:192.0.2.7",
            "https://allowed.example",
        ]);
        let (resolves, _) = curl_connection_overrides(&port_only);
        assert!(
            resolves.iter().any(|spec| spec.contains("192.0.2.7")),
            "{resolves:?}"
        );
        assert!(
            resolves.iter().all(|spec| !spec.contains("p:url")),
            "{resolves:?}"
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &port_only,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.ip_addresses.contains(&"192.0.2.7".to_string()));
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));

        let credentialed = args(&[
            "--variable",
            "u=alice",
            "--expand-resolve",
            "{{u:url}}@front.example:8443:192.0.2.7",
            "https://allowed.example",
        ]);
        let (resolves, _) = curl_connection_overrides(&credentialed);
        assert!(
            resolves
                .iter()
                .any(|spec| spec.contains("front.example:8443:192.0.2.7")),
            "{resolves:?}"
        );
        assert!(
            resolves.iter().any(|spec| spec.contains("unknown.invalid")),
            "{resolves:?}"
        );
        assert!(
            resolves
                .iter()
                .all(|spec| !spec.contains("u:url") && !spec.contains("alice")),
            "{resolves:?}"
        );
        let analysis = analyze_network(
            "curl",
            &[],
            &[],
            &credentialed,
            &[NetworkOperation::Send],
            None,
        );
        assert!(analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis.ip_addresses.contains(&"192.0.2.7".to_string()));
        assert!(analysis.domains.contains(&"unknown.invalid".to_string()));
        assert!(
            analysis
                .targets
                .iter()
                .all(|target| !target.contains("u:url") && !target.contains("alice")),
            "{:?}",
            analysis.targets
        );
        assert!(
            analysis
                .domains
                .iter()
                .all(|domain| !domain.contains("u:url") && !domain.contains("alice")),
            "{:?}",
            analysis.domains
        );
    }

    #[test]
    fn curl_expand_resolve_large_address_lists_are_bounded() {
        let mut list = String::new();
        for index in 0..4000u32 {
            if index > 0 {
                list.push(',');
            }
            let value = index + 1;
            list.push_str(&format!(
                "10.{}.{}.{}",
                (value >> 16) & 0xff,
                (value >> 8) & 0xff,
                value & 0xff
            ));
        }
        let expansion = CurlExpansion {
            value: format!("{{{{h:url}}}}:443:{list}"),
            unresolved: true,
            known_authority: None,
            expanded_prefix: None,
        };
        let specs = curl_resolve_specs(&expansion, &expansion.value);
        assert_eq!(specs.len(), 2);
        let (host, port, addresses) =
            parse_curl_resolve(&specs[0]).expect("recovered resolve spec");
        assert_eq!(host.as_deref(), Some("unknown.invalid"));
        assert_eq!(port, 443);
        assert_eq!(addresses.len(), 4000);
        assert_eq!(addresses[0], "10.0.0.1");
        assert_eq!(addresses[3999], "10.0.15.160");
        assert!(specs[1].contains("unknown.invalid"));

        let mut huge_list = String::new();
        for index in 0..10000u32 {
            if index > 0 {
                huge_list.push(',');
            }
            let value = index + 1;
            huge_list.push_str(&format!(
                "10.{}.{}.{}",
                (value >> 16) & 0xff,
                (value >> 8) & 0xff,
                value & 0xff
            ));
        }
        let source = format!("front.example:8443:{huge_list}");
        assert!(source.len() > CURL_VARIABLE_MAX_VALUE_BYTES);
        let overflow = CurlExpansion {
            value: CURL_EXPANSION_OVERFLOW_MARKER.to_string(),
            unresolved: true,
            known_authority: None,
            expanded_prefix: None,
        };
        let specs = curl_resolve_specs(&overflow, &source);
        assert_eq!(specs.len(), 2);
        let (host, port, addresses) = parse_curl_resolve(&specs[0]).expect("bounded fallback spec");
        assert_eq!(host.as_deref(), Some("front.example"));
        assert_eq!(port, 8443);
        assert!(!addresses.is_empty());
        assert!(
            addresses.len() < 10000,
            "oversized fallback was not bounded: {}",
            addresses.len()
        );
        assert_eq!(addresses[0], "10.0.0.1");
        assert!(specs[1].contains("unknown.invalid"));
    }

    #[test]
    fn curl_expand_dns_servers_recovers_static_host_with_unresolved_port() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for raw in [
            args(&[
                "--variable",
                "p=5353",
                "--expand-dns-servers",
                "192.0.2.53:{{p:url}}",
                "https://front.example",
            ]),
            args(&[
                "--variable",
                "p=5353",
                "--expand-dns-servers=192.0.2.53:{{p:url}}",
                "https://front.example",
            ]),
        ] {
            let servers = curl_dns_servers(&raw);
            assert!(
                servers.iter().any(|server| server == "192.0.2.53"),
                "{raw:?}: {servers:?}"
            );
            assert!(
                servers.iter().any(|server| server == "unknown.invalid"),
                "{raw:?}: {servers:?}"
            );
            assert!(
                servers
                    .iter()
                    .all(|server| !server.contains("p:url") && !server.contains("5353")),
                "{raw:?}: {servers:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.53".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                !analysis.ports.contains(&5353),
                "{raw:?}: {:?}",
                analysis.ports
            );
        }
    }

    #[test]
    fn curl_expand_dns_servers_overflow_recovers_static_host() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let placeholders = "{{missing}}".repeat(CURL_EXPANSION_MAX_ITERATIONS + 1);
        let value = format!("192.0.2.53:{placeholders}");
        let inline = format!("--expand-dns-servers={value}");
        for raw in [
            args(&[
                "--expand-dns-servers",
                value.as_str(),
                "https://front.example",
            ]),
            args(&[inline.as_str(), "https://front.example"]),
        ] {
            let servers = curl_dns_servers(&raw);
            assert!(
                servers.iter().any(|server| server == "192.0.2.53"),
                "{raw:?}: {servers:?}"
            );
            assert!(
                servers.iter().any(|server| server == "unknown.invalid"),
                "{raw:?}: {servers:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.53".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
        }
    }

    #[test]
    fn curl_expand_dns_servers_oversized_overflow_preserves_static_host() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let placeholders =
            "{{missing}}".repeat(CURL_VARIABLE_MAX_VALUE_BYTES / "{{missing}}".len() + 1);
        let value = format!("192.0.2.53:{placeholders}");
        assert!(value.len() > CURL_VARIABLE_MAX_VALUE_BYTES);
        let inline = format!("--expand-dns-servers={value}");
        assert!(inline.len() > CURL_VARIABLE_MAX_VALUE_BYTES);
        for raw in [
            args(&[
                "--expand-dns-servers",
                value.as_str(),
                "https://front.example",
            ]),
            args(&[inline.as_str(), "https://front.example"]),
        ] {
            let servers = curl_dns_servers(&raw);
            assert_eq!(
                servers,
                vec!["192.0.2.53".to_string(), "unknown.invalid".to_string()],
                "{raw:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.53".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
        }
    }

    #[test]
    fn curl_expand_dns_servers_overflow_preserves_variable_derived_resolvers() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let huge = "h".repeat(CURL_VARIABLE_MAX_VALUE_BYTES);
        let huge_assignment = format!("huge={huge}");
        let value = "{{resolver}}:{{huge}}";
        let inline = format!("--expand-dns-servers={value}");
        for (resolver, expected_server, expected_ip) in [
            ("192.0.2.53", "192.0.2.53", "192.0.2.53"),
            ("[2001:db8::1]", "[2001:db8::1]", "2001:db8::1"),
        ] {
            let resolver_assignment = format!("resolver={resolver}");
            for raw in [
                args(&[
                    "--variable",
                    resolver_assignment.as_str(),
                    "--variable",
                    huge_assignment.as_str(),
                    "--expand-dns-servers",
                    value,
                    "https://front.example",
                ]),
                args(&[
                    "--variable",
                    resolver_assignment.as_str(),
                    "--variable",
                    huge_assignment.as_str(),
                    inline.as_str(),
                    "https://front.example",
                ]),
            ] {
                let servers = curl_dns_servers(&raw);
                assert!(
                    servers.iter().any(|server| server == expected_server),
                    "{raw:?}: {servers:?}"
                );
                assert!(
                    servers.iter().any(|server| server == "unknown.invalid"),
                    "{raw:?}: {servers:?}"
                );
                assert!(
                    servers
                        .iter()
                        .all(|server| !server.contains("huge") && !server.contains("resolver")),
                    "{raw:?}: {servers:?}"
                );
                let analysis =
                    analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
                assert!(
                    analysis.ip_addresses.contains(&expected_ip.to_string()),
                    "{raw:?}: {:?}",
                    analysis.ip_addresses
                );
                assert!(
                    analysis.domains.contains(&"unknown.invalid".to_string()),
                    "{raw:?}: {:?}",
                    analysis.domains
                );
            }
        }

        // A trailing comma entry followed by the overflowing expansion may have
        // been cut mid-field and must not be mistaken for a complete address.
        let trailing = args(&[
            "--variable",
            "resolver=192.0.2.53",
            "--variable",
            huge_assignment.as_str(),
            "--expand-dns-servers",
            "{{resolver}},10.0.0.1{{huge}}",
            "https://front.example",
        ]);
        assert_eq!(
            curl_dns_servers(&trailing),
            vec!["192.0.2.53".to_string(), "unknown.invalid".to_string()]
        );
    }

    #[test]
    fn curl_partial_unresolved_one_and_three_slash_preserves_authority() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for url in [
            "https:/example.org:8443/{{missing}}",
            "https:///example.org:8443/{{missing}}",
        ] {
            let raw = args(&["--expand-url", url]);
            let values = destination_option_values(&raw, "curl");
            assert!(
                values
                    .iter()
                    .any(|value| value == "https://example.org:8443/unresolved-curl-expansion"),
                "{url}: {values:?}"
            );
            assert!(
                values.iter().any(|value| {
                    value.contains("unknown.invalid") && value.contains("unresolved")
                }),
                "{url}: {values:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"example.org".to_string()),
                "{url}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{url}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{url}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.iter().any(|target| {
                    target.contains("example.org")
                        && target.contains("8443")
                        && target.contains("unresolved")
                }),
                "{url}: {:?}",
                analysis.targets
            );
            assert!(
                analysis.targets.iter().any(|target| {
                    target.contains("unknown.invalid") && target.contains("unresolved")
                }),
                "{url}: {:?}",
                analysis.targets
            );
        }

        let huge = "a".repeat(CURL_VARIABLE_MAX_VALUE_BYTES - 1024);
        let huge_assignment = format!("huge={huge}");
        for url in [
            "https:/example.org:8443/{{huge}}{{huge}}",
            "https:///example.org:8443/{{huge}}{{huge}}",
        ] {
            let raw = args(&["--variable", huge_assignment.as_str(), "--expand-url", url]);
            let values = destination_option_values(&raw, "curl");
            assert!(
                values
                    .iter()
                    .any(|value| value == "https://example.org:8443/unresolved-curl-expansion"),
                "{url}: {values:?}"
            );
            assert!(
                values.iter().any(|value| {
                    value.contains("unknown.invalid") && value.contains("unresolved")
                }),
                "{url}: {values:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"example.org".to_string()),
                "{url}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{url}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.iter().any(|target| {
                    target.contains("example.org")
                        && target.contains("8443")
                        && target.contains("unresolved")
                }),
                "{url}: {:?}",
                analysis.targets
            );
        }
    }

    #[test]
    fn curl_proxy_and_gateway_defaults_normalize_slash_separators() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for (proxy, expected_port) in [
            ("https:/proxy.example", 443),
            ("https:///proxy.example", 443),
            ("https://proxy.example", 443),
            ("http:/proxy.example", 1080),
            ("http:///proxy.example", 1080),
            ("http://proxy.example", 1080),
        ] {
            let raw = args(&["--proxy", proxy, "http://origin.example"]);
            let endpoints = curl_explicit_endpoints(&raw);
            assert_eq!(endpoints.len(), 1, "{proxy}: {endpoints:?}");
            assert_eq!(
                endpoints[0].default_port,
                Some(expected_port),
                "{proxy}: {endpoints:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"proxy.example".to_string()),
                "{proxy}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"origin.example".to_string()),
                "{proxy}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&expected_port),
                "{proxy}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.contains(&proxy.to_string()),
                "{proxy}: {:?}",
                analysis.targets
            );
        }

        for (gateway, expected_port) in [
            ("https:/doh.example/dns-query", 443),
            ("https:///doh.example/dns-query", 443),
            ("http:/doh.example/dns-query", 80),
            ("http:///doh.example/dns-query", 80),
        ] {
            let raw = args(&["--doh-url", gateway, "https://origin.example"]);
            let endpoints = curl_explicit_endpoints(&raw);
            assert_eq!(endpoints.len(), 1, "{gateway}: {endpoints:?}");
            assert_eq!(
                endpoints[0].default_port,
                Some(expected_port),
                "{gateway}: {endpoints:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"doh.example".to_string()),
                "{gateway}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&expected_port),
                "{gateway}: {:?}",
                analysis.ports
            );
        }

        for (gateway, expected_port) in [
            ("https:/gateway.example", 443),
            ("http:///gateway.example", 80),
        ] {
            let raw = args(&["--ipfs-gateway", gateway, "ipfs://bafybeigagd5nmnn2iys2f3"]);
            let endpoints = curl_explicit_endpoints(&raw);
            assert_eq!(endpoints.len(), 1, "{gateway}: {endpoints:?}");
            assert_eq!(
                endpoints[0].default_port,
                Some(expected_port),
                "{gateway}: {endpoints:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"gateway.example".to_string()),
                "{gateway}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&expected_port),
                "{gateway}: {:?}",
                analysis.ports
            );
        }
    }

    #[test]
    fn curl_expand_resolve_overflow_recovers_expanded_prefix_address() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let mut tail = String::new();
        for _ in 0..=CURL_EXPANSION_MAX_ITERATIONS {
            tail.push_str("{{missing}},");
        }
        let value = format!("front.example:443:{{{{addr}}}},{tail}");
        for raw in [
            args(&[
                "--variable",
                "addr=192.0.2.7",
                "--expand-resolve",
                value.as_str(),
                "https://front.example",
            ]),
            args(&[
                "--variable",
                "addr=192.0.2.7",
                &format!("--expand-resolve={value}"),
                "https://front.example",
            ]),
        ] {
            let (resolves, _) = curl_connection_overrides(&raw);
            assert!(
                resolves
                    .iter()
                    .any(|spec| spec == "front.example:443:192.0.2.7"),
                "{raw:?}: {resolves:?}"
            );
            assert!(
                resolves.iter().any(|spec| spec.contains("unknown.invalid")),
                "{raw:?}: {resolves:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.7".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.ports.contains(&443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
        }
    }

    #[test]
    fn curl_expand_dns_servers_oversized_suffix_recovers_variable_resolver() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let suffix = format!(":5353,{}", "x".repeat(CURL_VARIABLE_MAX_VALUE_BYTES));
        let value = format!("{{{{resolver}}}}{suffix}");
        assert!(value.len() > CURL_VARIABLE_MAX_VALUE_BYTES);
        let inline = format!("--expand-dns-servers={value}");
        for raw in [
            args(&[
                "--variable",
                "resolver=192.0.2.53",
                "--expand-dns-servers",
                value.as_str(),
                "https://front.example",
            ]),
            args(&[
                "--variable",
                "resolver=192.0.2.53",
                inline.as_str(),
                "https://front.example",
            ]),
        ] {
            let servers = curl_dns_servers(&raw);
            assert!(
                servers.iter().any(|server| server == "192.0.2.53:5353"),
                "{raw:?}: {servers:?}"
            );
            assert!(
                servers.iter().any(|server| server == "unknown.invalid"),
                "{raw:?}: {servers:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.ip_addresses.contains(&"192.0.2.53".to_string()),
                "{raw:?}: {:?}",
                analysis.ip_addresses
            );
            assert!(
                analysis.ports.contains(&5353),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
        }
    }

    #[test]
    fn curl_dns_overflow_source_merge_preserves_order_and_dedup() {
        fn resolver(index: u32) -> String {
            format!(
                "10.{}.{}.{}:5353",
                (index >> 16) & 0xff,
                (index >> 8) & 0xff,
                index & 0xff
            )
        }

        let mut expanded = String::new();
        for index in 0..2500u32 {
            expanded.push_str(&resolver(index));
            expanded.push(',');
        }
        let mut source = String::new();
        for index in 0..2500u32 {
            source.push_str(&resolver(index));
            source.push(',');
            if index % 2 == 0 {
                source.push_str(&resolver(10000 + index));
                source.push(',');
            }
        }
        assert!(expanded.len() <= CURL_VARIABLE_MAX_VALUE_BYTES);
        assert!(source.len() <= CURL_VARIABLE_MAX_VALUE_BYTES);
        let expansion = CurlExpansion {
            value: CURL_EXPANSION_OVERFLOW_MARKER.to_string(),
            unresolved: true,
            known_authority: None,
            expanded_prefix: Some(expanded),
        };
        let mut servers = CurlDnsServers::default();
        push_curl_dns_server_expansion(&mut servers, &expansion, &source);
        let servers = servers.entries;
        assert_eq!(servers.len(), 2500 + 1250 + 1);
        assert_eq!(servers[0], resolver(0));
        assert_eq!(servers[2499], resolver(2499));
        assert_eq!(servers[2500], resolver(10000));
        assert_eq!(servers[2501], resolver(10002));
        assert_eq!(servers[3749], resolver(10000 + 2498));
        assert_eq!(servers[3750], "unknown.invalid");
        assert_eq!(
            servers
                .iter()
                .filter(|entry| *entry == &resolver(0))
                .count(),
            1
        );
        assert_eq!(
            servers
                .iter()
                .filter(|entry| *entry == &resolver(10000))
                .count(),
            1
        );
    }

    #[test]
    fn curl_cluster_colon_ignores_trailing_characters() {
        let mut separators = 0usize;
        assert!(!walk_curl_short_cluster("-s:o-", &mut || {
            separators += 1;
        }));
        assert_eq!(separators, 1);
        assert!(!walk_curl_short_cluster("-s:o:", &mut || {
            separators += 1;
        }));
        assert_eq!(separators, 2);
        assert!(!walk_curl_short_cluster("-sO:", &mut || {
            separators += 1;
        }));
        assert_eq!(separators, 3);
        assert!(!walk_curl_short_cluster("-w:", &mut || {
            separators += 1;
        }));
        assert_eq!(separators, 3);
        assert!(walk_curl_short_cluster("-w", &mut || {
            separators += 1;
        }));
        assert_eq!(separators, 3);

        let raw = args(&[
            "--proto-default",
            "https",
            "first.example/a",
            "-s:o-",
            "second.example/b",
        ]);
        assert_eq!(
            curl_positional_destination_values(&raw),
            vec![
                ("first.example/a".to_string(), Some(443)),
                ("second.example/b".to_string(), None),
            ]
        );
    }

    #[test]
    fn aria2c_short_log_alias_takes_value() {
        assert!(short_option_takes_arg("aria2c", 'l'));
        assert!(value_flags_for("aria2c").contains(&"-l"));
        let raw = args(&["-l", "aria.log", "https://files.example/report"]);
        let candidates = candidate_target_args("aria2c", &raw);
        assert_eq!(candidates, vec!["https://files.example/report"]);
        let inline = args(&["-laria.log", "https://files.example/report"]);
        let candidates = candidate_target_args("aria2c", &inline);
        assert_eq!(candidates, vec!["https://files.example/report"]);
    }

    #[test]
    fn httpie_sole_uppercase_operand_is_a_destination() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for name in ["http", "https", "xh"] {
            for raw in [
                args(&["LOCALHOST"]),
                args(&["--", "LOCALHOST"]),
                args(&["GET", "LOCALHOST"]),
                args(&["--", "GET", "LOCALHOST"]),
            ] {
                let analysis =
                    analyze_network(name, &[], &[], &raw, &[NetworkOperation::Send], None);
                assert_eq!(
                    analysis.domains,
                    vec!["localhost".to_string()],
                    "{name}: {raw:?}"
                );
                assert!(
                    analysis
                        .targets
                        .iter()
                        .any(|target| target.eq_ignore_ascii_case("LOCALHOST")),
                    "{name}: {raw:?}: {:?}",
                    analysis.targets
                );
                assert!(
                    analysis
                        .targets
                        .iter()
                        .all(|target| !target.eq_ignore_ascii_case("GET")),
                    "{name}: {raw:?}: {:?}",
                    analysis.targets
                );
            }

            let post = analyze_network(
                name,
                &[],
                &[],
                &args(&["POST", "https://files.example/report"]),
                &[NetworkOperation::Send],
                None,
            );
            assert_eq!(
                post.domains,
                vec!["files.example".to_string()],
                "{name}: POST"
            );
            assert!(post
                .targets
                .contains(&"https://files.example/report".to_string()));
            assert!(post
                .targets
                .iter()
                .all(|target| !target.eq_ignore_ascii_case("POST")));
        }
    }

    #[test]
    fn curl_unresolved_port_preserves_static_url_host() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let mut raws = vec![
            args(&[
                "--variable",
                "p=8443",
                "--expand-url",
                "https://blocked.example:{{p:url}}/report",
            ]),
            args(&[
                "--variable",
                "p=8443",
                "--expand-url=https://blocked.example:{{p:url}}/report",
            ]),
        ];
        for value in [
            "https:/blocked.example:{{p:url}}/report",
            "https:///blocked.example:{{p:url}}/report",
        ] {
            raws.push(args(&["--variable", "p=8443", "--expand-url", value]));
            raws.push(args(&[
                "--variable",
                "p=8443",
                &format!("--expand-url={value}"),
            ]));
        }

        for raw in raws {
            let values = destination_option_values(&raw, "curl");
            assert!(
                values
                    .iter()
                    .any(|value| value == "https://blocked.example/unresolved-curl-expansion"),
                "{raw:?}: {values:?}"
            );
            assert!(
                values
                    .iter()
                    .any(|value| value.contains("unknown.invalid") && value.contains("unresolved")),
                "{raw:?}: {values:?}"
            );
            assert!(
                values
                    .iter()
                    .all(|value| !value.contains("p:url") && !value.contains("8443")),
                "{raw:?}: {values:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"blocked.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                !analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis
                    .targets
                    .iter()
                    .any(|target| target.contains("blocked.example")),
                "{raw:?}: {:?}",
                analysis.targets
            );
            assert!(
                analysis
                    .targets
                    .iter()
                    .any(|target| target.contains("unknown.invalid")),
                "{raw:?}: {:?}",
                analysis.targets
            );
        }
    }

    #[test]
    fn curl_empty_explicit_port_partial_recovery_preserves_host() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for (operand, known) in [
            (
                "https://repo.example:/{{path:url}}",
                "https://repo.example/unresolved-curl-expansion",
            ),
            (
                "https:/repo.example:/{{path:url}}",
                "https://repo.example/unresolved-curl-expansion",
            ),
            (
                "https:///repo.example:/{{path:url}}",
                "https://repo.example/unresolved-curl-expansion",
            ),
        ] {
            let inline = format!("--expand-url={operand}");
            for raw in [
                args(&["--variable", "p=x", "--expand-url", operand]),
                args(&["--variable", "p=x", inline.as_str()]),
            ] {
                let values = destination_option_values(&raw, "curl");
                assert!(
                    values.iter().any(|value| value == known),
                    "{operand}: {values:?}"
                );
                assert!(
                    values.iter().any(|value| {
                        value.contains("unknown.invalid") && value.contains("unresolved")
                    }),
                    "{operand}: {values:?}"
                );
                assert!(
                    values.iter().all(|value| !value.contains("path:url")),
                    "{operand}: {values:?}"
                );
                let analysis =
                    analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
                assert!(
                    analysis.domains.contains(&"repo.example".to_string()),
                    "{operand}: {:?}",
                    analysis.domains
                );
                assert!(
                    analysis.domains.contains(&"unknown.invalid".to_string()),
                    "{operand}: {:?}",
                    analysis.domains
                );
                assert!(
                    analysis.ports.contains(&443),
                    "{operand}: {:?}",
                    analysis.ports
                );
                assert!(
                    analysis.targets.iter().any(|target| target == known),
                    "{operand}: {:?}",
                    analysis.targets
                );
                assert!(
                    analysis.targets.iter().any(|target| {
                        target.contains("unknown.invalid") && target.contains("unresolved")
                    }),
                    "{operand}: {:?}",
                    analysis.targets
                );
            }
        }

        let operand = "repo.example:/{{path:url}}";
        let known = "repo.example/unresolved-curl-expansion";
        let inline = format!("--expand-url={operand}");
        for raw in [
            args(&[
                "--variable",
                "p=x",
                "--proto-default",
                "https",
                "--expand-url",
                operand,
            ]),
            args(&[
                "--variable",
                "p=x",
                "--proto-default",
                "https",
                inline.as_str(),
            ]),
        ] {
            let values = destination_option_values(&raw, "curl");
            assert!(
                values.iter().any(|value| value == known),
                "{operand}: {values:?}"
            );
            assert!(
                values.iter().any(|value| {
                    value.contains("unknown.invalid") && value.contains("unresolved")
                }),
                "{operand}: {values:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"repo.example".to_string()),
                "{operand}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{operand}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&443),
                "{operand}: {:?}",
                analysis.ports
            );
            assert!(
                analysis
                    .targets
                    .iter()
                    .any(|target| target.contains("repo.example") && target.contains("unresolved")),
                "{operand}: {:?}",
                analysis.targets
            );
        }

        let huge = "a".repeat(CURL_VARIABLE_MAX_VALUE_BYTES - 1024);
        let huge_assignment = format!("huge={huge}");
        for (url, known) in [
            (
                "https://repo.example:/{{huge}}{{huge}}",
                "https://repo.example/unresolved-curl-expansion",
            ),
            (
                "https:/repo.example:/{{huge}}{{huge}}",
                "https://repo.example/unresolved-curl-expansion",
            ),
            (
                "https:///repo.example:/{{huge}}{{huge}}",
                "https://repo.example/unresolved-curl-expansion",
            ),
            (
                "repo.example:/{{huge}}{{huge}}",
                "repo.example/unresolved-curl-expansion",
            ),
        ] {
            let overflow = args(&[
                "--proto-default",
                "https",
                "--variable",
                huge_assignment.as_str(),
                "--expand-url",
                url,
            ]);
            let values = destination_option_values(&overflow, "curl");
            assert!(
                values.iter().any(|value| value == known),
                "{url}: {values:?}"
            );
            assert!(
                values.iter().any(|value| {
                    value.contains("unknown.invalid") && value.contains("unresolved")
                }),
                "{url}: {values:?}"
            );
            let analysis =
                analyze_network("curl", &[], &[], &overflow, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"repo.example".to_string()),
                "{url}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{url}: {:?}",
                analysis.domains
            );
            assert!(analysis.ports.contains(&443), "{url}: {:?}", analysis.ports);
            assert!(
                analysis
                    .targets
                    .iter()
                    .any(|target| target.contains("repo.example") && target.contains("unresolved")),
                "{url}: {:?}",
                analysis.targets
            );
        }

        assert_eq!(
            curl_static_partial_target("https://repo.example:bad/{{missing}}"),
            None
        );
        assert_eq!(
            curl_static_partial_target("https://repo.example:99999/{{missing}}"),
            None
        );
    }

    #[test]
    fn curl_schemeless_unresolved_port_preserves_host_for_urls_and_proxies() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        for (operand, known) in [
            (
                "blocked.example:{{p:url}}",
                "blocked.example/unresolved-curl-expansion",
            ),
            (
                "https://blocked.example:{{p:url}}",
                "https://blocked.example/unresolved-curl-expansion",
            ),
        ] {
            let inline = format!("--expand-url={operand}");
            for raw in [
                args(&[
                    "--variable",
                    "p=8443",
                    "--proto-default",
                    "https",
                    "--expand-url",
                    operand,
                ]),
                args(&[
                    "--variable",
                    "p=8443",
                    "--proto-default",
                    "https",
                    inline.as_str(),
                ]),
            ] {
                let values = destination_option_values(&raw, "curl");
                assert!(
                    values.iter().any(|value| value == known),
                    "{operand}: {values:?}"
                );
                assert!(
                    values.iter().any(|value| {
                        value.contains("unknown.invalid") && value.contains("unresolved")
                    }),
                    "{operand}: {values:?}"
                );
                assert!(
                    values
                        .iter()
                        .all(|value| !value.contains("p:url") && !value.contains("8443")),
                    "{operand}: {values:?}"
                );
                let analysis =
                    analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
                assert!(
                    analysis.domains.contains(&"blocked.example".to_string()),
                    "{operand}: {:?}",
                    analysis.domains
                );
                assert!(
                    analysis.domains.contains(&"unknown.invalid".to_string()),
                    "{operand}: {:?}",
                    analysis.domains
                );
                assert!(
                    !analysis.ports.contains(&8443),
                    "{operand}: {:?}",
                    analysis.ports
                );
                assert!(
                    analysis
                        .targets
                        .iter()
                        .any(|target| target.contains("blocked.example")),
                    "{operand}: {:?}",
                    analysis.targets
                );
                assert!(
                    analysis
                        .targets
                        .iter()
                        .any(|target| target.contains("unknown.invalid")),
                    "{operand}: {:?}",
                    analysis.targets
                );
            }

            let inline = format!("--expand-proxy={operand}");
            for raw in [
                args(&[
                    "--variable",
                    "p=8443",
                    "--expand-proxy",
                    operand,
                    "https://allowed.example",
                ]),
                args(&[
                    "--variable",
                    "p=8443",
                    inline.as_str(),
                    "https://allowed.example",
                ]),
            ] {
                let endpoints = curl_explicit_endpoints(&raw);
                assert!(
                    endpoints.iter().any(|endpoint| endpoint.value == known),
                    "{operand}: {endpoints:?}"
                );
                assert!(
                    endpoints.iter().any(|endpoint| {
                        endpoint.value.contains("unknown.invalid")
                            && endpoint.value.contains("unresolved")
                    }),
                    "{operand}: {endpoints:?}"
                );
                assert!(
                    endpoints.iter().all(|endpoint| {
                        !endpoint.value.contains("p:url") && !endpoint.value.contains("8443")
                    }),
                    "{operand}: {endpoints:?}"
                );
                let analysis =
                    analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
                assert!(
                    analysis.domains.contains(&"blocked.example".to_string()),
                    "{operand}: {:?}",
                    analysis.domains
                );
                assert!(
                    analysis.domains.contains(&"unknown.invalid".to_string()),
                    "{operand}: {:?}",
                    analysis.domains
                );
                assert!(
                    analysis.domains.contains(&"allowed.example".to_string()),
                    "{operand}: {:?}",
                    analysis.domains
                );
                assert!(
                    !analysis.ports.contains(&8443),
                    "{operand}: {:?}",
                    analysis.ports
                );
                assert!(
                    analysis
                        .targets
                        .iter()
                        .any(|target| target.contains("blocked.example")),
                    "{operand}: {:?}",
                    analysis.targets
                );
            }
        }
    }

    #[test]
    fn curl_expand_connect_to_recovery_is_bounded_for_oversized_sources() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let cap = CURL_VARIABLE_MAX_VALUE_BYTES;
        let delimiter_heavy = "front.example:443:backend.example:8443:".repeat(cap / 16);
        assert!(delimiter_heavy.len() > cap);
        let (fields, len, has_tail) = split_colon_fields(&delimiter_heavy);
        assert_eq!(len, 4);
        assert!(has_tail);
        assert_eq!(fields[0].0, "front.example");
        assert_eq!(fields[3].0, "8443");
        assert!(curl_connect_to_recovery(&delimiter_heavy).is_none());

        // Ordinary --connect-to operands share the bounded four-field splitter:
        // valid host:port forms (including bracketed IPv6) still parse, while
        // extra-colon operands are rejected without scanning or retaining a
        // growing tail field.
        assert_eq!(
            parse_curl_connect_to("front.example:443:backend.example:8443"),
            Some((Some("backend.example".to_string()), Some(8443)))
        );
        assert_eq!(
            parse_curl_connect_to("front.example:443:[2001:db8::2]:8443"),
            Some((Some("2001:db8::2".to_string()), Some(8443)))
        );
        assert_eq!(
            parse_curl_connect_to("front.example:443:backend.example:"),
            Some((Some("backend.example".to_string()), None))
        );
        assert_eq!(
            parse_curl_connect_to("front.example:443::8443"),
            Some((None, Some(8443)))
        );
        assert!(parse_curl_connect_to(&delimiter_heavy).is_none());
        let oversized_tail = format!("front.example:443:backend.example:8443:{}", "x".repeat(cap));
        let (fields, len, has_tail) = split_colon_fields(&oversized_tail);
        assert_eq!(len, 4);
        assert!(has_tail);
        assert_eq!(fields[3].0, "8443");
        assert!(parse_curl_connect_to(&oversized_tail).is_none());
        let expansion = CurlExpansion {
            value: CURL_EXPANSION_OVERFLOW_MARKER.to_string(),
            unresolved: true,
            known_authority: None,
            expanded_prefix: None,
        };
        assert_eq!(
            curl_connect_to_specs(&expansion, &delimiter_heavy),
            vec![
                "front.example:443:backend.example:8443".to_string(),
                "unknown.invalid:443:unknown.invalid:443".to_string(),
            ]
        );

        // A field cut by the bounded source prefix must not be trusted just
        // because its truncated prefix trims to a valid static port.
        let truncated = format!("front.example:443:backend.example:8443{}", " ".repeat(cap));
        let recovered = curl_connect_to_source_recovery(&truncated).unwrap();
        assert_eq!(
            recovered,
            (
                Some("front.example".to_string()),
                Some(443),
                Some("backend.example".to_string()),
                None,
            )
        );
        assert_eq!(
            curl_connect_to_specs(&expansion, &truncated),
            vec![
                "front.example:443:backend.example:".to_string(),
                "unknown.invalid:443:unknown.invalid:443".to_string(),
            ]
        );

        let value = format!(
            "{{{{missing}}}}:443:backend.example:8443{}",
            " ".repeat(cap)
        );
        let raw = args(&[
            "--expand-connect-to",
            value.as_str(),
            "https://front.example",
        ]);
        let (_, connect_tos) = curl_connection_overrides(&raw);
        assert!(
            connect_tos
                .iter()
                .any(|spec| spec == ":443:backend.example:"),
            "{connect_tos:?}"
        );
        assert!(
            connect_tos
                .iter()
                .all(|spec| !spec.ends_with(":8443") && spec.len() < 100),
            "{connect_tos:?}"
        );
        assert!(
            connect_tos
                .iter()
                .any(|spec| spec == "unknown.invalid:443:unknown.invalid:443"),
            "{connect_tos:?}"
        );
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert!(
            analysis.domains.contains(&"backend.example".to_string()),
            "{:?}",
            analysis.domains
        );
        assert!(
            analysis.domains.contains(&"unknown.invalid".to_string()),
            "{:?}",
            analysis.domains
        );
        assert!(!analysis.ports.contains(&8443), "{:?}", analysis.ports);
        assert!(analysis.ports.contains(&443), "{:?}", analysis.ports);
    }

    #[test]
    fn curl_expand_connect_to_overflow_recovers_backend_from_expanded_prefix() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let padding = "{{pad:trim}}".repeat(CURL_EXPANSION_MAX_ITERATIONS + 2);
        let value = format!("::{{{{backend}}}}:{padding}");
        let mut raws = vec![args(&[
            "--variable",
            "backend=backend.example:8443",
            "--variable",
            "pad=x",
            "--expand-connect-to",
            value.as_str(),
            "https://front.example",
        ])];
        raws.push(args(&[
            "--variable",
            "backend=backend.example:8443",
            "--variable",
            "pad=x",
            &format!("--expand-connect-to={value}"),
            "https://front.example",
        ]));

        for raw in raws {
            let (_, connect_tos) = curl_connection_overrides(&raw);
            assert!(
                connect_tos
                    .iter()
                    .any(|spec| spec == "::backend.example:8443"),
                "{raw:?}: {connect_tos:?}"
            );
            assert!(
                connect_tos
                    .iter()
                    .any(|spec| spec.contains("unknown.invalid")),
                "{raw:?}: {connect_tos:?}"
            );
            assert!(
                connect_tos
                    .iter()
                    .all(|spec| !spec.contains("pad") && !spec.contains("{{")),
                "{raw:?}: {connect_tos:?}"
            );
            let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
            assert!(
                analysis.domains.contains(&"backend.example".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.domains.contains(&"unknown.invalid".to_string()),
                "{raw:?}: {:?}",
                analysis.domains
            );
            assert!(
                analysis.ports.contains(&8443),
                "{raw:?}: {:?}",
                analysis.ports
            );
            assert!(
                analysis.targets.contains(&"backend.example".to_string()),
                "{raw:?}: {:?}",
                analysis.targets
            );
        }
    }

    #[test]
    fn curl_repeated_overflow_recovery_is_bounded_and_dns_deduplicated() {
        use super::super::analyze_network;
        use crate::vocab::NetworkOperation;

        let huge = "a".repeat(CURL_VARIABLE_MAX_VALUE_BYTES);
        let mut variables = CurlVariables::default();
        variables.observe(&format!("huge={huge}"), false);
        let mut recovered_prefixes = 0usize;
        for _ in 0..128 {
            let resolved = variables.resolve("https://blocked.example:{{huge}}{{huge}}");
            assert_eq!(resolved.value, CURL_EXPANSION_OVERFLOW_MARKER);
            assert!(resolved.unresolved);
            if resolved.expanded_prefix.is_some() {
                recovered_prefixes += 1;
            }
        }
        assert!(recovered_prefixes > 0, "first overflow recovery was lost");
        assert!(
            recovered_prefixes < 128,
            "overflow recovery prefixes were not bounded: {recovered_prefixes}"
        );
        assert!(
            variables.recovery.get() <= CURL_OVERFLOW_RECOVERY_MAX_BYTES,
            "recovery budget exceeded: {}",
            variables.recovery.get()
        );

        let padding = "{{missing}}".repeat(CURL_EXPANSION_MAX_ITERATIONS + 1);
        let operand = format!("192.0.2.53:5353,{padding}");
        let mut raw = vec!["curl".to_string()];
        for _ in 0..24 {
            raw.push("--expand-dns-servers".to_string());
            raw.push(operand.clone());
        }
        raw.push("https://front.example".to_string());
        assert_eq!(
            curl_dns_servers(&raw),
            vec!["192.0.2.53:5353".to_string(), "unknown.invalid".to_string()]
        );
        let analysis = analyze_network("curl", &[], &[], &raw, &[NetworkOperation::Send], None);
        assert!(
            analysis.ip_addresses.contains(&"192.0.2.53".to_string()),
            "{:?}",
            analysis.ip_addresses
        );
        assert!(analysis.ports.contains(&5353), "{:?}", analysis.ports);
        assert!(
            analysis.domains.contains(&"unknown.invalid".to_string()),
            "{:?}",
            analysis.domains
        );
    }
}
