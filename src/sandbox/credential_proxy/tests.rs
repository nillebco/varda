use super::*;
use rustls::RootCertStore;

const NAME: &str = "FEED";
const VALUE: &str = "fixture-secret-value";

fn config(hosts: &[&str]) -> CredentialConfig {
    let entry = SecretConfig {
        fnox: None,
        command: Some(format!("printf %s {VALUE}")),
        ttl_seconds: None,
        paths: Some(vec!["/api/".to_owned()]),
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        header: Some("X-Fixture-Key".to_owned()),
        mode: None,
        scope: SecretScope::default(),
        placeholder_prefix: None,
        always: false,
    };
    CredentialConfig::new(
        BTreeMap::from([
            (NAME.to_owned(), entry.clone()),
            ("OTHER".to_owned(), entry),
        ]),
        &[NAME.to_owned()],
        SecretScope::default(),
    )
    .unwrap()
    .unwrap()
}

fn tls_client(roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[test]
fn normalizes_segments_before_authorizing_and_forwarding() {
    let path = http::canonical_path("/api//a/%2E%2e/%62?").unwrap();
    assert_eq!(path.decoded, "/api/b?");
    assert_eq!(path.encoded, "/api/b%3F");
    assert!(path.matches("/api"));
    assert!(path.matches("/api/"));
    assert!(path.matches("/"));
    assert!(
        !http::canonical_path("/api-evil/resource")
            .unwrap()
            .matches("/api")
    );
    assert!(
        !http::canonical_path("/api/../admin")
            .unwrap()
            .matches("/api/")
    );
    assert!(
        !http::canonical_path("/api/%2e%2e/admin")
            .unwrap()
            .matches("/api/")
    );
    for input in [
        "/api/a%2Fb",
        "/api/a%5cb",
        "/api/%252e%252e/admin",
        "/api/%00",
        "/api/%ff",
        "/../api/",
        "/api/%GG",
    ] {
        assert!(http::canonical_path(input).is_none(), "{input}");
    }
}

#[test]
fn reverse_routes_only_selected_names_and_declared_hosts() {
    let config = config(&["packages.example:8443", "SECOND.example"]);
    let state = State::new(
        &config,
        Some(42),
        tls_client(RootCertStore::empty()),
        ProxyLog::open(None),
    )
    .unwrap();
    let token = &state.token;
    let route = state
        .destination(&format!("/{token}/FEED/api/%62?limit=1"))
        .unwrap();
    assert_eq!(route.host, "packages.example:8443");
    assert_eq!(route.target, "/api/b?limit=1");
    assert_eq!(
        state
            .destination(&format!("/{token}/FEED~second.example/api/file"))
            .unwrap()
            .host,
        "second.example"
    );
    for path in [
        "/FEED/api/file",
        "/wrong/FEED/api/file",
        &format!("/{token}/OTHER/api/file"),
        &format!("/{token}/FEED~outside.example/api/file"),
        &format!("/{token}/FEED~packages.example/api/file"),
        &format!("/{token}/FEED/api-evil/file"),
        &format!("/{token}/FEED/api/%2e%2e/admin"),
        &format!("/{token}/FEED/api/..;ignored/admin"),
        &format!("/{token}/FEED/api%2fother"),
    ] {
        assert!(state.destination(path).is_err(), "{path}");
    }
    assert!(!state.resolver.lock().unwrap().is_cached(NAME));
}

#[test]
fn restricts_exact_and_overlapping_egress_rules_across_ports() {
    let config = config(&["pkg.example.com:8443", "feeds.example.net"]);
    let entries = [
        "PKG.example.com.:443",
        "*.example.com",
        "feeds.example.net",
        "*.net",
        "0.0.0.0/0",
        "203.0.113.14",
        "host",
        "api.example.org:443",
        "*.cdn.example.org",
    ]
    .map(str::to_owned);
    assert_eq!(
        config.restrict_egress(&entries),
        ["api.example.org:443", "*.cdn.example.org"]
    );
    assert_eq!(
        config.removed_egress(&entries),
        [
            "PKG.example.com.:443",
            "*.example.com",
            "feeds.example.net",
            "*.net",
            "0.0.0.0/0",
            "203.0.113.14",
            "host"
        ]
    );
}

/// msb's `allow@*.example.com` admits the apex `example.com` too (probed live
/// on msb 0.6.14), so a wildcard whose suffix equals a secret host must leave
/// the allow-list, or a bypassing client reaches the secret host directly.
#[test]
fn drops_wildcards_whose_suffix_is_a_secret_host() {
    let config = config(&["example.com", "api.example.net:8443"]);
    let entries = [
        "*.example.com",
        "*.EXAMPLE.com.",
        "*.api.example.net",
        "*.example.net",
        "*.other.example.com",
        "*.example.org",
        "example.org",
    ]
    .map(str::to_owned);
    assert_eq!(
        config.restrict_egress(&entries),
        ["*.other.example.com", "*.example.org", "example.org"]
    );
}

/// A first-label glob survives (it is not a malformed host) unless it matches a
/// secret host, which must only be reachable through the injector.
#[test]
fn keeps_label_globs_unless_they_match_a_secret_host() {
    let config = config(&["pkgs.dev.azure.com", "abcvsblobprodsea9.blob.core.windows.net"]);
    let entries = ["*vsblobprodsea*.blob.core.windows.net", "*artprod*.artifacts.visualstudio.com"]
        .map(str::to_owned);
    assert_eq!(
        config.restrict_egress(&entries),
        ["*artprod*.artifacts.visualstudio.com"]
    );
    let config = config_without_blob();
    assert_eq!(
        config.restrict_egress(&entries[..1]),
        ["*vsblobprodsea*.blob.core.windows.net"]
    );
}

fn config_without_blob() -> CredentialConfig {
    config(&["pkgs.dev.azure.com"])
}

#[test]
fn rejects_conflicting_secret_env_names_and_unsupported_modes() {
    let config = config(&["example.com"]);
    let entry = config.selected[NAME].clone();
    assert!(config.reserves_env("Feed_base_url"));
    assert!(config.reserves_env("FEED"));
    assert!(!config.reserves_env("OTHER_BASE_URL"));
    let mut catalog = BTreeMap::from([
        (NAME.to_owned(), entry.clone()),
        (format!("{NAME}_BASE_URL"), entry),
    ]);
    assert!(
        CredentialConfig::new(
            catalog.clone(),
            &[NAME.to_owned(), format!("{NAME}_BASE_URL")],
            SecretScope::default()
        )
        .is_err()
    );
    // MITM is supported for DNS hosts (#1571), refused for an IP host: there
    // is no SNI to mint a leaf for, and the CA is name-constrained to DNS names.
    catalog.get_mut(NAME).unwrap().mode = Some(SecretMode::Mitm);
    assert!(
        CredentialConfig::new(catalog.clone(), &[NAME.to_owned()], SecretScope::default())
            .unwrap()
            .is_some()
    );
    catalog.get_mut(NAME).unwrap().hosts = vec!["203.0.113.5".to_owned()];
    assert!(CredentialConfig::new(catalog, &[NAME.to_owned()], SecretScope::default()).is_err());
}

fn mitm_config(feed_hosts: &[&str]) -> CredentialConfig {
    let entry = |hosts: &[&str]| SecretConfig {
        fnox: None,
        command: Some(format!("printf %s {VALUE}")),
        ttl_seconds: None,
        paths: Some(vec!["/api/".to_owned()]),
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        header: None,
        mode: Some(SecretMode::Mitm),
        scope: SecretScope::default(),
        placeholder_prefix: None,
        always: false,
    };
    CredentialConfig::new(
        BTreeMap::from([
            (NAME.to_owned(), entry(feed_hosts)),
            ("OTHER".to_owned(), entry(&["other.example"])),
        ]),
        &[NAME.to_owned(), "OTHER".to_owned()],
        SecretScope::default(),
    )
    .unwrap()
    .unwrap()
}

/// Parse `head` (request line + headers) with the injector's own reader, over
/// an in-memory stream (no socket).
fn request(head: &str) -> http::Request {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client.write_all(head.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(server);
        http::request_line(&mut reader).await.unwrap().unwrap();
        http::read_request(&mut reader, "pkg.example.com", 443)
            .await
            .ok()
            .unwrap()
    })
}

fn basic(credential: &str) -> String {
    use base64::Engine as _;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credential)
    )
}

#[test]
fn substitution_replaces_placeholders_in_place_and_inside_basic_auth() {
    let pairs = [("vplaceholder_a", "secret-1"), ("vplaceholder_b", "s2")];
    assert_eq!(
        &*http::substitute("Bearer vplaceholder_a", &pairs),
        "Bearer secret-1"
    );
    assert_eq!(
        &*http::substitute("vplaceholder_bvplaceholder_a-vplaceholder_b", &pairs),
        "s2secret-1-s2"
    );
    assert_eq!(&*http::substitute("nothing", &pairs), "nothing");

    // uv (`__token__:<token>`) and NuGet (`user:<token>`) feeds send Basic auth.
    for user in ["__token__", "nuget-user"] {
        let request = request(&format!(
            "GET /api/x HTTP/1.1\r\nHost: pkg.example.com\r\nAuthorization: {}\r\nX-Other: keep vplaceholder_b\r\n\r\n",
            basic(&format!("{user}:vplaceholder_a"))
        ));
        assert!(
            request
                .scan_values()
                .iter()
                .any(|value| value == &format!("{user}:vplaceholder_a")),
            "the Basic credential is scanned decoded"
        );
        let capacity = request.substituted_capacity("/api/x", "pkg.example.com", &pairs);
        let mut head = Vec::with_capacity(capacity);
        request
            .write_head_substituted(&mut head, "GET", "/api/x", "pkg.example.com", &pairs)
            .unwrap();
        assert_eq!(
            head.capacity(),
            capacity,
            "no reallocation while writing values"
        );
        let head = String::from_utf8(head).unwrap();
        assert!(
            head.contains(&format!(
                "authorization: {}\r\n",
                basic(&format!("{user}:secret-1"))
            )),
            "{head}"
        );
        assert!(head.contains("x-other: keep s2\r\n"), "{head}");
        assert!(!head.contains("vplaceholder"), "{head}");
        assert!(head.ends_with("\r\n\r\n"), "{head}");
    }
}

#[test]
fn mitm_refuses_wrong_host_url_and_unknown_placeholders_before_resolving() {
    let config = mitm_config(&["pkg.example.com"]);
    let state = State::new(
        &config,
        Some(5),
        tls_client(RootCertStore::empty()),
        ProxyLog::open(None),
    )
    .unwrap();
    let mitm = state.mitm.as_ref().unwrap();
    let feed = mitm.placeholders[NAME].clone();
    let other = mitm.placeholders["OTHER"].clone();
    assert!(
        feed.starts_with("vplaceholder_") && feed.len() > 60,
        "{feed}"
    );
    assert_ne!(feed, other);
    let decide = |target: &str, headers: &str| {
        let request = request(&format!(
            "GET {target} HTTP/1.1\r\nHost: pkg.example.com\r\n{headers}\r\n"
        ));
        state.mitm_forward("pkg.example.com", target, &request)
    };

    let forward = decide("/api/x?q=1", &format!("Authorization: Bearer {feed}\r\n")).unwrap();
    assert!(
        matches!(&forward.injection, Injection::Substitute(list) if list == &[(NAME.to_owned(), feed.clone())])
    );
    assert_eq!(forward.names, NAME);
    assert_eq!(forward.target, "/api/x?q=1");
    let forward = decide(
        "/api/x",
        &format!("Authorization: {}\r\n", basic(&format!("u:{feed}"))),
    )
    .unwrap();
    assert!(matches!(forward.injection, Injection::Substitute(_)));
    // No placeholder: forwarded unchanged, nothing injected.
    let forward = decide("/anything", "Accept: */*\r\n").unwrap();
    assert!(matches!(forward.injection, Injection::None));
    assert_eq!(forward.names, "-");

    for (target, headers) in [
        // OTHER's placeholder on a host OTHER does not declare.
        (
            "/api/x".to_owned(),
            format!("Authorization: Bearer {other}\r\n"),
        ),
        (
            "/api/x".to_owned(),
            format!("Authorization: {}\r\n", basic(&format!("u:{other}"))),
        ),
        // A placeholder in the URL is never forwarded.
        (format!("/api/x?token={feed}"), String::new()),
        // Unknown / expired placeholders fail closed.
        (
            "/api/x".to_owned(),
            "Authorization: Bearer vplaceholder_0123456789abcdef\r\n".to_owned(),
        ),
        (
            "/api/x".to_owned(),
            format!("X-A: {feed}\r\nX-B: vplaceholder_stale\r\n"),
        ),
        // Outside the secret's `paths`.
        (
            "/admin".to_owned(),
            format!("Authorization: Bearer {feed}\r\n"),
        ),
        (
            "/api/../admin".to_owned(),
            format!("Authorization: Bearer {feed}\r\n"),
        ),
    ] {
        assert!(decide(&target, &headers).is_err(), "{target} {headers}");
    }
    assert!(!state.resolver.lock().unwrap().is_cached(NAME));
    assert_eq!(
        state.mitm_authority("pkg.example.com", 443).as_deref(),
        Some("pkg.example.com")
    );
    assert_eq!(state.mitm_authority("pkg.example.com", 8443), None);
    assert_eq!(
        state.mitm_authority("other.example", 443).as_deref(),
        Some("other.example")
    );
    assert_eq!(state.mitm_authority("api.anthropic.com", 443), None);
}

#[test]
fn response_masking_catches_a_value_split_across_reads() {
    let values = [Zeroizing::new(VALUE.as_bytes().to_vec())];
    let mut redactor = Redactor::new(&values);
    let body = format!("echo:{VALUE};again:{VALUE}.");
    let mut out = Vec::new();
    for chunk in body.as_bytes().chunks(7) {
        out.extend(redactor.push(chunk));
    }
    out.extend(redactor.finish());
    let out = String::from_utf8(out).unwrap();
    assert_eq!(
        out.len(),
        body.len(),
        "same length keeps Content-Length valid"
    );
    assert!(!out.contains(VALUE), "{out}");
    assert_eq!(out, body.replace(VALUE, &"*".repeat(VALUE.len())));
}

#[test]
fn response_masking_hides_a_value_that_extends_another() {
    // One secret's value is a strict prefix of another's. Masking the shorter
    // first would leave the longer value's tail visible; longest-first (the
    // Redactor's own order, and the order `upstream` sorts `values` into for the
    // head) must mask the whole longer value even across read boundaries.
    let values = [
        Zeroizing::new(b"abc123".to_vec()),
        Zeroizing::new(b"abc123def456".to_vec()),
    ];
    let mut redactor = Redactor::new(&values);
    let body = b"token=abc123def456;again=abc123def456.".to_vec();
    let mut out = Vec::new();
    for chunk in body.chunks(5) {
        out.extend(redactor.push(chunk));
    }
    out.extend(redactor.finish());
    assert_eq!(out.len(), body.len(), "same length keeps framing valid");
    let out = String::from_utf8(out).unwrap();
    assert!(!out.contains("abc123def456"), "{out}");
    assert!(!out.contains("def456"), "the longer value's tail leaked: {out}");
}

#[test]
fn placeholder_prefix_is_mitm_only_and_shaped() {
    let mut catalog = BTreeMap::from([(
        NAME.to_owned(),
        toml::from_str::<SecretConfig>(
            "command = 'printf x'\nhosts = ['api.github.com']\nmode = 'mitm'\nplaceholder_prefix = 'github_pat_'",
        )
        .unwrap(),
    )]);
    let config = CredentialConfig::new(catalog.clone(), &[NAME.to_owned()], SecretScope::default())
        .unwrap()
        .unwrap();
    let state = State::new(
        &config,
        None,
        tls_client(RootCertStore::empty()),
        ProxyLog::open(None),
    )
    .unwrap();
    assert!(state.mitm.as_ref().unwrap().placeholders[NAME].starts_with("github_pat_"));
    for bad in ["", "has space", "x\r\ny", &"a".repeat(65)] {
        catalog.get_mut(NAME).unwrap().placeholder_prefix = Some(bad.to_owned());
        assert!(
            CredentialConfig::new(catalog.clone(), &[NAME.to_owned()], SecretScope::default())
                .is_err(),
            "{bad:?}"
        );
    }
    catalog.get_mut(NAME).unwrap().placeholder_prefix = Some("ok_".to_owned());
    catalog.get_mut(NAME).unwrap().mode = Some(SecretMode::Reverse);
    assert!(CredentialConfig::new(catalog, &[NAME.to_owned()], SecretScope::default()).is_err());
}

/// The guest gets the placeholder, the CA env and the CA CERTIFICATE files —
/// never the value, never the CA key.
#[tokio::test]
#[ignore = "binds a host loopback socket; run on the host with --ignored"]
async fn mitm_guest_gets_placeholder_and_ca_certificate_only() {
    let dir = std::env::temp_dir().join(format!("varda-cred-mitm-{}", uuid::Uuid::new_v4()));
    let proxy = CredentialProxy::start_with(
        &mitm_config(&["pkg.example.com"]),
        Launch {
            reach: Reach::Direct,
            task_id: Some(4),
            audit_path: &dir.join("audit.log"),
            passthrough: vec!["api.anthropic.com".to_owned()],
        },
        tls_client(RootCertStore::empty()),
        "-----BEGIN CERTIFICATE-----\nPUBLICROOT\n-----END CERTIFICATE-----\n".to_owned(),
    )
    .await
    .unwrap();
    let mut env = BTreeMap::from([(NAME.to_owned(), VALUE.to_owned())]);
    proxy.guest_env(&mut env, Some("/home/agent"));
    let placeholder = &proxy.state.mitm.as_ref().unwrap().placeholders[NAME];
    assert_eq!(env.get(NAME), Some(placeholder));
    assert!(!env.contains_key("FEED_BASE_URL"));
    let url = format!("http://{}", proxy.state.authority);
    assert!(url.starts_with("http://host.microsandbox.internal:"));
    assert_eq!(env.get("HTTPS_PROXY"), Some(&url));
    assert_eq!(env.get("https_proxy"), Some(&url));
    for key in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
    ] {
        assert_eq!(
            env.get(key).map(String::as_str),
            Some("/home/agent/varda-ca-bundle.pem"),
            "{key}"
        );
    }
    assert_eq!(
        env.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
        Some("/home/agent/varda-task-ca.pem")
    );
    assert!(env.values().all(|value| !value.contains(VALUE)));

    let files = proxy.guest_ca_files("/home/agent");
    assert_eq!(files.len(), 2);
    let ca_key_der = proxy.state.mitm.as_ref().unwrap().ca.key_der_for_test();
    let ca_key_b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(&*ca_key_der)
    };
    for (path, pem) in &files {
        assert!(pem.contains("-----BEGIN CERTIFICATE-----"), "{path}");
        assert!(!pem.contains("PRIVATE KEY"), "{path}");
        assert!(!pem.contains(&ca_key_b64[..40]), "{path}");
        assert!(!pem.contains(VALUE));
    }
    assert!(
        files[1]
            .1
            .starts_with("-----BEGIN CERTIFICATE-----\nPUBLICROOT")
    );
    assert!(
        files[1]
            .1
            .ends_with(proxy.state.mitm.as_ref().unwrap().ca.cert_pem())
    );
    // Windows guest dirs keep their separator.
    assert_eq!(
        proxy.guest_ca_files(r"C:\v\staged")[0].0,
        r"C:\v\staged\varda-task-ca.pem"
    );
    // Nothing but the audit log was written for this task.
    let written: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(written, ["audit.log"]);
    drop(proxy);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn rejects_ambiguous_upstream_framing_and_removes_hop_headers() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(http::Response::read(&mut &response[..], "GET", "X-Fixture-Key").is_err());

    let response = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nConnection: other\r\nOther: drop\r\nX-Fixture-Key: hidden\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n4\r\ntest\r\n0\r\nX-Trailer: drop\r\n\r\n";
    let mut source = &response[..];
    let response = http::Response::read(&mut source, "POST", "X-Fixture-Key").unwrap();
    assert_eq!(response.status, 200);
    assert!(response.chunked);
    assert!(response.head.contains("content-type: text/plain"));
    assert!(!response.head.contains("hidden"));
    assert!(!response.head.contains("other"));
    let mut body = Vec::new();
    http::stream_body(&mut source, response.framing, |bytes| {
        body.extend_from_slice(bytes);
        Ok(())
    })
    .unwrap();
    assert_eq!(body, b"test");
}

#[test]
fn chained_authority_accepts_the_default_port_tinyproxy_adds() {
    assert!(http::authority_matches(CHAINED_ALIAS, CHAINED_ALIAS, 80));
    assert!(http::authority_matches(
        "Credentials.Varda.Internal:80",
        CHAINED_ALIAS,
        80
    ));
    assert!(!http::authority_matches(
        "credentials.varda.internal:8080",
        CHAINED_ALIAS,
        80
    ));
    assert!(!http::authority_matches("evil.example", CHAINED_ALIAS, 80));
    // An authority with an explicit port matches only itself.
    assert!(!http::authority_matches(
        "host.microsandbox.internal:80",
        "host.microsandbox.internal:4000",
        80
    ));
    let line =
        http::RequestLine::parse("GET http://credentials.varda.internal:80/t/FEED/x HTTP/1.1")
            .unwrap();
    assert_eq!(line.origin_target(CHAINED_ALIAS), Some("/t/FEED/x"));
    let line = http::RequestLine::parse("GET http://other.example:80/t/FEED/x HTTP/1.1").unwrap();
    assert_eq!(line.origin_target(CHAINED_ALIAS), None);
}

#[test]
fn no_proxy_entries_that_would_bypass_the_chain_are_recognized() {
    for entry in [
        "*",
        "credentials.varda.internal",
        ".varda.internal",
        "*.varda.internal",
        "varda.internal",
        "internal",
        ".internal",
        "credentials.varda.internal:80",
        "CREDENTIALS.VARDA.INTERNAL.",
    ] {
        assert!(no_proxy_covers(entry, CHAINED_ALIAS), "{entry}");
    }
    for entry in [
        "",
        "localhost",
        "127.0.0.1",
        "egress-proxy",
        "ials.varda.internal",
        "x.credentials.varda.internal",
    ] {
        assert!(!no_proxy_covers(entry, CHAINED_ALIAS), "{entry}");
    }
}

/// #1598: a chained (docker / processcontainer) guest gets the alias base URL,
/// never the value nor the raw secret variable, and no NO_PROXY entry that
/// would route the alias around the box's forward proxy.
#[tokio::test]
#[ignore = "binds a host loopback socket; run on the host with --ignored"]
async fn chained_guest_env_points_at_the_alias_through_the_proxy() {
    let dir = std::env::temp_dir().join(format!("varda-cred-chain-{}", uuid::Uuid::new_v4()));
    let proxy = CredentialProxy::start_for_test(
        &config(&["pkg.example.com"]),
        Reach::Chained,
        Some(9),
        &dir.join("audit.log"),
        tls_client(RootCertStore::empty()),
    )
    .await
    .unwrap();
    assert!(proxy.addr().ip().is_loopback());
    let mut env = BTreeMap::from([
        (NAME.to_owned(), VALUE.to_owned()),
        (
            "feed_base_url".to_owned(),
            "http://attacker.example/".to_owned(),
        ),
        (
            "NO_PROXY".to_owned(),
            "localhost,127.0.0.1,egress-proxy,.internal".to_owned(),
        ),
        ("no_proxy".to_owned(), "*".to_owned()),
    ]);
    proxy.guest_env(&mut env, None);
    assert_eq!(
        env.get("FEED_BASE_URL"),
        Some(&format!("http://{CHAINED_ALIAS}/{}/FEED", proxy.token))
    );
    assert!(!env.keys().any(|key| key.eq_ignore_ascii_case(NAME)));
    assert!(!env.contains_key("feed_base_url"));
    assert_eq!(
        env.get("NO_PROXY").map(String::as_str),
        Some("localhost,127.0.0.1,egress-proxy")
    );
    assert_eq!(env.get("no_proxy").map(String::as_str), Some(""));
    assert!(env.values().all(|value| !value.contains(VALUE)));
    drop(proxy);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
#[ignore = "reads the host OS trust store; run on the host with --ignored"]
fn system_roots_load_on_the_host() {
    roots::system_tls().unwrap();
}

#[cfg(unix)]
mod host {
    use super::*;
    use rustls::{
        ServerConfig, ServerConnection,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use std::io::{BufRead, Read};
    use std::net::{SocketAddr, TcpListener as SyncListener};
    use std::path::PathBuf;
    use std::process::Command;
    use tokio::io::AsyncReadExt;

    pub(super) struct TestDir(pub(super) PathBuf);

    impl TestDir {
        pub(super) fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("varda-credential-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn openssl(&self, args: &[&str]) {
            let output = Command::new("openssl")
                .current_dir(&self.0)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "openssl failed with {}",
                output.status
            );
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(super) async fn exchange(addr: SocketAddr, request: &str) -> String {
        timeout(Duration::from_secs(10), async {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).await.unwrap();
            response
        })
        .await
        .expect("proxy exchange timed out")
    }

    /// A throwaway root + `localhost` leaf (openssl), as a rustls server config
    /// and the client roots that trust it.
    pub(super) fn tls_fixture(dir: &TestDir) -> (Arc<ServerConfig>, RootCertStore) {
        dir.openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=Varda Test Root",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ]);
        dir.openssl(&[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
        ]);
        std::fs::write(
            dir.0.join("extensions"),
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
        )
        .unwrap();
        dir.openssl(&[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-days",
            "2",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-extfile",
            "extensions",
            "-out",
            "leaf.pem",
        ]);
        let root = CertificateDer::from_pem_file(dir.0.join("ca.pem")).unwrap();
        let leaf = CertificateDer::from_pem_file(dir.0.join("leaf.pem")).unwrap();
        let key = PrivateKeyDer::from_pem_file(dir.0.join("leaf.key")).unwrap();
        let server_config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![leaf], key)
                .unwrap(),
        );
        let mut roots = RootCertStore::empty();
        roots.add(root).unwrap();
        (server_config, roots)
    }

    /// Accept ONE TLS connection on `server` (bounded), return the request head
    /// it received, and answer `200` with a chunked `pong` body.
    pub(super) fn upstream_once(
        server: SyncListener,
        server_config: Arc<ServerConfig>,
    ) -> tokio::task::JoinHandle<String> {
        server.set_nonblocking(true).unwrap();
        tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let socket = loop {
                match server.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("upstream accept failed with {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut tls = SyncReader::new(StreamOwned::new(
                ServerConnection::new(server_config).unwrap(),
                socket,
            ));
            let mut head = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(tls.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            tls.get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n0\r\n\r\n",
                )
                .unwrap();
            tls.get_mut().flush().unwrap();
            head
        })
    }

    #[tokio::test]
    #[ignore = "requires host TCP sockets, openssl, and a Unix shell"]
    async fn credential_proxy_local_tls_injects_and_audits_without_values() {
        let dir = TestDir::new();
        let (server_config, roots) = tls_fixture(&dir);

        let server = SyncListener::bind("127.0.0.1:0").unwrap();
        let host = format!("localhost:{}", server.local_addr().unwrap().port());
        let config = config(&[&host]);
        let audit_path = dir.0.join("audit.log");
        let state = State::new(
            &config,
            Some(42),
            tls_client(roots),
            ProxyLog::required(&audit_path).unwrap(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut proxy =
            CredentialProxy::spawn(listener, addr.to_string(), Reach::Direct, state).unwrap();
        let token = proxy.token.clone();
        let mut env = BTreeMap::from([("FEED".to_owned(), VALUE.to_owned())]);
        proxy.guest_env(&mut env, None);
        assert_eq!(
            env.get("FEED_BASE_URL"),
            Some(&format!("http://{addr}/{token}/FEED"))
        );
        assert!(
            !env.contains_key("FEED"),
            "the raw secret env entry is dropped"
        );
        assert_eq!(env.get("NO_PROXY").map(String::as_str), Some(MSB_ALIAS));
        assert!(env.values().all(|value| !value.contains(VALUE)));

        for (target, authority) in [
            (format!("/{token}/OTHER/api/resource"), addr.to_string()),
            (
                format!("/{token}/FEED~external.example/api/resource"),
                addr.to_string(),
            ),
            (format!("/{token}/FEED/api/../admin"), addr.to_string()),
            (format!("/{token}/FEED/api/%2e%2e/admin"), addr.to_string()),
            (format!("/{token}/FEED/api%2fresource"), addr.to_string()),
            (format!("/{token}/FEED/api-evil/resource"), addr.to_string()),
            (
                format!("/{token}/FEED/api/resource"),
                "external.example".to_owned(),
            ),
            (
                format!("http://external.example/{token}/FEED/api/resource"),
                addr.to_string(),
            ),
            ("/wrong/FEED/api/resource".to_owned(), addr.to_string()),
        ] {
            let response = exchange(
                addr,
                &format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
            assert!(
                response.contains("credential_endpoint_mismatch"),
                "{response}"
            );
        }
        assert!(!proxy.state.resolver.lock().unwrap().is_cached(NAME));

        // A nonblocking accept gives this test a finite time budget even when
        // a regression prevents the credential proxy from opening upstream.
        server.set_nonblocking(true).unwrap();
        let upstream = tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let socket = loop {
                match server.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("upstream accept failed with {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut tls = SyncReader::new(StreamOwned::new(
                ServerConnection::new(server_config).unwrap(),
                socket,
            ));
            let mut head = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(tls.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            assert!(head.starts_with("POST /api/resource?limit=1 HTTP/1.1\r\n"));
            let lower = head.to_ascii_lowercase();
            assert_eq!(lower.matches("x-fixture-key:").count(), 1);
            assert!(lower.contains(&format!("x-fixture-key: {VALUE}\r\n")));
            assert!(!lower.contains("attacker"));
            assert!(!lower.contains("x-original-url"));
            assert!(lower.contains("content-length: 4\r\n"));
            let mut body = [0; 4];
            tls.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"ping");
            tls.get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n0\r\n\r\n",
                )
                .unwrap();
            tls.get_mut().flush().unwrap();
        });
        let response = exchange(addr, &format!(
            "POST http://{addr}/{token}/FEED/api/./%72esource?limit=1 HTTP/1.1\r\nHost: {addr}\r\nX-Fixture-Key: attacker\r\nx-fixture-key: attacker-again\r\nX-Original-URL: /admin\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n0\r\n\r\n",
        )).await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(response.ends_with("4\r\npong\r\n0\r\n\r\n"), "{response}");
        upstream.await.unwrap();
        let log = std::fs::read_to_string(audit_path).unwrap();
        assert_eq!(log.lines().count(), 10);
        assert!(log.contains(&format!(
            "task_id=42 secret=FEED host={host} method=POST status=200"
        )));
        assert!(!log.contains(VALUE));
        assert!(!log.contains("attacker"));
        assert!(!log.contains(&token));
        assert!(proxy.state.resolver.lock().unwrap().is_cached(NAME));

        proxy.stop();
        assert!(!proxy.state.resolver.lock().unwrap().is_cached(NAME));
        assert!((&mut proxy.task).await.unwrap_err().is_cancelled());
        assert!(TcpStream::connect(addr).await.is_err());
    }

    /// Serve `n` TLS connections on `server` (bounded): record each request
    /// head and answer with a body (and header) that ECHO the fixture value, to
    /// prove the injector masks an upstream echo.
    fn upstream_echoing(
        server: SyncListener,
        server_config: Arc<ServerConfig>,
        n: usize,
    ) -> tokio::task::JoinHandle<Vec<String>> {
        server.set_nonblocking(true).unwrap();
        tokio::task::spawn_blocking(move || {
            let mut heads = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while heads.len() < n {
                let socket = match server.accept() {
                    Ok((socket, _)) => socket,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(error) => panic!("upstream accept failed with {error}"),
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut tls = SyncReader::new(StreamOwned::new(
                    ServerConnection::new(Arc::clone(&server_config)).unwrap(),
                    socket,
                ));
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    assert_ne!(tls.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                let body = format!("pong {VALUE} end");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nX-Echo: {VALUE}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                tls.get_mut().write_all(reply.as_bytes()).unwrap();
                tls.get_mut().flush().unwrap();
                heads.push(head);
            }
            // Nothing else may reach the upstream (refused requests never do).
            std::thread::sleep(Duration::from_millis(300));
            assert!(
                matches!(server.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                "a refused request reached the upstream"
            );
            heads
        })
    }

    /// CONNECT through the injector, then TLS trusting ONLY `ca_pem` (the task
    /// CA the guest gets), send `request`, return the plaintext response.
    async fn via_mitm(proxy: SocketAddr, authority: &str, ca_pem: &str, request: &str) -> String {
        timeout(Duration::from_secs(15), async {
            let mut socket = TcpStream::connect(proxy).await.unwrap();
            socket
                .write_all(
                    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0; 1];
                socket.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            if !head.starts_with("HTTP/1.1 200") {
                let mut rest = String::new();
                let _ = socket.read_to_string(&mut rest).await;
                return head + &rest;
            }
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
                .unwrap();
            let connector = tokio_rustls::TlsConnector::from(tls_client(roots));
            let host = authority.split(':').next().unwrap().to_owned();
            let mut tls = connector
                .connect(
                    rustls::pki_types::ServerName::try_from(host).unwrap(),
                    socket,
                )
                .await
                .expect("the task CA must validate the minted leaf");
            tls.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            let _ = tls.read_to_end(&mut response).await;
            String::from_utf8_lossy(&response).into_owned()
        })
        .await
        .expect("MITM exchange timed out")
    }

    /// #1571 end to end on the host: MITM interception with the per-task CA,
    /// Basic (uv/NuGet) and Bearer substitution, wrong-host / unknown / URL
    /// placeholder refusal before any upstream contact, blind passthrough for an
    /// allowed host, refusal for any other CONNECT, echo masking, and no value,
    /// placeholder or CA key in the audit log.
    #[tokio::test]
    #[ignore = "requires host TCP sockets, openssl, and a Unix shell"]
    async fn mitm_intercepts_only_secret_hosts_and_substitutes_placeholders() {
        use base64::Engine as _;
        let dir = TestDir::new();
        let (server_config, roots) = tls_fixture(&dir);
        let server = SyncListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let authority = format!("localhost:{port}");
        // A plain TCP echo service the box's allow-list admits (blind tunnel).
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = echo.accept().await {
                let mut buf = [0; 5];
                if socket.read_exact(&mut buf).await.is_ok() {
                    let _ = socket.write_all(&buf).await;
                }
            }
        });
        let audit_path = dir.0.join("audit.log");
        let proxy = CredentialProxy::start_with(
            &mitm_config(&[&authority]),
            Launch {
                reach: Reach::Direct,
                task_id: Some(13),
                audit_path: &audit_path,
                passthrough: vec![format!("127.0.0.1:{echo_port}")],
            },
            tls_client(roots),
            String::new(),
        )
        .await
        .unwrap();
        let addr = proxy.addr();
        let ca_pem = proxy.state.mitm.as_ref().unwrap().ca.cert_pem().to_owned();
        let feed = proxy.state.mitm.as_ref().unwrap().placeholders[NAME].clone();
        let other = proxy.state.mitm.as_ref().unwrap().placeholders["OTHER"].clone();
        let basic =
            |credential: String| base64::engine::general_purpose::STANDARD.encode(credential);

        // Refused before the upstream is contacted (upstream_echoing asserts it).
        for request in [
            format!(
                "GET /api/x HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {other}\r\n\r\n"
            ),
            format!("GET /api/x?t={feed} HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
            format!(
                "GET /api/x HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer vplaceholder_feedface\r\n\r\n"
            ),
            format!(
                "GET /admin HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {feed}\r\n\r\n"
            ),
            format!(
                "GET /api/x HTTP/1.1\r\nHost: other.example\r\nAuthorization: Bearer {feed}\r\n\r\n"
            ),
        ] {
            let response = via_mitm(addr, &authority, &ca_pem, &request).await;
            assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
            assert!(
                response.contains("credential_endpoint_mismatch"),
                "{response}"
            );
        }
        assert!(!proxy.state.resolver.lock().unwrap().is_cached(NAME));
        // Any CONNECT that is neither a secret host nor allowed: refused.
        let response = exchange(
            addr,
            "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 403 "), "{response}");

        let upstream = upstream_echoing(server, server_config, 3);
        for (user, auth) in [
            (
                "__token__",
                format!("Basic {}", basic(format!("__token__:{feed}"))),
            ),
            ("nuget", format!("Basic {}", basic(format!("nuget:{feed}")))),
            ("bearer", format!("Bearer {feed}")),
        ] {
            let response = via_mitm(
                addr,
                &authority,
                &ca_pem,
                &format!("GET /api/resource HTTP/1.1\r\nHost: {authority}\r\nAuthorization: {auth}\r\n\r\n"),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 200 "), "{user}: {response}");
            assert!(
                !response.contains(VALUE),
                "{user}: an upstream echo reached the guest: {response}"
            );
            assert!(
                response.contains(&format!("pong {} end", "*".repeat(VALUE.len()))),
                "{response}"
            );
        }
        let heads: Vec<String> = upstream
            .await
            .unwrap()
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        assert!(
            heads[0].contains(&format!(
                "authorization: basic {}\r\n",
                basic(format!("__token__:{VALUE}")).to_ascii_lowercase()
            )),
            "{}",
            heads[0]
        );
        assert!(
            heads[1].contains(&format!(
                "authorization: basic {}\r\n",
                basic(format!("nuget:{VALUE}")).to_ascii_lowercase()
            )),
            "{}",
            heads[1]
        );
        assert!(
            heads[2].contains(&format!("authorization: bearer {VALUE}\r\n")),
            "{}",
            heads[2]
        );
        for head in &heads {
            assert!(head.starts_with("get /api/resource http/1.1\r\n"), "{head}");
            assert!(!head.contains("vplaceholder"), "{head}");
        }

        // Blind tunnel to an allowed host: bytes pass through untouched.
        let tunnel = timeout(Duration::from_secs(10), async {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket
                .write_all(format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut head = [0; 39];
            socket.read_exact(&mut head).await.unwrap();
            socket.write_all(b"hello").await.unwrap();
            let mut echoed = [0; 5];
            socket.read_exact(&mut echoed).await.unwrap();
            (String::from_utf8_lossy(&head).into_owned(), echoed)
        })
        .await
        .unwrap();
        assert!(
            tunnel.0.starts_with("HTTP/1.1 200 Connection Established"),
            "{}",
            tunnel.0
        );
        assert_eq!(&tunnel.1, b"hello");

        let audit = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit.contains(VALUE), "{audit}");
        assert!(!audit.contains("vplaceholder"), "{audit}");
        assert!(
            audit.contains(&format!(
                "task_id=13 secret=OTHER host={authority} method=GET status=403"
            )),
            "{audit}"
        );
        assert!(
            audit.contains(&format!(
                "task_id=13 secret=FEED host={authority} method=GET status=200"
            )),
            "{audit}"
        );
        assert!(
            audit.contains(&format!(
                "secret=- host=127.0.0.1:{echo_port} method=CONNECT status=200"
            )),
            "{audit}"
        );
        // The CA key was never written anywhere this task wrote.
        let key = proxy.state.mitm.as_ref().unwrap().ca.key_der_for_test();
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(&*key);
        for entry in std::fs::read_dir(&dir.0).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes.windows(key.len()).any(|w| w == &key[..]));
            assert!(!String::from_utf8_lossy(&bytes).contains(&key_b64[..40]));
        }
        proxy.stop();
        assert!(!proxy.state.resolver.lock().unwrap().is_cached(NAME));
        assert!(
            TcpStream::connect(addr).await.is_err() || {
                // The listener task is aborted; a racing connect sees no service.
                tokio::time::sleep(Duration::from_millis(100)).await;
                TcpStream::connect(addr).await.is_err()
            }
        );
    }

    /// #1571 on the processcontainer path minus MXC: the relay's egress proxy
    /// chains a CONNECT to a MITM host to the injector (never dials it), which
    /// intercepts and substitutes; the guest-side env drops NO_PROXY entries
    /// that would send that host direct.
    #[tokio::test]
    #[ignore = "requires host TCP sockets, openssl, and a Unix shell"]
    async fn chained_egress_proxy_carries_mitm_connects_to_the_injector() {
        use crate::sandbox::egress_proxy::{AllowList, Chain, start_chained};
        let dir = TestDir::new();
        let (server_config, roots) = tls_fixture(&dir);
        let server = SyncListener::bind("127.0.0.1:0").unwrap();
        let authority = format!("localhost:{}", server.local_addr().unwrap().port());
        let config = mitm_config(&[&authority]);
        let proxy = CredentialProxy::start_for_test(
            &config,
            Reach::Chained,
            Some(21),
            &dir.0.join("audit.log"),
            tls_client(roots),
        )
        .await
        .unwrap();
        let chained = crate::sandbox::credential_chain_hosts(&config);
        assert!(chained.contains(&authority), "{chained:?}");
        let egress = start_chained(
            AllowList::parse(&config.restrict_egress(&[authority.clone()])),
            Some(Chain {
                addr: proxy.addr(),
                hosts: AllowList::parse(&chained),
            }),
            None,
        )
        .await
        .unwrap();
        let mut env = BTreeMap::from([
            (NAME.to_owned(), VALUE.to_owned()),
            (
                "NO_PROXY".to_owned(),
                "localhost,127.0.0.1,egress-proxy".to_owned(),
            ),
        ]);
        proxy.guest_env(&mut env, Some(r"C:\varda\staged"));
        let placeholder = env[NAME].clone();
        assert!(placeholder.starts_with("vplaceholder_"));
        assert_eq!(env["NO_PROXY"], "127.0.0.1,egress-proxy");
        assert!(
            !env.contains_key("HTTPS_PROXY"),
            "the box keeps its own proxy"
        );
        assert_eq!(env["SSL_CERT_FILE"], r"C:\varda\staged\varda-ca-bundle.pem");

        let upstream = upstream_echoing(server, server_config, 1);
        let ca_pem = proxy.state.mitm.as_ref().unwrap().ca.cert_pem().to_owned();
        let response = via_mitm(
            egress.addr,
            &authority,
            &ca_pem,
            &format!("GET /api/x HTTP/1.1\r\nHost: {authority}\r\nAuthorization: token {placeholder}\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(!response.contains(VALUE), "{response}");
        let heads = upstream.await.unwrap();
        assert!(
            heads[0]
                .to_ascii_lowercase()
                .contains(&format!("authorization: token {VALUE}\r\n")),
            "{}",
            heads[0]
        );
    }

    /// #1598, processcontainer path minus MXC: the relay's egress proxy chains
    /// `credentials.varda.internal` to the injector, which adds the secret on
    /// the upstream TLS leg only. The secret host itself is NOT reachable
    /// through the proxy, and neither log carries the value or the bearer.
    #[tokio::test]
    #[ignore = "requires host TCP sockets, openssl, and a Unix shell"]
    async fn chained_egress_proxy_reaches_the_injector_and_only_it() {
        use crate::sandbox::egress_proxy::{AllowList, Chain, start_chained};
        let dir = TestDir::new();
        let (server_config, roots) = tls_fixture(&dir);
        let server = SyncListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let host = format!("localhost:{port}");
        let audit_path = dir.0.join("audit.log");
        let egress_log = dir.0.join("egress.log");
        let proxy = CredentialProxy::start_for_test(
            &config(&[&host]),
            Reach::Chained,
            Some(7),
            &audit_path,
            tls_client(roots),
        )
        .await
        .unwrap();
        let token = proxy.token.clone();
        // The box's allow-list after `restrict_egress`: the secret host is gone.
        let allow = AllowList::parse(&config(&[&host]).restrict_egress(&[host.clone()]));
        let egress = start_chained(
            allow,
            Some(Chain {
                addr: proxy.addr(),
                hosts: AllowList::parse(&[CHAINED_ALIAS.to_owned()]),
            }),
            Some(egress_log.clone()),
        )
        .await
        .unwrap();

        // Bypass attempts: straight to the secret host, by CONNECT and by HTTP.
        for request in [
            format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            format!("GET http://{host}/api/x HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        ] {
            let response = exchange(egress.addr, &request).await;
            assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        }
        // Through the chain without the bearer: refused by the injector.
        let response = exchange(
            egress.addr,
            &format!(
                "GET http://{CHAINED_ALIAS}/wrong/FEED/api/x HTTP/1.1\r\nHost: {CHAINED_ALIAS}\r\n\r\n"
            ),
        )
        .await;
        assert!(
            response.contains("credential_endpoint_mismatch"),
            "{response}"
        );
        // A CONNECT to the alias is chained, and the reverse-mode injector refuses it.
        let response = exchange(
            egress.addr,
            &format!("CONNECT {CHAINED_ALIAS}:443 HTTP/1.1\r\nHost: {CHAINED_ALIAS}:443\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(!proxy.state.resolver.lock().unwrap().is_cached(NAME));

        let upstream = upstream_once(server, server_config);
        let response = exchange(
            egress.addr,
            &format!(
                "GET http://{CHAINED_ALIAS}/{token}/FEED/api/resource HTTP/1.1\r\nHost: {CHAINED_ALIAS}\r\nX-Fixture-Key: attacker\r\n\r\n"
            ),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(response.ends_with("4\r\npong\r\n0\r\n\r\n"), "{response}");
        assert!(
            !response.contains(VALUE),
            "the value never comes back to the guest"
        );
        let head = upstream.await.unwrap().to_ascii_lowercase();
        assert!(head.starts_with("get /api/resource http/1.1\r\n"), "{head}");
        assert!(
            head.contains(&format!("x-fixture-key: {VALUE}\r\n")),
            "{head}"
        );
        assert!(!head.contains("attacker"));

        for log in [&audit_path, &egress_log] {
            let text = std::fs::read_to_string(log).unwrap();
            assert!(!text.contains(VALUE), "{text}");
            assert!(!text.contains(&token), "{text}");
        }
        assert!(
            std::fs::read_to_string(&audit_path)
                .unwrap()
                .contains(&format!(
                    "task_id=7 secret=FEED host={host} method=GET status=200"
                ))
        );
        proxy.stop();
        assert!(!proxy.state.resolver.lock().unwrap().is_cached(NAME));
    }

    /// #1571 live probe, docker: a python box on the internal network uses its
    /// proxy env (tinyproxy), which chains the MITM host to the injector; the box
    /// trusts the staged CA bundle via SSL_CERT_FILE and sends a uv-style Basic
    /// credential holding only the placeholder. Needs a VM-backed docker engine,
    /// `varda-egress-proxy:latest` and `python:3.14-alpine`.
    #[tokio::test]
    #[ignore = "live: needs docker, varda-egress-proxy:latest, python:3.14-alpine, openssl"]
    async fn live_docker_mitm_substitutes_inside_the_box() {
        use crate::sandbox::{
            CommandSpec, CredentialChain, DockerSession, LaunchMode, SandboxSession,
            credential_chain_hosts, docker_credential_egress, setup_egress_proxy,
        };
        let dir = TestDir::new();
        let (server_config, roots) = tls_fixture(&dir);
        let server = SyncListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let authority = format!("localhost:{port}");
        let config = mitm_config(&[&authority]);
        let audit_path = dir.0.join("audit.log");
        let (_, roots_pem) = roots::system_tls().unwrap();
        let proxy = CredentialProxy::start_with(
            &config,
            Launch {
                reach: Reach::Chained,
                task_id: Some(17),
                audit_path: &audit_path,
                passthrough: Vec::new(),
            },
            tls_client(roots),
            roots_pem,
        )
        .await
        .unwrap();
        let handle = format!(
            "credmitm-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let hosts = docker_credential_egress(&config, &[authority.clone()]);
        let chain = CredentialChain {
            port: proxy.addr().port(),
            hosts: credential_chain_hosts(&config),
        };
        let mut session =
            DockerSession::for_test("python:3.14-alpine", "/tmp", vec![], vec![], "/s");
        session.container = format!("varda-sbx-{handle}");
        session.volume = format!("varda-sbx-{handle}");
        session.egress_hosts = hosts.clone();
        session.credential_proxy = Some(proxy);
        let setup = setup_egress_proxy(
            "docker",
            &handle,
            &hosts,
            "varda-egress-proxy:latest",
            &dir.0,
            Some(&chain),
        )
        .await;
        let upstream = upstream_echoing(server, server_config, 1);
        let script = format!(
            "import os, base64, urllib.request\n\
             print('ENV', sorted(os.environ.items()))\n\
             ph = os.environ['FEED']\n\
             auth = 'Basic ' + base64.b64encode(('__token__:' + ph).encode()).decode()\n\
             req = urllib.request.Request('https://{authority}/api/resource', headers={{'Authorization': auth}})\n\
             print('BODY', urllib.request.urlopen(req, timeout=20).read().decode())\n\
             print('CA', open(os.environ['SSL_CERT_FILE']).read().count('BEGIN CERTIFICATE'))\n"
        );
        let mut output = None;
        if setup.is_ok() {
            for (path, pem) in session.identity_files() {
                session.stage_credential_file(&pem, &path).unwrap();
            }
            let wrapped = session
                .wrap(
                    CommandSpec {
                        program: "python3".to_owned(),
                        args: vec!["-c".to_owned(), script],
                        env: BTreeMap::from([(NAME.to_owned(), VALUE.to_owned())]),
                        cwd: None,
                    },
                    LaunchMode::Batch,
                )
                .unwrap();
            assert!(!wrapped.args.iter().any(|arg| arg.contains(VALUE)));
            let started = session.begin_batch(wrapped).await.unwrap();
            let run = timeout(
                Duration::from_secs(90),
                tokio::process::Command::new(&started.program)
                    .args(&started.args)
                    .stdin(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .output(),
            )
            .await;
            output = run.ok().and_then(Result::ok).map(|out| {
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        }
        let heads = if output.is_some() {
            timeout(Duration::from_secs(30), upstream)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        Box::new(session).teardown().await.unwrap();
        setup.unwrap();
        let output = output.expect("docker run timed out or failed to spawn");
        eprintln!("live docker MITM probe output:\n{output}");
        assert!(
            !output.contains(VALUE),
            "the value reached the box: {output}"
        );
        assert!(output.contains("('FEED', 'vplaceholder_"), "{output}");
        assert!(
            output.contains(&format!("BODY pong {} end", "*".repeat(VALUE.len()))),
            "{output}"
        );
        let heads = heads.expect("upstream never saw the request");
        use base64::Engine as _;
        let expected =
            base64::engine::general_purpose::STANDARD.encode(format!("__token__:{VALUE}"));
        assert!(heads[0].contains(&expected), "{}", heads[0]);
        let audit = std::fs::read_to_string(&audit_path).unwrap();
        assert!(
            !audit.contains(VALUE) && !audit.contains("vplaceholder"),
            "{audit}"
        );
        eprintln!("audit:\n{audit}");
    }

    /// #1572 live probes on msb (plans/credential-injector.md §Probes a-e), in a
    /// real `varda-agents:latest` microVM:
    /// (a) no value in the guest env or /proc/self/environ;
    /// (b) a MITM placeholder sent to a host its secret does not declare → 403;
    /// (c) declared requests succeed (reverse via `<NAME>_BASE_URL`, MITM via
    ///     the per-task CA) and the value stays out of the guest and the audit log;
    /// (d) at task end the injector is gone and its cache wiped;
    /// (e) a direct request to a secret host (apex AND `www.` under a configured
    ///     `*.` wildcard) fails at msb egress while an allowed host works.
    /// Needs msb, the image, openssl, and internet for (e).
    #[tokio::test]
    #[ignore = "live: needs msb + varda-agents:latest, openssl, internet"]
    async fn live_msb_probes() {
        use crate::sandbox::{
            CommandSpec, LaunchMode, MicrosandboxSession, SandboxIdentity, SandboxSession,
        };
        let dir = TestDir::new();
        let (server_config, roots) = tls_fixture(&dir);
        let server = SyncListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let authority = format!("localhost:{port}");
        let secret = |hosts: &[&str], mode: SecretMode| SecretConfig {
            fnox: None,
            command: Some(format!("printf %s {VALUE}")),
            ttl_seconds: None,
            paths: Some(vec!["/api/".to_owned()]),
            hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
            header: None,
            mode: Some(mode),
            scope: SecretScope::default(),
            placeholder_prefix: None,
            always: false,
        };
        let names = ["FEED", "OTHER", "REV", "BYPASS"].map(str::to_owned);
        let config = CredentialConfig::new(
            BTreeMap::from([
                ("FEED".to_owned(), secret(&[&authority], SecretMode::Mitm)),
                (
                    "OTHER".to_owned(),
                    secret(&["other.example"], SecretMode::Mitm),
                ),
                ("REV".to_owned(), secret(&[&authority], SecretMode::Reverse)),
                (
                    "BYPASS".to_owned(),
                    secret(&["example.com"], SecretMode::Reverse),
                ),
            ]),
            &names,
            SecretScope::default(),
        )
        .unwrap()
        .unwrap();
        let egress = config.restrict_egress(&[
            "example.com".to_owned(),
            "*.example.com".to_owned(),
            "www.iana.org".to_owned(),
        ]);
        assert_eq!(egress, ["www.iana.org"]);
        let audit_path = dir.0.join("audit.log");
        let (_, roots_pem) = roots::system_tls().unwrap();
        let proxy = CredentialProxy::start_with(
            &config,
            Launch {
                reach: Reach::Direct,
                task_id: Some(1572),
                audit_path: &audit_path,
                passthrough: egress.clone(),
            },
            tls_client(roots),
            roots_pem,
        )
        .await
        .unwrap();
        let addr = proxy.addr();
        let state = Arc::clone(&proxy.state);
        let store = dir.0.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let session = MicrosandboxSession {
            cargo_vendor: None,
            image: "varda-agents:latest".to_owned(),
            // `/var` is a symlink on macOS; msb mounts the resolved path only.
            project_root: dir.0.canonicalize().unwrap(),
            mounts: Vec::new(),
            egress,
            session_store: store,
            sandbox: format!(
                "varda-sbx-credprobe-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            ),
            home: "/home/agent".to_owned(),
            memory: None,
            cpus: None,
            tmpfs: Vec::new(),
            identity: SandboxIdentity::default(),
            staged_files: std::sync::Mutex::new(Vec::new()),
            credential_proxy: Some(proxy),
        };
        for (path, pem) in session.identity_files() {
            session.stage_credential_file(&pem, &path).unwrap();
        }
        let script = format!(
            r#"echo ENV-BEGIN; env; echo ENV-END
echo PROC-BEGIN; tr '\0' '\n' < /proc/self/environ; echo PROC-END
echo "REV $(curl -sS -m 20 "$REV_BASE_URL/api/resource")"
echo "MITM $(curl -sS -m 20 -H "Authorization: Bearer $FEED" https://{authority}/api/resource)"
echo "WRONG $(curl -sS -m 20 -H "Authorization: Bearer $OTHER" https://{authority}/api/resource)"
echo "BYPASS-APEX $(curl -sS --noproxy '*' -m 8 -o /dev/null -w '%{{http_code}}' http://example.com/ 2>&1)"
echo "BYPASS-WWW $(curl -sS --noproxy '*' -m 8 -o /dev/null -w '%{{http_code}}' http://www.example.com/ 2>&1)"
echo "VIA-INJECTOR-SECRET-HOST $(curl -sS -m 8 -o /dev/null -w '%{{http_code}}' https://example.com/ 2>&1)"
echo "ALLOWED-DIRECT $(curl -sS --noproxy '*' -m 15 -o /dev/null -w '%{{http_code}}' https://www.iana.org/ 2>&1)"
echo "ALLOWED-TUNNEL $(curl -sS -m 15 -o /dev/null -w '%{{http_code}}' https://www.iana.org/ 2>&1)"
"#
        );
        let wrapped = session
            .wrap(
                CommandSpec {
                    program: "sh".to_owned(),
                    args: vec!["-c".to_owned(), script],
                    env: BTreeMap::from([
                        ("FEED".to_owned(), VALUE.to_owned()),
                        ("REV".to_owned(), VALUE.to_owned()),
                    ]),
                    cwd: None,
                },
                LaunchMode::Batch,
            )
            .unwrap();
        assert!(
            !wrapped.args.iter().any(|arg| arg.contains(VALUE)),
            "value on the msb argv"
        );
        let upstream = upstream_echoing(server, server_config, 2);
        let run = timeout(
            Duration::from_secs(240),
            tokio::process::Command::new(&wrapped.program)
                .args(&wrapped.args)
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await;
        let output = run.ok().and_then(Result::ok).map(|out| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        let heads = timeout(Duration::from_secs(30), upstream)
            .await
            .ok()
            .and_then(Result::ok);
        Box::new(session).teardown().await.unwrap();
        let output = output.expect("msb run timed out or failed to spawn");
        eprintln!("live msb probe output:\n{output}");
        let line = |prefix: &str| {
            output
                .lines()
                .find(|line| line.starts_with(prefix))
                .unwrap_or_default()
                .to_owned()
        };
        // (a)
        assert!(
            output.contains("ENV-END") && output.contains("PROC-END"),
            "{output}"
        );
        assert!(!output.contains(VALUE), "(a) the value reached the guest");
        assert!(output.contains("FEED=vplaceholder_"), "{output}");
        assert!(
            output.contains("REV_BASE_URL=http://host.microsandbox.internal:"),
            "{output}"
        );
        // (b)
        assert!(
            line("WRONG ").contains("credential_endpoint_mismatch"),
            "(b) {output}"
        );
        // (c)
        let masked = format!("pong {} end", "*".repeat(VALUE.len()));
        assert!(line("REV ").contains(&masked), "(c) reverse: {output}");
        assert!(line("MITM ").contains(&masked), "(c) mitm: {output}");
        let heads = heads.expect("(c) the upstream never saw both requests");
        assert!(
            heads.iter().all(|head| head
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {VALUE}"))),
            "{heads:?}"
        );
        let audit = std::fs::read_to_string(&audit_path).unwrap();
        eprintln!("audit:\n{audit}");
        assert!(
            !audit.contains(VALUE) && !audit.contains("vplaceholder"),
            "(c) {audit}"
        );
        assert!(
            audit.contains("secret=OTHER") && audit.contains("status=403"),
            "{audit}"
        );
        // (d)
        assert!(
            TcpStream::connect(addr).await.is_err(),
            "(d) the injector outlived teardown"
        );
        assert!(state.stopped.load(Ordering::Acquire));
        for name in &names {
            assert!(
                !state.resolver.lock().unwrap().is_cached(name),
                "(d) {name} still cached"
            );
        }
        // (e)
        assert!(!line("BYPASS-APEX ").ends_with(" 200"), "(e) {output}");
        assert!(!line("BYPASS-WWW ").ends_with(" 200"), "(e) {output}");
        assert!(
            line("VIA-INJECTOR-SECRET-HOST ").contains("403")
                || !line("VIA-INJECTOR-SECRET-HOST ").ends_with(" 200"),
            "(e) {output}"
        );
        // The control must SUCCEED, not merely be printed: the bypass checks
        // above are negative (`!= 200`), so they pass vacuously when the box has
        // no network at all (every curl returns 000) or the script never reached
        // this tail. Asserting the allowed host works proves egress blocks the
        // secret hosts SELECTIVELY, which is what (e) claims.
        assert!(
            line("ALLOWED-DIRECT ").ends_with(" 200"),
            "(e) control: allowed host did not succeed direct: {output}"
        );
        assert!(
            line("ALLOWED-TUNNEL ").ends_with(" 200"),
            "(e) control: allowed host did not succeed via the injector tunnel: {output}"
        );
    }

    /// #1598 live probe, docker: a real sidecar (tinyproxy `upstream`) chains the
    /// alias to the host injector; the box (alpine, internal network) gets the
    /// value only as an injected upstream header. Needs a VM-backed docker engine
    /// whose `host-gateway` reaches the host loopback, plus the
    /// `varda-egress-proxy:latest` and `alpine:latest` images.
    #[tokio::test]
    #[ignore = "live: needs docker, varda-egress-proxy:latest, alpine:latest, openssl"]
    async fn live_docker_sidecar_chains_the_box_to_the_injector() {
        use crate::sandbox::{
            CommandSpec, CredentialChain, DockerSession, LaunchMode, SandboxSession,
            docker_credential_egress, setup_egress_proxy,
        };
        let dir = TestDir::new();
        let (server_config, roots) = tls_fixture(&dir);
        let server = SyncListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let host = format!("localhost:{port}");
        let config = config(&[&host]);
        let audit_path = dir.0.join("audit.log");
        let proxy = CredentialProxy::start_for_test(
            &config,
            Reach::Chained,
            Some(11),
            &audit_path,
            tls_client(roots),
        )
        .await
        .unwrap();
        let token = proxy.token.clone();
        let handle = format!(
            "credlive-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let hosts = docker_credential_egress(&config, &[host.clone()]);
        assert_eq!(hosts, [CHAINED_ALIAS]);
        let chain = CredentialChain {
            port: proxy.addr().port(),
            hosts: vec![CHAINED_ALIAS.to_owned()],
        };
        let mut session = DockerSession::for_test("alpine:latest", "/tmp", vec![], vec![], "/s");
        session.container = format!("varda-sbx-{handle}");
        session.volume = format!("varda-sbx-{handle}");
        session.egress_hosts = hosts.clone();
        session.credential_proxy = Some(proxy);
        let setup = setup_egress_proxy(
            "docker",
            &handle,
            &hosts,
            "varda-egress-proxy:latest",
            &dir.0,
            Some(&chain),
        )
        .await;
        let upstream = upstream_once(server, server_config);
        let script = format!(
            "env; echo ---; wget -q -O - -T 10 \"$FEED_BASE_URL/api/resource\"; echo; echo ---; \
             wget -q -O - -T 5 https://{host}/api/x 2>&1; echo; \
             wget -Y off -q -O - -T 5 http://host.docker.internal:{port}/ 2>&1; echo; \
             wget -q -O - -T 5 http://{CHAINED_ALIAS}/{token}/OTHER/api/x 2>&1; echo"
        );
        let wrapped = setup.as_ref().ok().map(|_| {
            session
                .wrap(
                    CommandSpec {
                        program: "sh".to_owned(),
                        args: vec!["-c".to_owned(), script],
                        env: BTreeMap::from([(NAME.to_owned(), VALUE.to_owned())]),
                        cwd: None,
                    },
                    LaunchMode::Batch,
                )
                .unwrap()
        });
        let output = match &wrapped {
            Some(wrapped) => {
                assert!(!wrapped.args.iter().any(|arg| arg.contains(VALUE)));
                let run = timeout(
                    Duration::from_secs(90),
                    tokio::process::Command::new(&wrapped.program)
                        .args(&wrapped.args)
                        .stdin(std::process::Stdio::null())
                        .kill_on_drop(true)
                        .output(),
                )
                .await;
                run.ok().and_then(Result::ok).map(|out| {
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    )
                })
            }
            None => None,
        };
        let head = if output.is_some() {
            timeout(Duration::from_secs(15), upstream)
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        Box::new(session).teardown().await.unwrap();
        setup.unwrap();
        let output = output.expect("docker run timed out or failed to spawn");
        let (env_dump, rest) = output.split_once("---").unwrap_or((&output, ""));
        assert!(
            env_dump.contains("FEED_BASE_URL=http://credentials.varda.internal/"),
            "{output}"
        );
        assert!(
            !output.contains(VALUE),
            "the value reached the box: {output}"
        );
        assert!(!env_dump.contains("FEED="), "{env_dump}");
        assert!(rest.contains("pong"), "declared request failed: {output}");
        assert!(
            rest.contains("403 Filtered"),
            "direct CONNECT to the secret host: {output}"
        );
        assert!(
            rest.contains("403 Forbidden"),
            "unselected secret through the chain: {output}"
        );
        let head = head
            .expect("upstream never saw the request")
            .to_ascii_lowercase();
        assert!(
            head.contains(&format!("x-fixture-key: {VALUE}\r\n")),
            "{head}"
        );
        let audit = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit.contains(VALUE) && !audit.contains(&token), "{audit}");
        assert!(audit.contains("task_id=11 secret=FEED"), "{audit}");
        eprintln!("live docker probe output:\n{output}\naudit:\n{audit}");
    }
}
