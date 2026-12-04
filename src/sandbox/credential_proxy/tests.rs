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
    catalog.get_mut(NAME).unwrap().mode = Some(SecretMode::Mitm);
    assert!(CredentialConfig::new(catalog, &[NAME.to_owned()], SecretScope::default()).is_err());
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
    assert!(http::authority_matches(CHAINED_ALIAS, CHAINED_ALIAS));
    assert!(http::authority_matches(
        "Credentials.Varda.Internal:80",
        CHAINED_ALIAS
    ));
    assert!(!http::authority_matches(
        "credentials.varda.internal:8080",
        CHAINED_ALIAS
    ));
    assert!(!http::authority_matches("evil.example", CHAINED_ALIAS));
    // An authority with an explicit port matches only itself.
    assert!(!http::authority_matches(
        "host.microsandbox.internal:80",
        "host.microsandbox.internal:4000"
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
    let proxy = CredentialProxy::start_with(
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
    proxy.guest_env(&mut env);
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
        proxy.guest_env(&mut env);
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
        let proxy = CredentialProxy::start_with(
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
        let proxy = CredentialProxy::start_with(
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
