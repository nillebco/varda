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

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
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

    async fn exchange(addr: SocketAddr, request: &str) -> String {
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

    #[tokio::test]
    #[ignore = "requires host TCP sockets, openssl, and a Unix shell"]
    async fn credential_proxy_local_tls_injects_and_audits_without_values() {
        let dir = TestDir::new();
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
        let mut proxy = CredentialProxy::spawn(listener, addr.to_string(), state).unwrap();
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
}
