//! Per-task credential injector, reverse-proxy mode (#1570, step 2/5 of
//! `plans/credential-injector.md`).
//!
//! A host listener owned by the sandbox session. The guest gets only
//! `<NAME>_BASE_URL = http://<alias>:<port>/<bearer>/<NAME>`; a request to
//! `<base>/<path>` is forwarded to `https://<declared host>/<path>` with the
//! secret added in its configured header (any client-supplied value of that
//! header is dropped). Anything else — wrong bearer, unselected name, undeclared
//! host, a path outside the secret's `paths` — is refused with 403
//! `credential_endpoint_mismatch` before a secret is resolved. One audit line per
//! request (task id, secret name, host, method, status); never a value. No CA,
//! no TLS interception: only the upstream leg uses TLS (rustls).

mod http;
mod roots;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader as SyncReader, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpStream as SyncStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::secrets::{SecretConfig, SecretMode, SecretResolver, SecretScope};

use super::egress_proxy::ProxyLog;
use super::{expand_egress_entry, split_egress_host};

/// The host as seen from an msb guest (same name the MCP broker uses, #546).
pub(crate) const MSB_ALIAS: &str = "host.microsandbox.internal";
/// The injector's name for boxes that reach it only THROUGH their forward proxy
/// (docker `strict`/`proxy` sidecar, processcontainer's relay proxy). The name
/// never resolves: the box's proxy chains requests for it to the host listener
/// (tinyproxy `upstream`, or [`egress_proxy`](super::egress_proxy)'s chain).
pub(crate) const CHAINED_ALIAS: &str = "credentials.varda.internal";

/// How the guest reaches the host-side injector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// msb: directly, as `host.microsandbox.internal:<port>` through msb's
    /// `allow@host` rule. The alias is added to `NO_PROXY`.
    Direct,
    /// docker / processcontainer: only via the box's own forward proxy, as
    /// `http://credentials.varda.internal/...`. The alias must NOT be in
    /// `NO_PROXY` (there is no direct route; the proxy chains it).
    Chained,
}
const MAX_CONNECTIONS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The launch configuration retains only the selected credentials.
#[derive(Clone)]
pub(crate) struct CredentialConfig {
    selected: BTreeMap<String, SecretConfig>,
    scope: SecretScope,
}

impl CredentialConfig {
    pub(crate) fn new(
        mut catalog: BTreeMap<String, SecretConfig>,
        names: &[String],
        scope: SecretScope,
    ) -> Result<Option<Self>> {
        crate::secrets::validate_selection(&catalog, names)?;
        catalog.retain(|name, _| names.contains(name));
        if catalog.is_empty() {
            return Ok(None);
        }
        crate::secrets::validate_secrets(&mut catalog)?;
        let mut env_names = BTreeSet::new();
        for (name, entry) in &catalog {
            ensure!(
                entry.effective_mode() == SecretMode::Reverse,
                "secret '{name}' requires MITM injection, which is not supported"
            );
            let env_name = name.to_ascii_uppercase();
            ensure!(
                env_names.insert(env_name.clone())
                    && env_names.insert(format!("{env_name}_BASE_URL")),
                "secret '{name}' collides with another selected secret's environment variable"
            );
            let (header, _) = entry.header_parts();
            ensure!(
                http::forward_header(&header.to_ascii_lowercase())
                    && !header.eq_ignore_ascii_case("host"),
                "secret '{name}' specifies a header reserved by the credential proxy"
            );
        }
        Ok(Some(Self {
            selected: catalog,
            scope,
        }))
    }

    pub(crate) fn reserves_env(&self, key: &str) -> bool {
        let key = key.to_ascii_uppercase();
        let base = key.strip_suffix("_BASE_URL");
        self.selected.keys().any(|name| {
            key.eq_ignore_ascii_case(name)
                || base.is_some_and(|stem| stem.eq_ignore_ascii_case(name))
        })
    }

    /// Remove exact hosts across all ports, and wildcard rules that would also
    /// admit them. Restrict credential-enabled launches to DNS allow rules:
    /// direct IPs and CIDRs could include the credential hosts' current IPs.
    /// The `entries` [`restrict_egress`](Self::restrict_egress) removes (for a
    /// launch notice; config text only, never a value).
    pub(super) fn removed_egress<'a>(&self, entries: &'a [String]) -> Vec<&'a str> {
        entries
            .iter()
            .filter(|entry| self.restrict_egress(std::slice::from_ref(entry)).is_empty())
            .map(String::as_str)
            .collect()
    }

    pub(super) fn restrict_egress(&self, entries: &[String]) -> Vec<String> {
        let hosts: BTreeSet<_> = self
            .selected
            .values()
            .flat_map(|secret| &secret.hosts)
            .map(|authority| split_egress_host(authority).0)
            .collect();
        entries
            .iter()
            .filter_map(|entry| expand_egress_entry(entry))
            .filter_map(|entry| {
                let (host, port) = split_egress_host(entry.trim());
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                let domain = host.strip_prefix("*.").unwrap_or(&host);
                if domain.parse::<IpAddr>().is_ok()
                    || !domain.split('.').all(|label| {
                        !label.is_empty()
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                    || domain == "host"
                {
                    return None;
                }
                let overlaps = hosts.iter().any(|upstream| {
                    host == *upstream
                        || (host.starts_with("*.")
                            && upstream
                                .strip_suffix(domain)
                                .is_some_and(|prefix| prefix.ends_with('.')))
                });
                if overlaps {
                    return None;
                }
                Some(match port {
                    Some(port) if port.parse::<u16>().is_ok_and(|port| port != 0) => {
                        format!("{host}:{port}")
                    }
                    Some(_) => return None,
                    None => host,
                })
            })
            .collect()
    }
}

pub(super) struct CredentialProxy {
    token: String,
    state: Arc<State>,
    task: JoinHandle<()>,
    addr: std::net::SocketAddr,
    reach: Reach,
}

struct State {
    authority: String,
    token: String,
    secrets: BTreeMap<String, SecretConfig>,
    resolver: Mutex<SecretResolver>,
    stopped: AtomicBool,
    upstream_sockets: Mutex<BTreeMap<usize, SyncStream>>,
    next_socket: AtomicUsize,
    tls: Arc<ClientConfig>,
    audit: ProxyLog,
    task_id: Option<u64>,
}

impl CredentialProxy {
    /// Start the injector: bound to host loopback, upstream TLS trusting the
    /// system roots, audit lines appended to `audit_path`. `reach` decides the
    /// name the guest uses for it (see [`Reach`]).
    pub(super) async fn start(
        config: &CredentialConfig,
        reach: Reach,
        task_id: Option<u64>,
        audit_path: &Path,
    ) -> Result<Self> {
        let tls = tokio::task::spawn_blocking(roots::system_tls)
            .await
            .context("system root loader failed")??;
        Self::start_with(config, reach, task_id, audit_path, tls).await
    }

    /// [`start`](Self::start) with an explicit upstream TLS config (tests inject
    /// a self-signed root here).
    pub(super) async fn start_with(
        config: &CredentialConfig,
        reach: Reach,
        task_id: Option<u64>,
        audit_path: &Path,
        tls: Arc<ClientConfig>,
    ) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind task credential proxy")?;
        let authority = match reach {
            Reach::Direct => format!("{MSB_ALIAS}:{}", listener.local_addr()?.port()),
            Reach::Chained => CHAINED_ALIAS.to_owned(),
        };
        let audit = ProxyLog::required(audit_path).context("open task credential audit log")?;
        Self::spawn(
            listener,
            authority,
            reach,
            State::new(config, task_id, tls, audit)?,
        )
    }

    fn spawn(
        listener: TcpListener,
        authority: String,
        reach: Reach,
        mut state: State,
    ) -> Result<Self> {
        state.authority = authority;
        let addr = listener.local_addr()?;
        let state = Arc::new(state);
        let token = state.token.clone();
        let task = tokio::spawn(serve(listener, Arc::clone(&state)));
        Ok(Self {
            token,
            state,
            task,
            addr,
            reach,
        })
    }

    /// The host loopback address the injector listens on. A chaining forward
    /// proxy (docker sidecar via `host-gateway`, the processcontainer relay)
    /// sends [`CHAINED_ALIAS`] requests here. Not a secret: the bearer in the
    /// guest's base URL is what authorizes a request.
    pub(super) fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }

    /// Point the guest at the injector: one `<NAME>_BASE_URL` per selected
    /// secret, and drop any entry named after a secret (or its base URL) so a
    /// stale config cannot hand the guest a raw value.
    pub(super) fn guest_env(&self, env: &mut BTreeMap<String, String>) {
        for name in self.state.secrets.keys() {
            // Reserve the legacy secret variable as well as the new URL, even
            // if an older sandbox/agent env entry still configures it.
            let base_key = format!("{name}_BASE_URL");
            env.retain(|key, _| {
                !key.eq_ignore_ascii_case(name) && !key.eq_ignore_ascii_case(&base_key)
            });
            env.insert(
                base_key,
                format!("http://{}/{}/{name}", self.state.authority, self.token),
            );
        }
        match self.reach {
            // An ambient HTTP(S)_PROXY must not capture the injector's URLs.
            Reach::Direct => {
                for key in ["NO_PROXY", "no_proxy"] {
                    let value = env.entry(key.to_owned()).or_default();
                    if !value.split(',').any(|entry| entry.trim() == MSB_ALIAS) {
                        if !value.is_empty() {
                            value.push(',');
                        }
                        value.push_str(MSB_ALIAS);
                    }
                }
            }
            // The box's forward proxy is the ONLY route to the injector: drop any
            // NO_PROXY entry that would send the alias direct (and fail).
            Reach::Chained => {
                for key in ["NO_PROXY", "no_proxy"] {
                    if let Some(value) = env.get_mut(key) {
                        *value = value
                            .split(',')
                            .filter(|entry| !no_proxy_covers(entry.trim(), CHAINED_ALIAS))
                            .collect::<Vec<_>>()
                            .join(",");
                    }
                }
            }
        }
    }

    pub(super) fn stop(&self) {
        if self.state.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        self.task.abort();
        if let Ok(mut sockets) = self.state.upstream_sockets.lock() {
            for (_, socket) in std::mem::take(&mut *sockets) {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
        if let Ok(mut resolver) = self.state.resolver.try_lock() {
            resolver.wipe();
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            // A resolver already running on the blocking pool finishes under
            // the resolver's timeout, then its cache can be wiped.
            let state = Arc::clone(&self.state);
            runtime.spawn_blocking(move || {
                if let Ok(mut resolver) = state.resolver.lock() {
                    resolver.wipe();
                }
            });
        }
    }
}

/// Whether a `NO_PROXY` entry (curl/requests/undici conventions: `*`, a host,
/// `.suffix` or `*.suffix`, optional `:port`) would make `host` bypass the proxy.
fn no_proxy_covers(entry: &str, host: &str) -> bool {
    let entry = split_egress_host(entry)
        .0
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if entry == "*" {
        return true;
    }
    let domain = entry.trim_start_matches("*.").trim_start_matches('.');
    !domain.is_empty()
        && (host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

impl Drop for CredentialProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

impl State {
    fn new(
        config: &CredentialConfig,
        task_id: Option<u64>,
        tls: Arc<ClientConfig>,
        audit: ProxyLog,
    ) -> Result<Self> {
        let names = config.selected.keys().cloned().collect();
        let resolver =
            SecretResolver::new(config.selected.clone(), Some(names), config.scope.clone())?;
        // Two independent UUIDs give the bearer 244 random bits.
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        Ok(Self {
            authority: String::new(),
            token,
            secrets: config.selected.clone(),
            resolver: Mutex::new(resolver),
            stopped: AtomicBool::new(false),
            upstream_sockets: Mutex::new(BTreeMap::new()),
            next_socket: AtomicUsize::new(0),
            tls,
            audit,
            task_id,
        })
    }

    fn authorized_tail<'a>(&self, target: &'a str) -> Option<&'a str> {
        let (token, tail) = target.strip_prefix('/')?.split_once('/')?;
        bool::from(token.as_bytes().ct_eq(self.token.as_bytes())).then_some(tail)
    }

    fn destination<'a>(&'a self, target: &str) -> Result<Destination<'a>, (&'a str, &'a str)> {
        let tail = self.authorized_tail(target).ok_or(("-", "-"))?;
        let route = tail.split(['/', '?']).next().unwrap_or_default();
        let rest = &tail[route.len()..];
        let (name, requested_host) = route
            .split_once('~')
            .map_or((route, None), |(name, host)| (name, Some(host)));
        let (name, secret) = self.secrets.get_key_value(name).ok_or(("-", "-"))?;
        let host = match requested_host {
            Some(host) => secret.hosts.iter().find(|allowed| allowed.as_str() == host),
            None => secret.hosts.first(),
        }
        .ok_or((name.as_str(), "-"))?;
        let mismatch = (name.as_str(), host.as_str());
        let (raw_path, query) = rest
            .split_once('?')
            .map_or((rest, None), |(path, query)| (path, Some(query)));
        let path = http::canonical_path(if raw_path.is_empty() { "/" } else { raw_path })
            .ok_or(mismatch)?;
        if let Some(prefixes) = &secret.paths {
            // Upstreams can interpret a ';' suffix as matrix parameters and
            // remove it before routing. Restricted paths exclude those forms.
            if path.decoded.contains(';') || !prefixes.iter().any(|prefix| path.matches(prefix)) {
                return Err(mismatch);
            }
        }
        let mut target = path.encoded;
        if let Some(query) = query {
            target.push('?');
            target.push_str(query);
        }
        Ok(Destination {
            name,
            host,
            target,
            secret,
        })
    }

    fn active(&self, channel: &mpsc::Sender<Message>) -> bool {
        !self.stopped.load(Ordering::Acquire) && !channel.is_closed()
    }

    fn watch_socket(&self, socket: &SyncStream) -> Result<UpstreamSocket<'_>> {
        let mut sockets = self
            .upstream_sockets
            .lock()
            .map_err(|_| anyhow!("upstream socket lock poisoned"))?;
        ensure!(
            !self.stopped.load(Ordering::Acquire),
            "credential proxy stopped"
        );
        let id = self.next_socket.fetch_add(1, Ordering::Relaxed);
        sockets.insert(id, socket.try_clone()?);
        Ok(UpstreamSocket { state: self, id })
    }

    fn audit(&self, name: &str, host: &str, method: Option<&str>, status: u16) {
        // Only configured names and hosts and recognized method literals reach
        // this log. Incoming URLs, headers, bodies and errors stay private.
        let task = self
            .task_id
            .map_or_else(|| "-".to_owned(), |id| id.to_string());
        self.audit.line(&format!(
            "credential_proxy task_id={task} secret={name} host={host} method={} status={status}",
            method.unwrap_or("-"),
        ));
    }
}

struct UpstreamSocket<'a> {
    state: &'a State,
    id: usize,
}

impl Drop for UpstreamSocket<'_> {
    fn drop(&mut self) {
        if let Ok(mut sockets) = self.state.upstream_sockets.lock() {
            sockets.remove(&self.id);
        }
    }
}

struct Destination<'a> {
    name: &'a str,
    host: &'a str,
    target: String,
    secret: &'a SecretConfig,
}

async fn serve(listener: TcpListener, state: Arc<State>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let Ok((stream, _)) = result else { break };
                let state = Arc::clone(&state);
                connections.spawn(async move {
                    let _ = handle(stream, state).await;
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn handle(stream: TcpStream, state: Arc<State>) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let line = match timeout(IO_TIMEOUT, http::request_line(&mut reader)).await {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return Ok(()),
        result => {
            let failure = if result.is_err() {
                http::Failure::Timeout
            } else {
                http::Failure::BadRequest
            };
            state.audit("-", "-", None, failure.status());
            return failure.send(reader.get_mut()).await;
        }
    };
    let parsed = http::RequestLine::parse(&line);
    let method = parsed.as_ref().and_then(|line| http::method(line.method));
    let target = parsed
        .as_ref()
        .and_then(|line| line.origin_target(&state.authority));
    // Whole-exchange ceiling (head, body, upstream, streamed response).
    timeout(
        Duration::from_secs(300),
        handle_credential(reader, &state, method, target),
    )
    .await?
}

async fn handle_credential(
    mut reader: BufReader<TcpStream>,
    state: &Arc<State>,
    method: Option<&'static str>,
    target: Option<&str>,
) -> Result<()> {
    let denied = http::Failure::Mismatch;
    let destination = match target
        .ok_or(("-", "-"))
        .and_then(|target| state.destination(target))
    {
        Ok(destination) => destination,
        Err((name, host)) => {
            state.audit(name, host, method, denied.status());
            return denied.send(reader.get_mut()).await;
        }
    };
    let Some(method) = method else {
        state.audit(destination.name, destination.host, None, denied.status());
        return denied.send(reader.get_mut()).await;
    };
    let request = match timeout(
        IO_TIMEOUT,
        http::read_request(&mut reader, &state.authority),
    )
    .await
    {
        Ok(Ok(request)) => request,
        result => {
            let failure = match result {
                Ok(Err(failure)) => failure,
                Err(_) => http::Failure::Timeout,
                Ok(Ok(_)) => unreachable!(),
            };
            state.audit(
                destination.name,
                destination.host,
                Some(method),
                failure.status(),
            );
            return failure.send(reader.get_mut()).await;
        }
    };

    let name = destination.name.to_owned();
    let host = destination.host.to_owned();
    let (send, mut receive) = mpsc::channel(4);
    let worker_state = Arc::clone(state);
    let target = destination.target;
    tokio::task::spawn_blocking(move || {
        let secret = &worker_state.secrets[&name];
        let destination = Destination {
            name: &name,
            host: &host,
            target,
            secret,
        };
        if let Err(failure) = upstream(&worker_state, &destination, method, request, &send) {
            let _ = send.blocking_send(Message::Failure(failure));
        }
    });
    let outcome = receive
        .recv()
        .await
        .unwrap_or(Message::Failure(http::Failure::Upstream));
    let socket = reader.get_mut();
    let response = match outcome {
        Message::Head(response) => response,
        Message::Failure(failure) => {
            state.audit(
                destination.name,
                destination.host,
                Some(method),
                failure.status(),
            );
            return failure.send(socket).await;
        }
        _ => unreachable!("upstream sends a head before body data"),
    };
    state.audit(
        destination.name,
        destination.host,
        Some(method),
        response.status,
    );
    socket.write_all(response.head.as_bytes()).await?;
    while let Some(message) = receive.recv().await {
        match message {
            Message::Body(bytes) => socket.write_all(&bytes).await?,
            Message::End => {
                if response.chunked {
                    socket.write_all(b"0\r\n\r\n").await?;
                }
                return Ok(());
            }
            Message::Failure(_) => return Ok(()),
            Message::Head(_) => unreachable!("one upstream response"),
        }
    }
    // A truncated chunked response has no final chunk, so the client detects it.
    Ok(())
}

enum Message {
    Head(http::Response),
    Body(Vec<u8>),
    End,
    Failure(http::Failure),
}

fn upstream(
    state: &State,
    destination: &Destination<'_>,
    method: &str,
    request: http::Request,
    channel: &mpsc::Sender<Message>,
) -> Result<(), http::Failure> {
    use http::Failure::{Resolve, Upstream};
    if !state.active(channel) {
        return Ok(());
    }
    let (host, port) = split_egress_host(destination.host);
    let port = port.and_then(|port| port.parse().ok()).unwrap_or(443);
    let name = ServerName::try_from(host.to_owned()).map_err(|_| Upstream)?;
    let socket = (host, port)
        .to_socket_addrs()
        .map_err(|_| Upstream)?
        .find_map(|addr| SyncStream::connect_timeout(&addr, IO_TIMEOUT).ok())
        .ok_or(Upstream)?;
    let _socket_guard = state.watch_socket(&socket).map_err(|_| Upstream)?;
    socket
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|_| Upstream)?;
    socket
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|_| Upstream)?;
    let mut connection =
        ClientConnection::new(Arc::clone(&state.tls), name).map_err(|_| Upstream)?;
    let mut socket = socket;
    // Authenticate the upstream before asking the host to mint a credential.
    while connection.is_handshaking() {
        connection.complete_io(&mut socket).map_err(|_| Upstream)?;
    }
    if !state.active(channel) {
        return Ok(());
    }
    let (header, prefix) = destination.secret.header_parts();
    let mut prelude = Zeroizing::new(Vec::new());
    request
        .write_head(
            &mut *prelude,
            method,
            &destination.target,
            destination.host,
            header,
        )
        .map_err(|_| Upstream)?;
    {
        let mut resolver = state.resolver.lock().map_err(|_| Resolve)?;
        if !state.active(channel) {
            return Ok(());
        }
        let value = resolver
            .resolve(destination.name)
            .map_err(|_| Resolve)?
            .expose();
        if !http::valid_field_value(value.as_bytes()) || !http::valid_field_value(prefix.as_bytes())
        {
            return Err(Resolve);
        }
        // Reserve first: a reallocation after the value is written would leave
        // an un-zeroized copy in the freed buffer.
        prelude.reserve(header.len() + prefix.len() + value.len() + 6);
        write!(&mut *prelude, "{header}: {prefix}{value}\r\n\r\n").map_err(|_| Resolve)?;
    }
    if !state.active(channel) {
        return Ok(());
    }
    let mut tls = StreamOwned::new(connection, socket);
    tls.write_all(&prelude).map_err(|_| Upstream)?;
    drop(prelude);
    tls.write_all(&request.body).map_err(|_| Upstream)?;
    tls.flush().map_err(|_| Upstream)?;

    let mut source = SyncReader::new(tls);
    let response = http::Response::read(&mut source, method, header).map_err(|_| Upstream)?;
    let framing = response.framing;
    let chunked = response.chunked;
    if channel.blocking_send(Message::Head(response)).is_err() {
        return Ok(());
    }
    let result = http::stream_body(&mut source, framing, |bytes| {
        let bytes = if chunked {
            let mut chunk = format!("{:x}\r\n", bytes.len()).into_bytes();
            chunk.extend_from_slice(bytes);
            chunk.extend_from_slice(b"\r\n");
            chunk
        } else {
            bytes.to_vec()
        };
        channel
            .blocking_send(Message::Body(bytes))
            .map_err(|_| anyhow!("guest disconnected"))
    });
    result.map_err(|_| Upstream)?;
    let _ = channel.blocking_send(Message::End);
    Ok(())
}

#[cfg(test)]
mod tests;
