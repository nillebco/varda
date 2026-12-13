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
//! request (task id, secret name, host, method, status); never a value.
//!
//! MITM mode (#1571, step 3/5) is for clients that cannot change their base URL
//! (gh, git, package managers). The guest gets `<NAME>=<placeholder>` and the
//! per-task CA certificate; the injector is (msb) or sits behind (docker,
//! processcontainer) its `HTTPS_PROXY`. A CONNECT to a MITM secret's declared
//! host is terminated with a leaf minted by the task CA (see [`mitm`]); the
//! placeholder is replaced by the value in the request headers (inside an
//! `Authorization: Basic` credential too) and the request is re-encrypted
//! upstream. A CONNECT to any other host the box's egress allows is a blind
//! tunnel; anything else is refused. A placeholder on a host its secret does not
//! declare, in a URL, or an unknown `vplaceholder_` marker is refused (403) and
//! never forwarded. In both modes a value echoed back by the upstream is masked
//! in the response before it reaches the guest.

mod http;
mod mitm;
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

use super::egress_proxy::{AllowList, ProxyLog};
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
/// Concurrent guest connections. MITM boxes (msb) also hold their blind
/// tunnels (LLM API, git) here, so this is more than a request budget.
const MAX_CONNECTIONS: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The launch configuration retains only the selected credentials.
#[derive(Clone)]
pub(crate) struct CredentialConfig {
    selected: BTreeMap<String, SecretConfig>,
    scope: SecretScope,
}

impl std::fmt::Debug for CredentialConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialConfig")
            .field("selected", &self.selected.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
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
            if entry.effective_mode() == SecretMode::Mitm {
                // Leaves are minted for DNS names (the task CA is name-constrained
                // to them); an IP host has no SNI to match.
                ensure!(
                    entry
                        .hosts
                        .iter()
                        .all(|host| split_egress_host(host).0.parse::<IpAddr>().is_err()),
                    "secret '{name}' uses MITM mode, which needs DNS host names, not IP addresses"
                );
            }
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

    /// Declared hosts (`host[:port]`) of the MITM secrets: the CONNECT targets a
    /// box's forward proxy must chain to the injector instead of dialing.
    pub(super) fn mitm_hosts(&self) -> Vec<String> {
        let hosts: BTreeSet<&String> = self
            .selected
            .values()
            .filter(|secret| secret.effective_mode() == SecretMode::Mitm)
            .flat_map(|secret| &secret.hosts)
            .collect();
        hosts.into_iter().cloned().collect()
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
                let glob = super::label_glob(&host).map(|(label, suffix)| (label.to_owned(), suffix.to_owned()));
                let domain = match &glob {
                    Some((_, suffix)) => suffix.as_str(),
                    None => host.strip_prefix("*.").unwrap_or(&host),
                };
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
                // msb's `allow@*.example.com` also admits the apex `example.com`
                // (verified live, msb 0.6.14), so a wildcard whose suffix IS a
                // secret host overlaps it too, not only one covering a subdomain.
                let overlaps = hosts.iter().any(|upstream| {
                    glob.as_ref().is_some_and(|(label, suffix)| {
                        super::label_glob_matches(label, suffix, upstream)
                    }) || host == *upstream
                        || (host.starts_with("*.")
                            && (*upstream == domain
                                || upstream
                                    .strip_suffix(domain)
                                    .is_some_and(|prefix| prefix.ends_with('.'))))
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

/// How a launch wires the injector (see [`CredentialProxy::start`]).
pub(super) struct Launch<'a> {
    pub(super) reach: Reach,
    pub(super) task_id: Option<u64>,
    pub(super) audit_path: &'a Path,
    /// MITM, [`Reach::Direct`] only: the box's (already restricted) egress
    /// allow-list. A CONNECT the injector does not intercept is a blind tunnel
    /// only to a host this list allows — the sandbox policy stays the floor.
    /// Chained boxes keep their own proxy for that, so they pass nothing.
    pub(super) passthrough: Vec<String>,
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
    mitm: Option<Mitm>,
    passthrough: AllowList,
}

/// MITM state: the task CA, one placeholder per MITM secret, and the CA bundle
/// a guest's OpenSSL-style clients trust (public roots + the task CA).
struct Mitm {
    ca: mitm::TaskCa,
    placeholders: BTreeMap<String, String>,
    bundle: String,
}

/// Guest file names of the MITM trust material (in the provider's CA dir).
const GUEST_CA_FILE: &str = "varda-task-ca.pem";
const GUEST_BUNDLE_FILE: &str = "varda-ca-bundle.pem";

impl CredentialProxy {
    /// Start the injector: bound to host loopback, upstream TLS trusting the
    /// system roots, audit lines appended to `launch.audit_path`.
    pub(super) async fn start(config: &CredentialConfig, launch: Launch<'_>) -> Result<Self> {
        let (tls, roots_pem) = tokio::task::spawn_blocking(roots::system_tls)
            .await
            .context("system root loader failed")??;
        Self::start_with(config, launch, tls, roots_pem).await
    }

    /// [`start`](Self::start) with an explicit upstream TLS config and the PEM
    /// roots that go into the guest's MITM CA bundle (tests inject a
    /// self-signed root here).
    pub(super) async fn start_with(
        config: &CredentialConfig,
        launch: Launch<'_>,
        tls: Arc<ClientConfig>,
        roots_pem: String,
    ) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind task credential proxy")?;
        let authority = match launch.reach {
            Reach::Direct => format!("{MSB_ALIAS}:{}", listener.local_addr()?.port()),
            Reach::Chained => CHAINED_ALIAS.to_owned(),
        };
        let audit =
            ProxyLog::required(launch.audit_path).context("open task credential audit log")?;
        let mut state = State::new(config, launch.task_id, tls, audit)?;
        // Only a MITM box uses the injector as its HTTPS proxy; a reverse-only
        // injector tunnels nothing.
        if state.mitm.is_some() {
            state.passthrough = AllowList::parse(&launch.passthrough);
        }
        if let Some(mitm) = &mut state.mitm {
            mitm.bundle = format!("{}\n{}", roots_pem.trim_end(), mitm.ca.cert_pem());
        }
        Self::spawn(listener, authority, launch.reach, state)
    }

    /// Test shorthand: no passthrough, no bundle roots.
    #[cfg(test)]
    pub(super) async fn start_for_test(
        config: &CredentialConfig,
        reach: Reach,
        task_id: Option<u64>,
        audit_path: &Path,
        tls: Arc<ClientConfig>,
    ) -> Result<Self> {
        let launch = Launch {
            reach,
            task_id,
            audit_path,
            passthrough: Vec::new(),
        };
        Self::start_with(config, launch, tls, String::new()).await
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

    /// The guest trust files MITM needs, as `(guest path, PEM)` in `ca_dir`:
    /// the task CA certificate alone, and a bundle of public roots plus that CA.
    /// Empty without MITM secrets. Certificates only — never the CA key.
    pub(super) fn guest_ca_files(&self, ca_dir: &str) -> Vec<(String, String)> {
        let Some(mitm) = &self.state.mitm else {
            return Vec::new();
        };
        let (ca, bundle) = guest_ca_paths(ca_dir);
        vec![
            (ca, mitm.ca.cert_pem().to_owned()),
            (bundle, mitm.bundle.clone()),
        ]
    }

    /// Point the guest at the injector: `<NAME>_BASE_URL` per reverse secret,
    /// `<NAME>=<placeholder>` per MITM secret, and drop any other entry named
    /// after a secret (or its base URL) so a stale config cannot hand the guest
    /// a raw value. With MITM secrets, `ca_dir` names where the provider staged
    /// [`guest_ca_files`](Self::guest_ca_files); the CA env points there.
    pub(super) fn guest_env(&self, env: &mut BTreeMap<String, String>, ca_dir: Option<&str>) {
        for (name, secret) in &self.state.secrets {
            // Reserve the legacy secret variable as well as the new URL, even
            // if an older sandbox/agent env entry still configures it.
            let base_key = format!("{name}_BASE_URL");
            env.retain(|key, _| {
                !key.eq_ignore_ascii_case(name) && !key.eq_ignore_ascii_case(&base_key)
            });
            match secret.effective_mode() {
                SecretMode::Reverse => {
                    env.insert(
                        base_key,
                        format!("http://{}/{}/{name}", self.state.authority, self.token),
                    );
                }
                SecretMode::Mitm => {
                    if let Some(placeholder) = self
                        .state
                        .mitm
                        .as_ref()
                        .and_then(|mitm| mitm.placeholders.get(name))
                    {
                        env.insert(name.clone(), placeholder.clone());
                    }
                }
            }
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
                // MITM: the injector IS the box's HTTPS proxy (it intercepts the
                // secret hosts and blind-tunnels the rest of the allow-list).
                if self.state.mitm.is_some() {
                    let url = format!("http://{}", self.state.authority);
                    for key in ["HTTPS_PROXY", "https_proxy"] {
                        env.insert(key.to_owned(), url.clone());
                    }
                }
            }
            // The box's forward proxy is the ONLY route to the injector: drop any
            // NO_PROXY entry that would send the alias (or a MITM host) direct.
            Reach::Chained => {
                let mut names = vec![CHAINED_ALIAS.to_owned()];
                if let Some(mitm) = &self.state.mitm {
                    names.extend(mitm.placeholders.keys().flat_map(|name| {
                        self.state.secrets[name]
                            .hosts
                            .iter()
                            .map(|host| split_egress_host(host).0.to_owned())
                    }));
                }
                for key in ["NO_PROXY", "no_proxy"] {
                    if let Some(value) = env.get_mut(key) {
                        *value = value
                            .split(',')
                            .filter(|entry| {
                                !names.iter().any(|name| no_proxy_covers(entry.trim(), name))
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                    }
                }
            }
        }
        if let (Some(_), Some(dir)) = (&self.state.mitm, ca_dir) {
            let (ca, bundle) = guest_ca_paths(dir);
            // OpenSSL-style clients REPLACE their trust store with these files,
            // so they get the bundle (public roots + task CA); Node ADDS to its
            // bundled roots, so it gets the task CA alone.
            for key in [
                "SSL_CERT_FILE",
                "REQUESTS_CA_BUNDLE",
                "CURL_CA_BUNDLE",
                "GIT_SSL_CAINFO",
            ] {
                env.insert(key.to_owned(), bundle.clone());
            }
            env.insert("NODE_EXTRA_CA_CERTS".to_owned(), ca);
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

/// `(task CA, bundle)` guest paths in `dir` (a Windows dir keeps `\`).
fn guest_ca_paths(dir: &str) -> (String, String) {
    let separator = if dir.contains('\\') { '\\' } else { '/' };
    let dir = dir.trim_end_matches(separator);
    (
        format!("{dir}{separator}{GUEST_CA_FILE}"),
        format!("{dir}{separator}{GUEST_BUNDLE_FILE}"),
    )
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
        let mitm_hosts: BTreeSet<String> = config
            .mitm_hosts()
            .iter()
            .map(|host| split_egress_host(host).0.to_owned())
            .collect();
        let mitm = if mitm_hosts.is_empty() {
            None
        } else {
            Some(Mitm {
                ca: mitm::TaskCa::new(task_id, &mitm_hosts.into_iter().collect::<Vec<_>>())?,
                placeholders: config
                    .selected
                    .iter()
                    .filter(|(_, secret)| secret.effective_mode() == SecretMode::Mitm)
                    .map(|(name, secret)| {
                        (
                            name.clone(),
                            mitm::placeholder(secret.placeholder_prefix.as_deref()),
                        )
                    })
                    .collect(),
                bundle: String::new(),
            })
        };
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
            mitm,
            passthrough: AllowList::default(),
        })
    }

    fn authorized_tail<'a>(&self, target: &'a str) -> Option<&'a str> {
        let (token, tail) = target.strip_prefix('/')?.split_once('/')?;
        bool::from(token.as_bytes().ct_eq(self.token.as_bytes())).then_some(tail)
    }

    /// Reverse mode: resolve `/<bearer>/<NAME>[~host]/<path>` to an upstream.
    fn destination(&self, target: &str) -> Result<Forward, (String, String)> {
        let refused = |name: &str, host: &str| (name.to_owned(), host.to_owned());
        let tail = self.authorized_tail(target).ok_or(refused("-", "-"))?;
        let route = tail.split(['/', '?']).next().unwrap_or_default();
        let rest = &tail[route.len()..];
        let (name, requested_host) = route
            .split_once('~')
            .map_or((route, None), |(name, host)| (name, Some(host)));
        let (name, secret) = self
            .secrets
            .get_key_value(name)
            .filter(|(_, secret)| secret.effective_mode() == SecretMode::Reverse)
            .ok_or(refused("-", "-"))?;
        let host = match requested_host {
            Some(host) => secret.hosts.iter().find(|allowed| allowed.as_str() == host),
            None => secret.hosts.first(),
        }
        .ok_or(refused(name, "-"))?;
        let target = restricted_target(secret, rest).ok_or(refused(name, host))?;
        Ok(Forward {
            names: name.clone(),
            host: host.clone(),
            target,
            injection: Injection::Header(name.clone()),
        })
    }

    /// MITM mode: the declared authority (`host` or `host:port`) a CONNECT to
    /// `host:port` is intercepted for, if a MITM secret declares it.
    fn mitm_authority(&self, host: &str, port: u16) -> Option<String> {
        let mitm = self.mitm.as_ref()?;
        mitm.placeholders
            .keys()
            .flat_map(|name| &self.secrets[name].hosts)
            .find(|declared| {
                let (name, declared_port) = split_egress_host(declared);
                let declared_port = declared_port.and_then(|p| p.parse().ok()).unwrap_or(443);
                name == host && declared_port == port
            })
            .cloned()
    }

    /// MITM mode: decide what an intercepted request to `authority` may carry.
    /// Refuses (before anything is resolved) a placeholder whose secret does
    /// not declare this host, a placeholder in the URL, an unknown
    /// `vplaceholder_` marker, or a path outside the secret's `paths`.
    fn mitm_forward(
        &self,
        authority: &str,
        target: &str,
        request: &http::Request,
    ) -> Result<Forward, (String, String)> {
        let host = || authority.to_owned();
        let Some(mitm) = &self.mitm else {
            return Err(("-".to_owned(), host()));
        };
        let values = request.scan_values();
        let mut present = Vec::new();
        for (name, placeholder) in &mitm.placeholders {
            if target.contains(placeholder.as_str()) {
                return Err((name.clone(), host()));
            }
            if values
                .iter()
                .any(|value| value.contains(placeholder.as_str()))
            {
                if !self.secrets[name].hosts.iter().any(|h| h == authority) {
                    return Err((name.clone(), host()));
                }
                present.push((name.clone(), placeholder.clone()));
            }
        }
        // Fail closed on a marker that is not one of this task's placeholders.
        let known: Vec<&str> = mitm.placeholders.values().map(String::as_str).collect();
        let unknown = |text: &str| {
            let mut rest = text.to_owned();
            for placeholder in &known {
                rest = rest.replace(placeholder, "");
            }
            rest.contains(crate::secrets::DEFAULT_PLACEHOLDER_PREFIX)
        };
        if unknown(target) || values.iter().any(|value| unknown(value)) {
            return Err(("-".to_owned(), host()));
        }
        let names = if present.is_empty() {
            "-".to_owned()
        } else {
            present
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(",")
        };
        // A restricted secret only travels to its `paths`, on the same
        // canonical path the check saw. Without a restriction (or without a
        // placeholder) the target is forwarded as sent.
        let mut forwarded = target.to_owned();
        for (name, _) in &present {
            let secret = &self.secrets[name];
            if secret.paths.is_some() {
                forwarded = restricted_target(secret, target).ok_or((names.clone(), host()))?;
            }
        }
        Ok(Forward {
            names,
            host: host(),
            target: forwarded,
            injection: if present.is_empty() {
                Injection::None
            } else {
                Injection::Substitute(present)
            },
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

/// `origin-form` `rest` (`/path[?query]`) canonicalized, and checked against
/// the secret's `paths` when it has any. `None` ⇒ refuse.
fn restricted_target(secret: &SecretConfig, rest: &str) -> Option<String> {
    let (raw_path, query) = rest
        .split_once('?')
        .map_or((rest, None), |(path, query)| (path, Some(query)));
    let path = http::canonical_path(if raw_path.is_empty() { "/" } else { raw_path })?;
    if let Some(prefixes) = &secret.paths {
        // Upstreams can interpret a ';' suffix as matrix parameters and
        // remove it before routing. Restricted paths exclude those forms.
        if path.decoded.contains(';') || !prefixes.iter().any(|prefix| path.matches(prefix)) {
            return None;
        }
    }
    let mut target = path.encoded;
    if let Some(query) = query {
        target.push('?');
        target.push_str(query);
    }
    Some(target)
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

/// One authorized upstream exchange.
struct Forward {
    /// Audit `secret=` field: the secret name(s), or `-`.
    names: String,
    /// Declared authority (`host[:port]`): dialed, and sent as `Host`.
    host: String,
    target: String,
    injection: Injection,
}

enum Injection {
    /// Reverse mode: add this secret in its configured header.
    Header(String),
    /// MITM mode: replace each `(secret name, placeholder)` in the headers.
    Substitute(Vec<(String, String)>),
    /// MITM mode, no placeholder: forward unchanged.
    None,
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
    if let Some(line) = &parsed
        && line.method == "CONNECT"
    {
        return handle_connect(reader, &state, line.connect_target()).await;
    }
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

/// `CONNECT host:port`: intercept a MITM secret host, blind-tunnel a host the
/// box's egress allows (msb), refuse anything else.
async fn handle_connect(
    mut reader: BufReader<TcpStream>,
    state: &Arc<State>,
    target: Option<(String, u16)>,
) -> Result<()> {
    let head = timeout(IO_TIMEOUT, http::skip_head(&mut reader)).await;
    let Some((host, port)) = target.filter(|_| matches!(head, Ok(Ok(())))) else {
        state.audit(
            "-",
            "-",
            Some("CONNECT"),
            http::Failure::BadRequest.status(),
        );
        return http::Failure::BadRequest.send(reader.get_mut()).await;
    };
    if let Some(authority) = state.mitm_authority(&host, port) {
        let Some(config) = state
            .mitm
            .as_ref()
            .and_then(|mitm| mitm.ca.server_config(&host).ok())
        else {
            state.audit("-", &authority, Some("CONNECT"), 502);
            return http::Failure::Upstream.send(reader.get_mut()).await;
        };
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        // The BufReader replays any bytes the client sent early.
        let tls = timeout(
            IO_TIMEOUT,
            tokio_rustls::TlsAcceptor::from(config).accept(reader),
        )
        .await??;
        return timeout(
            Duration::from_secs(300),
            handle_intercepted(BufReader::new(tls), state, authority),
        )
        .await?;
    }
    if !state.passthrough.allows_connect(&host, port) {
        state.audit("-", "-", Some("CONNECT"), 403);
        return http::Failure::Mismatch.send(reader.get_mut()).await;
    }
    let tunnel = format!("{host}:{port}");
    let mut upstream = match timeout(IO_TIMEOUT, TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(upstream)) => upstream,
        _ => {
            state.audit("-", &tunnel, Some("CONNECT"), 502);
            return http::Failure::Upstream.send(reader.get_mut()).await;
        }
    };
    state.audit("-", &tunnel, Some("CONNECT"), 200);
    reader
        .get_mut()
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let buffered = reader.buffer().to_vec();
    if !buffered.is_empty() {
        upstream.write_all(&buffered).await?;
    }
    let mut client = reader.into_inner();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// One request inside an intercepted TLS session to `authority`.
async fn handle_intercepted<S: http::Stream>(
    mut reader: BufReader<S>,
    state: &Arc<State>,
    authority: String,
) -> Result<()> {
    let refuse = |state: &State, name: &str, method, failure: http::Failure| {
        state.audit(name, &authority, method, failure.status());
        failure
    };
    let line = match timeout(IO_TIMEOUT, http::request_line(&mut reader)).await {
        Ok(Ok(Some(line))) => line,
        Ok(Ok(None)) => return Ok(()),
        _ => {
            let failure = refuse(state, "-", None, http::Failure::BadRequest);
            return failure.send(reader.get_mut()).await;
        }
    };
    let parsed = http::RequestLine::parse(&line);
    let method = parsed.as_ref().and_then(|line| http::method(line.method));
    let target = parsed
        .as_ref()
        .and_then(|line| line.origin_target(&authority))
        .filter(|target| target.starts_with('/'))
        .map(str::to_owned);
    let (Some(method), Some(target)) = (method, target) else {
        let failure = refuse(state, "-", method, http::Failure::Mismatch);
        return failure.send(reader.get_mut()).await;
    };
    let request = match timeout(IO_TIMEOUT, http::read_request(&mut reader, &authority, 443)).await
    {
        Ok(Ok(request)) => request,
        result => {
            let failure = match result {
                Ok(Err(failure)) => failure,
                _ => http::Failure::Timeout,
            };
            let failure = refuse(state, "-", Some(method), failure);
            return failure.send(reader.get_mut()).await;
        }
    };
    let forward = match state.mitm_forward(&authority, &target, &request) {
        Ok(forward) => forward,
        Err((name, _)) => {
            let failure = refuse(state, &name, Some(method), http::Failure::Mismatch);
            return failure.send(reader.get_mut()).await;
        }
    };
    exchange(reader, state, method, request, forward).await
}

async fn handle_credential(
    mut reader: BufReader<TcpStream>,
    state: &Arc<State>,
    method: Option<&'static str>,
    target: Option<&str>,
) -> Result<()> {
    let denied = http::Failure::Mismatch;
    let forward = match target
        .ok_or(("-".to_owned(), "-".to_owned()))
        .and_then(|target| state.destination(target))
    {
        Ok(forward) => forward,
        Err((name, host)) => {
            state.audit(&name, &host, method, denied.status());
            return denied.send(reader.get_mut()).await;
        }
    };
    let Some(method) = method else {
        state.audit(&forward.names, &forward.host, None, denied.status());
        return denied.send(reader.get_mut()).await;
    };
    let request = match timeout(
        IO_TIMEOUT,
        http::read_request(&mut reader, &state.authority, 80),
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
                &forward.names,
                &forward.host,
                Some(method),
                failure.status(),
            );
            return failure.send(reader.get_mut()).await;
        }
    };
    exchange(reader, state, method, request, forward).await
}

/// Run `forward` upstream on the blocking pool and stream its response back.
async fn exchange<S: http::Stream>(
    mut reader: BufReader<S>,
    state: &Arc<State>,
    method: &'static str,
    request: http::Request,
    forward: Forward,
) -> Result<()> {
    let names = forward.names.clone();
    let host = forward.host.clone();
    let (send, mut receive) = mpsc::channel(4);
    let worker_state = Arc::clone(state);
    tokio::task::spawn_blocking(move || {
        if let Err(failure) = upstream(&worker_state, &forward, method, request, &send) {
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
            state.audit(&names, &host, Some(method), failure.status());
            return failure.send(socket).await;
        }
        _ => unreachable!("upstream sends a head before body data"),
    };
    state.audit(&names, &host, Some(method), response.status);
    socket.write_all(response.head.as_bytes()).await?;
    while let Some(message) = receive.recv().await {
        match message {
            Message::Body(bytes) => socket.write_all(&bytes).await?,
            Message::End => {
                if response.chunked {
                    socket.write_all(b"0\r\n\r\n").await?;
                }
                socket.flush().await?;
                let _ = socket.shutdown().await;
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
    forward: &Forward,
    method: &str,
    request: http::Request,
    channel: &mpsc::Sender<Message>,
) -> Result<(), http::Failure> {
    use http::Failure::{Resolve, Upstream};
    if !state.active(channel) {
        return Ok(());
    }
    let (host, port) = split_egress_host(&forward.host);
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
    let mut prelude = Zeroizing::new(Vec::new());
    // Copies of the values sent, to mask an upstream echo in the response.
    let mut values: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut stripped = "";
    match &forward.injection {
        Injection::Header(secret_name) => {
            let (header, prefix) = state.secrets[secret_name].header_parts();
            stripped = header;
            request
                .write_head(
                    &mut *prelude,
                    method,
                    &forward.target,
                    &forward.host,
                    header,
                )
                .map_err(|_| Upstream)?;
            let mut resolver = state.resolver.lock().map_err(|_| Resolve)?;
            if !state.active(channel) {
                return Ok(());
            }
            let value = resolver.resolve(secret_name).map_err(|_| Resolve)?.expose();
            if !http::valid_field_value(value.as_bytes())
                || !http::valid_field_value(prefix.as_bytes())
            {
                return Err(Resolve);
            }
            // Reserve first: a reallocation after the value is written would
            // leave an un-zeroized copy in the freed buffer.
            prelude.reserve(header.len() + prefix.len() + value.len() + 6);
            write!(&mut *prelude, "{header}: {prefix}{value}\r\n\r\n").map_err(|_| Resolve)?;
            values.push(Zeroizing::new(value.as_bytes().to_vec()));
        }
        Injection::Substitute(present) => {
            let mut resolver = state.resolver.lock().map_err(|_| Resolve)?;
            if !state.active(channel) {
                return Ok(());
            }
            let mut resolved = Vec::with_capacity(present.len());
            for (secret_name, _) in present {
                let value = resolver.resolve(secret_name).map_err(|_| Resolve)?.expose();
                if !http::valid_field_value(value.as_bytes()) {
                    return Err(Resolve);
                }
                resolved.push(Zeroizing::new(value.to_owned()));
            }
            drop(resolver);
            let pairs: Vec<(&str, &str)> = present
                .iter()
                .zip(&resolved)
                .map(|((_, placeholder), value)| (placeholder.as_str(), value.as_str()))
                .collect();
            prelude.reserve(request.substituted_capacity(&forward.target, &forward.host, &pairs));
            request
                .write_head_substituted(
                    &mut prelude,
                    method,
                    &forward.target,
                    &forward.host,
                    &pairs,
                )
                .map_err(|_| Resolve)?;
            values.extend(
                resolved
                    .iter()
                    .map(|value| Zeroizing::new(value.as_bytes().to_vec())),
            );
        }
        Injection::None => {
            request
                .write_head(&mut *prelude, method, &forward.target, &forward.host, "")
                .map_err(|_| Upstream)?;
            prelude.extend_from_slice(b"\r\n");
        }
    }
    // Mask longer values first: when one value is a prefix of another, masking
    // the shorter one first would destroy the longer match and leak its tail.
    values.sort_by(|a, b| b.len().cmp(&a.len()));
    if !state.active(channel) {
        return Ok(());
    }
    let mut tls = StreamOwned::new(connection, socket);
    tls.write_all(&prelude).map_err(|_| Upstream)?;
    drop(prelude);
    tls.write_all(&request.body).map_err(|_| Upstream)?;
    tls.flush().map_err(|_| Upstream)?;

    let mut source = SyncReader::new(tls);
    let mut response = http::Response::read(&mut source, method, stripped).map_err(|_| Upstream)?;
    for value in &values {
        if let Ok(value) = std::str::from_utf8(value)
            && !value.is_empty()
            && response.head.contains(value)
        {
            response.head = response.head.replace(value, &"*".repeat(value.len()));
        }
    }
    let framing = response.framing;
    let chunked = response.chunked;
    if channel.blocking_send(Message::Head(response)).is_err() {
        return Ok(());
    }
    let mut redactor = Redactor::new(&values);
    let send = |bytes: Vec<u8>| -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let bytes = if chunked {
            let mut chunk = format!("{:x}\r\n", bytes.len()).into_bytes();
            chunk.extend_from_slice(&bytes);
            chunk.extend_from_slice(b"\r\n");
            chunk
        } else {
            bytes
        };
        channel
            .blocking_send(Message::Body(bytes))
            .map_err(|_| anyhow!("guest disconnected"))
    };
    let result = http::stream_body(&mut source, framing, |bytes| send(redactor.push(bytes)));
    result.map_err(|_| Upstream)?;
    send(redactor.finish()).map_err(|_| Upstream)?;
    let _ = channel.blocking_send(Message::End);
    Ok(())
}

/// Overwrite occurrences of `value` that START before `limit` with `*` (same
/// length, so framing is unchanged). Occurrences at or after `limit` are left
/// for a later read: a shorter value that is a prefix of a longer one must not
/// be masked while the longer value could still arrive and complete over it.
fn mask(bytes: &mut [u8], value: &[u8], limit: usize) {
    if value.is_empty() || bytes.len() < value.len() {
        return;
    }
    let mut at = 0;
    while at + value.len() <= bytes.len() {
        if at >= limit {
            break;
        }
        if &bytes[at..at + value.len()] == value {
            bytes[at..at + value.len()].fill(b'*');
            at += value.len();
        } else {
            at += 1;
        }
    }
}

/// Masks the injected values in a streamed response body. Holds back the last
/// `longest - 1` bytes so a value split across reads is still caught. Values are
/// masked longest first, and only occurrences that start before the held-back
/// tail: an occurrence starting there is fully present (any longer value over it
/// has arrived too), so a shorter value that is a prefix of a longer one cannot
/// be masked prematurely and destroy the longer match.
struct Redactor<'a> {
    values: &'a [Zeroizing<Vec<u8>>],
    /// Indices into `values`, longest first.
    order: Vec<usize>,
    pending: Zeroizing<Vec<u8>>,
    keep: usize,
}

impl<'a> Redactor<'a> {
    fn new(values: &'a [Zeroizing<Vec<u8>>]) -> Self {
        let keep = values
            .iter()
            .map(|value| value.len())
            .max()
            .unwrap_or(0)
            .saturating_sub(1);
        let mut order: Vec<usize> = (0..values.len()).collect();
        order.sort_by(|&i, &j| values[j].len().cmp(&values[i].len()));
        Self {
            values,
            order,
            pending: Zeroizing::new(Vec::new()),
            keep,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        if self.values.is_empty() {
            return bytes.to_vec();
        }
        self.pending.extend_from_slice(bytes);
        let ready = self.pending.len().saturating_sub(self.keep);
        for &i in &self.order {
            mask(&mut self.pending, &self.values[i], ready);
        }
        let out = self.pending[..ready].to_vec();
        self.pending.drain(..ready);
        out
    }

    fn finish(&mut self) -> Vec<u8> {
        let len = self.pending.len();
        for &i in &self.order {
            mask(&mut self.pending, &self.values[i], len);
        }
        std::mem::take(&mut *self.pending)
    }
}

#[cfg(test)]
mod tests;
