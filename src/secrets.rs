//! Credential-injecting egress proxy — step 1: the `secrets` config surface and
//! host-side secret resolution (plan: `plans/credential-injector.md`).
//!
//! A `[secrets.NAME]` entry names a fnox manifest entry or host command, the
//! exact hosts it may be injected for, the header it lands in, and the injection
//! mode. Values are resolved on the HOST, lazily on first use, cached in memory
//! for the task, and zeroized when the cache is wiped or dropped. No value is
//! logged, serialized, or written to task/recap/run files; errors name the
//! secret and resolver kind, never the value.
//!
//! The per-task injector in `sandbox::credential_proxy` uses this catalog and
//! resolver to authorize and fill upstream request headers.

use std::collections::BTreeMap;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Default header a secret is injected into when `header` is unset:
/// `Authorization: Bearer <value>`.
pub const DEFAULT_SECRET_HEADER: &str = "Authorization: Bearer";

/// Default start of a MITM placeholder (`<NAME>=vplaceholder_<random>`). Any
/// header carrying this marker that is not one of the task's own placeholders
/// is refused (an unknown or expired placeholder fails closed).
pub const DEFAULT_PLACEHOLDER_PREFIX: &str = "vplaceholder_";

const SECRET_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// How the injector delivers a secret to the sandbox (plan §Decisions).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SecretMode {
    /// The box gets `NAME_BASE_URL` pointing at the host injector, which adds
    /// the secret and opens TLS upstream. No placeholder ever enters the box.
    #[default]
    Reverse,
    /// The box gets a placeholder + `HTTPS_PROXY` + a per-task CA; the injector
    /// terminates TLS only for the secret's declared hosts.
    Mitm,
}

/// Per-secret / per-sandbox fnox scope: ONE fnox run talks to ONE pass-cli
/// account, so the manifest (`-c`) and the session/PAT env are set per resolve,
/// like `pass-cli-pat-run`. Env values may be literals (e.g. a session dir) or
/// whole-value `${env:VAR}` / `${fnox:NAME}` bindings resolved on the host at
/// resolve time — a raw secret value never belongs in config.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretScope {
    /// fnox manifest path, passed as `fnox -c <path> get NAME`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fnox_config: Option<String>,
    /// Extra env for the fnox child (e.g. `PROTON_PASS_SESSION_DIR`,
    /// `PROTON_PASS_PAT = "${env:WORK_PASS_PAT}"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl SecretScope {
    pub fn is_empty(&self) -> bool {
        self.fnox_config.is_none() && self.env.is_empty()
    }

    /// `over` (the per-secret scope) wins field-by-field over `self` (the
    /// per-sandbox default); env maps merge with `over` winning per key.
    pub fn merged_with(&self, over: &SecretScope) -> SecretScope {
        let mut env = self.env.clone();
        env.extend(over.env.clone());
        SecretScope {
            fnox_config: over
                .fnox_config
                .clone()
                .or_else(|| self.fnox_config.clone()),
            env,
        }
    }
}

/// One `[secrets.NAME]` entry. `fnox` is a manifest entry NAME, never a value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretConfig {
    /// Name in the fnox manifest (`fnox get <fnox>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fnox: Option<String>,
    /// Trusted host shell command whose stdout supplies a minted value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Maximum age of a cached command result. Unset means the task lifetime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    /// Optional canonical URL path prefixes. Unset allows every path and an
    /// empty list allows none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    /// Exact hosts (optional `:port`) the secret may be injected for. No
    /// wildcards, schemes, or paths.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// `Header-Name` (→ `Header-Name: <value>`) or `Header-Name: prefix`
    /// (→ `Header-Name: prefix <value>`). Unset ⇒ [`DEFAULT_SECRET_HEADER`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// `Option` so narrowing can tell "unset" (inherit) from an explicit value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SecretMode>,
    /// Per-secret fnox scope; overrides the sandbox default field-by-field.
    #[serde(default, skip_serializing_if = "SecretScope::is_empty")]
    pub scope: SecretScope,
    /// MITM mode only: start of the placeholder the box gets, for clients that
    /// validate a token's format (e.g. `github_pat_`). Unset ⇒
    /// [`DEFAULT_PLACEHOLDER_PREFIX`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder_prefix: Option<String>,
    /// Agent-level only: selected on every sandboxed run of the agent, without
    /// `--secret`. For the agent's own LLM login, which every run needs and an
    /// orchestrated worker cannot select.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always: bool,
}

impl SecretConfig {
    pub fn effective_header(&self) -> &str {
        self.header.as_deref().unwrap_or(DEFAULT_SECRET_HEADER)
    }

    pub fn effective_mode(&self) -> SecretMode {
        self.mode.unwrap_or_default()
    }

    /// Split the header spec into (name, prefix). `Authorization: Bearer` →
    /// (`Authorization`, `Bearer `); `x-api-key` → (`x-api-key`, ``).
    pub fn header_parts(&self) -> (&str, String) {
        let spec = self.effective_header();
        match spec.split_once(':') {
            Some((name, prefix)) => {
                let prefix = prefix.trim();
                if prefix.is_empty() {
                    (name.trim(), String::new())
                } else {
                    (name.trim(), format!("{prefix} "))
                }
            }
            None => (spec.trim(), String::new()),
        }
    }

    /// The full header line for a resolved value. Pure; the injector (step 2)
    /// calls this with the value it just resolved.
    pub fn header_line(&self, value: &str) -> String {
        let (name, prefix) = self.header_parts();
        format!("{name}: {prefix}{value}")
    }

    /// Validate one entry. Errors name the secret (and the offending field),
    /// never a value — config carries only names, and resolution errors follow
    /// the same rule.
    fn validate(&self, name: &str) -> Result<Vec<String>> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!("secret name '{name}' is invalid: use letters, digits, '-' or '_'");
        }
        match (&self.fnox, &self.command) {
            (Some(entry), None)
                if !entry.trim().is_empty() && !entry.starts_with('-') && !entry.contains('\0') => {
            }
            (None, Some(command)) if !command.trim().is_empty() && !command.contains('\0') => {}
            _ => bail!("secret '{name}' must set exactly one valid, non-empty `fnox` or `command`"),
        }
        if self
            .ttl_seconds
            .is_some_and(|ttl| ttl == 0 || self.command.is_none())
        {
            bail!("secret '{name}' requires a positive `ttl_seconds` on a command resolver");
        }
        if self.command.is_some() && !self.scope.is_empty() {
            bail!("secret '{name}' may only set `scope` on a fnox resolver");
        }
        validate_paths(name, self.paths.as_deref())?;
        if self.hosts.is_empty() {
            bail!("secret '{name}' declares no `hosts`; at least one exact host is required");
        }
        let hosts = canonical_hosts(name, &self.hosts)?;
        let (header_name, _) = self.header_parts();
        if header_name.is_empty()
            || !header_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            bail!(
                "secret '{name}' has an invalid `header` (expected `Header-Name` or \
                 `Header-Name: prefix`)"
            );
        }
        if self
            .effective_header()
            .bytes()
            .any(|b| b == b'\r' || b == b'\n')
        {
            bail!("secret '{name}' has a `header` containing CR/LF");
        }
        if let Some(prefix) = &self.placeholder_prefix {
            if self.effective_mode() != SecretMode::Mitm {
                bail!("secret '{name}' sets `placeholder_prefix`, which only applies to `mode = \"mitm\"`");
            }
            if prefix.is_empty()
                || prefix.len() > 64
                || !prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                bail!("secret '{name}' has an invalid `placeholder_prefix` (1-64 of A-Z a-z 0-9 _ -)");
            }
        }
        if let Some(manifest) = &self.scope.fnox_config
            && manifest.trim().is_empty()
        {
            bail!("secret '{name}' has an empty `scope.fnox_config`");
        }
        for (key, value) in &self.scope.env {
            if key.is_empty()
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || key.as_bytes()[0].is_ascii_digit()
            {
                bail!("secret '{name}' has an invalid scope env key '{key}'");
            }
            if value.bytes().any(|b| b == b'\0') {
                bail!("secret '{name}' scope env '{key}' contains a NUL byte");
            }
        }
        Ok(hosts)
    }
}

/// Whether the canonical `path` lies inside the `paths` entry `prefix`, by
/// whole SEGMENTS: `/api` admits `/api` and `/api/x` but not `/api-evil`; `/api/`
/// admits `/api/x` but not `/api`. Both sides must already be canonical (no
/// `.`/`..`, no empty segments, decoded) — the injector canonicalises first.
pub fn path_within(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| prefix.ends_with('/') || rest.starts_with('/'))
}

/// Accept canonical literal prefixes. Enforcement must compare canonical
/// request paths against these prefixes before forwarding.
fn validate_paths(name: &str, paths: Option<&[String]>) -> Result<()> {
    for path in paths.into_iter().flatten() {
        if !path.starts_with('/')
            || path.contains("//")
            || path.split('/').any(|part| matches!(part, "." | ".."))
            || !path
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&byte))
        {
            bail!("secret '{name}' has an invalid `paths` prefix");
        }
    }
    Ok(())
}

/// Exact host, optional `:port`. No wildcards, schemes, paths, or whitespace.
fn canonical_secret_host(host: &str) -> Result<String> {
    if host.is_empty() {
        bail!("empty host");
    }
    if host.contains("://") || host.contains('/') || host.contains('*') || host.contains('?') {
        bail!("expected an exact host (no scheme, path, or wildcard)");
    }
    if host.bytes().any(|b| b.is_ascii_whitespace() || b == b'@') {
        bail!("expected an exact host (no whitespace or userinfo)");
    }
    let (host_part, port) = match host.rsplit_once(':') {
        Some((h, p)) => {
            let port: u32 = p
                .parse()
                .map_err(|_| anyhow::anyhow!("port '{p}' is not a number"))?;
            if port == 0 || port > 65535 {
                bail!("port '{p}' out of range 1-65535");
            }
            (h, Some(p))
        }
        None => (host, None),
    };
    let host_part = host_part.strip_suffix('.').unwrap_or(host_part);
    if host_part.is_empty()
        || host_part.ends_with('.')
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        bail!("host '{host_part}' is not a plain hostname or IPv4 address");
    }
    let host = host_part.to_ascii_lowercase();
    Ok(match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

fn canonical_hosts(name: &str, hosts: &[String]) -> Result<Vec<String>> {
    hosts
        .iter()
        .map(|host| {
            canonical_secret_host(host).map_err(|error| {
                anyhow::anyhow!("secret '{name}' has an invalid host '{host}': {error}")
            })
        })
        .collect()
}

/// Validate a whole `[secrets.*]` table and store canonical host names.
pub fn validate_secrets(secrets: &mut BTreeMap<String, SecretConfig>) -> Result<()> {
    for (name, secret) in secrets {
        secret.hosts = secret.validate(name)?;
    }
    Ok(())
}

/// Merge `more` (a sandbox's or agent's own `[secrets.*]`) over `base`, refusing
/// an UNTRUSTED origin (included fragment) that declares any secret: a fragment
/// must not be able to name an arbitrary host fnox entry, mirroring the
/// `resolve_agent_credentials` refusal for fragment-sourced credentials.
pub fn merge_trusted_secrets(
    base: &mut BTreeMap<String, SecretConfig>,
    more: &BTreeMap<String, SecretConfig>,
    untrusted: bool,
    origin: &str,
) -> Result<()> {
    if untrusted && !more.is_empty() {
        bail!(
            "{origin} declares {} secret(s); fragment-sourced config may not declare \
             secrets — move them into the trusted central config",
            more.len()
        );
    }
    base.extend(more.clone());
    Ok(())
}

/// Hardening floor (#417): a repo-committed `.varda` may only NARROW the trusted
/// secret catalog — select a subset of the configured names and restrict their
/// `hosts` and `paths` to subsets. It may never add a secret, widen hosts or
/// paths, or change the resolver, header, mode, or scope. An empty/absent `.varda` table inherits
/// the trusted catalog unchanged; a non-empty one selects exactly its entries.
/// Returns the effective (narrowed) catalog.
pub fn narrow_secrets(
    trusted: &BTreeMap<String, SecretConfig>,
    untrusted: &BTreeMap<String, SecretConfig>,
    origin: &str,
) -> Result<BTreeMap<String, SecretConfig>> {
    let mut out = BTreeMap::new();
    for (name, entry) in untrusted {
        let Some(base) = trusted.get(name) else {
            bail!(
                "{origin} declares secret '{name}', which is not configured centrally; \
                 `.varda` may only narrow configured secrets, never add one"
            );
        };
        if entry.command.is_some() || entry.ttl_seconds.is_some() || !entry.scope.is_empty() {
            bail!(
                "{origin} declares host resolver settings for secret '{name}'; set them in the trusted central config"
            );
        }
        if entry.fnox.is_some() && entry.fnox != base.fnox {
            bail!(
                "{origin} changes the `fnox` entry of secret '{name}'; \
                 only the trusted central config may name a fnox entry"
            );
        }
        if let Some(header) = &entry.header
            && header != base.effective_header()
        {
            bail!("{origin} changes the `header` of secret '{name}'; only narrowing is allowed");
        }
        if entry.placeholder_prefix.is_some() && entry.placeholder_prefix != base.placeholder_prefix {
            bail!(
                "{origin} changes the `placeholder_prefix` of secret '{name}'; only narrowing is allowed"
            );
        }
        if let Some(mode) = entry.mode
            && mode != base.effective_mode()
        {
            bail!("{origin} changes the `mode` of secret '{name}'; only narrowing is allowed");
        }
        if entry.always && !base.always {
            bail!("{origin} sets `always` on secret '{name}'; only the trusted central config may");
        }
        let paths = match &entry.paths {
            None => base.paths.clone(),
            Some(paths) => {
                validate_paths(name, Some(paths))?;
                if let Some(allowed) = &base.paths
                    && paths
                        .iter()
                        .any(|path| !allowed.iter().any(|prefix| path_within(path, prefix)))
                {
                    bail!("{origin} widens the `paths` of secret '{name}'");
                }
                Some(paths.clone())
            }
        };
        let allowed = canonical_hosts(name, &base.hosts)?;
        let hosts = if entry.hosts.is_empty() {
            allowed
        } else {
            let narrowed = canonical_hosts(name, &entry.hosts)?;
            for host in &narrowed {
                if !allowed.contains(host) {
                    bail!(
                        "{origin} widens secret '{name}' with host '{host}', which the \
                         trusted central config does not declare"
                    );
                }
            }
            narrowed
        };
        out.insert(
            name.clone(),
            SecretConfig {
                hosts,
                paths,
                ..base.clone()
            },
        );
    }
    Ok(out)
}

pub fn validate_selection(
    catalog: &BTreeMap<String, SecretConfig>,
    names: &[String],
) -> Result<()> {
    for name in names {
        if !catalog.contains_key(name) {
            bail!("task selects secret '{name}', which is not configured in its effective catalog");
        }
    }
    Ok(())
}

/// A resolved UTF-8 value whose allocation is wiped on drop.
pub struct SecretValue {
    bytes: Zeroizing<Vec<u8>>,
    len: usize,
}

impl SecretValue {
    fn from_bytes(bytes: Vec<u8>, name: &str, trim: bool) -> Result<Self> {
        let bytes = Zeroizing::new(bytes);
        let value = std::str::from_utf8(&bytes)
            .map_err(|_| anyhow::anyhow!("secret '{name}' resolved to invalid UTF-8"))?;
        let len = if trim {
            value
                .strip_suffix("\r\n")
                .or_else(|| value.strip_suffix('\n'))
                .unwrap_or(value)
                .len()
        } else {
            value.len()
        };
        Ok(Self { bytes, len })
    }

    /// The plaintext value, for the injector (step 2) to add to a request.
    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).expect("secret value must be UTF-8")
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

struct CachedSecret {
    value: SecretValue,
    resolved_at: Instant,
}

/// Per-task lazy secret cache. Runs the host resolver on first use
/// (one pass-cli account per scoped fnox invocation), caches the value in
/// memory, and zeroizes everything on [`SecretResolver::wipe`] or drop (task
/// end). Nothing here is ever written to disk or logged.
pub struct SecretResolver {
    catalog: BTreeMap<String, SecretConfig>,
    /// Per-sandbox default scope; a secret's own scope wins field-by-field.
    scope: SecretScope,
    /// fnox program (PATH lookup in production; a fake in tests).
    program: String,
    cache: BTreeMap<String, CachedSecret>,
}

impl SecretResolver {
    /// Build a resolver over an effective (already merged/narrowed) catalog.
    /// Validates the catalog and that every selected name is configured.
    pub fn new(
        catalog: BTreeMap<String, SecretConfig>,
        selected: Option<Vec<String>>,
        scope: SecretScope,
    ) -> Result<Self> {
        let mut catalog = catalog;
        validate_secrets(&mut catalog)?;
        let selected = selected.unwrap_or_default();
        validate_selection(&catalog, &selected)?;
        catalog.retain(|name, _| selected.contains(name));
        Ok(Self {
            catalog,
            scope,
            program: "fnox".to_owned(),
            cache: BTreeMap::new(),
        })
    }

    /// Override the fnox program (tests point this at a fake `fnox` script).
    #[cfg(test)]
    pub fn with_program(mut self, program: impl Into<String>) -> Self {
        self.program = program.into();
        self
    }

    pub fn is_cached(&self, name: &str) -> bool {
        self.cache.get(name).is_some_and(|cached| {
            self.catalog[name]
                .ttl_seconds
                .is_none_or(|ttl| cached.resolved_at.elapsed() < Duration::from_secs(ttl))
        })
    }

    /// Resolve on first use and after the cache expires. Errors name the secret.
    pub fn resolve(&mut self, name: &str) -> Result<&SecretValue> {
        let secret = self
            .catalog
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("secret '{name}' is not selected for this task"))?;
        if !self.is_cached(name) {
            self.cache.remove(name);
            let value = if let Some(command) = &secret.command {
                run_secret_command(
                    name,
                    "credential command",
                    Command::new("sh").args(["-c", command]),
                    SECRET_COMMAND_TIMEOUT,
                )?
            } else {
                let entry = secret.fnox.as_deref().expect("validated fnox resolver");
                self.run_fnox(name, entry, &self.scope.merged_with(&secret.scope))?
            };
            if value.expose().is_empty() {
                bail!("secret '{name}' resolved to an empty value on the host");
            }
            if value.expose().contains(['\r', '\n', '\0']) {
                bail!("secret '{name}' resolved to a value containing CR, LF or NUL");
            }
            self.cache.insert(
                name.to_owned(),
                CachedSecret {
                    value,
                    resolved_at: Instant::now(),
                },
            );
        }
        Ok(&self.cache.get(name).expect("just inserted").value)
    }

    /// Zeroize and drop every cached value (task end). Also runs on `Drop`.
    pub fn wipe(&mut self) {
        self.cache.clear();
    }

    fn fnox_command(&self, entry: &str, scope: &SecretScope) -> Command {
        let mut command = Command::new(&self.program);
        if let Some(manifest) = &scope.fnox_config {
            command.args(["-c", manifest]);
        }
        command.args(["get", entry]);
        command
    }

    /// Resolve scope bindings before starting the scoped fnox child.
    fn run_fnox(&self, name: &str, entry: &str, scope: &SecretScope) -> Result<SecretValue> {
        let mut command = self.fnox_command(entry, scope);
        let mut env = BTreeMap::new();
        for (key, value) in &scope.env {
            let resolved = if let Some(var) = value
                .strip_prefix("${env:")
                .and_then(|v| v.strip_suffix('}'))
            {
                let raw = std::env::var_os(var).ok_or_else(|| {
                    anyhow::anyhow!(
                        "secret '{name}' scope env '{key}' binds an unset host variable"
                    )
                })?;
                SecretValue::from_bytes(raw.into_encoded_bytes(), name, false)?
            } else if let Some(reference) = crate::config::fnox_env_ref(value) {
                if reference.starts_with('-') || reference.contains('\0') {
                    bail!("secret '{name}' scope env '{key}' has an invalid fnox binding");
                }
                // Resolve the binding with the manifest and inherited env only.
                run_secret_command(
                    name,
                    "fnox",
                    &mut self.fnox_command(reference, scope),
                    SECRET_COMMAND_TIMEOUT,
                )?
            } else {
                SecretValue::from_bytes(value.as_bytes().to_vec(), name, false)?
            };
            if resolved.expose().contains('\0') {
                bail!("secret '{name}' scope env '{key}' resolved to a value containing NUL");
            }
            env.insert(key, resolved);
        }
        command.envs(env.iter().map(|(key, value)| (*key, value.expose())));
        run_secret_command(name, "fnox", &mut command, SECRET_COMMAND_TIMEOUT)
    }
}

/// Keep process diagnostics out of errors, including output from failed commands.
fn run_secret_command(
    name: &str,
    source: &str,
    command: &mut Command,
    timeout: Duration,
) -> Result<SecretValue> {
    // Give the noninteractive resolver a group so its descendants can be killed on timeout.
    let output =
        crate::capture_bounded_host_credential_command(command, timeout, true).map_err(|error| {
            if error.kind() == std::io::ErrorKind::TimedOut {
                anyhow::anyhow!("{source} timed out for secret '{name}'")
            } else {
                anyhow::anyhow!("failed to capture {source} for secret '{name}'")
            }
        })?;
    if !output.status.success() {
        bail!(
            "{source} failed for secret '{name}' (exit {})",
            output.status
        );
    }
    let mut stdout = output.stdout;
    SecretValue::from_bytes(std::mem::take(&mut *stdout), name, true)
}

impl Drop for SecretResolver {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_toml(extra: &str) -> String {
        format!("fnox = \"EXAMPLE_API_KEY\"\nhosts = [\"api.example.com\"]\n{extra}")
    }

    fn parse(extra: &str) -> SecretConfig {
        toml::from_str(&secret_toml(extra)).expect("secret config should parse")
    }

    fn catalog() -> BTreeMap<String, SecretConfig> {
        BTreeMap::from([(
            "EXAMPLE".to_owned(),
            SecretConfig {
                fnox: Some("EXAMPLE_API_KEY".to_owned()),
                hosts: vec![
                    "api.example.com".to_owned(),
                    "api2.example.com:8443".to_owned(),
                ],
                command: None,
                ttl_seconds: None,
                paths: None,
                header: None,
                mode: None,
                scope: SecretScope::default(),
                placeholder_prefix: None,
                always: false,
            },
        )])
    }

    #[test]
    fn parses_with_defaults() {
        let s = parse("");
        assert_eq!(s.effective_header(), "Authorization: Bearer");
        assert_eq!(s.effective_mode(), SecretMode::Reverse);
        assert!(s.scope.is_empty());
        s.validate("EXAMPLE").expect("minimal entry must validate");
    }

    #[test]
    fn parses_full_surface() {
        let s = parse(
            "header = \"x-api-key\"\nmode = \"mitm\"\n\
             [scope]\nfnox_config = \"/home/u/.config/fnox/work.toml\"\n\
             [scope.env]\nPROTON_PASS_SESSION_DIR = \"/home/u/.pass/work\"\n",
        );
        assert_eq!(s.effective_header(), "x-api-key");
        assert_eq!(s.effective_mode(), SecretMode::Mitm);
        assert_eq!(
            s.scope.fnox_config.as_deref(),
            Some("/home/u/.config/fnox/work.toml")
        );
        s.validate("EXAMPLE").expect("full entry must validate");
    }

    #[test]
    fn header_parts_and_line() {
        let s = parse("");
        assert_eq!(s.header_parts(), ("Authorization", "Bearer ".to_owned()));
        assert_eq!(s.header_line("v"), "Authorization: Bearer v");
        let s = parse("header = \"x-api-key\"\n");
        assert_eq!(s.header_parts(), ("x-api-key", String::new()));
        assert_eq!(s.header_line("v"), "x-api-key: v");
    }

    #[test]
    fn validation_errors_name_the_secret_never_a_value() {
        for (extra, name) in [
            ("hosts = []\n", "EXAMPLE"),
            ("hosts = [\"*.example.com\"]\n", "EXAMPLE"),
            ("hosts = [\"https://api.example.com\"]\n", "EXAMPLE"),
            ("hosts = [\"api.example.com/path\"]\n", "EXAMPLE"),
            ("hosts = [\"api.example.com:0\"]\n", "EXAMPLE"),
            ("hosts = [\"api.example.com:99999\"]\n", "EXAMPLE"),
            ("hosts = [\"api.example.com:abc\"]\n", "EXAMPLE"),
            ("header = \"Bad Header\"\n", "EXAMPLE"),
            ("header = \"X: a\\rb\"\n", "EXAMPLE"),
        ] {
            let s: SecretConfig = if extra.starts_with("hosts") {
                // bad hosts REPLACE the good ones (a duplicate key would not parse)
                toml::from_str(&format!("fnox = \"K\"\n{extra}")).unwrap()
            } else {
                parse(extra)
            };
            let err = s.validate(name).expect_err("must fail");
            assert!(err.to_string().contains("EXAMPLE"), "{err}");
        }
        let mut s = parse("");
        s.fnox = Some("  ".to_owned());
        let err = s.validate("EXAMPLE").expect_err("empty fnox must fail");
        assert!(err.to_string().contains("EXAMPLE"));
        let s = parse("");
        assert!(s.validate("bad name!").is_err());
    }

    #[test]
    fn narrowing_selects_and_restricts_hosts() {
        let trusted = catalog();
        let untrusted = BTreeMap::from([(
            "EXAMPLE".to_owned(),
            SecretConfig {
                fnox: Some("EXAMPLE_API_KEY".to_owned()),
                hosts: vec!["api.example.com".to_owned()],
                ..trusted["EXAMPLE"].clone()
            },
        )]);
        let out = narrow_secrets(&trusted, &untrusted, "`.varda` at /r/.varda").unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out["EXAMPLE"].hosts, vec!["api.example.com".to_owned()]);
    }

    #[test]
    fn narrowing_with_empty_hosts_inherits() {
        let trusted = catalog();
        let untrusted = BTreeMap::from([(
            "EXAMPLE".to_owned(),
            SecretConfig {
                hosts: vec![],
                ..trusted["EXAMPLE"].clone()
            },
        )]);
        let out = narrow_secrets(&trusted, &untrusted, "origin").unwrap();
        assert_eq!(out["EXAMPLE"].hosts, trusted["EXAMPLE"].hosts);
    }

    #[test]
    fn narrowing_refuses_additions_and_widening() {
        let trusted = catalog();
        // Unknown name: never add.
        let unknown = BTreeMap::from([(
            "NEW".to_owned(),
            SecretConfig {
                fnox: Some("OTHER".to_owned()),
                hosts: vec!["api.example.com".to_owned()],
                command: None,
                ttl_seconds: None,
                paths: None,
                header: None,
                mode: None,
                scope: SecretScope::default(),
                placeholder_prefix: None,
                always: false,
            },
        )]);
        let err = narrow_secrets(&trusted, &unknown, "origin").expect_err("must refuse add");
        assert!(err.to_string().contains("NEW"));
        // New host: never widen.
        let wider = BTreeMap::from([(
            "EXAMPLE".to_owned(),
            SecretConfig {
                hosts: vec!["evil.example.com".to_owned()],
                ..trusted["EXAMPLE"].clone()
            },
        )]);
        let err = narrow_secrets(&trusted, &wider, "origin").expect_err("must refuse widening");
        assert!(err.to_string().contains("evil.example.com"));
        // Changed fnox entry.
        let changed = BTreeMap::from([(
            "EXAMPLE".to_owned(),
            SecretConfig {
                fnox: Some("OTHER_KEY".to_owned()),
                ..trusted["EXAMPLE"].clone()
            },
        )]);
        assert!(narrow_secrets(&trusted, &changed, "origin").is_err());
        // Changed header / mode / scope.
        let changed = BTreeMap::from([(
            "EXAMPLE".to_owned(),
            SecretConfig {
                header: Some("x-other".to_owned()),
                ..trusted["EXAMPLE"].clone()
            },
        )]);
        assert!(narrow_secrets(&trusted, &changed, "origin").is_err());
        let changed = BTreeMap::from([(
            "EXAMPLE".to_owned(),
            SecretConfig {
                mode: Some(SecretMode::Mitm),
                ..trusted["EXAMPLE"].clone()
            },
        )]);
        assert!(narrow_secrets(&trusted, &changed, "origin").is_err());
        let changed = BTreeMap::from([(
            "EXAMPLE".to_owned(),
            SecretConfig {
                scope: SecretScope {
                    fnox_config: Some("/other.toml".to_owned()),
                    env: BTreeMap::new(),
                },
                ..trusted["EXAMPLE"].clone()
            },
        )]);
        assert!(narrow_secrets(&trusted, &changed, "origin").is_err());
    }

    #[test]
    fn untrusted_fragment_secrets_are_refused() {
        let mut base = catalog();
        let more = catalog();
        let err = merge_trusted_secrets(&mut base, &more, true, "fragment f.toml")
            .expect_err("fragment secrets must be refused");
        assert!(err.to_string().contains("f.toml"));
        merge_trusted_secrets(&mut base, &more, false, "central").unwrap();
    }

    /// Write an executable fake `fnox` that prints `value-<last arg>` and
    /// appends one line per invocation to `<dir>/calls.log`.
    fn fake_fnox(dir: &std::path::Path) -> String {
        let script = dir.join("fnox");
        std::fs::write(
            &script,
            "#!/bin/sh\nfor last; do :; done\n\
             printf 'value-%s\\n' \"$last\" >> /dev/null\n\
             echo run >> \"$FAKE_FNOX_LOG\"\n\
             printf 'value-%s\\n' \"$last\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        script.display().to_string()
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "varda-secrets-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolver_resolves_lazily_and_caches() {
        let dir = temp_dir("lazy");
        let log = dir.join("calls.log");
        let program = fake_fnox(&dir);
        let scope = SecretScope {
            env: BTreeMap::from([("FAKE_FNOX_LOG".to_owned(), log.display().to_string())]),
            ..Default::default()
        };
        let mut resolver = SecretResolver::new(catalog(), Some(vec!["EXAMPLE".to_owned()]), scope)
            .unwrap()
            .with_program(program);
        assert!(!resolver.is_cached("EXAMPLE"));
        assert_eq!(
            resolver.resolve("EXAMPLE").unwrap().expose(),
            "value-EXAMPLE_API_KEY"
        );
        assert!(resolver.is_cached("EXAMPLE"));
        assert_eq!(
            resolver.resolve("EXAMPLE").unwrap().expose(),
            "value-EXAMPLE_API_KEY"
        );
        let calls = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            calls.lines().count(),
            1,
            "second resolve must hit the cache"
        );
        resolver.wipe();
        assert!(!resolver.is_cached("EXAMPLE"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolver_refuses_unknown_and_unselected_names() {
        for selection in [None, Some(vec![])] {
            let mut resolver =
                SecretResolver::new(catalog(), selection, SecretScope::default()).unwrap();
            assert!(resolver.catalog.is_empty());
            let err = resolver
                .resolve("EXAMPLE")
                .expect_err("unselected must fail");
            assert!(err.to_string().contains("EXAMPLE"));
            let err = resolver.resolve("NOPE").expect_err("unknown must fail");
            assert!(err.to_string().contains("NOPE"));
        }
        let err = SecretResolver::new(
            catalog(),
            Some(vec!["NOPE".to_owned()]),
            SecretScope::default(),
        )
        .err()
        .expect("unknown selection must fail at construction");
        assert!(err.to_string().contains("NOPE"));
    }

    #[cfg(unix)]
    #[test]
    fn secrets_command_timeout_hides_partial_output() {
        for command in [
            "printf private-text; sleep 5; exit 0",
            "printf private-text; sleep 5 & exit 0",
            "exec 1>&- 2>&-; sleep 5",
        ] {
            let started = Instant::now();
            let error = run_secret_command(
                "FEED",
                "credential command",
                Command::new("sh").args(["-c", command]),
                Duration::from_millis(100),
            )
            .unwrap_err()
            .to_string();
            assert!(started.elapsed() < Duration::from_secs(3));
            assert_eq!(error, "credential command timed out for secret 'FEED'");
        }
    }

    #[cfg(unix)]
    #[test]
    fn secrets_resolver_rejects_header_control_characters() {
        for value in [
            r"private\rtext",
            r"private\ntext",
            r"private\000text",
            r"private\r",
        ] {
            let mut secret = catalog().remove("EXAMPLE").unwrap();
            secret.fnox = None;
            secret.command = Some(format!("printf '{value}'"));
            let mut resolver = SecretResolver::new(
                BTreeMap::from([("FEED".to_owned(), secret)]),
                Some(vec!["FEED".to_owned()]),
                SecretScope::default(),
            )
            .unwrap();
            let error = resolver.resolve("FEED").unwrap_err().to_string();
            assert!(error.contains("FEED"));
            assert!(!error.contains("private"));
            assert!(!resolver.is_cached("FEED"));
        }
    }

    #[test]
    fn secrets_validation_and_narrowing_canonicalize_hosts() {
        let mut trusted = catalog();
        trusted.get_mut("EXAMPLE").unwrap().hosts = vec!["API.Example.COM.:8443".into()];
        validate_secrets(&mut trusted).unwrap();
        assert_eq!(trusted["EXAMPLE"].hosts, ["api.example.com:8443"]);
        let narrowing = toml::from_str("[EXAMPLE]\nhosts = ['Api.Example.com.:8443']").unwrap();
        let effective = narrow_secrets(&trusted, &narrowing, ".varda").unwrap();
        assert_eq!(effective["EXAMPLE"].hosts, ["api.example.com:8443"]);
    }

    #[test]
    fn resolver_passes_scope_manifest_and_env() {
        let dir = temp_dir("scope");
        // Fake fnox that reports the manifest arg and the session dir instead
        // of a value, so the test asserts the scope reached the child.
        let script = dir.join("fnox");
        std::fs::write(
            &script,
            "#!/bin/sh\n\
             if [ \"$1\" = \"-c\" ]; then printf '%s|%s\\n' \"$2\" \"$PROTON_PASS_SESSION_DIR\";\n\
             else printf 'no-manifest|%s\\n' \"$PROTON_PASS_SESSION_DIR\"; fi\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut cat = catalog();
        cat.get_mut("EXAMPLE").unwrap().scope = SecretScope {
            fnox_config: Some("/m/work.toml".to_owned()),
            env: BTreeMap::from([(
                "PROTON_PASS_SESSION_DIR".to_owned(),
                "/sessions/work".to_owned(),
            )]),
        };
        let mut resolver = SecretResolver::new(
            cat,
            Some(vec!["EXAMPLE".to_owned()]),
            SecretScope::default(),
        )
        .unwrap()
        .with_program(script.display().to_string());
        assert_eq!(
            resolver.resolve("EXAMPLE").unwrap().expose(),
            "/m/work.toml|/sessions/work"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolver_scope_env_binds_fnox_output() {
        let dir = temp_dir("envbind");
        let script = dir.join("fnox");
        std::fs::write(
            &script,
            "#!/bin/sh\nif [ \"$2\" = PAT ]; then printf 'pat-from-fnox\\n'; else printf '%s\\n' \"$PROTON_PASS_PAT\"; fi\n",
        ).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut cat = catalog();
        cat.get_mut("EXAMPLE").unwrap().scope.env =
            BTreeMap::from([("PROTON_PASS_PAT".to_owned(), "${fnox:PAT}".to_owned())]);
        let mut resolver = SecretResolver::new(
            cat,
            Some(vec!["EXAMPLE".to_owned()]),
            SecretScope::default(),
        )
        .unwrap()
        .with_program(script.display().to_string());
        assert_eq!(
            resolver.resolve("EXAMPLE").unwrap().expose(),
            "pat-from-fnox"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolver_failure_names_secret_and_never_the_value() {
        let dir = temp_dir("fail");
        let script = dir.join("fnox");
        // Fails AFTER printing a would-be value to stdout and stderr: neither
        // may reach the error message.
        std::fs::write(
            &script,
            "#!/bin/sh\necho super-secret-value\necho super-secret-value >&2\nexit 3\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut resolver = SecretResolver::new(
            catalog(),
            Some(vec!["EXAMPLE".to_owned()]),
            SecretScope::default(),
        )
        .unwrap()
        .with_program(script.display().to_string());
        let err = resolver
            .resolve("EXAMPLE")
            .expect_err("failing fnox must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("EXAMPLE"), "{msg}");
        assert!(!msg.contains("super-secret-value"), "value leaked: {msg}");
        assert!(!resolver.is_cached("EXAMPLE"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolver_empty_value_fails() {
        let dir = temp_dir("empty");
        let script = dir.join("fnox");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut resolver = SecretResolver::new(
            catalog(),
            Some(vec!["EXAMPLE".to_owned()]),
            SecretScope::default(),
        )
        .unwrap()
        .with_program(script.display().to_string());
        let err = resolver
            .resolve("EXAMPLE")
            .expect_err("empty value must fail");
        assert!(err.to_string().contains("EXAMPLE"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn child_stdout_is_owned_by_the_zeroizing_cache() {
        use zeroize::Zeroize;

        let dir = temp_dir("zeroize");
        let path = dir.join("calls.log");
        let scope = SecretScope {
            env: BTreeMap::from([("FAKE_FNOX_LOG".to_owned(), path.display().to_string())]),
            ..Default::default()
        };
        let mut resolver = SecretResolver::new(catalog(), Some(vec!["EXAMPLE".to_owned()]), scope)
            .unwrap()
            .with_program(fake_fnox(&dir));
        let value = resolver.resolve("EXAMPLE").unwrap();
        assert_eq!(format!("{value:?}"), "SecretValue(<redacted>)");
        assert_eq!(value.expose(), "value-EXAMPLE_API_KEY");
        let buffer = &mut resolver.cache.get_mut("EXAMPLE").unwrap().value.bytes;
        assert_eq!(buffer.as_slice(), b"value-EXAMPLE_API_KEY\n");
        // Exercise zeroize on the actual child output allocation, including
        // the newline omitted from the exposed value, while it is still live.
        buffer.as_mut_slice().zeroize();
        assert!(buffer.iter().all(|&byte| byte == 0));
        resolver.wipe();
        assert!(!resolver.is_cached("EXAMPLE"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validates_resolver_and_paths() {
        let config: SecretConfig = toml::from_str(
            "command = \"mint\"\nhosts = [\"api.example.com\"]\nttl_seconds = 42\npaths = [\"/feeds/private/\"]",
        ).unwrap();
        config.validate("EXAMPLE").unwrap();

        for extra in [
            "",
            "command = ' '",
            "fnox = 'F'\ncommand = 'C'",
            "fnox = 'F'\nttl_seconds = 1",
            "command = 'C'\nttl_seconds = 0",
        ] {
            let config: SecretConfig =
                toml::from_str(&format!("hosts = ['api.example.com']\n{extra}")).unwrap();
            assert!(
                config
                    .validate("EXAMPLE")
                    .unwrap_err()
                    .to_string()
                    .contains("EXAMPLE")
            );
        }
        for path in [
            "relative",
            "//host/",
            "/feed/../",
            "/feed/%2e/",
            "/feed?query",
            "/feed#fragment",
            "/feed\\other",
            "/feed/./",
        ] {
            let mut config = config.clone();
            config.paths = Some(vec![path.to_owned()]);
            assert!(config.validate("EXAMPLE").is_err(), "{path}");
        }
    }

    #[test]
    fn repo_cannot_set_always() {
        let trusted = BTreeMap::from([(
            "GH".to_owned(),
            toml::from_str::<SecretConfig>("fnox = 'GH'\nhosts = ['api.github.com']").unwrap(),
        )]);
        let repo = BTreeMap::from([(
            "GH".to_owned(),
            toml::from_str::<SecretConfig>("always = true").unwrap(),
        )]);
        assert!(narrow_secrets(&trusted, &repo, "repo").is_err());
    }

    #[test]
    fn repo_cannot_change_the_placeholder_prefix() {
        let base: SecretConfig = toml::from_str(
            "fnox = 'GH'\nhosts = ['api.github.com']\nmode = 'mitm'\nplaceholder_prefix = 'github_pat_'",
        )
        .unwrap();
        let trusted = BTreeMap::from([("GH".to_owned(), base)]);
        let narrow = |extra: &str| {
            let repo = BTreeMap::from([(
                "GH".to_owned(),
                toml::from_str::<SecretConfig>(extra).unwrap(),
            )]);
            narrow_secrets(&trusted, &repo, "repo")
        };
        assert!(narrow("placeholder_prefix = 'ghp_'").is_err());
        let kept = narrow("placeholder_prefix = 'github_pat_'").unwrap();
        assert_eq!(kept["GH"].placeholder_prefix.as_deref(), Some("github_pat_"));
        assert_eq!(
            narrow("").unwrap()["GH"].placeholder_prefix.as_deref(),
            Some("github_pat_")
        );
    }

    #[test]
    fn paths_narrowing_is_segment_wise() {
        assert!(path_within("/api", "/api"));
        assert!(path_within("/api/x", "/api"));
        assert!(path_within("/api/x", "/api/"));
        assert!(!path_within("/api-evil", "/api"));
        assert!(!path_within("/api-evil/", "/api"));
        assert!(!path_within("/api", "/api/"));
        let base: SecretConfig =
            toml::from_str("command = 'mint'\nhosts = ['pkg.example.com']\npaths = ['/api']")
                .unwrap();
        let trusted = BTreeMap::from([("FEED".to_owned(), base)]);
        let narrow = |paths: &str| {
            let repo = BTreeMap::from([(
                "FEED".to_owned(),
                toml::from_str::<SecretConfig>(&format!("paths = [{paths}]")).unwrap(),
            )]);
            narrow_secrets(&trusted, &repo, "repo")
        };
        assert!(narrow("'/api-evil/'").is_err(), "a string prefix is not a narrowing");
        assert!(narrow("'/api/v1/'").is_ok());
    }

    #[test]
    fn repo_can_narrow_command_secret_paths_but_cannot_supply_a_command() {
        let base: SecretConfig = toml::from_str(
            "command = 'mint'\nhosts = ['pkg.example.com', 'other.example.com']\npaths = ['/feeds/']",
        ).unwrap();
        let trusted = BTreeMap::from([("FEED".to_owned(), base)]);
        let mut repo = BTreeMap::from([(
            "FEED".to_owned(),
            toml::from_str::<SecretConfig>(
                "paths = ['/feeds/private/']\nhosts = ['pkg.example.com']",
            )
            .unwrap(),
        )]);
        let effective = narrow_secrets(&trusted, &repo, "repo").unwrap();
        assert_eq!(effective["FEED"].command.as_deref(), Some("mint"));
        assert_eq!(effective["FEED"].hosts, ["pkg.example.com"]);
        assert_eq!(
            effective["FEED"].paths.as_deref(),
            Some(&["/feeds/private/".to_owned()][..])
        );

        repo.get_mut("FEED").unwrap().command = Some("mint".to_owned());
        assert!(narrow_secrets(&trusted, &repo, "repo").is_err());
        let entry = repo.get_mut("FEED").unwrap();
        entry.command = None;
        entry.paths = Some(vec!["/".to_owned()]);
        assert!(narrow_secrets(&trusted, &repo, "repo").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn command_resolves_lazily_and_refreshes_after_ttl() {
        let dir = temp_dir("command");
        let marker = dir.join("called");
        let mut config: SecretConfig =
            toml::from_str("command = 'placeholder'\nhosts = ['pkg.example.com']\nttl_seconds = 2")
                .unwrap();
        config.command = Some(format!(
            "if [ -e '{marker}' ]; then printf 'refreshed\\n'; else touch '{marker}'; printf 'initial\\n'; fi",
            marker = marker.display()
        ));
        let mut resolver = SecretResolver::new(
            BTreeMap::from([("FEED".to_owned(), config)]),
            Some(vec!["FEED".to_owned()]),
            SecretScope::default(),
        )
        .unwrap();
        assert!(!marker.exists());
        assert_eq!(resolver.resolve("FEED").unwrap().expose(), "initial");
        assert!(marker.exists());
        assert_eq!(resolver.resolve("FEED").unwrap().expose(), "initial");
        resolver.cache.get_mut("FEED").unwrap().resolved_at =
            Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        assert!(!resolver.is_cached("FEED"));
        assert_eq!(resolver.resolve("FEED").unwrap().expose(), "refreshed");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn command_error_omits_source_and_process_output() {
        let config = toml::from_str(
            "command = 'echo private-text; echo private-text >&2; exit 7'\nhosts = ['pkg.example.com']",
        ).unwrap();
        let mut resolver = SecretResolver::new(
            BTreeMap::from([("FEED".to_owned(), config)]),
            Some(vec!["FEED".to_owned()]),
            SecretScope::default(),
        )
        .unwrap();
        let error = resolver.resolve("FEED").unwrap_err().to_string();
        assert!(error.contains("FEED"));
        assert!(error.contains('7'));
        assert!(!error.contains("private-text"));
        assert!(!resolver.is_cached("FEED"));
    }

    #[test]
    fn scope_merge_secret_wins() {
        let base = SecretScope {
            fnox_config: Some("/base.toml".to_owned()),
            env: BTreeMap::from([
                ("A".to_owned(), "base-a".to_owned()),
                ("B".to_owned(), "base-b".to_owned()),
            ]),
        };
        let over = SecretScope {
            fnox_config: None,
            env: BTreeMap::from([("B".to_owned(), "over-b".to_owned())]),
        };
        let merged = base.merged_with(&over);
        assert_eq!(merged.fnox_config.as_deref(), Some("/base.toml"));
        assert_eq!(merged.env["A"], "base-a");
        assert_eq!(merged.env["B"], "over-b");
    }
}
