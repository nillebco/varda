//! Credential-injecting egress proxy — step 1: the `secrets` config surface and
//! host-side fnox resolution (plan: `plans/credential-injector.md`).
//!
//! A `[secrets.NAME]` entry names a fnox manifest entry (NEVER a value), the
//! exact hosts it may be injected for, the header it lands in, and the injection
//! mode. Values are resolved on the HOST, lazily on first use, cached in memory
//! for the task, and zeroized when the cache is wiped or dropped. No value is
//! ever logged, serialized, or written to task/recap/run files; errors name the
//! secret and its fnox entry, never the value.
//!
//! No proxy lives here yet (step 2 wires the per-task injector); this module is
//! the config + resolution half it will consume.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Default header a secret is injected into when `header` is unset:
/// `Authorization: Bearer <value>`.
pub const DEFAULT_SECRET_HEADER: &str = "Authorization: Bearer";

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
    pub fnox: String,
    /// Exact hosts (optional `:port`) the secret may be injected for. No
    /// wildcards, schemes, or paths.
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
    pub fn validate(&self, name: &str) -> Result<()> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!("secret name '{name}' is invalid: use letters, digits, '-' or '_'");
        }
        if self.fnox.trim().is_empty() {
            bail!("secret '{name}' has an empty `fnox` (it must name a fnox manifest entry)");
        }
        if self.hosts.is_empty() {
            bail!("secret '{name}' declares no `hosts`; at least one exact host is required");
        }
        for host in &self.hosts {
            validate_secret_host(host).map_err(|e| {
                anyhow::anyhow!("secret '{name}' has an invalid host '{host}': {e}")
            })?;
        }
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
        Ok(())
    }
}

/// Exact host, optional `:port`. No wildcards, schemes, paths, or whitespace.
fn validate_secret_host(host: &str) -> Result<()> {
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
            (h, Some(port))
        }
        None => (host, None),
    };
    let _ = port;
    if host_part.is_empty()
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        bail!("host '{host_part}' is not a plain hostname or IPv4 address");
    }
    Ok(())
}

/// Validate a whole `[secrets.*]` table.
pub fn validate_secrets(secrets: &BTreeMap<String, SecretConfig>) -> Result<()> {
    for (name, secret) in secrets {
        secret.validate(name)?;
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
/// `hosts` to a subset. It may never add a secret, widen hosts, or change the
/// fnox entry, header, mode, or scope. An empty/absent `.varda` table inherits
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
        if entry.fnox != base.fnox {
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
        if let Some(mode) = entry.mode
            && mode != base.effective_mode()
        {
            bail!("{origin} changes the `mode` of secret '{name}'; only narrowing is allowed");
        }
        if !entry.scope.is_empty() && entry.scope != base.scope {
            bail!(
                "{origin} changes the fnox scope of secret '{name}'; \
                 only the trusted central config may scope a resolve"
            );
        }
        let hosts = if entry.hosts.is_empty() {
            base.hosts.clone()
        } else {
            for host in &entry.hosts {
                if !base
                    .hosts
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(host))
                {
                    bail!(
                        "{origin} widens secret '{name}' with host '{host}', which the \
                         trusted central config does not declare"
                    );
                }
            }
            entry.hosts.clone()
        };
        out.insert(
            name.clone(),
            SecretConfig {
                hosts,
                ..base.clone()
            },
        );
    }
    Ok(out)
}

/// A resolved secret value. Zeroized on drop; never `Clone`, never serialized,
/// and `Debug` prints a redacted placeholder so a stray `{:?}` cannot leak it.
pub struct SecretValue {
    bytes: Vec<u8>,
}

impl SecretValue {
    fn new(value: String) -> Self {
        Self {
            bytes: value.into_bytes(),
        }
    }

    /// The plaintext value, for the injector (step 2) to add to a request.
    pub fn expose(&self) -> &str {
        // Constructed from a String, so always valid UTF-8.
        std::str::from_utf8(&self.bytes).expect("secret value must be UTF-8")
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

impl SecretValue {
    /// Volatile wipe so the compiler cannot elide it. This is the exact routine
    /// [`Drop`] runs before the allocation is released.
    fn zeroize(bytes: &mut [u8]) {
        for byte in bytes {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        Self::zeroize(&mut self.bytes);
    }
}

/// Per-task lazy secret cache. Resolves a secret on FIRST use through the host
/// `fnox` (one run = one pass-cli account, scoped per resolve), caches it in
/// memory, and zeroizes everything on [`SecretResolver::wipe`] or drop (task
/// end). Nothing here is ever written to disk or logged.
pub struct SecretResolver {
    catalog: BTreeMap<String, SecretConfig>,
    /// Task selection (`secrets:` frontmatter / `--secret`). `None` ⇒ every
    /// configured secret is available; `Some` ⇒ only the listed names.
    selected: Option<Vec<String>>,
    /// Per-sandbox default scope; a secret's own scope wins field-by-field.
    scope: SecretScope,
    /// fnox program (PATH lookup in production; a fake in tests).
    program: String,
    cache: BTreeMap<String, SecretValue>,
}

impl SecretResolver {
    /// Build a resolver over an effective (already merged/narrowed) catalog.
    /// Validates the catalog and that every selected name is configured.
    pub fn new(
        catalog: BTreeMap<String, SecretConfig>,
        selected: Option<Vec<String>>,
        scope: SecretScope,
    ) -> Result<Self> {
        validate_secrets(&catalog)?;
        if let Some(names) = &selected {
            for name in names {
                if !catalog.contains_key(name) {
                    bail!(
                        "task selects secret '{name}', which is not configured; \
                         add a `[secrets.{name}]` entry to the central config"
                    );
                }
            }
        }
        Ok(Self {
            catalog,
            selected,
            scope,
            program: "fnox".to_owned(),
            cache: BTreeMap::new(),
        })
    }

    /// Override the fnox program (tests point this at a fake `fnox` script).
    pub fn with_program(mut self, program: impl Into<String>) -> Self {
        self.program = program.into();
        self
    }

    pub fn is_cached(&self, name: &str) -> bool {
        self.cache.contains_key(name)
    }

    /// Resolve `name` lazily: the first call runs fnox and caches the value;
    /// later calls return the cache. Errors name the secret, never the value.
    pub fn resolve(&mut self, name: &str) -> Result<&SecretValue> {
        if !self.catalog.contains_key(name) {
            bail!("secret '{name}' is not configured");
        }
        if let Some(selected) = &self.selected
            && !selected.iter().any(|s| s == name)
        {
            bail!("secret '{name}' is not selected for this task");
        }
        if !self.cache.contains_key(name) {
            let secret = self.catalog.get(name).expect("checked above").clone();
            let scope = self.scope.merged_with(&secret.scope);
            let value = self.run_fnox(name, &secret.fnox, &scope)?;
            if value.is_empty() {
                bail!(
                    "secret '{name}' (fnox entry '{}') resolved to an empty value on the host",
                    secret.fnox
                );
            }
            self.cache.insert(name.to_owned(), SecretValue::new(value));
        }
        Ok(self.cache.get(name).expect("just inserted"))
    }

    /// Zeroize and drop every cached value (task end). Also runs on `Drop`.
    pub fn wipe(&mut self) {
        self.cache.clear();
    }

    /// One scoped fnox run. `entry` is the manifest name; the scope's env
    /// bindings are resolved on the host first (`${env:VAR}` / `${fnox:NAME}`).
    fn run_fnox(&self, name: &str, entry: &str, scope: &SecretScope) -> Result<String> {
        let mut args: Vec<String> = Vec::new();
        if let Some(manifest) = &scope.fnox_config {
            args.push("-c".to_owned());
            args.push(manifest.clone());
        }
        args.push("get".to_owned());
        args.push(entry.to_owned());

        let mut env: BTreeMap<String, String> = BTreeMap::new();
        for (key, value) in &scope.env {
            let resolved = if let Some(var) = value
                .strip_prefix("${env:")
                .and_then(|v| v.strip_suffix('}'))
            {
                std::env::var(var).map_err(|_| {
                    anyhow::anyhow!(
                        "secret '{name}' scope env '{key}' binds host env '{var}', which is unset"
                    )
                })?
            } else if let Some(reference) = crate::config::fnox_env_ref(value) {
                // A PAT stored in fnox itself: resolve with the same manifest
                // but WITHOUT the custom env (no recursive scoping).
                let mut sub_args: Vec<String> = Vec::new();
                if let Some(manifest) = &scope.fnox_config {
                    sub_args.push("-c".to_owned());
                    sub_args.push(manifest.clone());
                }
                sub_args.push("get".to_owned());
                sub_args.push(reference.to_owned());
                self.exec_fnox(name, &sub_args, &BTreeMap::new())?
            } else {
                value.clone()
            };
            env.insert(key.clone(), resolved);
        }
        self.exec_fnox(name, &args, &env)
    }

    /// Spawn fnox and return its stdout (trailing newline trimmed). NEVER
    /// surfaces stdout or stderr in errors — either could carry the value;
    /// only the secret name, the fnox entry, and the exit status are reported.
    fn exec_fnox(
        &self,
        name: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<String> {
        let output = std::process::Command::new(&self.program)
            .args(args)
            .envs(env)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| anyhow::anyhow!("failed to spawn fnox for secret '{name}': {e}"))?;
        if !output.status.success() {
            bail!(
                "fnox get failed for secret '{name}' (exit {}); \
                 check the fnox entry and its scope",
                output.status
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .trim_end_matches(['\n', '\r'])
            .to_owned())
    }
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
                fnox: "EXAMPLE_API_KEY".to_owned(),
                hosts: vec![
                    "api.example.com".to_owned(),
                    "api2.example.com:8443".to_owned(),
                ],
                header: None,
                mode: None,
                scope: SecretScope::default(),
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
        s.fnox = "  ".to_owned();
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
                fnox: "EXAMPLE_API_KEY".to_owned(),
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
                fnox: "OTHER".to_owned(),
                hosts: vec!["api.example.com".to_owned()],
                header: None,
                mode: None,
                scope: SecretScope::default(),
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
                fnox: "OTHER_KEY".to_owned(),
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
        unsafe { std::env::set_var("FAKE_FNOX_LOG", &log) };
        let mut resolver = SecretResolver::new(catalog(), None, SecretScope::default())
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
        let mut resolver =
            SecretResolver::new(catalog(), Some(vec![]), SecretScope::default()).unwrap();
        let err = resolver
            .resolve("EXAMPLE")
            .expect_err("unselected must fail");
        assert!(err.to_string().contains("EXAMPLE"));
        let err = resolver.resolve("NOPE").expect_err("unknown must fail");
        assert!(err.to_string().contains("NOPE"));
        let err = SecretResolver::new(
            catalog(),
            Some(vec!["NOPE".to_owned()]),
            SecretScope::default(),
        )
        .err()
        .expect("unknown selection must fail at construction");
        assert!(err.to_string().contains("NOPE"));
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
        let mut resolver = SecretResolver::new(cat, None, SecretScope::default())
            .unwrap()
            .with_program(script.display().to_string());
        assert_eq!(
            resolver.resolve("EXAMPLE").unwrap().expose(),
            "/m/work.toml|/sessions/work"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolver_scope_env_binds_host_env() {
        let dir = temp_dir("envbind");
        let script = dir.join("fnox");
        std::fs::write(&script, "#!/bin/sh\nprintf '%s\\n' \"$PROTON_PASS_PAT\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        unsafe { std::env::set_var("VARDA_TEST_PAT_1569", "pat-from-host-env") };
        let mut cat = catalog();
        cat.get_mut("EXAMPLE").unwrap().scope.env = BTreeMap::from([(
            "PROTON_PASS_PAT".to_owned(),
            "${env:VARDA_TEST_PAT_1569}".to_owned(),
        )]);
        let mut resolver = SecretResolver::new(cat, None, SecretScope::default())
            .unwrap()
            .with_program(script.display().to_string());
        assert_eq!(
            resolver.resolve("EXAMPLE").unwrap().expose(),
            "pat-from-host-env"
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
        let mut resolver = SecretResolver::new(catalog(), None, SecretScope::default())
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
        let mut resolver = SecretResolver::new(catalog(), None, SecretScope::default())
            .unwrap()
            .with_program(script.display().to_string());
        let err = resolver
            .resolve("EXAMPLE")
            .expect_err("empty value must fail");
        assert!(err.to_string().contains("EXAMPLE"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn secret_value_zeroize_wipes_and_debug_redacts() {
        let value = SecretValue::new("hunter2-plaintext".to_owned());
        assert_eq!(format!("{value:?}"), "SecretValue(<redacted>)");
        // Exercise the exact wipe routine Drop runs, on LIVE memory: reading a
        // freed allocation would observe allocator freelist metadata, not the
        // wipe, and is unsound.
        let mut bytes = value.bytes.clone();
        SecretValue::zeroize(&mut bytes);
        assert!(bytes.iter().all(|&b| b == 0), "wipe must zero every byte");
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
