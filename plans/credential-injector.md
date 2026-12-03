---
created: 2026-12-03
updated: 2026-12-03
status: decided
customer: nillebco
_organized: true
---

# varda — credential-injecting egress proxy

Goal: a varda sandbox (vsh/vadc/vadb box) knows only the secrets its task needs, and only when it needs them. The agent holds **placeholders** or a **proxy base URL**; the real value is added by a host-side proxy at request time, so it never lands in the model context, `env` output or logs.

Parent: [[varda]] · builds on [[Vault-scoped Proton Pass tokens for sandboxes]] and the existing `egress_proxy.rs`

## Decisions

- **Build it in varda core** (Rust). Not OpenShell (it's a whole runtime: the proxy lives in its supervisor and needs its in-box component), not Infisical Agent Vault (needs an Infisical instance; the OSS binary is deprecated). OpenShell is the design reference: a placeholder resolves only for its declared host/port/path, everything else fails closed with 403.
- **One injector per task, on the host**, started by varda next to the sandbox, torn down with it. It's a new component: on macOS the msb boxes enforce egress in msb itself, `egress_proxy.rs` only fronts processcontainer. The box reaches the injector like the gcp-broker: `host.microsandbox.internal:<port>` through the `allow@host` rule (docker: the sidecar network; processcontainer: loopback).
- **Secrets come from fnox**, resolved on the host through the existing `${fnox:NAME}` path (#538), lazily on first matching request, cached for the task, wiped at the end. One fnox run = one pass-cli account (only `vault`/`agent_reason` are per provider), so the scope (PAT/session dir) is set per resolve, like `pass-cli-pat-run`.
- **Two modes, same config, same substitution code:**
  1. **Reverse-proxy mode (first).** The box gets `NAME_BASE_URL=http://<host-alias>:<port>/<name>`. It sends plain HTTP to the injector, which adds the secret and opens TLS to the upstream with rustls + system roots. No CA, no interception, the box never sees even a placeholder. Covers clients with a configurable base URL (SDKs, our scripts).
  2. **MITM mode (second).** For clients that can't change base URL (gh, git, random CLIs). The box gets `NAME=vplaceholder_<random>`, `HTTPS_PROXY` and the CA cert. The injector terminates TLS **only for hosts with a secret**; every other CONNECT stays a blind tunnel. CA is per task (rcgen), private key in memory only, leaf certs minted on demand. `hudsucker` is a candidate crate.
- The secret's hosts are **removed from the box's direct egress**, so a client that bypasses the injector fails instead of reaching the API.
- vsh/vadc only declare which fnox secrets a project gets; they stop resolving and shipping values (`[env]` with `pass://` becomes non-secret-only).
- LLM traffic stays separate (OAuth tokens / OpenCode Go keys, or Aperture later). Not covered here.

## Config surface

Per sandbox / task in varda, and per project in vsh (`projects/<repo>.toml`):

```toml
[secrets.EXAMPLE]
fnox = "EXAMPLE_API_KEY"     # name in the fnox manifest; never a value
hosts = ["api.example.com"]
header = "x-api-key"            # where to put it (default Authorization: Bearer)
mode = "reverse"                # reverse | mitm
```

Also: `command = "..."` instead of `fnox` for minted secrets (host-side, central config only, optional `ttl_seconds`); `paths = [...]` prefixes per secret; `placeholder_prefix` when a client validates the token format. Docker boxes under `egress_mode = "proxy"` reach the injector through the tinyproxy sidecar (upstream rule per secret host) or the injector replaces the sidecar. Feeds send Basic auth: decode, substitute, re-encode.

Repo-committed `.varda` may only narrow (hardening floor, #417), never add secrets.

## Steps (filed as varda tasks)

1. **Config + resolution.** `secrets` table on sandbox/task/agent config, validation, host-side fnox resolution with scope, lazy cache, wipe at task end. Unit tests.
2. **Injector, reverse-proxy mode.** Per-task host listener; route `/<name>/…` → `https://<host>/…` with the header added; refuse anything else; log name/host/task, never the value. Wire into msb, docker, processcontainer launches; export `NAME_BASE_URL`; drop the hosts from direct egress.
3. **MITM mode.** Per-task CA, leaf on demand, intercept only secret hosts, placeholder substitution in headers (Basic auth decode/re-encode), fail closed on placeholder → wrong host. CA cert into the box trust store + `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`.
4. **vsh/vadc.** `[secrets]` in `projects/*.toml` handed to varda; remove `pass://` resolution from `[env]` for secrets; `box/start.sh` + `start.ps1` install the CA when present. Pilot: one API key in one vsh-fork dev box.
5. **Probes + docs.** `docs/isolation.md` section marked tested/implied/unverified; `docs/sandboxing.md`; README.

## Probes

a. In the box: `env`, `/proc/self/environ`, transcript show no real value.
b. Placeholder (MITM) sent to a non-declared host → 403, not forwarded.
c. Request to the declared API succeeds; real value absent from varda logs, recaps, injector log.
d. Task end: injector gone, cache wiped, CA key gone.
e. Direct request to the secret host without the injector fails at the sandbox egress.

## Out of scope / later

- Non-HTTP secrets: SSH keys (`pass-cli ssh-agent` forwarded on demand), DB passwords, AWS SigV4 signing.
- Tools that pin certs or sign locally (gcloud, az): stay on the broker pattern.
- WebSocket / HTTP/2-only (gRPC) substitution.
