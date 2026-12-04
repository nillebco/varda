//! Best-effort secret redaction for text the broker hands back to a sandboxed
//! agent: recaps (`subtask_result`), session logs (`subtask_log`) and host
//! verification output (`verify_subtask`). One function, so every read-back
//! path redacts the same way (task #1581).
//!
//! It is pattern-based: the host does not hold the values of the secrets a run
//! used (they are resolved lazily and never stored), so it removes what LOOKS
//! like a credential — well-known token prefixes, URL userinfo, bearer tokens,
//! PEM private keys, and the value of any `KEY=value` / `key: value` pair whose
//! key names a secret. It reduces accidental leaks; it is not a guarantee.

/// Replacement for a redacted value.
pub const REDACTED: &str = "<redacted>";

/// Token prefixes of well-known credential formats, with the minimum number of
/// token characters that must follow for a match (keeps prose like "sk-learn"
/// intact).
const TOKEN_PREFIXES: &[(&str, usize)] = &[
    ("github_pat_", 20),
    ("ghp_", 20),
    ("gho_", 20),
    ("ghu_", 20),
    ("ghs_", 20),
    ("ghr_", 20),
    ("glpat-", 20),
    ("sk-ant-", 20),
    ("sk-proj-", 20),
    ("sk-", 32),
    ("xoxb-", 10),
    ("xoxp-", 10),
    ("xoxa-", 10),
    ("xapp-", 10),
    ("AKIA", 16),
    ("ASIA", 16),
    ("AIza", 30),
    ("ya29.", 20),
    ("npm_", 30),
    ("pypi-", 30),
];

/// Key fragments (matched case-insensitively) whose value is a secret.
const SECRET_KEY_WORDS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "APIKEY",
    "API_KEY",
    "API-KEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTHORIZATION",
    "COOKIE",
];

/// Redact everything in `text` that looks like a credential. Line structure is
/// preserved, so a redacted log tail keeps its line count.
pub fn redact_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_private_key = false;
    for line in text.split_inclusive('\n') {
        let (body, eol) = split_eol(line);
        if in_private_key {
            if is_pem_end(body) {
                in_private_key = false;
            }
            out.push_str(eol);
            continue;
        }
        if is_pem_begin(body) {
            in_private_key = !is_pem_end(body);
            out.push_str("<redacted: private key>");
            out.push_str(eol);
            continue;
        }
        // URL userinfo first: `https://x-access-token:T@host` would otherwise be
        // eaten as a `token: value` pair together with the host.
        let redacted = redact_url_userinfo(body);
        let redacted = redact_keyed_values(&redacted);
        let redacted = redact_bearer(&redacted);
        out.push_str(&redact_prefixed_tokens(&redacted));
        out.push_str(eol);
    }
    out
}

fn split_eol(line: &str) -> (&str, &str) {
    let body = line.trim_end_matches(['\r', '\n']);
    (body, &line[body.len()..])
}

fn is_pem_begin(line: &str) -> bool {
    line.contains("-----BEGIN") && line.contains("PRIVATE KEY")
}

fn is_pem_end(line: &str) -> bool {
    line.contains("-----END") && line.contains("PRIVATE KEY")
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

/// End (exclusive) of the run of token bytes starting at `start`.
fn token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && is_token_byte(bytes[end]) {
        end += 1;
    }
    end
}

/// `ghp_…`, `sk-ant-…`, `AKIA…` and friends, when they start a token.
fn redact_prefixed_tokens(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_key_byte(bytes[i - 1]);
        let matched = at_boundary
            .then(|| {
                TOKEN_PREFIXES.iter().find_map(|(prefix, min)| {
                    let rest = line[i..].strip_prefix(prefix)?;
                    let end = i + prefix.len() + token_end(rest.as_bytes(), 0);
                    (end - i - prefix.len() >= *min).then_some(end)
                })
            })
            .flatten();
        match matched {
            Some(end) => {
                out.push_str(REDACTED);
                i = end;
            }
            None => {
                let next = line[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&line[i..i + next]);
                i += next;
            }
        }
    }
    out
}

/// `scheme://user:pass@host` → `scheme://<redacted>@host`.
fn redact_url_userinfo(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find("://") {
        let after = pos + 3;
        out.push_str(&rest[..after]);
        let tail = &rest[after..];
        let authority_end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '`'))
            .unwrap_or(tail.len());
        match tail[..authority_end].rfind('@') {
            Some(at) if at > 0 => {
                out.push_str(REDACTED);
                rest = &tail[at..];
            }
            _ => rest = tail,
        }
    }
    out.push_str(rest);
    out
}

/// `Bearer <token>` / `Basic <token>` (case-insensitive) → the scheme kept, the
/// token redacted.
fn redact_bearer(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        let scheme = ["bearer ", "basic "]
            .into_iter()
            .find(|scheme| lower[i..].starts_with(scheme))
            .filter(|_| i == 0 || !line.as_bytes()[i - 1].is_ascii_alphanumeric());
        if let Some(scheme) = scheme {
            let value_start = i + scheme.len();
            let value_end = token_end(line.as_bytes(), value_start);
            if value_end > value_start {
                out.push_str(&line[i..value_start]);
                out.push_str(REDACTED);
                i = value_end;
                continue;
            }
        }
        let next = line[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&line[i..i + next]);
        i += next;
    }
    out
}

/// The value of `KEY=value`, `key: value`, `"key": "value"`, `--key value`-free
/// pairs whose key names a secret. `Authorization`-style keys lose the rest of
/// the line (the value often has a scheme and a token).
fn redact_keyed_values(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if !is_key_byte(bytes[i]) || (i > 0 && is_key_byte(bytes[i - 1])) {
            let next = line[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&line[i..i + next]);
            i += next;
            continue;
        }
        let mut key_end = i;
        while key_end < bytes.len() && is_key_byte(bytes[key_end]) {
            key_end += 1;
        }
        let key = line[i..key_end].to_ascii_uppercase();
        out.push_str(&line[i..key_end]);
        i = key_end;
        if !SECRET_KEY_WORDS.iter().any(|word| key.contains(word)) {
            continue;
        }
        // Optional closing quote of a quoted key, spaces, then `=` or `:`.
        let mut j = i;
        if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
            j += 1;
        }
        while j < bytes.len() && bytes[j] == b' ' {
            j += 1;
        }
        if j >= bytes.len() || !matches!(bytes[j], b'=' | b':') {
            continue;
        }
        j += 1;
        while j < bytes.len() && bytes[j] == b' ' {
            j += 1;
        }
        if key.contains("AUTHORIZATION") || key.contains("COOKIE") {
            if j < bytes.len() {
                out.push_str(&line[i..j]);
                out.push_str(REDACTED);
                i = bytes.len();
            }
            continue;
        }
        let quote = (j < bytes.len() && matches!(bytes[j], b'"' | b'\'')).then(|| bytes[j]);
        let value_start = j + usize::from(quote.is_some());
        let mut value_end = value_start;
        while value_end < bytes.len()
            && match quote {
                Some(q) => bytes[value_end] != q,
                None => !bytes[value_end].is_ascii_whitespace() && !matches!(bytes[value_end], b',' | b';'),
            }
        {
            value_end += 1;
        }
        if value_end == value_start {
            continue;
        }
        out.push_str(&line[i..value_start]);
        out.push_str(REDACTED);
        i = value_end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_well_known_token_prefixes_but_not_prose() {
        let text = "pushed with ghp_0123456789abcdefghijABCDEFGHIJ and sk-ant-api03-abcdefghijklmnopqrstuvwxyz\n\
                    aws AKIAABCDEFGHIJKLMNOP done; uses sk-learn and ghp_short\n";
        let out = redact_secrets(text);
        assert!(!out.contains("ghp_0123"), "{out}");
        assert!(!out.contains("sk-ant-api03"), "{out}");
        assert!(!out.contains("AKIAABCD"), "{out}");
        assert!(out.contains("sk-learn"), "{out}");
        assert!(out.contains("ghp_short"), "{out}");
        assert_eq!(out.lines().count(), 2);
    }

    #[test]
    fn redacts_keyed_values_in_env_yaml_and_json_shapes() {
        let text = "GITHUB_TOKEN=abc123 other=keep\n\
                    api_key: s3cr3t\n\
                    {\"client_secret\": \"hunter2\", \"user\": \"ivo\"}\n\
                    export DB_PASSWORD='pa ss'\n\
                    max_tool_calls: 300\n";
        let out = redact_secrets(text);
        for secret in ["abc123", "s3cr3t", "hunter2", "pa ss"] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        assert!(out.contains("other=keep"), "{out}");
        assert!(out.contains("\"user\": \"ivo\""), "{out}");
        assert!(out.contains("max_tool_calls: 300"), "{out}");
        assert!(out.contains("GITHUB_TOKEN=<redacted>"), "{out}");
    }

    #[test]
    fn redacts_url_userinfo_bearer_tokens_and_authorization_headers() {
        let text = "remote https://x-access-token:tok3n@github.com/o/r.git\n\
                    curl -H 'Authorization: Bearer abc.def.ghi' https://api.example.com/v1\n\
                    sent bearer xyz789 upstream\n\
                    see https://github.com/o/r and user@example.com\n";
        let out = redact_secrets(text);
        assert!(!out.contains("tok3n"), "{out}");
        assert!(!out.contains("abc.def.ghi"), "{out}");
        assert!(!out.contains("xyz789"), "{out}");
        assert!(out.contains("https://<redacted>@github.com/o/r.git"), "{out}");
        assert!(out.contains("https://github.com/o/r and user@example.com"), "{out}");
    }

    #[test]
    fn redacts_pem_private_key_blocks_and_keeps_line_endings() {
        let text = "before\r\n-----BEGIN OPENSSH PRIVATE KEY-----\r\nAAAAB3Nza\r\nmore\r\n-----END OPENSSH PRIVATE KEY-----\r\nafter\r\n";
        let out = redact_secrets(text);
        assert!(!out.contains("AAAAB3Nza"), "{out}");
        assert!(out.starts_with("before\r\n<redacted: private key>\r\n"), "{out:?}");
        assert!(out.ends_with("after\r\n"), "{out:?}");
        assert_eq!(out.matches("\r\n").count(), text.matches("\r\n").count());
    }

    #[test]
    fn leaves_ordinary_text_and_non_ascii_untouched() {
        let text = "test result: ok. 864 passed; 0 failed — café ✓\nToken budget reached\n";
        assert_eq!(redact_secrets(text), text);
    }
}
