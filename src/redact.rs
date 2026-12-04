//! Best-effort secret redaction for text the broker hands back to a sandboxed
//! agent: recaps (`subtask_result`), session logs (`subtask_log`) and host
//! verification output (`verify_subtask`). One function, so every read-back
//! path redacts the same way (task #1581).
//!
//! It is pattern-based: the host does not hold the values of the secrets a run
//! used (they are resolved lazily and never stored), so it removes what LOOKS
//! like a credential — well-known token prefixes, bare JWTs, bare 40-character
//! AWS secret access keys, URL userinfo, bearer tokens, PEM private keys
//! (including a block whose BEGIN line was cut off by a tail), the value of any
//! `KEY=value` / `key: value` pair whose key names a secret, and the body of a
//! YAML block scalar (`password: |`) under such a key. It reduces accidental
//! leaks; it is not a guarantee.
//!
//! Every scanner is a hand-written single pass with no backtracking, so the
//! cost stays linear in the input (no regex engine, no catastrophic cases).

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
    let orphan_keys = orphan_pem_ranges(text);
    let mut orphan_idx = 0;
    let mut out = String::with_capacity(text.len());
    let mut in_private_key = false;
    // Indentation of a `secret_key: |` header whose block-scalar body is being
    // redacted: lines indented deeper (or blank) belong to the body.
    let mut yaml_secret_block: Option<usize> = None;
    let mut pos = 0;
    for line in text.split_inclusive('\n') {
        let line_start = pos;
        pos += line.len();
        let (body, eol) = split_eol(line);
        if let Some(indent) = yaml_secret_block {
            if body.trim().is_empty() {
                out.push_str(line);
                continue;
            }
            let line_indent = leading_indent(body);
            if line_indent > indent {
                out.push_str(&body[..line_indent]);
                out.push_str(REDACTED);
                out.push_str(eol);
                continue;
            }
            yaml_secret_block = None;
        }
        if let Some(indent) = yaml_secret_block_header(body) {
            yaml_secret_block = Some(indent);
        }
        // Ranges are sorted and disjoint and lines arrive in order, so a
        // cursor keeps this lookup amortized O(1) per line; scanning from the
        // first range for every line is quadratic on a tail that holds many
        // cut key blocks (#1622).
        while orphan_idx < orphan_keys.len() && orphan_keys[orphan_idx].1 <= line_start {
            orphan_idx += 1;
        }
        if let Some(&(start, end)) = orphan_keys
            .get(orphan_idx)
            .filter(|(s, e)| line_start >= *s && line_start < *e)
        {
            // A private key block whose BEGIN line is missing (a tail cut
            // inside the block): redact the body through the END marker,
            // keeping the line count like a normal PEM block.
            if line_start == start {
                out.push_str("<redacted: private key>");
            }
            if line_start + line.len() == end {
                // The range ends at an END marker; close any block the forward
                // scan opened (e.g. an encrypted PEM with header lines).
                in_private_key = false;
            }
            out.push_str(eol);
            continue;
        }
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
        let redacted = redact_jwts(&redacted);
        let redacted = redact_prefixed_tokens(&redacted);
        out.push_str(&redact_aws_secret_keys(&redacted));
        out.push_str(eol);
    }
    out
}

/// Byte ranges of private key bodies whose BEGIN line is missing: a tail cut
/// inside a PEM block leaves base64 body lines and the END marker, which would
/// otherwise pass as ordinary text. For each END marker, the run of pure
/// key-body base64 lines immediately before it is an orphan block unless a
/// BEGIN line precedes the run (a complete block, handled elsewhere). The
/// base64 guard keeps prose that merely quotes an END marker intact.
fn orphan_pem_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut lines: Vec<(usize, usize, &str)> = Vec::new();
    let mut pos = 0;
    for line in text.split_inclusive('\n') {
        let (body, _) = split_eol(line);
        lines.push((pos, pos + line.len(), body));
        pos += line.len();
    }
    let mut ranges = Vec::new();
    for (idx, &(_, end, body)) in lines.iter().enumerate() {
        if !is_pem_end(body) {
            continue;
        }
        let mut first = idx;
        while first > 0 && is_pem_body_line(lines[first - 1].2) {
            first -= 1;
        }
        let complete_block = first > 0 && is_pem_begin(lines[first - 1].2);
        if first < idx && !complete_block {
            ranges.push((lines[first].0, end));
        }
    }
    ranges
}

fn is_pem_body_line(body: &str) -> bool {
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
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

fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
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

/// `Bearer <token>` / `Basic <token>` (case-insensitive, any run of spaces or
/// tabs between scheme and token) → the scheme kept, the token redacted.
fn redact_bearer(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        let scheme = ["bearer", "basic"]
            .into_iter()
            .find(|scheme| lower[i..].starts_with(scheme))
            .filter(|_| i == 0 || !bytes[i - 1].is_ascii_alphanumeric());
        if let Some(scheme) = scheme {
            let mut value_start = i + scheme.len();
            while value_start < bytes.len() && matches!(bytes[value_start], b' ' | b'\t') {
                value_start += 1;
            }
            let value_end = token_end(bytes, value_start);
            if value_start > i + scheme.len() && value_end > value_start {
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

/// Length of an AWS secret access key: 40 base64 characters.
const AWS_SECRET_KEY_LEN: usize = 40;

/// A bare AWS secret access key (no `aws_secret_access_key=` in front, which
/// [`redact_keyed_values`] already covers): a standalone run of exactly 40
/// `[A-Za-z0-9+/]` characters mixing upper case, lower case and digits. The
/// mix keeps 40-hex git SHAs (no upper case) intact; the standalone rule
/// (no `[A-Za-z0-9+/=._-]` on either side) keeps longer blobs and file paths
/// with an extension intact. Single pass: each run is scanned once.
fn redact_aws_secret_keys(line: &str) -> String {
    let bytes = line.as_bytes();
    let in_key = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/');
    let adjacent = |b: u8| in_key(b) || matches!(b, b'=' | b'.' | b'_' | b'-');
    let mut out = String::with_capacity(line.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if !in_key(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && in_key(bytes[i]) {
            i += 1;
        }
        let run = &bytes[start..i];
        let standalone = (start == 0 || !adjacent(bytes[start - 1]))
            && (i == bytes.len() || !adjacent(bytes[i]));
        if standalone
            && run.len() == AWS_SECRET_KEY_LEN
            && run.iter().any(u8::is_ascii_uppercase)
            && run.iter().any(u8::is_ascii_lowercase)
            && run.iter().any(u8::is_ascii_digit)
        {
            out.push_str(&line[copied..start]);
            out.push_str(REDACTED);
            copied = i;
        }
    }
    out.push_str(&line[copied..]);
    out
}

/// Width of the leading space/tab run of `line`.
fn leading_indent(line: &str) -> usize {
    line.len() - line.trim_start_matches([' ', '\t']).len()
}

/// `<indent>[- ]key: |` (or `>`, with optional chomping/indentation indicators
/// and a trailing comment) where `key` names a secret: the start of a YAML
/// block scalar whose following, deeper-indented lines are the secret. Returns
/// the header's indentation. Spaces/tabs around the colon and after a `-` are
/// tolerated (`password : |` is valid YAML, and [`redact_keyed_values`] already
/// accepts the inline form).
fn yaml_secret_block_header(line: &str) -> Option<usize> {
    let indent = leading_indent(line);
    let rest = &line[indent..];
    let rest = match rest.strip_prefix('-') {
        Some(after_dash) => after_dash.trim_start_matches([' ', '\t']),
        None => rest,
    };
    let rest = rest.trim_start_matches(['"', '\'']);
    let key_len = rest.bytes().take_while(|b| is_key_byte(*b)).count();
    if key_len == 0 {
        return None;
    }
    let key = rest[..key_len].to_ascii_uppercase();
    if !SECRET_KEY_WORDS.iter().any(|word| key.contains(word)) {
        return None;
    }
    let rest = rest[key_len..]
        .trim_start_matches(['"', '\''])
        .trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix(':')?.trim_start_matches([' ', '\t']);
    let indicator = rest.strip_prefix(['|', '>'])?;
    let modifiers = indicator
        .bytes()
        .take_while(|b| matches!(b, b'+' | b'-') || b.is_ascii_digit())
        .count();
    let tail = indicator[modifiers..].trim_start_matches([' ', '\t']);
    (tail.is_empty() || tail.starts_with('#')).then_some(indent)
}

/// A bare JWT (`eyJ…`.`eyJ…`.`signature`) — e.g. an OIDC id_token echoed into
/// a log without a `Bearer` prefix or a secret-named key (`{"value": "eyJ…"}`).
/// Three base64url segments, the first starting `eyJ` (base64 of `{"`); the
/// segment minimums keep short base64 blobs that merely start with `eyJ` intact.
fn redact_jwts(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        let at_boundary = i == 0 || !is_key_byte(bytes[i - 1]);
        let matched = at_boundary.then(|| jwt_end(bytes, i)).flatten();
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

/// End (exclusive) of a JWT starting at `start`, or `None`. Header and payload
/// segments need >= 10 base64url bytes, the signature >= 1.
fn jwt_end(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes[start..].starts_with(b"eyJ") {
        return None;
    }
    let mut pos = start;
    for segment in 0..3 {
        let seg_start = pos;
        while pos < bytes.len() && is_base64url_byte(bytes[pos]) {
            pos += 1;
        }
        let min = if segment == 2 { 1 } else { 10 };
        if pos - seg_start < min {
            return None;
        }
        if segment < 2 {
            if bytes.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    Some(pos)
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

    #[test]
    fn redacts_a_pem_block_whose_begin_line_was_cut_off_by_a_tail() {
        // A 1 MiB log tail (or a verify output tail) can start INSIDE a private
        // key block: the BEGIN line is gone, the base64 body and END remain.
        let text = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDdGp0Kq7vN\n\
                    kJ8mR2xYzQwErT5uI0oP1aS3dF6gH9jK2lZ4xC7vB0nM5qW8eR1tY\n\
                    -----END RSA PRIVATE KEY-----\n\
                    after the key\n";
        let out = redact_secrets(text);
        assert!(!out.contains("MIIEvQIBADAN"), "key body leaked: {out}");
        assert!(!out.contains("kJ8mR2xYzQw"), "key body leaked: {out}");
        assert!(out.contains("after the key"), "{out}");
        assert_eq!(out.lines().count(), text.lines().count(), "{out}");
    }

    #[test]
    fn orphan_pem_guard_spares_prose_and_handles_a_second_cut_block() {
        // Prose quoting an END marker (no key body before it) is left intact.
        let prose = "the recap says -----END RSA PRIVATE KEY----- was handled\nkept\n";
        assert_eq!(redact_secrets(prose), prose);
        // A complete block followed by a second, cut block: both redacted.
        let text = "-----BEGIN RSA PRIVATE KEY-----\nAAAAB3Nza\n-----END RSA PRIVATE KEY-----\n\
                    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDdGp0\n\
                    -----END RSA PRIVATE KEY-----\nafter\n";
        let out = redact_secrets(text);
        assert!(!out.contains("AAAAB3Nza"), "{out}");
        assert!(!out.contains("MIIEvQIBADAN"), "{out}");
        assert!(out.contains("after"), "{out}");
        assert_eq!(out.lines().count(), text.lines().count(), "{out}");
    }

    #[test]
    fn encrypted_pem_headers_do_not_leave_the_block_open() {
        let text = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
                    DEK-Info: AES-128-CBC,0123456789ABCDEF\n\n\
                    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDdGp0\n\
                    -----END RSA PRIVATE KEY-----\nafter the block\n";
        let out = redact_secrets(text);
        assert!(!out.contains("MIIEvQIBADAN"), "{out}");
        assert!(out.contains("after the block"), "rest of text swallowed: {out}");
        assert_eq!(out.lines().count(), text.lines().count());
    }

    #[test]
    fn redacts_bare_aws_secret_keys_but_not_git_shas_or_paths() {
        let key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let text = format!(
            "secret {key}\n\"{key}\"\ncommit 3f2a9c1e5b7d4a6f8e0c2b4d6f8a0c2e4b6d8f0a\n\
             upper 3F2A9C1E5B7D4A6F8E0C2B4D6F8A0C2E4B6D8F0A\n\
             path Users/nilleb/dev/nillebco/varda/src/m1.rs\n\
             longer {key}AB and 39 {}\n",
            &key[..39]
        );
        let out = redact_secrets(&text);
        assert_eq!(out.matches(key).count(), 1, "only the 42-char run keeps it: {out}");
        assert!(out.starts_with("secret <redacted>\n\"<redacted>\"\n"), "{out}");
        assert!(out.contains("3f2a9c1e5b7d4a6f8e0c2b4d6f8a0c2e4b6d8f0a"), "git sha: {out}");
        assert!(out.contains("3F2A9C1E5B7D4A6F8E0C2B4D6F8A0C2E4B6D8F0A"), "{out}");
        assert!(out.contains("src/m1.rs"), "{out}");
        assert!(out.contains(&format!("{key}AB")), "41 chars is not a key: {out}");
        assert!(out.contains(&key[..39]), "39 chars is not a key: {out}");
    }

    #[test]
    fn redacts_yaml_block_scalar_secret_bodies() {
        let text = "db:\n  password: |\n    hunter2-line-one\n\n    hunter2-line-two\n  user: ivo\n\
                    private_key: >-  # folded\n  MIIEvQ-body\nnext: kept\n\
                    description: |\n  plain prose stays\n";
        let out = redact_secrets(text);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(!out.contains("MIIEvQ-body"), "{out}");
        assert!(out.contains("  user: ivo"), "block ends at a shallower line: {out}");
        assert!(out.contains("next: kept"), "{out}");
        assert!(out.contains("plain prose stays"), "non-secret block untouched: {out}");
        assert!(out.contains("    <redacted>\n"), "indentation kept: {out}");
        assert_eq!(out.lines().count(), text.lines().count(), "{out}");
    }

    #[test]
    fn redacts_yaml_block_scalar_headers_with_extra_whitespace() {
        // Valid YAML shapes whose inline form `redact_keyed_values` already
        // accepts: space/tab before the colon, several spaces after a list `-`.
        let text = "password : |\n  hunter2-one\nnext: kept\n\
                    api_key\t: >\n  hunter2-two\nnext: kept\n\
                    -  secret: |\n    hunter2-three\nnext: kept\n";
        let out = redact_secrets(text);
        for secret in ["hunter2-one", "hunter2-two", "hunter2-three"] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        assert_eq!(out.matches("next: kept").count(), 3, "{out}");
        assert_eq!(out.lines().count(), text.lines().count(), "{out}");
    }

    #[test]
    fn orphan_lookup_handles_ranges_separated_by_plain_lines() {
        let text = "AAAA\n-----END RSA PRIVATE KEY-----\nplain one\nplain two\n\
                    BBBB\n-----END RSA PRIVATE KEY-----\nplain three\n";
        let out = redact_secrets(text);
        assert!(!out.contains("AAAA"), "{out}");
        assert!(!out.contains("BBBB"), "{out}");
        for kept in ["plain one", "plain two", "plain three"] {
            assert!(out.contains(kept), "{kept} lost: {out}");
        }
        assert_eq!(out.lines().count(), text.lines().count(), "{out}");
    }

    #[test]
    fn redacts_bearer_and_basic_tokens_after_tabs() {
        let text = "Bearer\tabc123tok\nsent basic \t dXNlcjpwYXNz now\nbearers are fine\nbearer\n";
        let out = redact_secrets(text);
        assert!(!out.contains("abc123tok"), "{out}");
        assert!(!out.contains("dXNlcjpwYXNz"), "{out}");
        assert!(out.contains("Bearer\t<redacted>"), "{out}");
        assert!(out.contains("bearers are fine"), "{out}");
        assert!(out.ends_with("bearer\n"), "{out}");
    }

    #[test]
    fn scanners_stay_linear_on_adversarial_input() {
        // Long runs that each scanner would re-scan from every offset if it
        // backtracked. A quadratic pass over 1 MiB would take far longer.
        let big = 1 << 20;
        for text in [
            "A1b".repeat(big / 3),
            "bearer\t".repeat(big / 7),
            format!("password: |\n{}", "  x\n".repeat(big / 4)),
            "eyJ".repeat(big / 3),
            "a+".repeat(big / 2),
            // Many cut PEM blocks followed by plain lines: the orphan-range
            // lookup must not re-scan earlier ranges for every line (#1622).
            // Sized so a quadratic lookup blows the bound (~30 s) while a
            // linear one stays far below it.
            format!(
                "{}{}",
                "AAAA\n-----END RSA PRIVATE KEY-----\n".repeat(big / 16),
                "plain line\n".repeat(big / 16)
            ),
        ] {
            let started = std::time::Instant::now();
            let _ = redact_secrets(&text);
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "took {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn redacts_bare_jwts_but_not_prose_or_short_eyj_blobs() {
        let jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let text = format!("{{\"value\": \"{jwt}\"}}\nprinted {jwt} verbatim\n");
        let out = redact_secrets(&text);
        assert!(!out.contains("eyJhbGciOiJSUzI1"), "jwt leaked: {out}");
        assert!(!out.contains("dozjgNryP4J3"), "jwt signature leaked: {out}");
        assert_eq!(out.lines().count(), 2);
        // Not a JWT: no three-segment structure.
        let prose = "eyJuot a token\nbase64 eyJhbGciOiJIUzI1NiJ9 blob\n";
        assert_eq!(redact_secrets(prose), prose);
    }
}
