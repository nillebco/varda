//! HTTP/1.x framing for a single exchange per connection. Request bodies are
//! fully framed before any upstream bytes are sent. Responses are streamed.

use std::collections::BTreeSet;
use std::io::{BufRead, Read, Write};

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

/// A guest-facing byte stream: the plain TCP connection, or the TLS session a
/// MITM CONNECT terminates.
pub(super) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

const MAX_HEAD: usize = 32 * 1024;
const MAX_BODY: usize = 8 * 1024 * 1024;
type Headers = Vec<(String, String)>;

#[derive(Clone, Copy)]
pub(super) enum Failure {
    Mismatch,
    BadRequest,
    TooLarge,
    Timeout,
    Resolve,
    Upstream,
}

impl Failure {
    fn parts(self) -> (u16, &'static str, &'static str) {
        match self {
            Self::Mismatch => (403, "Forbidden", "credential_endpoint_mismatch"),
            Self::BadRequest => (400, "Bad Request", "credential_bad_request"),
            Self::TooLarge => (413, "Content Too Large", "credential_request_too_large"),
            Self::Timeout => (408, "Request Timeout", "credential_request_timeout"),
            Self::Resolve => (502, "Bad Gateway", "credential_resolution_failed"),
            Self::Upstream => (502, "Bad Gateway", "credential_upstream_failed"),
        }
    }

    pub(super) fn status(self) -> u16 {
        self.parts().0
    }

    pub(super) async fn send(self, stream: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
        let (status, reason, body) = self.parts();
        let reply = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}\n",
            body.len() + 1,
        );
        stream.write_all(reply.as_bytes()).await?;
        Ok(())
    }
}

pub(super) fn method(raw: &str) -> Option<&'static str> {
    // TRACE can reflect the injected header and CONNECT can start a tunnel.
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .into_iter()
        .find(|method| *method == raw)
}

#[derive(Debug)]
pub(super) struct RequestLine<'a> {
    pub(super) method: &'a str,
    target: &'a str,
}

impl<'a> RequestLine<'a> {
    pub(super) fn parse(line: &'a str) -> Option<Self> {
        let mut parts = line.split(' ');
        let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
        if !matches!(version, "HTTP/1.1" | "HTTP/1.0")
            || parts.next().is_some()
            || !valid_field_name(method)
            || target.is_empty()
            || !target
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'#' && b != b'\\')
        {
            return None;
        }
        Some(Self { method, target })
    }

    fn absolute_http(&self) -> Option<(&'a str, &'a str)> {
        let target = self.target.strip_prefix("http://")?;
        let end = target.find('/').unwrap_or(target.len());
        let (authority, path) = target.split_at(end);
        Some((authority, path))
    }

    /// A CONNECT's authority-form target as `(lowercase host, port)`.
    pub(super) fn connect_target(&self) -> Option<(String, u16)> {
        let (host, port) = self.target.rsplit_once(':')?;
        let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        (!host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        .then_some((host, port))
    }

    pub(super) fn origin_target(&self, authority: &str) -> Option<&'a str> {
        if self.target.starts_with('/') {
            return Some(self.target);
        }
        let (host, path) = self.absolute_http()?;
        authority_matches(host, authority, 80).then_some(path)
    }
}

/// `candidate` names `authority`. A port-less authority also matches its
/// explicit `default_port`: tinyproxy rewrites `http://alias/...` to
/// `http://alias:80/...` when it chains the request, and an HTTPS client may
/// send `Host: api.example.com:443`.
pub(super) fn authority_matches(candidate: &str, authority: &str, default_port: u16) -> bool {
    candidate.eq_ignore_ascii_case(authority)
        || (!authority.contains(':')
            && candidate
                .strip_suffix(&format!(":{default_port}"))
                .is_some_and(|host| host.eq_ignore_ascii_case(authority)))
}

/// Read and discard a request's header block (a CONNECT's), within the head
/// budget. Errors on EOF, an overlong head or a malformed line.
pub(super) async fn skip_head(reader: &mut BufReader<impl Stream>) -> Result<()> {
    let mut budget = MAX_HEAD;
    loop {
        let line = async_line(reader, budget)
            .await?
            .context("truncated head")?;
        if line.is_empty() {
            return Ok(());
        }
        budget -= line.len() + 2;
    }
}

async fn async_line(reader: &mut BufReader<impl Stream>, max: usize) -> Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let n = reader
        .take((max + 1) as u64)
        .read_until(b'\n', &mut line)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    ensure!(n <= max && line.ends_with(b"\r\n"), "invalid HTTP line");
    line.truncate(n - 2);
    Ok(Some(line))
}

pub(super) async fn request_line(reader: &mut BufReader<impl Stream>) -> Result<Option<String>> {
    async_line(reader, MAX_HEAD)
        .await?
        .map(|line| Ok(String::from_utf8(line)?))
        .transpose()
}

fn parse_field(line: &[u8]) -> Result<(String, String)> {
    let line = std::str::from_utf8(line)?;
    let (name, value) = line.split_once(':').context("missing header colon")?;
    let value = value.trim_matches([' ', '\t']);
    ensure!(
        valid_field_name(name) && valid_field_value(value.as_bytes()),
        "invalid HTTP field"
    );
    Ok((name.to_ascii_lowercase(), value.to_owned()))
}

fn valid_field_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub(super) fn valid_field_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (b >= b' ' && b != 0x7f))
}

fn field<'a>(headers: &'a Headers, name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

pub(super) fn forward_header(name: &str) -> bool {
    !matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "expect"
            | "forwarded"
            | "via"
            | "x-original-url"
            | "x-rewrite-url"
            | "x-original-uri"
            | "x-original-path"
            | "x-envoy-original-path"
            | "x-replaced-path"
            | "x-http-method"
            | "x-http-method-override"
            | "x-method-override"
    ) && !name.starts_with("x-forwarded-")
}

fn connection_fields(headers: &Headers) -> BTreeSet<String> {
    field(headers, "connection")
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect()
}

#[derive(Clone, Copy)]
pub(super) enum Framing {
    Length(u64),
    Chunked,
    Close,
}

fn framing(headers: &Headers, default: Framing) -> Result<Framing> {
    let mut lengths = field(headers, "content-length");
    let mut transfers = field(headers, "transfer-encoding");
    let (length, transfer) = (lengths.next(), transfers.next());
    ensure!(
        lengths.next().is_none() && transfers.next().is_none(),
        "ambiguous framing"
    );
    match (length, transfer) {
        (None, None) => Ok(default),
        (Some(length), None) => {
            ensure!(
                !length.is_empty() && length.bytes().all(|b| b.is_ascii_digit()),
                "invalid content length"
            );
            Ok(Framing::Length(length.parse()?))
        }
        (None, Some(transfer)) if transfer.eq_ignore_ascii_case("chunked") => Ok(Framing::Chunked),
        _ => bail!("unsupported HTTP framing"),
    }
}

fn chunk_size(line: &[u8]) -> Result<u64> {
    let raw = std::str::from_utf8(line)?;
    let size = raw.split(';').next().unwrap_or_default();
    ensure!(
        !size.is_empty() && size.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid chunk size"
    );
    Ok(u64::from_str_radix(size, 16)?)
}

pub(super) struct Request {
    headers: Headers,
    pub(super) body: Vec<u8>,
    has_body: bool,
}

impl Request {
    pub(super) fn write_head(
        &self,
        output: &mut impl Write,
        method: &str,
        target: &str,
        host: &str,
        injected_header: &str,
    ) -> std::io::Result<()> {
        write!(
            output,
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
        )?;
        let connection_fields = connection_fields(&self.headers);
        for (name, value) in &self.headers {
            if name != "host"
                && forward_header(name)
                && !name.eq_ignore_ascii_case(injected_header)
                && !connection_fields.contains(name)
            {
                write!(output, "{name}: {value}\r\n")?;
            }
        }
        if self.has_body {
            write!(output, "Content-Length: {}\r\n", self.body.len())?;
        }
        Ok(())
    }
}

/// `input` with every `placeholder` of `pairs` replaced by its value, built in a
/// buffer reserved to its exact final size (no reallocation can leave a freed,
/// un-zeroized copy of a value behind).
pub(super) fn substitute(input: &str, pairs: &[(&str, &str)]) -> Zeroizing<String> {
    let mut output = Zeroizing::new(String::with_capacity(substituted_len(input, pairs)));
    let mut at = 0;
    while let Some((found, placeholder, value)) = next_placeholder(input, at, pairs) {
        output.push_str(&input[at..found]);
        output.push_str(value);
        at = found + placeholder.len();
    }
    output.push_str(&input[at..]);
    output
}

fn next_placeholder<'a>(
    input: &str,
    from: usize,
    pairs: &[(&'a str, &'a str)],
) -> Option<(usize, &'a str, &'a str)> {
    pairs
        .iter()
        .filter_map(|(placeholder, value)| {
            input[from..]
                .find(placeholder)
                .map(|at| (from + at, *placeholder, *value))
        })
        .min_by_key(|(at, _, _)| *at)
}

/// The length of [`substitute`]`(input, pairs)`, without building it.
fn substituted_len(input: &str, pairs: &[(&str, &str)]) -> usize {
    let mut size = input.len();
    let mut at = 0;
    while let Some((found, placeholder, value)) = next_placeholder(input, at, pairs) {
        size = size - placeholder.len() + value.len();
        at = found + placeholder.len();
    }
    size
}

/// The decoded credential of an `Authorization: Basic <base64>` value.
pub(super) fn basic_credential(value: &str) -> Option<String> {
    use base64::Engine as _;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    String::from_utf8(decoded).ok()
}

/// Re-encode `credential` as an `Authorization: Basic` value in a buffer
/// reserved to its exact size.
fn basic_value(credential: &str) -> Zeroizing<String> {
    use base64::Engine as _;
    let length = base64::encoded_len(credential.len(), true).unwrap_or(0);
    let mut output = Zeroizing::new(String::with_capacity(6 + length));
    output.push_str("Basic ");
    base64::engine::general_purpose::STANDARD.encode_string(credential, &mut output);
    output
}

impl Request {
    /// Every forwarded header value as the upstream would read it, a Basic
    /// credential decoded too, for placeholder scanning. Placeholders are not
    /// secrets; no value has been substituted yet.
    pub(super) fn scan_values(&self) -> Vec<String> {
        let mut values = Vec::new();
        for (name, value) in &self.headers {
            values.push(value.clone());
            if name == "authorization"
                && let Some(credential) = basic_credential(value)
            {
                values.push(credential);
            }
        }
        values
    }

    /// An upper bound of [`write_head_substituted`]'s output, so the caller can
    /// reserve it before any value is written.
    pub(super) fn substituted_capacity(
        &self,
        target: &str,
        host: &str,
        pairs: &[(&str, &str)],
    ) -> usize {
        let headers: usize = self
            .headers
            .iter()
            .map(|(name, value)| {
                let plain = substituted_len(value, pairs);
                let basic = basic_credential(value).map_or(0, |credential| {
                    6 + base64::encoded_len(substituted_len(&credential, pairs), true)
                        .unwrap_or(usize::MAX / 4)
                });
                name.len() + 4 + plain.max(basic)
            })
            .sum();
        headers + target.len() + host.len() + 128
    }

    /// The request head (like [`write_head`]) with each placeholder in `pairs`
    /// replaced by its value in every forwarded header, inside a Basic
    /// credential too (decoded, substituted, re-encoded).
    pub(super) fn write_head_substituted(
        &self,
        output: &mut Vec<u8>,
        method: &str,
        target: &str,
        host: &str,
        pairs: &[(&str, &str)],
    ) -> std::io::Result<()> {
        write!(
            output,
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
        )?;
        let connection_fields = connection_fields(&self.headers);
        for (name, value) in &self.headers {
            if name == "host" || !forward_header(name) || connection_fields.contains(name) {
                continue;
            }
            let basic = (name == "authorization")
                .then(|| basic_credential(value))
                .flatten()
                .filter(|credential| pairs.iter().any(|(p, _)| credential.contains(p)));
            let value = match basic {
                Some(credential) => basic_value(&substitute(&credential, pairs)),
                None => substitute(value, pairs),
            };
            output.extend_from_slice(name.as_bytes());
            output.extend_from_slice(b": ");
            output.extend_from_slice(value.as_bytes());
            output.extend_from_slice(b"\r\n");
        }
        if self.has_body {
            write!(output, "Content-Length: {}\r\n", self.body.len())?;
        }
        output.extend_from_slice(b"\r\n");
        Ok(())
    }
}

pub(super) async fn read_request(
    reader: &mut BufReader<impl Stream>,
    authority: &str,
    default_port: u16,
) -> Result<Request, Failure> {
    let mut headers = Vec::new();
    let mut budget = MAX_HEAD;
    loop {
        let line = async_line(reader, budget)
            .await
            .map_err(|_| Failure::BadRequest)?
            .ok_or(Failure::BadRequest)?;
        if line.is_empty() {
            break;
        }
        budget -= line.len() + 2;
        headers.push(parse_field(&line).map_err(|_| Failure::BadRequest)?);
    }
    {
        let mut host = field(&headers, "host");
        if !host
            .next()
            .is_some_and(|host| authority_matches(host, authority, default_port))
            || host.next().is_some()
        {
            return Err(Failure::Mismatch);
        }
    }
    let has_body = field(&headers, "content-length").next().is_some()
        || field(&headers, "transfer-encoding").next().is_some();
    let framing = framing(&headers, Framing::Length(0)).map_err(|_| Failure::BadRequest)?;
    if matches!(framing, Framing::Length(length) if length > MAX_BODY as u64) {
        return Err(Failure::TooLarge);
    }
    {
        let mut expects = field(&headers, "expect");
        if let Some(expect) = expects.next() {
            if !expect.eq_ignore_ascii_case("100-continue") || expects.next().is_some() {
                return Err(Failure::BadRequest);
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .map_err(|_| Failure::BadRequest)?;
        }
    }
    let mut body = Vec::new();
    match framing {
        Framing::Length(size) if size != 0 => read_bytes(reader, &mut body, size).await?,
        Framing::Chunked => {
            loop {
                let line = async_line(reader, 1024)
                    .await
                    .map_err(|_| Failure::BadRequest)?
                    .ok_or(Failure::BadRequest)?;
                let size = chunk_size(&line).map_err(|_| Failure::BadRequest)?;
                if size == 0 {
                    break;
                }
                read_bytes(reader, &mut body, size).await?;
                if async_line(reader, 2)
                    .await
                    .map_err(|_| Failure::BadRequest)?
                    .as_deref()
                    != Some(b"")
                {
                    return Err(Failure::BadRequest);
                }
            }
            // Never forward trailers. Require the final empty line to avoid
            // accepting an ambiguous or partly framed request.
            if async_line(reader, 2)
                .await
                .map_err(|_| Failure::BadRequest)?
                .as_deref()
                != Some(b"")
            {
                return Err(Failure::BadRequest);
            }
        }
        _ => {}
    }
    Ok(Request {
        headers,
        body,
        has_body,
    })
}

async fn read_bytes(
    reader: &mut BufReader<impl Stream>,
    body: &mut Vec<u8>,
    size: u64,
) -> Result<(), Failure> {
    let remaining = (MAX_BODY - body.len()) as u64;
    if size > remaining {
        return Err(Failure::TooLarge);
    }
    let n = reader
        .take(size)
        .read_to_end(body)
        .await
        .map_err(|_| Failure::BadRequest)?;
    if n as u64 != size {
        return Err(Failure::BadRequest);
    }
    Ok(())
}

pub(super) struct CanonicalPath {
    pub(super) decoded: String,
    pub(super) encoded: String,
}

impl CanonicalPath {
    /// Segment-wise prefix match of the decoded, dot-collapsed path.
    pub(super) fn matches(&self, prefix: &str) -> bool {
        crate::secrets::path_within(&self.decoded, prefix)
    }
}

/// Decode before removing dot segments. Reject ambiguous separators and nested
/// escapes, and send the same normalized path that was checked by policy.
pub(super) fn canonical_path(path: &str) -> Option<CanonicalPath> {
    let mut segments: Vec<String> = Vec::new();
    let mut trailing_slash = path.ends_with('/');
    for raw in path.strip_prefix('/')?.split('/') {
        let mut source = raw.bytes();
        let mut decoded = Vec::with_capacity(raw.len());
        while let Some(mut byte) = source.next() {
            if byte == b'%' {
                let high = (source.next()? as char).to_digit(16)?;
                let low = (source.next()? as char).to_digit(16)?;
                byte = ((high << 4) | low) as u8;
            }
            if byte.is_ascii_control() || matches!(byte, b'/' | b'\\' | b'%') {
                return None;
            }
            decoded.push(byte);
        }
        let segment = String::from_utf8(decoded).ok()?;
        match segment.as_str() {
            "" => {}
            "." => trailing_slash = true,
            ".." => {
                segments.pop()?;
                trailing_slash = true;
            }
            _ => {
                segments.push(segment);
                trailing_slash = false;
            }
        }
    }
    let mut decoded = format!("/{}", segments.join("/"));
    if decoded != "/" && (trailing_slash || path.ends_with('/')) {
        decoded.push('/');
    }
    let mut encoded = String::with_capacity(decoded.len());
    for byte in decoded.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&byte) {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write as _;
            write!(encoded, "%{byte:02X}").ok()?;
        }
    }
    Some(CanonicalPath { decoded, encoded })
}

pub(super) struct Response {
    pub(super) status: u16,
    pub(super) head: String,
    pub(super) framing: Framing,
    pub(super) chunked: bool,
}

fn sync_line(reader: &mut impl BufRead, max: usize) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let n = reader.take((max + 1) as u64).read_until(b'\n', &mut line)?;
    ensure!(
        n <= max && line.ends_with(b"\r\n"),
        "invalid upstream HTTP line"
    );
    line.truncate(n - 2);
    Ok(line)
}

impl Response {
    pub(super) fn read(
        reader: &mut impl BufRead,
        method: &str,
        injected_header: &str,
    ) -> Result<Self> {
        for _ in 0..8 {
            let line = sync_line(reader, MAX_HEAD)?;
            let mut fields = std::str::from_utf8(&line)?.splitn(3, ' ');
            ensure!(
                matches!(fields.next(), Some("HTTP/1.1" | "HTTP/1.0")),
                "invalid upstream version"
            );
            let status: u16 = fields.next().context("missing upstream status")?.parse()?;
            ensure!(
                (100..=599).contains(&status) && status != 101,
                "invalid upstream status"
            );
            let reason = fields.next().unwrap_or_default();
            ensure!(
                valid_field_value(reason.as_bytes()),
                "invalid upstream reason"
            );

            let mut headers = Vec::new();
            let mut budget = MAX_HEAD;
            loop {
                let line = sync_line(reader, budget)?;
                if line.is_empty() {
                    break;
                }
                budget -= line.len() + 2;
                headers.push(parse_field(&line)?);
            }
            if status < 200 {
                continue;
            }

            let declared_framing = framing(&headers, Framing::Close)?;
            let framing = if method == "HEAD" || matches!(status, 204 | 304) {
                Framing::Length(0)
            } else {
                declared_framing
            };
            let chunked = matches!(framing, Framing::Chunked | Framing::Close);
            let mut head = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
            let connection_fields = connection_fields(&headers);
            use std::fmt::Write as _;
            for (name, value) in &headers {
                if forward_header(name)
                    && !name.eq_ignore_ascii_case(injected_header)
                    && !connection_fields.contains(name)
                {
                    write!(&mut head, "{name}: {value}\r\n")?;
                }
            }
            if chunked {
                head.push_str("Transfer-Encoding: chunked\r\n");
            } else if status != 204
                && let Framing::Length(length) = declared_framing
            {
                write!(&mut head, "Content-Length: {length}\r\n")?;
            }
            head.push_str("\r\n");
            return Ok(Self {
                status,
                head,
                framing,
                chunked,
            });
        }
        bail!("too many informational responses")
    }
}

pub(super) fn stream_body(
    source: &mut impl BufRead,
    framing: Framing,
    mut emit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut buffer = [0; 16 * 1024];
    match framing {
        Framing::Length(length) => stream_exact(source, length, &mut buffer, &mut emit),
        Framing::Close => loop {
            let count = source.read(&mut buffer)?;
            if count == 0 {
                return Ok(());
            }
            emit(&buffer[..count])?;
        },
        Framing::Chunked => {
            loop {
                let size = chunk_size(&sync_line(source, 1024)?)?;
                if size == 0 {
                    break;
                }
                stream_exact(source, size, &mut buffer, &mut emit)?;
                ensure!(
                    sync_line(source, 2)?.is_empty(),
                    "invalid upstream chunk terminator"
                );
            }
            let mut budget = MAX_HEAD;
            loop {
                let line = sync_line(source, budget)?;
                if line.is_empty() {
                    return Ok(());
                }
                budget -= line.len() + 2;
            }
        }
    }
}

fn stream_exact(
    source: &mut impl BufRead,
    mut remaining: u64,
    buffer: &mut [u8],
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    while remaining > 0 {
        let available = (buffer.len() as u64).min(remaining) as usize;
        let count = source.read(&mut buffer[..available])?;
        ensure!(count > 0, "truncated upstream body");
        emit(&buffer[..count])?;
        remaining -= count as u64;
    }
    Ok(())
}
