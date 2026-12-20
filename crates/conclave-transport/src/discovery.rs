use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use url::Url;

use crate::chunks::DEFAULT_RELAY_MAX_MESSAGE_BYTES;
use crate::tor::{TorDialer, server_name_for_url};
use crate::traits::TransportError;

/// Maximum NIP-11 HTTP response header size accepted (64 KiB).
pub const MAX_NIP11_HEADER_BYTES: usize = 64 * 1024;

/// Maximum NIP-11 JSON body size accepted (1 MiB).
pub const MAX_NIP11_BODY_BYTES: usize = 1024 * 1024;

/// Discovered relay protocol limits from NIP-11 or safe defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayLimits {
    /// Maximum Nostr WebSocket message payload in bytes (`48 KiB` default when absent).
    pub max_message_length: usize,
    /// `true` when `limitation.max_message_length` was explicitly parsed from a NIP-11 document.
    pub from_nip11: bool,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_message_length: DEFAULT_RELAY_MAX_MESSAGE_BYTES,
            from_nip11: false,
        }
    }
}

#[derive(Debug, Deserialize)]
struct Nip11Document {
    limitation: Option<Nip11Limitation>,
}

#[derive(Debug, Deserialize)]
struct Nip11Limitation {
    max_message_length: Option<usize>,
}

/// Converts a `ws://` or `wss://` Nostr relay URL into its NIP-11 `http://` or `https://` URL.
pub fn nip11_url(relay: &Url) -> Result<Url, TransportError> {
    let target_scheme = match relay.scheme() {
        "ws" => "http",
        "wss" => "https",
        other => {
            return Err(TransportError::Relay(format!(
                "unsupported relay scheme for NIP-11 discovery: '{other}'"
            )));
        }
    };

    let mut http_url = relay.clone();
    http_url.set_scheme(target_scheme).map_err(|()| {
        TransportError::Relay(format!(
            "failed to convert relay URL '{relay}' to {target_scheme}://"
        ))
    })?;
    Ok(http_url)
}

/// Fetches NIP-11 relay limits over the shared [`TorDialer`], defaulting to 48 KiB when absent.
///
/// Never follows HTTP redirects and never bypasses Tor on discovery failures.
pub async fn fetch_relay_limits(
    dialer: &TorDialer,
    relay: &Url,
) -> Result<RelayLimits, TransportError> {
    let http_url = nip11_url(relay)?;
    let tcp = dialer.dial_tcp(&http_url).await?;

    let timeout = dialer.request_timeout();
    let is_https = http_url.scheme() == "https";
    let fut = async {
        if is_https {
            let server_name = server_name_for_url(&http_url)?;
            let tls_stream = dialer
                .tls_connector()
                .connect(server_name, tcp)
                .await
                .map_err(|e| TransportError::Relay(format!("NIP-11 TLS handshake failed: {e}")))?;
            query_nip11_over_stream(tls_stream, &http_url).await
        } else {
            query_nip11_over_stream(tcp, &http_url).await
        }
    };

    tokio::time::timeout(timeout, fut).await.map_err(|_| {
        TransportError::Relay(format!("NIP-11 discovery timed out for relay {}", relay.as_str()))
    })?
}

async fn query_nip11_over_stream<S>(
    mut stream: S,
    url: &Url,
) -> Result<RelayLimits, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = build_nip11_request(url)?;
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let raw = read_bounded_http_response(&mut stream).await?;
    parse_nip11_response(&raw)
}

fn build_nip11_request(url: &Url) -> Result<String, TransportError> {
    let host = url
        .host_str()
        .ok_or_else(|| TransportError::Relay(format!("NIP-11 URL missing host: {url}")))?;
    let host_header = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let target = match url.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };

    Ok(format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/nostr+json\r\nConnection: close\r\n\r\n"
    ))
}

async fn read_bounded_http_response<S>(stream: &mut S) -> Result<Vec<u8>, TransportError>
where
    S: AsyncRead + Unpin,
{
    let max_total = MAX_NIP11_HEADER_BYTES + MAX_NIP11_BODY_BYTES;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut expected_total_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_end_cached: Option<usize> = None;

    loop {
        if let Some(total) = expected_total_len {
            if buf.len() >= total {
                break;
            }
        }
        if is_chunked {
            if let Some(h_end) = header_end_cached {
                if decode_chunked_body(&buf[(h_end + 4)..]).is_ok() {
                    break;
                }
            }
        }

        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let remaining = max_total.saturating_sub(buf.len());
        if remaining == 0 {
            return Err(TransportError::Relay(
                "NIP-11 HTTP response exceeded maximum allowed size".into(),
            ));
        }
        let to_take = n.min(remaining);
        buf.extend_from_slice(&chunk[..to_take]);
        if to_take < n {
            return Err(TransportError::Relay(
                "NIP-11 HTTP response exceeded maximum allowed size".into(),
            ));
        }

        if header_end_cached.is_none() {
            if let Some(h_end) = find_header_end(&buf) {
                if h_end > MAX_NIP11_HEADER_BYTES {
                    return Err(TransportError::Relay(
                        "NIP-11 HTTP headers exceeded maximum size".into(),
                    ));
                }
                header_end_cached = Some(h_end);
                if let Ok(headers_str) = std::str::from_utf8(&buf[..h_end]) {
                    if let Some(status_line) = headers_str.split("\r\n").next() {
                        if let Ok(code) = parse_status_code(status_line) {
                            if (300..=399).contains(&code) {
                                break;
                            }
                        }
                    }
                    for line in headers_str.split("\r\n").skip(1) {
                        if let Some((name, value)) = line.split_once(':') {
                            let name = name.trim();
                            let value = value.trim();
                            if name.eq_ignore_ascii_case("transfer-encoding")
                                && value.to_ascii_lowercase().contains("chunked")
                            {
                                is_chunked = true;
                            } else if name.eq_ignore_ascii_case("content-length") {
                                if let Ok(len) = value.parse::<usize>() {
                                    if len > MAX_NIP11_BODY_BYTES {
                                        return Err(TransportError::Relay(
                                            "NIP-11 Content-Length exceeded maximum allowed size"
                                                .into(),
                                        ));
                                    }
                                    expected_total_len = 4usize
                                        .checked_add(len)
                                        .and_then(|body_plus| h_end.checked_add(body_plus));
                                }
                            }
                        }
                    }
                }
            } else if buf.len() > MAX_NIP11_HEADER_BYTES {
                return Err(TransportError::Relay(
                    "NIP-11 HTTP headers exceeded maximum size".into(),
                ));
            }
        }
    }

    Ok(buf)
}

fn parse_nip11_response(raw: &[u8]) -> Result<RelayLimits, TransportError> {
    let header_end = find_header_end(raw).ok_or_else(|| {
        TransportError::Relay("NIP-11 HTTP response missing header terminator".into())
    })?;
    if header_end > MAX_NIP11_HEADER_BYTES {
        return Err(TransportError::Relay(
            "NIP-11 HTTP headers exceeded maximum size".into(),
        ));
    }

    let header_str = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
        TransportError::Relay("NIP-11 HTTP response headers are not valid UTF-8".into())
    })?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        TransportError::Relay("NIP-11 HTTP response missing status line".into())
    })?;
    let status_code = parse_status_code(status_line)?;

    // Reject redirects explicitly (Policy::none): never follow redirects around Tor.
    if (300..=399).contains(&status_code) {
        return Err(TransportError::Relay(format!(
            "NIP-11 HTTP redirect rejected (status {status_code})"
        )));
    }

    // Absent NIP-11 info on non-2xx responses safely falls back to 48 KiB default.
    if !(200..=299).contains(&status_code) {
        return Ok(RelayLimits::default());
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = value.parse::<usize>() {
                    content_length = Some(len);
                }
            }
        }
    }

    let raw_body = &raw[(header_end + 4)..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else if let Some(len) = content_length {
        if raw_body.len() < len {
            return Err(TransportError::Relay(
                "NIP-11 HTTP response truncated before Content-Length".into(),
            ));
        }
        raw_body[..len].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok(parse_nip11_json(&body))
}

fn parse_nip11_json(body: &[u8]) -> RelayLimits {
    let Ok(doc) = serde_json::from_slice::<Nip11Document>(body) else {
        return RelayLimits::default();
    };
    let Some(limitation) = doc.limitation else {
        return RelayLimits::default();
    };
    match limitation.max_message_length {
        Some(len) if len > 0 => RelayLimits {
            max_message_length: len,
            from_nip11: true,
        },
        _ => RelayLimits::default(),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_status_code(status_line: &str) -> Result<u16, TransportError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(TransportError::Relay(format!(
            "unexpected NIP-11 HTTP version '{version}'"
        )));
    }
    let code_str = parts.next().ok_or_else(|| {
        TransportError::Relay("NIP-11 HTTP status line missing status code".into())
    })?;
    code_str.parse::<u16>().map_err(|_| {
        TransportError::Relay(format!("invalid NIP-11 HTTP status code '{code_str}'"))
    })
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(TransportError::Relay(
                "malformed chunked NIP-11 response".into(),
            ));
        };
        let size_str = std::str::from_utf8(&input[..pos]).map_err(|_| {
            TransportError::Relay("invalid UTF-8 in chunked NIP-11 size".into())
        })?;
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
            TransportError::Relay("invalid hex chunk size in NIP-11 response".into())
        })?;
        input = &input[(pos + 2)..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len + 2 {
            return Err(TransportError::Relay(
                "truncated chunked NIP-11 response".into(),
            ));
        }
        if out.len().saturating_add(chunk_len) > MAX_NIP11_BODY_BYTES {
            return Err(TransportError::Relay(
                "chunked NIP-11 body exceeded maximum allowed size".into(),
            ));
        }
        out.extend_from_slice(&input[..chunk_len]);
        if &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(TransportError::Relay(
                "missing CRLF after chunked NIP-11 payload".into(),
            ));
        }
        input = &input[(chunk_len + 2)..];
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn nip11_url_converts_ws_and_wss_preserving_port_and_path() {
        let wss = Url::parse("wss://relay.example.com:8443/nostr?foo=bar").unwrap();
        assert_eq!(
            nip11_url(&wss).unwrap().as_str(),
            "https://relay.example.com:8443/nostr?foo=bar"
        );
        let ws = Url::parse("ws://abc.onion:7448/").unwrap();
        assert_eq!(nip11_url(&ws).unwrap().as_str(), "http://abc.onion:7448/");
    }

    #[test]
    fn parse_nip11_handles_chunked_and_omitted_limits() {
        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n27\r\n{\"limitation\":{\"max_message_length\":8}}\r\n0\r\n\r\n";
        let limits = parse_nip11_response(resp).unwrap();
        assert_eq!(limits.max_message_length, 8);
        assert!(limits.from_nip11);

        let omitted = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        let defaults = parse_nip11_response(omitted).unwrap();
        assert_eq!(defaults.max_message_length, DEFAULT_RELAY_MAX_MESSAGE_BYTES);
        assert!(!defaults.from_nip11);

        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9999/\r\n\r\n";
        assert!(parse_nip11_response(redirect).is_err());
    }
}
