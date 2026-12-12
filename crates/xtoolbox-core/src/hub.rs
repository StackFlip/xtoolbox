//! Pure-Rust loopback Browser Hub and Streamable HTTP MCP server (`xtoolbox hub`).
//!
//! Uses `std::net::TcpListener` with zero external HTTP dependencies and
//! `#![forbid(unsafe_code)]`, enforcing loopback bind addresses (`127.0.0.1` /
//! `[::1]` unless explicitly overridden), bounded headers (`16 KiB`), bounded
//! bodies (`64 KiB`), and Bearer authentication required outside loopback.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::command_schema::{CommandCategory, SchemaFormat, export_schema_json};
use crate::mcp::handle_mcp_message;
use crate::paths::ToolboxPaths;
use crate::rpc::dispatch_rpc_request;
use crate::{CoreError, PRODUCT_NAME, TOOLBOX_VERSION};

/// Default loopback TCP bind address for `xtoolbox hub`.
pub const DEFAULT_HUB_BIND: &str = "127.0.0.1:7878";

/// Maximum accepted HTTP request header bytes across request line and headers (`16 KiB`).
pub const HUB_HEADER_BYTES_MAX: usize = 16 * 1024;

/// Maximum accepted HTTP request body size (`64 KiB`).
pub const HUB_BODY_BYTES_MAX: usize = 64 * 1024;

/// Maximum accepted HTTP header lines per request.
pub const HUB_HEADER_COUNT_MAX: usize = 128;

const HUB_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Runtime configuration for [`HubServer`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HubOptions {
    /// TCP socket address to bind (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub bind_addr: Option<String>,
    /// Allow non-loopback addresses only with an explicit Bearer token.
    pub allow_non_loopback: bool,
    /// Optional Bearer authentication secret (redacted in logs and `Debug`).
    pub bearer_token: Option<Zeroizing<String>>,
    /// Optional request cap after which the server exits cleanly.
    pub max_requests: Option<u64>,
}

impl fmt::Debug for HubOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubOptions")
            .field("bind_addr", &self.bind_addr)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("max_requests", &self.max_requests)
            .finish()
    }
}

/// Summary report emitted when [`HubServer::run`] terminates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubReport {
    /// Bound socket address served (`host:port`).
    pub bind_addr: String,
    /// Whether Bearer token auth was enabled.
    pub auth_enabled: bool,
    /// Total HTTP requests handled before exit.
    pub requests_served: u64,
    /// `true` when an RPC/MCP `shutdown` command ended the server.
    pub shutdown_requested: bool,
}

/// Bound loopback HTTP/1.1 Browser Hub and Streamable HTTP MCP server.
pub struct HubServer {
    paths: ToolboxPaths,
    listener: TcpListener,
    local_addr: SocketAddr,
    bearer_token: Option<Zeroizing<String>>,
    max_requests: Option<u64>,
}

impl fmt::Debug for HubServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubServer")
            .field("local_addr", &self.local_addr)
            .field("auth_enabled", &self.bearer_token.is_some())
            .field("max_requests", &self.max_requests)
            .finish_non_exhaustive()
    }
}

/// Parses and validates a socket bind address, rejecting non-loopback targets by default.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] when `raw` is not a valid `host:port`
/// socket address or targets a non-loopback interface without `allow_non_loopback`.
pub fn parse_and_validate_bind_addr(
    raw: &str,
    allow_non_loopback: bool,
) -> Result<SocketAddr, CoreError> {
    let addr: SocketAddr = raw.trim().parse().map_err(|err| CoreError::ConfigInvalid {
        message: format!("invalid hub bind address '{raw}': {err}"),
    })?;
    if !addr.ip().is_loopback() && !allow_non_loopback {
        return Err(CoreError::ConfigInvalid {
            message: format!(
                "refusing non-loopback hub bind address '{addr}'; use 127.0.0.1:<port> or [::1]:<port>"
            ),
        });
    }
    Ok(addr)
}

impl HubServer {
    /// Binds a [`HubServer`] on the configured loopback socket address.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigInvalid`] for invalid/non-loopback bind addresses
    /// or empty Bearer tokens, and [`CoreError::Io`] on socket bind failures.
    pub fn bind(paths: &ToolboxPaths, options: &HubOptions) -> Result<Self, CoreError> {
        let raw_addr = options.bind_addr.as_deref().unwrap_or(DEFAULT_HUB_BIND);
        let addr = parse_and_validate_bind_addr(raw_addr, options.allow_non_loopback)?;
        if let Some(token) = &options.bearer_token
            && token.trim().is_empty()
        {
            return Err(CoreError::ConfigInvalid {
                message: String::from("hub bearer token must not be empty"),
            });
        }
        if !addr.ip().is_loopback() && options.bearer_token.is_none() {
            return Err(CoreError::ConfigInvalid {
                message: String::from(
                    "non-loopback hub binds require a Bearer token via --token-env",
                ),
            });
        }
        let listener = TcpListener::bind(addr).map_err(|err| CoreError::Io {
            operation: "bind hub listener",
            path: std::path::PathBuf::from(raw_addr),
            message: err.to_string(),
        })?;
        let local_addr = listener.local_addr().map_err(|err| CoreError::Io {
            operation: "query hub local_addr",
            path: std::path::PathBuf::from(raw_addr),
            message: err.to_string(),
        })?;
        Ok(Self {
            paths: paths.clone(),
            listener,
            local_addr,
            bearer_token: options.bearer_token.clone(),
            max_requests: options.max_requests,
        })
    }

    /// Returns the actual bound local socket address (resolving port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Accepts and serves HTTP/1.1 requests until `max_requests` or `shutdown`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] on listener accept failures.
    pub fn run(self) -> Result<HubReport, CoreError> {
        let mut requests_served: u64 = 0;
        let mut shutdown_requested = false;

        for stream_res in self.listener.incoming() {
            let mut stream = stream_res.map_err(|err| CoreError::Io {
                operation: "accept hub connection",
                path: std::path::PathBuf::from(self.local_addr.to_string()),
                message: err.to_string(),
            })?;
            let (handled, should_stop) = handle_connection(
                &self.paths,
                &mut stream,
                self.bearer_token.as_deref().map(String::as_str),
            );
            if handled {
                requests_served = requests_served.saturating_add(1);
            }
            if should_stop {
                shutdown_requested = true;
                break;
            }
            if self.max_requests.is_some_and(|cap| requests_served >= cap) {
                break;
            }
        }

        Ok(HubReport {
            bind_addr: self.local_addr.to_string(),
            auth_enabled: self.bearer_token.is_some(),
            requests_served,
            shutdown_requested,
        })
    }
}

/// Convenience helper binding and running [`HubServer`] in one call.
///
/// # Errors
///
/// Propagates bind and serve errors from [`HubServer::bind`] and [`HubServer::run`].
pub fn serve_hub(paths: &ToolboxPaths, options: &HubOptions) -> Result<HubReport, CoreError> {
    HubServer::bind(paths, options)?.run()
}

/// Reads a Bearer authentication secret from the named environment variable without logging it.
///
/// # Errors
///
/// Returns [`CoreError::ConfigInvalid`] when `var_name` is malformed, unset, or empty.
#[expect(
    clippy::disallowed_methods,
    reason = "explicit --token-env secret capture seam without logging"
)]
pub fn read_bearer_token_from_env(var_name: &str) -> Result<Zeroizing<String>, CoreError> {
    let trimmed_name = var_name.trim();
    if trimmed_name.is_empty()
        || !trimmed_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CoreError::ConfigInvalid {
            message: format!("invalid environment variable name '{var_name}' for --token-env"),
        });
    }
    let val = std::env::var(trimmed_name).map_err(|_| CoreError::ConfigInvalid {
        message: format!("hub token environment variable '{trimmed_name}' is not set"),
    })?;
    if val.trim().is_empty() {
        return Err(CoreError::ConfigInvalid {
            message: format!("hub token environment variable '{trimmed_name}' is empty"),
        });
    }
    Ok(Zeroizing::new(val))
}

/// Constant-time comparison helper for Bearer secrets using fixed-size SHA-256 digests.
#[must_use]
pub fn constant_time_token_eq(expected: &[u8], provided: &[u8]) -> bool {
    if expected.is_empty() || provided.is_empty() {
        return false;
    }
    let expected_digest = Sha256::digest(expected);
    let provided_digest = Sha256::digest(provided);
    let mut diff = u8::from(expected.len() != provided.len());
    for idx in 0..32 {
        let left = expected_digest.get(idx).copied().unwrap_or(0);
        let right = provided_digest.get(idx).copied().unwrap_or(0);
        diff |= left ^ right;
    }
    diff == 0
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum HttpReadError {
    EmptyEof,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
    UnsupportedTransferEncoding,
}

fn handle_connection(
    paths: &ToolboxPaths,
    stream: &mut TcpStream,
    expected_token: Option<&str>,
) -> (bool, bool) {
    let Ok(local_addr) = stream.local_addr() else {
        return (false, false);
    };
    if stream.set_read_timeout(Some(HUB_IO_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(HUB_IO_TIMEOUT)).is_err()
    {
        return (false, false);
    }
    let Ok(writer_stream) = stream.try_clone() else {
        return (false, false);
    };
    let mut writer = writer_stream;
    let mut reader = BufReader::new(stream);

    match read_http_request(&mut reader) {
        Ok(req) => {
            let should_stop = dispatch_http(paths, &req, local_addr, expected_token, &mut writer);
            (true, should_stop)
        }
        Err(HttpReadError::EmptyEof) => (false, false),
        Err(HttpReadError::HeadersTooLarge) => {
            write_json_err(
                &mut writer,
                "431 Request Header Fields Too Large",
                "headers_too_large",
                "HTTP headers exceed 16 KiB limit",
            );
            (true, false)
        }
        Err(HttpReadError::PayloadTooLarge) => {
            write_json_err(
                &mut writer,
                "413 Payload Too Large",
                "payload_too_large",
                "HTTP request body exceeds 64 KiB limit",
            );
            (true, false)
        }
        Err(HttpReadError::UnsupportedTransferEncoding) => {
            write_json_err(
                &mut writer,
                "501 Not Implemented",
                "unsupported_transfer_encoding",
                "chunked transfer-encoding is not supported",
            );
            (true, false)
        }
        Err(HttpReadError::BadRequest(msg)) => {
            write_json_err(&mut writer, "400 Bad Request", "bad_request", msg);
            (true, false)
        }
    }
}

fn read_http_request<R: Read>(reader: &mut BufReader<R>) -> Result<HttpRequest, HttpReadError> {
    let mut header_bytes = 0_usize;
    let Some(req_line) = read_bounded_header_line(reader, &mut header_bytes)? else {
        return Err(HttpReadError::EmptyEof);
    };
    let mut parts = req_line.trim_end_matches(['\r', '\n']).split_whitespace();
    let (Some(method), Some(target), Some(_ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpReadError::BadRequest("malformed HTTP request line"));
    };
    let (path, query) = target.split_once('?').map_or((target, ""), |(p, q)| (p, q));
    let headers = read_http_headers(reader, &mut header_bytes)?;
    let body = read_http_body(reader, &headers)?;

    Ok(HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        body,
    })
}

fn read_http_headers<R: Read>(
    reader: &mut BufReader<R>,
    header_bytes: &mut usize,
) -> Result<BTreeMap<String, String>, HttpReadError> {
    let mut headers = BTreeMap::new();
    let mut count = 0_usize;
    while count < HUB_HEADER_COUNT_MAX {
        let Some(line) = read_bounded_header_line(reader, header_bytes)? else {
            return Err(HttpReadError::BadRequest("unexpected EOF in HTTP headers"));
        };
        if line == "\r\n" || line == "\n" {
            return Ok(headers);
        }
        let Some((name, val)) = line.trim_end_matches(['\r', '\n']).split_once(':') else {
            return Err(HttpReadError::BadRequest("malformed HTTP header line"));
        };
        let name = name.trim().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "origin" | "host" | "content-type" | "authorization" | "content-length"
        ) && headers.contains_key(&name)
        {
            return Err(HttpReadError::BadRequest("duplicate HTTP header"));
        }
        headers.insert(name, val.trim().to_owned());
        count = count.saturating_add(1);
    }
    Err(HttpReadError::HeadersTooLarge)
}

fn read_http_body<R: Read>(
    reader: &mut BufReader<R>,
    headers: &BTreeMap<String, String>,
) -> Result<Vec<u8>, HttpReadError> {
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return Err(HttpReadError::UnsupportedTransferEncoding);
    }
    let Some(raw_len) = headers.get("content-length") else {
        return Ok(Vec::new());
    };
    let content_len = raw_len
        .parse::<usize>()
        .map_err(|_| HttpReadError::BadRequest("invalid Content-Length header"))?;
    if content_len > HUB_BODY_BYTES_MAX {
        return Err(HttpReadError::PayloadTooLarge);
    }
    let mut body = vec![0_u8; content_len];
    reader
        .read_exact(&mut body)
        .map_err(|_| HttpReadError::BadRequest("truncated HTTP request body"))?;
    Ok(body)
}

fn read_bounded_header_line<R: Read>(
    reader: &mut BufReader<R>,
    total_bytes: &mut usize,
) -> Result<Option<String>, HttpReadError> {
    let mut buf = Vec::new();
    loop {
        let Ok(available) = reader.fill_buf() else {
            return Err(HttpReadError::BadRequest("I/O error reading HTTP header"));
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| HttpReadError::BadRequest("non-UTF-8 HTTP header"));
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos.saturating_add(1);
            *total_bytes = total_bytes.saturating_add(chunk_len);
            if *total_bytes > HUB_HEADER_BYTES_MAX {
                reader.consume(chunk_len);
                return Err(HttpReadError::HeadersTooLarge);
            }
            buf.extend_from_slice(available.get(..chunk_len).unwrap_or(&[]));
            reader.consume(chunk_len);
            return String::from_utf8(buf)
                .map(Some)
                .map_err(|_| HttpReadError::BadRequest("non-UTF-8 HTTP header"));
        }
        let avail_len = available.len();
        *total_bytes = total_bytes.saturating_add(avail_len);
        if *total_bytes > HUB_HEADER_BYTES_MAX {
            reader.consume(avail_len);
            return Err(HttpReadError::HeadersTooLarge);
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

fn dispatch_http(
    paths: &ToolboxPaths,
    req: &HttpRequest,
    local_addr: SocketAddr,
    expected_token: Option<&str>,
    writer: &mut dyn Write,
) -> bool {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            write_http_response(
                writer,
                "200 OK",
                "text/html; charset=utf-8",
                HUB_HTML.as_bytes(),
            );
            false
        }
        ("GET", "/api/health") => {
            let payload = serde_json::json!({
                "ok": true,
                "product": PRODUCT_NAME,
                "version": TOOLBOX_VERSION,
                "auth_required": expected_token.is_some(),
            });
            write_json_ok(writer, &payload);
            false
        }
        ("GET", "/api/schema") => {
            if !is_request_authorized(req, expected_token) {
                write_unauthorized(writer);
                return false;
            }
            handle_get_schema(req, writer);
            false
        }
        ("POST", "/api/rpc" | "/mcp") => {
            if !is_request_authorized(req, expected_token) {
                write_unauthorized(writer);
                return false;
            }
            if !validate_json_post(req, local_addr, writer) {
                return false;
            }
            if req.path == "/api/rpc" {
                handle_post_rpc(paths, &req.body, writer)
            } else {
                handle_post_mcp(paths, &req.body, writer)
            }
        }
        (_, "/" | "/api/health" | "/api/schema" | "/api/rpc" | "/mcp") => {
            write_json_err(
                writer,
                "405 Method Not Allowed",
                "method_not_allowed",
                "HTTP method not allowed for this route",
            );
            false
        }
        _ => {
            write_json_err(writer, "404 Not Found", "not_found", "unknown hub endpoint");
            false
        }
    }
}

fn validate_json_post(req: &HttpRequest, local_addr: SocketAddr, writer: &mut dyn Write) -> bool {
    if let Some(origin) = req.headers.get("origin")
        && !is_local_origin(
            origin,
            req.headers.get("host").map(String::as_str),
            local_addr,
        )
    {
        write_json_err(
            writer,
            "403 Forbidden",
            "forbidden_origin",
            "expected the hub HTTP origin",
        );
        return false;
    }
    let is_json = req.headers.get("content-type").is_some_and(|value| {
        let media_type = value
            .split_once(';')
            .map_or(value.as_str(), |(kind, _)| kind);
        media_type.trim().eq_ignore_ascii_case("application/json")
    });
    if !is_json {
        write_json_err(
            writer,
            "415 Unsupported Media Type",
            "unsupported_media_type",
            "expected Content-Type application/json",
        );
    }
    is_json
}

fn is_local_origin(origin: &str, host: Option<&str>, local_addr: SocketAddr) -> bool {
    // A rebinding site controls both Origin and Host. Trust only the accepted socket's address.
    let Some(authority) = origin.strip_prefix("http://") else {
        return false;
    };
    if host.is_none_or(|value| !authority.eq_ignore_ascii_case(value)) {
        return false;
    }
    let port = local_addr.port();
    if port == 80 {
        let ip = match local_addr.ip() {
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        if authority == ip || (local_addr.ip().is_loopback() && authority == "localhost") {
            return true;
        }
    }
    authority == local_addr.to_string()
        || (local_addr.ip().is_loopback() && authority == format!("localhost:{port}"))
}

fn is_request_authorized(req: &HttpRequest, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let Some(header_val) = req.headers.get("authorization") else {
        return false;
    };
    let Some(prefix) = header_val.get(..7) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("bearer ") {
        return false;
    }
    let provided = header_val.get(7..).unwrap_or("");
    constant_time_token_eq(expected.as_bytes(), provided.as_bytes())
}

fn handle_get_schema(req: &HttpRequest, writer: &mut dyn Write) {
    let format = match query_param(&req.query, "format") {
        Some(raw) => {
            let Some(fmt) = SchemaFormat::parse(raw) else {
                write_json_err(
                    writer,
                    "400 Bad Request",
                    "invalid_request",
                    "unsupported schema format",
                );
                return;
            };
            fmt
        }
        None => SchemaFormat::All,
    };
    let category = match query_param(&req.query, "category") {
        Some(raw) => {
            let Some(cat) = CommandCategory::parse(raw) else {
                write_json_err(
                    writer,
                    "400 Bad Request",
                    "invalid_request",
                    "unsupported schema category",
                );
                return;
            };
            Some(cat)
        }
        None => None,
    };
    write_json_ok(writer, &export_schema_json(format, category));
}

fn handle_post_rpc(paths: &ToolboxPaths, body: &[u8], writer: &mut dyn Write) -> bool {
    let Ok(raw) = std::str::from_utf8(body) else {
        write_json_err(
            writer,
            "400 Bad Request",
            "invalid_request",
            "RPC body must be valid UTF-8 JSON",
        );
        return false;
    };
    let (resp, should_stop) = dispatch_rpc_request(paths, raw.trim());
    write_json_ok(writer, &resp);
    should_stop
}

fn handle_post_mcp(paths: &ToolboxPaths, body: &[u8], writer: &mut dyn Write) -> bool {
    let Ok(raw) = std::str::from_utf8(body) else {
        write_json_err(
            writer,
            "400 Bad Request",
            "invalid_request",
            "MCP body must be valid UTF-8 JSON",
        );
        return false;
    };
    let outcome = handle_mcp_message(paths, raw.trim());
    if let Some(resp) = outcome.response {
        write_json_ok(writer, &resp);
    } else {
        write_http_response(writer, "202 Accepted", "application/json", b"");
    }
    outcome.should_shutdown
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn write_unauthorized(writer: &mut dyn Write) {
    let body = br#"{"error":"unauthorized"}"#;
    let hdr = format!(
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if let Err(_err) = writer
        .write_all(hdr.as_bytes())
        .and_then(|()| writer.write_all(body))
        .and_then(|()| writer.flush())
    {}
}

fn write_json_ok(writer: &mut dyn Write, body: &impl Serialize) {
    let encoded = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(writer, "200 OK", "application/json", &encoded);
}

fn write_json_err(writer: &mut dyn Write, status: &str, code: &str, message: &str) {
    let payload = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
        }
    });
    let encoded = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(writer, status, "application/json", &encoded);
}

fn write_http_response(writer: &mut dyn Write, status: &str, content_type: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if let Err(_err) = writer
        .write_all(hdr.as_bytes())
        .and_then(|()| writer.write_all(body))
        .and_then(|()| writer.flush())
    {}
}

const HUB_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>xtoolbox Hub</title>
<style>
:root{color-scheme:dark;--bg:#1e1f22;--panel:#2b2d30;--border:#393b40;--text:#dfe1e5;--muted:#9da0a8;--accent:#3574f0;--ok:#57a64a;--err:#e0535a;--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:13px/1.45 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:12px 18px;border-bottom:1px solid var(--border);background:var(--panel)}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px}
.pill{padding:2px 8px;border-radius:99px;font-size:11px;border:1px solid var(--border);color:var(--muted)}
.pill.ok{color:var(--ok);border-color:var(--ok)}.pill.err{color:var(--err);border-color:var(--err)}
.tabs{display:flex;gap:6px;padding:10px 18px;border-bottom:1px solid var(--border);background:#25272a;flex-wrap:wrap}
button{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 12px;cursor:pointer;font-size:12px}
button:hover{border-color:var(--accent)}button.active{background:var(--accent);border-color:var(--accent);color:#fff}
main{padding:16px 18px;max-width:1120px;margin:0 auto;display:grid;gap:14px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 0;border-bottom:1px solid var(--border)}
.row:last-child{border-bottom:none}
code,pre{font-family:var(--mono);font-size:12px}pre{background:#18191c;padding:10px;border-radius:6px;overflow:auto;margin:8px 0 0}
input,select,textarea{background:#18191c;color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 8px;font:12px var(--mono)}
.bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.muted{color:var(--muted)}
</style>
</head>
<body>
<header>
  <div class="brand"><span>xtoolbox Hub</span><span id="health-pill" class="pill">Connecting...</span></div>
  <div class="bar">
    <input id="token-input" type="password" placeholder="Bearer token (if enabled)">
    <button onclick="saveToken()">Unlock</button>
    <button onclick="refreshAll()">Refresh</button>
  </div>
</header>
<nav class="tabs" id="tab-bar">
  <button class="active" onclick="selectTab('tools',this)">Tools</button>
  <button onclick="selectTab('onboarding',this)">Onboarding</button>
  <button onclick="selectTab('apple',this)">Apple Store</button>
  <button onclick="selectTab('sim',this)">Simulators &amp; Pool</button>
  <button onclick="selectTab('schema',this)">Schema / RPC</button>
</nav>
<main id="content"><div class="card muted">Loading toolbox state...</div></main>
<script>
const S={tab:'tools',token:'',status:null,components:null,doctor:null,polkit:null,apple:[],runtimes:[],devices:null,pool:null,schema:[],rpcOut:''};
function saveToken(){S.token=document.getElementById('token-input').value.trim();refreshAll();}
function headers(){const h={'Content-Type':'application/json'};if(S.token)h['Authorization']='Bearer '+S.token;return h;}
async function rpc(method,params={}){const r=await fetch('/api/rpc',{method:'POST',headers:headers(),body:JSON.stringify({protocol:1,id:Date.now(),method,params})});if(r.status===401)throw new Error('401 Unauthorized: enter Bearer token');return r.json();}
function selectTab(t,btn){S.tab=t;document.querySelectorAll('#tab-bar button').forEach(b=>b.classList.remove('active'));if(btn)btn.classList.add('active');render();}
async function refreshAll(){
  const pill=document.getElementById('health-pill');
  try{
    const h=await (await fetch('/api/health')).json();
    pill.textContent=h.auth_required?'Locked / Loopback':'Online · v'+h.version;
    pill.className='pill ok';
    const sch=await (await fetch('/api/schema',{headers:headers()})).json();
    S.schema=sch.commands||[];
    const [st,cp,dr,pk,ap,rt]=await Promise.all([rpc('status'),rpc('components.list'),rpc('doctor'),rpc('policykit.plan'),rpc('apple.list'),rpc('runtimes.list')]);
    S.status=st.result;S.components=cp.result;S.doctor=dr.result;S.polkit=pk.result;S.apple=ap.result||[];S.runtimes=rt.result||[];
    if(S.token)pill.textContent='Unlocked · v'+h.version;
    try{S.devices=(await rpc('sim.devices')).result;}catch(e){S.devices={error:String(e)};}
    try{S.pool=(await rpc('sim.pool.status')).result;}catch(e){S.pool={error:String(e)};}
  }catch(e){pill.textContent='Auth / Error';pill.className='pill err';S.rpcOut=String(e);}
  render();
}
async function runRpcBox(){
  const m=document.getElementById('rpc-method').value;
  const p=document.getElementById('rpc-params').value||'{}';
  try{const res=await rpc(m,JSON.parse(p));S.rpcOut=JSON.stringify(res,null,2);}catch(e){S.rpcOut=String(e);}
  render();
}
function esc(v){return String(v).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function render(){
  const root=document.getElementById('content');
  if(S.tab==='tools'){
    const list=(S.components&&S.components.components)||[];
    root.innerHTML='<div class="card"><h3>Managed Components</h3><div class="grid">'+list.map(c=>`<div class="card"><b>${esc(c.component)}</b><div class="muted">Active: <code>${esc(c.active||'none')}</code></div><div class="muted">Previous: <code>${esc(c.previous||'none')}</code></div><div class="muted">Rollback ready: ${c.rollback_available?'yes':'no'}</div></div>`).join('')+'</div></div>';
  }else if(S.tab==='onboarding'){
    const checks=(S.doctor&&S.doctor.checks)||[];
    root.innerHTML='<div class="card"><h3>PolicyKit 1-Click Engine Plan</h3><pre>'+esc(JSON.stringify(S.polkit,null,2))+'</pre></div><div class="card"><h3>Doctor Checks</h3>'+checks.map(c=>`<div class="row"><span><b>${esc(c.id)}</b> · ${esc(c.summary)}</span><span class="pill ${c.status==='ok'?'ok':'err'}">${esc(c.status)}</span></div>`).join('')+'</div>';
  }else if(S.tab==='apple'){
    root.innerHTML='<div class="card"><h3>Apple Artifact Store ('+S.apple.length+')</h3>'+(S.apple.length?S.apple.map(a=>`<div class="row"><span><b>${esc(a.original_filename)}</b> <code>${esc(a.sha256.slice(0,12))}</code></span><span class="muted">${esc(a.bytes)} B · refs: ${esc((a.references||[]).join(', ')||'none')}</span></div>`).join(''):'<div class="muted">No Apple Artifacts imported.</div>')+'</div>';
  }else if(S.tab==='sim'){
    root.innerHTML='<div class="card"><h3>Prepared Runtimes</h3><pre>'+esc(JSON.stringify(S.runtimes,null,2))+'</pre></div><div class="card"><h3>Devices &amp; Pool</h3><pre>'+esc(JSON.stringify({devices:S.devices,pool:S.pool},null,2))+'</pre></div>';
  }else{
    root.innerHTML='<div class="card"><h3>RPC &amp; MCP Runner</h3><div class="bar"><select id="rpc-method">'+S.schema.map(c=>`<option value="${esc(c.rpc_method)}">${esc(c.rpc_method)} (${esc(c.mcp_tool)})</option>`).join('')+'</select><input id="rpc-params" value="{}" style="flex:1"><button onclick="runRpcBox()">Execute</button></div><pre>'+esc(S.rpcOut||'Ready.')+'</pre></div><div class="card"><h3>Command Surface ('+S.schema.length+')</h3>'+S.schema.map(c=>`<div class="row"><span><b>${esc(c.id)}</b> <span class="muted">${esc(c.summary)}</span></span><code>${esc(c.cli_command)}</code></div>`).join('')+'</div>';
  }
}
refreshAll();
</script>
</body>
</html>"#;

#[cfg(test)]
mod tests {
    use std::thread;

    use tempfile::TempDir;

    use crate::command_schema::COMMAND_TABLE;
    use crate::paths::EnvSnapshot;

    use super::*;

    fn test_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    fn send_http(addr: SocketAddr, raw_request: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw_request.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        String::from_utf8(resp).unwrap()
    }

    #[test]
    fn rejects_non_loopback_bind_unless_allowed_and_checks_constant_time_tokens() {
        assert!(parse_and_validate_bind_addr("127.0.0.1:0", false).is_ok());
        assert!(parse_and_validate_bind_addr("[::1]:0", false).is_ok());
        assert!(parse_and_validate_bind_addr("0.0.0.0:7878", false).is_err());
        assert!(parse_and_validate_bind_addr("192.168.1.10:7878", false).is_err());
        assert!(parse_and_validate_bind_addr("0.0.0.0:7878", true).is_ok());
        assert!(parse_and_validate_bind_addr("not-an-addr", false).is_err());

        assert!(constant_time_token_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_token_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_token_eq(b"secret-123", b"secret"));
        assert!(!constant_time_token_eq(b"", b""));
    }

    #[test]
    fn hub_requires_auth_even_with_explicit_non_loopback_opt_in() {
        let dir = TempDir::new().unwrap();
        for token in [None, Some(Zeroizing::new(String::from(" ")))] {
            let options = HubOptions {
                bind_addr: Some(String::from("192.0.2.1:0")),
                allow_non_loopback: true,
                bearer_token: token,
                max_requests: None,
            };
            assert!(matches!(
                HubServer::bind(&test_paths(&dir), &options),
                Err(CoreError::ConfigInvalid { .. })
            ));
        }
    }

    #[test]
    fn browser_origin_must_match_scheme_host_and_local_port() {
        let addr = "[::1]:7878".parse().unwrap();
        for host in ["[::1]:7878", "localhost:7878"] {
            assert!(is_local_origin(&format!("http://{host}"), Some(host), addr));
        }
        for origin in [
            "https://[::1]:7878",
            "http://[::1]:7879",
            "http://[::1]:7878.evil.invalid",
        ] {
            assert!(!is_local_origin(origin, Some("[::1]:7878"), addr));
        }
        assert!(!is_local_origin(
            "http://[::1]:7878",
            Some("evil.invalid"),
            addr
        ));
        let remote = "192.0.2.1:7878".parse().unwrap();
        assert!(!is_local_origin(
            "http://localhost:7878",
            Some("localhost:7878"),
            remote
        ));
    }

    #[test]
    fn hub_checks_local_origin_and_json_media_type_before_dispatch() {
        let dir = TempDir::new().unwrap();
        let server = HubServer::bind(
            &test_paths(&dir),
            &HubOptions {
                bind_addr: Some(String::from("127.0.0.1:0")),
                max_requests: Some(14),
                ..HubOptions::default()
            },
        )
        .unwrap();
        let addr = server.local_addr();
        let handle = thread::spawn(move || server.run().unwrap());
        for path in ["/api/rpc", "/mcp"] {
            let post = |host: &str, headers: &str| {
                let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
                send_http(
                    addr,
                    &format!(
                        "POST {path} HTTP/1.1\r\nHost: {host}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    ),
                )
            };
            let host = addr.to_string();
            let json = "Content-Type: Application/JSON; charset=utf-8\r\n";
            let same_origin = format!("Origin: http://{addr}\r\n{json}");
            assert!(post(&host, &same_origin).starts_with("HTTP/1.1 200"));
            assert!(post(&host, json).starts_with("HTTP/1.1 200"));
            let rebound = format!("Origin: http://evil.invalid\r\n{json}");
            assert!(post("evil.invalid", &rebound).starts_with("HTTP/1.1 403"));
            assert!(post(&host, &format!("Origin: null\r\n{json}")).starts_with("HTTP/1.1 403"));
            assert!(post(&host, "").starts_with("HTTP/1.1 415"));
            assert!(post(&host, "Content-Type: text/plain\r\n").starts_with("HTTP/1.1 415"));
            let duplicate = format!("Origin: http://evil.invalid\r\n{same_origin}");
            assert!(post(&host, &duplicate).starts_with("HTTP/1.1 400"));
        }
        assert_eq!(handle.join().unwrap().requests_served, 14);
    }

    #[test]
    fn hub_serves_self_contained_ui_schema_rpc_mcp_and_enforces_auth_and_bounds() {
        assert!(!HUB_HTML.contains("http://"));
        assert!(!HUB_HTML.contains("https://"));

        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        let options = HubOptions {
            bind_addr: Some(String::from("127.0.0.1:0")),
            allow_non_loopback: false,
            bearer_token: Some(Zeroizing::new(String::from("top-secret-token"))),
            max_requests: Some(8),
        };
        let server = HubServer::bind(&paths, &options).unwrap();
        let addr = server.local_addr();
        let handle = thread::spawn(move || server.run().unwrap());

        let html = send_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(html.starts_with("HTTP/1.1 200 OK"));
        assert!(html.contains("xtoolbox Hub"));

        let health = send_http(addr, "GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.contains("\"auth_required\":true"));

        let unauth_rpc = send_http(
            addr,
            "POST /api/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 17\r\n\r\n{\"method\":\"ping\"}",
        );
        assert!(unauth_rpc.starts_with("HTTP/1.1 401 Unauthorized"));

        let schema_resp = send_http(
            addr,
            "GET /api/schema?format=mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-token\r\n\r\n",
        );
        assert!(schema_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(schema_resp.contains(&format!("\"count\":{}", COMMAND_TABLE.len())));

        let rpc_resp = send_http(
            addr,
            "POST /api/rpc HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-token\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"id\":1,\"method\":\"ping\"}",
        );
        assert!(rpc_resp.contains("\"pong\":true"));

        let mcp_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        let mcp_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{mcp_body}",
            mcp_body.len()
        );
        let mcp_resp = send_http(addr, &mcp_req);
        assert!(mcp_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(mcp_resp.contains("xtoolbox_sim_pool_status"));

        let big_hdr = format!(
            "GET /api/health HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(HUB_HEADER_BYTES_MAX + 32)
        );
        let hdr_err = send_http(addr, &big_hdr);
        assert!(hdr_err.starts_with("HTTP/1.1 431"));

        let big_body = format!(
            "POST /api/rpc HTTP/1.1\r\nAuthorization: Bearer top-secret-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            HUB_BODY_BYTES_MAX + 1
        );
        let body_err = send_http(addr, &big_body);
        assert!(body_err.starts_with("HTTP/1.1 413"));

        let report = handle.join().unwrap();
        assert_eq!(report.requests_served, 8);
        assert!(report.auth_enabled);
        assert!(!report.shutdown_requested);
    }
}
