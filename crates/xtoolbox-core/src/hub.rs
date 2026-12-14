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
:root {
  color-scheme:dark; --bg:#1e1f22; --chrome:#25272a; --panel:#2b2d30; --border:#393b40;
  --control:#4d5057; --inset:#18191c; --text:#dfe1e5; --muted:#a8adb7; --selected:#275dc0;
  --accent:#80b0ff; --ok:#7dcf88; --err:#ff8188; --warn:#efbc70;
  --mono:ui-monospace,"JetBrains Mono",SFMono-Regular,Menlo,monospace;
}
* {box-sizing:border-box; min-width:0}
body {margin:0; color:var(--text); background:var(--bg); font:14px/1.5 system-ui,sans-serif;
  overflow-wrap:anywhere; min-height:100dvh; display:flex; flex-direction:column}
header,footer {background:var(--chrome)}
header,nav {border-bottom:1px solid var(--border)}
.wrap {width:min(1152px,100%); margin:auto; padding:0 24px}
.bar,.row,.toolbar {display:flex; align-items:center; gap:8px; flex-wrap:wrap}
.row,.toolbar {justify-content:space-between; gap:12px}
.row {padding:16px 0}
.row + .row {border-top:1px solid var(--border)}
.row:first-child {padding-top:0}
.row:last-child {padding-bottom:0}
.grow {flex:1 1 240px}
.brand {font-size:17px; font-weight:650; letter-spacing:-.4px}
.brand svg {color:var(--accent)}
header .toolbar {padding-block:14px}
nav {background:var(--panel)}
nav .wrap {display:flex; flex-wrap:wrap; gap:0 20px}
button,input,textarea,select {border:1px solid var(--control); border-radius:6px; padding:7px 12px;
  color:inherit; background:var(--inset); font:inherit; max-width:100%}
button {cursor:pointer; font-weight:500; font-size:13px; background:var(--panel)}
button.primary {background:var(--selected); border-color:var(--selected); color:white}
button.danger {color:var(--err)}
button:hover:not(:disabled) {border-color:var(--accent); background:var(--border)}
button.danger:hover {border-color:var(--err)}
button:disabled {opacity:.55; cursor:wait}
:focus-visible {outline:2px solid var(--accent); outline-offset:2px}
nav button {color:var(--muted); border:0; border-radius:0; padding:12px 4px}
nav button[aria-current] {color:var(--text); box-shadow:inset 0 -3px var(--accent)}
input[type=checkbox] {accent-color:var(--accent)}
main.wrap {display:grid; gap:16px; padding-block:24px; margin-block:0 auto}
h1,h2,h3,p,pre,ul {margin:0}
h1 {font-size:22px; letter-spacing:-.5px}
h2 {font-size:16px; margin-bottom:12px}
h3 {font-size:14px; margin:16px 0 8px}
p,ul {margin-top:8px}
ul {padding-left:20px}
.card {padding:20px; border:1px solid var(--border); border-radius:10px; background:var(--panel)}
.grid {display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,360px),1fr)); gap:16px}
.muted,small,th {color:var(--muted)}
small,code,pre,textarea {font-size:13px}
code,pre,textarea {font-family:var(--mono)}
code {user-select:all}
pre,textarea {display:block; width:100%; padding:12px; background:var(--inset);
  margin-top:12px; border-radius:6px; overflow:auto; max-height:360px; tab-size:2}
textarea {resize:vertical}
details {margin-top:8px}
summary {cursor:pointer}
.pill {display:inline-block; border-radius:6px; padding:3px 8px; font-size:12px; font-weight:500;
  background:var(--border); color:var(--muted); font-variant-numeric:tabular-nums}
.ok {color:var(--ok)}
.accent {color:var(--accent)}
.err {color:var(--err)}
.warn {color:var(--warn)}
.pill.ok,.pill.accent,.pill.err,.pill.warn {background:color-mix(in srgb,currentColor 10%,transparent)}
.component {display:grid; grid-template-columns:112px 1fr; gap:12px; align-items:center}
.component strong {font:600 15px var(--mono)}
.scroll {overflow:auto; margin-top:16px}
table {width:100%; border-collapse:collapse; min-width:720px; font-size:13px}
td,th {padding:12px 12px 12px 0; text-align:left; vertical-align:top; border-bottom:1px solid var(--border)}
th {font-weight:500}
td code {display:block; margin-top:4px; font-size:12px}
td .pill {margin:0 4px 4px 0}
footer {position:sticky; bottom:0; border-top:1px solid var(--border); font-size:13px}
#status {padding-block:10px; max-height:20vh; overflow:auto}
#confirm-bar {padding-block:12px; max-height:42vh; overflow:auto}
[hidden] {display:none}
@media(max-width:700px) {
  .wrap {padding-inline:14px}
  .card {padding:14px}
  nav .wrap {gap:0 12px}
  nav button {padding:10px 0}
  .component {grid-template-columns:1fr; gap:6px}
  button {min-height:38px}
  .row .grow {flex-basis:100%}
}
</style>
</head>
<body>
<header>
  <div class="wrap toolbar">
    <div class="bar">
      <div class="bar brand">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor"
             stroke-width="1.8" stroke-linejoin="round" aria-hidden="true">
          <rect x="2" y="7" width="20" height="14" rx="3"/>
          <path d="M8 7V4h8v3M2 12h20M7 10v5m10-5v5"/>
        </svg>
        xtoolbox Hub
      </div>
      <span id="health-pill" class="pill">Connecting</span>
    </div>
    <div class="bar">
      <form class="bar" id="auth" hidden autocomplete="off">
        <input id="token-input" type="password" placeholder="Bearer token" aria-label="Bearer token"
               autocomplete="off" required>
        <button>Unlock</button>
      </form>
      <button id="refresh">Refresh</button>
    </div>
  </div>
</header>
<nav aria-label="Dashboard">
  <div id="tab-bar" class="wrap">
    <button data-tab="tools" aria-current="page">Tools</button>
    <button data-tab="onboarding">Onboarding &amp; USB</button>
    <button data-tab="apple">Apple Store &amp; Upload Preflight</button>
    <button data-tab="sim">Simulators &amp; Pool</button>
    <button data-tab="explorer">RPC &amp; MCP Explorer</button>
  </div>
</nav>
<main id="content" class="wrap"></main>
<footer>
  <div id="confirm-bar" class="wrap toolbar" hidden>
    <strong id="question" class="grow" role="alert"></strong>
    <div class="bar">
      <button class="danger" data-action="confirm">Confirm</button>
      <button data-action="cancel">Cancel</button>
    </div>
  </div>
  <div id="status" class="wrap muted" role="status"></div>
</footer>
<script>

'use strict';
const byId = id => document.getElementById(id);
const content = byId('content');
const confirmBar = byId('confirm-bar');
const phone = {name:'iPhone 17e', device_type:'com.apple.CoreSimulator.SimDeviceType.iPhone-17e'};
const destructive = new Set(['components.rollback', 'sim.erase', 'sim.delete', 'apple.remove']);
const runner = {method:'ping', transport:'rpc', params:'{}', output:'', search:'', category:''};
const upload = {path:'', unsigned:false, report:null};
let token = '';
let tab = 'tools';
let snapshot = null;
let commands = [];
let pending = null;
let updateSummary = '';

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, c => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
  })[c]);
}
function pill(label, tone = '') {
  return `<span class="pill ${esc(tone)}">${esc(label)}</span>`;
}
function button(label, action, target = '', extra = '', style = '') {
  const tone = destructive.has(action) ? 'danger' : style;
  return `<button class="${esc(tone)}" data-action="${esc(action)}" data-target="${esc(target)}"
    data-extra="${esc(extra)}">${esc(label)}</button>`;
}
function card(title, body) {
  return `<section class="card"><h2>${esc(title)}</h2>${body}</section>`;
}
function notice(message) {
  return `<p class="muted">${esc(message)}</p>`;
}
function statusMessage(message, tone = 'muted') {
  byId('status').textContent = message;
  byId('status').className = `wrap ${tone}`;
}
function health(label, tone) {
  byId('health-pill').textContent = label;
  byId('health-pill').className = `pill ${tone}`;
}

async function request(path, payload) {
  const headers = {'Content-Type':'application/json'};
  if (token) headers.Authorization = 'Bearer ' + token;
  const response = await fetch(path, {
    method:payload ? 'POST' : 'GET', headers, body:JSON.stringify(payload), redirect:'error'
  });
  if (response.status === 401) {
    token = '';
    snapshot = null;
    health('Locked', 'warn');
    byId('auth').hidden = false;
    throw new Error('Enter a valid Bearer token to unlock the Hub.');
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || `HTTP ${response.status}`);
  return data;
}
function rpc(method, params = {}) {
  return request('/api/rpc', {protocol:1, id:Date.now(), method, params});
}
function resultOf(response, mcp = false) {
  if (response.error) throw new Error(response.error.message);
  if (!mcp) return response.result;
  if (response.result.isError) throw new Error(response.result.content[0].text);
  return response.result.structuredContent;
}

// An unavailable keyring, USB probe or simulator must not hide unrelated controls.
async function refreshAll() {
  const info = await request('/api/health');
  byId('auth').hidden = !info.auth_required || Boolean(token);
  if (!byId('auth').hidden) throw new Error('Enter a Bearer token to unlock the Hub.');
  const schema = await request('/api/schema');
  const methods = ['status', 'components.list', 'doctor', 'policykit.plan', 'device.usb',
    'apple.list', 'apple.status', 'runtimes.list', 'sim.devices', 'sim.pool.status'];
  const next = {};
  await Promise.all(methods.map(async method => {
    try {
      next[method] = resultOf(await rpc(method)) ?? {error:'No data returned.'};
    } catch (error) {
      next[method] = {error:error.message};
    }
  }));
  if (info.auth_required && !token) throw new Error('Unlock the Hub to continue.');
  commands = schema.commands;
  snapshot = next;
  health(`${info.auth_required ? 'Unlocked' : 'Online'} · v${info.version}`, 'ok');
}

function componentRow(item) {
  const name = item.component;
  const install = item.active === null;
  return `<div class="row">
    <div class="component grow">
      <strong>${esc(name)}</strong>
      <div class="bar">
        ${pill(item.active ? `Active ${item.active}` : 'Not installed', item.active ? 'ok' : '')}
        ${pill(`Previous ${item.previous || 'none'}`)}
        ${item.pinned ? pill(`Pinned ${item.pinned}`, 'accent') : ''}
      </div>
    </div>
    <div class="bar">
      ${item.pinned ? button('Unpin', 'components.pin', name) : ''}
      ${item.rollback_available ? button('Rollback', 'components.rollback', name)
        : button('Check Rollback', 'components.rollback_plan', name)}
      ${install ? button('Install', 'components.install', name) : button('Update', 'components.update', name)}
    </div>
  </div>`;
}
function toolsView() {
  const list = snapshot['components.list'];
  if (list.error) return card('Managed Components', notice(list.error));
  return `<div class="toolbar">
    <div class="bar"><h1>Managed Components</h1>${pill(list.channel, 'accent')}</div>
    <div class="bar">${button('Check Updates', 'components.update_check')}
      ${button('Update All', 'components.update', '', '', 'primary')}</div>
  </div>
  ${updateSummary ? notice(updateSummary) : ''}
  <section class="card">${list.components.map(componentRow).join('')}</section>`;
}
function enginePlan(plan) {
  if (plan.error) return notice(plan.error);
  const line = (label, args) => `<p class="muted">${esc(label)}</p>
    <code>${esc(args.join(' ') || 'Unavailable on this host')}</code>`;
  return `<h3>PolicyKit 1-Click Engine Plan</h3>
    ${line('Desktop · pkexec', plan.pkexec_argv)}
    ${line('Terminal · sudo', plan.cli_sudo_argv)}`;
}
function diagnostics(report) {
  if (report.error) return notice(report.error);
  return report.checks.map(check => `<div class="row">
    <div class="grow"><strong>${esc(check.id)}</strong> · ${esc(check.summary)}
      ${check.detail ? `<details class="muted"><summary>Details</summary>${esc(check.detail)}</details>` : ''}
    </div>
    ${pill(check.status, check.status === 'ok' ? 'ok' : check.status === 'warn' ? 'warn' : 'err')}
  </div>`).join('');
}
function onboardingView() {
  const usb = snapshot['device.usb'];
  const status = snapshot.status;
  const engine = `<div class="bar">
    ${pill(status.container_engine || 'No engine selected', 'accent')}
    ${button('Use Podman', 'engine.set', 'podman')}
    ${button('Use Docker', 'engine.set', 'docker')}
  </div>${status.error ? notice(status.error) : ''}${enginePlan(snapshot['policykit.plan'])}`;
  const readiness = usb.error ? notice(usb.error) : `
    ${pill(usb.usbmuxd_ready ? 'usbmuxd detected' : 'usbmuxd missing', usb.usbmuxd_ready ? 'ok' : 'warn')}
    <p>Socket · <code>${esc(usb.usbmuxd_socket || 'Not detected')}</code></p>
    <ul>${usb.notes.map(note => `<li>${esc(note)}</li>`).join('')}</ul>`;
  return `<h1>Onboarding &amp; USB</h1><div class="grid">
    ${card('Container Engine', engine)}${card('USB Device Readiness', readiness)}
  </div>${card('Host Diagnostics', diagnostics(snapshot.doctor))}`;
}

function humanBytes(bytes) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let index = 0;
  while (bytes >= 1024 && index < units.length - 1) {
    bytes /= 1024;
    index++;
  }
  return `${bytes.toFixed(index ? 1 : 0)} ${units[index]}`;
}
function artifactRow(artifact) {
  const refs = artifact.references;
  const removable = Array.isArray(refs) && refs.length === 0;
  return `<div class="row">
    <div class="grow">
      <strong>${esc(artifact.original_filename)}</strong>
      <p class="muted">${esc(artifact.kind)} · ${esc(artifact.version || 'Unknown version')} ·
        ${esc(humanBytes(artifact.bytes))} · <code>${esc(artifact.sha256.slice(0,12))}</code></p>
      <small>References · ${esc(Array.isArray(refs) ? refs.join(', ') || 'None' : 'Unknown')}</small>
    </div>
    ${removable ? button('Remove', 'apple.remove', artifact.sha256) : pill('Protected', 'accent')}
  </div>`;
}
function accountStatus(account) {
  if (account.error) return notice(account.error);
  const backend = account.macos_keychain ? 'macOS Keychain'
    : account.dbus_secret_service ? 'D-Bus Secret Service' : 'No supported backend';
  return `<div class="bar">
    ${pill(account.keyring_available ? 'Keyring available' : 'Keyring unavailable',
      account.keyring_available ? 'ok' : 'warn')} ${esc(backend)}
  </div>`;
}
function preflightResult({ipa, auth}) {
  const ready = (name, flag) => pill(`${name} · ${flag ? 'Ready' : 'Not ready'}`, flag ? 'ok' : 'warn');
  return `<h3>${esc(ipa.file_name)} · ${esc(humanBytes(ipa.file_size))}</h3>
    <code>${esc(ipa.bundle_id)}</code> · ${esc(ipa.platform)} ${esc(ipa.short_version)}
    (build ${esc(ipa.bundle_version)})
    <p class="bar">${pill(ipa.has_code_signature ? 'Signature present' : 'No signature')}
      ${pill(ipa.has_mobileprovision ? 'Profile present' : 'No profile')}</p>
    <h3>Credential presence on the host</h3>
    <div class="bar">${ready('Team API', auth.v1_team_ready)}
      ${ready('Individual API', auth.v1_individual_ready)}${ready('iris', auth.iris_ready)}</div>`;
}
function appleView() {
  const artifacts = snapshot['apple.list'];
  const account = `${accountStatus(snapshot['apple.status'])}
    <h3>Terminal commands</h3>
    <pre>xtoolbox apple login\nxtoolbox apple import &lt;file&gt;\nxtoolbox upload &lt;ipa&gt;</pre>`;
  const form = `<p class="muted">Dry run on the Hub host. No upload or sign-in.</p>
    <p class="bar"><input class="grow" id="ipa" aria-label="Local IPA path" placeholder="/path/to/App.ipa"
      value="${esc(upload.path)}" autocomplete="off"></p>
    <p class="toolbar"><label><input id="unsigned" type="checkbox" ${upload.unsigned ? 'checked' : ''}>
      Allow Unsigned</label>${button('Run Preflight', 'upload.preflight', '', '', 'primary')}</p>
    <div id="report">${upload.report ? preflightResult(upload.report) : ''}</div>`;
  return `<h1>Apple Store &amp; Upload Preflight</h1>
    <div class="grid">${card('Apple Account & Keyring Status', account)}${card('Upload Preflight', form)}</div>
    ${card('Apple Artifact Store', artifacts.error ? notice(artifacts.error)
      : artifacts.map(artifactRow).join('') || notice('No Apple Artifacts imported.'))}`;
}

function deviceRow({name, udid, state}) {
  const booted = state === 'Booted';
  const standby = state === 'Standby';
  const action = (label, method, extra) => button(label, method, udid, extra);
  const actions = booted || standby
    ? (booted ? action('Open Viewer', 'sim.viewer') + action('Standby', 'sim.standby')
      : action('Resume', 'sim.boot', 'resume')) + action('Shutdown', 'sim.shutdown')
    : action('Boot', 'sim.boot') + action('Prewarm', 'sim.prewarm')
      + action('Erase', 'sim.erase') + action('Delete', 'sim.delete');
  return `<div class="row">
    <div class="grow">
      <div class="bar"><strong>${esc(name)}</strong>${pill(state, booted ? 'ok' : standby ? 'accent' : '')}</div>
      <code class="muted">${esc(udid)}</code>
    </div>
    <div class="bar">${actions}</div>
  </div>`;
}
function devicesView(result) {
  const groups = result.devices;
  const invalid = () => notice(result.error || 'Could not read the simulator device list.');
  if (!groups || typeof groups !== 'object' || Array.isArray(groups)) return invalid();
  let html = '';
  for (const [runtime, devices] of Object.entries(groups)) {
    if (!Array.isArray(devices) || devices.some(d => typeof d?.udid !== 'string' || !d.udid)) {
      return invalid();
    }
    if (devices.length) html += `<h3 class="muted">${esc(runtime)}</h3>${devices.map(deviceRow).join('')}`;
  }
  return html || notice('No simulator devices. Create an iPhone 17e to get started.');
}
function simulatorsView() {
  const runtimes = snapshot['runtimes.list'];
  const pool = snapshot['sim.pool.status'];
  const prepared = runtimes.error ? notice(runtimes.error)
    : runtimes.map(r => pill(`iOS ${r.version} · ${r.id}`, 'accent')).join(' ') || notice('No prepared runtimes.');
  const counts = Number.isInteger(pool.available) && Number.isInteger(pool.leased)
    ? `${pill(`${pool.available} available`, 'ok')} ${pill(`${pool.leased} leased`)}`
    : notice(pool.error || 'Pool status unavailable.');
  return `<div class="toolbar"><h1>Simulators &amp; Pool</h1>
    ${button('New iPhone 17e', 'sim.create', '', '', 'primary')}</div>
    <div class="grid">${card('Prepared Runtimes', prepared)}${card('Stage G Pool', counts)}</div>
    ${card('Devices', devicesView(snapshot['sim.devices']))}`;
}

// Leave optional filters and paths absent so a sample never narrows a query by accident.
function template(command) {
  const {properties, required = []} = command.params_schema;
  const examples = {
    ...phone, component:'xtool', device:'<device-udid>', bundle_id:'com.example.App',
    url:'example:demo', variable:'HOME', ipa_path:'App.ipa', app_path:'App.app',
    report_path:'Crash.ips', output_path:'Screenshot.png', sha256:'0'.repeat(64),
    path:command.id === 'apple.import' ? 'Xcode.xip' : 'App.app'
  };
  const params = {};
  for (const [key, property] of Object.entries(properties)) {
    if (property.type === 'boolean') {
      params[key] = ['dry_run', 'check', 'unset'].includes(key);
    } else if (required.includes(key)) {
      params[key] = examples[key] ?? property.enum?.[0] ?? `<${key}>`;
    } else if (property.type === 'array') {
      params[key] = [];
    }
  }
  if (command.id === 'sim.keychain') params.cert_path = 'certificate.cer';
  return JSON.stringify(params, null, 2);
}
function commandRows() {
  const search = runner.search.toLowerCase().trim();
  const rows = commands.filter(c => (!runner.category || c.category === runner.category)
    && [c.id, c.category, c.mcp_tool, c.summary, c.cli_command].join(' ').toLowerCase().includes(search));
  // The MCP descriptor derives both readOnlyHint and idempotentHint from read_only.
  return rows.map(c => `<tr>
    <td><strong>${esc(c.id)}</strong><code class="muted">${esc(c.mcp_tool)}</code></td>
    <td>${esc(c.category)}</td>
    <td>${c.read_only ? pill('readOnly', 'ok') + pill('idempotent', 'accent') : ''}
      ${c.destructive ? pill('destructive', 'err') : ''}${!c.destructive && !c.read_only ? pill('write') : ''}</td>
    <td>${esc(c.summary)}<code class="muted">${esc(c.cli_command)}</code></td>
  </tr>`).join('') || '<tr><td colspan="4">No matching commands.</td></tr>';
}
function option(value, label, current) {
  return `<option value="${esc(value)}" ${current === value ? 'selected' : ''}>${esc(label)}</option>`;
}
function surface() {
  const categories = [...new Set(commands.map(c => c.category))];
  return card(`Command Surface (${commands.length})`, `
    <div class="bar">
      <input id="search" class="grow" type="search" placeholder="Search commands, tools or CLI usage"
        aria-label="Search commands" value="${esc(runner.search)}">
      <select id="category" aria-label="Category"><option value="">All categories</option>
        ${categories.map(c => option(c, c, runner.category)).join('')}</select>
    </div>
    <div class="scroll">
      <table>
        <thead><tr><th>Command / MCP tool</th><th>Category</th><th>Annotations</th><th>Summary / CLI</th></tr></thead>
        <tbody id="commands">${commandRows()}</tbody>
      </table>
    </div>`);
}
function clientSetup() {
  const copyLine = (label, value) => `<div class="row"><div class="grow">
      <small>${esc(label)}</small><br><code>${esc(value)}</code></div>
    ${button('Copy', 'copy', value)}</div>`;
  return card('MCP Client Setup', copyLine('Print the stdio configuration', 'xtoolbox mcp --print-config')
    + copyLine('Streamable HTTP', window.location.origin + '/mcp'));
}
function explorerView() {
  const run = `<div class="bar">
    <select id="transport" aria-label="Transport">
      ${option('rpc', 'POST /api/rpc', runner.transport)}
      ${option('mcp', 'POST /mcp · tools/call', runner.transport)}
    </select>
    <select id="method" class="grow" aria-label="Command">
      ${commands.map(c => option(c.rpc_method, c.id, runner.method)).join('')}
    </select>
    ${button('Run Command', 'run', '', '', 'primary')}
  </div>
  <p class="muted">Edit the JSON parameters before running. Calls are live. Keep credentials out of this panel.</p>
  <textarea id="params" aria-label="JSON parameters" rows="5" spellcheck="false">${esc(runner.params)}</textarea>
  <pre id="output" tabindex="0">${esc(runner.output || 'Ready to run.')}</pre>`;
  return `<h1>RPC &amp; MCP Explorer</h1>${clientSetup()}${card('RPC & MCP Runner', run)}${surface()}`;
}
function render() {
  const views = {tools:toolsView, onboarding:onboardingView, apple:appleView,
    sim:simulatorsView, explorer:explorerView};
  content.innerHTML = snapshot ? views[tab]() : '';
}

function paramsFor(action, target, extra) {
  switch (action) {
    case 'engine.set': return {engine:target};
    case 'components.pin': return {component:target, unset:true};
    case 'apple.remove': return {sha256:target};
    case 'upload.preflight': {
      const path = upload.path.trim();
      if (!/\.ipa$/i.test(path)) throw new Error('Enter a local .ipa path.');
      return {ipa_path:path, allow_unsigned:upload.unsigned};
    }
    case 'sim.create': {
      const runtime = snapshot['runtimes.list'][0]?.id;
      return runtime ? {...phone, runtime} : phone;
    }
    default:
      if (!target) return {};
      if (action.startsWith('components.')) return {component:target};
      return extra === 'resume' ? {device:target, fresh:false} : {device:target};
  }
}
function runnerParams() {
  let value;
  try {
    value = JSON.parse(runner.params);
  } catch {
    throw new Error('Enter valid JSON parameters.');
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Parameters must be a JSON object.');
  }
  return value;
}
function prepare(button) {
  const {action, target, extra} = button.dataset;
  const exploring = action === 'run';
  const method = exploring ? runner.method : action;
  const command = commands.find(c => c.rpc_method === method);
  if (!command) throw new Error('Command unavailable. Refresh the Hub.');
  const params = exploring ? runnerParams() : paramsFor(action, target, extra);
  const call = {command, params, exploring};
  if (command.destructive || destructive.has(method) || params.move_source === true) {
    pending = {call, button};
    const subject = params.device || params.component || params.sha256 || params.path || params.pair_udid;
    byId('question').textContent = subject ? `Confirm ${method} for ${subject}?` : `Confirm ${method}?`;
    confirmBar.hidden = false;
    content.inert = true;
    confirmBar.querySelector('[data-action="cancel"]').focus();
    statusMessage('Review the target before confirming.', 'warn');
  } else {
    execute(call);
  }
}
function dismiss() {
  confirmBar.hidden = true;
  content.inert = false;
  pending?.button.focus();
  pending = null;
}
function summarizeUpdates(plan) {
  if (!Array.isArray(plan.updates)) return 'No cached Manifest for this channel. Run xtoolbox update --check.';
  const available = plan.updates.filter(entry => entry.update_available);
  const pinned = plan.updates.filter(entry => entry.skipped_due_to_pin);
  const label = available.length === 1 ? 'update' : 'updates';
  return `Cached Manifest · ${available.length} ${label} available · ${pinned.length} skipped due to pins`;
}
async function execute({command, params, exploring}) {
  const method = command.rpc_method;
  const mcp = exploring && runner.transport === 'mcp';
  await busy(`Running ${method}…`, async () => {
    if (exploring) runner.output = '';
    if (method === 'upload.preflight' && !exploring) upload.report = null;
    if (method === 'components.update_check') updateSummary = '';
    const response = mcp
      ? await request('/mcp', {jsonrpc:'2.0', id:Date.now(), method:'tools/call',
          params:{name:command.mcp_tool, arguments:params}})
      : await rpc(method, params);
    if (exploring) runner.output = JSON.stringify(response, null, 2);
    const result = resultOf(response, mcp);
    if (method === 'shutdown') {
      health('Stopped', 'warn');
      token = '';
    } else if (method === 'components.update_check') {
      updateSummary = summarizeUpdates(result);
    } else if (method === 'components.rollback_plan') {
      return result.can_rollback ? `Rollback available · ${result.previous}` : result.reason;
    } else if (method === 'upload.preflight' && !exploring) {
      upload.report = result;
    } else if (!command.read_only) {
      updateSummary = '';
      try {
        await refreshAll();
      } catch {
        snapshot = null;
        health('Disconnected', 'warn');
        throw new Error(`${method} completed. Refresh to reconnect.`);
      }
    }
    return `${method} completed.`;
  });
}
async function busy(message, operation) {
  if (content.inert) return;
  content.inert = true;
  document.querySelectorAll('header button, nav button').forEach(b => b.disabled = true);
  statusMessage(message, 'accent');
  try {
    const summary = await operation();
    statusMessage(summary, 'ok');
  } catch (error) {
    statusMessage(error.message, 'err');
  } finally {
    content.inert = false;
    document.querySelectorAll('header button, nav button').forEach(b => b.disabled = false);
    render();
  }
}
function reloadDashboard() {
  dismiss();
  busy('Refreshing Toolbox state…', async () => {
    try {
      await refreshAll();
      return 'Dashboard refreshed.';
    } catch (error) {
      snapshot = null;
      health(byId('auth').hidden ? 'Disconnected' : 'Locked', 'warn');
      throw error;
    }
  });
}

byId('auth').addEventListener('submit', event => {
  event.preventDefault();
  token = byId('token-input').value.trim();
  byId('token-input').value = '';
  reloadDashboard();
});
byId('refresh').addEventListener('click', reloadDashboard);
byId('tab-bar').addEventListener('click', event => {
  const button = event.target.closest('[data-tab]');
  if (!button) return;
  if (pending) {
    dismiss();
    statusMessage('Cancelled.');
  }
  byId('tab-bar').querySelector('[aria-current]').removeAttribute('aria-current');
  button.setAttribute('aria-current', 'page');
  tab = button.dataset.tab;
  render();
});
content.addEventListener('input', event => {
  const {id, value} = event.target;
  if (id === 'ipa' || id === 'unsigned') {
    upload.path = byId('ipa').value;
    upload.unsigned = byId('unsigned').checked;
    upload.report = null;
    byId('report').replaceChildren();
  } else if (id === 'search' || id === 'category') {
    runner[id] = value;
    byId('commands').innerHTML = commandRows();
  } else if (id === 'method') {
    runner.method = value;
    runner.params = template(commands.find(c => c.rpc_method === value));
    byId('params').value = runner.params;
    runner.output = '';
    byId('output').textContent = 'Ready to run.';
  } else if (id === 'params' || id === 'transport') {
    runner[id] = value;
  }
});
content.addEventListener('click', async event => {
  const button = event.target.closest('button[data-action]');
  if (!button || content.inert) return;
  if (button.dataset.action === 'copy') {
    try {
      await navigator.clipboard.writeText(button.dataset.target);
      statusMessage('Copied to clipboard.', 'ok');
    } catch {
      statusMessage('Clipboard unavailable. Select the command or URL to copy it.', 'warn');
    }
    return;
  }
  try {
    prepare(button);
  } catch (error) {
    statusMessage(error.message, 'err');
  }
});
confirmBar.addEventListener('click', event => {
  const button = event.target.closest('button[data-action]');
  if (!button || !pending) return;
  const {call} = pending;
  dismiss();
  if (button.dataset.action === 'confirm') execute(call);
  else statusMessage('Cancelled.');
});
document.addEventListener('keydown', event => {
  if (pending && event.key === 'Escape') {
    dismiss();
    statusMessage('Cancelled.');
  }
});
reloadDashboard();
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
    fn dashboard_keeps_credentials_in_memory_and_delegates_actions() {
        for forbidden in ["localStorage", "sessionStorage", "onclick=", "onsubmit="] {
            assert!(!HUB_HTML.contains(forbidden), "{forbidden}");
        }
        for hook in [
            "upload.preflight",
            "apple.status",
            "device.usb",
            "sim.viewer",
            "components.rollback",
            "apple.remove",
            "sim.erase",
            "sim.delete",
            "window.location.origin + '/mcp'",
            "tools/call",
            "data-action",
            "data-target",
            "data-extra",
            "confirm-bar",
        ] {
            assert!(HUB_HTML.contains(hook), "{hook}");
        }
    }

    #[test]
    fn authenticated_hub_reports_readiness_over_rpc_and_mcp() {
        let dir = TempDir::new().unwrap();
        let options = HubOptions {
            bind_addr: Some(String::from("127.0.0.1:0")),
            bearer_token: Some(Zeroizing::new(String::from("test-hub-token"))),
            max_requests: Some(3),
            ..HubOptions::default()
        };
        let server = HubServer::bind(&test_paths(&dir), &options).unwrap();
        let addr = server.local_addr();
        let handle = thread::spawn(move || server.run().unwrap());
        let post = |path: &str, body: serde_json::Value| {
            let body = body.to_string();
            let request = format!(
                "POST {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n\
                 Authorization: Bearer test-hub-token\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let response = send_http(addr, &request);
            assert!(response.starts_with("HTTP/1.1 200 OK"));
            assert!(!response.contains("test-hub-token"));
            serde_json::from_str::<serde_json::Value>(response.split_once("\r\n\r\n").unwrap().1)
                .unwrap()
        };
        let rpc = |method: &str| {
            post(
                "/api/rpc",
                serde_json::json!({"protocol":1,"id":1,"method":method,"params":{}}),
            )
        };
        let apple = rpc("apple.status");
        assert_eq!(apple["ok"], true);
        assert!(apple["result"]["keyring_available"].is_boolean());
        assert_eq!(apple["result"]["account_supplied"], false);
        let usb = rpc("device.usb");
        assert_eq!(usb["ok"], true);
        assert_eq!(usb["result"]["transport"], "usb");
        assert!(usb["result"]["usbmuxd_ready"].is_boolean());
        let mcp = post(
            "/mcp",
            serde_json::json!({
                "jsonrpc":"2.0", "id":2, "method":"tools/call",
                "params":{"name":"xtoolbox_apple_status","arguments":{}}
            }),
        );
        assert_eq!(mcp["result"]["isError"], false);
        assert!(mcp["result"]["structuredContent"]["keyring_available"].is_boolean());
        assert_eq!(handle.join().unwrap().requests_served, 3);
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
