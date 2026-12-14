//! Pure-Rust JSON-RPC 2.0 local Model Context Protocol (MCP) server (`xtoolbox mcp`).
//!
//! Tool definitions are generated 100% from [`crate::command_schema::COMMAND_TABLE`]
//! and `tools/call` routes directly through [`crate::rpc::dispatch_rpc_request`]
//! with zero duplicated business logic.

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};

use crate::CoreError;
use crate::command_schema::{COMMAND_TABLE, descriptor_to_mcp_tool_json, find_by_mcp_tool};
use crate::paths::ToolboxPaths;
use crate::rpc::{RPC_PROTOCOL_VERSION, RPC_REQUEST_BYTES_MAX, RpcRequest, dispatch_rpc_request};
use crate::{PRODUCT_NAME, TOOLBOX_VERSION};

/// Supported MCP JSON-RPC protocol revision advertised on `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Maximum accepted single-line NDJSON MCP request size (64 KiB).
pub const MCP_LINE_BYTES_MAX: usize = RPC_REQUEST_BYTES_MAX;

const JSONRPC_PARSE_ERROR: i64 = -32_700;
const JSONRPC_INVALID_REQUEST: i64 = -32_600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32_601;
const JSONRPC_INVALID_PARAMS: i64 = -32_602;
const JSONRPC_INTERNAL_ERROR: i64 = -32_603;

/// Result of handling one JSON-RPC 2.0 MCP message frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpOutcome {
    /// Serialized JSON-RPC 2.0 response (`None` for notifications).
    pub response: Option<serde_json::Value>,
    /// `true` when `tools/call` executed `shutdown`.
    pub should_shutdown: bool,
}

/// Summary metrics emitted when [`serve_mcp_stdio`] exits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServeReport {
    /// Total non-empty NDJSON frames processed.
    pub messages_processed: u64,
    /// Total JSON-RPC 2.0 response frames emitted.
    pub responses_emitted: u64,
    /// `true` when `xtoolbox_shutdown` ended the loop.
    pub shutdown_requested: bool,
}

/// Dispatches one JSON-RPC 2.0 MCP message string against `paths`.
#[must_use]
pub fn handle_mcp_message(paths: &ToolboxPaths, raw: &str) -> McpOutcome {
    let value: serde_json::Value = match serde_json::from_str(raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            return McpOutcome {
                response: Some(mcp_error(
                    &serde_json::Value::Null,
                    JSONRPC_PARSE_ERROR,
                    &format!("malformed JSON-RPC payload: {err}"),
                )),
                should_shutdown: false,
            };
        }
    };
    let Some(obj) = value.as_object() else {
        return McpOutcome {
            response: Some(mcp_error(
                &serde_json::Value::Null,
                JSONRPC_INVALID_REQUEST,
                "JSON-RPC message must be an object",
            )),
            should_shutdown: false,
        };
    };

    let id = obj.get("id").cloned();
    if id.as_ref().is_some_and(|id| !crate::rpc_ext::safe_id(id)) {
        return McpOutcome {
            response: Some(mcp_error(
                &serde_json::Value::Null,
                JSONRPC_INVALID_REQUEST,
                "invalid request id",
            )),
            should_shutdown: false,
        };
    }
    if obj.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
        return McpOutcome {
            response: Some(mcp_error(
                id.as_ref().unwrap_or(&serde_json::Value::Null),
                JSONRPC_INVALID_REQUEST,
                "missing or unsupported 'jsonrpc' version (expected '2.0')",
            )),
            should_shutdown: false,
        };
    }

    let Some(method) = obj.get("method").and_then(serde_json::Value::as_str) else {
        return McpOutcome {
            response: Some(mcp_error(
                id.as_ref().unwrap_or(&serde_json::Value::Null),
                JSONRPC_INVALID_REQUEST,
                "missing string 'method' field",
            )),
            should_shutdown: false,
        };
    };
    let params = obj
        .get("params")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    dispatch_mcp_method(paths, id, method, &params)
}

fn dispatch_mcp_method(
    paths: &ToolboxPaths,
    id: Option<serde_json::Value>,
    method: &str,
    params: &serde_json::Value,
) -> McpOutcome {
    if method == "notifications/initialized" || method.starts_with("notifications/") {
        return McpOutcome {
            response: id
                .as_ref()
                .map(|req_id| mcp_result(req_id, &serde_json::json!({}))),
            should_shutdown: false,
        };
    }
    let Some(req_id) = id else {
        return McpOutcome {
            response: None,
            should_shutdown: false,
        };
    };

    match method {
        "initialize" => McpOutcome {
            response: Some(mcp_result(&req_id, &build_initialize_result(params))),
            should_shutdown: false,
        },
        "ping" => McpOutcome {
            response: Some(mcp_result(&req_id, &serde_json::json!({}))),
            should_shutdown: false,
        },
        "tools/list" => McpOutcome {
            response: Some(mcp_result(&req_id, &build_tools_list())),
            should_shutdown: false,
        },
        "tools/call" => handle_tools_call(paths, &req_id, params),
        _ => McpOutcome {
            response: Some(mcp_error(
                &req_id,
                JSONRPC_METHOD_NOT_FOUND,
                "unknown MCP method",
            )),
            should_shutdown: false,
        },
    }
}

fn build_initialize_result(params: &serde_json::Value) -> serde_json::Value {
    let requested = params
        .get("protocolVersion")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(MCP_PROTOCOL_VERSION);
    let negotiated = match requested {
        "2024-11-05" => "2024-11-05",
        _ => MCP_PROTOCOL_VERSION,
    };
    serde_json::json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": {
                "listChanged": false
            }
        },
        "serverInfo": {
            "name": PRODUCT_NAME,
            "version": TOOLBOX_VERSION,
        }
    })
}

fn build_tools_list() -> serde_json::Value {
    let tools: Vec<serde_json::Value> = COMMAND_TABLE
        .iter()
        .map(descriptor_to_mcp_tool_json)
        .collect();
    serde_json::json!({ "tools": tools })
}

fn handle_tools_call(
    paths: &ToolboxPaths,
    req_id: &serde_json::Value,
    params: &serde_json::Value,
) -> McpOutcome {
    let Some(tool_name) = params
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return McpOutcome {
            response: Some(mcp_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                "tools/call requires non-empty string 'name'",
            )),
            should_shutdown: false,
        };
    };

    let Some(desc) = find_by_mcp_tool(tool_name) else {
        return McpOutcome {
            response: Some(mcp_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                "unknown MCP tool",
            )),
            should_shutdown: false,
        };
    };

    let arguments = match params.get("arguments") {
        None | Some(serde_json::Value::Null) => serde_json::json!({}),
        Some(val) if val.is_object() => val.clone(),
        Some(_) => {
            return McpOutcome {
                response: Some(mcp_error(
                    req_id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call 'arguments' must be a JSON object",
                )),
                should_shutdown: false,
            };
        }
    };

    let rpc_req = RpcRequest {
        protocol: Some(RPC_PROTOCOL_VERSION),
        id: req_id.clone(),
        method: desc.rpc_method.to_owned(),
        params: arguments,
    };
    let Ok(encoded_req) = serde_json::to_string(&rpc_req) else {
        return McpOutcome {
            response: Some(mcp_error(
                req_id,
                JSONRPC_INTERNAL_ERROR,
                "failed to encode internal RPC request",
            )),
            should_shutdown: false,
        };
    };
    let (rpc_resp, should_shutdown) = dispatch_rpc_request(paths, &encoded_req);
    let call_result = format_tool_call_result(&rpc_resp);
    McpOutcome {
        response: Some(mcp_result(req_id, &call_result)),
        should_shutdown,
    }
}

fn format_tool_call_result(rpc_resp: &crate::rpc::RpcResponse) -> serde_json::Value {
    if rpc_resp.ok {
        let payload = rpc_resp.result.clone().unwrap_or(serde_json::Value::Null);
        let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| String::from("{}"));
        serde_json::json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": payload,
            "isError": false,
        })
    } else {
        let msg = rpc_resp.error.as_ref().map_or_else(
            || String::from("RPC call failed"),
            |err| format!("{}: {}", err.code, err.message),
        );
        serde_json::json!({
            "content": [{ "type": "text", "text": msg }],
            "isError": true,
        })
    }
}

fn mcp_result(id: &serde_json::Value, result: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn mcp_error(id: &serde_json::Value, code: i64, message: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
}

/// Runs the bounded NDJSON stdio MCP loop over generic `reader` and `writer`.
///
/// # Errors
///
/// Returns [`CoreError::Io`] on stream read/write failures or [`CoreError::Json`]
/// if an outgoing JSON-RPC frame cannot be serialized.
pub fn serve_mcp_stdio<R: BufRead + ?Sized, W: Write + ?Sized>(
    paths: &ToolboxPaths,
    reader: &mut R,
    writer: &mut W,
    max_requests: Option<u64>,
) -> Result<McpServeReport, CoreError> {
    let mut messages_processed = 0_u64;
    let mut responses_emitted = 0_u64;
    let mut shutdown_requested = false;

    loop {
        if max_requests.is_some_and(|cap| messages_processed >= cap) {
            break;
        }
        let Some(line_res) = read_bounded_ndjson_line(reader, MCP_LINE_BYTES_MAX)? else {
            break;
        };
        let outcome = match line_res {
            LineRead::Text(line) if line.trim().is_empty() => continue,
            LineRead::Text(line) => handle_mcp_message(paths, line.trim()),
            LineRead::TooLong => McpOutcome {
                response: Some(mcp_error(
                    &serde_json::Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    &format!("MCP request exceeds {MCP_LINE_BYTES_MAX} byte limit"),
                )),
                should_shutdown: false,
            },
        };

        messages_processed = messages_processed.saturating_add(1);
        if let Some(resp) = outcome.response {
            write_ndjson_line(writer, &resp)?;
            responses_emitted = responses_emitted.saturating_add(1);
        }
        if outcome.should_shutdown {
            shutdown_requested = true;
            break;
        }
    }

    Ok(McpServeReport {
        messages_processed,
        responses_emitted,
        shutdown_requested,
    })
}

fn write_ndjson_line<W: Write + ?Sized>(
    writer: &mut W,
    value: &serde_json::Value,
) -> Result<(), CoreError> {
    let mut bytes = serde_json::to_vec(value).map_err(|err| CoreError::Json {
        context: "encode MCP response",
        message: err.to_string(),
    })?;
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .and_then(|()| writer.flush())
        .map_err(|err| CoreError::Io {
            operation: "write MCP response",
            path: std::path::PathBuf::from("mcp-stdio"),
            message: err.to_string(),
        })
}

enum LineRead {
    Text(String),
    TooLong,
}

fn read_bounded_ndjson_line<R: BufRead + ?Sized>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<LineRead>, CoreError> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().map_err(|err| CoreError::Io {
            operation: "read MCP request",
            path: std::path::PathBuf::from("mcp-stdio"),
            message: err.to_string(),
        })?;
        if available.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos.saturating_add(1);
            if !oversized && buf.len().saturating_add(chunk_len) <= max_bytes {
                buf.extend_from_slice(available.get(..chunk_len).unwrap_or(&[]));
            } else {
                oversized = true;
            }
            reader.consume(chunk_len);
            break;
        }
        let avail_len = available.len();
        if !oversized && buf.len().saturating_add(avail_len) <= max_bytes {
            buf.extend_from_slice(available);
        } else {
            oversized = true;
        }
        reader.consume(avail_len);
    }

    if oversized {
        return Ok(Some(LineRead::TooLong));
    }
    match String::from_utf8(buf) {
        Ok(text) => Ok(Some(LineRead::Text(text))),
        Err(_) => Ok(Some(LineRead::Text(String::from("{")))),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tempfile::TempDir;

    use crate::paths::EnvSnapshot;

    use super::*;

    fn test_paths(dir: &TempDir) -> ToolboxPaths {
        ToolboxPaths::resolve(&EnvSnapshot {
            xtoolbox_home: Some(dir.path().to_path_buf()),
            ..EnvSnapshot::default()
        })
        .unwrap()
    }

    #[test]
    fn mcp_stdio_handles_initialize_notification_tools_list_and_call() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"xtoolbox_engine_plan","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"xtoolbox_shutdown","arguments":{}}}"#,
            "\n",
        );

        let mut reader = Cursor::new(input.as_bytes());
        let mut output = Vec::new();
        let report = serve_mcp_stdio(&paths, &mut reader, &mut output, None).unwrap();
        assert_eq!(report.messages_processed, 6);
        assert_eq!(report.responses_emitted, 5);
        assert!(report.shutdown_requested);

        let text = String::from_utf8(output).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(lines[1]["id"], 2);
        assert_eq!(lines[1]["result"], serde_json::json!({}));
        assert_eq!(lines[2]["id"], 3);
        assert_eq!(
            lines[2]["result"]["tools"].as_array().unwrap().len(),
            COMMAND_TABLE.len()
        );
        assert_eq!(lines[3]["id"], 4);
        assert_eq!(lines[3]["result"]["isError"], false);
        assert_eq!(
            lines[3]["result"]["structuredContent"]["polkit_action"],
            "dev.stackflip.xsim.install-engine"
        );
        assert_eq!(lines[4]["id"], 5);
        assert_eq!(
            lines[4]["result"]["structuredContent"]["shutting_down"],
            true
        );
    }

    #[test]
    fn mcp_rejects_unknown_tools_bad_json_and_oversized_lines() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);

        let bad_tool = handle_mcp_message(
            &paths,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"nonexistent_tool"}}"#,
        );
        assert_eq!(
            bad_tool.response.unwrap()["error"]["code"],
            JSONRPC_INVALID_PARAMS
        );

        let bad_args = handle_mcp_message(
            &paths,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"xtoolbox_sim_boot","arguments":{}}}"#,
        );
        let resp = bad_args.response.unwrap();
        assert_eq!(resp["result"]["isError"], true);

        let parse_err = handle_mcp_message(&paths, "{not-json");
        assert_eq!(
            parse_err.response.unwrap()["error"]["code"],
            JSONRPC_PARSE_ERROR
        );

        let huge_line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
            "a".repeat(MCP_LINE_BYTES_MAX + 64)
        );
        let mut reader = Cursor::new(huge_line.as_bytes());
        let mut output = Vec::new();
        let report = serve_mcp_stdio(&paths, &mut reader, &mut output, Some(1)).unwrap();
        assert_eq!(report.messages_processed, 1);
        let parsed: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(parsed["error"]["code"], JSONRPC_INVALID_REQUEST);
    }

    #[test]
    fn tools_reject_credentials_without_reflecting_or_persisting_them() {
        use serde_json::json;
        let dir = TempDir::new().unwrap();
        let paths = test_paths(&dir);
        for (name, args) in [
            ("apple_status", json!({"password":"private"})),
            (
                "components_pin",
                json!({"component":"swift","version":"eyJhbGciOi.private.signature"}),
            ),
            ("sim_viewer", json!({"device":"Bearer private"})),
            (
                "sim_openurl",
                json!({"device":"U1","url":"https://example.invalid/?token=private"}),
            ),
            (
                "sign_verify",
                json!({"path":"a","pem":"-----BEGIN PRIVATE KEY-----private"}),
            ),
            (
                "upload_preflight",
                json!({"ipa_path":"a","myacinfo":"private"}),
            ),
            ("sim_getenv", json!({"device":"U1","variable":"ASC_ITCTX"})),
        ] {
            let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":format!("xtoolbox_{name}"),"arguments":args}});
            let frame = handle_mcp_message(&paths, &req.to_string())
                .response
                .unwrap();
            assert_eq!(frame["result"]["isError"], true, "{name}");
            assert!(
                frame["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("invalid_request")
            );
            assert!(!frame.to_string().contains("private"));
        }
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }
}
