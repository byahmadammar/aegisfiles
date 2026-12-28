//! Strictly Read-Only MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio (`--ce-mcp`).
//!
//! Security & Zero-Footprint Guarantees:
//! - Exposes ONLY 3 strictly read-only tools (`search_everything`, `ce_doctor`, `verify_sha256`),
//!   each annotated with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
//!   and `openWorldHint: false`.
//! - Performs zero filesystem, Registry, or AppData writes (even on a freshly extracted portable
//!   directory).
//! - Supports both newline-delimited JSON-RPC 2.0 and `Content-Length: N\r\n\r\n` stdio framing
//!   with a strict `16 MiB` frame cap enforced BEFORE allocating frame buffers.

use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

/// Strict 16 MiB maximum incoming JSON-RPC frame size, enforced before buffer allocation.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes accepted for a single `Content-Length` framing header line.
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;

/// Maximum header lines permitted before the blank separator line in `Content-Length` mode.
const MAX_HEADER_LINES: usize = 32;

/// Maximum query length in Unicode scalar values for `search_everything`.
const MAX_QUERY_CHARS: usize = 512;

/// Default and hard-capped `max_results` for `search_everything`.
const DEFAULT_MAX_RESULTS: usize = 50;
const HARD_MAX_RESULTS: usize = 200;

/// Maximum number of extension filters accepted by `search_everything`.
const MAX_EXTENSION_FILTERS: usize = 64;

/// Maximum manifest entries verified in a single MCP `verify_sha256` call (anti-DoS cap).
const MCP_VERIFY_MAX_ENTRIES: usize = 1_000;

/// Maximum cumulative bytes hashed in a single MCP `verify_sha256` call (2 GiB anti-DoS cap).
const MCP_VERIFY_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// MCP protocol versions supported by this server, ordered oldest to newest.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

/// Fallback MCP protocol version when the client requests an unknown or omitted version.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-11-25";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameStyle {
    Newline,
    ContentLength,
}

#[derive(Debug)]
pub enum FrameError {
    Oversized(FrameStyle),
    InvalidHeader(FrameStyle, String),
    InvalidUtf8(FrameStyle),
    Io(io::Error),
}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Reads a single line ending in `\n` (or EOF) without ever allocating or buffering beyond `limit` bytes.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut out = Vec::new();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some(out))
            };
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            let content_len = if pos > 0 && chunk[pos - 1] == b'\r' {
                pos - 1
            } else {
                pos
            };
            if out.len().saturating_add(content_len) > limit {
                reader.consume(take);
                return Err(FrameError::Oversized(FrameStyle::Newline));
            }
            out.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            return Ok(Some(out));
        }
        let chunk_len = chunk.len();
        if out.len().saturating_add(chunk_len) > limit {
            reader.consume(chunk_len);
            return Err(FrameError::Oversized(FrameStyle::Newline));
        }
        out.extend_from_slice(chunk);
        reader.consume(chunk_len);
    }
}

fn trim_crlf(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    if end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && bytes[end - 1] == b'\r' {
        end -= 1;
    }
    &bytes[..end]
}

fn starts_with_ascii_ci(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn parse_content_length_header(line: &str) -> Result<Option<usize>, String> {
    let Some((name, value)) = line.split_once(':') else {
        return Err("malformed header line (missing ':')".to_string());
    };
    if name.trim().eq_ignore_ascii_case("content-length") {
        let raw = value.trim();
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid Content-Length value '{raw}'"));
        }
        let n = raw
            .parse::<usize>()
            .map_err(|_| format!("Content-Length overflow '{raw}'"))?;
        Ok(Some(n))
    } else {
        Ok(None)
    }
}

/// Reads one MCP JSON-RPC frame from `reader` supporting both newline-delimited JSON-RPC 2.0
/// and `Content-Length: N\r\n\r\n` framing while enforcing `max_bytes` BEFORE allocation.
pub fn read_frame_with_limit<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<(String, FrameStyle)>, FrameError> {
    loop {
        let Some(first_raw) = read_bounded_line(reader, max_bytes)? else {
            return Ok(None);
        };
        let first_trimmed = trim_crlf(&first_raw);
        if first_trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let is_header_framed = starts_with_ascii_ci(first_trimmed, b"content-length:")
            || starts_with_ascii_ci(first_trimmed, b"content-type:");

        if is_header_framed {
            if first_trimmed.len() > MAX_HEADER_LINE_BYTES {
                return Err(FrameError::Oversized(FrameStyle::ContentLength));
            }
            let first_str = std::str::from_utf8(first_trimmed)
                .map_err(|_| FrameError::InvalidUtf8(FrameStyle::ContentLength))?;
            let mut content_length: Option<usize> = parse_content_length_header(first_str)
                .map_err(|e| FrameError::InvalidHeader(FrameStyle::ContentLength, e))?;

            let mut header_count = 1usize;
            loop {
                if header_count >= MAX_HEADER_LINES {
                    return Err(FrameError::InvalidHeader(
                        FrameStyle::ContentLength,
                        "too many frame headers".to_string(),
                    ));
                }
                let next_raw = match read_bounded_line(reader, MAX_HEADER_LINE_BYTES) {
                    Ok(Some(line)) => line,
                    Ok(None) => {
                        return Err(FrameError::InvalidHeader(
                            FrameStyle::ContentLength,
                            "unexpected EOF while reading frame headers".to_string(),
                        ));
                    }
                    Err(FrameError::Oversized(_)) => {
                        return Err(FrameError::Oversized(FrameStyle::ContentLength));
                    }
                    Err(e) => return Err(e),
                };
                let next_trimmed = trim_crlf(&next_raw);
                if next_trimmed.is_empty() {
                    break;
                }
                header_count += 1;
                let line_str = std::str::from_utf8(next_trimmed)
                    .map_err(|_| FrameError::InvalidUtf8(FrameStyle::ContentLength))?;
                if let Some(len) = parse_content_length_header(line_str)
                    .map_err(|e| FrameError::InvalidHeader(FrameStyle::ContentLength, e))?
                {
                    if let Some(prev) = content_length
                        && prev != len
                    {
                        return Err(FrameError::InvalidHeader(
                            FrameStyle::ContentLength,
                            "conflicting duplicate Content-Length headers".to_string(),
                        ));
                    }
                    content_length = Some(len);
                }
            }

            let Some(len) = content_length else {
                return Err(FrameError::InvalidHeader(
                    FrameStyle::ContentLength,
                    "missing Content-Length header".to_string(),
                ));
            };
            if len == 0 {
                return Err(FrameError::InvalidHeader(
                    FrameStyle::ContentLength,
                    "Content-Length must be greater than 0".to_string(),
                ));
            }
            // Enforce strict frame size cap BEFORE allocating `body`.
            if len > max_bytes {
                return Err(FrameError::Oversized(FrameStyle::ContentLength));
            }

            let mut body = vec![0u8; len];
            reader.read_exact(&mut body)?;
            let text = String::from_utf8(body)
                .map_err(|_| FrameError::InvalidUtf8(FrameStyle::ContentLength))?;
            return Ok(Some((text, FrameStyle::ContentLength)));
        }

        let text = String::from_utf8(first_trimmed.to_vec())
            .map_err(|_| FrameError::InvalidUtf8(FrameStyle::Newline))?;
        return Ok(Some((text, FrameStyle::Newline)));
    }
}

fn write_frame<W: Write>(writer: &mut W, payload: &str, style: FrameStyle) -> io::Result<()> {
    match style {
        FrameStyle::Newline => {
            writer.write_all(payload.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        FrameStyle::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", payload.len())?;
            writer.write_all(payload.as_bytes())?;
        }
    }
    writer.flush()
}

fn jsonrpc_result(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
    .to_string()
}

fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested
        && let Some(&matched) = SUPPORTED_PROTOCOL_VERSIONS.iter().find(|&&v| v == req)
    {
        return matched;
    }
    DEFAULT_PROTOCOL_VERSION
}

fn readonly_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false,
    })
}

fn tools_list_value() -> Value {
    json!({
        "tools": [
            {
                "name": "search_everything",
                "description": "Read-only local file search via voidtools Everything IPC. Never spawns Everything.exe; enforces local-volume-only policy and caller-token NTFS ACL checks.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["query"],
                    "properties": {
                        "query": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_QUERY_CHARS,
                            "description": "Search query string (required, max 512 characters)."
                        },
                        "scope_root": {
                            "type": "string",
                            "description": "Optional local directory root to scope search."
                        },
                        "extensions": {
                            "type": "array",
                            "items": { "type": "string" },
                            "maxItems": MAX_EXTENSION_FILTERS,
                            "description": "Optional list of file extensions without leading dots."
                        },
                        "min_size": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Optional minimum file size in bytes."
                        },
                        "max_size": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Optional maximum file size in bytes."
                        },
                        "regex": {
                            "type": "boolean",
                            "default": false,
                            "description": "Interpret query as a regular expression."
                        },
                        "match_case": {
                            "type": "boolean",
                            "default": false,
                            "description": "Case-sensitive matching."
                        },
                        "include_hidden": {
                            "type": "boolean",
                            "default": false,
                            "description": "Include hidden/system items (default false)."
                        },
                        "max_results": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": HARD_MAX_RESULTS,
                            "default": DEFAULT_MAX_RESULTS,
                            "description": "Maximum number of results to return (default 50, hard cap 200)."
                        }
                    }
                },
                "annotations": readonly_annotations()
            },
            {
                "name": "ce_doctor",
                "description": "Strictly read-only AegisFiles portable health diagnostics. Causes zero filesystem, Registry, or AppData writes.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                },
                "annotations": readonly_annotations()
            },
            {
                "name": "verify_sha256",
                "description": "Read-only SHA-256 sidecar verification enforcing reparse-point, path-traversal, and handle-identity guards.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["sidecar_path"],
                    "properties": {
                        "sidecar_path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Path to the .sha256 sidecar file to verify."
                        }
                    }
                },
                "annotations": readonly_annotations()
            }
        ]
    })
}

fn mcp_tool_result(payload: Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text,
            }
        ],
        "structuredContent": payload,
        "isError": is_error,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSearchArgs {
    query: String,
    scope_root: Option<PathBuf>,
    extensions: Vec<String>,
    min_size: Option<u64>,
    max_size: Option<u64>,
    regex: bool,
    match_case: bool,
    include_hidden: bool,
    max_results: usize,
}

fn is_allowed_mcp_everything_operator(ident: &str) -> bool {
    matches!(
        ident,
        "ext"
            | "size"
            | "dm"
            | "dc"
            | "da"
            | "attrib"
            | "attribs"
            | "attributes"
            | "file"
            | "files"
            | "folder"
            | "folders"
            | "len"
            | "startwith"
            | "endwith"
            | "wholeword"
            | "ww"
            | "case"
            | "nocase"
            | "diacritics"
            | "nodiacritics"
            | "exact"
            | "wholefilename"
            | "wfn"
            | "stem"
    )
}

fn is_blocked_mcp_everything_operator(ident: &str) -> bool {
    matches!(
        ident,
        "content"
            | "contents"
            | "ansicontent"
            | "utf8content"
            | "utf16content"
            | "utf16becontent"
            | "textplain"
            | "binarycontent"
            | "hexcontent"
            | "ifilter"
            | "aqs"
            | "filelist"
            | "filelistfilename"
            | "includefilelist"
            | "efu"
            | "parent"
            | "infolder"
            | "ancestor"
            | "child"
            | "descendant"
            | "root"
            | "path"
            | "fullpath"
            | "nopath"
            | "dupe"
            | "sha1"
            | "sha256"
            | "sha384"
            | "sha512"
            | "md5"
            | "crc"
            | "crc32"
            | "crc64"
            | "eval"
            | "fromdisk"
            | "read-from-disk"
            | "shell"
            | "knownfolder"
            | "ini"
            | "exif"
            | "tag"
            | "colon"
            | "vert"
            | "bar"
            | "lt"
            | "gt"
            | "quot"
    ) || ident.ends_with("content")
        || ident.ends_with("contents")
        || ident.starts_with("system.")
        || ident.starts_with("filelist")
        || ident.starts_with("child")
        || ident.starts_with("descendant")
        || ident.ends_with("dupe")
}

/// Detects Everything character entities (`&colon:`, `&colon;`, `&bar:`, `&#58:`, `&#x3a:`, `&#58;`)
/// and Everything 1.5 `#` preprocessor invocations (`#colon:`, `#eval:`, `#:`, `#[...]`) while
/// preserving benign filenames such as `"R&D_report"` and `"issue-#12"`.
fn has_everything_entity_or_preprocessor(bytes: &[u8]) -> bool {
    let n = bytes.len();
    for i in 0..n {
        match bytes[i] {
            b'&' => {
                let j = i + 1;
                if j >= n {
                    continue;
                }
                if bytes[j] == b'#' {
                    // Numeric character entity: `&#58:`, `&#58;`, `&#x3a:`, `&#124`, etc.
                    let mut k = j + 1;
                    if k < n && matches!(bytes[k], b'x' | b'X') {
                        k += 1;
                    }
                    let digits_start = k;
                    while k < n && bytes[k].is_ascii_hexdigit() {
                        k += 1;
                    }
                    if k > digits_start {
                        return true;
                    }
                } else {
                    // Named character entity: `&name:` or `&name;`
                    let mut k = j;
                    while k < n
                        && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-' | b'.'))
                    {
                        k += 1;
                    }
                    if k > j && matches!(bytes.get(k), Some(b':' | b';')) {
                        return true;
                    }
                }
            }
            b'#' => {
                let j = i + 1;
                if j >= n {
                    continue;
                }
                if matches!(bytes[j], b':' | b'[') {
                    return true;
                }
                let mut k = j;
                while k < n
                    && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-' | b'.'))
                {
                    k += 1;
                }
                if k > j && matches!(bytes.get(k), Some(b':' | b'[')) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Rejects Everything character entities, `#` preprocessors, content-reading, filelist, hash,
/// ADS, bare-drive, and scope-escape operators in MCP queries so a read-only MCP caller cannot
/// read arbitrary file contents or escape `scope_root`.
fn validate_mcp_search_query(query: &str, regex: bool) -> Result<(), String> {
    if !regex && query.chars().any(|c| matches!(c, '|' | '<' | '>')) {
        return Err(
            "argument 'query' must not contain Everything scope-escape operators ('|', '<', '>')"
                .to_string(),
        );
    }
    let lower = query.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if has_everything_entity_or_preprocessor(bytes) {
        return Err(
            "argument 'query' must not contain Everything character entities or '#' preprocessor syntax"
                .to_string(),
        );
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b':' {
            continue;
        }
        let mut start = idx;
        while start > 0 {
            let prev = bytes[start - 1];
            if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'-' | b'.') {
                start -= 1;
            } else {
                break;
            }
        }
        let ident = &lower[start..idx];
        if !regex {
            if ident.is_empty() {
                return Err(
                    "bare ':' (such as ADS ':Zone.Identifier') is forbidden in MCP search queries"
                        .to_string(),
                );
            }
            if ident.len() == 1 && ident.as_bytes()[0].is_ascii_alphabetic() {
                return Err(
                    "drive-letter path prefixes are forbidden in 'query'; use 'scope_root' instead"
                        .to_string(),
                );
            }
            if ident == "regex" {
                return Err(
                    "Everything operator 'regex:' is forbidden in 'query'; set boolean 'regex': true instead"
                        .to_string(),
                );
            }
            if start > 0 && bytes[start - 1] == b'[' {
                return Err(
                    "Everything preprocessor bracket syntax '[...:]' is forbidden in MCP search queries"
                        .to_string(),
                );
            }
            if !is_allowed_mcp_everything_operator(ident) {
                return Err(format!(
                    "Everything operator '{ident}:' is forbidden in MCP search queries"
                ));
            }
        } else if !ident.is_empty() && is_blocked_mcp_everything_operator(ident) {
            return Err(format!(
                "Everything operator '{ident}:' is forbidden in MCP search queries"
            ));
        }
    }
    Ok(())
}

fn parse_search_args(args: &Map<String, Value>) -> Result<ParsedSearchArgs, (i64, String)> {
    const ALLOWED_KEYS: &[&str] = &[
        "query",
        "scope_root",
        "extensions",
        "min_size",
        "max_size",
        "regex",
        "match_case",
        "include_hidden",
        "max_results",
    ];
    for key in args.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err((-32602, format!("unknown argument '{key}'")));
        }
    }

    let raw_query = args.get("query").and_then(Value::as_str).ok_or_else(|| {
        (
            -32602,
            "missing required string argument 'query'".to_string(),
        )
    })?;
    let trimmed = raw_query.trim();
    if trimmed.is_empty() {
        return Err((-32602, "argument 'query' must not be empty".to_string()));
    }
    if raw_query.contains('\0') || raw_query.chars().any(|c| c.is_control()) {
        return Err((
            -32602,
            "argument 'query' must not contain NUL or control characters".to_string(),
        ));
    }
    if raw_query.chars().count() > MAX_QUERY_CHARS {
        return Err((
            -32602,
            format!("argument 'query' exceeds maximum length of {MAX_QUERY_CHARS} characters"),
        ));
    }

    let scope_root = match args.get("scope_root") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.contains('\0') || s.chars().any(|c| c.is_control()) {
                return Err((
                    -32602,
                    "argument 'scope_root' must not contain NUL or control characters".to_string(),
                ));
            }
            let st = s.trim();
            if st.is_empty() {
                None
            } else {
                if crate::settings_transfer::contains_remote_path(st) {
                    return Err((
                        -32602,
                        "argument 'scope_root' must be a local path (UNC/remote paths forbidden)"
                            .to_string(),
                    ));
                }
                let validated = rf_win::drives::validate_local_disk_path(st)
                    .map_err(|e| (-32602, format!("invalid local 'scope_root': {e}")))?;
                Some(validated)
            }
        }
        Some(_) => {
            return Err((-32602, "argument 'scope_root' must be a string".to_string()));
        }
    };

    let extensions = match args.get("extensions") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            if items.len() > MAX_EXTENSION_FILTERS {
                return Err((
                    -32602,
                    format!(
                        "argument 'extensions' exceeds maximum of {MAX_EXTENSION_FILTERS} entries"
                    ),
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    (
                        -32602,
                        "argument 'extensions' items must be strings".to_string(),
                    )
                })?;
                if s.contains('\0') || s.chars().any(|c| c.is_control()) {
                    return Err((
                        -32602,
                        "argument 'extensions' items must not contain NUL or control characters"
                            .to_string(),
                    ));
                }
                let cleaned = s.trim().trim_start_matches('.');
                if cleaned.contains(['/', '\\', ':', ';', '*', '?']) {
                    return Err((
                        -32602,
                        "argument 'extensions' items must be plain extension names".to_string(),
                    ));
                }
                if !cleaned.is_empty() {
                    out.push(cleaned.to_string());
                }
            }
            out
        }
        Some(_) => {
            return Err((
                -32602,
                "argument 'extensions' must be an array of strings".to_string(),
            ));
        }
    };

    let parse_opt_u64 = |field: &str| -> Result<Option<u64>, (i64, String)> {
        match args.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or_else(|| {
                (
                    -32602,
                    format!("argument '{field}' must be a non-negative integer"),
                )
            }),
        }
    };

    let min_size = parse_opt_u64("min_size")?;
    let max_size = parse_opt_u64("max_size")?;
    if let (Some(lo), Some(hi)) = (min_size, max_size)
        && lo > hi
    {
        return Err((-32602, "'min_size' cannot exceed 'max_size'".to_string()));
    }

    let parse_opt_bool = |field: &str| -> Result<bool, (i64, String)> {
        match args.get(field) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err((-32602, format!("argument '{field}' must be a boolean"))),
        }
    };

    let regex = parse_opt_bool("regex")?;
    let match_case = parse_opt_bool("match_case")?;
    let include_hidden = parse_opt_bool("include_hidden")?;

    validate_mcp_search_query(trimmed, regex).map_err(|msg| (-32602, msg))?;

    let max_results = match args.get("max_results") {
        None | Some(Value::Null) => DEFAULT_MAX_RESULTS,
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                (
                    -32602,
                    "argument 'max_results' must be a positive integer".to_string(),
                )
            })?;
            if n == 0 {
                return Err((
                    -32602,
                    "argument 'max_results' must be at least 1".to_string(),
                ));
            }
            n.min(HARD_MAX_RESULTS as u64) as usize
        }
    };

    Ok(ParsedSearchArgs {
        query: trimmed.to_string(),
        scope_root,
        extensions,
        min_size,
        max_size,
        regex,
        match_case,
        include_hidden,
        max_results,
    })
}

fn tool_search_everything(args: &Map<String, Value>) -> Result<Value, (i64, String)> {
    let parsed = parse_search_args(args)?;

    #[cfg(windows)]
    {
        let filters = rf_win::everything::SearchFilters {
            extensions: parsed.extensions,
            min_size: parsed.min_size,
            max_size: parsed.max_size,
            modified_after: None,
            modified_before: None,
            regex: parsed.regex,
            match_case: parsed.match_case,
        };
        let mut hits: Vec<rf_win::everything::SearchHit> = Vec::new();
        let cap = parsed.max_results;
        let outcome = rf_win::everything::search_stream(
            &parsed.query,
            parsed.scope_root.as_deref(),
            &filters,
            rf_core::SortKey::Name,
            false,
            parsed.include_hidden,
            cap,
            &|| false,
            &mut |batch| {
                for hit in batch {
                    if hits.len() < cap {
                        hits.push(hit);
                    }
                }
            },
        );

        let results: Vec<Value> = hits
            .iter()
            .map(|h| {
                json!({
                    "path": h.path.display().to_string(),
                    "name": h.entry.name.as_ref(),
                    "ext": h.entry.ext.as_ref(),
                    "is_dir": h.entry.is_dir(),
                    "size": h.entry.size,
                    "modified_ms": h.entry.modified_ms,
                    "created_ms": h.entry.created_ms,
                    "is_hidden": h.entry.is_hidden(),
                    "is_symlink": h.entry.is_symlink(),
                })
            })
            .collect();

        // Never return Everything's raw unfiltered MFT `total_in_db` count, which would create a
        // cross-ACL / hidden-file / scope-escape existence oracle. Report only the verified
        // post-filter count (`results.len()`).
        let (status, available, total_in_db, message, is_error) = match outcome {
            rf_win::everything::SearchOutcome::Completed { .. } => {
                ("completed", true, Some(results.len()), None, false)
            }
            rf_win::everything::SearchOutcome::PartiallyIndexed { .. } => (
                "partially_indexed",
                true,
                Some(results.len()),
                Some("Everything only partially indexes the requested scope".to_string()),
                false,
            ),
            rf_win::everything::SearchOutcome::NotRunning => (
                "not_running",
                false,
                None,
                Some(
                    "Everything is not running (read-only MCP server never spawns Everything.exe)"
                        .to_string(),
                ),
                false,
            ),
            rf_win::everything::SearchOutcome::DbNotLoaded => (
                "db_not_loaded",
                false,
                None,
                Some("Everything database is not loaded yet".to_string()),
                false,
            ),
            rf_win::everything::SearchOutcome::RootNotIndexed => (
                "root_not_indexed",
                false,
                None,
                Some("Requested scope_root is not an indexed local volume root".to_string()),
                false,
            ),
            rf_win::everything::SearchOutcome::UnsupportedSyntax(reason) => {
                ("unsupported_syntax", true, None, Some(reason), true)
            }
            rf_win::everything::SearchOutcome::IpcError(err) => {
                ("ipc_error", false, None, Some(err), true)
            }
            rf_win::everything::SearchOutcome::Cancelled => (
                "cancelled",
                true,
                None,
                Some("Search cancelled".to_string()),
                false,
            ),
        };

        let payload = json!({
            "status": status,
            "available": available,
            "query": parsed.query,
            "scope_root": parsed.scope_root.map(|p| p.display().to_string()),
            "max_results": parsed.max_results,
            "returned": results.len(),
            "total_in_db": total_in_db,
            "message": message,
            "results": results,
        });
        Ok(mcp_tool_result(payload, is_error))
    }

    #[cfg(not(windows))]
    {
        let payload = json!({
            "status": "unsupported_platform",
            "available": false,
            "query": parsed.query,
            "scope_root": parsed.scope_root.map(|p| p.display().to_string()),
            "max_results": parsed.max_results,
            "returned": 0,
            "total_in_db": Value::Null,
            "message": "Everything IPC search is only available on Windows",
            "results": [],
        });
        Ok(mcp_tool_result(payload, false))
    }
}

fn tool_ce_doctor(args: &Map<String, Value>) -> Result<Value, (i64, String)> {
    if !args.is_empty() {
        return Err((
            -32602,
            "ce_doctor accepts no arguments (strictly read-only)".to_string(),
        ));
    }
    let report = crate::ce_doctor::collect_health_report_readonly();
    let payload = serde_json::to_value(&report)
        .unwrap_or_else(|e| json!({ "error": format!("failed serializing health report: {e}") }));
    Ok(mcp_tool_result(payload, false))
}

fn tool_verify_sha256(args: &Map<String, Value>) -> Result<Value, (i64, String)> {
    for key in args.keys() {
        if key != "sidecar_path" {
            return Err((-32602, format!("unknown argument '{key}'")));
        }
    }
    let raw_path = args
        .get("sidecar_path")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            (
                -32602,
                "missing required string argument 'sidecar_path'".to_string(),
            )
        })?;
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err((
            -32602,
            "argument 'sidecar_path' must not be empty".to_string(),
        ));
    }
    if raw_path.contains('\0') || raw_path.chars().any(|c| c.is_control()) {
        return Err((
            -32602,
            "argument 'sidecar_path' must not contain NUL or control characters".to_string(),
        ));
    }
    if crate::settings_transfer::contains_remote_path(trimmed) {
        return Err((
            -32602,
            "argument 'sidecar_path' must be a local path (UNC/remote paths forbidden)".to_string(),
        ));
    }
    if let Err(e) = rf_win::drives::validate_local_disk_path(trimmed) {
        return Err((-32602, format!("invalid local 'sidecar_path': {e}")));
    }
    let sidecar = Path::new(trimmed);
    if crate::ce_doctor::is_reparse_point_fail_closed(sidecar) {
        let payload = json!({
            "sidecar_path": trimmed,
            "error": "refusing symlink/reparse point sidecar file",
        });
        return Ok(mcp_tool_result(payload, true));
    }

    let limits = rf_archive::checksum::VerifyLimits {
        max_entries: Some(MCP_VERIFY_MAX_ENTRIES),
        max_total_bytes: Some(MCP_VERIFY_MAX_TOTAL_BYTES),
    };
    match rf_archive::checksum::verify_sha256_sidecar_file_with_limits(sidecar, &limits, &|| false)
    {
        Ok(report) => {
            let entries: Vec<Value> = report
                .entries
                .iter()
                .map(|e| {
                    json!({
                        "relative_path": e.relative_path,
                        "expected_sha256": e.expected_sha256,
                        "actual_sha256": e.actual_sha256,
                        "crc32": e.crc32,
                        "bytes_read": e.bytes_read,
                        "ok": e.ok,
                        "error": e.error,
                    })
                })
                .collect();
            let all_ok = report.all_ok && report.total > 0;
            let payload = json!({
                "sidecar_path": trimmed,
                "base_dir": report.base_dir,
                "all_ok": all_ok,
                "total": report.total,
                "passed": report.passed,
                "failed": report.failed,
                "entries": entries,
            });
            Ok(mcp_tool_result(payload, false))
        }
        Err(err) => {
            let payload = json!({
                "sidecar_path": trimmed,
                "error": err.to_string(),
            });
            Ok(mcp_tool_result(payload, true))
        }
    }
}

fn dispatch_tool_call(params: Option<&Value>) -> Result<Value, (i64, String)> {
    let obj = params
        .and_then(Value::as_object)
        .ok_or_else(|| (-32602, "tools/call requires an object 'params'".to_string()))?;
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                -32602,
                "tools/call requires string 'params.name'".to_string(),
            )
        })?;
    let empty_map = Map::new();
    let arguments = match obj.get("arguments") {
        None | Some(Value::Null) => &empty_map,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err((
                -32602,
                "tools/call 'params.arguments' must be a JSON object".to_string(),
            ));
        }
    };

    match name {
        "search_everything" => tool_search_everything(arguments),
        "ce_doctor" => tool_ce_doctor(arguments),
        "verify_sha256" => tool_verify_sha256(arguments),
        other => Err((-32602, format!("Unknown tool: {other}"))),
    }
}

/// Pure, testable JSON-RPC 2.0 MCP message dispatcher.
/// Returns `None` for notifications (requests without `"id"`), and `Some(serialized_json)`
/// for all requests and protocol error responses.
pub fn handle_jsonrpc_message(raw: &str) -> Option<String> {
    if raw.len() > MAX_FRAME_BYTES {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: frame exceeds 16 MiB limit",
        ));
    }

    let parsed: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                &format!("Parse error: {e}"),
            ));
        }
    };

    let Some(obj) = parsed.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
        ));
    };

    let has_id = obj.contains_key("id");
    let id = match obj.get("id") {
        None => Value::Null,
        Some(v @ (Value::Null | Value::Number(_) | Value::String(_))) => v.clone(),
        Some(_) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: 'id' must be a string, number, or null",
            ));
        }
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            id,
            -32600,
            "Invalid Request: 'jsonrpc' must be \"2.0\"",
        ));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Some(jsonrpc_error(
            id,
            -32600,
            "Invalid Request: missing string 'method'",
        ));
    };

    if !has_id {
        // JSON-RPC 2.0 notifications never produce a response.
        return None;
    }

    let params = obj.get("params");

    match method {
        "initialize" => {
            let requested = params
                .and_then(Value::as_object)
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let negotiated = negotiate_protocol_version(requested);
            Some(jsonrpc_result(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "aegisfiles",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "ping" => Some(jsonrpc_result(id, json!({}))),
        "notifications/initialized" | "initialized" | "notifications/cancelled" => {
            Some(jsonrpc_result(id, json!({})))
        }
        "tools/list" => Some(jsonrpc_result(id, tools_list_value())),
        "tools/call" => match dispatch_tool_call(params) {
            Ok(result) => Some(jsonrpc_result(id, result)),
            Err((code, msg)) => Some(jsonrpc_error(id, code, &msg)),
        },
        other => Some(jsonrpc_error(
            id,
            -32601,
            &format!("Method not found: {other}"),
        )),
    }
}

/// Runs the MCP JSON-RPC loop over arbitrary `BufRead` / `Write` streams.
pub fn run_with_io<R: BufRead, W: Write>(reader: &mut R, writer: &mut W) -> i32 {
    loop {
        match read_frame_with_limit(reader, MAX_FRAME_BYTES) {
            Ok(None) => return 0,
            Ok(Some((raw, style))) => {
                if let Some(resp) = handle_jsonrpc_message(&raw)
                    && let Err(e) = write_frame(writer, &resp, style)
                {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        return 0;
                    }
                    eprintln!("aegisfiles mcp write error: {e}");
                    return 1;
                }
            }
            Err(FrameError::Oversized(style)) => {
                let err = jsonrpc_error(
                    Value::Null,
                    -32600,
                    "Invalid Request: frame exceeds 16 MiB limit",
                );
                let _ = write_frame(writer, &err, style);
                return 0;
            }
            Err(FrameError::InvalidHeader(style, detail)) => {
                let err = jsonrpc_error(
                    Value::Null,
                    -32700,
                    &format!("Parse error: invalid frame header ({detail})"),
                );
                let _ = write_frame(writer, &err, style);
                return 0;
            }
            Err(FrameError::InvalidUtf8(style)) => {
                let err = jsonrpc_error(Value::Null, -32700, "Parse error: invalid UTF-8 frame");
                let _ = write_frame(writer, &err, style);
                return 0;
            }
            Err(FrameError::Io(e)) => {
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
                ) {
                    return 0;
                }
                eprintln!("aegisfiles mcp read error: {e}");
                return 1;
            }
        }
    }
}

/// Entry point for `--ce-mcp`: serves strictly read-only MCP over process stdio.
pub fn run_stdio() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    run_with_io(&mut reader, &mut writer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse_resp(raw: Option<String>) -> Value {
        let s = raw.expect("expected JSON-RPC response");
        serde_json::from_str(&s).expect("response must be valid JSON")
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rf-ce-mcp-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn initialize_negotiates_supported_versions_and_falls_back_to_default() {
        for &ver in SUPPORTED_PROTOCOL_VERSIONS {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": ver,
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0.0" }
                }
            })
            .to_string();
            let resp = parse_resp(handle_jsonrpc_message(&req));
            assert_eq!(resp["jsonrpc"], "2.0");
            assert_eq!(resp["id"], 1);
            assert_eq!(resp["result"]["protocolVersion"], ver);
            assert_eq!(resp["result"]["serverInfo"]["name"], "aegisfiles");
            assert_eq!(
                resp["result"]["serverInfo"]["version"],
                env!("CARGO_PKG_VERSION")
            );
            assert_eq!(
                resp["result"]["capabilities"]["tools"]["listChanged"],
                false
            );
        }

        // Unknown future version falls back to DEFAULT_PROTOCOL_VERSION ("2025-11-25").
        let req_unknown = json!({
            "jsonrpc": "2.0",
            "id": "init-fallback",
            "method": "initialize",
            "params": { "protocolVersion": "2099-01-01" }
        })
        .to_string();
        let resp_unknown = parse_resp(handle_jsonrpc_message(&req_unknown));
        assert_eq!(
            resp_unknown["result"]["protocolVersion"],
            DEFAULT_PROTOCOL_VERSION
        );

        // Missing protocolVersion also falls back cleanly.
        let req_omitted = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize"
        })
        .to_string();
        let resp_omitted = parse_resp(handle_jsonrpc_message(&req_omitted));
        assert_eq!(
            resp_omitted["result"]["protocolVersion"],
            DEFAULT_PROTOCOL_VERSION
        );

        // Notifications must not emit a response.
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string();
        assert!(handle_jsonrpc_message(&notif).is_none());
    }

    #[test]
    fn tools_list_exposes_only_three_readonly_tools_with_annotations() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/list"
        })
        .to_string();
        let resp = parse_resp(handle_jsonrpc_message(&req));
        let tools = resp["result"]["tools"]
            .as_array()
            .expect("tools must be an array");
        assert_eq!(tools.len(), 3, "server must expose ONLY 3 read-only tools");

        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec!["search_everything", "ce_doctor", "verify_sha256"]
        );

        for tool in tools {
            let ann = &tool["annotations"];
            assert_eq!(ann["readOnlyHint"], true, "tool={tool}");
            assert_eq!(ann["destructiveHint"], false, "tool={tool}");
            assert_eq!(ann["idempotentHint"], true, "tool={tool}");
            assert_eq!(ann["openWorldHint"], false, "tool={tool}");
        }

        // Calling any non-existent or write tool must fail with -32602.
        let bad_tool = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "delete_file", "arguments": {} }
        })
        .to_string();
        let err = parse_resp(handle_jsonrpc_message(&bad_tool));
        assert_eq!(err["error"]["code"], -32602);
    }

    #[test]
    fn ce_doctor_tool_is_strictly_readonly_and_zero_write() {
        // Any write/trim argument must be rejected.
        let bad = json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": { "name": "ce_doctor", "arguments": { "trim_cache": true } }
        })
        .to_string();
        let bad_resp = parse_resp(handle_jsonrpc_message(&bad));
        assert_eq!(bad_resp["error"]["code"], -32602);

        // Empty arguments return a read-only health report with zero trimming.
        let req = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": { "name": "ce_doctor", "arguments": {} }
        })
        .to_string();
        let resp = parse_resp(handle_jsonrpc_message(&req));
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let report: Value = serde_json::from_str(text).unwrap();
        assert_eq!(report["transient_cache"]["trimmed"], false);
        assert_eq!(report["transient_cache"]["freed_bytes"], 0);
        assert_eq!(report["transient_cache"]["removed_files"], 0);

        // Explicitly verify zero filesystem writes on a freshly extracted portable directory.
        #[cfg(windows)]
        {
            let root = temp_dir("doctor-zero-write");
            let current = root.join("current");
            std::fs::create_dir_all(&current).unwrap();
            std::fs::write(root.join(".portable"), b"").unwrap();
            let exe = current.join("rustyfiles.exe");
            std::fs::write(&exe, b"").unwrap();
            let portable_data = root.join("data");
            assert!(!portable_data.exists());

            let rep = crate::ce_doctor::collect_health_report_for_exe_readonly(&exe);
            assert!(rep.portable_mode);
            assert!(!rep.transient_cache.trimmed);
            assert!(
                !portable_data.exists(),
                "ce_doctor readonly path must never create portable data directory"
            );
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn verify_sha256_pass_tamper_fail_and_traversal_reject() {
        let dir = temp_dir("verify-sha256");
        let target = dir.join("payload.bin");
        std::fs::write(&target, b"aegisfiles-integrity-check").unwrap();
        let (sidecar, _digest) =
            rf_archive::checksum::generate_sha256_sidecar(&target, &|| false).unwrap();

        // 1. Valid file passes verification.
        let req_ok = json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "verify_sha256",
                "arguments": { "sidecar_path": sidecar.display().to_string() }
            }
        })
        .to_string();
        let resp_ok = parse_resp(handle_jsonrpc_message(&req_ok));
        assert_eq!(resp_ok["result"]["isError"], false);
        let ok_body: Value =
            serde_json::from_str(resp_ok["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(ok_body["all_ok"], true);
        assert_eq!(ok_body["passed"], 1);
        assert_eq!(ok_body["failed"], 0);

        // 2. Tampered file fails verification cleanly.
        std::fs::write(&target, b"aegisfiles-TAMPERED-bytes").unwrap();
        let resp_tamper = parse_resp(handle_jsonrpc_message(&req_ok));
        assert_eq!(resp_tamper["result"]["isError"], false);
        let tamper_body: Value = serde_json::from_str(
            resp_tamper["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(tamper_body["all_ok"], false);
        assert_eq!(tamper_body["passed"], 0);
        assert_eq!(tamper_body["failed"], 1);
        assert_eq!(tamper_body["entries"][0]["ok"], false);

        // 3. Traversal entry in sidecar is rejected.
        let evil_sidecar = dir.join("evil.sha256");
        std::fs::write(
            &evil_sidecar,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ../outside.txt\n",
        )
        .unwrap();
        let req_trav = json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "verify_sha256",
                "arguments": { "sidecar_path": evil_sidecar.display().to_string() }
            }
        })
        .to_string();
        let resp_trav = parse_resp(handle_jsonrpc_message(&req_trav));
        assert_eq!(resp_trav["result"]["isError"], true);
        let trav_text = resp_trav["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            trav_text.to_ascii_lowercase().contains("traversal"),
            "expected traversal rejection error, got: {trav_text}"
        );

        // 4. Empty sidecar_path rejected as -32602.
        let req_empty = json!({
            "jsonrpc": "2.0",
            "id": 32,
            "method": "tools/call",
            "params": {
                "name": "verify_sha256",
                "arguments": { "sidecar_path": "" }
            }
        })
        .to_string();
        let resp_empty = parse_resp(handle_jsonrpc_message(&req_empty));
        assert_eq!(resp_empty["error"]["code"], -32602);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_json_and_oversized_frames_are_rejected_before_allocation() {
        // Malformed JSON -> -32700 Parse error.
        let parse_err = parse_resp(handle_jsonrpc_message("{not valid json"));
        assert_eq!(parse_err["error"]["code"], -32700);

        // Non-object -> -32600 Invalid Request.
        let non_obj = parse_resp(handle_jsonrpc_message("[1, 2, 3]"));
        assert_eq!(non_obj["error"]["code"], -32600);

        // Unknown method -> -32601 Method not found.
        let unknown = parse_resp(handle_jsonrpc_message(
            r#"{"jsonrpc":"2.0","id":40,"method":"resources/list"}"#,
        ));
        assert_eq!(unknown["error"]["code"], -32601);

        // Content-Length above 16 MiB must fail BEFORE allocating the declared buffer.
        let huge_cl = format!("Content-Length: {}\r\n\r\n", MAX_FRAME_BYTES + 1);
        let mut cursor = Cursor::new(huge_cl.as_bytes());
        assert!(matches!(
            read_frame_with_limit(&mut cursor, MAX_FRAME_BYTES),
            Err(FrameError::Oversized(FrameStyle::ContentLength))
        ));

        let absurd_cl = b"Content-Length: 999999999999\r\n\r\n";
        let mut cursor2 = Cursor::new(&absurd_cl[..]);
        assert!(matches!(
            read_frame_with_limit(&mut cursor2, MAX_FRAME_BYTES),
            Err(FrameError::Oversized(FrameStyle::ContentLength))
        ));

        // Newline-delimited oversized line rejected cleanly by bounded reader.
        let long_line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\"}}\n",
            "a".repeat(200)
        );
        let mut cursor3 = Cursor::new(long_line.as_bytes());
        assert!(matches!(
            read_frame_with_limit(&mut cursor3, 64),
            Err(FrameError::Oversized(FrameStyle::Newline))
        ));

        // Both NDJSON and Content-Length framing round-trip cleanly via run_with_io.
        let ping_body = r#"{"jsonrpc":"2.0","id":41,"method":"ping"}"#;
        let ndjson_in = format!("{ping_body}\n");
        let mut ndjson_out = Vec::new();
        assert_eq!(
            run_with_io(&mut Cursor::new(ndjson_in.as_bytes()), &mut ndjson_out),
            0
        );
        let ndjson_str = String::from_utf8(ndjson_out).unwrap();
        assert!(ndjson_str.ends_with('\n'));
        let parsed_nd: Value = serde_json::from_str(ndjson_str.trim()).unwrap();
        assert_eq!(parsed_nd["id"], 41);

        let cl_in = format!("Content-Length: {}\r\n\r\n{ping_body}", ping_body.len());
        let mut cl_out = Vec::new();
        assert_eq!(
            run_with_io(&mut Cursor::new(cl_in.as_bytes()), &mut cl_out),
            0
        );
        let cl_str = String::from_utf8(cl_out).unwrap();
        assert!(cl_str.starts_with("Content-Length: "));
        let (_, json_part) = cl_str.split_once("\r\n\r\n").unwrap();
        let parsed_cl: Value = serde_json::from_str(json_part).unwrap();
        assert_eq!(parsed_cl["id"], 41);
    }

    #[test]
    fn search_everything_rejects_empty_oversized_and_invalid_queries() {
        // Empty query.
        let empty = json!({
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": { "name": "search_everything", "arguments": { "query": "   " } }
        })
        .to_string();
        assert_eq!(
            parse_resp(handle_jsonrpc_message(&empty))["error"]["code"],
            -32602
        );

        // Oversized query (513 chars > 512 cap).
        let huge = "a".repeat(MAX_QUERY_CHARS + 1);
        let oversized = json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": { "name": "search_everything", "arguments": { "query": huge } }
        })
        .to_string();
        assert_eq!(
            parse_resp(handle_jsonrpc_message(&oversized))["error"]["code"],
            -32602
        );

        // NUL byte in query rejected.
        let nul = json!({
            "jsonrpc": "2.0",
            "id": 52,
            "method": "tools/call",
            "params": { "name": "search_everything", "arguments": { "query": "foo\0bar" } }
        })
        .to_string();
        assert_eq!(
            parse_resp(handle_jsonrpc_message(&nul))["error"]["code"],
            -32602
        );

        // min_size > max_size rejected.
        let bad_range = json!({
            "jsonrpc": "2.0",
            "id": 53,
            "method": "tools/call",
            "params": {
                "name": "search_everything",
                "arguments": { "query": "report", "min_size": 1000, "max_size": 10 }
            }
        })
        .to_string();
        assert_eq!(
            parse_resp(handle_jsonrpc_message(&bad_range))["error"]["code"],
            -32602
        );

        // Valid max-length query (512 chars) and hard cap on max_results (999 -> 200).
        let max_q = "q".repeat(MAX_QUERY_CHARS);
        let ok_args = json!({
            "query": max_q,
            "extensions": [".rs", "toml"],
            "max_results": 999
        });
        let parsed = parse_search_args(ok_args.as_object().unwrap()).unwrap();
        assert_eq!(parsed.query.chars().count(), MAX_QUERY_CHARS);
        assert_eq!(parsed.extensions, vec!["rs", "toml"]);
        assert!(!parsed.include_hidden);
        assert_eq!(parsed.max_results, HARD_MAX_RESULTS);
    }

    #[test]
    fn redteam_mcp_rejects_unc_remote_paths_control_chars_and_symlink_sidecar() {
        for bad_sidecar in [
            r"\\attacker\share\evil.sha256",
            r"/\attacker/share/evil.sha256",
            "file://attacker/share/evil.sha256",
            "/tmp/evil\n.sha256",
        ] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 60,
                "method": "tools/call",
                "params": {
                    "name": "verify_sha256",
                    "arguments": { "sidecar_path": bad_sidecar }
                }
            })
            .to_string();
            let resp = parse_resp(handle_jsonrpc_message(&req));
            assert_eq!(
                resp["error"]["code"], -32602,
                "must reject unsafe sidecar_path {bad_sidecar:?}"
            );
        }

        for bad_scope in [
            r"\\attacker\share",
            r"/\attacker\share",
            "smb://attacker/share",
            "/tmp/scope\r\ninject",
        ] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 61,
                "method": "tools/call",
                "params": {
                    "name": "search_everything",
                    "arguments": { "query": "test", "scope_root": bad_scope }
                }
            })
            .to_string();
            let resp = parse_resp(handle_jsonrpc_message(&req));
            assert_eq!(
                resp["error"]["code"], -32602,
                "must reject unsafe scope_root {bad_scope:?}"
            );
        }

        let bad_ext = json!({
            "jsonrpc": "2.0",
            "id": 62,
            "method": "tools/call",
            "params": {
                "name": "search_everything",
                "arguments": { "query": "test", "extensions": ["rs;../evil"] }
            }
        })
        .to_string();
        assert_eq!(
            parse_resp(handle_jsonrpc_message(&bad_ext))["error"]["code"],
            -32602
        );

        #[cfg(unix)]
        {
            let dir = temp_dir("verify-symlink");
            let real = dir.join("payload.bin");
            std::fs::write(&real, b"hello").unwrap();
            let (sidecar, _) =
                rf_archive::checksum::generate_sha256_sidecar(&real, &|| false).unwrap();
            let link = dir.join("link.sha256");
            std::os::unix::fs::symlink(&sidecar, &link).unwrap();
            let req = json!({
                "jsonrpc": "2.0",
                "id": 63,
                "method": "tools/call",
                "params": {
                    "name": "verify_sha256",
                    "arguments": { "sidecar_path": link.display().to_string() }
                }
            })
            .to_string();
            let resp = parse_resp(handle_jsonrpc_message(&req));
            assert_eq!(resp["result"]["isError"], true);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn mcp_search_blocks_content_read_scope_escape_and_control_chars_and_bounds_verify_entries() {
        for bad_query in [
            "content:BEGIN PRIVATE KEY",
            "ansicontent:secret",
            "utf8content:sk-live-123",
            "utf16content:token",
            "utf16becontent:token",
            "textplain:secret",
            "binarycontent:deadbeef",
            "hexcontent:deadbeef",
            "nocontent:x",
            "!UTF8CONTENT:secret",
            "filelist:a.txt|b.txt",
            "filelistfilename:list.efu",
            "includefilelist:list.efu",
            "parent:C:\\Windows",
            "infolder:C:\\Users",
            "child:secret.txt",
            "descendant:secret.txt",
            "root:C:\\",
            "path:Windows",
            "dupe:report",
            "sizedupe:100",
            "sha1:abc",
            "eval:1",
            "fromdisk:secret",
            "content&colon:secret",
            "content&#58:BEGIN PRIVATE KEY",
            "content&#x3a:BEGIN PRIVATE KEY",
            "report &#124: C&#58:\\Windows",
            "report &#x7c: other",
            "content&colon;secret",
            "content&#58;secret",
            "report &vert; other",
            "report &bar: other",
            "#colon:secret",
            "#eval:1",
            "[content:secret]",
            "#[eval:1]",
            "[len:5]",
            "C:win.ini",
            "d:",
            "ancestor:C:\\Windows",
            "shell:Startup",
            "knownfolder:Desktop",
            "ini:foo",
            "exif:camera",
            "tag:secret",
            ":Zone.Identifier",
            "report | C:\\Windows\\System32",
            "<report|other>",
            "C:\\Windows\\win.ini",
            "regex:^secret",
            "foo\r\nbar",
            "foo\nbar",
            "foo\tbar",
        ] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 70,
                "method": "tools/call",
                "params": {
                    "name": "search_everything",
                    "arguments": { "query": bad_query }
                }
            })
            .to_string();
            let resp = parse_resp(handle_jsonrpc_message(&req));
            assert_eq!(
                resp["error"]["code"], -32602,
                "MCP search_everything must reject dangerous query {bad_query:?}"
            );
        }

        // Benign queries (including `&`, `#`, allowlisted filename operators, and regex mode) pass.
        for ok_query in ["R&D_report", "issue-#12", "ext:pdf report", "!ext:tmp notes"] {
            let args = json!({ "query": ok_query });
            assert!(
                parse_search_args(args.as_object().unwrap()).is_ok(),
                "benign MCP query {ok_query:?} must remain allowed"
            );
        }

        // Valid regex query with alternation & non-capturing group must still pass argument parsing.
        let regex_ok = json!({ "query": "(?:report|summary)_\\d+\\.pdf", "regex": true });
        assert!(parse_search_args(regex_ok.as_object().unwrap()).is_ok());

        // Relative `scope_root` must be rejected by `validate_local_disk_path`.
        let rel_scope = json!({
            "jsonrpc": "2.0",
            "id": 71,
            "method": "tools/call",
            "params": {
                "name": "search_everything",
                "arguments": { "query": "report", "scope_root": "relative/sub" }
            }
        })
        .to_string();
        assert_eq!(
            parse_resp(handle_jsonrpc_message(&rel_scope))["error"]["code"],
            -32602
        );

        // `verify_sha256` rejects manifests exceeding `MCP_VERIFY_MAX_ENTRIES` (1,000) immediately.
        let dir = temp_dir("verify-entry-cap");
        let huge_sidecar = dir.join("many.sha256");
        let zero = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let mut content = String::new();
        for i in 0..=MCP_VERIFY_MAX_ENTRIES {
            content.push_str(&format!("{zero}  file_{i}.bin\n"));
        }
        std::fs::write(&huge_sidecar, &content).unwrap();
        let req_many = json!({
            "jsonrpc": "2.0",
            "id": 72,
            "method": "tools/call",
            "params": {
                "name": "verify_sha256",
                "arguments": { "sidecar_path": huge_sidecar.display().to_string() }
            }
        })
        .to_string();
        let resp_many = parse_resp(handle_jsonrpc_message(&req_many));
        assert_eq!(resp_many["result"]["isError"], true);
        let text = resp_many["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("exceeding maximum allowed limit"),
            "expected entry-cap rejection error, got: {text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
