//! Canonical REST route templates and URL path codecs shared across `stratabox-control`,
//! `stratabox-edge`, `stratabox-daemon`, and `stratabox-sdk-python` to guarantee zero URL mismatches.
//!
//! Note: Workspace uses `axum = "0.8"`, which uses `{param}` brace syntax in route templates.

use crate::error::{ApiError, ApiResult};

// Public ingress and control-plane routes (`stratabox-control`)

pub const HEALTHZ: &str = "/healthz";
pub const METRICS: &str = "/metrics";

pub const IAM_PROJECTS: &str = "/v1/iam/projects";
pub const IAM_PROJECT_BY_ID: &str = "/v1/iam/projects/{project_id}";
pub const IAM_PROJECT_QUOTAS: &str = "/v1/iam/projects/{project_id}/quotas";
pub const IAM_TOKENS: &str = "/v1/iam/tokens";
pub const IAM_AUTHORIZE: &str = "/v1/iam/authorize";

pub const WATCHER_FLEET: &str = "/v1/watcher/fleet";
pub const WATCHER_REGISTER_EDGE: &str = "/v1/watcher/edges/register";
pub const PLACEMENT_SELECT: &str = "/v1/placement/select";

pub const SANDBOXES: &str = "/v1/sandboxes";
pub const SANDBOX_BY_ID: &str = "/v1/sandboxes/{id}";
pub const SANDBOX_EXEC: &str = "/v1/sandboxes/{id}/exec";
pub const SANDBOX_STREAM_START: &str = "/v1/sandboxes/{id}/stream/start";
pub const SANDBOX_STREAM_INPUT: &str = "/v1/sandboxes/{id}/stream/input";
pub const SANDBOX_STREAM_POLL: &str = "/v1/sandboxes/{id}/stream/poll";
pub const SANDBOX_STREAM_KILL: &str = "/v1/sandboxes/{id}/stream/kill";
pub const SANDBOX_PTY_WS: &str = "/v1/sandboxes/{id}/pty";
pub const SANDBOX_FILE_READ: &str = "/v1/sandboxes/{id}/files/read";
pub const SANDBOX_FILE_WRITE: &str = "/v1/sandboxes/{id}/files/write";
pub const SANDBOX_FILE_RAW: &str = "/v1/sandboxes/{id}/files/raw";
pub const SANDBOX_FILES_BATCH_WRITE: &str = "/v1/sandboxes/{id}/files/batch_write";
pub const SANDBOX_FILES_DOWNLOAD_TAR: &str = "/v1/sandboxes/{id}/files/download_tar";
pub const SANDBOX_TAR_STREAM: &str = "/v1/sandboxes/{id}/files/tar_stream";
pub const SANDBOX_TRANSFER_TICKET: &str = "/v1/sandboxes/{id}/transfer_ticket";
pub const SANDBOX_FILE_LIST: &str = "/v1/sandboxes/{id}/files/list";
pub const SANDBOX_FILE_STAT: &str = "/v1/sandboxes/{id}/files/stat";
pub const SANDBOX_FILE_DELETE: &str = "/v1/sandboxes/{id}/files/delete";
pub const SANDBOX_DIFF_FILES: &str = "/v1/sandboxes/{id}/diff_files";
pub const SANDBOX_HTTP_PROXY: &str = "/v1/sandboxes/{id}/http";
pub const SANDBOX_SESSION_CLOSE: &str = "/v1/sandboxes/{id}/sessions/{session_id}/close";
pub const SANDBOX_PAUSE: &str = "/v1/sandboxes/{id}/pause";
pub const SANDBOX_RESUME: &str = "/v1/sandboxes/{id}/resume";
pub const SANDBOX_PACK_DIFF: &str = "/v1/sandboxes/{id}/pack_diff";
pub const SANDBOX_NETWORK_RULES: &str = "/v1/sandboxes/{id}/network_rules";
pub const SANDBOX_SNAPSHOTS: &str = "/v1/sandboxes/{id}/snapshots";
pub const SNAPSHOTS: &str = "/v1/snapshots";
pub const SNAPSHOT_BY_ID: &str = "/v1/snapshots/{snapshot_id}";
pub const SNAPSHOT_CLONE: &str = "/v1/snapshots/{snapshot_id}/clone";
pub const SANDBOX_FORK: &str = "/v1/sandboxes/{id}/fork";
pub const LAYERS: &str = "/v1/layers";
pub const LAYERS_IMPORT_OCI: &str = "/v1/layers/import_oci";
pub const LAYERS_UPLOAD: &str = "/v1/layers/upload";
pub const LAYER_BY_ID: &str = "/v1/layers/{*id}";
pub const FNCALL_INVOKE: &str = "/v1/fncall/invoke";

// Node-local daemon routes (`stratabox-edge`)

pub const EDGE_HEARTBEAT: &str = "/v1/edge/heartbeat";
pub const EDGE_SANDBOXES: &str = "/v1/edge/sandboxes";
pub const EDGE_SANDBOX_BY_ID: &str = "/v1/edge/sandboxes/{id}";
pub const EDGE_SANDBOX_EXEC: &str = "/v1/edge/sandboxes/{id}/exec";
pub const EDGE_SANDBOX_STREAM_START: &str = "/v1/edge/sandboxes/{id}/stream/start";
pub const EDGE_SANDBOX_STREAM_INPUT: &str = "/v1/edge/sandboxes/{id}/stream/input";
pub const EDGE_SANDBOX_STREAM_POLL: &str = "/v1/edge/sandboxes/{id}/stream/poll";
pub const EDGE_SANDBOX_STREAM_KILL: &str = "/v1/edge/sandboxes/{id}/stream/kill";
pub const EDGE_SANDBOX_FILE_READ: &str = "/v1/edge/sandboxes/{id}/files/read";
pub const EDGE_SANDBOX_FILE_WRITE: &str = "/v1/edge/sandboxes/{id}/files/write";
pub const EDGE_SANDBOX_FILE_RAW: &str = "/v1/edge/sandboxes/{id}/files/raw";
pub const EDGE_SANDBOX_FILES_BATCH_WRITE: &str = "/v1/edge/sandboxes/{id}/files/batch_write";
pub const EDGE_SANDBOX_FILES_DOWNLOAD_TAR: &str = "/v1/edge/sandboxes/{id}/files/download_tar";
pub const EDGE_SANDBOX_TAR_STREAM: &str = "/v1/edge/sandboxes/{id}/files/tar_stream";
pub const EDGE_SANDBOX_FILE_LIST: &str = "/v1/edge/sandboxes/{id}/files/list";
pub const EDGE_SANDBOX_FILE_STAT: &str = "/v1/edge/sandboxes/{id}/files/stat";
pub const EDGE_SANDBOX_FILE_DELETE: &str = "/v1/edge/sandboxes/{id}/files/delete";
pub const EDGE_SANDBOX_DIFF_FILES: &str = "/v1/edge/sandboxes/{id}/diff_files";
pub const EDGE_SANDBOX_HTTP_PROXY: &str = "/v1/edge/sandboxes/{id}/http";
pub const EDGE_SANDBOX_PTY_WS: &str = "/v1/edge/sandboxes/{id}/pty";
pub const EDGE_SANDBOX_PORT_TUNNEL: &str = "/v1/edge/sandboxes/{id}/port/{port}";
pub const EDGE_SANDBOX_SESSION_CLOSE: &str = "/v1/edge/sandboxes/{id}/sessions/{session_id}/close";
pub const EDGE_SANDBOX_PAUSE: &str = "/v1/edge/sandboxes/{id}/pause";
pub const EDGE_SANDBOX_RESUME: &str = "/v1/edge/sandboxes/{id}/resume";
pub const EDGE_SANDBOX_PACK_DIFF: &str = "/v1/edge/sandboxes/{id}/pack_diff";
pub const EDGE_SANDBOX_NETWORK_RULES: &str = "/v1/edge/sandboxes/{id}/network_rules";
pub const EDGE_SANDBOX_SNAPSHOTS: &str = "/v1/edge/sandboxes/{id}/snapshots";
pub const EDGE_SNAPSHOTS: &str = "/v1/edge/snapshots";
pub const EDGE_SNAPSHOT_BY_ID: &str = "/v1/edge/snapshots/{snapshot_id}";
pub const EDGE_SNAPSHOT_CLONE: &str = "/v1/edge/snapshots/{snapshot_id}/clone";
pub const EDGE_SNAPSHOT_REMOTE_MANIFEST: &str = "/v1/edge/snapshots/{snapshot_id}/remote_manifest";
pub const EDGE_SNAPSHOT_ARTIFACT: &str = "/v1/edge/snapshots/{snapshot_id}/artifacts/{artifact}";
pub const EDGE_SANDBOX_FORK: &str = "/v1/edge/sandboxes/{id}/fork";
pub const EDGE_LAYERS: &str = "/v1/edge/layers";
pub const EDGE_LAYERS_IMPORT_OCI: &str = "/v1/edge/layers/import_oci";
pub const EDGE_LAYERS_UPLOAD: &str = "/v1/edge/layers/upload";
pub const EDGE_LAYER_BY_ID: &str = "/v1/edge/layers/{*id}";
pub const EDGE_FNCALL_INVOKE: &str = "/v1/edge/fncall/invoke";

/// Internal headers carrying the original Preview URL target path+query and `Host` header
/// across `ApiServer -> Edge` port-tunnel hops.
pub const HEADER_FORWARD_URI: &str = "x-stratabox-forward-uri";
pub const HEADER_FORWARD_HOST: &str = "x-stratabox-forward-host";
pub use crate::constants::HEADER_TRANSFER_TICKET;

/// Translates an ingress `/v1/sandboxes/...` or `/v1/fncall/invoke` path into its target
/// `edge` URL (`{edge_endpoint}/v1/edge/...`).
pub fn to_edge_url(edge_endpoint: &str, public_path: &str) -> String {
    let base = edge_endpoint.trim_end_matches('/');
    if let Some(rest) = public_path.strip_prefix("/v1/") {
        format!("{base}/v1/edge/{rest}")
    } else {
        format!("{base}{public_path}")
    }
}

/// Decode a wildcard `{*id}` URL path parameter into a canonical non-empty `layer_id`.
pub fn decode_layer_id_path(raw: &str) -> ApiResult<String> {
    let stripped = raw.trim_start_matches('/');
    let bytes = stripped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    let decoded = String::from_utf8(out)
        .map_err(|e| ApiError::invalid_argument(format!("invalid UTF-8 in layer_id: {e}")))?;
    let trimmed = decoded.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(ApiError::invalid_argument("layer_id must not be empty"));
    }
    Ok(trimmed.to_string())
}

/// Percent-encode a `layer_id` for `/v1/layers/{*id}` or `/v1/edge/layers/{*id}`, preserving
/// path slashes (`/`) and tag colons (`:`).
pub fn encode_layer_id_for_edge_path(layer_id: &str) -> String {
    let mut out = String::with_capacity(layer_id.len());
    for &b in layer_id.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/' | b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn layer_id_path_codec_roundtrip_and_validation() {
        assert_eq!(
            encode_layer_id_for_edge_path("ws/swe-django:v1"),
            "ws/swe-django:v1"
        );
        let complex = "ws/repo a?b#c%25:v2";
        let encoded = encode_layer_id_for_edge_path(complex);
        assert_eq!(encoded, "ws/repo%20a%3Fb%23c%2525:v2");
        assert_eq!(
            decode_layer_id_path(&format!("/{encoded}")).unwrap(),
            complex
        );

        assert_eq!(
            decode_layer_id_path("/").unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            decode_layer_id_path("%FF%FE").unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }
}
