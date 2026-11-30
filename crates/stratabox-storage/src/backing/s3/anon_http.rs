//! Anonymous HTTP `Range` probing and `Content-Range` / `Content-Length` header parsers for
//! [`super::S3RangeBackend`].
//!
//! Hugging Face Hub LFS/Xet presigned URLs and many public CDN origins reject `HEAD` requests with
//! `403 Forbidden` or `405 Method Not Allowed` because presigned tokens are scoped to `GET`.
//! Probing via `GET` with `Range: bytes=0-0` resolves existence and total object byte length while
//! transferring at most 1 payload byte.

use reqwest::header::{HeaderMap, CONTENT_LENGTH, CONTENT_RANGE};
use reqwest::StatusCode;
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};

/// Parse `Content-Length` as `u64` if present and valid.
pub(super) fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// Parse an RFC 9110 `Content-Range` header value (case-insensitive `bytes` unit).
///
/// Returns:
/// - `Some(Some(total))` for `bytes <start>-<end>/<total>`
/// - `Some(None)` for `bytes <start>-<end>/*`
/// - `None` when malformed
pub(super) fn parse_content_range_total(raw: &str) -> Option<Option<u64>> {
    let trimmed = raw.trim();
    if trimmed.len() < 6 || !trimmed[..5].eq_ignore_ascii_case("bytes") {
        return None;
    }
    if !trimmed.as_bytes()[5].is_ascii_whitespace() {
        return None;
    }
    let rest = trimmed[5..].trim();
    let (range_part, total_part) = rest.split_once('/')?;
    if range_part.trim().is_empty() {
        return None;
    }
    let total_trimmed = total_part.trim();
    if total_trimmed == "*" {
        return Some(None);
    }
    total_trimmed.parse::<u64>().ok().map(Some)
}

/// Returns `true` when a `416 Range Not Satisfiable` response carries `Content-Range: bytes */0`,
/// indicating an existing 0-byte object probed with `Range: bytes=0-0`.
pub(super) fn is_zero_total_unsatisfiable_range(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_RANGE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.len() < 6
        || !trimmed[..5].eq_ignore_ascii_case("bytes")
        || !trimmed.as_bytes()[5].is_ascii_whitespace()
    {
        return false;
    }
    let Some((range_part, total_part)) = trimmed[5..].trim().split_once('/') else {
        return false;
    };
    range_part.trim() == "*" && total_part.trim().parse::<u64>() == Ok(0)
}

/// Execute a `GET` + `Range: bytes=0-0` probe and extract the object's total byte size.
pub(super) async fn probe_object_via_range_zero(
    req: reqwest::RequestBuilder,
    key: &str,
) -> ApiResult<Option<u64>> {
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("HTTP Range 0-0 probe {key} failed: {e}")))?;

    match resp.status() {
        StatusCode::PARTIAL_CONTENT => {
            let from_range = resp
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_total);
            let total = match from_range {
                Some(Some(total)) => total,
                Some(None) | None => parse_content_length(resp.headers()).unwrap_or(0),
            };
            Ok(Some(total))
        }
        StatusCode::RANGE_NOT_SATISFIABLE => {
            if is_zero_total_unsatisfiable_range(resp.headers()) {
                Ok(Some(0))
            } else {
                Err(ApiError::internal(format!(
                    "HTTP Range 0-0 probe {key} returned 416 without bytes */0 Content-Range"
                )))
            }
        }
        StatusCode::OK => {
            if let Some(len) = parse_content_length(resp.headers()) {
                return Ok(Some(len));
            }
            let bytes = resp.bytes().await.map_err(|e| {
                ApiError::internal(format!("HTTP 200 probe {key} body read failed: {e}"))
            })?;
            Ok(Some(bytes.len() as u64))
        }
        StatusCode::NO_CONTENT => Ok(Some(0)),
        StatusCode::NOT_FOUND => Ok(None),
        status => Err(ApiError::new(
            ErrorCode::from_http_status(status.as_u16()),
            format!("HTTP Range 0-0 probe {key} returned HTTP {status}"),
        )),
    }
}
