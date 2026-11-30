//! Sandbox ID codec (`stratabox-<edge_id>-<backend_code>-<uid>`) and snapshot ID validation.
//!
//! Enables stateless `apiserver` replicas to extract the owning `edge_id` in O(1) time
//! with zero heap allocation and zero per-sandbox control-plane database lookups.

use crate::error::{ApiError, ApiResult};
use crate::models::BackendKind;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;
use uuid::Uuid;

pub const SANDBOX_ID_PREFIX: &str = "stratabox-";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdParseError {
    #[error("sandbox id must start with 'stratabox-'")]
    MissingPrefix,
    #[error("sandbox id must have format 'stratabox-<edge_id>-<backend_code>-<uid>'")]
    MalformedSegments,
    #[error("empty edge_id in sandbox id")]
    EmptyEdgeId,
    #[error("empty uid in sandbox id or invalid hyphen in uid")]
    InvalidUid,
    #[error("unknown backend code '{0}' in sandbox id")]
    UnknownBackendCode(String),
    #[error("invalid character in sandbox id component")]
    InvalidCharacters,
}

/// Zero-allocation borrowed view into a parsed `stratabox-<edge_id>-<backend_code>-<uid>` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxIdParts<'a> {
    pub edge_id: &'a str,
    pub backend: BackendKind,
    pub uid: &'a str,
}

/// Canonical StrataBox Sandbox ID (`stratabox-<edge_id>-<backend_code>-<uid>`).
///
/// Serializes and deserializes transparently as a single JSON string while guaranteeing
/// O(1) `edge_id()`, `backend()`, and `uid()` accessors.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SandboxId {
    raw: String,
    edge_end: usize,
    uid_start: usize,
    backend: BackendKind,
}

impl SandboxId {
    /// Construct a validated `SandboxId` from explicit components using canonical `"stratabox-"`.
    ///
    /// - `edge_id`: non-empty ASCII (`[A-Za-z0-9_.-]`); hyphens inside `edge_id` (e.g. `edge-01`)
    ///   are supported cleanly because `uid` is hyphen-free.
    /// - `uid`: non-empty ASCII (`[A-Za-z0-9_]`, no hyphens).
    pub fn new(
        edge_id: impl AsRef<str>,
        backend: BackendKind,
        uid: impl AsRef<str>,
    ) -> Result<Self, IdParseError> {
        let edge_id = edge_id.as_ref();
        let uid = uid.as_ref();
        validate_edge_id(edge_id)?;
        validate_uid(uid)?;
        Ok(Self::from_validated_parts(edge_id, backend, uid))
    }

    fn from_validated_parts(edge_id: &str, backend: BackendKind, uid: &str) -> Self {
        let code = backend.short_code();
        let raw = format!("{SANDBOX_ID_PREFIX}{edge_id}-{code}-{uid}");
        let edge_end = SANDBOX_ID_PREFIX.len() + edge_id.len();
        let uid_start = edge_end + 1 + code.len() + 1;
        Self {
            raw,
            edge_end,
            uid_start,
            backend,
        }
    }

    /// Generate a fresh globally unique `SandboxId` using a 32-hex-char hyphenless UUIDv4.
    pub fn generate(edge_id: impl AsRef<str>, backend: BackendKind) -> Result<Self, IdParseError> {
        let uid = Uuid::new_v4().simple().to_string();
        let edge_id = edge_id.as_ref();
        validate_edge_id(edge_id)?;
        Ok(Self::from_validated_parts(edge_id, backend, &uid))
    }

    /// Parse a canonical `"stratabox-..."` string into an owned `SandboxId` in O(1) time.
    pub fn parse(s: &str) -> Result<Self, IdParseError> {
        let parts = Self::parse_parts(s)?;
        Ok(Self::from_validated_parts(
            parts.edge_id,
            parts.backend,
            parts.uid,
        ))
    }

    /// Zero-allocation O(1) parser returning borrowed `(edge_id, backend, uid)` slices.
    pub fn parse_parts(s: &str) -> Result<SandboxIdParts<'_>, IdParseError> {
        let rest = s
            .strip_prefix(SANDBOX_ID_PREFIX)
            .ok_or(IdParseError::MissingPrefix)?;
        let (before_uid, uid) = rest
            .rsplit_once('-')
            .ok_or(IdParseError::MalformedSegments)?;
        validate_uid(uid)?;

        let (edge_id, backend_code) = before_uid
            .rsplit_once('-')
            .ok_or(IdParseError::MalformedSegments)?;
        validate_edge_id(edge_id)?;

        let backend = BackendKind::from_code(backend_code)
            .ok_or_else(|| IdParseError::UnknownBackendCode(backend_code.to_string()))?;

        Ok(SandboxIdParts {
            edge_id,
            backend,
            uid,
        })
    }

    /// Stateless O(1) zero-allocation `edge_id` extraction directly from a `&str` path param.
    pub fn extract_edge_id(s: &str) -> Result<&str, IdParseError> {
        Ok(Self::parse_parts(s)?.edge_id)
    }

    /// Owning `edge_id` slice (O(1)).
    #[inline]
    pub fn edge_id(&self) -> &str {
        &self.raw[SANDBOX_ID_PREFIX.len()..self.edge_end]
    }

    /// Encoded `BackendKind` (O(1)).
    #[inline]
    pub const fn backend(&self) -> BackendKind {
        self.backend
    }

    /// Canonical short backend code (`"fn"`, `"ctr"`, `"uvm"`, `"vm"`).
    #[inline]
    pub const fn backend_code(&self) -> &'static str {
        self.backend.short_code()
    }

    /// Unique suffix component (O(1)).
    #[inline]
    pub fn uid(&self) -> &str {
        &self.raw[self.uid_start..]
    }

    /// Full canonical `stratabox-<edge_id>-<backend_code>-<uid>` string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

fn validate_edge_id(edge_id: &str) -> Result<(), IdParseError> {
    if edge_id.is_empty() {
        return Err(IdParseError::EmptyEdgeId);
    }
    if !edge_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(IdParseError::InvalidCharacters);
    }
    Ok(())
}

fn validate_uid(uid: &str) -> Result<(), IdParseError> {
    if uid.is_empty() || uid.contains('-') {
        return Err(IdParseError::InvalidUid);
    }
    if !uid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(IdParseError::InvalidCharacters);
    }
    Ok(())
}

/// Validate a user-supplied VM `snapshot_id` (`<= 128` chars, non-empty, no path separators,
/// traversal `..`, `.`, whitespace, NUL, or control characters).
pub fn validate_snapshot_id(raw: &str) -> ApiResult<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed.len() > 128
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ApiError::invalid_argument(format!(
            "invalid snapshot_id '{raw}'"
        )));
    }
    Ok(trimmed)
}

/// Percent-encode a validated `snapshot_id` for safe single-segment URL path interpolation.
pub fn encode_snapshot_id_for_path(snapshot_id: &str) -> String {
    let mut encoded = String::with_capacity(snapshot_id.len());
    for &b in snapshot_id.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    encoded
}

/// Validate `raw` as a `snapshot_id` and return `(trimmed_id, url_encoded_id)`.
pub fn validate_and_encode_snapshot_id(raw: &str) -> ApiResult<(String, String)> {
    let valid = validate_snapshot_id(raw)?;
    Ok((valid.to_string(), encode_snapshot_id_for_path(valid)))
}

impl fmt::Display for SandboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for SandboxId {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl FromStr for SandboxId {
    type Err = IdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SandboxId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for SandboxId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_id_roundtrip_all_backends() {
        for (backend, expected_code) in [
            (BackendKind::FnCall, "fn"),
            (BackendKind::Container, "ctr"),
            (BackendKind::MicroVm, "uvm"),
            (BackendKind::FullVm, "vm"),
        ] {
            let id = SandboxId::generate("edge-node-01", backend).unwrap();
            assert_eq!(id.edge_id(), "edge-node-01");
            assert_eq!(id.backend(), backend);
            assert_eq!(id.backend_code(), expected_code);
            assert_eq!(id.uid().len(), 32);

            let wire = id.to_string();
            assert!(wire.starts_with(&format!("stratabox-edge-node-01-{expected_code}-")));
            assert_eq!(SandboxId::extract_edge_id(&wire).unwrap(), "edge-node-01");

            let parsed = SandboxId::parse(&wire).unwrap();
            assert_eq!(parsed, id);

            let json = serde_json::to_string(&id).unwrap();
            let from_json: SandboxId = serde_json::from_str(&json).unwrap();
            assert_eq!(from_json, id);
        }
    }

    #[test]
    fn sandbox_id_rejects_malformed_inputs() {
        assert_eq!(
            SandboxId::parse("sbx-edge1-ctr-123"),
            Err(IdParseError::MissingPrefix)
        );
        assert_eq!(
            SandboxId::parse("stratabox--ctr-123"),
            Err(IdParseError::EmptyEdgeId)
        );
        assert_eq!(
            SandboxId::parse("stratabox-edge1-unknown-123"),
            Err(IdParseError::UnknownBackendCode("unknown".into()))
        );
        assert_eq!(
            SandboxId::new("edge1", BackendKind::Container, "bad-hyphen"),
            Err(IdParseError::InvalidUid)
        );
    }

    #[test]
    fn sandbox_id_parses_canonical_stratabox_prefix_with_dotted_edge_ids() {
        for (raw, expected_edge, expected_backend, expected_uid) in [
            (
                "stratabox-edge-01-ctr-abc123",
                "edge-01",
                BackendKind::Container,
                "abc123",
            ),
            (
                "stratabox-gpu.node_9-uvm-99ff00",
                "gpu.node_9",
                BackendKind::MicroVm,
                "99ff00",
            ),
            (
                "stratabox-gpu.node_9-vm-77aa",
                "gpu.node_9",
                BackendKind::FullVm,
                "77aa",
            ),
        ] {
            let parts = SandboxId::parse_parts(raw).unwrap();
            assert_eq!(parts.edge_id, expected_edge);
            assert_eq!(parts.backend, expected_backend);
            assert_eq!(parts.uid, expected_uid);
            assert_eq!(SandboxId::extract_edge_id(raw).unwrap(), expected_edge);

            let parsed = SandboxId::parse(raw).unwrap();
            assert_eq!(parsed.as_str(), raw);
            assert_eq!(parsed.to_string(), raw);
            assert_eq!(parsed.edge_id(), expected_edge);
            assert_eq!(parsed.backend(), expected_backend);
            assert_eq!(parsed.uid(), expected_uid);

            let json = serde_json::to_string(&parsed).unwrap();
            assert_eq!(json, format!("\"{raw}\""));
            let roundtrip: SandboxId = serde_json::from_str(&json).unwrap();
            assert_eq!(roundtrip, parsed);
            assert_eq!(roundtrip.as_str(), raw);
        }

        let fresh = SandboxId::new("edge-01", BackendKind::Container, "abc123").unwrap();
        assert_eq!(fresh.as_str(), "stratabox-edge-01-ctr-abc123");
    }

    #[test]
    fn snapshot_id_validation_and_encoding() {
        assert_eq!(
            validate_snapshot_id("  snap-v1:base_01  ").unwrap(),
            "snap-v1:base_01"
        );
        let (clean, enc) = validate_and_encode_snapshot_id("snap+tag#1").unwrap();
        assert_eq!(clean, "snap+tag#1");
        assert_eq!(enc, "snap%2Btag%231");

        for bad in [
            "",
            "   ",
            ".",
            "..",
            "../etc",
            "a/b",
            "a\\b",
            "has space",
            "a\0b",
        ] {
            let err = validate_snapshot_id(bad).unwrap_err();
            assert_eq!(err.code, crate::error::ErrorCode::InvalidArgument);
        }
    }
}
