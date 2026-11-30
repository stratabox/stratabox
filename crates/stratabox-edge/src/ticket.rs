//! Direct-Edge HMAC-SHA256 transfer ticket signing, constant-time verification, and HTTP guard,
//! delegating cryptographic primitives directly to `stratabox_proto::crypto`.
//!
//! Format: `sbxt1.<claims_b64url_nopad>.<hmac_sha256_hex>`
//! - `claims` (`TransferTicketClaims`): `{ "v": 1, "sid": "<sandbox_id>", "exp": <ms>, "scope": "<scope>" }`
//! - `hmac_sha256`: RFC 2104 HMAC-SHA256 over `"stratabox-transfer-v1.<claims_b64url_nopad>"`
//!   verified via `stratabox_proto::crypto::constant_time_eq`.

use crate::service::EdgeDaemon;
use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use stratabox_proto::crypto::hmac_sha256_hex;
pub use stratabox_proto::crypto::{constant_time_eq, hmac_sha256};
use stratabox_proto::{
    now_epoch_ms, ApiError, ApiResult, TransferTicketClaims, TransferTicketScope,
    DEFAULT_TRANSFER_HMAC_SECRET, ENV_TRANSFER_HMAC_SECRET, HEADER_TRANSFER_TICKET,
};

const TICKET_VERSION_PREFIX: &str = "sbxt1";
const SIGNING_DOMAIN_PREFIX: &str = "stratabox-transfer-v1.";
const ENV_REQUIRE_TRANSFER_TICKET: &str = "STRATABOX_REQUIRE_TRANSFER_TICKET";

#[derive(Debug, Clone, Default)]
pub(crate) struct EdgeTicketPolicy {
    pub(crate) secret_override: Option<String>,
    pub(crate) require_ticket: Option<bool>,
}

/// Resolve the cluster HMAC secret from `STRATABOX_TRANSFER_HMAC_SECRET`, falling back to
/// `DEFAULT_TRANSFER_HMAC_SECRET` when unset or empty.
pub fn resolve_transfer_hmac_secret() -> String {
    std::env::var(ENV_TRANSFER_HMAC_SECRET)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_TRANSFER_HMAC_SECRET.to_string())
}

/// Sign a short-lived Direct-Edge transfer ticket with an explicit secret.
pub fn sign_transfer_ticket_with_secret(
    sandbox_id: &str,
    expires_at_ms: u64,
    scope: TransferTicketScope,
    secret: &[u8],
) -> ApiResult<String> {
    if sandbox_id.trim().is_empty() {
        return Err(ApiError::invalid_argument("sandbox_id must not be empty"));
    }
    let claims = TransferTicketClaims {
        v: 1,
        sid: sandbox_id.to_string(),
        exp: expires_at_ms,
        scope,
    };
    let claims_json = serde_json::to_vec(&claims)
        .map_err(|e| ApiError::internal(format!("failed serializing ticket claims: {e}")))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&claims_json);
    let signing_input = format!("{SIGNING_DOMAIN_PREFIX}{payload_b64}");
    let sig_hex = hmac_sha256_hex(secret, signing_input.as_bytes());
    Ok(format!("{TICKET_VERSION_PREFIX}.{payload_b64}.{sig_hex}"))
}

/// Sign a short-lived Direct-Edge transfer ticket using the configured cluster secret.
pub fn sign_transfer_ticket(
    sandbox_id: &str,
    expires_at_ms: u64,
    scope: TransferTicketScope,
) -> ApiResult<String> {
    let secret = resolve_transfer_hmac_secret();
    sign_transfer_ticket_with_secret(sandbox_id, expires_at_ms, scope, secret.as_bytes())
}

/// Verify a `sbxt1.<payload>.<sig>` transfer ticket against `expected_sandbox_id`, `now_ms`,
/// `require_write`, and `secret` using constant-time HMAC comparison.
pub fn verify_transfer_ticket_with_secret(
    raw_ticket: &str,
    expected_sandbox_id: &str,
    require_write: bool,
    secret: &[u8],
    now_ms: u64,
) -> ApiResult<TransferTicketClaims> {
    let trimmed = raw_ticket.trim();
    if trimmed.is_empty() {
        return Err(ApiError::unauthorized("empty x-stratabox-transfer-ticket"));
    }
    let mut parts = trimmed.split('.');
    let Some(ver) = parts.next() else {
        return Err(ApiError::unauthorized("malformed transfer ticket"));
    };
    let Some(payload_b64) = parts.next() else {
        return Err(ApiError::unauthorized("malformed transfer ticket"));
    };
    let Some(sig_hex) = parts.next() else {
        return Err(ApiError::unauthorized("malformed transfer ticket"));
    };
    if parts.next().is_some() || ver != TICKET_VERSION_PREFIX || payload_b64.is_empty() {
        return Err(ApiError::unauthorized(
            "malformed transfer ticket version or structure",
        ));
    }

    let sig_vec = hex::decode(sig_hex)
        .map_err(|_| ApiError::unauthorized("malformed transfer ticket signature hex"))?;
    let Ok(provided_mac) = <[u8; 32]>::try_from(sig_vec.as_slice()) else {
        return Err(ApiError::unauthorized(
            "invalid transfer ticket signature length",
        ));
    };

    let signing_input = format!("{SIGNING_DOMAIN_PREFIX}{payload_b64}");
    let expected_mac = hmac_sha256(secret, signing_input.as_bytes());
    if !constant_time_eq(&provided_mac, &expected_mac) {
        return Err(ApiError::unauthorized(
            "invalid transfer ticket HMAC signature",
        ));
    }

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ApiError::unauthorized("malformed transfer ticket payload encoding"))?;
    let claims: TransferTicketClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| ApiError::unauthorized("malformed transfer ticket claims JSON"))?;

    if claims.v != 1 {
        return Err(ApiError::unauthorized(format!(
            "unsupported transfer ticket version {}",
            claims.v
        )));
    }
    if claims.sid != expected_sandbox_id {
        return Err(ApiError::forbidden(format!(
            "transfer ticket is bound to sandbox '{}', not '{expected_sandbox_id}'",
            claims.sid
        )));
    }
    if now_ms > claims.exp {
        return Err(ApiError::unauthorized("transfer ticket has expired"));
    }
    if require_write && !claims.scope.allows_write() {
        return Err(ApiError::forbidden(
            "transfer ticket has read-only scope and cannot perform write operations",
        ));
    }
    if !require_write && !claims.scope.allows_read() {
        return Err(ApiError::forbidden(
            "transfer ticket has write-only scope and cannot perform read operations",
        ));
    }

    Ok(claims)
}

impl EdgeDaemon {
    /// Override the HMAC secret used by this `EdgeDaemon` to validate `x-stratabox-transfer-ticket`.
    pub fn set_transfer_hmac_secret(&self, secret: impl Into<String>) {
        self.inner.ticket_policy.write().secret_override = Some(secret.into());
    }

    /// Configure whether direct requests to `/v1/edge/sandboxes/{id}/files/*` must supply a valid
    /// `x-stratabox-transfer-ticket` header.
    pub fn set_require_transfer_ticket(&self, required: bool) {
        self.inner.ticket_policy.write().require_ticket = Some(required);
    }

    pub(crate) fn effective_transfer_hmac_secret(&self) -> String {
        if let Some(ref s) = self.inner.ticket_policy.read().secret_override {
            if !s.is_empty() {
                return s.clone();
            }
        }
        resolve_transfer_hmac_secret()
    }

    pub(crate) fn requires_transfer_ticket(&self) -> bool {
        if let Some(req) = self.inner.ticket_policy.read().require_ticket {
            return req;
        }
        std::env::var(ENV_REQUIRE_TRANSFER_TICKET)
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
    }

    /// Validate `x-stratabox-transfer-ticket` on an incoming Edge file/tar request.
    pub(crate) fn check_transfer_ticket(
        &self,
        headers: &HeaderMap,
        sandbox_id: &str,
        require_write: bool,
    ) -> ApiResult<()> {
        match headers.get(HEADER_TRANSFER_TICKET) {
            Some(raw_hv) => {
                let raw_str = raw_hv.to_str().map_err(|_| {
                    ApiError::unauthorized("x-stratabox-transfer-ticket contains non-ASCII bytes")
                        .with_edge_id(self.edge_id())
                })?;
                let secret = self.effective_transfer_hmac_secret();
                verify_transfer_ticket_with_secret(
                    raw_str,
                    sandbox_id,
                    require_write,
                    secret.as_bytes(),
                    now_epoch_ms(),
                )
                .map(|_| ())
                .map_err(|e| e.with_edge_id(self.edge_id()))
            }
            None => {
                if self.requires_transfer_ticket() {
                    Err(
                        ApiError::unauthorized("missing x-stratabox-transfer-ticket header")
                            .with_edge_id(self.edge_id()),
                    )
                } else {
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratabox_proto::ErrorCode;

    #[test]
    fn rfc4231_hmac_sha256_test_vector_and_constant_time_eq() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(constant_time_eq(&mac, &mac));
        let mut flipped = mac;
        flipped[31] ^= 0x01;
        assert!(!constant_time_eq(&mac, &flipped));
    }

    #[test]
    fn ticket_roundtrip_expiry_sandbox_binding_tampering_and_scope() {
        let secret = b"super-secret-cluster-hmac-key";
        let now = 1_750_000_000_000u64;
        let exp = now + 60_000;
        let sid_a = "stratabox-edge01-cnt-11223344";
        let sid_b = "stratabox-edge01-cnt-99887766";

        let rw_ticket =
            sign_transfer_ticket_with_secret(sid_a, exp, TransferTicketScope::ReadWrite, secret)
                .unwrap();
        let claims =
            verify_transfer_ticket_with_secret(&rw_ticket, sid_a, false, secret, now).unwrap();
        assert_eq!(claims.sid, sid_a);
        assert_eq!(claims.exp, exp);
        verify_transfer_ticket_with_secret(&rw_ticket, sid_a, true, secret, exp).unwrap();

        let exp_err = verify_transfer_ticket_with_secret(&rw_ticket, sid_a, false, secret, exp + 1)
            .unwrap_err();
        assert_eq!(exp_err.code, ErrorCode::Unauthorized);

        let sid_err =
            verify_transfer_ticket_with_secret(&rw_ticket, sid_b, false, secret, now).unwrap_err();
        assert_eq!(sid_err.code, ErrorCode::Forbidden);

        let mut tampered = rw_ticket.clone();
        let last = if tampered.ends_with('a') { 'b' } else { 'a' };
        tampered.pop();
        tampered.push(last);
        let sig_err =
            verify_transfer_ticket_with_secret(&tampered, sid_a, false, secret, now).unwrap_err();
        assert_eq!(sig_err.code, ErrorCode::Unauthorized);

        let wrong_secret_err =
            verify_transfer_ticket_with_secret(&rw_ticket, sid_a, false, b"other-key", now)
                .unwrap_err();
        assert_eq!(wrong_secret_err.code, ErrorCode::Unauthorized);

        let ro_ticket =
            sign_transfer_ticket_with_secret(sid_a, exp, TransferTicketScope::Read, secret)
                .unwrap();
        verify_transfer_ticket_with_secret(&ro_ticket, sid_a, false, secret, now).unwrap();
        let scope_err =
            verify_transfer_ticket_with_secret(&ro_ticket, sid_a, true, secret, now).unwrap_err();
        assert_eq!(scope_err.code, ErrorCode::Forbidden);
    }
}
