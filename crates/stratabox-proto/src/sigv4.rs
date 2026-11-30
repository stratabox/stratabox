//! Shared AWS Signature Version 4 (`AWS4-HMAC-SHA256`) S3 request signer, RFC 3986 URI encoder,
//! and S3 endpoint URL parser (`#[cfg(feature = "host")]`).

use crate::crypto::{hmac_sha256, hmac_sha256_hex, sha256_hex, EMPTY_SHA256_HEX};
use crate::time_util::format_amz_datetime;
use std::collections::BTreeMap;

/// Sentinel `x-amz-content-sha256` value for unsigned streaming S3 payloads.
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// SHA-256 hex digest of an empty request body (`b""`), used on `GET` and `HEAD` S3 requests.
pub const EMPTY_PAYLOAD_SHA256: &str = EMPTY_SHA256_HEX;

/// AWS SigV4 `UriEncode` (RFC 3986 unreserved characters `A-Za-z0-9-_.~` left unescaped;
/// `'/'` left unescaped iff `encode_slash == false`).
pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        let is_unreserved =
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~';
        if is_unreserved || (b == b'/' && !encode_slash) {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Input parameters for [`sign_s3_v4_request`].
#[derive(Debug, Clone, Copy)]
pub struct SigV4Params<'a> {
    pub method: &'a str,
    /// Raw, unencoded URI path (e.g. `"/my-bucket/key/with:colon"`).
    /// [`sign_s3_v4_request`] performs a single `aws_uri_encode(raw_uri_path, false)` pass so
    /// percent-escapes are never double-encoded (`%25`).
    pub raw_uri_path: &'a str,
    /// Pre-sorted canonical query string (usually `""`).
    pub canonical_query: &'a str,
    /// HTTP `Host` header authority (`"127.0.0.1:9000"`, `"[::1]"`, or `"bucket.s3.amazonaws.com"`).
    pub host_header: &'a str,
    /// Additional headers to include in `SignedHeaders` (e.g. `&[("range", "bytes=0-9")]`).
    pub extra_headers: &'a [(&'a str, &'a str)],
    /// Hex SHA-256 of request body, [`EMPTY_PAYLOAD_SHA256`], or [`UNSIGNED_PAYLOAD`].
    pub payload_sha256: &'a str,
    pub region: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub session_token: Option<&'a str>,
    pub epoch_secs: u64,
}

/// Computed AWS Signature Version 4 headers and canonical artifacts for an S3 HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    pub authorization: String,
    pub amz_date: String,
    pub date_stamp: String,
    pub payload_sha256: String,
    /// Single-encoded canonical URI path (leading `'/'`) matching the wire HTTP request target.
    pub canonical_uri: String,
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signature: String,
    /// Sorted `(lowercase_header_name, trimmed_value)` map included in `SignedHeaders`.
    pub headers: BTreeMap<String, String>,
}

/// Compute AWS Signature Version 4 (`AWS4-HMAC-SHA256`) over an S3 request with a single
/// `aws_uri_encode(..., false)` pass over `params.raw_uri_path`.
pub fn sign_s3_v4_request(params: &SigV4Params<'_>) -> SignedHeaders {
    let (amz_date, date_stamp) = format_amz_datetime(params.epoch_secs);

    let mut headers = BTreeMap::new();
    headers.insert("host".to_string(), params.host_header.trim().to_string());
    headers.insert(
        "x-amz-content-sha256".to_string(),
        params.payload_sha256.trim().to_string(),
    );
    headers.insert("x-amz-date".to_string(), amz_date.clone());
    if let Some(tok) = params.session_token.filter(|s| !s.is_empty()) {
        headers.insert("x-amz-security-token".to_string(), tok.trim().to_string());
    }
    for &(k, v) in params.extra_headers {
        headers.insert(k.to_ascii_lowercase(), v.trim().to_string());
    }

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    let signed_headers_str = signed_names.join(";");

    let canonical_uri = if params.raw_uri_path.starts_with('/') {
        aws_uri_encode(params.raw_uri_path, false)
    } else {
        format!("/{}", aws_uri_encode(params.raw_uri_path, false))
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        params.method.to_ascii_uppercase(),
        canonical_uri,
        params.canonical_query,
        canonical_headers,
        signed_headers_str,
        params.payload_sha256.trim()
    );

    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", params.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", params.secret_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, params.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hmac_sha256_hex(&k_signing, string_to_sign.as_bytes());

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers_str}, Signature={signature}",
        params.access_key
    );

    SignedHeaders {
        authorization,
        amz_date,
        date_stamp,
        payload_sha256: params.payload_sha256.trim().to_string(),
        canonical_uri,
        canonical_request,
        string_to_sign,
        signature,
        headers,
    }
}

/// Parsed HTTP/HTTPS S3 endpoint URL with IPv4/IPv6 authority normalization and loopback detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEndpointUrl {
    /// `"http"` or `"https"`.
    pub scheme: String,
    /// Authority with default port (`:80` on http, `:443` on https) stripped, e.g.
    /// `"127.0.0.1:9000"`, `"[::1]"`, `"[::1]:9000"`, or `"s3.us-east-1.amazonaws.com"`.
    pub authority: String,
    /// Host portion without `:port` (preserving `[` `]` brackets for IPv6 literals, e.g. `"[::1]"`).
    pub host: String,
    /// Normalized base path without leading or trailing `'/'` (empty when root).
    pub base_path: String,
    /// `true` iff `host` is `"127.0.0.1"`, `"localhost"` (case-insensitive), or `"[::1]"`.
    pub is_loopback: bool,
}

/// Parse and normalize an S3 HTTP/HTTPS endpoint URL, handling bracketed IPv6 literals (`[::1]`)
/// and default-port stripping cleanly.
pub fn parse_s3_endpoint_url(endpoint: &str) -> Result<ParsedEndpointUrl, String> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let (scheme_raw, rest) = trimmed.split_once("://").ok_or_else(|| {
        format!("S3 endpoint {endpoint:?} must include scheme ('http://' or 'https://')")
    })?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported S3 endpoint scheme {scheme_raw:?}"));
    }

    let (authority_raw, base_path_raw) = match rest.split_once('/') {
        Some((a, p)) => (a, p.trim_matches('/')),
        None => (rest, ""),
    };
    if authority_raw.is_empty() {
        return Err(format!("S3 endpoint {endpoint:?} has empty host"));
    }

    let authority = strip_default_port(&scheme, authority_raw);
    let host = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| format!("unterminated IPv6 bracket in S3 endpoint {endpoint:?}"))?;
        let after = &authority[close + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return Err(format!("invalid IPv6 authority in S3 endpoint {endpoint:?}"));
        }
        authority[..=close].to_string()
    } else {
        authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&authority)
            .to_string()
    };
    if host.is_empty() || host == "[]" {
        return Err(format!("S3 endpoint {endpoint:?} has empty host"));
    }

    let is_loopback = host == "127.0.0.1"
        || host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case("[::1]");

    Ok(ParsedEndpointUrl {
        scheme,
        authority,
        host,
        base_path: base_path_raw.to_string(),
        is_loopback,
    })
}

fn strip_default_port(scheme: &str, authority: &str) -> String {
    if scheme == "http" {
        if let Some(h) = authority.strip_suffix(":80") {
            return h.to_string();
        }
    } else if scheme == "https" {
        if let Some(h) = authority.strip_suffix(":443") {
            return h.to_string();
        }
    }
    authority.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aws_official_s3_sigv4_range_get_test_vector_and_single_uri_encode() {
        let signed = sign_s3_v4_request(&SigV4Params {
            method: "GET",
            raw_uri_path: "/test.txt",
            canonical_query: "",
            host_header: "examplebucket.s3.amazonaws.com",
            extra_headers: &[("range", "bytes=0-9")],
            payload_sha256: EMPTY_PAYLOAD_SHA256,
            region: "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            epoch_secs: 1_369_353_600,
        });

        assert_eq!(
            signed.signature,
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );

        let special = sign_s3_v4_request(&SigV4Params {
            method: "GET",
            raw_uri_path: "/my-bucket/env=prod/ns:1+v2/layers/python:3.12+cpu@rev 1/meta.erofs",
            canonical_query: "",
            host_header: "[::1]",
            extra_headers: &[],
            payload_sha256: UNSIGNED_PAYLOAD,
            region: "us-east-1",
            access_key: "AKIA",
            secret_key: "SECRET",
            session_token: Some("STS_TOK"),
            epoch_secs: 1_700_000_000,
        });
        assert_eq!(
            special.canonical_uri,
            "/my-bucket/env%3Dprod/ns%3A1%2Bv2/layers/python%3A3.12%2Bcpu%40rev%201/meta.erofs"
        );
        assert!(!special.canonical_uri.contains("%25"));
        assert_eq!(
            special.headers.get("x-amz-security-token").map(String::as_str),
            Some("STS_TOK")
        );
    }

    #[test]
    fn parse_s3_endpoint_url_handles_ipv4_ipv6_loopback_and_ports() {
        let lo_v6_80 = parse_s3_endpoint_url("http://[::1]:80/minio/").unwrap();
        assert_eq!(lo_v6_80.scheme, "http");
        assert_eq!(lo_v6_80.authority, "[::1]");
        assert_eq!(lo_v6_80.host, "[::1]");
        assert_eq!(lo_v6_80.base_path, "minio");
        assert!(lo_v6_80.is_loopback);

        let lo_v6_9000 = parse_s3_endpoint_url("http://[::1]:9000").unwrap();
        assert_eq!(lo_v6_9000.authority, "[::1]:9000");
        assert!(lo_v6_9000.is_loopback);

        let pub_v6 = parse_s3_endpoint_url("https://[2001:db8::1]:8443").unwrap();
        assert!(!pub_v6.is_loopback);

        let aws = parse_s3_endpoint_url("https://s3.us-east-1.amazonaws.com:443/").unwrap();
        assert_eq!(aws.authority, "s3.us-east-1.amazonaws.com");
        assert!(!aws.is_loopback);

        assert!(parse_s3_endpoint_url("ftp://127.0.0.1:9000").is_err());
        assert!(parse_s3_endpoint_url("127.0.0.1:9000").is_err());
        assert!(parse_s3_endpoint_url("http://[::1:9000").is_err());
    }
}
