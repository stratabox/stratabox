//! Unit tests for `time_machine::gateway` auth extraction, IMDS SSRF protection, and tunnel HTTP inspection.

use super::connect_tunnel::try_parse_http_in_tunnel;
use super::http_proxy::{
    extract_proxy_token_from_headers, extract_token_from_auth_value, parse_http_target_url,
    split_authority_host_port,
};
use super::{format_host_port, is_blocked_imds_host};
use axum::http::header::PROXY_AUTHORIZATION;
use axum::http::{HeaderMap, HeaderValue};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;

#[test]
fn capability_token_extraction_and_imds_guard_work() {
    let basic = format!("Basic {}", B64_STD.encode("sbx:tok_abc123"));
    assert_eq!(
        extract_token_from_auth_value(&basic).as_deref(),
        Some("tok_abc123")
    );
    assert_eq!(
        extract_token_from_auth_value("Bearer tok_xyz").as_deref(),
        Some("tok_xyz")
    );

    let mut headers = HeaderMap::new();
    headers.insert(PROXY_AUTHORIZATION, HeaderValue::from_str(&basic).unwrap());
    assert_eq!(
        extract_proxy_token_from_headers(&headers, None).as_deref(),
        Some("tok_abc123")
    );
    assert_eq!(
        extract_proxy_token_from_headers(&HeaderMap::new(), Some("sbx:tok_uri@127.0.0.1:8080"))
            .as_deref(),
        Some("tok_uri")
    );

    assert!(is_blocked_imds_host("169.254.169.254"));
    assert!(is_blocked_imds_host("metadata.google.internal"));
    assert!(is_blocked_imds_host("[fd00:ec2::254]"));
    assert!(!is_blocked_imds_host("github.com"));
    assert!(!is_blocked_imds_host("127.0.0.1"));
}

#[test]
fn authority_url_and_inner_tunnel_http_parsing_work() {
    assert_eq!(
        split_authority_host_port("[::1]:8443", 443),
        ("::1".to_string(), 8443)
    );
    assert_eq!(format_host_port("::1", 8443), "[::1]:8443");
    assert_eq!(
        parse_http_target_url(
            "https://GitHub.com/Django/Django.git/info/refs?service=git-upload-pack"
        ),
        Some((
            "https".to_string(),
            "github.com".to_string(),
            443,
            "/Django/Django.git/info/refs".to_string(),
            Some("service=git-upload-pack".to_string()),
        ))
    );

    let inner = b"GET /django/django.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: github.com\r\n\r\n";
    assert_eq!(
        try_parse_http_in_tunnel(inner, "127.0.0.1"),
        Some((
            "github.com".to_string(),
            "/django/django.git/info/refs".to_string(),
            Some("service=git-upload-pack".to_string()),
        ))
    );
}
