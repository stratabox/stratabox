//! Unit tests for `service::dataplane` HTTP tunnel header parsing and shared `stratabox_proto::ws` integration.

use super::port_tunnel::{
    is_hop_by_hop_header, parse_http_response_head, sanitize_header_line_val,
};
use stratabox_proto::ws::compute_websocket_accept;

#[test]
fn tunnel_http_response_head_and_rfc6455_accept_work() {
    assert_eq!(
        compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    assert!(is_hop_by_hop_header("transfer-encoding"));
    assert!(!is_hop_by_hop_header("content-type"));
    assert_eq!(sanitize_header_line_val("ok-val"), Some("ok-val"));
    assert_eq!(sanitize_header_line_val("bad\r\ninject"), None);

    let (status, headers) =
        parse_http_response_head(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Test: 1")
            .unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        headers,
        vec![
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("X-Test".to_string(), "1".to_string()),
        ]
    );
}
