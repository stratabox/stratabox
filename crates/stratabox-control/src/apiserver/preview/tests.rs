use super::*;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::BackendKind;

#[test]
fn parse_preview_host_validates_port_sandbox_id_and_base_domain() {
    let sid = SandboxId::new("edge-01", BackendKind::MicroVm, "deadbeef1234").unwrap();
    let host = format!("8000-{sid}.sandbox.yourdomain.com");

    let parsed = parse_preview_host(&host, None).expect("permissive wildcard match");
    assert_eq!(parsed.port, 8000);
    assert_eq!(parsed.sandbox_id, sid);

    let with_port = format!("5173-{sid}.sandbox.localhost:18080");
    let parsed_port = parse_preview_host(&with_port, None).unwrap();
    assert_eq!(parsed_port.port, 5173);
    assert_eq!(parsed_port.sandbox_id, sid);

    assert_eq!(
        parse_preview_host(&host, Some("sandbox.yourdomain.com")).unwrap(),
        parsed
    );
    assert!(parse_preview_host(&host, Some("other.domain.com")).is_none());

    let dotted = SandboxId::new("gpu.node_9", BackendKind::MicroVm, "99ff00").unwrap();
    let dotted_host = format!("9222-{dotted}.sandbox.localhost");
    let parsed_dotted = parse_preview_host(&dotted_host, None).unwrap();
    assert_eq!(parsed_dotted.port, 9222);
    assert_eq!(parsed_dotted.sandbox_id, dotted);

    for bad in [
        "",
        "127.0.0.1:18080",
        "[::1]:18080",
        "api.yourdomain.com",
        "0-stratabox-edge-01-ctr-abc.sandbox.localhost",
        "08000-stratabox-edge-01-ctr-abc.sandbox.localhost",
        "70000-stratabox-edge-01-ctr-abc.sandbox.localhost",
        "8000-not-a-sandbox.sandbox.localhost",
        "8000-stratabox-edge-01-ctr-abc",
    ] {
        assert!(
            parse_preview_host(bad, None).is_none(),
            "expected None for '{bad}'"
        );
    }
}
