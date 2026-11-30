use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn rfc6455_accept_key_and_mask_roundtrip() {
    assert_eq!(
        compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    let orig = b"Hello WebSocket PTY!";
    let mut buf = orig.to_vec();
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    apply_ws_mask(&mut buf, mask);
    assert_ne!(&buf[..], orig);
    apply_ws_mask(&mut buf, mask);
    assert_eq!(&buf[..], orig);
}

#[tokio::test]
async fn ws_frame_codec_and_coalesced_handshake_roundtrip() {
    let (mut client, mut server) = tokio::io::duplex(256 * 1024);

    let srv = tokio::spawn(async move {
        let mut req_buf = vec![0u8; 2048];
        let n = server.read(&mut req_buf).await.unwrap();
        let req_txt = String::from_utf8_lossy(&req_buf[..n]);
        let sec_key = req_txt
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap()
            .trim();
        let accept = compute_websocket_accept(sec_key);

        // Coalesce `101` response headers and the first binary frame in a single write.
        let mut wire = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: stratabox.v1\r\n\r\n"
        )
        .into_bytes();
        wire.extend_from_slice(&encode_ws_frame(
            true,
            WsOpcode::Binary,
            b"coalesced-hello",
            None,
        ));
        server.write_all(&wire).await.unwrap();
        server.flush().await.unwrap();

        let c_frame = read_ws_frame(&mut server).await.unwrap().unwrap();
        assert!(c_frame.fin);
        assert_eq!(c_frame.opcode, WsOpcode::Binary);
        assert_eq!(c_frame.payload.len(), 70 * 1024);
        write_ws_frame(&mut server, true, WsOpcode::Close, &[], false)
            .await
            .unwrap();
    });

    let hs = client_http11_ws_handshake(
        &mut client,
        "/v1/sandboxes/sbx-1/pty?cols=80",
        "127.0.0.1:18080",
        &[("Authorization", "Bearer root-token")],
    )
    .await
    .unwrap();
    assert_eq!(hs.selected_protocol.as_deref(), Some("stratabox.v1"));
    assert!(!hs.coalesced_bytes.is_empty());

    let (rx, mut tx) = tokio::io::split(client);
    let mut ws_rx = PrefixedReader::new(rx, hs.coalesced_bytes);
    let first = read_ws_frame(&mut ws_rx).await.unwrap().unwrap();
    assert_eq!(first.opcode, WsOpcode::Binary);
    assert_eq!(first.payload, b"coalesced-hello");

    let large = vec![0x5au8; 70 * 1024];
    write_ws_frame(&mut tx, true, WsOpcode::Binary, &large, true)
        .await
        .unwrap();
    let close = read_ws_frame(&mut ws_rx).await.unwrap().unwrap();
    assert_eq!(close.opcode, WsOpcode::Close);
    srv.await.unwrap();
}
