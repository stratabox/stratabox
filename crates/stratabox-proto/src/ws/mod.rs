//! Shared zero-extra-dependency RFC 6455 WebSocket handshake, masking, and binary/text frame
//! codec (`#[cfg(feature = "host")]`) used across `stratabox-daemon`, `stratabox-control`, and
//! `stratabox-edge`.

mod handshake;
#[cfg(test)]
mod tests;

pub use handshake::{
    client_http11_ws_handshake, PrefixedReader, WsClientHandshakeOk, WsHandshakeError,
    MAX_WS_HTTP_HEAD_BYTES,
};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

/// RFC 6455 §4.2.2 magic GUID concatenated with `Sec-WebSocket-Key` before SHA-1 + Base64.
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum single RFC 6455 frame payload accepted by [`read_ws_frame`] (64 MiB).
pub const MAX_WS_FRAME_BYTES: usize = 64 * 1024 * 1024;

const INITIAL_WS_ALLOC_CAP: usize = 64 * 1024;

/// Generate a fresh random 16-byte Base64 `Sec-WebSocket-Key` header value.
pub fn generate_websocket_key() -> String {
    B64_STD.encode(Uuid::new_v4().as_bytes())
}

/// Compute RFC 6455 `Sec-WebSocket-Accept = Base64(SHA-1(sec_key + WS_GUID))`.
pub fn compute_websocket_accept(sec_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    B64_STD.encode(sha1_digest(&input))
}

/// Apply RFC 6455 §5.3 symmetric 4-byte XOR masking (`payload[i] ^= mask[i & 3]`) in-place.
#[inline]
pub fn apply_ws_mask(payload: &mut [u8], mask: [u8; 4]) {
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i & 3];
    }
}

/// RFC 6455 4-bit frame opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsOpcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
    Other(u8),
}

impl WsOpcode {
    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw & 0x0f {
            0x0 => Self::Continuation,
            0x1 => Self::Text,
            0x2 => Self::Binary,
            0x8 => Self::Close,
            0x9 => Self::Ping,
            0xA => Self::Pong,
            other => Self::Other(other),
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
            Self::Other(v) => v & 0x0f,
        }
    }
}

/// Decoded RFC 6455 frame (payload already unmasked if the wire `MASK` bit was set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsRawFrame {
    pub fin: bool,
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

/// Encode an RFC 6455 frame into wire bytes, applying `mask` if `Some(mask_key)`.
pub fn encode_ws_frame(
    fin: bool,
    opcode: WsOpcode,
    payload: &[u8],
    mask: Option<[u8; 4]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    let b0 = (if fin { 0x80 } else { 0x00 }) | opcode.as_u8();
    out.push(b0);

    let mask_bit = if mask.is_some() { 0x80u8 } else { 0x00u8 };
    let len = payload.len();
    if len <= 125 {
        out.push(mask_bit | (len as u8));
    } else if len <= 65_535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if let Some(mask_key) = mask {
        out.extend_from_slice(&mask_key);
        let payload_start = out.len();
        out.extend_from_slice(payload);
        apply_ws_mask(&mut out[payload_start..], mask_key);
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// Write and flush an RFC 6455 frame to `writer` (generating a fresh random 4-byte mask when `masked`).
pub async fn write_ws_frame<W>(
    writer: &mut W,
    fin: bool,
    opcode: WsOpcode,
    payload: &[u8],
    masked: bool,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mask = if masked {
        let bytes = Uuid::new_v4();
        let b = bytes.as_bytes();
        Some([b[0], b[1], b[2], b[3]])
    } else {
        None
    };
    let wire = encode_ws_frame(fin, opcode, payload, mask);
    writer.write_all(&wire).await?;
    writer.flush().await
}

/// Read and unmask a single RFC 6455 frame from `reader`, returning `Ok(None)` on clean EOF
/// before the first header byte.
pub async fn read_ws_frame<R>(reader: &mut R) -> io::Result<Option<WsRawFrame>>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut b0 = [0u8; 1];
    let n = reader.read(&mut b0).await?;
    if n == 0 {
        return Ok(None);
    }
    let mut b1 = [0u8; 1];
    reader.read_exact(&mut b1).await?;

    let fin = (b0[0] & 0x80) != 0;
    let opcode = WsOpcode::from_u8(b0[0]);
    let masked = (b1[0] & 0x80) != 0;
    let mut len = (b1[0] & 0x7f) as usize;

    if len == 126 {
        let mut ext = [0u8; 2];
        reader.read_exact(&mut ext).await?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        reader.read_exact(&mut ext).await?;
        let raw_u64 = u64::from_be_bytes(ext);
        if raw_u64 > (MAX_WS_FRAME_BYTES as u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("WebSocket frame ({raw_u64} bytes) exceeds 64 MiB limit"),
            ));
        }
        len = raw_u64 as usize;
    }

    let mask_key = if masked {
        let mut mk = [0u8; 4];
        reader.read_exact(&mut mk).await?;
        Some(mk)
    } else {
        None
    };

    let mut payload = Vec::with_capacity(len.min(INITIAL_WS_ALLOC_CAP));
    let got = reader.take(len as u64).read_to_end(&mut payload).await?;
    if got < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF mid-WebSocket frame payload",
        ));
    }

    if let Some(mask) = mask_key {
        apply_ws_mask(&mut payload, mask);
    }

    Ok(Some(WsRawFrame {
        fin,
        opcode,
        payload,
    }))
}

/// Pure-Rust RFC 3174 SHA-1 used exclusively for RFC 6455 `Sec-WebSocket-Accept` computation.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, &word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}
