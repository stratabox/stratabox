//! Aether binary stream (`[json_len][bin_len]` fixed & `BIN_LEN_CHUNKED`) to Axum `Body` adapter.

use crate::service::EdgeDaemon;
use crate::state::{ActiveOpGuard, SandboxRecord};
use axum::body::{Body, Bytes};
use std::io;
use std::sync::Arc;
use stratabox_proto::{
    read_next_binary_chunk, BoxedAetherStream, BINARY_STREAM_CHUNK_BYTES, BIN_LEN_CHUNKED,
};
use tokio::io::AsyncReadExt;

enum AetherStreamState {
    Fixed {
        stream: Option<BoxedAetherStream>,
        rem: u64,
        record: Arc<SandboxRecord>,
        expected_gen: u64,
        _active: ActiveOpGuard,
    },
    Chunked {
        stream: Option<BoxedAetherStream>,
        record: Arc<SandboxRecord>,
        expected_gen: u64,
        _active: ActiveOpGuard,
    },
    Done,
}

pub(super) fn build_aether_binary_body_stream(
    stream: BoxedAetherStream,
    bin_len: u32,
    record: Arc<SandboxRecord>,
    expected_gen: u64,
    active: ActiveOpGuard,
) -> Body {
    if bin_len == 0 {
        EdgeDaemon::return_stream_if_still_valid(&record, expected_gen, stream);
        drop(active);
        return Body::empty();
    }

    let init_state = if bin_len == BIN_LEN_CHUNKED {
        AetherStreamState::Chunked {
            stream: Some(stream),
            record,
            expected_gen,
            _active: active,
        }
    } else {
        AetherStreamState::Fixed {
            stream: Some(stream),
            rem: bin_len as u64,
            record,
            expected_gen,
            _active: active,
        }
    };

    let body_stream = futures::stream::unfold(init_state, |state| async move {
        match state {
            AetherStreamState::Done => None,
            AetherStreamState::Fixed {
                mut stream,
                rem,
                record,
                expected_gen,
                _active,
            } => {
                let mut s = stream.take()?;
                if rem == 0 {
                    EdgeDaemon::return_stream_if_still_valid(&record, expected_gen, s);
                    return None;
                }
                let step = (rem.min(BINARY_STREAM_CHUNK_BYTES as u64)) as usize;
                let mut buf = vec![0u8; step];
                match s.read(&mut buf).await {
                    Ok(0) => Some((
                        Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF in Aether binary stream",
                        )),
                        AetherStreamState::Done,
                    )),
                    Ok(n) => {
                        buf.truncate(n);
                        record.touch_active();
                        let next_rem = rem - (n as u64);
                        if next_rem == 0 {
                            EdgeDaemon::return_stream_if_still_valid(&record, expected_gen, s);
                            Some((Ok(Bytes::from(buf)), AetherStreamState::Done))
                        } else {
                            Some((
                                Ok(Bytes::from(buf)),
                                AetherStreamState::Fixed {
                                    stream: Some(s),
                                    rem: next_rem,
                                    record,
                                    expected_gen,
                                    _active,
                                },
                            ))
                        }
                    }
                    Err(e) => Some((Err(e), AetherStreamState::Done)),
                }
            }
            AetherStreamState::Chunked {
                mut stream,
                record,
                expected_gen,
                _active,
            } => {
                let mut s = stream.take()?;
                match read_next_binary_chunk(&mut s).await {
                    Ok(Some(chunk)) => {
                        record.touch_active();
                        Some((
                            Ok(Bytes::from(chunk)),
                            AetherStreamState::Chunked {
                                stream: Some(s),
                                record,
                                expected_gen,
                                _active,
                            },
                        ))
                    }
                    Ok(None) => {
                        EdgeDaemon::return_stream_if_still_valid(&record, expected_gen, s);
                        None
                    }
                    Err(re) => Some((
                        Err(io::Error::other(re.to_string())),
                        AetherStreamState::Done,
                    )),
                }
            }
        }
    });

    Body::from_stream(body_stream)
}
