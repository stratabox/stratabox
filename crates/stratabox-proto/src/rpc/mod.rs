//! In-sandbox multiplexed wire protocol (`edge <-> aether <-> chronus`).
//!
//! Each frame over `AsyncRead + AsyncWrite` (`AF_UNIX`, `AF_VSOCK`, or TCP) begins with an
//! 8-byte big-endian header `[json_len: u32][bin_len: u32]`:
//! - `json_len` (`<= MAX_RPC_FRAME_BYTES`) bytes of UTF-8 JSON metadata immediately follow.
//! - Binary trailer immediately follows the JSON metadata:
//!   - `bin_len == 0`: no binary trailer (control RPC fast path).
//!   - `0 < bin_len < BIN_LEN_CHUNKED`: exact `bin_len` raw binary bytes follow (`reader.take(bin_len)`).
//!   - `bin_len == BIN_LEN_CHUNKED` (`u32::MAX`): multi-chunk binary continuation stream of
//!     `[chunk_len: u32 BE][chunk_bytes]` frames terminated by `[0u32 BE]` (or aborted mid-stream
//!     via `CHUNK_ABORT_BIT | err_len`), streaming files `> 64 MiB` and `> 4 GiB` in 64 KiB chunks
//!     with `O(1)` memory and zero Base64 overhead.

mod chunked;
mod framing;
mod types;

#[cfg(test)]
mod tests;

pub use chunked::*;
pub use framing::*;
pub use types::*;
