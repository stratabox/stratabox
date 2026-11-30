//! In-sandbox `aether` session multiplexer and `chronus` stateful execution worker.

pub mod aether;
pub mod builtin_sh;
pub mod chronus;
pub mod elf_check;
pub mod fs_ops;
pub mod http_proxy;
pub mod reaper;
pub mod vsock;

pub use aether::{
    serve_aether_vsock_any, AetherConfig, AetherServer, ChronusSessionHandle, ChronusSpawnMode,
};
pub use chronus::{
    effective_replay_key, run_chronus_on_fd, select_shell, ChronusConfig, ChronusWorker,
};
pub use elf_check::{
    elf_interpreter_path, inspect_elf_linkage, is_executable_runnable_in_current_rootfs,
    is_static_elf_binary, ElfLinkageInfo,
};
pub use fs_ops::handle_file_op;
pub use http_proxy::SandboxHttpProxy;
pub use reaper::{
    clear_cloexec, enable_subreaper, kill_pgid_and_descendants, kill_pgid_and_descendants_signal,
    kill_session_tree, kill_session_tree_async, set_cloexec, set_non_dumpable, set_nonblocking,
    spawn_zombie_reaper, ChildTracker, ManagedChildGuard,
};
pub use stratabox_proto;
pub use vsock::{
    connect_vsock, AsyncFdStream, RawSocketListener, VsockListener, VSOCK_CID_ANY, VSOCK_CID_HOST,
    VSOCK_CID_LOCAL,
};

/// Crate version string embedded at compile time.
pub fn agent_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
