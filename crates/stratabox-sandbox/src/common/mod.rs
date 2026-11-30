//! Shared internal OS, socket, namespace-bootstrap, lockfile, and readiness utilities
//! across `container`, `fncall`, `firecracker`, `vm`, `uffd`, and `jailer`.

pub(crate) mod aether_ready;
pub(crate) mod ns_bootstrap;
pub(crate) mod owner_lock;
pub(crate) mod proc_fs;
pub(crate) mod uds;
