//! Self-healing startup garbage collection for stale mountpoints, `/dev/loop*`, and `/dev/ublkb*`.

use crate::cow_block::gc_stale_loop_devices;
use crate::orphan_gc::mountinfo::{read_system_mounts, MountInfoRecord};
use crate::ublk_dev::{detach_ublk_device_by_id, detach_ublk_device_by_path, gc_stale_ublk_devices};
use nix::errno::Errno;
use nix::mount::{umount2, MntFlags};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use stratabox_proto::models::{OverlayBdSandboxSidecar, OVERLAYBD_SIDECAR_FILENAME};

/// Self-healing startup GC: scan `/proc/self/mountinfo` (falling back to `/proc/mounts`) for any
/// pre-existing mountpoints under `roots`, detach stale `/dev/ublkb*` and `/dev/loop*` devices
/// associated with `roots` (plus dead-owner `ublk` devices), and `umount2(..., MNT_DETACH)`
/// mountpoints deepest-first (`overlay` -> `fuse` -> `erofs` -> bind roots).
pub fn gc_stale_mounts_and_loops(roots: &[&Path]) -> usize {
    let mut prefixes: Vec<PathBuf> = Vec::new();
    for &r in roots {
        if r.as_os_str().is_empty() || r == Path::new("/") {
            continue;
        }
        if !prefixes.iter().any(|p| p == r) {
            prefixes.push(r.to_path_buf());
        }
        if let Ok(canon) = fs::canonicalize(r) {
            if canon != Path::new("/") && !prefixes.iter().any(|p| p == &canon) {
                prefixes.push(canon);
            }
        }
    }
    if prefixes.is_empty() {
        return 0;
    }

    let mut cleaned = gc_root_sidecar_ublk_devices(&prefixes);
    cleaned += gc_stale_ublk_devices();
    cleaned += gc_stale_loop_devices(&prefixes);

    let entries = collect_matching_mounts(&prefixes);
    for m in entries {
        if m.fstype.starts_with("fuse") && m.dev_major == 0 && m.dev_minor > 0 {
            let abort_ctl = format!("/sys/fs/fuse/connections/{}/abort", m.dev_minor);
            if let Ok(mut f) = OpenOptions::new().write(true).open(&abort_ctl) {
                let _ = f.write_all(b"1\n");
            }
        }
        match umount2(&m.mount_point, MntFlags::empty()) {
            Ok(()) => {
                cleaned += 1;
            }
            Err(Errno::EINVAL | Errno::ENOENT) => {}
            Err(_) => {
                if umount2(&m.mount_point, MntFlags::MNT_DETACH).is_ok() {
                    cleaned += 1;
                }
            }
        }
    }

    cleaned += gc_root_sidecar_ublk_devices(&prefixes);
    cleaned += gc_stale_ublk_devices();
    cleaned += gc_stale_loop_devices(&prefixes);
    cleaned
}

fn gc_root_sidecar_ublk_devices(prefixes: &[PathBuf]) -> usize {
    let mut reclaimed = 0usize;
    for prefix in prefixes {
        for sandboxes_dir in [
            prefix.join("mounts").join("sandboxes"),
            prefix.join("sandboxes"),
        ] {
            let Ok(rd) = fs::read_dir(&sandboxes_dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let sidecar_path = ent.path().join(OVERLAYBD_SIDECAR_FILENAME);
                let Ok(bytes) = fs::read(&sidecar_path) else {
                    continue;
                };
                let Ok(sidecar) = serde_json::from_slice::<OverlayBdSandboxSidecar>(&bytes) else {
                    continue;
                };
                if let Some(dev_id) = sidecar.ublk_dev_id {
                    let dev_node = PathBuf::from(format!("/dev/ublkb{dev_id}"));
                    if dev_node.exists() && detach_ublk_device_by_id(dev_id).is_ok() {
                        reclaimed += 1;
                    }
                } else if sidecar.device_path.starts_with("/dev/ublkb") {
                    let p = Path::new(&sidecar.device_path);
                    if p.exists() && detach_ublk_device_by_path(p).is_ok() {
                        reclaimed += 1;
                    }
                }
            }
        }
    }
    reclaimed
}

fn collect_matching_mounts(prefixes: &[PathBuf]) -> Vec<MountInfoRecord> {
    let Ok(all_mounts) = read_system_mounts() else {
        return Vec::new();
    };
    let mut out: Vec<MountInfoRecord> = all_mounts
        .into_iter()
        .filter(|m| prefixes.iter().any(|p| m.mount_point.starts_with(p)))
        .collect();

    // Sort deepest paths first (`overlay` -> `fuse` -> `erofs` -> loopback `scratch` -> bind roots),
    // peeling `overlay` mounts off before equal-depth underlying scratch mounts, and breaking ties
    // by reverse `mount_id` so stacked mounts on the same directory peel off top-down.
    out.sort_by(|a, b| {
        let key_a = (
            a.mount_point.components().count(),
            u8::from(a.fstype == "overlay"),
            a.mount_id,
            a.mount_point.as_os_str().len(),
        );
        let key_b = (
            b.mount_point.components().count(),
            u8::from(b.fstype == "overlay"),
            b.mount_id,
            b.mount_point.as_os_str().len(),
        );
        key_b.cmp(&key_a)
    });
    out
}
