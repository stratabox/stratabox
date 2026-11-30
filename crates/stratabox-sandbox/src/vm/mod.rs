//! KVM/QEMU `MicroVm` and `FullVm` backends (`/dev/kvm`, `qemu-system-x86_64` /
//! `qemu-system-aarch64`, `AF_VSOCK`, `virtio-balloon` free-page reporting, and QMP snapshot pause/resume).

mod cpio;
mod disk;
mod initrd;
mod kernel;
mod qmp;
#[cfg(test)]
mod tests;
mod vsock;

pub use cpio::{resolve_ldd_dependencies, CpioInitramfsBuilder};
pub use disk::{
    inspect_and_prepare_fullvm_disk, inspect_and_prepare_fullvm_disk_with_allowlist,
    parse_vm_image_allowlist_dirs_from_env, parse_vm_image_allowlist_dirs_str,
    validate_fullvm_disk_image_path, DetectedVmDiskImage, VM_IMAGE_ALLOWLIST_DIRS_ENV,
};
pub use initrd::{
    build_vm_initramfs, build_vm_initrd_with_overlay, build_vm_initrd_with_overlay_and_init_dirs,
    build_vm_sandbox_overlay_cpio, build_vm_sandbox_overlay_cpio_with_init_dirs,
    prepare_pmem_layer_file, render_guest_init_script, sanitize_vm_cmdline_value, vd_device_name,
};
pub use kernel::{
    detect_guest_kernel_release, load_guest_kernel_modules,
    load_guest_kernel_modules_with_system_root, parse_kernel_release_from_image,
    parse_kernel_release_from_modules_txt, parse_module_vermagic_release,
    resolve_guest_kernel_release, GUEST_MODULE_CANDIDATES,
};
#[cfg(test)]
use qmp::QmpClient;
pub use qmp::{
    build_qemu_cli_args_for_arch, build_qemu_machine_arg, default_qemu_binary_path,
    default_qemu_binary_path_for_arch, detect_qemu_arch, qemu_serial_console, spawn_kvm_vm_sandbox,
    spawn_kvm_vm_sandbox_with_allowlist, QemuCliInput, QemuLayerSpec, VmInstance,
};
pub(crate) use vsock::{reserve_guest_cid, GuestCidLease};
pub use vsock::{connect_vsock_aether, VsockStream};

/// Default `AF_VSOCK` port inside KVM MicroVM/FullVM guests where `stratabox-agent aether` listens.
pub const DEFAULT_GUEST_VSOCK_PORT: u32 = 5500;

/// Linux `memremap_pages` / `nd_pmem` subsection alignment (`2 MiB` on both `x86_64` and `aarch64`)
/// required so `/dev/pmem*` exposes `fsdax` (`mount -t erofs -o ro,dax` -> `dax=always`).
pub const PMEM_SUBSECTION_ALIGN: u64 = 2 * 1024 * 1024;
