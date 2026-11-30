//! Architecture-parameterized QEMU (`qemu-system-x86_64` and `qemu-system-aarch64`) CLI builder.

use super::super::initrd::{sanitize_vm_cmdline_value, vd_device_name};
use std::path::{Path, PathBuf};
use stratabox_proto::elf::HostArch;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::BackendKind;

/// Default QEMU binary path for `arch` (`/usr/bin/qemu-system-x86_64` or `/usr/bin/qemu-system-aarch64`).
pub fn default_qemu_binary_path_for_arch(arch: HostArch) -> PathBuf {
    PathBuf::from(arch.default_qemu_binary())
}

/// Default QEMU binary path for [`HostArch::current`].
pub fn default_qemu_binary_path() -> PathBuf {
    default_qemu_binary_path_for_arch(HostArch::current())
}

/// Infer the target [`HostArch`] from `qemu_bin` filename (`qemu-system-aarch64` vs `qemu-system-x86_64`),
/// falling back to [`HostArch::current`].
pub fn detect_qemu_arch(qemu_bin: &Path) -> HostArch {
    match qemu_bin.file_name().and_then(|s| s.to_str()) {
        Some("qemu-system-aarch64") => HostArch::Aarch64,
        Some("qemu-system-x86_64") => HostArch::X86_64,
        _ => HostArch::current(),
    }
}

/// Kernel serial console device name for QEMU KVM guests (`ttyAMA0` PL011 UART on `aarch64` `virt`,
/// `ttyS0` 16550A UART on `x86_64` `pc`/`q35`).
pub const fn qemu_serial_console(arch: HostArch) -> &'static str {
    match arch {
        HostArch::X86_64 => "ttyS0",
        HostArch::Aarch64 => "ttyAMA0",
    }
}

/// Construct the `-machine` flag value for `arch`, `backend`, and `has_pmem`.
pub fn build_qemu_machine_arg(
    arch: HostArch,
    backend: BackendKind,
    has_pmem: bool,
) -> ApiResult<String> {
    if !matches!(backend, BackendKind::MicroVm | BackendKind::FullVm) {
        return Err(ApiError::invalid_argument(format!(
            "unsupported VM backend {backend:?}"
        )));
    }
    let machine = match arch {
        HostArch::X86_64 => match backend {
            BackendKind::MicroVm => {
                "pc,accel=kvm,nvdimm=on,usb=off,vmport=off,dump-guest-core=off".to_string()
            }
            BackendKind::FullVm => "q35,accel=kvm,nvdimm=on,usb=off,vmport=off".to_string(),
            _ => unreachable!(),
        },
        HostArch::Aarch64 => {
            if has_pmem {
                "virt,accel=kvm,gic-version=max,usb=off,nvdimm=on".to_string()
            } else {
                "virt,accel=kvm,gic-version=max,usb=off".to_string()
            }
        }
    };
    Ok(machine)
}

/// Per-layer attachment descriptor preserving exact top-to-bottom OverlayFS order across
/// `virtio-pmem` DAX images and fallback `virtio-blk` read-only layers.
#[derive(Debug, Clone)]
pub enum QemuLayerSpec {
    Pmem {
        path: PathBuf,
        aligned_size: u64,
        blob: Option<PathBuf>,
    },
    VirtioBlk {
        path: PathBuf,
        blob: Option<PathBuf>,
    },
}

/// Pure specification for deterministic QEMU command-line generation across `x86_64` and `aarch64`.
#[derive(Debug, Clone)]
pub struct QemuCliInput {
    pub backend: BackendKind,
    pub vcpus: u32,
    pub guest_mem_mb: u64,
    pub cid: u32,
    pub init_user: String,
    pub serial_log_path: PathBuf,
    pub qmp_sock_path: PathBuf,
    pub kernel_path: PathBuf,
    pub initrd_path: PathBuf,
    pub direct_bios_boot: bool,
    pub detected_disk: Option<(PathBuf, String)>,
    pub ordered_layers: Vec<QemuLayerSpec>,
    pub aligned_pmem_layers: Vec<(PathBuf, u64)>,
    pub fallback_ro_layers: Vec<PathBuf>,
    pub layer_blobs: Vec<Option<PathBuf>>,
    pub writable_block_dev: Option<PathBuf>,
    pub docker_block_dev: Option<PathBuf>,
    pub tap_ifname_and_mac: Option<(String, String)>,
}

/// Build the complete QEMU CLI argument vector for `arch` from `input`.
pub fn build_qemu_cli_args_for_arch(
    arch: HostArch,
    input: &QemuCliInput,
) -> ApiResult<Vec<String>> {
    if !matches!(input.backend, BackendKind::MicroVm | BackendKind::FullVm) {
        return Err(ApiError::invalid_argument(format!(
            "unsupported VM backend {:?}",
            input.backend
        )));
    }

    let is_fullvm = input.backend == BackendKind::FullVm;
    let mut pmem_args: Vec<String> = Vec::new();
    let mut blk_args: Vec<String> = Vec::new();
    let mut layer_devs: Vec<String> = Vec::new();
    let mut pmem_idx = 0usize;
    let mut vd_idx = 0usize;
    let mut total_pmem_bytes = 0u64;

    if let Some((ref drive_path, ref drive_format)) = input.detected_disk {
        blk_args.extend([
            "-drive".into(),
            format!(
                "file={},if=virtio,format={drive_format}",
                drive_path.display()
            ),
        ]);
        vd_idx += 1;
    } else if !input.ordered_layers.is_empty() {
        for (layer_ord, spec) in input.ordered_layers.iter().enumerate() {
            let (meta_dev, blob_opt) = match spec {
                QemuLayerSpec::Pmem {
                    path,
                    aligned_size,
                    blob,
                } => {
                    pmem_args.extend([
                        "-object".into(),
                        format!(
                            "memory-backend-file,id=pmem{pmem_idx},mem-path={},size={aligned_size},share=on,readonly=on",
                            path.display()
                        ),
                        "-device".into(),
                        format!("virtio-pmem-pci,memdev=pmem{pmem_idx},id=vpmem{pmem_idx}"),
                    ]);
                    let dev = format!("pmem{pmem_idx}");
                    pmem_idx += 1;
                    total_pmem_bytes = total_pmem_bytes.saturating_add(*aligned_size);
                    (dev, blob.as_ref())
                }
                QemuLayerSpec::VirtioBlk { path, blob } => {
                    let meta_vdev = vd_device_name(vd_idx);
                    vd_idx += 1;
                    blk_args.extend([
                        "-drive".into(),
                        format!(
                            "file={},if=none,format=raw,readonly=on,id=layer{layer_ord}",
                            path.display()
                        ),
                        "-device".into(),
                        format!("virtio-blk-pci,drive=layer{layer_ord}"),
                    ]);
                    (meta_vdev, blob.as_ref())
                }
            };
            if let Some(blob_file) = blob_opt {
                let blob_vdev = vd_device_name(vd_idx);
                vd_idx += 1;
                blk_args.extend([
                    "-drive".into(),
                    format!(
                        "file={},if=none,format=raw,readonly=on,id=layerblob{layer_ord}",
                        blob_file.display()
                    ),
                    "-device".into(),
                    format!("virtio-blk-pci,drive=layerblob{layer_ord}"),
                ]);
                layer_devs.push(format!("{meta_dev}:{blob_vdev}"));
            } else {
                layer_devs.push(meta_dev);
            }
        }
    } else {
        let mut layer_ord = 0usize;
        for (aligned_path, aligned_sz) in &input.aligned_pmem_layers {
            pmem_args.extend([
                "-object".into(),
                format!(
                    "memory-backend-file,id=pmem{pmem_idx},mem-path={},size={aligned_sz},share=on,readonly=on",
                    aligned_path.display()
                ),
                "-device".into(),
                format!("virtio-pmem-pci,memdev=pmem{pmem_idx},id=vpmem{pmem_idx}"),
            ]);
            let meta_dev = format!("pmem{pmem_idx}");
            pmem_idx += 1;
            total_pmem_bytes = total_pmem_bytes.saturating_add(*aligned_sz);

            if let Some(blob_file) = input.layer_blobs.get(layer_ord).and_then(|b| b.as_ref()) {
                let blob_vdev = vd_device_name(vd_idx);
                vd_idx += 1;
                blk_args.extend([
                    "-drive".into(),
                    format!(
                        "file={},if=none,format=raw,readonly=on,id=layerblob{layer_ord}",
                        blob_file.display()
                    ),
                    "-device".into(),
                    format!("virtio-blk-pci,drive=layerblob{layer_ord}"),
                ]);
                layer_devs.push(format!("{meta_dev}:{blob_vdev}"));
            } else {
                layer_devs.push(meta_dev);
            }
            layer_ord += 1;
        }
        for (idx, layer_file) in input.fallback_ro_layers.iter().enumerate() {
            let meta_vdev = vd_device_name(vd_idx);
            vd_idx += 1;
            blk_args.extend([
                "-drive".into(),
                format!(
                    "file={},if=none,format=raw,readonly=on,id=layer{idx}",
                    layer_file.display()
                ),
                "-device".into(),
                format!("virtio-blk-pci,drive=layer{idx}"),
            ]);
            if let Some(blob_file) = input.layer_blobs.get(layer_ord).and_then(|b| b.as_ref()) {
                let blob_vdev = vd_device_name(vd_idx);
                vd_idx += 1;
                blk_args.extend([
                    "-drive".into(),
                    format!(
                        "file={},if=none,format=raw,readonly=on,id=layerblob{layer_ord}",
                        blob_file.display()
                    ),
                    "-device".into(),
                    format!("virtio-blk-pci,drive=layerblob{layer_ord}"),
                ]);
                layer_devs.push(format!("{meta_vdev}:{blob_vdev}"));
            } else {
                layer_devs.push(meta_vdev);
            }
            layer_ord += 1;
        }
    }

    let mut rw_dev_name = String::new();
    if input.detected_disk.is_none() {
        if let Some(ref rw_disk) = input.writable_block_dev {
            rw_dev_name = vd_device_name(vd_idx);
            vd_idx += 1;
            blk_args.extend([
                "-drive".into(),
                format!("file={},if=none,format=raw,id=rwdisk", rw_disk.display()),
                "-device".into(),
                "virtio-blk-pci,drive=rwdisk".into(),
            ]);
        }
    }

    let mut docker_dev_name = String::new();
    if let Some(ref docker_disk) = input.docker_block_dev {
        docker_dev_name = vd_device_name(vd_idx);
        let _ = vd_idx;
        blk_args.extend([
            "-drive".into(),
            format!(
                "file={},if=none,format=raw,id=dockerdisk",
                docker_disk.display()
            ),
            "-device".into(),
            "virtio-blk-pci,drive=dockerdisk".into(),
        ]);
    }

    let has_pmem = pmem_idx > 0;
    let machine_arg = build_qemu_machine_arg(arch, input.backend, has_pmem)?;

    let total_pmem_mb = total_pmem_bytes.div_ceil(1024 * 1024);
    let mem_slots = (pmem_idx + 8).clamp(8, 32);
    let maxmem_mb = input
        .guest_mem_mb
        .saturating_add(total_pmem_mb)
        .saturating_add(4096)
        .max(input.guest_mem_mb + 2048);
    let mem_arg = if arch == HostArch::Aarch64 && !has_pmem {
        format!("{}M", input.guest_mem_mb)
    } else {
        format!(
            "{}M,slots={mem_slots},maxmem={maxmem_mb}M",
            input.guest_mem_mb
        )
    };

    let mut args: Vec<String> = vec![
        "-machine".into(),
        machine_arg,
        "-cpu".into(),
        "host".into(),
        "-smp".into(),
        input.vcpus.to_string(),
        "-m".into(),
        mem_arg,
        "-nodefaults".into(),
        "-no-user-config".into(),
        "-nographic".into(),
        "-no-reboot".into(),
        "-serial".into(),
        format!("file:{}", input.serial_log_path.display()),
    ];

    if input.direct_bios_boot && arch == HostArch::X86_64 {
        args.extend(["-boot".into(), "order=c".into()]);
    } else {
        let n_layers = layer_devs.len();
        let has_rw = !rw_dev_name.is_empty();
        let has_docker = !docker_dev_name.is_empty();
        let has_disk_boot = input.detected_disk.is_some();
        let stratabox_user = sanitize_vm_cmdline_value(&input.init_user);
        let console = qemu_serial_console(arch);
        let mut kernel_cmdline = format!(
            "console={console} quiet loglevel=0 nokaslr kho=off panic=-1 rdinit=/init \
             stratabox.layers={n_layers} stratabox.rw={} stratabox.docker={} stratabox.user={stratabox_user} \
             stratabox.gpu={} stratabox.fullvm={} stratabox.disk_boot={}",
            u8::from(has_rw),
            u8::from(has_docker),
            u8::from(is_fullvm),
            u8::from(is_fullvm),
            u8::from(has_disk_boot),
        );
        if !layer_devs.is_empty() {
            kernel_cmdline.push_str(&format!(" stratabox.layer_devs={}", layer_devs.join(",")));
        }
        if has_rw {
            kernel_cmdline.push_str(&format!(" stratabox.rw_dev={rw_dev_name}"));
        }
        if has_docker {
            kernel_cmdline.push_str(&format!(" stratabox.docker_dev={docker_dev_name}"));
        }
        if has_disk_boot {
            kernel_cmdline.push_str(" stratabox.disk_dev=vda");
        }

        args.extend([
            "-kernel".into(),
            input.kernel_path.to_string_lossy().into_owned(),
            "-initrd".into(),
            input.initrd_path.to_string_lossy().into_owned(),
            "-append".into(),
            kernel_cmdline,
        ]);
    }

    args.extend([
        "-device".into(),
        "virtio-balloon-pci,free-page-reporting=on".into(),
        "-device".into(),
        format!("vhost-vsock-pci,guest-cid={}", input.cid),
        "-qmp".into(),
        format!("unix:{},server=on,wait=off", input.qmp_sock_path.display()),
    ]);

    if is_fullvm {
        args.extend(["-device".into(), "virtio-gpu-pci".into()]);
    }

    if let Some((ref host_ifname, ref guest_mac)) = input.tap_ifname_and_mac {
        args.extend([
            "-netdev".into(),
            format!("tap,id=net0,ifname={host_ifname},script=no,downscript=no"),
            "-device".into(),
            format!("virtio-net-pci,netdev=net0,mac={guest_mac}"),
        ]);
    }

    args.extend(pmem_args);
    args.extend(blk_args);

    Ok(args)
}
