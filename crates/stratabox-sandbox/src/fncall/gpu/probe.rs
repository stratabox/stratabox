//! Host NVIDIA GPU, MIG slice, character device node, and user-space `.so` driver discovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;

/// Metadata of a physical NVIDIA GPU discovered on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredNvidiaGpu {
    pub index: u32,
    pub model: String,
    pub uuid: String,
    pub device_node: PathBuf,
}

/// Metadata of a partitioned NVIDIA Multi-Instance GPU (MIG) slice discovered on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredMigSlice {
    pub parent_gpu_index: u32,
    pub profile: String,
    pub device_index: u32,
    pub uuid: String,
}

/// Complete host NVIDIA GPU & MIG hardware inventory probed at runtime initialization.
#[derive(Debug, Clone, Default)]
pub struct GpuHardwareInventory {
    pub hardware_present: bool,
    pub gpus: Vec<DiscoveredNvidiaGpu>,
    pub mig_instances: Vec<DiscoveredMigSlice>,
    pub device_nodes: Vec<PathBuf>,
}

/// Host NVIDIA/CUDA user-space driver shared libraries and management binaries bind-mounted
/// read-only (`MS_BIND | MS_RDONLY`) into GPU-enabled `Container` sandboxes.
#[derive(Debug, Clone, Default)]
pub struct DiscoveredNvidiaDriverFiles {
    /// Deduplicated `(soname, canonical_host_path)` entries (e.g. `("libcuda.so.1", "/usr/lib/x86_64-linux-gnu/libcuda.so.550.54.15")`).
    pub driver_libs: Vec<(String, PathBuf)>,
    /// Resolved host `nvidia-smi` executable path, if present.
    pub nvidia_smi: Option<PathBuf>,
}

const NVIDIA_DRIVER_SO_PREFIXES: &[&str] = &[
    "libcuda.so",
    "libnvidia-ml.so",
    "libnvidia-ptxjitcompiler.so",
    "libnvidia-fatbinaryloader.so",
    "libnvidia-nvvm.so",
    "libnvidia-cfg.so",
    "libcudadebugger.so",
];

const DEFAULT_DRIVER_LIB_DIRS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/lib/aarch64-linux-gnu",
    "/usr/lib64",
    "/lib64",
    "/usr/local/nvidia/lib64",
    "/usr/local/nvidia/lib",
    "/usr/lib/wsl/lib",
];

const DEFAULT_DRIVER_BIN_PATHS: &[&str] = &[
    "/usr/bin/nvidia-smi",
    "/bin/nvidia-smi",
    "/usr/local/nvidia/bin/nvidia-smi",
];

fn is_matching_nvidia_driver_so(file_name: &str) -> bool {
    NVIDIA_DRIVER_SO_PREFIXES.iter().any(|prefix| {
        file_name == *prefix
            || file_name
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

/// Discover host NVIDIA/CUDA driver `.so` libraries and `nvidia-smi` across explicit directories.
pub fn discover_nvidia_driver_files_in_dirs(
    lib_dirs: &[PathBuf],
    bin_candidates: &[PathBuf],
) -> DiscoveredNvidiaDriverFiles {
    let mut libs_by_name: BTreeMap<String, PathBuf> = BTreeMap::new();

    for dir in lib_dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let raw_name = ent.file_name();
            let Some(name_str) = raw_name.to_str() else {
                continue;
            };
            if !is_matching_nvidia_driver_so(name_str) || libs_by_name.contains_key(name_str) {
                continue;
            }
            let entry_path = ent.path();
            if let Ok(canon) = fs::canonicalize(&entry_path) {
                if canon.is_file() {
                    libs_by_name.insert(name_str.to_string(), canon);
                }
            }
        }
    }

    let mut nvidia_smi = None;
    for cand in bin_candidates {
        if let Ok(canon) = fs::canonicalize(cand) {
            if canon.is_file() {
                nvidia_smi = Some(canon);
                break;
            }
        }
    }
    if nvidia_smi.is_none() {
        for dir in lib_dirs {
            let smi_in_dir = dir.join("nvidia-smi");
            if let Ok(canon) = fs::canonicalize(&smi_in_dir) {
                if canon.is_file() {
                    nvidia_smi = Some(canon);
                    break;
                }
            }
        }
    }

    DiscoveredNvidiaDriverFiles {
        driver_libs: libs_by_name.into_iter().collect(),
        nvidia_smi,
    }
}

/// Probe standard Linux multiarch library directories and `/usr/bin/nvidia-smi` for host NVIDIA drivers.
pub fn probe_nvidia_driver_files() -> DiscoveredNvidiaDriverFiles {
    let lib_dirs: Vec<PathBuf> = DEFAULT_DRIVER_LIB_DIRS.iter().map(PathBuf::from).collect();
    let bin_cands: Vec<PathBuf> = DEFAULT_DRIVER_BIN_PATHS.iter().map(PathBuf::from).collect();
    discover_nvidia_driver_files_in_dirs(&lib_dirs, &bin_cands)
}

/// Parse `nvidia-smi -L` output into physical GPUs and MIG compute instances.
pub fn parse_nvidia_smi_list_output(
    output: &str,
) -> (Vec<DiscoveredNvidiaGpu>, Vec<DiscoveredMigSlice>) {
    let mut gpus = Vec::new();
    let mut migs = Vec::new();
    let mut current_gpu_idx = 0u32;

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("GPU ") {
            if let Some((idx_str, after_colon)) = rest.split_once(':') {
                if let Ok(idx) = idx_str.trim().parse::<u32>() {
                    current_gpu_idx = idx;
                    let (model_part, uuid) =
                        if let Some((m, u_part)) = after_colon.rsplit_once("(UUID:") {
                            let u = u_part.trim().trim_end_matches(')').trim().to_string();
                            (m.trim().to_string(), u)
                        } else {
                            (after_colon.trim().to_string(), format!("GPU-{idx}"))
                        };
                    gpus.push(DiscoveredNvidiaGpu {
                        index: idx,
                        model: model_part,
                        uuid,
                        device_node: PathBuf::from(format!("/dev/nvidia{idx}")),
                    });
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("MIG ") {
            let uuid = if let Some((_, u_part)) = rest.rsplit_once("(UUID:") {
                u_part.trim().trim_end_matches(')').trim().to_string()
            } else {
                continue;
            };
            let before_uuid = rest.split("(UUID:").next().unwrap_or("").trim();
            let mut profile = String::from("mig");
            let mut dev_idx = migs.len() as u32;
            if let Some((prof_part, dev_part)) = before_uuid.split_once("Device") {
                if !prof_part.trim().is_empty() {
                    profile = prof_part.trim().to_string();
                }
                let d_clean = dev_part.trim().trim_end_matches(':').trim();
                if let Ok(d) = d_clean.parse::<u32>() {
                    dev_idx = d;
                }
            }
            if !uuid.is_empty() {
                migs.push(DiscoveredMigSlice {
                    parent_gpu_index: current_gpu_idx,
                    profile,
                    device_index: dev_idx,
                    uuid,
                });
            }
        }
    }

    (gpus, migs)
}

/// Probe host NVIDIA GPUs, MIG slices, and character device nodes.
pub fn probe_nvidia_gpu_inventory() -> GpuHardwareInventory {
    let mut device_nodes = BTreeSet::new();

    if let Ok(rd) = fs::read_dir("/dev") {
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(s) = name.to_str() else {
                continue;
            };
            if s.starts_with("nvidia") && ent.path().exists() {
                device_nodes.insert(ent.path());
            }
        }
    }
    if let Ok(rd) = fs::read_dir("/dev/nvidia-caps") {
        for ent in rd.flatten() {
            if ent.path().exists() {
                device_nodes.insert(ent.path());
            }
        }
    }

    let mut gpus = Vec::new();
    let mut mig_instances = Vec::new();

    for bin in ["/usr/bin/nvidia-smi", "/bin/nvidia-smi", "nvidia-smi"] {
        if let Ok(out) = std::process::Command::new(bin)
            .arg("-L")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let (parsed_gpus, parsed_migs) = parse_nvidia_smi_list_output(&text);
                gpus = parsed_gpus;
                mig_instances = parsed_migs;
                break;
            }
        }
    }

    if gpus.is_empty() {
        if let Ok(rd) = fs::read_dir("/proc/driver/nvidia/gpus") {
            for (idx, ent) in rd.flatten().enumerate() {
                let info_p = ent.path().join("information");
                let info = fs::read_to_string(&info_p).unwrap_or_default();
                let mut model = String::from("NVIDIA GPU");
                let mut uuid = format!("{idx}");
                for line in info.lines() {
                    if let Some(m) = line.strip_prefix("Model:") {
                        model = m.trim().to_string();
                    } else if let Some(u) = line.strip_prefix("GPU UUID:") {
                        uuid = u.trim().to_string();
                    }
                }
                let dev_node = PathBuf::from(format!("/dev/nvidia{idx}"));
                gpus.push(DiscoveredNvidiaGpu {
                    index: idx as u32,
                    model,
                    uuid,
                    device_node: dev_node,
                });
            }
        }
    }

    let hardware_present =
        !gpus.is_empty() || !mig_instances.is_empty() || !device_nodes.is_empty();

    GpuHardwareInventory {
        hardware_present,
        gpus,
        mig_instances,
        device_nodes: device_nodes.into_iter().collect(),
    }
}

pub(super) fn probe_proc_mig_cap_minors(parent_gpu_index: u32) -> Vec<PathBuf> {
    let mig_dir = PathBuf::from(format!(
        "/proc/driver/nvidia-capabilities/gpu{parent_gpu_index}/mig"
    ));
    let Ok(rd) = fs::read_dir(&mig_dir) else {
        return Vec::new();
    };
    let mut caps = BTreeSet::new();
    let mut stack = vec![mig_dir];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else if ent.file_name().to_str() == Some("access") {
                if let Ok(text) = fs::read_to_string(&p) {
                    for line in text.lines() {
                        if let Some(minor_str) = line.strip_prefix("DeviceFileMinor:") {
                            if let Ok(minor) = minor_str.trim().parse::<u32>() {
                                let node =
                                    PathBuf::from(format!("/dev/nvidia-caps/nvidia-cap{minor}"));
                                if node.exists() {
                                    caps.insert(node);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = rd;
    caps.into_iter().collect()
}
