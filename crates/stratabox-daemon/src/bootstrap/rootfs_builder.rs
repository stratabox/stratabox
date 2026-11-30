//! `base:default` EROFS rootfs builder, startup OCI manifest loader, and process bootstrap cache management.

mod staging;

pub(crate) use staging::extra_shared_libs_for_arch;
#[cfg(test)]
pub(crate) use staging::map_host_lib_to_stage_rel;
use staging::{copy_python_stdlib, stage_shared_lib};

use super::agent_locator::{copy_executable, find_first_existing, stage_protected_static_shell};
use super::dns::{detect_upstream_dns_servers, format_resolv_conf};
use crate::fs_atomic::default_writable_work_base_dir;
use crate::layer_cli::{load_persisted_oci_manifests, OciImportManifest};
use crate::storage_sync::Shared3fsStorageProvider;
use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use stratabox_proto::elf::HostArch;
use stratabox_proto::models::LayerKind;
use stratabox_sandbox::resolve_ldd_dependencies;
use stratabox_storage::fs_util::{is_on_tmpfs, sha256_file};
use stratabox_storage::{ErofsArtifact, ErofsBuildOptions, ErofsBuilder, LinuxStorageProvider};
use uuid::Uuid;

/// Essential applets linked to `/bin/busybox` inside the bootstrapped `base:default` EROFS rootfs.
const BUSYBOX_BIN_APPLETS: &[&str] = &[
    "sh",
    "ls",
    "cat",
    "echo",
    "mkdir",
    "rm",
    "rmdir",
    "grep",
    "egrep",
    "fgrep",
    "env",
    "sleep",
    "yes",
    "find",
    "id",
    "whoami",
    "hostname",
    "uname",
    "head",
    "tail",
    "wc",
    "chmod",
    "chown",
    "cp",
    "mv",
    "ln",
    "pwd",
    "stat",
    "sed",
    "awk",
    "cut",
    "sort",
    "uniq",
    "tr",
    "xargs",
    "tar",
    "gzip",
    "gunzip",
    "zcat",
    "kill",
    "ps",
    "true",
    "false",
    "test",
    "[",
    "touch",
    "date",
    "dirname",
    "basename",
    "readlink",
    "realpath",
    "seq",
    "sha256sum",
    "md5sum",
    "dd",
    "df",
    "du",
    "tee",
    "which",
    "expr",
    "printf",
];

const BUSYBOX_SBIN_APPLETS: &[&str] = &["ip", "ifconfig", "route", "mount", "umount"];

/// Process-wide cache of built `base:default` EROFS image paths so tests creating multiple
/// clusters in the same process build the ~20 MiB rootfs at most once.
static CACHED_BOOTSTRAP_EROFS: OnceLock<Mutex<Option<ErofsArtifact>>> = OnceLock::new();

/// Scan local and shared layer directories on node/cluster startup for persisted
/// `*.oci-manifest.json` files, ensuring each layer is registered and its `OciRuntimeConfig`
/// (`WORKDIR` / `ENV` / `USER`) is restored via `set_layer_oci_config`.
pub fn load_startup_oci_manifests(
    storage: &Shared3fsStorageProvider,
    extra_dirs: &[&Path],
) -> Vec<String> {
    let local_images_dir = storage.local().images_dir().to_path_buf();
    let local_layers_dir = storage.local().root_dir().join("layers");
    let shared_dir = storage.shared_3fs_dir().map(Path::to_path_buf);
    let shared_layers_dir = shared_dir.as_ref().map(|d| d.join("layers"));

    let mut owned_dirs: Vec<PathBuf> = vec![local_images_dir, local_layers_dir];
    if let Some(sd) = shared_dir {
        owned_dirs.push(sd);
    }
    if let Some(sld) = shared_layers_dir {
        owned_dirs.push(sld);
    }
    for d in extra_dirs {
        owned_dirs.push(d.to_path_buf());
    }

    // If a manifest refers to a layer already present in shared 3FS (e.g., synced across edges),
    // pull it into the local catalog first so `load_persisted_oci_manifests` attaches `oci_config`
    // even if local `.erofs` paths differ.
    for dir in &owned_dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".oci-manifest.json"))
            {
                if let Ok(raw) = fs::read(&p) {
                    if let Ok(manifest) = serde_json::from_slice::<OciImportManifest>(&raw) {
                        if storage.local().get_layer(&manifest.base_layer_id).is_none() {
                            let _ = storage.ensure_synced_from_3fs(&manifest.base_layer_id);
                        }
                    }
                }
            }
        }
    }

    let dir_refs: Vec<&Path> = owned_dirs.iter().map(PathBuf::as_path).collect();
    let restored = load_persisted_oci_manifests(storage.local(), &dir_refs);
    if storage.shared_3fs_dir().is_some() {
        for layer_id in &restored {
            let _ = storage.publish_local_layer(layer_id);
        }
    }
    restored
}

/// Register `"base:default"`, `"base:microvm"`, and `"base:fullvm"` in `provider` pointing at
/// `base_erofs_path` so container, Firecracker MicroVM, and QEMU FullVM runtimes work out of the box.
pub fn register_default_base_layers(
    provider: &LinuxStorageProvider,
    base_erofs_path: &Path,
) -> Result<()> {
    for layer_id in ["base:default", "base:microvm", "base:fullvm"] {
        provider
            .register_erofs_image(layer_id, LayerKind::Base, base_erofs_path, None)
            .with_context(|| format!("failed registering bootstrap layer '{layer_id}'"))?;
    }
    Ok(())
}

fn is_bootstrap_cache_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            name.starts_with("stratabox-bootstrap-base-cache-") && name.contains(".erofs")
        })
}

fn bootstrap_cache_search_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![PathBuf::from("/var/tmp")];
    let preferred = default_writable_work_base_dir();
    if !dirs.contains(&preferred) {
        dirs.push(preferred);
    }
    dirs
}

/// Purge any stale `stratabox-bootstrap-base-cache-<pid>.erofs*` files whose `<pid>`
/// no longer exists in `/proc/<pid>`.
pub fn purge_stale_bootstrap_caches() {
    let self_pid = std::process::id();
    for dir in bootstrap_cache_search_dirs() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(after_prefix) = name.strip_prefix("stratabox-bootstrap-base-cache-") else {
                continue;
            };
            let Some((pid_str, _ext)) = after_prefix.split_once(".erofs") else {
                continue;
            };
            if let Ok(pid) = pid_str.parse::<u32>() {
                if pid != self_pid && !Path::new(&format!("/proc/{pid}")).exists() {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
}

/// Ensure a bootable, self-contained `base:default` EROFS image exists at `output_erofs_path`.
///
/// Packages `/bin/{busybox,bash,sh,ls,cat,echo,mkdir,rm,grep,env,sleep,yes,...}`,
/// `/usr/bin/python3` + standard library (`ctypes`, `http.server`, `socketserver`, `json`, etc.),
/// full `ldd` shared library closure, and `/etc` resolver/linker configs.
pub fn ensure_default_base_erofs(
    output_erofs_path: &Path,
    agent_bin: &Path,
) -> Result<ErofsArtifact> {
    purge_stale_bootstrap_caches();

    if output_erofs_path.is_file() {
        if let Ok(meta) = fs::metadata(output_erofs_path) {
            if meta.len() > 64 * 1024 {
                let sha256 = sha256_file(output_erofs_path)
                    .map_err(|e| anyhow::anyhow!("sha256 {}: {e}", output_erofs_path.display()))?;
                return Ok(ErofsArtifact {
                    image_path: output_erofs_path.to_path_buf(),
                    blob_path: None,
                    image_size_bytes: meta.len(),
                    blob_size_bytes: 0,
                    sha256,
                });
            }
        }
    }

    let parent_dir = match output_erofs_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)?;
            p
        }
        _ => Path::new("."),
    };

    let cache = CACHED_BOOTSTRAP_EROFS.get_or_init(|| Mutex::new(None));
    let mut guard = cache.lock();

    if let Some(prev) = guard.as_ref() {
        if prev.image_path == output_erofs_path && output_erofs_path.is_file() {
            return Ok(prev.clone());
        }
        if prev.image_path.is_file() {
            let tmp_dst =
                output_erofs_path.with_extension(format!("erofs.tmp.{}", Uuid::new_v4().simple()));
            if fs::copy(&prev.image_path, &tmp_dst).is_ok()
                && fs::rename(&tmp_dst, output_erofs_path).is_ok()
            {
                return Ok(ErofsArtifact {
                    image_path: output_erofs_path.to_path_buf(),
                    blob_path: None,
                    image_size_bytes: prev.image_size_bytes,
                    blob_size_bytes: prev.blob_size_bytes,
                    sha256: prev.sha256.clone(),
                });
            }
            let _ = fs::remove_file(&tmp_dst);
        }
        *guard = None;
    }

    // When `output_erofs_path` is already on `ext4` (`!is_on_tmpfs`), build directly next to
    // `output_erofs_path` so zero `*-bootstrap-base-cache-*.erofs` files are created or left
    // behind if the daemon is later terminated with `SIGKILL`.
    let target_on_tmpfs = is_on_tmpfs(parent_dir);
    let build_target = if target_on_tmpfs {
        default_writable_work_base_dir().join(format!(
            "stratabox-bootstrap-base-cache-{}.erofs",
            std::process::id()
        ))
    } else {
        output_erofs_path.to_path_buf()
    };

    let built = build_default_base_erofs_fresh(&build_target, agent_bin)?;

    if output_erofs_path != build_target {
        let tmp_dst =
            output_erofs_path.with_extension(format!("erofs.tmp.{}", Uuid::new_v4().simple()));
        fs::copy(&built.image_path, &tmp_dst)?;
        fs::rename(&tmp_dst, output_erofs_path)?;
    }

    *guard = Some(built.clone());
    Ok(ErofsArtifact {
        image_path: output_erofs_path.to_path_buf(),
        blob_path: None,
        image_size_bytes: built.image_size_bytes,
        blob_size_bytes: built.blob_size_bytes,
        sha256: built.sha256,
    })
}

/// Remove the process-scoped `stratabox-bootstrap-base-cache-<pid>.erofs` file if present,
/// and purge any orphan bootstrap cache files from dead PIDs.
pub fn cleanup_process_bootstrap_cache() {
    if let Some(cache) = CACHED_BOOTSTRAP_EROFS.get() {
        if let Some(art) = cache.lock().take() {
            if is_bootstrap_cache_file(&art.image_path) {
                let _ = fs::remove_file(&art.image_path);
            }
        }
    }
    let filename = format!(
        "stratabox-bootstrap-base-cache-{}.erofs",
        std::process::id()
    );
    for dir in bootstrap_cache_search_dirs() {
        let _ = fs::remove_file(dir.join(&filename));
    }
    purge_stale_bootstrap_caches();
}

fn build_default_base_erofs_fresh(
    output_erofs_path: &Path,
    agent_bin: &Path,
) -> Result<ErofsArtifact> {
    let stage_base = match output_erofs_path.parent() {
        Some(p) if !p.as_os_str().is_empty() && !is_on_tmpfs(p) => {
            let _ = fs::create_dir_all(p);
            p.to_path_buf()
        }
        _ => default_writable_work_base_dir(),
    };
    let stage_dir = stage_base.join(format!(".stratabox-base-stage-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&stage_dir)?;

    let build_res = (|| -> Result<ErofsArtifact> {
        let arch = HostArch::current();
        let multiarch = arch.multiarch_lib_tuple();
        let usr_lib_multiarch = format!("usr/lib/{multiarch}");
        for rel in [
            "bin",
            "sbin",
            "usr/bin",
            "usr/sbin",
            "usr/local/bin",
            usr_lib_multiarch.as_str(),
            "lib",
            "lib64",
            "etc",
            "root",
            "tmp",
            "var/tmp",
            "var/log",
            "workspace",
            "opt",
            "proc",
            "sys",
            "dev",
            "run",
        ] {
            fs::create_dir_all(stage_dir.join(rel))?;
        }
        fs::set_permissions(stage_dir.join("tmp"), fs::Permissions::from_mode(0o1777))?;
        fs::set_permissions(
            stage_dir.join("var/tmp"),
            fs::Permissions::from_mode(0o1777),
        )?;
        fs::set_permissions(stage_dir.join("root"), fs::Permissions::from_mode(0o700))?;

        let mut ldd_roots: Vec<PathBuf> = vec![agent_bin.to_path_buf()];

        let host_busybox = find_first_existing(&["/bin/busybox", "/usr/bin/busybox"])
            .context("host /bin/busybox not found")?;
        copy_executable(&host_busybox, &stage_dir.join("bin/busybox"))?;
        ldd_roots.push(host_busybox);

        for &applet in BUSYBOX_BIN_APPLETS {
            let link_path = stage_dir.join("bin").join(applet);
            if !link_path.exists() {
                symlink("/bin/busybox", &link_path)?;
            }
        }
        for &applet in BUSYBOX_SBIN_APPLETS {
            let sbin_link = stage_dir.join("sbin").join(applet);
            if !sbin_link.exists() {
                symlink("/bin/busybox", &sbin_link)?;
            }
            let bin_link = stage_dir.join("bin").join(applet);
            if !bin_link.exists() {
                symlink("/bin/busybox", &bin_link)?;
            }
        }
        symlink("/bin/busybox", stage_dir.join("usr/bin/busybox"))?;
        symlink("/bin/busybox", stage_dir.join("usr/bin/env"))?;

        if let Some(host_bash) = find_first_existing(&["/bin/bash", "/usr/bin/bash"]) {
            copy_executable(&host_bash, &stage_dir.join("bin/bash"))?;
            ldd_roots.push(host_bash);
        }

        if let Some(host_py_link) = find_first_existing(&["/usr/bin/python3", "/bin/python3"]) {
            let resolved_py = fs::canonicalize(&host_py_link).unwrap_or(host_py_link);
            let py_name = resolved_py
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("python3")
                .to_string();
            let dst_py = stage_dir.join("usr/bin").join(&py_name);
            copy_executable(&resolved_py, &dst_py)?;
            ldd_roots.push(resolved_py);

            if py_name != "python3" {
                symlink(&py_name, stage_dir.join("usr/bin/python3"))?;
            }
            symlink("python3", stage_dir.join("usr/bin/python"))?;
            symlink("/usr/bin/python3", stage_dir.join("bin/python3"))?;

            let host_stdlib = PathBuf::from("/usr/lib").join(&py_name);
            if host_stdlib.is_dir() {
                let dst_stdlib = stage_dir.join("usr/lib").join(&py_name);
                copy_python_stdlib(&host_stdlib, &dst_stdlib, &mut ldd_roots)?;
            }
        }

        let mut all_libs: BTreeSet<PathBuf> = BTreeSet::new();
        for bin in &ldd_roots {
            for dep in resolve_ldd_dependencies(bin) {
                all_libs.insert(dep);
            }
        }
        for &extra in extra_shared_libs_for_arch(arch) {
            let p = Path::new(extra);
            if p.exists() {
                all_libs.insert(p.to_path_buf());
                for sub_dep in resolve_ldd_dependencies(p) {
                    all_libs.insert(sub_dep);
                }
            }
        }

        let mut copied_canon: HashMap<PathBuf, PathBuf> = HashMap::new();
        for lib_path in all_libs {
            stage_shared_lib(&lib_path, &stage_dir, &mut copied_canon)?;
        }

        let lib_multiarch = stage_dir.join("lib").join(multiarch);
        if !lib_multiarch.exists() {
            symlink(format!("../usr/lib/{multiarch}"), &lib_multiarch)?;
        }
        if arch == HostArch::Aarch64 {
            let arm_ld = stage_dir.join("lib/ld-linux-aarch64.so.1");
            let usr_arm_ld = stage_dir.join("usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1");
            if !arm_ld.exists() && usr_arm_ld.exists() {
                symlink("../usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", &arm_ld)?;
            }
        }

        fs::write(
            stage_dir.join("etc/passwd"),
            b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\nbuilder:x:1000:1000:builder:/tmp:/bin/sh\n",
        )?;
        fs::write(
            stage_dir.join("etc/group"),
            b"root:x:0:\nnogroup:x:65534:\nbuilder:x:1000:\n",
        )?;
        fs::write(
            stage_dir.join("etc/hosts"),
            b"127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n",
        )?;
        fs::write(
            stage_dir.join("etc/nsswitch.conf"),
            b"passwd: files\ngroup: files\nhosts: files dns\n",
        )?;
        let dns_servers = detect_upstream_dns_servers();
        let resolv_conf = format_resolv_conf(&dns_servers);
        fs::write(stage_dir.join("etc/resolv.conf"), resolv_conf.as_bytes())?;

        for etc_file in ["/etc/ld.so.cache", "/etc/ld.so.conf"] {
            let src = Path::new(etc_file);
            if src.is_file() {
                let rel = etc_file.trim_start_matches('/');
                let _ = fs::copy(src, stage_dir.join(rel));
            }
        }
        if Path::new("/etc/ld.so.conf.d").is_dir() {
            let dst_conf_d = stage_dir.join("etc/ld.so.conf.d");
            fs::create_dir_all(&dst_conf_d)?;
            if let Ok(rd) = fs::read_dir("/etc/ld.so.conf.d") {
                for ent in rd.flatten() {
                    if ent.path().is_file() {
                        let _ = fs::copy(ent.path(), dst_conf_d.join(ent.file_name()));
                    }
                }
            }
        }

        fs::write(
            stage_dir.join("etc/stratabox-release"),
            b"STRATABOX_BASE_LAYER=base:default\n",
        )?;
        let _ = stage_protected_static_shell(&stage_dir, Some(agent_bin));

        if let Some(parent) = output_erofs_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_erofs =
            output_erofs_path.with_extension(format!("erofs.build.{}", Uuid::new_v4().simple()));
        let artifact = match ErofsBuilder::build_from_dir(
            &stage_dir,
            &tmp_erofs,
            &ErofsBuildOptions::default(),
        ) {
            Ok(art) => art,
            Err(e) => {
                let _ = fs::remove_file(&tmp_erofs);
                bail!("mkfs.erofs failed building base:default: {e}");
            }
        };
        fs::rename(&tmp_erofs, output_erofs_path)?;

        Ok(ErofsArtifact {
            image_path: output_erofs_path.to_path_buf(),
            blob_path: None,
            image_size_bytes: artifact.image_size_bytes,
            blob_size_bytes: artifact.blob_size_bytes,
            sha256: artifact.sha256,
        })
    })();

    let _ = fs::remove_dir_all(&stage_dir);
    build_res
}
