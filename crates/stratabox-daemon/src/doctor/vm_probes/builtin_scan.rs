//! Guest kernel ELF image and sibling `modules.txt` built-in driver family detection.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read as _};
use std::path::Path;

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn parse_builtin_families_from_modules_txt(content: &str) -> BTreeSet<&'static str> {
    let mut found = BTreeSet::new();
    for line in content.lines() {
        let trimmed = line.trim().trim_start_matches('#').trim();
        for sep in ['=', ':'] {
            if let Some((k, v)) = trimmed.split_once(sep) {
                let key = k.trim().to_ascii_lowercase();
                if matches!(key.as_str(), "builtin" | "built-in" | "builtin_drivers") {
                    for raw_tok in v.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        match raw_tok.trim().to_ascii_lowercase().as_str() {
                            "vsock" | "virtio_vsock" => {
                                found.insert("vsock");
                            }
                            "erofs" => {
                                found.insert("erofs");
                            }
                            "overlay" | "overlayfs" => {
                                found.insert("overlay");
                            }
                            "pmem" | "virtio_pmem" => {
                                found.insert("pmem");
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    found
}

fn scan_kernel_image_for_builtin_families(kernel_path: &Path) -> BTreeSet<&'static str> {
    const MAX_SCAN_BYTES: u64 = 128 * 1024 * 1024;
    const CHUNK_SIZE: usize = 64 * 1024;
    const OVERLAP: usize = 64;

    let mut found = BTreeSet::new();
    let Ok(mut file) = fs::File::open(kernel_path) else {
        return found;
    };
    let Ok(meta) = file.metadata() else {
        return found;
    };
    let mut remaining = meta.len().min(MAX_SCAN_BYTES);
    let mut buf = vec![0u8; OVERLAP + CHUNK_SIZE];
    let mut carry = 0usize;

    while remaining > 0 && found.len() < 4 {
        let to_read = remaining.min(CHUNK_SIZE as u64) as usize;
        let n = loop {
            match file.read(&mut buf[carry..carry + to_read]) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return found,
            }
        };
        if n == 0 {
            break;
        }
        remaining -= n as u64;
        let window_len = carry + n;
        {
            let window = &buf[..window_len];

            if !found.contains("vsock")
                && (contains_subslice(window, b"virtio_vsock")
                    || contains_subslice(window, b"vmw_vsock_virtio_transport"))
            {
                found.insert("vsock");
            }
            if !found.contains("erofs")
                && (contains_subslice(window, b"\0erofs\0") || contains_subslice(window, b"erofs:"))
            {
                found.insert("erofs");
            }
            if !found.contains("overlay") && contains_subslice(window, b"overlayfs") {
                found.insert("overlay");
            }
            if !found.contains("pmem") && contains_subslice(window, b"virtio_pmem") {
                found.insert("pmem");
            }
        }

        carry = window_len.min(OVERLAP);
        if carry > 0 {
            buf.copy_within(window_len - carry..window_len, 0);
        }
    }

    found
}

/// Detect core guest driver families (`vsock`, `erofs`, `overlay`, `pmem`) compiled built-in (`=y`)
/// in `kernel_path`, inspecting both the uncompressed ELF `vmlinux` image and any sibling
/// `modules.txt` `builtin=` declaration.
pub fn detect_builtin_guest_driver_families(kernel_path: &Path) -> Vec<&'static str> {
    let mut found = scan_kernel_image_for_builtin_families(kernel_path);

    let mut sibling_dirs = Vec::new();
    if let Some(parent) = kernel_path.parent() {
        sibling_dirs.push(if parent.as_os_str().is_empty() {
            Path::new(".").to_path_buf()
        } else {
            parent.to_path_buf()
        });
    }
    if let Ok(canon) = fs::canonicalize(kernel_path) {
        if let Some(parent) = canon.parent() {
            if !sibling_dirs.iter().any(|d| d == parent) {
                sibling_dirs.push(parent.to_path_buf());
            }
        }
    }

    for dir in sibling_dirs {
        let manifest = dir.join("modules.txt");
        if let Ok(text) = fs::read_to_string(&manifest) {
            found.extend(parse_builtin_families_from_modules_txt(&text));
        }
    }

    ["vsock", "erofs", "overlay", "pmem"]
        .into_iter()
        .filter(|fam| found.contains(fam))
        .collect()
}
