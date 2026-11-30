//! Binary kernel image (`bzImage`, ELF64 `.rodata`, raw banner), `modules.txt`, and
//! `.modinfo` `vermagic=` Linux release parsers.

use std::fs;
use std::io::{self, Read as _};
use std::path::Path;

fn is_valid_kernel_release(s: &str) -> bool {
    if s.len() < 3 || s.len() > 128 {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'~'))
    {
        return false;
    }
    let Some((major, rest)) = s.split_once('.') else {
        return false;
    };
    if major.is_empty() || major.len() > 3 || !major.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

fn clean_release_token(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':' | '"' | '\'' | '`'
        )
    })
}

fn looks_like_numeric_kernel_triple(tok: &str) -> bool {
    let mut parts = tok.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if major.is_empty()
        || minor.is_empty()
        || patch.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
        || !patch.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    if minor.len() > 1 && minor.starts_with('0') {
        return false;
    }
    major.parse::<u32>().is_ok_and(|m| (1..=99).contains(&m))
}

pub(super) fn extract_release_from_filename(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let candidate = name
        .strip_prefix("vmlinuz-")
        .or_else(|| name.strip_prefix("vmlinux-"))?;
    if is_valid_kernel_release(candidate) {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    let mut pos = 0;
    while pos <= last_start {
        let rel = haystack[pos..=last_start]
            .iter()
            .position(|&b| b == first)?;
        let idx = pos + rel;
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

fn read_retry(file: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match file.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn read_exact_at(file: &mut fs::File, offset: u64, len: usize) -> Option<Vec<u8>> {
    use std::io::{Seek as _, SeekFrom};

    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        let n = read_retry(file, &mut buf[filled..]).ok()?;
        if n == 0 {
            return None;
        }
        filled += n;
    }
    Some(buf)
}

fn scan_reader_for_linux_version_banner(
    file: &mut fs::File,
    start_offset: u64,
    length: u64,
) -> Option<String> {
    use std::io::{Seek as _, SeekFrom};

    const NEEDLE: &[u8] = b"Linux version ";
    const CHUNK_SIZE: usize = 64 * 1024;
    const OVERLAP: usize = 256;

    if length < NEEDLE.len() as u64 {
        return None;
    }
    file.seek(SeekFrom::Start(start_offset)).ok()?;

    let mut buf = vec![0u8; OVERLAP + CHUNK_SIZE];
    let mut carry = 0usize;
    let mut remaining = length;

    while remaining > 0 {
        let to_read = remaining.min(CHUNK_SIZE as u64) as usize;
        let n = read_retry(file, &mut buf[carry..carry + to_read]).ok()?;
        let hit_eof = n == 0;
        if !hit_eof {
            remaining -= n as u64;
        }
        let is_final = hit_eof || remaining == 0;
        let valid_len = carry + n;
        if valid_len < NEEDLE.len() {
            break;
        }
        let window = &buf[..valid_len];

        let mut search_from = 0usize;
        while let Some(rel_idx) = find_subslice(&window[search_from..], NEEDLE) {
            let match_start = search_from + rel_idx;
            let token_start = match_start + NEEDLE.len();
            let after = &window[token_start..];

            let end_pos = after
                .iter()
                .position(|&b| b == 0 || b.is_ascii_whitespace());

            match end_pos {
                Some(end) => {
                    if let Ok(tok) = std::str::from_utf8(&after[..end]) {
                        if is_valid_kernel_release(tok) {
                            return Some(tok.to_string());
                        }
                    }
                }
                None if is_final => {
                    if let Ok(tok) = std::str::from_utf8(after) {
                        if is_valid_kernel_release(tok) {
                            return Some(tok.to_string());
                        }
                    }
                }
                None => {}
            }

            search_from = match_start + 1;
        }

        if is_final {
            break;
        }

        carry = valid_len.min(OVERLAP);
        if carry > 0 {
            buf.copy_within(valid_len - carry..valid_len, 0);
        }
    }

    None
}

fn parse_bzimage_release(file: &mut fs::File, hdr: &[u8], file_len: u64) -> Option<String> {
    use std::io::{Seek as _, SeekFrom};

    if hdr.len() < 0x210 || hdr[0x1fe..0x200] != [0x55, 0xaa] || &hdr[0x202..0x206] != b"HdrS" {
        return None;
    }
    let ver_off = u16::from_le_bytes([hdr[0x20e], hdr[0x20f]]) as u64;
    if ver_off == 0 {
        return None;
    }
    let abs_off = 0x200u64.checked_add(ver_off)?;
    if abs_off >= file_len {
        return None;
    }
    file.seek(SeekFrom::Start(abs_off)).ok()?;
    let mut ver_buf = [0u8; 256];
    let n = read_retry(file, &mut ver_buf).ok()?;
    if n == 0 {
        return None;
    }
    let end = ver_buf[..n]
        .iter()
        .position(|&b| b == 0 || b == b'\n' || b == b'\r')
        .unwrap_or(n);
    let line = std::str::from_utf8(&ver_buf[..end]).ok()?;
    let first_tok = line.split_whitespace().next()?;
    is_valid_kernel_release(first_tok).then(|| first_tok.to_string())
}

fn parse_elf64_rodata_release(file: &mut fs::File, hdr: &[u8], file_len: u64) -> Option<String> {
    const ELF_MAGIC: &[u8] = b"\x7fELF";
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const SHT_NOBITS: u32 = 8;
    const MAX_SHNUM: usize = 4096;
    const MAX_SHENTSIZE: usize = 256;
    const MAX_SHSTRTAB_BYTES: usize = 4 * 1024 * 1024;

    if hdr.len() < 64 || &hdr[0..4] != ELF_MAGIC || hdr[4] != ELFCLASS64 || hdr[5] != ELFDATA2LSB {
        return None;
    }

    let e_shoff = u64::from_le_bytes(hdr[40..48].try_into().ok()?);
    let e_shentsize = u16::from_le_bytes(hdr[58..60].try_into().ok()?) as usize;
    let e_shnum = u16::from_le_bytes(hdr[60..62].try_into().ok()?) as usize;
    let e_shstrndx = u16::from_le_bytes(hdr[62..64].try_into().ok()?) as usize;

    if e_shoff == 0
        || !(64..=MAX_SHENTSIZE).contains(&e_shentsize)
        || e_shnum == 0
        || e_shnum > MAX_SHNUM
        || e_shstrndx >= e_shnum
    {
        return None;
    }

    let sh_table_len = e_shnum.checked_mul(e_shentsize)?;
    if e_shoff.checked_add(sh_table_len as u64)? > file_len {
        return None;
    }
    let sh_table = read_exact_at(file, e_shoff, sh_table_len)?;

    let str_hdr_off = e_shstrndx.checked_mul(e_shentsize)?;
    let str_shdr = &sh_table[str_hdr_off..str_hdr_off + e_shentsize];
    let str_off = u64::from_le_bytes(str_shdr[24..32].try_into().ok()?);
    let str_size = u64::from_le_bytes(str_shdr[32..40].try_into().ok()?) as usize;
    if str_size == 0
        || str_size > MAX_SHSTRTAB_BYTES
        || str_off.checked_add(str_size as u64)? > file_len
    {
        return None;
    }
    let shstrtab = read_exact_at(file, str_off, str_size)?;

    let mut primary_sections = Vec::new();
    let mut secondary_sections = Vec::new();

    for idx in 0..e_shnum {
        let base = idx * e_shentsize;
        let shdr = &sh_table[base..base + e_shentsize];
        let sh_name = u32::from_le_bytes(shdr[0..4].try_into().ok()?) as usize;
        let sh_type = u32::from_le_bytes(shdr[4..8].try_into().ok()?);
        let sh_offset = u64::from_le_bytes(shdr[24..32].try_into().ok()?);
        let sh_size = u64::from_le_bytes(shdr[32..40].try_into().ok()?);

        if sh_type == SHT_NOBITS
            || sh_size == 0
            || sh_name >= shstrtab.len()
            || sh_offset
                .checked_add(sh_size)
                .is_none_or(|end| end > file_len)
        {
            continue;
        }
        let name_end = shstrtab[sh_name..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| sh_name + rel)
            .unwrap_or(shstrtab.len());
        let Ok(sec_name) = std::str::from_utf8(&shstrtab[sh_name..name_end]) else {
            continue;
        };

        if sec_name == ".rodata" {
            primary_sections.push((sh_offset, sh_size));
        } else if matches!(
            sec_name,
            ".init.rodata" | ".rodata.str1.1" | ".rodata.str1.8" | ".data"
        ) {
            secondary_sections.push((sh_offset, sh_size));
        }
    }

    for (off, size) in primary_sections.into_iter().chain(secondary_sections) {
        if let Some(rel) = scan_reader_for_linux_version_banner(file, off, size) {
            return Some(rel);
        }
    }

    None
}

/// Inspect a guest kernel image file (`vmlinux` ELF64, x86 `bzImage`, or raw binary) and extract
/// its Linux release string (e.g. `"7.0.0-43-generic"`).
pub fn parse_kernel_release_from_image(kernel_path: &Path) -> Option<String> {
    const MAX_RAW_SCAN_BYTES: u64 = 256 * 1024 * 1024;

    let mut file = fs::File::open(kernel_path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len < 16 {
        return None;
    }

    let mut hdr = vec![0u8; (file_len as usize).min(1024)];
    let n_hdr = read_retry(&mut file, &mut hdr).ok()?;
    hdr.truncate(n_hdr);

    if let Some(rel) = parse_bzimage_release(&mut file, &hdr, file_len) {
        return Some(rel);
    }

    if let Some(rel) = parse_elf64_rodata_release(&mut file, &hdr, file_len) {
        return Some(rel);
    }

    scan_reader_for_linux_version_banner(&mut file, 0, file_len.min(MAX_RAW_SCAN_BYTES))
}

/// Extract a Linux kernel release string from a sibling `modules.txt` manifest file.
pub fn parse_kernel_release_from_modules_txt(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some((_, rest)) = line.split_once("/lib/modules/") {
            if let Some((rel, _)) = rest.split_once('/') {
                if is_valid_kernel_release(rel) {
                    return Some(rel.to_string());
                }
            }
        }
    }

    for line in content.lines() {
        let trimmed = line.trim().trim_start_matches('#').trim();
        for sep in ['=', ':'] {
            if let Some((k, v)) = trimmed.split_once(sep) {
                let key = k.trim().to_ascii_lowercase();
                if matches!(
                    key.as_str(),
                    "kernel" | "kernel_release" | "kernel-release" | "release" | "kver" | "version"
                ) {
                    if let Some(tok) = v.split_whitespace().next() {
                        let cleaned = clean_release_token(tok);
                        if is_valid_kernel_release(cleaned) {
                            return Some(cleaned.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut fallback_triple: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('#') {
            continue;
        }
        for raw_tok in trimmed.trim_start_matches('#').split_whitespace() {
            let tok = clean_release_token(raw_tok);
            if !is_valid_kernel_release(tok) {
                continue;
            }
            if tok.contains('-') {
                return Some(tok.to_string());
            }
            if fallback_triple.is_none() && looks_like_numeric_kernel_triple(tok) {
                fallback_triple = Some(tok.to_string());
            }
        }
    }

    fallback_triple
}

/// Extract the kernel release string from a `.ko` kernel module's `.modinfo` `vermagic=<release> ...` entry.
pub fn parse_module_vermagic_release(ko_bytes: &[u8]) -> Option<String> {
    const NEEDLE: &[u8] = b"vermagic=";
    let mut pos = 0usize;
    while let Some(rel_idx) = find_subslice(&ko_bytes[pos..], NEEDLE) {
        let idx = pos + rel_idx;
        let preceded_by_nul = idx == 0 || ko_bytes[idx - 1] == 0;
        if preceded_by_nul {
            let after = &ko_bytes[idx + NEEDLE.len()..];
            let end = after
                .iter()
                .position(|&b| b == 0 || b == b'\n' || b == b'\r')
                .unwrap_or(after.len());
            if let Ok(val) = std::str::from_utf8(&after[..end]) {
                if let Some(tok) = val.split_whitespace().next() {
                    if is_valid_kernel_release(tok) {
                        return Some(tok.to_string());
                    }
                }
            }
        }
        pos = idx + 1;
    }
    None
}
