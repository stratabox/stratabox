mod disk_tests;
mod qmp_tests;

use super::kernel::host_uname_release;
use super::*;
use std::collections::BTreeMap;
use std::fs;

fn build_synthetic_elf64_with_rodata(text_bytes: &[u8], rodata_bytes: &[u8]) -> Vec<u8> {
    let shstrtab = b"\0.text\0.rodata\0.shstrtab\0";
    let text_off: u64 = 64;
    let rodata_off: u64 = text_off + text_bytes.len() as u64;
    let shstrtab_off: u64 = rodata_off + rodata_bytes.len() as u64;
    let shoff: u64 = shstrtab_off + shstrtab.len() as u64;

    let mut img = Vec::new();

    let mut ehdr = [0u8; 64];
    ehdr[0..4].copy_from_slice(b"\x7fELF");
    ehdr[4] = 2; // ELFCLASS64
    ehdr[5] = 1; // ELFDATA2LSB
    ehdr[6] = 1; // EV_CURRENT
    ehdr[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    ehdr[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    ehdr[40..48].copy_from_slice(&shoff.to_le_bytes());
    ehdr[52..54].copy_from_slice(&64u16.to_le_bytes());
    ehdr[58..60].copy_from_slice(&64u16.to_le_bytes());
    ehdr[60..62].copy_from_slice(&4u16.to_le_bytes());
    ehdr[62..64].copy_from_slice(&3u16.to_le_bytes());
    img.extend_from_slice(&ehdr);

    img.extend_from_slice(text_bytes);
    img.extend_from_slice(rodata_bytes);
    img.extend_from_slice(shstrtab);

    let make_shdr = |sh_name: u32, sh_type: u32, sh_offset: u64, sh_size: u64| -> [u8; 64] {
        let mut s = [0u8; 64];
        s[0..4].copy_from_slice(&sh_name.to_le_bytes());
        s[4..8].copy_from_slice(&sh_type.to_le_bytes());
        s[24..32].copy_from_slice(&sh_offset.to_le_bytes());
        s[32..40].copy_from_slice(&sh_size.to_le_bytes());
        s
    };

    img.extend_from_slice(&make_shdr(0, 0, 0, 0));
    img.extend_from_slice(&make_shdr(1, 1, text_off, text_bytes.len() as u64));
    img.extend_from_slice(&make_shdr(7, 1, rodata_off, rodata_bytes.len() as u64));
    img.extend_from_slice(&make_shdr(15, 3, shstrtab_off, shstrtab.len() as u64));

    img
}

fn build_synthetic_bzimage(version_string: &str) -> Vec<u8> {
    let mut img = vec![0u8; 0x600];
    img[0x1fe..0x200].copy_from_slice(&[0x55, 0xaa]);
    img[0x202..0x206].copy_from_slice(b"HdrS");
    img[0x20e..0x210].copy_from_slice(&0x0200u16.to_le_bytes());
    let bytes = version_string.as_bytes();
    img[0x400..0x400 + bytes.len()].copy_from_slice(bytes);
    img[0x400 + bytes.len()] = 0;
    img
}

#[test]
fn parse_sibling_modules_txt_extracts_release() {
    let ubuntu_manifest = "\
# Minimum ordered guest kernel modules required for Ubuntu 7.0.0-43-generic vmlinux in Firecracker:
vsock.ko
vmw_vsock_virtio_transport_common.ko
vmw_vsock_virtio_transport.ko
erofs.ko
overlay.ko
";
    assert_eq!(
        parse_kernel_release_from_modules_txt(ubuntu_manifest).as_deref(),
        Some("7.0.0-43-generic")
    );

    let mixed_versions = "\
# Built on Ubuntu 26.04.1 LTS for Firecracker v1.18.0 kernel (7.0.0-43-generic)
vsock.ko
";
    assert_eq!(
        parse_kernel_release_from_modules_txt(mixed_versions).as_deref(),
        Some("7.0.0-43-generic")
    );

    assert_eq!(
        parse_kernel_release_from_modules_txt("# kernel: 6.12.4\nvsock.ko\n").as_deref(),
        Some("6.12.4")
    );
    assert_eq!(
        parse_kernel_release_from_modules_txt("kernel_release=6.8.0-51-generic\n").as_deref(),
        Some("6.8.0-51-generic")
    );
    assert_eq!(
        parse_kernel_release_from_modules_txt("/lib/modules/6.6.14-fc/kernel/fs/erofs/erofs.ko\n")
            .as_deref(),
        Some("6.6.14-fc")
    );
    assert_eq!(
        parse_kernel_release_from_modules_txt("vsock.ko\nerofs.ko\n"),
        None
    );

    let tmp = tempfile::tempdir().unwrap();
    let vmlinux = tmp.path().join("vmlinux");
    fs::write(&vmlinux, b"dummy kernel image without banner").unwrap();
    fs::write(tmp.path().join("modules.txt"), ubuntu_manifest).unwrap();
    assert_eq!(
        detect_guest_kernel_release(&vmlinux).as_deref(),
        Some("7.0.0-43-generic")
    );
    assert_eq!(resolve_guest_kernel_release(&vmlinux), "7.0.0-43-generic");
}

#[test]
fn parse_linux_version_from_synthetic_elf64_and_raw_vmlinux() {
    let tmp = tempfile::tempdir().unwrap();

    let mut rodata = Vec::new();
    rodata.extend_from_slice(b"Linux version %s (%s) #1\0");
    rodata.extend_from_slice(&[0u8; 64]);
    rodata.extend_from_slice(
        b"Linux version 7.0.0-43-generic (buildd@lcy02-amd64-080) #43-Ubuntu SMP PREEMPT_DYNAMIC\0",
    );
    let elf_bytes = build_synthetic_elf64_with_rodata(&[0x90u8; 512], &rodata);
    let elf_vmlinux = tmp.path().join("vmlinux");
    fs::write(&elf_vmlinux, &elf_bytes).unwrap();

    assert_eq!(
        parse_kernel_release_from_image(&elf_vmlinux).as_deref(),
        Some("7.0.0-43-generic")
    );
    assert_eq!(
        resolve_guest_kernel_release(&elf_vmlinux),
        "7.0.0-43-generic"
    );

    let mut raw_bytes = vec![0xAAu8; 64 * 1024 - 18];
    raw_bytes.extend_from_slice(b"Linux version 6.12.7-custom (ci@builder) #1 SMP\0");
    raw_bytes.extend_from_slice(&[0u8; 1024]);
    let raw_dir = tmp.path().join("raw_case");
    fs::create_dir_all(&raw_dir).unwrap();
    let raw_vmlinux = raw_dir.join("vmlinux");
    fs::write(&raw_vmlinux, &raw_bytes).unwrap();

    assert_eq!(
        parse_kernel_release_from_image(&raw_vmlinux).as_deref(),
        Some("6.12.7-custom")
    );
    assert_eq!(resolve_guest_kernel_release(&raw_vmlinux), "6.12.7-custom");

    let bz_dir = tmp.path().join("bz_case");
    fs::create_dir_all(&bz_dir).unwrap();
    let bz_kernel = bz_dir.join("vmlinuz-lts");
    fs::write(
        &bz_kernel,
        build_synthetic_bzimage("6.12.1-0-lts (buildozer@alpine) #1-Alpine SMP"),
    )
    .unwrap();
    assert_eq!(resolve_guest_kernel_release(&bz_kernel), "6.12.1-0-lts");
}

#[test]
fn parse_vmlinuz_filename_and_symlink_resolution() {
    let tmp = tempfile::tempdir().unwrap();

    let direct = tmp.path().join("vmlinuz-7.0.0-43-generic");
    fs::write(&direct, b"").unwrap();
    assert_eq!(
        detect_guest_kernel_release(&direct).as_deref(),
        Some("7.0.0-43-generic")
    );

    let direct_x = tmp.path().join("vmlinux-6.11.4-201.fc40.x86_64");
    fs::write(&direct_x, b"").unwrap();
    assert_eq!(
        detect_guest_kernel_release(&direct_x).as_deref(),
        Some("6.11.4-201.fc40.x86_64")
    );

    let symlink = tmp.path().join("vmlinuz.old");
    std::os::unix::fs::symlink(&direct, &symlink).unwrap();
    assert_eq!(
        detect_guest_kernel_release(&symlink).as_deref(),
        Some("7.0.0-43-generic")
    );
    assert_eq!(resolve_guest_kernel_release(&symlink), "7.0.0-43-generic");
}

#[test]
fn sibling_modules_dir_loading_supplementation_and_vermagic_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let fc_dir = tmp.path().join("firecracker");
    let sib_mod_dir = fc_dir.join("modules");
    let sys_mod_root = tmp.path().join("sys_lib_modules");
    fs::create_dir_all(&sib_mod_dir).unwrap();

    let vmlinux = fc_dir.join("vmlinux");
    let elf = build_synthetic_elf64_with_rodata(
        b"",
        b"Linux version 7.0.0-43-generic (buildd@ubuntu) #43-Ubuntu SMP\0",
    );
    fs::write(&vmlinux, &elf).unwrap();

    fs::write(
        fc_dir.join("modules.txt"),
        "# Minimum ordered guest kernel modules required for Ubuntu 7.0.0-43-generic vmlinux in Firecracker:\n\
         vsock.ko\n\
         erofs.ko\n\
         overlay.ko\n",
    )
    .unwrap();

    let sib_vsock = b"\0vermagic=7.0.0-43-generic SMP preempt mod_unload \0SIB_VSOCK";
    let sib_erofs = b"\0vermagic=7.0.0-43-generic SMP preempt mod_unload \0SIB_EROFS";
    let stale_overlay = b"\0vermagic=7.0.0-99-stale SMP preempt mod_unload \0STALE_OVL";
    let extra_mod = b"\0vermagic=7.0.0-43-generic SMP preempt \0EXTRA_CUSTOM";
    fs::write(sib_mod_dir.join("vsock.ko"), sib_vsock).unwrap();
    fs::write(sib_mod_dir.join("erofs.ko"), sib_erofs).unwrap();
    fs::write(sib_mod_dir.join("overlay.ko"), stale_overlay).unwrap();
    fs::write(sib_mod_dir.join("custom_extra.ko"), extra_mod).unwrap();

    let kroot = sys_mod_root.join("7.0.0-43-generic/kernel");
    fs::create_dir_all(kroot.join("net/vmw_vsock")).unwrap();
    fs::create_dir_all(kroot.join("drivers/nvdimm")).unwrap();
    fs::create_dir_all(kroot.join("fs/overlayfs")).unwrap();
    fs::write(kroot.join("net/vmw_vsock/vsock.ko"), b"SYS_VSOCK").unwrap();
    fs::write(kroot.join("drivers/nvdimm/nd_pmem.ko"), b"SYS_ND_PMEM").unwrap();
    fs::write(
        kroot.join("fs/overlayfs/overlay.ko"),
        b"\0vermagic=7.0.0-43-generic SMP \0SYS_GOOD_OVL",
    )
    .unwrap();

    let loaded = load_guest_kernel_modules_with_system_root(&vmlinux, &sys_mod_root);
    let names: Vec<String> = loaded.iter().map(|(n, _)| n.clone()).collect();
    let by_name: BTreeMap<String, Vec<u8>> = loaded.into_iter().collect();

    assert_eq!(names[0], "vsock.ko");
    assert_eq!(names[1], "erofs.ko");
    assert_eq!(by_name["vsock.ko"], sib_vsock);
    assert_eq!(by_name["erofs.ko"], sib_erofs);
    assert_eq!(by_name["nd_pmem.ko"], b"SYS_ND_PMEM");
    assert!(
        by_name["overlay.ko"].ends_with(b"SYS_GOOD_OVL"),
        "expected matching system overlay.ko, got {:?}",
        String::from_utf8_lossy(&by_name["overlay.ko"])
    );
    assert_eq!(by_name["custom_extra.ko"], extra_mod);

    let link_dir = tmp.path().join("symlink_dir");
    fs::create_dir_all(&link_dir).unwrap();
    let linked_kernel = link_dir.join("guest-kernel");
    std::os::unix::fs::symlink(&vmlinux, &linked_kernel).unwrap();
    let missing_sys_root = tmp.path().join("nonexistent_lib_modules");
    let linked_loaded: BTreeMap<String, Vec<u8>> =
        load_guest_kernel_modules_with_system_root(&linked_kernel, &missing_sys_root)
            .into_iter()
            .collect();
    assert_eq!(linked_loaded["vsock.ko"], sib_vsock);
    assert_eq!(linked_loaded["erofs.ko"], sib_erofs);
    assert!(!linked_loaded.contains_key("overlay.ko"));

    let vermagic_only_dir = tmp.path().join("vermagic_only");
    fs::create_dir_all(vermagic_only_dir.join("modules")).unwrap();
    let plain_vmlinux = vermagic_only_dir.join("vmlinux");
    fs::write(&plain_vmlinux, b"no banner bytes here").unwrap();
    fs::write(
        vermagic_only_dir.join("modules/vsock.ko"),
        b"\0vermagic=7.0.0-43-generic SMP preempt\0",
    )
    .unwrap();
    fs::write(
        vermagic_only_dir.join("modules/erofs.ko"),
        b"\0vermagic=7.0.0-43-generic SMP preempt\0",
    )
    .unwrap();
    assert_eq!(
        detect_guest_kernel_release(&plain_vmlinux).as_deref(),
        Some("7.0.0-43-generic")
    );
    let standalone_names: Vec<String> =
        load_guest_kernel_modules_with_system_root(&plain_vmlinux, &missing_sys_root)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
    assert_eq!(standalone_names, vec!["vsock.ko", "erofs.ko"]);
}

#[test]
fn fallback_to_host_uname_when_no_version_source_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let unknown_kernel = tmp.path().join("vmlinux");
    fs::write(&unknown_kernel, b"opaque binary with zero version strings").unwrap();

    assert_eq!(detect_guest_kernel_release(&unknown_kernel), None);
    assert_eq!(
        resolve_guest_kernel_release(&unknown_kernel),
        host_uname_release()
    );
}
