use super::*;

#[test]
fn oci_index_selects_arm64_and_amd64_descriptors_and_creates_multiarch_skeleton() {
    let manifests = vec![
        OciDescriptor {
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            digest: "sha256:aaaa".into(),
            size: 100,
            annotations: BTreeMap::new(),
            platform: Some(OciPlatform {
                architecture: "amd64".into(),
                os: "linux".into(),
            }),
        },
        OciDescriptor {
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            digest: "sha256:bbbb".into(),
            size: 100,
            annotations: BTreeMap::new(),
            platform: Some(OciPlatform {
                architecture: "arm64".into(),
                os: "linux".into(),
            }),
        },
    ];

    assert_eq!(
        select_index_descriptor_for_arch(&manifests, None, HostArch::Aarch64)
            .unwrap()
            .digest,
        "sha256:bbbb"
    );
    assert_eq!(
        select_index_descriptor_for_arch(&manifests, None, HostArch::X86_64)
            .unwrap()
            .digest,
        "sha256:aaaa"
    );
    assert!(oci_arch_matches("aarch64", HostArch::Aarch64));
    assert!(oci_arch_matches("arm64", HostArch::Aarch64));
    assert!(oci_arch_matches("x86_64", HostArch::X86_64));
    assert!(oci_arch_matches("amd64", HostArch::X86_64));

    let tmp = tempfile::tempdir().unwrap();
    ensure_minimal_rootfs_skeleton(tmp.path(), Some("/app")).unwrap();
    assert!(tmp.path().join("usr/lib/aarch64-linux-gnu").is_dir());
    assert!(tmp.path().join("lib/aarch64-linux-gnu").is_dir());
    assert!(tmp.path().join("usr/lib/x86_64-linux-gnu").is_dir());
    assert!(tmp.path().join("lib/x86_64-linux-gnu").is_dir());
    assert!(tmp.path().join("app").is_dir());
}
