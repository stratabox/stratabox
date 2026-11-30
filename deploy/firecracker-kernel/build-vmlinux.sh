#!/usr/bin/env bash
# Reproducible out-of-tree builder for the slim StrataBox Firecracker guest vmlinux.
# Keeps the Linux source tree (LINUX_SRC) completely clean.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

LINUX_SRC="${LINUX_SRC:-${REPO_ROOT}/../linux}"
BUILD_DIR="${BUILD_DIR:-/tmp/fc-kernel-build}"
CONFIG_FRAG="${CONFIG_FRAG:-${SCRIPT_DIR}/microvm.config}"
INSTALL_DIR="${INSTALL_DIR:-${REPO_ROOT}/var/firecracker}"
JOBS="${JOBS:-$(nproc)}"
DO_INSTALL=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [--install] [--linux-src DIR] [--build-dir DIR] [--install-dir DIR] [--jobs N]

Builds a slim x86_64 Firecracker guest vmlinux out-of-tree from LINUX_SRC
using deploy/firecracker-kernel/microvm.config.

Options:
  --install           Copy stripped vmlinux to INSTALL_DIR/vmlinux and update modules.txt
  --linux-src DIR     Linux source tree (default: ${LINUX_SRC})
  --build-dir DIR     Out-of-tree O= directory (default: ${BUILD_DIR})
  --install-dir DIR   Target directory for --install (default: ${INSTALL_DIR})
  --jobs N            Parallel make jobs (default: ${JOBS})
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install) DO_INSTALL=1; shift ;;
        --linux-src) LINUX_SRC="$2"; shift 2 ;;
        --build-dir) BUILD_DIR="$2"; shift 2 ;;
        --install-dir) INSTALL_DIR="$2"; shift 2 ;;
        --jobs) JOBS="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done

if [[ ! -f "${LINUX_SRC}/Makefile" ]]; then
    echo "error: Linux source tree not found at ${LINUX_SRC}" >&2
    exit 1
fi
if [[ ! -f "${CONFIG_FRAG}" ]]; then
    echo "error: config fragment not found at ${CONFIG_FRAG}" >&2
    exit 1
fi

mkdir -p "${BUILD_DIR}"

echo "[1/4] Generating minimal allnoconfig + microvm.config in ${BUILD_DIR} ..."
make -C "${LINUX_SRC}" O="${BUILD_DIR}" ARCH=x86_64 allnoconfig
"${LINUX_SRC}/scripts/kconfig/merge_config.sh" -m -O "${BUILD_DIR}" "${BUILD_DIR}/.config" "${CONFIG_FRAG}"
make -C "${LINUX_SRC}" O="${BUILD_DIR}" ARCH=x86_64 olddefconfig

echo "[2/4] Verifying required built-in CONFIG_*=y symbols ..."
REQUIRED_SYMBOLS=(
    CONFIG_64BIT
    CONFIG_SMP
    CONFIG_X86_MPPARSE
    CONFIG_VIRTIO_MMIO
    CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES
    CONFIG_VIRTIO_BLK
    CONFIG_VIRTIO_NET
    CONFIG_VIRTIO_BALLOON
    CONFIG_PAGE_REPORTING
    CONFIG_VSOCKETS
    CONFIG_VIRTIO_VSOCKETS
    CONFIG_EROFS_FS
    CONFIG_EROFS_FS_ZIP
    CONFIG_LZ4_DECOMPRESS
    CONFIG_EROFS_FS_ZIP_ZSTD
    CONFIG_OVERLAY_FS
    CONFIG_EXT4_FS
    CONFIG_TMPFS
    CONFIG_DEVTMPFS
    CONFIG_LIBNVDIMM
    CONFIG_BLK_DEV_PMEM
    CONFIG_VIRTIO_PMEM
    CONFIG_FS_DAX
    CONFIG_DAX
    CONFIG_BLK_DEV_INITRD
    CONFIG_RD_GZIP
    CONFIG_RD_ZSTD
    CONFIG_SERIAL_8250
    CONFIG_SERIAL_8250_CONSOLE
    CONFIG_NET
    CONFIG_INET
    CONFIG_NETFILTER
    CONFIG_NF_TABLES
    CONFIG_UNIX
    CONFIG_CGROUPS
    CONFIG_MEMCG
    CONFIG_NAMESPACES
    CONFIG_SECCOMP
    CONFIG_SECCOMP_FILTER
    CONFIG_DAMON
    CONFIG_DAMON_VADDR
    CONFIG_DAMON_PADDR
    CONFIG_DAMON_SYSFS
    CONFIG_DAMON_RECLAIM
    CONFIG_LRU_GEN
    CONFIG_IKCONFIG
)

missing=0
for sym in "${REQUIRED_SYMBOLS[@]}"; do
    if ! grep -qx "${sym}=y" "${BUILD_DIR}/.config"; then
        echo "ERROR: required option missing or not built-in: ${sym}=y" >&2
        grep -E "^(# )?${sym}[ =]" "${BUILD_DIR}/.config" >&2 || true
        missing=1
    fi
done
if [[ "${missing}" -ne 0 ]]; then
    echo "error: one or more required kernel options failed Kconfig resolution" >&2
    exit 1
fi
echo "All ${#REQUIRED_SYMBOLS[@]} required CONFIG_*=y symbols verified."

echo "[3/4] Building uncompressed ELF vmlinux with -j${JOBS} ..."
make -C "${LINUX_SRC}" O="${BUILD_DIR}" ARCH=x86_64 -j"${JOBS}" vmlinux

KERNEL_RELEASE="$(make -s -C "${LINUX_SRC}" O="${BUILD_DIR}" ARCH=x86_64 kernelrelease)"
RAW_VMLINUX="${BUILD_DIR}/vmlinux"
STRIPPED_VMLINUX="${BUILD_DIR}/vmlinux.stripped"
cp -f "${RAW_VMLINUX}" "${STRIPPED_VMLINUX}"
strip --strip-all "${STRIPPED_VMLINUX}"

RAW_BYTES="$(stat -c %s "${RAW_VMLINUX}")"
STRIPPED_BYTES="$(stat -c %s "${STRIPPED_VMLINUX}")"
echo "[4/4] Built kernelrelease=${KERNEL_RELEASE}"
echo "      raw vmlinux:      ${RAW_VMLINUX} (${RAW_BYTES} bytes / $((RAW_BYTES / 1024 / 1024)) MiB)"
echo "      stripped vmlinux: ${STRIPPED_VMLINUX} (${STRIPPED_BYTES} bytes / $((STRIPPED_BYTES / 1024 / 1024)) MiB)"

if [[ "${DO_INSTALL}" -eq 1 ]]; then
    mkdir -p "${INSTALL_DIR}/modules"
    rm -f "${INSTALL_DIR}"/modules/*.ko "${INSTALL_DIR}"/modules/*.ko.zst
    install -m 0644 "${STRIPPED_VMLINUX}" "${INSTALL_DIR}/vmlinux"
    cat > "${INSTALL_DIR}/modules.txt" <<EOF
# StrataBox slim Firecracker guest kernel (${KERNEL_RELEASE})
# kernel_release=${KERNEL_RELEASE}
# builtin=vsock,erofs,overlay,pmem,dax,damon
# All required guest drivers are compiled built-in (=y); no .ko modules required.
EOF
    echo "Installed ${INSTALL_DIR}/vmlinux and updated ${INSTALL_DIR}/modules.txt"
fi
