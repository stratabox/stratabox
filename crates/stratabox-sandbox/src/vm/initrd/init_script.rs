//! Guest `/init` script embedded into the base VM initramfs image.

use crate::vm::DEFAULT_GUEST_VSOCK_PORT;

pub fn render_guest_init_script() -> String {
    format!(
        r#"#!/bin/busybox sh
/bin/busybox --install -s /bin 2>/dev/null || true
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /dev/dri /tmp /run /var/tmp /var/log /var/lib/docker /root /workspace /mnt/lower /mnt/rw /mnt/merged /mnt/disk_root /sys/fs/cgroup /.stratabox/layers
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
mount -t tmpfs tmpfs /tmp 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null || true
if [ -w /sys/fs/cgroup/cgroup.subtree_control ]; then
    echo "+memory +pids +cpu" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || \
        echo "+memory" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
    mkdir -p /sys/fs/cgroup/stratabox.workload 2>/dev/null || true
fi
chmod 1777 /tmp /var/tmp /dev/shm 2>/dev/null || true
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null || true
if [ -f /.stratabox/resolv.conf ]; then
    cp /.stratabox/resolv.conf /etc/resolv.conf 2>/dev/null || true
fi
if [ -f /.stratabox/net.env ]; then
    . /.stratabox/net.env
    if [ -n "$STRATABOX_GUEST_IP" ]; then
        net_tries=0
        while [ ! -d /sys/class/net/eth0 ] && [ "$net_tries" -lt 25 ]; do
            sleep 0.02
            net_tries=$((net_tries + 1))
        done
        if [ -d /sys/class/net/eth0 ]; then
            ip addr add "${{STRATABOX_GUEST_IP}}/${{STRATABOX_GUEST_PREFIX:-30}}" dev eth0 2>/dev/null || \
                ifconfig eth0 "$STRATABOX_GUEST_IP" netmask 255.255.255.252 up 2>/dev/null || true
            ip link set eth0 up 2>/dev/null || true
            if [ -n "$STRATABOX_GATEWAY_IP" ]; then
                ip route replace default via "$STRATABOX_GATEWAY_IP" dev eth0 2>/dev/null || \
                    ip route add default via "$STRATABOX_GATEWAY_IP" dev eth0 2>/dev/null || \
                    route add default gw "$STRATABOX_GATEWAY_IP" eth0 2>/dev/null || true
            fi
        fi
    fi
fi

STRATABOX_LAYERS=0
STRATABOX_LAYER_DEVS=""
STRATABOX_RW=0
STRATABOX_RW_DEV=""
STRATABOX_DOCKER=0
STRATABOX_DOCKER_DEV=""
STRATABOX_USER=root
STRATABOX_GPU=0
STRATABOX_FULLVM=0
STRATABOX_DISK_BOOT=0
STRATABOX_DISK_DEV="vda"
for tok in $(cat /proc/cmdline); do
    case "$tok" in
        stratabox.layers=*) STRATABOX_LAYERS="${{tok#*=}}" ;;
        stratabox.layer_devs=*) STRATABOX_LAYER_DEVS="${{tok#*=}}" ;;
        stratabox.rw=*) STRATABOX_RW="${{tok#*=}}" ;;
        stratabox.rw_dev=*) STRATABOX_RW_DEV="${{tok#*=}}" ;;
        stratabox.docker=*) STRATABOX_DOCKER="${{tok#*=}}" ;;
        stratabox.docker_dev=*) STRATABOX_DOCKER_DEV="${{tok#*=}}" ;;
        stratabox.user=*) STRATABOX_USER="${{tok#*=}}" ;;
        stratabox.gpu=*) STRATABOX_GPU="${{tok#*=}}" ;;
        stratabox.fullvm=*) STRATABOX_FULLVM="${{tok#*=}}" ;;
        stratabox.disk_boot=*) STRATABOX_DISK_BOOT="${{tok#*=}}" ;;
        stratabox.disk_dev=*) STRATABOX_DISK_DEV="${{tok#*=}}" ;;
    esac
done

for m in \
    /modules/vsock.ko \
    /modules/vmw_vsock_virtio_transport_common.ko \
    /modules/vmw_vsock_virtio_transport.ko \
    /modules/nd_btt.ko \
    /modules/nd_pmem.ko \
    /modules/nd_virtio.ko \
    /modules/virtio_pmem.ko \
    /modules/dax_pmem.ko \
    /modules/erofs.ko \
    /modules/overlay.ko
do
    [ -f "$m" ] && insmod "$m" 2>/dev/null || true
done

if [ "$STRATABOX_GPU" = "1" ] || [ "$STRATABOX_FULLVM" = "1" ]; then
    for gm in /modules/virtio_dma_buf.ko /modules/virtio-gpu.ko; do
        [ -f "$gm" ] && insmod "$gm" 2>/dev/null || true
    done
    mdev -s 2>/dev/null || true
    mkdir -p /dev/dri
    for drm_sys in /sys/class/drm/card* /sys/class/drm/renderD*; do
        [ -e "$drm_sys/dev" ] || continue
        dname="${{drm_sys##*/}}"
        if [ ! -c "/dev/dri/$dname" ]; then
            maj_min=$(cat "$drm_sys/dev" 2>/dev/null || true)
            if [ -n "$maj_min" ]; then
                mknod "/dev/dri/$dname" c "${{maj_min%:*}}" "${{maj_min#*:}}" 2>/dev/null || true
            fi
        fi
        chmod 0666 "/dev/dri/$dname" 2>/dev/null || true
    done
fi
chmod 0666 /dev/null /dev/zero /dev/full /dev/random /dev/urandom /dev/tty /dev/ptmx 2>/dev/null || true

if [ -x /.stratabox/bin/stratabox-damon-reclaimd ]; then
    /.stratabox/bin/stratabox-damon-reclaimd </dev/null >/run/stratabox-damon.log 2>&1 &
fi

vd_dev() {{
    target=$1
    n=0
    for l in a b c d e f g h i j k l m n o p q r s t u v w x y z; do
        if [ "$n" -eq "$target" ]; then
            echo "/dev/vd$l"
            return
        fi
        n=$((n + 1))
    done
}}

nth_csv() {{
    csv="$1"
    target="$2"
    idx=0
    OLD_IFS="$IFS"
    IFS=","
    for item in $csv; do
        if [ "$idx" -eq "$target" ]; then
            IFS="$OLD_IFS"
            echo "$item"
            return
        fi
        idx=$((idx + 1))
    done
    IFS="$OLD_IFS"
}}

wait_bdev() {{
    bdev="$1"
    tries=0
    while [ ! -b "$bdev" ] && [ "$tries" -lt 25 ]; do
        mdev -s 2>/dev/null || true
        [ -b "$bdev" ] && break
        sleep 0.04
        tries=$((tries + 1))
    done
}}

create_init_dirs() {{
    target_root="$1"
    if [ -f /.stratabox/init_dirs ]; then
        while IFS= read -r dir || [ -n "$dir" ]; do
            case "$dir" in
                /*) ;;
                *) continue ;;
            esac
            case "$dir" in
                */..|*/../*) continue ;;
            esac
            if [ "$target_root" = "/" ]; then
                mkdir -p -m 0755 "$dir" 2>/dev/null || true
            else
                mkdir -p -m 0755 "${{target_root}}${{dir}}" 2>/dev/null || true
            fi
        done < /.stratabox/init_dirs
    fi
}}

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
export STRATABOX_INIT_USER="$STRATABOX_USER"

if [ "$STRATABOX_DISK_BOOT" = "1" ]; then
    wait_bdev "/dev/$STRATABOX_DISK_DEV"
    mdev -s 2>/dev/null || true
    MOUNTED_DISK=0
    for cand in "/dev/${{STRATABOX_DISK_DEV}}1" "/dev/${{STRATABOX_DISK_DEV}}2" "/dev/$STRATABOX_DISK_DEV"; do
        [ -b "$cand" ] || continue
        if mount -o rw "$cand" /mnt/disk_root 2>/dev/null; then
            if [ -x /mnt/disk_root/sbin/init ] || [ -x /mnt/disk_root/lib/systemd/systemd ] || [ -d /mnt/disk_root/etc ] || [ -d /mnt/disk_root/bin ]; then
                MOUNTED_DISK=1
                break
            fi
            umount /mnt/disk_root 2>/dev/null || true
        fi
    done

    if [ "$MOUNTED_DISK" = "1" ]; then
        mkdir -p /mnt/disk_root/proc /mnt/disk_root/sys /mnt/disk_root/dev /mnt/disk_root/tmp /mnt/disk_root/run /mnt/disk_root/var/tmp /mnt/disk_root/var/log /mnt/disk_root/root /mnt/disk_root/workspace /mnt/disk_root/etc
        chmod 1777 /mnt/disk_root/tmp /mnt/disk_root/var/tmp 2>/dev/null || true
        for f in passwd group hosts hostname resolv.conf os-release; do
            if [ ! -e "/mnt/disk_root/etc/$f" ] && [ -e "/etc/$f" ]; then
                cp -a "/etc/$f" "/mnt/disk_root/etc/$f" 2>/dev/null || true
            fi
        done
        if [ -f /.stratabox/resolv.conf ]; then
            rm -f /mnt/disk_root/etc/resolv.conf 2>/dev/null || true
            cp /.stratabox/resolv.conf /mnt/disk_root/etc/resolv.conf 2>/dev/null || true
        fi
        for sub in bin sbin usr lib lib64; do
            if [ ! -e "/mnt/disk_root/$sub" ] && [ -d "/$sub" ]; then
                mkdir -p "/mnt/disk_root/$sub"
                mount --bind "/$sub" "/mnt/disk_root/$sub"
                mount -o remount,bind,ro "/mnt/disk_root/$sub" 2>/dev/null || true
            fi
        done
        NEED_AARCH64_LD=0
        [ ! -e "/mnt/disk_root/usr/lib/aarch64-linux-gnu" ] && NEED_AARCH64_LD=1
        for sub in usr/bin usr/sbin usr/lib usr/lib64 usr/lib/x86_64-linux-gnu lib/x86_64-linux-gnu usr/lib/aarch64-linux-gnu lib/aarch64-linux-gnu; do
            if [ ! -e "/mnt/disk_root/$sub" ] && [ -d "/$sub" ]; then
                mkdir -p "/mnt/disk_root/$sub"
                mount --bind "/$sub" "/mnt/disk_root/$sub"
                mount -o remount,bind,ro "/mnt/disk_root/$sub" 2>/dev/null || true
            fi
        done
        if [ "$NEED_AARCH64_LD" = "1" ] && [ -e /lib/ld-linux-aarch64.so.1 ] && [ ! -e /mnt/disk_root/lib/ld-linux-aarch64.so.1 ]; then
            mkdir -p /mnt/disk_root/lib 2>/dev/null || true
            : > /mnt/disk_root/lib/ld-linux-aarch64.so.1 2>/dev/null || true
            mount --bind /lib/ld-linux-aarch64.so.1 /mnt/disk_root/lib/ld-linux-aarch64.so.1 2>/dev/null || true
            mount -o remount,bind,ro /mnt/disk_root/lib/ld-linux-aarch64.so.1 2>/dev/null || true
        fi

        mkdir -p /mnt/disk_root/.stratabox
        mount --rbind /.stratabox /mnt/disk_root/.stratabox
        mount -o remount,bind,ro,nosuid,nodev /mnt/disk_root/.stratabox 2>/dev/null || true

        mount --rbind /proc /mnt/disk_root/proc
        mount --rbind /sys /mnt/disk_root/sys
        mount --rbind /dev /mnt/disk_root/dev
        mount --rbind /run /mnt/disk_root/run 2>/dev/null || true

        create_init_dirs /mnt/disk_root

        if [ -x /mnt/disk_root/sbin/init ]; then
            if [ ! -e /mnt/disk_root/etc/stratabox-self-agent ]; then
                if [ -f /.stratabox/env ]; then
                    sh -c "echo \$\$ > /sys/fs/cgroup/stratabox.workload/cgroup.procs 2>/dev/null || true; exec chroot /mnt/disk_root /.stratabox/bin/stratabox-agent aether --vsock-port {DEFAULT_GUEST_VSOCK_PORT} --reaper --init-user '$STRATABOX_USER' --env-file /.stratabox/env" </dev/null >/run/stratabox-agent.log 2>&1 &
                else
                    sh -c "echo \$\$ > /sys/fs/cgroup/stratabox.workload/cgroup.procs 2>/dev/null || true; exec chroot /mnt/disk_root /.stratabox/bin/stratabox-agent aether --vsock-port {DEFAULT_GUEST_VSOCK_PORT} --reaper --init-user '$STRATABOX_USER'" </dev/null >/run/stratabox-agent.log 2>&1 &
                fi
            fi
            [ -w /sys/fs/cgroup/stratabox.workload/cgroup.procs ] && echo $$ > /sys/fs/cgroup/stratabox.workload/cgroup.procs 2>/dev/null || true
            exec chroot /mnt/disk_root /sbin/init
        fi

        [ -w /sys/fs/cgroup/stratabox.workload/cgroup.procs ] && echo $$ > /sys/fs/cgroup/stratabox.workload/cgroup.procs 2>/dev/null || true
        if [ -f /.stratabox/env ]; then
            exec chroot /mnt/disk_root /.stratabox/bin/stratabox-agent aether --vsock-port {DEFAULT_GUEST_VSOCK_PORT} --reaper --init-user "$STRATABOX_USER" --env-file /.stratabox/env
        fi
        exec chroot /mnt/disk_root /.stratabox/bin/stratabox-agent aether --vsock-port {DEFAULT_GUEST_VSOCK_PORT} --reaper --init-user "$STRATABOX_USER"
    fi
fi

CUR_IDX=0
LOWERDIRS=""
i=0
while [ "$i" -lt "$STRATABOX_LAYERS" ]; do
    META_SHORT=""
    BLOB_SHORT=""
    if [ -n "$STRATABOX_LAYER_DEVS" ]; then
        ITEM=$(nth_csv "$STRATABOX_LAYER_DEVS" "$i")
        case "$ITEM" in
            *:*)
                META_SHORT="${{ITEM%%:*}}"
                BLOB_SHORT="${{ITEM#*:}}"
                DEV="/dev/$META_SHORT"
                ;;
            *)
                DEV="/dev/$ITEM"
                ;;
        esac
    else
        DEV=$(vd_dev "$CUR_IDX")
        CUR_IDX=$((CUR_IDX + 1))
    fi
    wait_bdev "$DEV"
    mkdir -p "/mnt/lower/$i" "/.stratabox/layers/$i"
    if [ -n "$BLOB_SHORT" ]; then
        wait_bdev "/dev/$BLOB_SHORT"
        mount -t erofs -o "ro,device=/dev/$BLOB_SHORT" "/dev/$META_SHORT" "/mnt/lower/$i"
    else
        case "$DEV" in
            /dev/pmem*)
                mount -t erofs -o ro,dax "$DEV" "/mnt/lower/$i" 2>/dev/null || \
                    mount -t erofs -o ro "$DEV" "/mnt/lower/$i"
                ;;
            *)
                mount -t erofs -o ro "$DEV" "/mnt/lower/$i"
                ;;
        esac
    fi
    mount --bind "/mnt/lower/$i" "/.stratabox/layers/$i" 2>/dev/null || true
    if [ -z "$LOWERDIRS" ]; then
        LOWERDIRS="/mnt/lower/$i"
    else
        LOWERDIRS="$LOWERDIRS:/mnt/lower/$i"
    fi
    i=$((i + 1))
done

if [ "$STRATABOX_RW" = "1" ]; then
    if [ -n "$STRATABOX_RW_DEV" ]; then
        RW_DEV="/dev/$STRATABOX_RW_DEV"
    else
        RW_DEV=$(vd_dev "$CUR_IDX")
        CUR_IDX=$((CUR_IDX + 1))
    fi
    wait_bdev "$RW_DEV"
    mount -t ext4 "$RW_DEV" /mnt/rw
elif [ "$STRATABOX_LAYERS" -gt 0 ]; then
    mount -t tmpfs -o mode=0755 tmpfs /mnt/rw
fi

DOCKER_DEV=""
if [ "$STRATABOX_DOCKER" = "1" ]; then
    if [ -n "$STRATABOX_DOCKER_DEV" ]; then
        DOCKER_DEV="/dev/$STRATABOX_DOCKER_DEV"
    else
        DOCKER_DEV=$(vd_dev "$CUR_IDX")
        CUR_IDX=$((CUR_IDX + 1))
    fi
    wait_bdev "$DOCKER_DEV"
fi

if [ "$STRATABOX_LAYERS" -gt 0 ]; then
    mkdir -p /mnt/rw/upper /mnt/rw/work /mnt/merged
    mount -t overlay overlay -o "lowerdir=$LOWERDIRS,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work" /mnt/merged

    for sub in bin sbin usr lib lib64 etc; do
        if [ ! -e "/mnt/merged/$sub" ] && [ -d "/$sub" ]; then
            mkdir -p "/mnt/merged/$sub"
            mount --bind "/$sub" "/mnt/merged/$sub"
            mount -o remount,bind,ro "/mnt/merged/$sub" 2>/dev/null || true
        fi
    done
    NEED_AARCH64_LD=0
    [ ! -e "/mnt/merged/usr/lib/aarch64-linux-gnu" ] && NEED_AARCH64_LD=1
    for sub in usr/bin usr/sbin usr/lib usr/lib64 usr/lib/x86_64-linux-gnu lib/x86_64-linux-gnu usr/lib/aarch64-linux-gnu lib/aarch64-linux-gnu; do
        if [ ! -e "/mnt/merged/$sub" ] && [ -d "/$sub" ]; then
            mkdir -p "/mnt/merged/$sub"
            mount --bind "/$sub" "/mnt/merged/$sub"
            mount -o remount,bind,ro "/mnt/merged/$sub" 2>/dev/null || true
        fi
    done
    if [ "$NEED_AARCH64_LD" = "1" ] && [ -e /lib/ld-linux-aarch64.so.1 ] && [ ! -e /mnt/merged/lib/ld-linux-aarch64.so.1 ]; then
        mkdir -p /mnt/merged/lib 2>/dev/null || true
        : > /mnt/merged/lib/ld-linux-aarch64.so.1 2>/dev/null || true
        mount --bind /lib/ld-linux-aarch64.so.1 /mnt/merged/lib/ld-linux-aarch64.so.1 2>/dev/null || true
        mount -o remount,bind,ro /mnt/merged/lib/ld-linux-aarch64.so.1 2>/dev/null || true
    fi

    mkdir -p /mnt/merged/.stratabox
    mount --rbind /.stratabox /mnt/merged/.stratabox
    mount -o remount,bind,ro,nosuid,nodev /mnt/merged/.stratabox 2>/dev/null || true
    mkdir -p /mnt/merged/.stratabox/upper 2>/dev/null || true
    mount --bind /mnt/rw/upper /mnt/merged/.stratabox/upper 2>/dev/null && \
        mount -o remount,bind,ro,nosuid,nodev /mnt/merged/.stratabox/upper 2>/dev/null || true

    mkdir -p /mnt/merged/proc /mnt/merged/sys /mnt/merged/dev /mnt/merged/tmp /mnt/merged/run /mnt/merged/var/tmp /mnt/merged/var/log /mnt/merged/root /mnt/merged/workspace /mnt/merged/var/lib/docker
    chmod 1777 /mnt/merged/tmp /mnt/merged/var/tmp 2>/dev/null || true
    mount --rbind /proc /mnt/merged/proc
    mount --rbind /sys /mnt/merged/sys
    mount --rbind /dev /mnt/merged/dev
    mount --rbind /run /mnt/merged/run 2>/dev/null || true
    mount -t tmpfs -o mode=1777 tmpfs /mnt/merged/tmp 2>/dev/null || true

    if [ -f /.stratabox/resolv.conf ]; then
        mkdir -p /mnt/merged/etc 2>/dev/null || true
        rm -f /mnt/merged/etc/resolv.conf 2>/dev/null || true
        cp /.stratabox/resolv.conf /mnt/merged/etc/resolv.conf 2>/dev/null || true
    fi

    if [ -n "$DOCKER_DEV" ] && [ -b "$DOCKER_DEV" ]; then
        mount -t ext4 "$DOCKER_DEV" /mnt/merged/var/lib/docker
    fi

    create_init_dirs /mnt/merged

    [ -w /sys/fs/cgroup/stratabox.workload/cgroup.procs ] && echo $$ > /sys/fs/cgroup/stratabox.workload/cgroup.procs 2>/dev/null || true
    if [ -f /.stratabox/env ]; then
        exec chroot /mnt/merged /.stratabox/bin/stratabox-agent aether --vsock-port {DEFAULT_GUEST_VSOCK_PORT} --reaper --init-user "$STRATABOX_USER" --env-file /.stratabox/env
    fi
    exec chroot /mnt/merged /.stratabox/bin/stratabox-agent aether --vsock-port {DEFAULT_GUEST_VSOCK_PORT} --reaper --init-user "$STRATABOX_USER"
fi

if [ "$STRATABOX_RW" = "1" ]; then
    mkdir -p /mnt/rw/workspace
    mount --bind /mnt/rw/workspace /workspace
fi
if [ -n "$DOCKER_DEV" ] && [ -b "$DOCKER_DEV" ]; then
    mount -t ext4 "$DOCKER_DEV" /var/lib/docker
fi
create_init_dirs /
mount --bind /.stratabox /.stratabox 2>/dev/null && mount -o remount,bind,ro,nosuid,nodev /.stratabox 2>/dev/null || true
[ -w /sys/fs/cgroup/stratabox.workload/cgroup.procs ] && echo $$ > /sys/fs/cgroup/stratabox.workload/cgroup.procs 2>/dev/null || true
if [ -f /.stratabox/env ]; then
    exec /.stratabox/bin/stratabox-agent aether --vsock-port {DEFAULT_GUEST_VSOCK_PORT} --reaper --init-user "$STRATABOX_USER" --env-file /.stratabox/env
fi
exec /.stratabox/bin/stratabox-agent aether --vsock-port {DEFAULT_GUEST_VSOCK_PORT} --reaper --init-user "$STRATABOX_USER"
"#
    )
}
