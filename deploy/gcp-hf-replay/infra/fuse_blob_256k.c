/*
 * fuse_blob_256k.c
 * Minimal raw `/dev/fuse` (protocol 7, max_readahead=0, FOPEN_DIRECT_IO)
 * 256 KiB chunk-granularity backing store daemon for measuring exact EROFS
 * `--blobdev` sparse chunk reads on real SWE-Gym / SWE-bench container images.
 *
 * Exposes:
 *   <mount_dir>/data.blob  — virtual read-only blob backed by <remote_blob_path>
 *                            fetching 262,144-byte chunks on demand into <l2_cache_dir>
 *   <stats_json_path>      — atomically updated JSON counters (SIGUSR1 or on unmount)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/fuse.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHUNK_BYTES (256ULL * 1024ULL)
#define FUSE_MAX_IO_PAGES 64
#define FUSE_MAX_IO_BYTES (FUSE_MAX_IO_PAGES * 4096U)
#define REQ_BUF_CAP (FUSE_MAX_IO_BYTES + 16384U)
#define BLOB_INO 2ULL
#define STATS_INO 3ULL

static int g_fuse_fd = -1;
static int g_remote_fd = -1;
static uint64_t g_blob_size = 0;
static uint32_t g_total_chunks = 0;
static char g_l2_dir[512];
static char g_stats_path[512];

static pthread_mutex_t *g_chunk_locks = NULL;
static uint32_t g_num_locks = 256;
static _Atomic uint8_t *g_chunk_bitmap = NULL;

static atomic_uint_fast64_t g_fuse_reads = 0;
static atomic_uint_fast64_t g_fuse_bytes_requested = 0;
static atomic_uint_fast64_t g_chunks_fetched_remote = 0;
static atomic_uint_fast64_t g_bytes_fetched_remote = 0;
static atomic_uint_fast64_t g_l2_cache_hits = 0;
static atomic_uint_fast64_t g_fuse_getattr_calls = 0;
static atomic_uint_fast64_t g_fuse_lookup_calls = 0;

static void write_stats_file(void) {
    if (g_stats_path[0] == '\0') return;
    char tmp[560];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_stats_path);
    FILE *fp = fopen(tmp, "w");
    if (!fp) return;
    uint64_t unique_touched = 0;
    for (uint32_t i = 0; i < g_total_chunks; i++) {
        if (atomic_load_explicit(&g_chunk_bitmap[i], memory_order_relaxed)) {
            unique_touched++;
        }
    }
    fprintf(fp,
        "{\n"
        "  \"blob_size_bytes\": %" PRIu64 ",\n"
        "  \"chunk_size_bytes\": %" PRIu64 ",\n"
        "  \"total_chunks\": %" PRIu32 ",\n"
        "  \"unique_chunks_touched\": %" PRIu64 ",\n"
        "  \"chunks_fetched_remote\": %" PRIu64 ",\n"
        "  \"bytes_fetched_remote\": %" PRIu64 ",\n"
        "  \"l2_cache_hits\": %" PRIu64 ",\n"
        "  \"fuse_read_ops\": %" PRIu64 ",\n"
        "  \"fuse_bytes_requested\": %" PRIu64 ",\n"
        "  \"fuse_lookup_ops\": %" PRIu64 ",\n"
        "  \"fuse_getattr_ops\": %" PRIu64 "\n"
        "}\n",
        g_blob_size,
        (uint64_t)CHUNK_BYTES,
        g_total_chunks,
        unique_touched,
        (uint64_t)atomic_load(&g_chunks_fetched_remote),
        (uint64_t)atomic_load(&g_bytes_fetched_remote),
        (uint64_t)atomic_load(&g_l2_cache_hits),
        (uint64_t)atomic_load(&g_fuse_reads),
        (uint64_t)atomic_load(&g_fuse_bytes_requested),
        (uint64_t)atomic_load(&g_fuse_lookup_calls),
        (uint64_t)atomic_load(&g_fuse_getattr_calls));
    fclose(fp);
    rename(tmp, g_stats_path);
}

static void sigusr1_handler(int sig) {
    (void)sig;
    write_stats_file();
}

static void reply_err(int fd, uint64_t unique, int err_pos) {
    struct fuse_out_header oh = {
        .len = sizeof(oh),
        .error = -err_pos,
        .unique = unique,
    };
    ssize_t _w = write(fd, &oh, sizeof(oh));
    (void)_w;
}

static void reply_buf(int fd, uint64_t unique, const void *buf, size_t len) {
    struct fuse_out_header oh = {
        .len = (uint32_t)(sizeof(oh) + len),
        .error = 0,
        .unique = unique,
    };
    struct iovec iov[2] = {
        { .iov_base = &oh, .iov_len = sizeof(oh) },
        { .iov_base = (void *)buf, .iov_len = len },
    };
    ssize_t _w = writev(fd, iov, len > 0 ? 2 : 1);
    (void)_w;
}

static void fill_attr(struct fuse_attr *a, uint64_t ino, uint64_t size, uint32_t mode, uint32_t nlink) {
    memset(a, 0, sizeof(*a));
    a->ino = ino;
    a->size = size;
    a->blocks = (size + 511ULL) / 512ULL;
    a->mode = mode;
    a->nlink = nlink;
    a->blksize = (uint32_t)CHUNK_BYTES;
}

static ssize_t pread_full(int fd, void *buf, size_t count, off_t offset) {
    size_t done = 0;
    while (done < count) {
        ssize_t r = pread(fd, (uint8_t *)buf + done, count - done, offset + (off_t)done);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        done += (size_t)r;
    }
    return (ssize_t)done;
}

static int read_chunk_subrange(uint32_t chunk_idx, size_t in_off, uint8_t *dst, size_t slice_len) {
    uint64_t chunk_start = (uint64_t)chunk_idx * CHUNK_BYTES;
    if (chunk_start >= g_blob_size) return 0;
    size_t expected_chunk_len = (size_t)((chunk_start + CHUNK_BYTES <= g_blob_size)
                                             ? CHUNK_BYTES
                                             : (g_blob_size - chunk_start));

    char cpath[600];
    snprintf(cpath, sizeof(cpath), "%s/chunk_%08u.bin", g_l2_dir, chunk_idx);

    pthread_mutex_t *lk = &g_chunk_locks[chunk_idx % g_num_locks];
    pthread_mutex_lock(lk);

    int cfd = open(cpath, O_RDONLY | O_CLOEXEC);
    if (cfd >= 0) {
        struct stat st;
        if (fstat(cfd, &st) == 0 && (size_t)st.st_size == expected_chunk_len) {
            pthread_mutex_unlock(lk);
            atomic_fetch_add_explicit(&g_l2_cache_hits, 1, memory_order_relaxed);
            atomic_store_explicit(&g_chunk_bitmap[chunk_idx], 1, memory_order_relaxed);
            ssize_t got = pread_full(cfd, dst, slice_len, (off_t)in_off);
            close(cfd);
            return (got < 0) ? -EIO : (int)got;
        }
        close(cfd);
    }

    /* Miss in L2 cache: fetch full 256 KiB chunk from remote backing file */
    uint8_t *cbuf = malloc(expected_chunk_len);
    if (!cbuf) {
        pthread_mutex_unlock(lk);
        return -ENOMEM;
    }
    ssize_t rgot = pread_full(g_remote_fd, cbuf, expected_chunk_len, (off_t)chunk_start);
    if (rgot < 0) {
        free(cbuf);
        pthread_mutex_unlock(lk);
        return -EIO;
    }

    char tmppath[640];
    snprintf(tmppath, sizeof(tmppath), "%s/chunk_%08u.tmp.%ld", g_l2_dir, chunk_idx, (long)pthread_self());
    int tfd = open(tmppath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (tfd >= 0) {
        size_t wdone = 0;
        while (wdone < (size_t)rgot) {
            ssize_t w = write(tfd, cbuf + wdone, (size_t)rgot - wdone);
            if (w <= 0) break;
            wdone += (size_t)w;
        }
        close(tfd);
        rename(tmppath, cpath);
    }

    atomic_fetch_add_explicit(&g_chunks_fetched_remote, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_bytes_fetched_remote, (uint64_t)rgot, memory_order_relaxed);
    atomic_store_explicit(&g_chunk_bitmap[chunk_idx], 1, memory_order_relaxed);

    pthread_mutex_unlock(lk);

    size_t avail = ((size_t)rgot > in_off) ? ((size_t)rgot - in_off) : 0;
    size_t copy_n = (avail < slice_len) ? avail : slice_len;
    if (copy_n > 0) memcpy(dst, cbuf + in_off, copy_n);
    if (copy_n < slice_len) memset(dst + copy_n, 0, slice_len - copy_n);
    free(cbuf);
    return (int)slice_len;
}

static void *worker_fn(void *arg) {
    (void)arg;
    uint8_t *req = malloc(REQ_BUF_CAP);
    uint8_t *scratch = malloc(FUSE_MAX_IO_BYTES);
    if (!req || !scratch) return NULL;

    for (;;) {
        ssize_t n = read(g_fuse_fd, req, REQ_BUF_CAP);
        if (n < 0) {
            if (errno == EINTR || errno == ENOENT) continue;
            break;
        }
        if ((size_t)n < sizeof(struct fuse_in_header)) break;

        struct fuse_in_header ih;
        memcpy(&ih, req, sizeof(ih));
        size_t body_off = sizeof(struct fuse_in_header);
        const uint8_t *body = req + body_off;
        size_t body_len = (size_t)n - body_off;

        switch (ih.opcode) {
        case FUSE_INIT: {
            struct fuse_init_in iin;
            memset(&iin, 0, sizeof(iin));
            if (body_len >= 16) memcpy(&iin, body, 16);
            struct fuse_init_out iout;
            memset(&iout, 0, sizeof(iout));
            iout.major = FUSE_KERNEL_VERSION;
            iout.minor = (iin.minor < 36) ? iin.minor : 36;
            iout.max_readahead = 0;
            iout.flags = FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_MAX_PAGES | FUSE_PARALLEL_DIROPS | FUSE_ASYNC_DIO;
            iout.max_background = 64;
            iout.congestion_threshold = 48;
            iout.max_write = FUSE_MAX_IO_BYTES;
            iout.time_gran = 1;
            iout.max_pages = FUSE_MAX_IO_PAGES;
            reply_buf(g_fuse_fd, ih.unique, &iout, sizeof(iout));
            break;
        }
        case FUSE_LOOKUP: {
            atomic_fetch_add_explicit(&g_fuse_lookup_calls, 1, memory_order_relaxed);
            const char *name = (const char *)body;
            if (ih.nodeid == FUSE_ROOT_ID && strcmp(name, "data.blob") == 0) {
                struct fuse_entry_out eout;
                memset(&eout, 0, sizeof(eout));
                eout.nodeid = BLOB_INO;
                eout.generation = 1;
                eout.entry_valid = 3600;
                eout.attr_valid = 3600;
                fill_attr(&eout.attr, BLOB_INO, g_blob_size, S_IFREG | 0444, 1);
                reply_buf(g_fuse_fd, ih.unique, &eout, sizeof(eout));
            } else {
                reply_err(g_fuse_fd, ih.unique, ENOENT);
            }
            break;
        }
        case FUSE_GETATTR: {
            atomic_fetch_add_explicit(&g_fuse_getattr_calls, 1, memory_order_relaxed);
            struct fuse_attr_out aout;
            memset(&aout, 0, sizeof(aout));
            aout.attr_valid = 3600;
            if (ih.nodeid == FUSE_ROOT_ID) {
                fill_attr(&aout.attr, FUSE_ROOT_ID, 4096, S_IFDIR | 0755, 2);
                reply_buf(g_fuse_fd, ih.unique, &aout, sizeof(aout));
            } else if (ih.nodeid == BLOB_INO) {
                fill_attr(&aout.attr, BLOB_INO, g_blob_size, S_IFREG | 0444, 1);
                reply_buf(g_fuse_fd, ih.unique, &aout, sizeof(aout));
            } else {
                reply_err(g_fuse_fd, ih.unique, ENOENT);
            }
            break;
        }
        case FUSE_OPEN: {
            if (ih.nodeid != BLOB_INO) {
                reply_err(g_fuse_fd, ih.unique, ENOENT);
                break;
            }
            struct fuse_open_out oout;
            memset(&oout, 0, sizeof(oout));
            oout.fh = BLOB_INO;
            oout.open_flags = FOPEN_DIRECT_IO;
            reply_buf(g_fuse_fd, ih.unique, &oout, sizeof(oout));
            break;
        }
        case FUSE_OPENDIR: {
            struct fuse_open_out oout;
            memset(&oout, 0, sizeof(oout));
            oout.fh = FUSE_ROOT_ID;
            reply_buf(g_fuse_fd, ih.unique, &oout, sizeof(oout));
            break;
        }
        case FUSE_READ: {
            if (ih.nodeid != BLOB_INO || body_len < sizeof(struct fuse_read_in)) {
                reply_err(g_fuse_fd, ih.unique, EINVAL);
                break;
            }
            struct fuse_read_in rin;
            memcpy(&rin, body, sizeof(rin));
            atomic_fetch_add_explicit(&g_fuse_reads, 1, memory_order_relaxed);
            atomic_fetch_add_explicit(&g_fuse_bytes_requested, rin.size, memory_order_relaxed);

            if (rin.offset >= g_blob_size || rin.size == 0) {
                reply_buf(g_fuse_fd, ih.unique, NULL, 0);
                break;
            }
            uint64_t end = rin.offset + rin.size;
            if (end > g_blob_size) end = g_blob_size;
            size_t want = (size_t)(end - rin.offset);
            if (want > FUSE_MAX_IO_BYTES) {
                want = FUSE_MAX_IO_BYTES;
                end = rin.offset + want;
            }

            uint32_t first_c = (uint32_t)(rin.offset / CHUNK_BYTES);
            uint32_t last_c = (uint32_t)((end - 1) / CHUNK_BYTES);
            size_t cursor = 0;
            int err = 0;
            for (uint32_t c = first_c; c <= last_c; c++) {
                uint64_t cs = (uint64_t)c * CHUNK_BYTES;
                uint64_t ce = cs + CHUNK_BYTES;
                if (ce > g_blob_size) ce = g_blob_size;
                uint64_t ovs = (rin.offset > cs) ? rin.offset : cs;
                uint64_t ove = (end < ce) ? end : ce;
                if (ovs >= ove) continue;
                size_t in_off = (size_t)(ovs - cs);
                size_t slen = (size_t)(ove - ovs);
                int rc = read_chunk_subrange(c, in_off, scratch + cursor, slen);
                if (rc < 0) { err = -rc; break; }
                cursor += slen;
            }
            if (err != 0) {
                reply_err(g_fuse_fd, ih.unique, err);
            } else {
                reply_buf(g_fuse_fd, ih.unique, scratch, cursor);
            }
            break;
        }
        case FUSE_FLUSH:
        case FUSE_RELEASE:
        case FUSE_RELEASEDIR:
        case FUSE_FSYNC:
        case FUSE_FSYNCDIR:
            reply_buf(g_fuse_fd, ih.unique, NULL, 0);
            break;
        case FUSE_FORGET:
        case FUSE_BATCH_FORGET:
            /* No reply for FORGET */
            break;
        case FUSE_DESTROY:
            write_stats_file();
            reply_buf(g_fuse_fd, ih.unique, NULL, 0);
            free(req);
            free(scratch);
            return NULL;
        default:
            reply_err(g_fuse_fd, ih.unique, ENOSYS);
            break;
        }
    }
    write_stats_file();
    free(req);
    free(scratch);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <remote_blob_path> <l2_cache_dir> <mount_dir> <stats_json_path>\n", argv[0]);
        return 2;
    }
    const char *remote_path = argv[1];
    snprintf(g_l2_dir, sizeof(g_l2_dir), "%s", argv[2]);
    const char *mount_dir = argv[3];
    snprintf(g_stats_path, sizeof(g_stats_path), "%s", argv[4]);

    g_remote_fd = open(remote_path, O_RDONLY | O_CLOEXEC);
    if (g_remote_fd < 0) {
        perror("open remote_blob_path");
        return 1;
    }
    struct stat st;
    if (fstat(g_remote_fd, &st) != 0) {
        perror("fstat remote_blob_path");
        return 1;
    }
    g_blob_size = (uint64_t)st.st_size;
    g_total_chunks = (uint32_t)((g_blob_size + CHUNK_BYTES - 1ULL) / CHUNK_BYTES);
    g_chunk_bitmap = calloc(g_total_chunks > 0 ? g_total_chunks : 1, sizeof(_Atomic uint8_t));
    g_chunk_locks = calloc(g_num_locks, sizeof(pthread_mutex_t));
    for (uint32_t i = 0; i < g_num_locks; i++) {
        pthread_mutex_init(&g_chunk_locks[i], NULL);
    }

    mkdir(g_l2_dir, 0755);
    mkdir(mount_dir, 0755);
    signal(SIGUSR1, sigusr1_handler);

    g_fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (g_fuse_fd < 0) {
        perror("open /dev/fuse");
        return 1;
    }

    char opts[256];
    snprintf(opts, sizeof(opts), "fd=%d,rootmode=040755,user_id=0,group_id=0,allow_other", g_fuse_fd);
    if (mount("stratabox_fuse_256k", mount_dir, "fuse.stratabox256k", MS_NOSUID | MS_NODEV, opts) != 0) {
        perror("mount fuse.stratabox256k");
        return 1;
    }

    write_stats_file();

    pthread_t th[4];
    for (int i = 0; i < 4; i++) {
        pthread_create(&th[i], NULL, worker_fn, NULL);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }
    write_stats_file();
    close(g_fuse_fd);
    close(g_remote_fd);
    return 0;
}
