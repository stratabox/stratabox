//! In-slot POSIX `/bin/sh` compiler wrapper script generator and hit/miss event harvester.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use stratabox_proto::error::{ApiError, ApiResult};

/// Per-invocation marker file inside a slot's `/tmp` recording in-slot wrapper hits/misses.
pub const SLOT_CCACHE_EVENTS_FILENAME: &str = ".stratabox_ccache_events";

const SUPPORTED_SHIM_COMPILERS: &[&str] = &[
    "gcc", "g++", "cc", "c++", "clang", "clang++", "nvcc", "rustc",
];

/// Install transparent POSIX `/bin/sh` compiler wrapper shims (`gcc`, `g++`, `cc`, `c++`,
/// `clang`, `clang++`, `nvcc`, `rustc`) into `wrappers_dir`.
pub fn install_compiler_wrapper_shims(wrappers_dir: &Path) -> ApiResult<()> {
    fs::create_dir_all(wrappers_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating compiler wrapper dir {}: {e}",
            wrappers_dir.display()
        ))
    })?;

    for &compiler_name in SUPPORTED_SHIM_COMPILERS {
        let script = render_posix_compiler_shim(compiler_name);
        let dst = wrappers_dir.join(compiler_name);
        let mut f = fs::File::create(&dst).map_err(|e| {
            ApiError::internal(format!("failed creating shim {}: {e}", dst.display()))
        })?;
        f.write_all(script.as_bytes())
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

fn render_posix_compiler_shim(compiler_name: &str) -> String {
    format!(
        r#"#!/bin/sh
set -u

SHIM_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REAL_BIN=""
OLD_IFS="$IFS"
IFS=":"
for d in ${{PATH:-/usr/bin:/bin}}; do
    [ -z "$d" ] && continue
    [ "$d" = "$SHIM_DIR" ] && continue
    if [ -x "$d/{compiler}" ] && [ ! -d "$d/{compiler}" ]; then
        REAL_BIN="$d/{compiler}"
        break
    fi
done
IFS="$OLD_IFS"

if [ -z "$REAL_BIN" ]; then
    for cand in "/opt/rust-toolchain/bin/{compiler}" "/usr/local/cuda/bin/{compiler}" "/usr/bin/{compiler}" "/bin/{compiler}"; do
        if [ -x "$cand" ] && [ ! -d "$cand" ]; then
            REAL_BIN="$cand"
            break
        fi
    done
fi

if [ -z "$REAL_BIN" ]; then
    echo "stratabox-ccache: compiler '{compiler}' not found" >&2
    exit 127
fi

if [ "${{STRATABOX_CCACHE_BYPASS:-0}}" = "1" ] || [ -z "${{STRATABOX_CCACHE_DIR:-}}" ]; then
    exec "$REAL_BIN" "$@"
fi

OUT_FILE=""
PREV_O=0
PREV_INC=0
CAN_CACHE=1
for arg in "$@"; do
    if [ "$PREV_O" = "1" ]; then
        if [ -n "$OUT_FILE" ]; then CAN_CACHE=0; break; fi
        OUT_FILE="$arg"
        PREV_O=0
        continue
    fi
    if [ "$PREV_INC" = "1" ]; then
        case "$arg" in
            *..* ) CAN_CACHE=0; break ;;
            /usr/*|/usr|/lib/*|/lib|/lib64/*|/lib64|/opt/rust-toolchain/*|/opt/rust-toolchain ) ;;
            /* ) CAN_CACHE=0; break ;;
        esac
        PREV_INC=0
        continue
    fi
    case "$arg" in
        -o) PREV_O=1 ;;
        -o*)
            if [ -n "$OUT_FILE" ]; then CAN_CACHE=0; break; fi
            OUT_FILE="${{arg#-o}}"
            ;;
        -I|-isystem|-iquote|-idirafter|-include|-imacros|-L|--sysroot|-isysroot)
            PREV_INC=1
            ;;
        -I*|-isystem*|-iquote*|-idirafter*|-L*)
            case "$arg" in
                *..* ) CAN_CACHE=0; break ;;
                -I/*|-isystem/*|-iquote/*|-idirafter/*|-L/* )
                    inc_val="${{arg#-I}}"
                    inc_val="${{inc_val#-isystem}}"
                    inc_val="${{inc_val#-iquote}}"
                    inc_val="${{inc_val#-idirafter}}"
                    inc_val="${{inc_val#-L}}"
                    case "$inc_val" in
                        /usr/*|/usr|/lib/*|/lib|/lib64/*|/lib64|/opt/rust-toolchain/*|/opt/rust-toolchain ) ;;
                        * ) CAN_CACHE=0; break ;;
                    esac
                    ;;
            esac
            ;;
        -|-E|-M|-MM|-MD|-MMD|-v|--version|-V|--print|--print=*|-Wp,*|-Xpreprocessor|@*)
            CAN_CACHE=0
            break
            ;;
        -*) ;;
        /*|*..* )
            CAN_CACHE=0
            break
            ;;
    esac
done

if [ "$PREV_O" = "1" ] || [ "$PREV_INC" = "1" ]; then
    CAN_CACHE=0
fi

case "$OUT_FILE" in
    ""|/*|*..* ) CAN_CACHE=0 ;;
esac

if [ "$CAN_CACHE" != "1" ] || ! command -v sha256sum >/dev/null 2>&1; then
    exec "$REAL_BIN" "$@"
fi

OUT_NORM="${{OUT_FILE#./}}"
BIN_META=$(stat -L -c '%s:%Y' "$REAL_BIN" 2>/dev/null || echo "unknown")
KEY=$(
    {{
        printf 'stratabox-shim-v1\n%s\n%s\n' "$REAL_BIN" "$BIN_META"
        for a in "$@"; do
            printf 'arg:%s\n' "$a"
        done
        printf 'env:%s|%s|%s|%s\n' "${{CFLAGS:-}}" "${{CXXFLAGS:-}}" "${{RUSTFLAGS:-}}" "${{LDFLAGS:-}}"
        if command -v find >/dev/null 2>&1; then
            find . -maxdepth 4 -type f ! -name '.stratabox_*' 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do
                fn="${{f#./}}"
                [ "$fn" = "$OUT_NORM" ] && continue
                printf 'src:%s:' "$fn"
                sha256sum "$f"
            done
        else
            for f in ./*.c ./*.cc ./*.cpp ./*.cxx ./*.cu ./*.rs ./*.h ./*.hpp ./*.cuh; do
                [ -f "$f" ] || continue
                fn="${{f#./}}"
                [ "$fn" = "$OUT_NORM" ] && continue
                printf 'src:%s:' "$fn"
                sha256sum "$f"
            done
        fi
    }} | sha256sum | cut -d' ' -f1
)

SHARD=$(printf '%.2s' "$KEY")
SHARD_DIR="$STRATABOX_CCACHE_DIR/blobs/$SHARD"
BLOB="$SHARD_DIR/$KEY.bin"
EVENTS_FILE="${{TMPDIR:-/tmp}}/{events_file}"

if [ -f "$BLOB" ]; then
    mkdir -p "$(dirname -- "$OUT_FILE")" 2>/dev/null || true
    rm -f "$OUT_FILE" 2>/dev/null || true
    if cp "$BLOB" "$OUT_FILE" 2>/dev/null; then
        chmod 0755 "$OUT_FILE" 2>/dev/null || true
        printf 'HIT\n' >> "$EVENTS_FILE" 2>/dev/null || true
        exit 0
    fi
fi

printf 'MISS\n' >> "$EVENTS_FILE" 2>/dev/null || true
"$REAL_BIN" "$@"
RC=$?
if [ "$RC" -eq 0 ] && [ -f "$OUT_FILE" ]; then
    mkdir -p "$SHARD_DIR" 2>/dev/null || true
    TMP_BLOB="$SHARD_DIR/.tmp.$KEY.$$.bin"
    if cp "$OUT_FILE" "$TMP_BLOB" 2>/dev/null; then
        chmod 0555 "$TMP_BLOB" 2>/dev/null || true
        mv -f "$TMP_BLOB" "$BLOB" 2>/dev/null || rm -f "$TMP_BLOB" 2>/dev/null || true
    fi
fi
exit "$RC"
"#,
        compiler = compiler_name,
        events_file = SLOT_CCACHE_EVENTS_FILENAME,
    )
}

/// Harvest and clear `.stratabox_ccache_events` from `slot_tmp_dir`, returning `(hits, misses)`.
pub(crate) fn harvest_slot_ccache_events(slot_tmp_dir: &Path) -> (u64, u64) {
    let p = slot_tmp_dir.join(SLOT_CCACHE_EVENTS_FILENAME);
    let Ok(text) = fs::read_to_string(&p) else {
        return (0, 0);
    };
    let _ = fs::remove_file(&p);
    let mut hits = 0u64;
    let mut misses = 0u64;
    for line in text.lines() {
        match line.trim() {
            "HIT" => hits += 1,
            "MISS" => misses += 1,
            _ => {}
        }
    }
    (hits, misses)
}
