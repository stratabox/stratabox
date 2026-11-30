use super::*;
use crate::fncall::FnCallPool;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use stratabox_proto::constants::DEFAULT_MAX_STDOUT_BYTES;
use stratabox_proto::models::{FnCallInvokeRequest, GpuMode};

fn make_fncall_req(language: &str, code: &str, use_warm_python: bool) -> FnCallInvokeRequest {
    FnCallInvokeRequest {
        language: language.to_string(),
        code: code.to_string(),
        files: BTreeMap::new(),
        files_b64: BTreeMap::new(),
        compile_cmd: None,
        run_cmd: None,
        stdin: None,
        use_warm_python,
        gpu_mode: GpuMode::None,
        timeout_ms: 5_000,
        max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
        project_id: None,
        task_id: None,
        env: BTreeMap::new(),
        return_workspace_files: false,
    }
}

#[tokio::test]
async fn compiler_cache_pool_real_gpp_gcc_and_rustc_miss_then_hit_and_collision_safety() {
    let cache_dir = tempfile::tempdir().expect("ccache tempdir");
    let shared_cache = Arc::new(
        CompilerCachePool::new(CompilerCacheConfig::new(cache_dir.path()).with_max_bytes(64 << 20))
            .expect("init CompilerCachePool"),
    );
    let pool = FnCallPool::new_unprivileged_with_cache_for_test(
        2,
        "edge-ccache-bench",
        None,
        None,
        Some(Arc::clone(&shared_cache)),
    )
    .expect("init FnCallPool with shared CompilerCachePool");

    let mut cpp_files = BTreeMap::new();
    cpp_files.insert(
        "kern_scale.hpp".into(),
        "#pragma once\nconstexpr int KERN_SCALE = 7;\n".into(),
    );
    let cpp_code = r#"
#include <iostream>
#include <numeric>
#include <vector>
#include "kern_scale.hpp"

int main() {
    std::vector<int> v{1, 2, 3, 4, 5, 6};
    int sum = std::accumulate(v.begin(), v.end(), 0);
    std::cout << "CPP_SUM=" << (sum * KERN_SCALE) << "\n";
    return 0;
}
"#;
    let cpp_req = FnCallInvokeRequest {
        language: "cpp".into(),
        code: cpp_code.into(),
        files: cpp_files.clone(),
        timeout_ms: 15_000,
        ..make_fncall_req("cpp", cpp_code, false)
    };

    let t_miss = Instant::now();
    let cpp_resp1 = pool.invoke(&cpp_req).await.expect("1st g++ invoke");
    let cold_total_ms = t_miss.elapsed().as_millis();
    assert_eq!(cpp_resp1.exit_code, 0, "stderr: {}", cpp_resp1.stderr);
    assert_eq!(cpp_resp1.stdout.trim(), "CPP_SUM=147");
    assert_eq!(pool.telemetry().compile_cache_misses, 1);
    assert_eq!(pool.telemetry().compile_cache_hits, 0);

    let t_hit = Instant::now();
    let cpp_resp2 = pool.invoke(&cpp_req).await.expect("2nd g++ invoke (hit)");
    let warm_total_ms = t_hit.elapsed().as_millis();
    assert_eq!(cpp_resp2.exit_code, 0, "stderr: {}", cpp_resp2.stderr);
    assert_eq!(cpp_resp2.stdout, cpp_resp1.stdout);
    assert_eq!(pool.telemetry().compile_cache_misses, 1);
    assert_eq!(pool.telemetry().compile_cache_hits, 1);
    assert!(
        cpp_resp2.compile_duration_ms <= 5,
        "cached binary materialization must complete in <= 5ms, got {}ms",
        cpp_resp2.compile_duration_ms
    );
    assert!(
        warm_total_ms < cold_total_ms,
        "2nd cached C++ invocation ({warm_total_ms}ms) must be dramatically faster than cold compile ({cold_total_ms}ms)"
    );

    let mut modified_req = cpp_req.clone();
    modified_req.files.insert(
        "kern_scale.hpp".into(),
        "#pragma once\nconstexpr int KERN_SCALE = 10;\n".into(),
    );
    let cpp_resp3 = pool
        .invoke(&modified_req)
        .await
        .expect("modified header g++ invoke");
    assert_eq!(cpp_resp3.exit_code, 0);
    assert_eq!(cpp_resp3.stdout.trim(), "CPP_SUM=210");
    assert_eq!(pool.telemetry().compile_cache_misses, 2);
    assert_eq!(pool.telemetry().compile_cache_hits, 1);

    if resolve_host_compiler_binary("rustc").is_some() {
        let rs_code = r#"
fn main() {
    let total: u64 = (1..=100).map(|x| x * x).sum();
    println!("RUST_SQ_SUM={total}");
}
"#;
        let rs_req = FnCallInvokeRequest {
            timeout_ms: 20_000,
            ..make_fncall_req("rust", rs_code, false)
        };
        let rs_t0 = Instant::now();
        let rs_resp1 = pool.invoke(&rs_req).await.expect("1st rustc invoke");
        let rs_cold_ms = rs_t0.elapsed().as_millis();
        assert_eq!(rs_resp1.exit_code, 0, "stderr: {}", rs_resp1.stderr);
        assert_eq!(rs_resp1.stdout.trim(), "RUST_SQ_SUM=338350");
        assert_eq!(pool.telemetry().compile_cache_misses, 3);
        assert_eq!(pool.telemetry().compile_cache_hits, 1);

        let rs_t1 = Instant::now();
        let rs_resp2 = pool.invoke(&rs_req).await.expect("2nd rustc invoke (hit)");
        let rs_hit_ms = rs_t1.elapsed().as_millis();
        assert_eq!(rs_resp2.exit_code, 0);
        assert_eq!(rs_resp2.stdout, rs_resp1.stdout);
        assert_eq!(pool.telemetry().compile_cache_misses, 3);
        assert_eq!(pool.telemetry().compile_cache_hits, 2);
        assert!(
            rs_resp2.compile_duration_ms <= 5 && rs_hit_ms * 3 < rs_cold_ms,
            "rustc cache hit must skip compilation (cold={rs_cold_ms}ms, hit={rs_hit_ms}ms, compile_ms={})",
            rs_resp2.compile_duration_ms
        );
    }
}

#[tokio::test]
async fn in_slot_compiler_wrapper_shim_and_sccache_env_wiring_work() {
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = tempfile::tempdir().expect("tempdir");
    let fake_sccache = temp_dir.path().join("mock-sccache");
    std::fs::write(&fake_sccache, b"#!/bin/sh\nexec \"$@\"\n").unwrap();
    std::fs::set_permissions(&fake_sccache, std::fs::Permissions::from_mode(0o755)).unwrap();

    let cache = Arc::new(
        CompilerCachePool::new(
            CompilerCacheConfig::new(temp_dir.path().join("ccache"))
                .with_sccache_binary(Some(fake_sccache.clone())),
        )
        .unwrap(),
    );
    let pool = FnCallPool::new_unprivileged_with_cache_for_test(
        1,
        "edge-shim-unit",
        None,
        None,
        Some(cache),
    )
    .unwrap();

    let mut files = BTreeMap::new();
    files.insert("include/cfg.h".into(), "#define CFG_VAL 11\n".into());
    files.insert(
        "prog.c".into(),
        "#include <stdio.h>\n#include \"cfg.h\"\nint main(void) { printf(\"SHIM_C_OK:%d\\n\", CFG_VAL); return 0; }\n".into(),
    );
    let bash_script = concat!(
        "set -eu\n",
        "test -n \"$SCCACHE_DIR\"\n",
        "test \"$RUSTC_WRAPPER\" = \"",
    )
    .to_string()
        + &fake_sccache.to_string_lossy()
        + "\"\n"
        + "test \"$CMAKE_CXX_COMPILER_LAUNCHER\" = \""
        + &fake_sccache.to_string_lossy()
        + "\"\n"
        + "gcc -O2 -Iinclude prog.c -o prog_bin\n"
        + "./prog_bin\n";

    let mut req = make_fncall_req("bash", &bash_script, false);
    req.files = files;

    let r1 = pool.invoke(&req).await.expect("1st bash gcc shim invoke");
    assert_eq!(r1.exit_code, 0, "stderr: {}", r1.stderr);
    assert_eq!(r1.stdout.trim(), "SHIM_C_OK:11");
    assert_eq!(pool.telemetry().compile_cache_misses, 1);
    assert_eq!(pool.telemetry().compile_cache_hits, 0);

    let r2 = pool.invoke(&req).await.expect("2nd bash gcc shim invoke");
    assert_eq!(r2.exit_code, 0, "stderr: {}", r2.stderr);
    assert_eq!(r2.stdout.trim(), "SHIM_C_OK:11");
    assert_eq!(pool.telemetry().compile_cache_misses, 1);
    assert_eq!(pool.telemetry().compile_cache_hits, 1);

    let mut req_mutated = req.clone();
    req_mutated
        .files
        .insert("include/cfg.h".into(), "#define CFG_VAL 99\n".into());
    let r3 = pool
        .invoke(&req_mutated)
        .await
        .expect("3rd bash gcc shim invoke after nested header edit");
    assert_eq!(r3.exit_code, 0, "stderr: {}", r3.stderr);
    assert_eq!(r3.stdout.trim(), "SHIM_C_OK:99");
    assert_eq!(pool.telemetry().compile_cache_misses, 2);
    assert_eq!(pool.telemetry().compile_cache_hits, 1);
}

#[test]
fn parse_cacheable_compile_command_rejects_host_fs_and_parent_traversal_includes() {
    for unsafe_cmd in [
        "g++ -I / -O2 main.cpp -o a.out",
        "g++ -I /etc -O2 main.cpp -o a.out",
        "g++ -I/proc -O2 main.cpp -o a.out",
        "g++ -I /opt -O2 main.cpp -o a.out",
        "g++ -I /tmp/host-dir -O2 main.cpp -o a.out",
        "g++ -I ../outside -O2 main.cpp -o a.out",
        "g++ -I sub/../../outside -O2 main.cpp -o a.out",
        "g++ -I /usr/../etc -O2 main.cpp -o a.out",
        "g++ -isystem /etc -O2 main.cpp -o a.out",
        "g++ -isystem/var -O2 main.cpp -o a.out",
        "g++ -iquote ../escape -O2 main.cpp -o a.out",
        "g++ -include /etc/passwd -O2 main.cpp -o a.out",
        "g++ -Wp,-I/etc -O2 main.cpp -o a.out",
        "g++ -Xpreprocessor -I/etc -O2 main.cpp -o a.out",
        "g++ /etc/passwd -o a.out",
        "g++ ../outside/main.cpp -o a.out",
    ] {
        assert!(
            parse_cacheable_compile_command(unsafe_cmd).is_none(),
            "unsafe compile_cmd must be rejected from host-side cache parser: {unsafe_cmd}"
        );
    }

    for safe_cmd in [
        "g++ -O2 -I include -I./sub/inc -I /usr/include main.cpp -o a.out",
        "gcc -O2 -isystem /usr/local/include src/main.c -o build/app",
        "rustc -O main.rs -o a.out",
    ] {
        assert!(
            parse_cacheable_compile_command(safe_cmd).is_some(),
            "safe workspace/system compile_cmd should be accepted: {safe_cmd}"
        );
    }
}

#[test]
fn compiler_cache_pool_enforces_bounded_byte_size_lru_eviction() {
    let temp = tempfile::tempdir().expect("tempdir");
    let w1 = temp.path().join("w1");
    let w2 = temp.path().join("w2");
    let w3 = temp.path().join("w3");
    for (idx, dir) in [&w1, &w2, &w3].iter().enumerate() {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("main.c"),
            format!("#include <stdio.h>\nint main(void) {{ printf(\"V={idx}\\n\"); return 0; }}\n"),
        )
        .unwrap();
    }

    let probe_cache =
        CompilerCachePool::with_dir_and_max_bytes(temp.path().join("probe"), 10 << 20).unwrap();
    let probe_res = probe_cache
        .compile_command(&w1, "gcc -O2 main.c -o app", &BTreeMap::new())
        .unwrap();
    assert_eq!(probe_res.exit_code, 0);
    assert!(!probe_res.cache_hit);
    let single_bin_bytes = probe_cache.stats().total_bytes;
    assert!(single_bin_bytes > 1024);

    let budget = single_bin_bytes * 2 + (single_bin_bytes / 2);
    let cache =
        CompilerCachePool::with_dir_and_max_bytes(temp.path().join("bounded"), budget).unwrap();
    let empty_env = BTreeMap::new();

    assert!(
        !cache
            .compile_command(&w1, "gcc -O2 main.c -o app", &empty_env)
            .unwrap()
            .cache_hit
    );
    assert!(
        !cache
            .compile_command(&w2, "gcc -O2 main.c -o app", &empty_env)
            .unwrap()
            .cache_hit
    );
    assert!(
        cache
            .compile_command(&w1, "gcc -O2 main.c -o app", &empty_env)
            .unwrap()
            .cache_hit
    );

    assert!(
        !cache
            .compile_command(&w3, "gcc -O2 main.c -o app", &empty_env)
            .unwrap()
            .cache_hit
    );

    let st = cache.stats();
    assert!(
        st.total_bytes <= budget,
        "total_bytes ({}) exceeded max_bytes ({budget})",
        st.total_bytes
    );
    assert!(st.evictions >= 1, "expected at least 1 LRU eviction");
    assert_eq!(st.entries, 2);

    assert!(
        cache
            .compile_command(&w1, "gcc -O2 main.c -o app", &empty_env)
            .unwrap()
            .cache_hit
    );
    assert!(
        cache
            .compile_command(&w3, "gcc -O2 main.c -o app", &empty_env)
            .unwrap()
            .cache_hit
    );
    assert!(
        !cache
            .compile_command(&w2, "gcc -O2 main.c -o app", &empty_env)
            .unwrap()
            .cache_hit
    );
}
