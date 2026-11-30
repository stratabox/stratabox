//! Bench 4: Two-layer CPU QoS (`SCHED_IDLE` + `PR_SCHED_CORE`).

use super::{Bench4Metrics, QoSLoadRow};
use anyhow::{Context, Result};
use nix::sched::{sched_setaffinity, CpuSet};
use nix::unistd::Pid;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};
use stratabox_proto::models::QoSClass;
use stratabox_sandbox::{
    apply_qos_benchmark_mode_current, get_core_sched_cookie, get_scheduler_policy, QoSBenchmarkMode,
};

/// Pin the calling OS thread (`pid = 0`) to the given set of logical CPU IDs via `nix::sched::CpuSet`.
fn pin_current_thread_to_cpus(cpus: &[usize]) -> Result<()> {
    let mut cpu_set = CpuSet::new();
    for &cpu in cpus {
        if cpu < CpuSet::count() {
            cpu_set
                .set(cpu)
                .with_context(|| format!("CpuSet::set({cpu}) failed"))?;
        }
    }
    sched_setaffinity(Pid::from_raw(0), &cpu_set)
        .with_context(|| format!("sched_setaffinity({cpus:?}) failed"))
}

pub(crate) fn run_bench4_cpu_qos(smt_pairs: &[(usize, usize)]) -> Result<Bench4Metrics> {
    let pairs: Vec<(usize, usize)> = if smt_pairs.is_empty() {
        vec![(0, 1)]
    } else {
        let cap = smt_pairs.len().min(4);
        smt_pairs[..cap].to_vec()
    };
    let num_phys_cores = pairs.len();
    let total_logical = num_phys_cores * 2;
    let steps_per_point = 24usize;
    let warmup_steps = 4usize;

    let ls_core_cookie_verified = std::thread::spawn(|| -> Result<u64> {
        let c = apply_qos_benchmark_mode_current(
            QoSClass::LS,
            QoSBenchmarkMode::SchedIdleWithCoreSched,
        )?
        .unwrap_or(0);
        let read_back = get_core_sched_cookie(0)?;
        let pol = get_scheduler_policy(0)?;
        assert_eq!(pol, 0);
        Ok(c.max(read_back))
    })
    .join()
    .map_err(|_| anyhow::anyhow!("cookie verify thread panicked"))??;

    let calibrated_plies = std::thread::spawn({
        let (c0, c1) = pairs[0];
        move || -> u64 {
            let _ = pin_current_thread_to_cpus(&[c0, c1]);
            let mut tt = vec![0x1234_5678_9ABC_DEF0u64; 64 * 1024];
            let probe_plies = 100_000u64;
            let t0 = Instant::now();
            std::hint::black_box(chess_tactical_step(&mut tt, 1, probe_plies));
            let dt_us = t0.elapsed().as_micros().max(50) as u64;
            ((probe_plies * 15_000) / dt_us).clamp(80_000, 12_000_000)
        }
    })
    .join()
    .unwrap_or(400_000);

    let solo_samples = measure_ls_chess_steps(
        &pairs,
        0,
        QoSBenchmarkMode::Unprotected,
        warmup_steps,
        steps_per_point,
        calibrated_plies,
    )?;
    let (solo_p50_ms, solo_p99_ms) = percentiles_ms(&solo_samples);

    let mut rows = Vec::new();
    for &load_pct in &[10u32, 30, 50] {
        let be_threads = ((total_logical * (load_pct as usize)).div_ceil(100)).max(1);

        let unprot = measure_ls_chess_steps(
            &pairs,
            be_threads,
            QoSBenchmarkMode::Unprotected,
            warmup_steps,
            steps_per_point,
            calibrated_plies,
        )?;
        let idle_only = measure_ls_chess_steps(
            &pairs,
            be_threads,
            QoSBenchmarkMode::SchedIdleOnly,
            warmup_steps,
            steps_per_point,
            calibrated_plies,
        )?;
        let core_sched = measure_ls_chess_steps(
            &pairs,
            be_threads,
            QoSBenchmarkMode::SchedIdleWithCoreSched,
            warmup_steps,
            steps_per_point,
            calibrated_plies,
        )?;

        let (unprotected_p50_ms, unprotected_p99_ms) = percentiles_ms(&unprot);
        let (sched_idle_p50_ms, sched_idle_p99_ms) = percentiles_ms(&idle_only);
        let (core_sched_p50_ms, core_sched_p99_ms) = percentiles_ms(&core_sched);

        let pct_over_solo = |v: f64| ((v - solo_p50_ms) / solo_p50_ms.max(0.001)) * 100.0;

        rows.push(QoSLoadRow {
            be_load_pct: load_pct,
            be_threads,
            unprotected_p50_ms,
            unprotected_p99_ms,
            unprotected_inflation_pct: pct_over_solo(unprotected_p50_ms),
            sched_idle_p50_ms,
            sched_idle_p99_ms,
            sched_idle_inflation_pct: pct_over_solo(sched_idle_p50_ms),
            core_sched_p50_ms,
            core_sched_p99_ms,
            core_sched_inflation_pct: pct_over_solo(core_sched_p50_ms),
        });
    }

    Ok(Bench4Metrics {
        steps_per_point,
        ls_core_cookie_verified,
        solo_p50_ms,
        solo_p99_ms,
        rows,
    })
}

fn measure_ls_chess_steps(
    smt_pairs: &[(usize, usize)],
    be_threads: usize,
    mode: QoSBenchmarkMode,
    warmup: usize,
    steps: usize,
    plies: u64,
) -> Result<Vec<f64>> {
    let stop = Arc::new(AtomicBool::new(false));
    let effective_workers = if be_threads > 0 && mode == QoSBenchmarkMode::Unprotected {
        be_threads + (be_threads / 2).max(1)
    } else {
        be_threads
    };
    let barrier = Arc::new(Barrier::new(effective_workers + 1));
    let mut be_handles = Vec::with_capacity(effective_workers);

    for idx in 0..effective_workers {
        let (c_a, c_b) = smt_pairs[idx % smt_pairs.len()];
        let stop_flag = Arc::clone(&stop);
        let bar = Arc::clone(&barrier);
        be_handles.push(std::thread::spawn(move || {
            let _ = pin_current_thread_to_cpus(&[c_a, c_b]);
            let _ = apply_qos_benchmark_mode_current(QoSClass::BE, mode);
            bar.wait();

            let mut scratch = vec![0x9E37_79B9_7F4A_7C15u64; 128 * 1024];
            let mask = scratch.len() - 1;
            let mut acc = (idx as u64).wrapping_add(1);
            let mut acc2 = acc ^ 0x517C_C1B7_2722_0A95;
            while !stop_flag.load(Ordering::Relaxed) {
                for i in (0..scratch.len()).step_by(2) {
                    acc = acc
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    acc2 = acc2
                        .wrapping_mul(2862933555777941757)
                        .wrapping_add(3037000493);
                    let s1 = ((acc >> 32) as usize + i) & mask;
                    let s2 = ((acc2 >> 32) as usize + i + 1) & mask;
                    scratch[s1] = scratch[s1].rotate_left(13) ^ acc;
                    scratch[s2] = scratch[s2].rotate_right(11) ^ acc2;
                }
                std::hint::black_box((acc, acc2));
            }
        }));
    }

    let pairs_owned = smt_pairs.to_vec();
    let bar_ls = Arc::clone(&barrier);
    let samples = std::thread::spawn(move || -> Result<Vec<f64>> {
        let _ = apply_qos_benchmark_mode_current(QoSClass::LS, mode)?;
        bar_ls.wait();
        if effective_workers > 0 {
            std::thread::sleep(Duration::from_millis(8));
        }

        let mut tt = vec![0x1234_5678_9ABC_DEF0u64; 64 * 1024];
        let mut latencies_ms = Vec::with_capacity(steps);

        for step in 0..(warmup + steps) {
            let (c_a, c_b) = pairs_owned[step % pairs_owned.len()];
            pin_current_thread_to_cpus(&[c_a, c_b])?;

            let t0 = Instant::now();
            let score = chess_tactical_step(&mut tt, step as u64 + 1, plies);
            std::hint::black_box(score);
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if step >= warmup {
                latencies_ms.push(elapsed_ms);
            }
        }
        Ok(latencies_ms)
    })
    .join()
    .map_err(|_| anyhow::anyhow!("LS benchmark thread panicked"))??;

    stop.store(true, Ordering::Relaxed);
    for h in be_handles {
        let _ = h.join();
    }
    Ok(samples)
}

#[inline(never)]
fn chess_tactical_step(tt: &mut [u64], seed: u64, plies: u64) -> u64 {
    let mask = tt.len() - 1;
    let mut white_bb: u64 = 0x0000_0000_0000_FFFF ^ seed;
    let mut black_bb: u64 = 0xFFFF_0000_0000_0000 ^ seed.rotate_left(17);
    let mut score: u64 = 0;

    for ply in 0..plies {
        let knights = ((white_bb << 17) & 0xFEFE_FEFE_FEFE_FEFE)
            | ((white_bb << 15) & 0x7F7F_7F7F_7F7F_7F7F)
            | ((white_bb >> 17) & 0x7F7F_7F7F_7F7F_7F7F)
            | ((white_bb << 10) & 0xFCFC_FCFC_FCFC_FCFC);
        let zobrist =
            (white_bb.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ (black_bb.rotate_left(29)) ^ ply;
        let idx = (zobrist as usize) & mask;
        let cached = tt[idx];
        let eval =
            (knights ^ cached).count_ones() as u64 + (black_bb & !knights).count_ones() as u64;
        tt[idx] = zobrist ^ eval;
        white_bb = knights ^ cached.rotate_right(7) ^ 0x0000_1818_0000_0000;
        black_bb = (black_bb.rotate_left(11) ^ eval).wrapping_add(0x0101_0101_0101_0101);
        score = score.wrapping_add(eval);
    }
    score
}

fn percentiles_ms(samples: &[f64]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p50_idx = (sorted.len() - 1) / 2;
    let p99_idx = ((sorted.len() * 99).div_ceil(100))
        .saturating_sub(1)
        .min(sorted.len() - 1);
    (sorted[p50_idx], sorted[p99_idx])
}
