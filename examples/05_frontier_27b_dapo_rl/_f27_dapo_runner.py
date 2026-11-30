"""CLI argument parser and end-to-end 3-turn Dr.GRPO + DAPO training pipeline."""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

from _f27_dapo_dryrun import DryRun3TurnPolicyEngine, cosine_lr
from _f27_dapo_gpu import LocalDAPOEngine
from dapo_env import (
    Frontier3TurnEnv,
    TrajectoryWAL,
    create_empty_3turn_telemetry,
    open_stratabox_client,
    summarize_3turn_telemetry,
    summarize_multi_eval,
)
from frontier_tasks import (
    ALL_TASKS,
    HOLDOUT_TASKS,
    TRAIN_TASKS,
    TaskSpec,
    filter_tasks_by_backends,
    parse_backends_arg,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Frontier 27B 3-Turn Self-Debug + Dr.GRPO/DAPO RL on StrataBox",
    )
    p.add_argument("--mode", choices=("dry-run", "local-gpu"), default="dry-run")
    p.add_argument(
        "--oracle-preflight",
        action="store_true",
        help="Run live 12/12 oracle + public self-test + isolation preflight and exit",
    )
    p.add_argument(
        "--backends",
        default=None,
        help="Comma-separated subset of backends (fncall,container,microvm,fullvm); omit for all 4 tiers",
    )
    p.add_argument("--endpoint", default=None, help="Existing StrataBox control endpoint (default: auto local_cluster)")
    p.add_argument("--token", default=None, help="StrataBox API token")
    p.add_argument("--edges", type=int, default=3, help="Number of edge nodes in local_cluster (default: 3)")
    p.add_argument("--model", default="Qwen/Qwen3.8-27B", help="HuggingFace model ID for --mode local-gpu")
    p.add_argument("--enable-thinking", action="store_true", help="Enable model thinking tags in chat template")
    p.add_argument("--waves", type=int, default=6, help="Number of concurrent training waves")
    p.add_argument("--group-size", type=int, default=6, help="Rollouts per task per wave (default: 6 -> 48 trajs/wave)")
    p.add_argument("--eval-k", type=int, default=4, help="Multi-sample Avg@K / Pass@K evaluation count (default: 4)")
    p.add_argument("--skip-eval", action="store_true", help="Skip Pre-RL and Post-RL evaluations")
    p.add_argument("--turn1-max-tokens", type=int, default=140)
    p.add_argument("--code-max-tokens", type=int, default=1536)
    p.add_argument("--max-len", type=int, default=3584)
    p.add_argument("--max-gen-batch-size", type=int, default=48)
    p.add_argument("--ppo-epochs", type=int, default=2)
    p.add_argument("--mini-batch-size", type=int, default=16)
    p.add_argument("--clip-eps-low", type=float, default=0.20)
    p.add_argument("--clip-eps-high", type=float, default=0.28)
    p.add_argument("--kl-beta", type=float, default=0.04)
    p.add_argument("--lr-max", type=float, default=8e-6)
    p.add_argument("--lr-min", type=float, default=2e-6)
    p.add_argument("--lora-r", type=int, default=16)
    p.add_argument("--temperature", type=float, default=0.80)
    p.add_argument("--eval-temperature", type=float, default=0.70)
    p.add_argument("--out-dir", default="/tmp/stratabox-ex05-frontier-dapo")
    p.add_argument("--save-adapter", default=None, help="Optional directory to save final PEFT LoRA adapter")
    return p.parse_args(argv)


def _persist_entries(
    wal: TrajectoryWAL,
    entries: list[dict[str, Any]],
    *,
    wave: int,
    split_tag: str,
) -> int:
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    records = [
        {
            "wave": wave,
            "split": split_tag,
            "timestamp": now_iso,
            **e["info"],
            "messages": e["conv"],
        }
        for e in entries
    ]
    wal.append_trajectories(records)
    return len(records)


async def run_pipeline(args: argparse.Namespace) -> dict[str, Any]:
    backends_arg = None if (args.backends is None or str(args.backends).strip().lower() == "all") else args.backends
    selected_backends = parse_backends_arg(backends_arg)
    selected_all = filter_tasks_by_backends(ALL_TASKS, selected_backends)
    selected_train = filter_tasks_by_backends(TRAIN_TASKS, selected_backends)
    selected_holdout = filter_tasks_by_backends(HOLDOUT_TASKS, selected_backends)
    if not selected_all:
        raise ValueError(f"No tasks matched --backends={args.backends!r}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    wal = TrajectoryWAL(out_dir / "trajectories.jsonl", out_dir / "wave_metrics.jsonl")

    t_start = time.perf_counter()
    try:
        return await _run_pipeline_inner(
            args, selected_backends, selected_all, selected_train, selected_holdout, out_dir, wal, t_start
        )
    finally:
        wal.close()


async def _run_pipeline_inner(
    args: argparse.Namespace,
    selected_backends: tuple[str, ...],
    selected_all: tuple[TaskSpec, ...],
    selected_train: tuple[TaskSpec, ...],
    selected_holdout: tuple[TaskSpec, ...],
    out_dir: Path,
    wal: TrajectoryWAL,
    t_start: float,
) -> dict[str, Any]:
    del selected_holdout
    async with open_stratabox_client(endpoint=args.endpoint, token=args.token, edges=args.edges) as (client, ep):
        env = Frontier3TurnEnv(
            client,
            tasks=selected_all,
            turn1_max_tokens=args.turn1_max_tokens,
            code_max_tokens=args.code_max_tokens,
            max_gen_batch_size=args.max_gen_batch_size,
        )
        print(
            f"[Frontier 27B 3-Turn DAPO/Dr.GRPO RL] Cluster ready at {ep} "
            f"(edges={args.edges}, mode={args.mode}, backends={','.join(selected_backends)})",
            flush=True,
        )

        if args.oracle_preflight:
            preflight = await env.run_oracle_preflight(selected_all)
            if preflight["failed"] > 0:
                print("\n[PREFLIGHT FAILED]:", flush=True)
                for f in preflight["failures"]:
                    print("  -", f, flush=True)
                raise SystemExit(1)
            print(
                f"\n[PREFLIGHT {preflight['passed']}/{preflight['total']} PASS] "
                "All Frontier 27B tasks verified across live backends.",
                flush=True,
            )
            return preflight

        await env.upload_workspace_layers(selected_all)

        if args.mode == "dry-run":
            engine: Any = DryRun3TurnPolicyEngine()
        else:
            engine = LocalDAPOEngine(
                model_name=args.model,
                lr=args.lr_max,
                lora_r=args.lora_r,
                enable_thinking=args.enable_thinking,
            )
        gpu_info = engine.info()
        print(f"  [Policy Ready] {gpu_info}", flush=True)

        async def policy_generate(
            conversations: list[list[dict[str, str]]],
            *,
            max_new_tokens: int,
            temperature: float,
            greedy: bool,
            max_batch_size: int,
        ) -> dict[str, Any]:
            if args.mode == "dry-run":
                return await engine.generate_actions(
                    conversations,
                    max_new_tokens=max_new_tokens,
                    temperature=temperature,
                    greedy=greedy,
                    max_batch_size=max_batch_size,
                )
            return await asyncio.to_thread(
                engine.generate_actions,
                conversations,
                max_new_tokens,
                temperature,
                greedy,
                max_batch_size,
            )

        total_saved = 0
        eval_train_k_before: dict[str, Any] = {}
        eval_holdout_k_before: dict[str, Any] = {}
        eval_train_greedy_before: dict[str, Any] = {}
        eval_holdout_greedy_before: dict[str, Any] = {}

        if not args.skip_eval:
            print(
                f"\n[Pre-RL Eval Avg@{args.eval_k}] Running {len(selected_all)} tasks x {args.eval_k} "
                f"= {len(selected_all) * args.eval_k} concurrent 3-turn trajs...",
                flush=True,
            )
            pre_k_entries, pre_k_meta = await env.rollout_3turn_wave(
                selected_all,
                policy_fn=policy_generate,
                group_size=args.eval_k,
                greedy=False,
                temperature=args.eval_temperature,
            )
            tr_pre_k = [e for e in pre_k_entries if e["task"].split == "train"]
            ho_pre_k = [e for e in pre_k_entries if e["task"].split == "holdout"]
            total_saved += _persist_entries(wal, tr_pre_k, wave=0, split_tag="eval_train_k_before")
            total_saved += _persist_entries(wal, ho_pre_k, wave=0, split_tag="eval_holdout_k_before")
            eval_train_k_before = summarize_multi_eval(tr_pre_k)
            eval_holdout_k_before = summarize_multi_eval(ho_pre_k)
            print(
                f"  [Pre-RL Avg@{args.eval_k} DONE in {pre_k_meta['wave_rollout_sec']}s | "
                f"T3 recov={pre_k_meta['self_debug_recovered']}/{pre_k_meta['self_debug_triggered']}] "
                f"Train: Avg@{args.eval_k}={eval_train_k_before['avg_solve_pct']}% "
                f"Pass@{args.eval_k}={eval_train_k_before['pass_at_k_count']}/{eval_train_k_before['total_tasks']} "
                f"Pass={eval_train_k_before['avg_pass_pct']}% | "
                f"Holdout: Avg@{args.eval_k}={eval_holdout_k_before['avg_solve_pct']}% "
                f"Pass={eval_holdout_k_before['avg_pass_pct']}%",
                flush=True,
            )

            print(f"\n[Pre-RL Eval Greedy] Running {len(selected_all)} tasks x 1 (greedy 3-turn)...", flush=True)
            pre_g_entries, pre_g_meta = await env.rollout_3turn_wave(
                selected_all, policy_fn=policy_generate, group_size=1, greedy=True, temperature=0.0
            )
            tr_pre_g = [e for e in pre_g_entries if e["task"].split == "train"]
            ho_pre_g = [e for e in pre_g_entries if e["task"].split == "holdout"]
            total_saved += _persist_entries(wal, tr_pre_g, wave=0, split_tag="eval_train_greedy_before")
            total_saved += _persist_entries(wal, ho_pre_g, wave=0, split_tag="eval_holdout_greedy_before")
            eval_train_greedy_before = summarize_multi_eval(tr_pre_g)
            eval_holdout_greedy_before = summarize_multi_eval(ho_pre_g)
            print(
                f"  [Pre-RL Greedy DONE in {pre_g_meta['wave_rollout_sec']}s] "
                f"Train: Fix={eval_train_greedy_before['pass_at_k_count']}/{eval_train_greedy_before['total_tasks']} "
                f"({eval_train_greedy_before['avg_solve_pct']}%) Pass={eval_train_greedy_before['avg_pass_pct']}% | "
                f"Holdout: Fix={eval_holdout_greedy_before['pass_at_k_count']}/{eval_holdout_greedy_before['total_tasks']}",
                flush=True,
            )

        train_telemetry = create_empty_3turn_telemetry()
        wave_logs: list[dict[str, Any]] = []

        for w in range(1, args.waves + 1):
            t_w0 = time.perf_counter()
            lr_now = cosine_lr(w, args.waves, args.lr_max, args.lr_min)
            engine.set_lr(lr_now)

            entries, wmeta = await env.rollout_3turn_wave(
                selected_train,
                policy_fn=policy_generate,
                group_size=args.group_size,
                greedy=False,
                temperature=args.temperature,
                telemetry=train_telemetry,
            )
            total_saved += _persist_entries(wal, entries, wave=w, split_tag="train")

            groups: list[dict[str, Any]] = []
            for g_idx in range(len(selected_train)):
                sub = [e for e in entries if e["group_idx"] == g_idx]
                groups.append(
                    {
                        "trajectories": [e["conv"] for e in sub],
                        "rewards": [e["reward"] for e in sub],
                        "pass_ratios": [e["pass_ratio"] for e in sub],
                    }
                )

            if args.mode == "dry-run":
                upd = engine.update_from_dapo_groups(
                    groups,
                    kl_beta=args.kl_beta,
                    max_len=args.max_len,
                    ppo_epochs=args.ppo_epochs,
                    clip_eps_low=args.clip_eps_low,
                    clip_eps_high=args.clip_eps_high,
                    mini_batch_size=args.mini_batch_size,
                    require_positive_pass=True,
                )
            else:
                upd = await asyncio.to_thread(
                    engine.update_from_dapo_groups,
                    groups,
                    kl_beta=args.kl_beta,
                    max_len=args.max_len,
                    ppo_epochs=args.ppo_epochs,
                    clip_eps_low=args.clip_eps_low,
                    clip_eps_high=args.clip_eps_high,
                    mini_batch_size=args.mini_batch_size,
                    require_positive_pass=True,
                )

            wave_r = round(sum(e["reward"] for e in entries) / max(1, len(entries)), 4)
            wave_fix = round(sum(1 for e in entries if e["info"]["all_passed"]) / max(1, len(entries)) * 100.0, 1)
            wave_pass = round(sum(e["pass_ratio"] for e in entries) / max(1, len(entries)) * 100.0, 1)
            wave_trunc = sum(1 for e in entries if e["info"]["truncated_final"])
            wave_to = sum(1 for e in entries if e["info"]["verify_status"] == "timeout")
            wave_err = sum(1 for e in entries if e["info"]["verify_status"] == "sandbox_error")
            ap_cnt = sum(e["auto_pause_hits"] for e in entries)
            ar_cnt = sum(e["auto_resume_hits"] for e in entries)
            rec_mb = round(sum(e["reclaimed_bytes"] for e in entries) / (1024 * 1024), 1)
            gpu_gen_s = round(wmeta["gpu_t1_sec"] + wmeta["gpu_t2_sec"] + wmeta["gpu_t3_sec"], 2)
            gpu_upd_s = round(float(upd.get("gpu_update_sec", 0.0)), 2)

            wlog = {
                "wave": w,
                "trajectories": len(entries),
                "concurrent_stateful_sandboxes": wmeta["concurrent_stateful_sandboxes"],
                "lr": round(lr_now, 8),
                "mean_reward": wave_r,
                "solve_pct": wave_fix,
                "pass_pct": wave_pass,
                "active_groups": int(upd.get("active_groups", 0)),
                "skipped_all_solved": int(upd.get("skipped_all_solved", 0)),
                "skipped_all_zero": int(upd.get("skipped_all_zero", 0)),
                "optimizer_steps": int(upd.get("optimizer_steps", 0)),
                "loss": float(upd.get("loss", 0.0)),
                "kl": float(upd.get("kl", 0.0)),
                "clipped_frac": float(upd.get("clipped_frac", 0.0)),
                "seq_max_len": int(upd.get("seq_max_len", 0)),
                "truncated_final": wave_trunc,
                "self_debug_triggered": wmeta["self_debug_triggered"],
                "self_debug_recovered": wmeta["self_debug_recovered"],
                "timeouts": wave_to,
                "sandbox_errors": wave_err,
                "boot_wall_ms": wmeta["boot_wall_ms"],
                "t1_exec_wall_ms": wmeta["t1_exec_wall_ms"],
                "selftest_wall_ms": wmeta["selftest_wall_ms"],
                "verify_wall_ms": wmeta["verify_wall_ms"],
                "stop_wall_ms": wmeta["stop_wall_ms"],
                "auto_paused": ap_cnt,
                "auto_resumed": ar_cnt,
                "reclaimed_mb": rec_mb,
                "gpu_gen_sec": gpu_gen_s,
                "gpu_t1_sec": wmeta["gpu_t1_sec"],
                "gpu_t2_sec": wmeta["gpu_t2_sec"],
                "gpu_t3_sec": wmeta["gpu_t3_sec"],
                "gpu_update_sec": gpu_upd_s,
                "effective_gen_bs": wmeta["effective_gen_bs"],
                "wave_total_sec": round(time.perf_counter() - t_w0, 2),
            }
            wave_logs.append(wlog)
            wal.append_wave_metric(wlog)
            print(
                f"  [Wave {w:02d}/{args.waves} | {wmeta['concurrent_stateful_sandboxes']} sbx / {len(entries)} trajs] "
                f"LR={lr_now:.2e} R={wave_r:.3f} Fix={wave_fix:.1f}% Pass={wave_pass:.1f}% | "
                f"Grps={wlog['active_groups']}/{len(selected_train)} "
                f"(skipS={wlog['skipped_all_solved']} skip0={wlog['skipped_all_zero']}) "
                f"Opt={wlog['optimizer_steps']} KL={wlog['kl']:.4f} "
                f"T3Rec={wlog['self_debug_recovered']}/{wlog['self_debug_triggered']} "
                f"tr={wave_trunc} to={wave_to} err={wave_err} | "
                f"Boot={wmeta['boot_wall_ms']:.0f}ms Ver={wmeta['verify_wall_ms']:.0f}ms "
                f"AP/AR={ap_cnt}/{ar_cnt} Rec={rec_mb:.0f}MB | GPU={gpu_gen_s:.1f}s+{gpu_upd_s:.1f}s",
                flush=True,
            )

        eval_train_k_after: dict[str, Any] = {}
        eval_holdout_k_after: dict[str, Any] = {}
        eval_train_greedy_after: dict[str, Any] = {}
        eval_holdout_greedy_after: dict[str, Any] = {}

        if not args.skip_eval:
            print(
                f"\n[Post-RL Eval Avg@{args.eval_k}] Running {len(selected_all)} tasks x {args.eval_k} "
                f"= {len(selected_all) * args.eval_k} concurrent 3-turn trajs...",
                flush=True,
            )
            post_k_entries, post_k_meta = await env.rollout_3turn_wave(
                selected_all,
                policy_fn=policy_generate,
                group_size=args.eval_k,
                greedy=False,
                temperature=args.eval_temperature,
            )
            tr_post_k = [e for e in post_k_entries if e["task"].split == "train"]
            ho_post_k = [e for e in post_k_entries if e["task"].split == "holdout"]
            total_saved += _persist_entries(wal, tr_post_k, wave=args.waves, split_tag="eval_train_k_after")
            total_saved += _persist_entries(wal, ho_post_k, wave=args.waves, split_tag="eval_holdout_k_after")
            eval_train_k_after = summarize_multi_eval(tr_post_k)
            eval_holdout_k_after = summarize_multi_eval(ho_post_k)
            print(
                f"  [Post-RL Avg@{args.eval_k} DONE in {post_k_meta['wave_rollout_sec']}s | "
                f"T3 recov={post_k_meta['self_debug_recovered']}/{post_k_meta['self_debug_triggered']}] "
                f"Train: Avg@{args.eval_k}={eval_train_k_after['avg_solve_pct']}% "
                f"Pass@{args.eval_k}={eval_train_k_after['pass_at_k_count']}/{eval_train_k_after['total_tasks']} "
                f"Pass={eval_train_k_after['avg_pass_pct']}% | "
                f"Holdout: Avg@{args.eval_k}={eval_holdout_k_after['avg_solve_pct']}% "
                f"Pass={eval_holdout_k_after['avg_pass_pct']}%",
                flush=True,
            )

            print(f"\n[Post-RL Eval Greedy] Running {len(selected_all)} tasks x 1 (greedy 3-turn)...", flush=True)
            post_g_entries, post_g_meta = await env.rollout_3turn_wave(
                selected_all, policy_fn=policy_generate, group_size=1, greedy=True, temperature=0.0
            )
            tr_post_g = [e for e in post_g_entries if e["task"].split == "train"]
            ho_post_g = [e for e in post_g_entries if e["task"].split == "holdout"]
            total_saved += _persist_entries(wal, tr_post_g, wave=args.waves, split_tag="eval_train_greedy_after")
            total_saved += _persist_entries(wal, ho_post_g, wave=args.waves, split_tag="eval_holdout_greedy_after")
            eval_train_greedy_after = summarize_multi_eval(tr_post_g)
            eval_holdout_greedy_after = summarize_multi_eval(ho_post_g)
            print(
                f"  [Post-RL Greedy DONE in {post_g_meta['wave_rollout_sec']}s] "
                f"Train: Fix={eval_train_greedy_after['pass_at_k_count']}/{eval_train_greedy_after['total_tasks']} "
                f"({eval_train_greedy_after['avg_solve_pct']}%) Pass={eval_train_greedy_after['avg_pass_pct']}% | "
                f"Holdout: Fix={eval_holdout_greedy_after['pass_at_k_count']}/{eval_holdout_greedy_after['total_tasks']}",
                flush=True,
            )

        if args.save_adapter and args.mode == "local-gpu":
            saved_adapter = engine.save_adapter(args.save_adapter)
            print(f"  [LoRA Saved] {saved_adapter}", flush=True)

        leftover_list = await client.list_sandboxes()
        leftover = len(leftover_list)
        fleet_final = None
        with suppress(Exception):
            fleet_final = await client.get_fleet_snapshot()

    summary = {
        "mode": f"frontier_27b_3turn_dapo_drgrpo_{args.mode}",
        "model": args.model if args.mode == "local-gpu" else "scripted-3turn-self-debug-policy",
        "gpu_info": gpu_info,
        "config": {
            "edges": args.edges,
            "backends": list(selected_backends),
            "waves": args.waves,
            "group_size": args.group_size,
            "eval_k": args.eval_k,
            "concurrent_stateful_sandboxes_per_wave": sum(
                args.group_size for t in selected_train if t.backend != "fncall"
            ),
            "trajectories_per_wave": len(selected_train) * args.group_size,
            "code_max_new_tokens": args.code_max_tokens,
            "max_len": args.max_len,
            "ppo_epochs": args.ppo_epochs,
            "mini_batch_size": args.mini_batch_size,
            "clip_eps_low": args.clip_eps_low,
            "clip_eps_high": args.clip_eps_high,
            "kl_beta": args.kl_beta,
            "lr_max": args.lr_max,
            "lr_min": args.lr_min,
            "algorithm": (
                "Dr.GRPO (no /std, global token-level norm) + "
                "DAPO (Clip-Higher + positive-anchored filter) + 3-Turn Live Self-Debug"
            ),
        },
        "elapsed_min": round((time.perf_counter() - t_start) / 60.0, 2),
        "total_trajectories_saved": total_saved,
        "sandbox_side": {
            "leftover_sandboxes": leftover,
            "fleet_final": {
                "total_auto_pause_count": int(getattr(fleet_final, "total_auto_pause_count", 0) or 0),
                "total_auto_resume_count": int(getattr(fleet_final, "total_auto_resume_count", 0) or 0),
                "total_reclaimed_gb": round(
                    int(getattr(fleet_final, "total_reclaimed_bytes", 0) or 0) / (1024**3), 3
                ),
            },
            "per_backend": summarize_3turn_telemetry(train_telemetry),
        },
        "training_side": {
            "eval_train_avgk_before": eval_train_k_before,
            "eval_train_avgk_after": eval_train_k_after,
            "eval_holdout_avgk_before": eval_holdout_k_before,
            "eval_holdout_avgk_after": eval_holdout_k_after,
            "eval_train_greedy_before": eval_train_greedy_before,
            "eval_train_greedy_after": eval_train_greedy_after,
            "eval_holdout_greedy_before": eval_holdout_greedy_before,
            "eval_holdout_greedy_after": eval_holdout_greedy_after,
            "waves": wave_logs,
        },
    }

    summary_path = out_dir / "summary_report.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        f"\n[DONE] Frontier 27B 3-Turn DAPO RL finished in {summary['elapsed_min']} min | "
        f"trajs={total_saved} | leftover={leftover} | summary -> {summary_path}",
        flush=True,
    )
    return summary


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    with suppress(KeyboardInterrupt):
        asyncio.run(run_pipeline(args))
