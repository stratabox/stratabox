"""Wave training, oracle preflight, and summary reporting runner (`run_pipeline`)."""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import time
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _het_grpo_dryrun import DryRunPolicyEngine, cosine_lr  # noqa: E402
from _het_grpo_engine import LocalMultiTurnGRPOEngine  # noqa: E402
from router_env import (  # noqa: E402
    HeterogeneousFourBackendEnv,
    TrajectoryWAL,
    create_empty_telemetry,
    open_stratabox_client,
    summarize_backend_telemetry,
)
from tasks import (  # noqa: E402
    ALL_TASKS,
    TRAIN_TASKS,
    BackendName,
    filter_tasks_by_backends,
    parse_backends_arg,
)


def _build_wave_record(
    w: int,
    wave_lr: float,
    entries: list[dict[str, Any]],
    wmeta: dict[str, Any],
    upd: dict[str, Any],
) -> dict[str, Any]:
    mean_r = round(sum(e["reward"] for e in entries) / max(1, len(entries)), 4)
    fix_pct = round(
        sum(1 for e in entries if e["info"]["all_passed"]) / max(1, len(entries)) * 100.0,
        1,
    )
    pass_pct = round(
        sum(float(e["info"]["pass_ratio"]) for e in entries) / max(1, len(entries)) * 100.0,
        1,
    )
    trunc_cnt = sum(1 for e in entries if e["info"]["truncated_final"])
    ap_cnt = sum(e["auto_pause_hits"] for e in entries)
    ar_cnt = sum(e["auto_resume_hits"] for e in entries)
    rec_mb = round(sum(e["reclaimed_bytes"] for e in entries) / (1024 * 1024), 1)
    to_cnt = sum(1 for e in entries if e["info"]["verify_status"] == "timeout")
    err_cnt = sum(1 for e in entries if e["info"]["verify_status"] == "sandbox_error")

    return {
        "wave": w,
        "trajectories": len(entries),
        "concurrent_stateful_sandboxes": wmeta["concurrent_stateful_sandboxes"],
        "lr": round(wave_lr, 8),
        "mean_reward": mean_r,
        "solve_pct": fix_pct,
        "pass_pct": pass_pct,
        "active_groups": int(upd["active_groups"]),
        "total_groups": int(upd["total_groups"]),
        "optimizer_steps": int(upd["optimizer_steps"]),
        "loss": float(upd["loss"]),
        "kl": float(upd["kl"]),
        "clipped_frac": float(upd.get("clipped_frac", 0.0)),
        "seq_max_len": int(upd["seq_max_len"]),
        "truncated_final": trunc_cnt,
        "timeouts": to_cnt,
        "sandbox_errors": err_cnt,
        "boot_wall_ms": wmeta["boot_wall_ms"],
        "t1_exec_wall_ms": wmeta["t1_exec_wall_ms"],
        "verify_wall_ms": wmeta["verify_wall_ms"],
        "stop_wall_ms": wmeta["stop_wall_ms"],
        "auto_paused": ap_cnt,
        "auto_resumed": ar_cnt,
        "reclaimed_mb": rec_mb,
        "avg_auto_resume_ms": wmeta["avg_auto_resume_ms"],
        "gpu_gen_sec": round(wmeta["gpu_t1_sec"] + wmeta["gpu_t2_sec"], 2),
        "gpu_update_sec": round(float(upd["gpu_update_sec"]), 2),
        "effective_gen_bs": wmeta["effective_gen_bs"],
        "wave_total_sec": round(wmeta["wave_rollout_sec"] + float(upd["gpu_update_sec"]), 2),
        "fleet_mid_snap": wmeta["fleet_mid_snap"],
    }


def _build_summary_report(
    args: argparse.Namespace,
    *,
    num_waves: int,
    model_label: str,
    policy_info: dict[str, Any],
    backends: Sequence[BackendName],
    concurrent_stateful_per_wave: int,
    trajs_per_wave: int,
    elapsed_sec: float,
    total_saved: int,
    layer_stats: dict[str, Any],
    leftover_count: int,
    fleet_final_obj: Any,
    be_summary: dict[str, Any],
    eval_train_before: dict[str, Any] | None,
    eval_train_after: dict[str, Any] | None,
    eval_holdout_before: dict[str, Any] | None,
    eval_holdout_after: dict[str, Any] | None,
    wave_history: list[dict[str, Any]],
    traj_path: Path,
    wave_metrics_path: Path,
    summary_path: Path,
) -> dict[str, Any]:
    total_sbx_created = sum(v["sandboxes_created"] for v in be_summary.values())
    total_reclaimed_mb = round(sum(v["reclaimed_mb"] for v in be_summary.values()), 2)
    total_pauses = sum(v["auto_pause_hits"] for v in be_summary.values())
    total_resumes = sum(v["auto_resume_hits"] for v in be_summary.values())
    total_pregate_calls = sum(v["pregate_calls"] for v in be_summary.values())
    total_pregate_warm = sum(v["pregate_warm_hits"] for v in be_summary.values())
    total_timeouts = sum(v["timeouts"] for v in be_summary.values())
    total_errors = sum(v["sandbox_errors"] for v in be_summary.values())

    fleet_final = (
        {
            "total_auto_pause_count": fleet_final_obj.total_auto_pause_count,
            "total_auto_resume_count": fleet_final_obj.total_auto_resume_count,
            "total_reclaimed_gb": round(fleet_final_obj.total_reclaimed_bytes / (1024**3), 3),
        }
        if fleet_final_obj is not None
        else {
            "total_auto_pause_count": total_pauses,
            "total_auto_resume_count": total_resumes,
            "total_reclaimed_gb": round(total_reclaimed_mb / 1024.0, 3),
        }
    )

    summary = {
        "mode": f"high_concurrency_native_4backend_{args.mode}",
        "model": model_label,
        "policy_info": policy_info,
        "backends": list(backends),
        "config": {
            "edges": args.edges,
            "waves": num_waves,
            "group_size": args.group_size,
            "concurrent_stateful_sandboxes_per_wave": concurrent_stateful_per_wave,
            "trajectories_per_wave": trajs_per_wave,
            "turn1_max_tokens": args.turn1_max_tokens,
            "code_max_tokens": args.code_max_tokens,
            "max_len": args.max_len,
            "ppo_epochs": args.ppo_epochs,
            "mini_batch_size": args.mini_batch_size,
            "clip_eps": args.clip_eps,
            "kl_beta": args.kl_beta,
            "lr_max": args.lr_max,
            "lr_min": args.lr_min,
            "lr_schedule": args.lr_schedule,
            "max_gen_batch_size": args.max_gen_batch_size,
        },
        "elapsed_sec": elapsed_sec,
        "elapsed_min": round(elapsed_sec / 60.0, 2),
        "total_trajectories_saved": total_saved,
        "layer_upload": layer_stats,
        "sandbox_side": {
            "leftover_sandboxes": leftover_count,
            "fleet_final": fleet_final,
            "totals": {
                "sandboxes_created": total_sbx_created,
                "auto_pause_hits": total_pauses,
                "auto_resume_hits": total_resumes,
                "reclaimed_mb": total_reclaimed_mb,
                "pregate_calls": total_pregate_calls,
                "pregate_warm_hits": total_pregate_warm,
                "timeouts": total_timeouts,
                "sandbox_errors": total_errors,
            },
            "per_backend": be_summary,
        },
        "training_side": {
            "eval_train_before": eval_train_before,
            "eval_train_after": eval_train_after,
            "eval_holdout_before": eval_holdout_before,
            "eval_holdout_after": eval_holdout_after,
            "waves": wave_history,
        },
        "artifacts": {
            "trajectories_jsonl": str(traj_path),
            "wave_metrics_jsonl": str(wave_metrics_path),
            "summary_report_json": str(summary_path),
        },
    }
    print(
        f"\n[Done] Saved {total_saved} trajectories across {list(backends)} in {elapsed_sec}s\n"
        f"       Trajectories -> {traj_path}\n"
        f"       Wave metrics -> {wave_metrics_path}\n"
        f"       Summary JSON -> {summary_path}\n"
        f"       Sandbox-Side -> created={total_sbx_created} leftover={leftover_count} "
        f"errors={total_errors} timeouts={total_timeouts} | "
        f"PreGate {total_pregate_warm}/{total_pregate_calls} warm | "
        f"AP/AR {total_pauses}P/{total_resumes}R | Reclaimed {total_reclaimed_mb:.1f} MB",
        flush=True,
    )
    return summary


async def run_pipeline(args: argparse.Namespace) -> dict[str, Any]:
    num_waves = int(args.steps) if args.steps is not None else int(args.waves)
    if args.steps is not None:
        print(
            "[Notice] `--steps` is a deprecated alias for `--waves`; using waves=" + str(num_waves),
            flush=True,
        )

    backends = parse_backends_arg(args.backends)
    selected_all = filter_tasks_by_backends(ALL_TASKS, backends)
    selected_train = filter_tasks_by_backends(TRAIN_TASKS, backends)

    # Interleave training tasks across selected tiers so mini-batches mix all backends evenly.
    by_b = {b: [t for t in selected_train if t.backend == b] for b in backends}
    max_per_b = max((len(v) for v in by_b.values()), default=0)
    interleaved_train = [
        by_b[b][i] for i in range(max_per_b) for b in backends if i < len(by_b[b])
    ]
    concurrent_stateful_per_wave = (
        sum(1 for t in interleaved_train if t.backend != "fncall") * args.group_size
    )
    trajs_per_wave = len(interleaved_train) * args.group_size

    out_dir: Path = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.idle_auto_pause_ms is not None:
        idle_override: int | None = args.idle_auto_pause_ms
    elif args.mode == "dry-run" and not args.oracle_preflight:
        idle_override = 300
    else:
        idle_override = None

    env = HeterogeneousFourBackendEnv(
        backends=backends,
        idle_auto_pause_ms_override=idle_override,
        turn1_max_tokens=args.turn1_max_tokens,
        code_max_tokens=args.code_max_tokens,
        max_gen_batch_size=args.max_gen_batch_size,
    )

    async with open_stratabox_client(
        endpoint=args.endpoint,
        token=args.token,
        edges=args.edges,
        poll_interval_ms=100,
    ) as (client, resolved_endpoint):
        print(
            f"[StrataBox HC Native RL] Cluster ready at {resolved_endpoint} (edges={args.edges}) | "
            f"backends={','.join(backends)} | "
            f"mode={'oracle-preflight' if args.oracle_preflight else args.mode}",
            flush=True,
        )

        layer_stats = await env.ensure_layers(client, selected_all)
        print(
            f"[EROFS Layers] Uploaded {layer_stats['uploaded']} workspace layers "
            f"(skipped {layer_stats['skipped']}) in {layer_stats['upload_sec']:.3f}s | "
            f"catalog={layer_stats['catalog_total']}",
            flush=True,
        )

        if args.oracle_preflight:
            print(
                f"\n[Oracle Preflight] Checking {len(selected_all)} tasks across {list(backends)}...",
                flush=True,
            )
            preflight = await env.run_oracle_preflight(client, selected_all)
            preflight_path = out_dir / "oracle_preflight.json"
            preflight_path.write_text(
                json.dumps(preflight, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            leftover = await client.list_sandboxes()
            assert len(leftover) == 0, f"Unexpected leaked sandboxes after preflight: {leftover}"
            print(
                f"\n[Oracle Preflight Summary] {preflight['passed']}/{preflight['total']} PASSED "
                f"in {preflight['elapsed_sec']}s | per_backend={preflight['per_backend']} -> {preflight_path}",
                flush=True,
            )
            if not preflight["all_passed"]:
                failed_ids = [k for k, v in preflight["tasks"].items() if not v["ok"]]
                raise RuntimeError(f"Oracle preflight failed on tasks: {failed_ids}")
            return preflight

        if args.mode == "dry-run":
            policy: DryRunPolicyEngine | LocalMultiTurnGRPOEngine = DryRunPolicyEngine(
                seed=args.seed,
                simulated_think_sec=args.simulated_think_sec,
            )
            model_label = "scripted-noisy-policy"
        else:
            policy = LocalMultiTurnGRPOEngine(
                model_name=args.model,
                lr=args.lr_max,
                lora_r=args.lora_r,
                enable_thinking=args.enable_thinking,
            )
            model_label = args.model

        print(
            f"[Wave Config] model={model_label} | waves={num_waves} x {len(interleaved_train)} tasks "
            f"x G={args.group_size} = {num_waves * trajs_per_wave} train trajs "
            f"({concurrent_stateful_per_wave} concurrent stateful sandboxes/wave) | "
            f"code_max_tokens={args.code_max_tokens} max_len={args.max_len} "
            f"ppo_epochs={args.ppo_epochs} mini_bs={args.mini_batch_size} "
            f"clip_eps={args.clip_eps} kl_beta={args.kl_beta}",
            flush=True,
        )

        traj_path = out_dir / "trajectories.jsonl"
        wave_metrics_path = out_dir / "wave_metrics.jsonl"
        summary_path = out_dir / "summary_report.json"

        run_eval = (not args.skip_eval) and (args.eval_suite or args.mode == "local-gpu")
        telemetry = create_empty_telemetry(backends)
        wave_history: list[dict[str, Any]] = []
        t_start = time.perf_counter()

        with TrajectoryWAL(traj_path, wave_metrics_path) as wal:
            eval_train_before = None
            eval_holdout_before = None
            if run_eval:
                print(
                    f"\n[Pre-RL Eval] Running all {len(selected_all)} selected tasks concurrently...",
                    flush=True,
                )
                eval_train_before, eval_holdout_before, pre_meta = await env.evaluate_concurrent(
                    client,
                    policy.generate_actions,
                    selected_all,
                    wave_num=0,
                    phase_suffix="before",
                    wal=wal,
                )
                print(
                    f"  [Pre-RL Eval DONE in {pre_meta['wave_rollout_sec']}s] "
                    f"Train: Fix={eval_train_before['solved_count']}/{eval_train_before['total_tasks']} "
                    f"({eval_train_before['solve_pct']}%) Pass={eval_train_before['avg_pass_pct']}% | "
                    f"Holdout: Fix={eval_holdout_before['solved_count']}/{eval_holdout_before['total_tasks']} "
                    f"({eval_holdout_before['solve_pct']}%) Pass={eval_holdout_before['avg_pass_pct']}%",
                    flush=True,
                )

            for w in range(1, num_waves + 1):
                wave_lr = (
                    cosine_lr(w, num_waves, args.lr_max, args.lr_min)
                    if args.lr_schedule == "cosine"
                    else float(args.lr_max)
                )
                policy.set_lr(wave_lr)

                entries, wmeta = await env.rollout_concurrent_wave(
                    client,
                    policy.generate_actions,
                    interleaved_train,
                    group_size=args.group_size,
                    greedy=False,
                    temperature=args.temperature,
                    wave_tag=f"w{w:02d}",
                    telemetry=telemetry,
                    capture_mid_fleet=(args.mode == "local-gpu" and w == max(1, num_waves // 2)),
                )

                groups_payload = []
                for g_idx, task in enumerate(interleaved_train):
                    sub = [e for e in entries if e["group_idx"] == g_idx]
                    groups_payload.append(
                        {
                            "task_id": task.task_id,
                            "trajectories": [e["conv"] for e in sub],
                            "rewards": [e["reward"] for e in sub],
                        }
                    )

                upd = policy.update_from_grouped_trajectories(
                    groups_payload,
                    kl_beta=args.kl_beta,
                    max_len=args.max_len,
                    ppo_epochs=args.ppo_epochs,
                    clip_eps=args.clip_eps,
                    mini_batch_size=args.mini_batch_size,
                )

                now_iso = datetime.datetime.now(datetime.UTC).isoformat()
                wal_recs = []
                for g_idx in range(len(interleaved_train)):
                    sub = [e for e in entries if e["group_idx"] == g_idx]
                    g_advs = upd["group_advantages"][g_idx]
                    g_acts = upd["group_action_token_counts"][g_idx]
                    for e, adv, act_toks in zip(sub, g_advs, g_acts):
                        wal_recs.append(
                            {
                                "timestamp": now_iso,
                                "split": "train",
                                "wave": w,
                                **e["info"],
                                "advantage": adv,
                                "action_tokens": act_toks,
                                "messages": e["conv"],
                            }
                        )
                wal.append_trajectories(wal_recs)

                wrec = _build_wave_record(w, wave_lr, entries, wmeta, upd)
                wave_history.append(wrec)
                wal.append_wave_metric(wrec)
                print(
                    f"  [Wave {w:02d}/{num_waves} | {wrec['concurrent_stateful_sandboxes']} sbx / "
                    f"{wrec['trajectories']} trajs] LR={wave_lr:.2e} R={wrec['mean_reward']:.3f} "
                    f"Fix={wrec['solve_pct']:4.1f}% Pass={wrec['pass_pct']:4.1f}% | "
                    f"Grps={wrec['active_groups']}/{wrec['total_groups']} "
                    f"OptSteps={wrec['optimizer_steps']} KL={wrec['kl']:.4f} "
                    f"tr={wrec['truncated_final']} to={wrec['timeouts']} err={wrec['sandbox_errors']} | "
                    f"Boot={wrec['boot_wall_ms']:.0f}ms Ver={wrec['verify_wall_ms']:.0f}ms "
                    f"AP/AR={wrec['auto_paused']}/{wrec['auto_resumed']} "
                    f"(avgWake={wrec['avg_auto_resume_ms']:.1f}ms, Rec={wrec['reclaimed_mb']:.1f}MB) | "
                    f"Gen+Upd={wrec['gpu_gen_sec']:.1f}s+{wrec['gpu_update_sec']:.1f}s",
                    flush=True,
                )

            eval_train_after = None
            eval_holdout_after = None
            if run_eval:
                print(
                    f"\n[Post-RL Eval] Running all {len(selected_all)} selected tasks concurrently...",
                    flush=True,
                )
                eval_train_after, eval_holdout_after, post_meta = await env.evaluate_concurrent(
                    client,
                    policy.generate_actions,
                    selected_all,
                    wave_num=num_waves,
                    phase_suffix="after",
                    wal=wal,
                )
                print(
                    f"  [Post-RL Eval DONE in {post_meta['wave_rollout_sec']}s] "
                    f"Train: Fix={eval_train_after['solved_count']}/{eval_train_after['total_tasks']} "
                    f"({eval_train_after['solve_pct']}%) Pass={eval_train_after['avg_pass_pct']}% | "
                    f"Holdout: Fix={eval_holdout_after['solved_count']}/{eval_holdout_after['total_tasks']} "
                    f"({eval_holdout_after['solve_pct']}%) Pass={eval_holdout_after['avg_pass_pct']}%",
                    flush=True,
                )

        leftover = await client.list_sandboxes()
        assert len(leftover) == 0, f"Unexpected leaked sandboxes: {leftover}"

        fleet_final_obj = None
        with suppress(Exception):
            fleet_final_obj = await client.get_fleet_snapshot()

        if args.save_adapter is not None and isinstance(policy, LocalMultiTurnGRPOEngine):
            saved = policy.save_adapter(args.save_adapter)
            print(f"[Adapter] Saved LoRA weights to {saved['save_dir']}", flush=True)

        be_summary = summarize_backend_telemetry(telemetry, backends)
        elapsed_sec = round(time.perf_counter() - t_start, 2)
        summary = _build_summary_report(
            args,
            num_waves=num_waves,
            model_label=model_label,
            policy_info=policy.info(),
            backends=backends,
            concurrent_stateful_per_wave=concurrent_stateful_per_wave,
            trajs_per_wave=trajs_per_wave,
            elapsed_sec=elapsed_sec,
            total_saved=wal.total_saved,
            layer_stats=layer_stats,
            leftover_count=len(leftover),
            fleet_final_obj=fleet_final_obj,
            be_summary=be_summary,
            eval_train_before=eval_train_before,
            eval_train_after=eval_train_after,
            eval_holdout_before=eval_holdout_before,
            eval_holdout_after=eval_holdout_after,
            wave_history=wave_history,
            traj_path=traj_path,
            wave_metrics_path=wave_metrics_path,
            summary_path=summary_path,
        )
        summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        return summary
