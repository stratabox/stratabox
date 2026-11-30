"""Wave training and evaluation runner for 4-backend Harbor Clipped Grouped-GRPO."""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import time
from collections.abc import Sequence
from typing import Any

from stratabox import StrataBoxClient
from stratabox_harbor.environment import _LoopClientPool

from _hbr_grpo_dryrun import DryRunPolicyEngine, cosine_lr, interleave_tasks_by_backend
from _hbr_grpo_engine import LocalMultiTurnGRPOEngine
from harbor_env import (
    HarborFourBackendEnv,
    TrajectoryWAL,
    create_empty_telemetry,
    open_stratabox_cluster,
    summarize_eval,
    summarize_telemetry,
)
from harbor_tasks import (
    ALL_TASKS,
    TRAIN_TASKS,
    BackendName,
    TaskSpec,
    filter_tasks_by_backends,
    parse_backends_arg,
)


async def _run_greedy_eval_sweep(
    *,
    env: HarborFourBackendEnv,
    sb_client: StrataBoxClient,
    policy: DryRunPolicyEngine | LocalMultiTurnGRPOEngine,
    tasks: Sequence[TaskSpec],
    backends: Sequence[BackendName],
    args: argparse.Namespace,
    wal: TrajectoryWAL,
    wave_idx: int,
    phase: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    label = "Pre-RL" if phase == "before" else "Post-RL"
    print(
        f"\n[{label} Harbor Eval] Running all {len(tasks)} Harbor tasks "
        f"concurrently (batch={len(tasks)})...",
        flush=True,
    )
    entries, meta = await env.rollout_wave(
        sb_client,
        policy.generate_actions,
        tasks,
        group_size=1,
        temperature=0.0,
        greedy=True,
        turn1_max_tokens=args.turn1_max_tokens,
        code_max_tokens=args.code_max_tokens,
        max_gen_batch_size=args.max_gen_batch_size,
        telemetry=None,
        wave_tag=f"{'pre' if phase == 'before' else 'post'}_eval",
        record_telemetry=False,
    )
    now_iso = datetime.datetime.now(datetime.UTC).isoformat()
    wal.append_trajectories(
        [
            {
                "timestamp": now_iso,
                "split": f"eval_{e['task'].split}_{phase}",
                "wave": wave_idx,
                **e["info"],
                "advantage": 0.0,
                "messages": e["conv"],
            }
            for e in entries
        ]
    )
    eval_train = summarize_eval([e for e in entries if e["task"].split == "train"], backends)
    eval_holdout = summarize_eval([e for e in entries if e["task"].split == "holdout"], backends)
    print(
        f"  [{label} Eval DONE in {meta['wave_rollout_sec']}s] "
        f"Train: Fix={eval_train['solved_count']}/{eval_train['total_tasks']} "
        f"({eval_train['solve_pct']}%) Pass={eval_train['avg_pass_pct']}% | "
        f"Holdout: Fix={eval_holdout['solved_count']}/{eval_holdout['total_tasks']} "
        f"({eval_holdout['solve_pct']}%) Pass={eval_holdout['avg_pass_pct']}% | "
        f"trunc={eval_train['truncated_final'] + eval_holdout['truncated_final']}/{len(tasks)}",
        flush=True,
    )
    return eval_train, eval_holdout


def _build_wave_record(
    wave_idx: int,
    step_lr: float,
    entries: Sequence[dict[str, Any]],
    wmeta: dict[str, Any],
    upd: dict[str, Any],
) -> dict[str, Any]:
    n_ent = max(1, len(entries))
    mean_r = round(sum(float(e["reward"]) for e in entries) / n_ent, 4)
    fix_pct = round(sum(1 for e in entries if e["info"]["all_passed"]) / n_ent * 100.0, 1)
    pass_pct = round(sum(float(e["info"]["pass_ratio"]) for e in entries) / n_ent * 100.0, 1)
    trunc_cnt = sum(1 for e in entries if e["info"]["truncated_final"])
    ap_cnt = sum(int(e["auto_pause_hits"]) for e in entries)
    ar_cnt = sum(int(e["auto_resume_hits"]) for e in entries)
    rec_mb = round(sum(int(e["reclaimed_bytes"]) for e in entries) / (1024 * 1024), 1)
    to_cnt = sum(1 for e in entries if e["info"]["verify_status"] == "timeout")
    err_cnt = sum(1 for e in entries if e["info"]["verify_status"] == "sandbox_error")

    return {
        "wave": wave_idx,
        "trajectories": len(entries),
        "concurrent_stateful_sandboxes": wmeta["concurrent_stateful_sandboxes"],
        "lr": round(step_lr, 8),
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
        "start_wall_ms": wmeta["start_wall_ms"],
        "t1_exec_wall_ms": wmeta["t1_exec_wall_ms"],
        "verify_wall_ms": wmeta["verify_wall_ms"],
        "stop_wall_ms": wmeta["stop_wall_ms"],
        "auto_paused": ap_cnt,
        "auto_resumed": ar_cnt,
        "reclaimed_mb": rec_mb,
        "gpu_gen_sec": round(wmeta["gpu_t1_sec"] + wmeta["gpu_t2_sec"], 2),
        "gpu_update_sec": round(float(upd["gpu_update_sec"]), 2),
        "effective_gen_bs": wmeta["effective_gen_bs"],
        "wave_total_sec": round(wmeta["wave_rollout_sec"] + float(upd["gpu_update_sec"]), 2),
        "fleet_mid_snap": wmeta["fleet_mid_snap"],
    }


async def run_cli(args: argparse.Namespace) -> dict[str, Any]:
    """Execute `--oracle-preflight`, `--mode dry-run`, or `--mode local-gpu`."""
    backends = parse_backends_arg(args.backends)
    selected_all = filter_tasks_by_backends(ALL_TASKS, backends)
    selected_train = interleave_tasks_by_backend(
        filter_tasks_by_backends(TRAIN_TASKS, backends), backends
    )

    out_dir = args.out_dir.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    async with open_stratabox_cluster(
        endpoint=args.endpoint,
        token=args.token,
        edges=args.edges,
    ) as (endpoint, token, is_ephemeral):
        stateful_per_wave = (
            sum(1 for t in selected_train if t.backend != "fncall") * args.group_size
        )
        trajs_per_wave = len(selected_train) * args.group_size
        print(
            f"[Harbor 4-Backend RL] Cluster ready at {endpoint} "
            f"({'ephemeral local_cluster' if is_ephemeral else 'external'}, edges={args.edges}) | "
            f"mode={args.mode} | backends={','.join(backends)} | "
            f"waves={args.waves} x {len(selected_train)} tasks x G={args.group_size} = "
            f"{args.waves * trajs_per_wave} train trajs ({stateful_per_wave} concurrent stateful envs/wave)",
            flush=True,
        )

        async with (
            HarborFourBackendEnv(
                endpoint=endpoint,
                token=token,
                backends=backends,
                idle_auto_pause_ms=args.idle_auto_pause_ms,
                fncall_use_warm_python=True,
            ) as env,
            StrataBoxClient(endpoint=endpoint, token=token, max_retries=5) as sb_client,
        ):
            env.prepare_harbor_tasks(selected_all)
            layer_stats = await env.ensure_workspace_layers(sb_client, selected_all)
            print(
                f"  [EROFS] Staged {layer_stats['total']} workspace layers "
                f"(uploaded={layer_stats['uploaded']}, reused={layer_stats['reused']}) "
                f"in {layer_stats['upload_sec']:.2f}s",
                flush=True,
            )

            if args.oracle_preflight:
                print(
                    f"\n[Oracle Preflight] Verifying {len(selected_all)} Harbor tasks "
                    f"across {','.join(backends)}...",
                    flush=True,
                )
                report = await env.run_oracle_preflight(sb_client, selected_all)
                report["layer_upload"] = layer_stats
                preflight_path = out_dir / "preflight_report.json"
                preflight_path.write_text(
                    json.dumps(report, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                await _LoopClientPool.aclose_all()
                if is_ephemeral:
                    leftover = await sb_client.list_sandboxes()
                    assert len(leftover) == 0, f"Unexpected leftover sandboxes: {leftover}"
                print(
                    f"\n[Oracle Preflight] PASSED {report['tasks_passed']}/{report['total_tasks']} "
                    f"tasks in {report['elapsed_sec']}s -> {preflight_path}",
                    flush=True,
                )
                return report

            if args.mode == "dry-run":
                policy: DryRunPolicyEngine | LocalMultiTurnGRPOEngine = DryRunPolicyEngine(
                    seed=args.seed,
                    simulated_think_sec=args.simulated_think_sec,
                )
            else:
                policy = LocalMultiTurnGRPOEngine(
                    model_name=args.model,
                    lr=args.lr_max,
                    lora_r=args.lora_r,
                    enable_thinking=args.enable_thinking,
                )

            traj_path = out_dir / "trajectories.jsonl"
            metrics_path = out_dir / "wave_metrics.jsonl"
            summary_path = out_dir / "summary_report.json"
            run_eval = (not args.skip_eval) and (args.eval_suite or args.mode == "local-gpu")
            t_run0 = time.perf_counter()

            with TrajectoryWAL(traj_path, metrics_path) as wal:
                eval_train_before: dict[str, Any] | None = None
                eval_holdout_before: dict[str, Any] | None = None
                if run_eval:
                    eval_train_before, eval_holdout_before = await _run_greedy_eval_sweep(
                        env=env,
                        sb_client=sb_client,
                        policy=policy,
                        tasks=selected_all,
                        backends=backends,
                        args=args,
                        wal=wal,
                        wave_idx=0,
                        phase="before",
                    )

                telemetry = create_empty_telemetry(backends)
                wave_history: list[dict[str, Any]] = []

                print(
                    f"\n[Harbor Clipped Grouped-GRPO] Starting {args.waves} waves "
                    f"(tasks={len(selected_train)}, G={args.group_size}, ppo_epochs={args.ppo_epochs}, "
                    f"mb={args.mini_batch_size}, clip={args.clip_eps}, kl={args.kl_beta}, "
                    f"max_len={args.max_len}, code_max_tokens={args.code_max_tokens})",
                    flush=True,
                )

                for w in range(1, args.waves + 1):
                    step_lr = cosine_lr(w, args.waves, lr_max=args.lr_max, lr_min=args.lr_min)
                    policy.set_lr(step_lr)

                    entries, wmeta = await env.rollout_wave(
                        sb_client,
                        policy.generate_actions,
                        selected_train,
                        group_size=args.group_size,
                        temperature=args.temperature,
                        greedy=False,
                        turn1_max_tokens=args.turn1_max_tokens,
                        code_max_tokens=args.code_max_tokens,
                        max_gen_batch_size=args.max_gen_batch_size,
                        telemetry=telemetry,
                        wave_tag=f"w{w:02d}",
                        record_telemetry=True,
                        capture_mid_fleet=(
                            args.mode == "local-gpu" and w == max(1, args.waves // 2)
                        ),
                    )

                    groups_payload = [
                        {
                            "task_id": task.task_id,
                            "trajectories": [e["conv"] for e in entries if e["group_idx"] == g_idx],
                            "rewards": [
                                float(e["reward"]) for e in entries if e["group_idx"] == g_idx
                            ],
                        }
                        for g_idx, task in enumerate(selected_train)
                    ]

                    upd = await asyncio.to_thread(
                        policy.update_from_grouped_trajectories,
                        groups_payload,
                        kl_beta=args.kl_beta,
                        max_len=args.max_len,
                        ppo_epochs=args.ppo_epochs,
                        clip_eps=args.clip_eps,
                        mini_batch_size=args.mini_batch_size,
                    )

                    now_iso = datetime.datetime.now(datetime.UTC).isoformat()
                    wal_recs = []
                    for g_idx in range(len(selected_train)):
                        sub = [e for e in entries if e["group_idx"] == g_idx]
                        g_advs = upd["group_advantages"][g_idx]
                        g_acts = upd["group_action_token_counts"][g_idx]
                        for e, adv, act_toks in zip(sub, g_advs, g_acts, strict=True):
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

                    wrec = _build_wave_record(w, step_lr, entries, wmeta, upd)
                    wave_history.append(wrec)
                    wal.append_wave_metric(wrec)

                    print(
                        f"  [Harbor Wave {w:02d}/{args.waves} | "
                        f"{wrec['concurrent_stateful_sandboxes']} sbx / {wrec['trajectories']} trajs] "
                        f"LR={step_lr:.2e} R={wrec['mean_reward']:.3f} "
                        f"Fix={wrec['solve_pct']:4.1f}% Pass={wrec['pass_pct']:4.1f}% | "
                        f"Grps={wrec['active_groups']}/{wrec['total_groups']} "
                        f"OptSteps={wrec['optimizer_steps']} KL={wrec['kl']:.4f} "
                        f"tr={wrec['truncated_final']} to={wrec['timeouts']} err={wrec['sandbox_errors']} | "
                        f"Start={wmeta['start_wall_ms']:.0f}ms Ver={wmeta['verify_wall_ms']:.0f}ms "
                        f"AP/AR={wrec['auto_paused']}/{wrec['auto_resumed']} Rec={wrec['reclaimed_mb']:.0f}MB | "
                        f"GPU={wrec['gpu_gen_sec']:.1f}s+{wrec['gpu_update_sec']:.1f}s "
                        f"(bs={wmeta['effective_gen_bs']})",
                        flush=True,
                    )

                eval_train_after: dict[str, Any] | None = None
                eval_holdout_after: dict[str, Any] | None = None
                if run_eval:
                    eval_train_after, eval_holdout_after = await _run_greedy_eval_sweep(
                        env=env,
                        sb_client=sb_client,
                        policy=policy,
                        tasks=selected_all,
                        backends=backends,
                        args=args,
                        wal=wal,
                        wave_idx=args.waves,
                        phase="after",
                    )

                adapter_info = None
                if args.save_adapter is not None and isinstance(policy, LocalMultiTurnGRPOEngine):
                    adapter_info = policy.save_adapter(args.save_adapter)
                    print(f"[Adapter] Saved LoRA weights -> {adapter_info['save_dir']}", flush=True)

                await _LoopClientPool.aclose_all()
                leftover = await sb_client.list_sandboxes()
                if is_ephemeral:
                    assert len(leftover) == 0, f"Unexpected leftover sandboxes: {leftover}"

                fleet_final = await sb_client.get_fleet_snapshot()
                telemetry_summary = summarize_telemetry(telemetry, backends)
                elapsed_sec = round(time.perf_counter() - t_run0, 2)
                summary = {
                    "mode": args.mode,
                    "framework": "harbor",
                    "environment_provider": "stratabox_harbor:StrataBoxEnvironment",
                    "backends": list(backends),
                    "policy_info": policy.info(),
                    "config": {
                        "edges": args.edges,
                        "waves": args.waves,
                        "group_size": args.group_size,
                        "concurrent_stateful_sandboxes_per_wave": stateful_per_wave,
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
                        "max_gen_batch_size": args.max_gen_batch_size,
                    },
                    "elapsed_sec": elapsed_sec,
                    "elapsed_min": round(elapsed_sec / 60.0, 2),
                    "total_trajectories_saved": wal.total_saved,
                    "layer_upload": layer_stats,
                    "sandbox_side": {
                        "leftover_sandboxes": len(leftover),
                        "fleet_final": {
                            "total_paused_sandboxes": fleet_final.total_paused_sandboxes,
                            "total_auto_pause_count": fleet_final.total_auto_pause_count,
                            "total_auto_resume_count": fleet_final.total_auto_resume_count,
                            "total_reclaimed_gb": round(
                                fleet_final.total_reclaimed_bytes / (1024**3), 3
                            ),
                        },
                        "per_backend": telemetry_summary["per_backend"],
                        "fncall_pregate": telemetry_summary["fncall_pregate"],
                    },
                    "training_side": {
                        "eval_train_before": eval_train_before,
                        "eval_train_after": eval_train_after,
                        "eval_holdout_before": eval_holdout_before,
                        "eval_holdout_after": eval_holdout_after,
                        "waves": wave_history,
                    },
                    "adapter": adapter_info,
                    "outputs": {
                        "trajectories_jsonl": str(traj_path),
                        "wave_metrics_jsonl": str(metrics_path),
                        "summary_report_json": str(summary_path),
                    },
                }
                summary_path.write_text(
                    json.dumps(summary, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                print(
                    f"\n[Done] Harbor 4-Backend RL finished in {elapsed_sec}s "
                    f"({summary['elapsed_min']} min) | trajs={wal.total_saved} | "
                    f"leftover={len(leftover)} -> {out_dir}",
                    flush=True,
                )
                return summary
