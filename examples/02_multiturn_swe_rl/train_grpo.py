#!/usr/bin/env python3
"""Multi-turn SWE GRPO trainer CLI on StrataBox.

Execution modes:
- `--mode dry-run` (default): Deterministic CPU policy requiring no GPU or PyTorch; runs the
  full multi-turn StrataBox rollout, verification funnel, and `TrajectoryWAL` pipeline.
- `--mode local-gpu`: Action-masked multi-turn GRPO with PyTorch, Transformers, and PEFT LoRA
  (GPU packages are imported lazily only when selected).

Examples:
    python examples/02_multiturn_swe_rl/train_grpo.py --mode dry-run --steps 3 --group-size 2
    python examples/02_multiturn_swe_rl/train_grpo.py --mode local-gpu --steps 40 --group-size 4
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _swe_dryrun import DryRunPolicyEngine, encode_trajectory_with_action_mask
from _swe_grpo_core import LocalMultiTurnGRPOEngine, _infer_model_size_b
from env_runner import (
    LocalStrataBoxCluster,
    StrataBoxSweEnv,
    TrajectoryWAL,
    create_empty_telemetry,
)
from stratabox import BackendKind, StrataBoxClient
from tasks import (
    ALL_TASKS,
    HOLDOUT_SWE_TASKS,
    REFERENCE_FIXES,
    TASKS_BY_ID,
    TRAIN_SWE_TASKS,
)


async def evaluate_task_suite(
    env: StrataBoxSweEnv,
    rollout_client: StrataBoxClient,
    policy: DryRunPolicyEngine | LocalMultiTurnGRPOEngine,
    tasks: list[dict[str, Any]],
    *,
    split_tag: str,
    step_num: int,
    wal: TrajectoryWAL,
) -> dict[str, Any]:
    solved = 0
    pass_ratios: list[float] = []
    per_task: dict[str, Any] = {}
    for task in tasks:
        trajs, rewards, infos, meta = await env.rollout_group(
            rollout_client,
            policy.generate_actions,
            task,
            group_size=1,
            greedy=True,
        )
        ok = meta["full_solve_rate"] == 1.0
        if ok:
            solved += 1
        pass_ratios.append(meta["mean_pass_ratio"])
        per_task[task["task_id"]] = {
            "solved": ok,
            "pass_ratio": meta["mean_pass_ratio"],
            "reward": rewards[0],
        }
        wal.append_trajectories(
            [
                {
                    "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
                    "split": split_tag,
                    "step": step_num,
                    "task_id": task["task_id"],
                    **infos[0],
                    "advantage": 0.0,
                    "messages": trajs[0],
                }
            ]
        )
    return {
        "solved_count": solved,
        "total_tasks": len(tasks),
        "solve_pct": round(solved / max(1, len(tasks)) * 100.0, 1),
        "avg_pass_pct": round(sum(pass_ratios) / max(1, len(pass_ratios)) * 100.0, 1),
        "per_task": per_task,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_out = Path(tempfile.gettempdir()) / "stratabox-swe-rl-run"
    p = argparse.ArgumentParser(
        description="Multi-Turn SWE GRPO Trainer on StrataBox",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument(
        "--mode",
        choices=("dry-run", "local-gpu"),
        default="dry-run",
        help="`dry-run` runs a deterministic CPU policy; `local-gpu` trains with PyTorch+LoRA.",
    )
    p.add_argument("--steps", type=int, default=5, help="Number of GRPO training steps.")
    p.add_argument("--group-size", type=int, default=4, help="Parallel rollouts per GRPO group (G).")
    p.add_argument(
        "--output-dir",
        type=Path,
        default=default_out,
        help="Directory for WAL files (`trajectories.jsonl`, `step_metrics.jsonl`, `summary_report.json`).",
    )
    p.add_argument(
        "--endpoint",
        type=str,
        default=os.environ.get("STRATABOX_ENDPOINT"),
        help="Existing StrataBox control-plane URL. If omitted, launches an ephemeral local cluster.",
    )
    p.add_argument(
        "--token",
        type=str,
        default=os.environ.get("STRATABOX_TOKEN", "stratabox-root-token"),
        help="StrataBox root bearer token.",
    )
    p.add_argument("--edges", type=int, default=2, help="Number of local edge nodes when auto-launching a cluster.")
    p.add_argument(
        "--backend",
        choices=("container", "microvm"),
        default="container",
        help="StrataBox execution backend (`container` or `microvm`).",
    )
    p.add_argument(
        "--idle-auto-pause-ms",
        type=int,
        default=None,
        help="Edge idle auto-pause threshold in ms (defaults to 300 in dry-run, 1500 in local-gpu).",
    )
    p.add_argument(
        "--dry-run-think-sec",
        type=float,
        default=0.45,
        help="Simulated LLM latency per turn in dry-run mode to exercise `idle_auto_pause_ms`.",
    )
    p.add_argument("--model", type=str, default="Qwen/Qwen3.5-9B", help="HF model name (`local-gpu` mode).")
    p.add_argument(
        "--enable-thinking",
        action="store_true",
        help="Enable model thinking blocks in `apply_chat_template` when supported (`local-gpu` mode).",
    )
    p.add_argument("--lr", type=float, default=1.8e-5, help="AdamW learning rate (`local-gpu` mode).")
    p.add_argument("--lora-r", type=int, default=16, help="LoRA rank (`local-gpu` mode).")
    p.add_argument("--kl-beta", type=float, default=0.02, help="KL regularization coefficient.")
    p.add_argument("--seed", type=int, default=42, help="Random seed for dry-run policy.")
    p.add_argument(
        "--eval-suite",
        action="store_true",
        help="Run deterministic before/after evaluation across all 10 train + 4 holdout repos.",
    )
    p.add_argument(
        "--save-adapter",
        type=Path,
        default=None,
        help="Optional directory to export trained LoRA adapter (`local-gpu` mode).",
    )
    return p.parse_args(argv)


async def run_training(args: argparse.Namespace) -> dict[str, Any]:
    idle_ms = (
        args.idle_auto_pause_ms
        if args.idle_auto_pause_ms is not None
        else (300 if args.mode == "dry-run" else 1500)
    )
    base_layer = "base:microvm" if args.backend == "microvm" else "base:default"
    env = StrataBoxSweEnv(
        backend=BackendKind.from_code(args.backend),
        base_layer=base_layer,
        idle_auto_pause_ms=idle_ms,
    )

    if args.mode == "dry-run":
        policy: DryRunPolicyEngine | LocalMultiTurnGRPOEngine = DryRunPolicyEngine(
            seed=args.seed,
            simulated_think_sec=args.dry_run_think_sec,
        )
    else:
        policy = LocalMultiTurnGRPOEngine(
            model_name=args.model,
            lr=args.lr,
            lora_r=args.lora_r,
            enable_thinking=args.enable_thinking,
        )

    out_dir: Path = args.output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    traj_path = out_dir / "trajectories.jsonl"
    metrics_path = out_dir / "step_metrics.jsonl"
    summary_path = out_dir / "summary_report.json"

    with TrajectoryWAL(traj_path, metrics_path) as wal:
        async with LocalStrataBoxCluster(
            endpoint=args.endpoint,
            root_token=args.token,
            edges=args.edges,
            include_tight=True,
        ) as cluster:
            print(
                f"[StrataBox] Cluster ready at {cluster.endpoint} | mode={args.mode} | "
                f"backend={args.backend} | idle_auto_pause_ms={idle_ms}",
                flush=True,
            )

            async with StrataBoxClient(endpoint=cluster.endpoint, token=args.token) as root_client:
                builder_tok, rollout_tok, rollout_proj_id = await env.provision_iam_projects(root_client)

                async with (
                    StrataBoxClient(endpoint=cluster.endpoint, token=builder_tok) as builder_client,
                    StrataBoxClient(
                        endpoint=cluster.endpoint,
                        token=rollout_tok,
                        max_retries=5,
                        retry_base_delay=0.04,
                    ) as rollout_client,
                ):
                    layer_stats = await env.ensure_layers(builder_client, ALL_TASKS)
                    print(
                        f"[Layers] Uploaded {layer_stats['uploaded']} EROFS layers "
                        f"(skipped {layer_stats['skipped']}) in {layer_stats['upload_sec']:.3f}s | "
                        f"catalog={layer_stats['catalog_total']}",
                        flush=True,
                    )

                    eval_train_before = None
                    eval_holdout_before = None
                    if args.eval_suite or args.mode == "local-gpu":
                        eval_train_before = await evaluate_task_suite(
                            env,
                            rollout_client,
                            policy,
                            TRAIN_SWE_TASKS,
                            split_tag="eval_train_before",
                            step_num=0,
                            wal=wal,
                        )
                        eval_holdout_before = await evaluate_task_suite(
                            env,
                            rollout_client,
                            policy,
                            HOLDOUT_SWE_TASKS,
                            split_tag="eval_holdout_before",
                            step_num=0,
                            wal=wal,
                        )
                        print(
                            f"[Pre-RL Eval] Train: {eval_train_before['solved_count']}/10 "
                            f"({eval_train_before['solve_pct']}%) | Holdout: "
                            f"{eval_holdout_before['solved_count']}/4 ({eval_holdout_before['solve_pct']}%)",
                            flush=True,
                        )

                    telemetry = create_empty_telemetry()
                    history: list[dict[str, Any]] = []
                    t_start = time.perf_counter()

                    for step in range(1, args.steps + 1):
                        task = TRAIN_SWE_TASKS[(step - 1) % len(TRAIN_SWE_TASKS)]
                        trajs, rewards, infos, meta = await env.rollout_group(
                            rollout_client,
                            policy.generate_actions,
                            task,
                            group_size=args.group_size,
                            greedy=False,
                            telemetry=telemetry,
                        )
                        upd = policy.update_from_trajectories(trajs, rewards, kl_beta=args.kl_beta)

                        now_iso = datetime.datetime.now(datetime.UTC).isoformat()
                        wal.append_trajectories(
                            [
                                {
                                    "timestamp": now_iso,
                                    "split": "train",
                                    "step": step,
                                    "task_id": task["task_id"],
                                    **infos[i],
                                    "advantage": upd["advantages"][i],
                                    "action_tokens": upd["action_token_counts"][i],
                                    "messages": trajs[i],
                                }
                                for i in range(args.group_size)
                            ]
                        )

                        rec = {
                            "step": step,
                            "task_id": task["task_id"],
                            "mean_reward": round(sum(rewards) / max(1, len(rewards)), 4),
                            "solve_rate": meta["full_solve_rate"],
                            "pass_ratio": meta["mean_pass_ratio"],
                            "clean_explore_rate": meta["clean_explore_rate"],
                            "loss": round(float(upd["loss"]), 5),
                            "kl": round(float(upd["kl"]), 5),
                            "skipped_update": bool(upd["skipped"]),
                            "policy_sec": round(meta["policy_gen_sec"] + float(upd["gpu_update_sec"]), 3),
                            "stratabox_ms": round(meta["stratabox_total_ms"], 1),
                            "auto_paused_count": meta["auto_paused_count"],
                        }
                        history.append(rec)
                        wal.append_step_metric(rec)

                        mod_counts = [len(inf["modified_files"]) for inf in infos]
                        print(
                            f"  [Step {step:03d}/{args.steps}] task={task['task_id']:<14s} | "
                            f"reward={rec['mean_reward']:.3f} | solve={rec['solve_rate']*100:5.1f}% | "
                            f"pass={rec['pass_ratio']*100:5.1f}% | stratabox={rec['stratabox_ms']:6.1f}ms | "
                            f"auto_pause={rec['auto_paused_count']} | modified_files={mod_counts}",
                            flush=True,
                        )

                    eval_train_after = None
                    eval_holdout_after = None
                    if args.eval_suite or args.mode == "local-gpu":
                        eval_train_after = await evaluate_task_suite(
                            env,
                            rollout_client,
                            policy,
                            TRAIN_SWE_TASKS,
                            split_tag="eval_train_after",
                            step_num=args.steps,
                            wal=wal,
                        )
                        eval_holdout_after = await evaluate_task_suite(
                            env,
                            rollout_client,
                            policy,
                            HOLDOUT_SWE_TASKS,
                            split_tag="eval_holdout_after",
                            step_num=args.steps,
                            wal=wal,
                        )
                        print(
                            f"[Post-RL Eval] Train: {eval_train_after['solved_count']}/10 "
                            f"({eval_train_after['solve_pct']}%) | Holdout: "
                            f"{eval_holdout_after['solved_count']}/4 ({eval_holdout_after['solve_pct']}%)",
                            flush=True,
                        )

                    leftover = await rollout_client.list_sandboxes(project_id=rollout_proj_id)
                    assert len(leftover) == 0, f"Unexpected leaked sandboxes: {leftover}"

                    if args.save_adapter is not None and isinstance(policy, LocalMultiTurnGRPOEngine):
                        saved = policy.save_adapter(args.save_adapter)
                        print(f"[Adapter] Saved LoRA weights to {saved['save_dir']}", flush=True)

                    summary = {
                        "policy_info": policy.info(),
                        "num_steps": args.steps,
                        "group_size": args.group_size,
                        "total_trajectories_saved": wal.total_saved,
                        "layer_upload": layer_stats,
                        "eval_train_before": eval_train_before,
                        "eval_train_after": eval_train_after,
                        "eval_holdout_before": eval_holdout_before,
                        "eval_holdout_after": eval_holdout_after,
                        "stratabox_telemetry": {
                            "avg_sandbox_create_ms": round(
                                sum(telemetry["create_latencies_ms"])
                                / max(1, len(telemetry["create_latencies_ms"])),
                                2,
                            ),
                            "avg_fncall_ms": round(
                                sum(telemetry["fncall_latencies_ms"])
                                / max(1, len(telemetry["fncall_latencies_ms"])),
                                2,
                            ),
                            "fncall_warm_hits": telemetry["fncall_warm_hits"],
                            "auto_pause_hits": telemetry["auto_pause_hits"],
                            "edge_placements": telemetry["edge_placements"],
                            "status_counts": telemetry["status_counts"],
                            "elapsed_sec": round(time.perf_counter() - t_start, 2),
                        },
                        "artifacts": {
                            "trajectories_jsonl": str(traj_path),
                            "step_metrics_jsonl": str(metrics_path),
                            "summary_report_json": str(summary_path),
                        },
                    }
                    summary_path.write_text(
                        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
                    )
                    print(
                        f"\n[Done] Saved {wal.total_saved} trajectories -> {traj_path}\n"
                        f"       Step metrics  -> {metrics_path}\n"
                        f"       Summary JSON  -> {summary_path}\n"
                        f"       Telemetry     -> create={summary['stratabox_telemetry']['avg_sandbox_create_ms']}ms, "
                        f"fncall={summary['stratabox_telemetry']['avg_fncall_ms']}ms "
                        f"(warm_hits={summary['stratabox_telemetry']['fncall_warm_hits']}), "
                        f"auto_pause_hits={summary['stratabox_telemetry']['auto_pause_hits']}",
                        flush=True,
                    )
                    return summary


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    asyncio.run(run_training(args))


__all__ = [
    "ALL_TASKS",
    "DryRunPolicyEngine",
    "HOLDOUT_SWE_TASKS",
    "LocalMultiTurnGRPOEngine",
    "REFERENCE_FIXES",
    "TASKS_BY_ID",
    "TRAIN_SWE_TASKS",
    "_infer_model_size_b",
    "encode_trajectory_with_action_mask",
    "evaluate_task_suite",
    "main",
    "parse_args",
    "run_training",
]

if __name__ == "__main__":
    main()
