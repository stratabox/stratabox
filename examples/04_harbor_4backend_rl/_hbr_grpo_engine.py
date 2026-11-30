"""Clipped Grouped-GRPO optimization engine built on PyTorch and PEFT LoRA."""

from __future__ import annotations

import time
from typing import Any

from _hbr_grpo_model import _LocalGRPOModelBase, _infer_model_size_b


class LocalMultiTurnGRPOEngine(_LocalGRPOModelBase):
    """PyTorch + PEFT LoRA Clipped Grouped-GRPO training engine.

    `torch`, `transformers`, and `peft` are imported lazily inside `__init__` so
    `--mode dry-run` and `--oracle-preflight` run on CPU-only machines without GPU packages.
    """

    def _forward_logps(self, input_ids: Any, attn_mask: Any) -> Any:
        torch = self._torch
        F = self._F
        with torch.amp.autocast("cuda", dtype=self.amp_dtype, enabled=(self.device == "cuda")):
            logits = self.model(
                input_ids=input_ids, attention_mask=attn_mask, use_cache=False
            ).logits
            shift_logits = logits[:, :-1, :]
            shift_targets = input_ids[:, 1:]
            per_seq = []
            for i in range(shift_logits.shape[0]):
                picked = -F.cross_entropy(
                    shift_logits[i].float(), shift_targets[i], reduction="none"
                )
                per_seq.append(picked)
            return torch.stack(per_seq, dim=0)

    def _enable_gradient_checkpointing(self) -> None:
        try:
            self.model.gradient_checkpointing_enable(
                gradient_checkpointing_kwargs={"use_reentrant": False}
            )
        except TypeError:
            self.model.gradient_checkpointing_enable()

    def update_from_grouped_trajectories(
        self,
        groups: list[dict[str, Any]],
        *,
        kl_beta: float = 0.04,
        max_len: int = 2048,
        ppo_epochs: int = 2,
        clip_eps: float = 0.2,
        mini_batch_size: int = 16,
    ) -> dict[str, Any]:
        """Run a multi-task Clipped Grouped-GRPO update (`micro_bs=1`).

        Normalizes rewards within each task group, caches `ref_logps` and `old_logps` on CPU,
        and accumulates gradients across `mini_batch_size` trajectories per optimizer step.
        """
        torch = self._torch
        t0 = time.perf_counter()
        max_len_cap = int(max_len)

        all_group_advs: list[list[float]] = []
        all_group_act_counts: list[list[int]] = []
        active_items: list[tuple[list[int], list[int], float]] = []
        active_groups = 0
        truncated_trajectories = 0
        seq_max_len = 0

        for grp in groups:
            trajs = grp["trajectories"]
            rewards = [float(r) for r in grp["rewards"]]
            encoded = [self._encode_trajectory_with_action_mask(tr) for tr in trajs]
            act_counts = [int(sum(amask)) for _, amask in encoded]
            all_group_act_counts.append(act_counts)
            for ids, _ in encoded:
                if len(ids) > max_len_cap:
                    truncated_trajectories += 1
                seq_max_len = max(seq_max_len, min(max_len_cap, len(ids)))

            r_t = torch.tensor(rewards, dtype=torch.float32)
            r_std = float(r_t.std().item()) if r_t.numel() > 1 else 0.0
            if r_std < 1e-6:
                all_group_advs.append([0.0 for _ in rewards])
                continue
            r_mean = float(r_t.mean().item())
            advs = [(r - r_mean) / (r_std + 1e-8) for r in rewards]
            all_group_advs.append([round(a, 4) for a in advs])
            active_groups += 1
            for (ids, amask), a in zip(encoded, advs, strict=True):
                active_items.append((ids[:max_len_cap], amask[:max_len_cap], float(a)))

        if not active_items:
            return {
                "skipped": True,
                "active_groups": 0,
                "total_groups": len(groups),
                "active_trajectories": 0,
                "optimizer_steps": 0,
                "loss": 0.0,
                "kl": 0.0,
                "clipped_frac": 0.0,
                "group_advantages": all_group_advs,
                "group_action_token_counts": all_group_act_counts,
                "seq_max_len": seq_max_len,
                "micro_bs": 1,
                "truncated_trajectories": truncated_trajectories,
                "gpu_update_sec": time.perf_counter() - t0,
            }

        # Cache per-trajectory reference and behavior log-probs on CPU to bound GPU VRAM use.
        ref_logps_cpu: list[Any] = []
        old_logps_cpu: list[Any] = []
        self.model.gradient_checkpointing_disable()
        self.model.eval()

        with torch.no_grad():
            with self.model.disable_adapter():
                for ids, _, _ in active_items:
                    in_t = torch.tensor([ids], dtype=torch.long, device=self.device)
                    am_t = torch.ones_like(in_t)
                    ref_logps_cpu.append(self._forward_logps(in_t, am_t)[0].detach().cpu())
            for ids, _, _ in active_items:
                in_t = torch.tensor([ids], dtype=torch.long, device=self.device)
                am_t = torch.ones_like(in_t)
                old_logps_cpu.append(self._forward_logps(in_t, am_t)[0].detach().cpu())

        if self.device == "cuda":
            torch.cuda.empty_cache()

        self.model.train()
        self.model.enable_input_require_grads()
        self._enable_gradient_checkpointing()

        n_active = len(active_items)
        mb_sz = max(1, int(mini_batch_size))
        optimizer_steps = 0
        loss_accum = 0.0
        kl_accum = 0.0
        clipped_frac_accum = 0.0

        for _ep in range(max(1, int(ppo_epochs))):
            order = list(range(n_active))
            for mb_start in range(0, n_active, mb_sz):
                mb_indices = order[mb_start : mb_start + mb_sz]
                self.optimizer.zero_grad()
                mb_n = len(mb_indices)
                mb_loss_val = 0.0
                mb_kl_val = 0.0
                mb_clip_val = 0.0

                for idx in mb_indices:
                    ids, amask, adv_val = active_items[idx]
                    if len(ids) < 2:
                        continue
                    in_t = torch.tensor([ids], dtype=torch.long, device=self.device)
                    att_t = torch.ones_like(in_t)
                    act_t = torch.tensor([amask[1:]], dtype=torch.float32, device=self.device)
                    ref_t = ref_logps_cpu[idx].unsqueeze(0).to(self.device)
                    old_t = old_logps_cpu[idx].unsqueeze(0).to(self.device)
                    adv_t = torch.tensor([[adv_val]], dtype=torch.float32, device=self.device)

                    new_t = self._forward_logps(in_t, att_t)
                    log_ratio = (new_t - old_t).clamp(-10.0, 10.0)
                    ratio = torch.exp(log_ratio)
                    clipped_ratio = torch.clamp(ratio, 1.0 - clip_eps, 1.0 + clip_eps)
                    pg_obj = torch.minimum(ratio * adv_t, clipped_ratio * adv_t)

                    kl_diff = (ref_t - new_t).clamp(-10.0, 10.0)
                    per_token_kl = torch.exp(kl_diff) - kl_diff - 1.0
                    per_token_loss = -(pg_obj - kl_beta * per_token_kl)

                    denom = act_t.sum(dim=1).clamp(min=1.0)
                    item_loss = ((per_token_loss * act_t).sum(dim=1) / denom).mean() / mb_n
                    item_kl = (
                        ((per_token_kl.detach() * act_t).sum(dim=1) / denom).mean().item() / mb_n
                    )
                    is_clipped = ((ratio.detach() - clipped_ratio.detach()).abs() > 1e-6).float()
                    item_clip = ((is_clipped * act_t).sum(dim=1) / denom).mean().item() / mb_n

                    self.scaler.scale(item_loss).backward()
                    mb_loss_val += item_loss.item()
                    mb_kl_val += item_kl
                    mb_clip_val += item_clip

                self.scaler.unscale_(self.optimizer)
                torch.nn.utils.clip_grad_norm_(
                    [p for p in self.model.parameters() if p.requires_grad], max_norm=1.0
                )
                self.scaler.step(self.optimizer)
                self.scaler.update()
                optimizer_steps += 1
                loss_accum += mb_loss_val
                kl_accum += mb_kl_val
                clipped_frac_accum += mb_clip_val

        self.model.gradient_checkpointing_disable()
        self.model.eval()
        if self.device == "cuda":
            torch.cuda.empty_cache()

        return {
            "skipped": False,
            "active_groups": active_groups,
            "total_groups": len(groups),
            "active_trajectories": n_active,
            "optimizer_steps": optimizer_steps,
            "loss": round(loss_accum / max(1, optimizer_steps), 6),
            "kl": round(kl_accum / max(1, optimizer_steps), 6),
            "clipped_frac": round(clipped_frac_accum / max(1, optimizer_steps), 4),
            "group_advantages": all_group_advs,
            "group_action_token_counts": all_group_act_counts,
            "seq_max_len": seq_max_len,
            "micro_bs": 1,
            "truncated_trajectories": truncated_trajectories,
            "gpu_update_sec": time.perf_counter() - t0,
        }


__all__ = ["LocalMultiTurnGRPOEngine", "_infer_model_size_b"]
