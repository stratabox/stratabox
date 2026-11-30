"""Multi-turn action-mask alignment and Dr.GRPO + DAPO loss/optimizer step."""

from __future__ import annotations

import difflib
import time
from typing import Any


class _DAPOUpdateMixin:
    """Action-mask tokenization and Dr.GRPO + DAPO policy update mixin for LocalDAPOEngine."""

    _torch: Any
    _F: Any
    device: str
    amp_dtype: Any
    model: Any
    optimizer: Any
    scaler: Any

    def _apply_chat_template(
        self,
        messages: list[dict[str, str]],
        *,
        tokenize: bool,
        add_generation_prompt: bool,
    ) -> Any:
        raise NotImplementedError

    @staticmethod
    def _to_token_ids(x: Any) -> list[int]:
        if hasattr(x, "input_ids"):
            x = x.input_ids
        elif isinstance(x, dict) and "input_ids" in x:
            x = x["input_ids"]
        if hasattr(x, "tolist"):
            x = x.tolist()
        if isinstance(x, (list, tuple)) and x and isinstance(x[0], (list, tuple)):
            x = x[0]
        return [int(t) for t in x]

    def _encode_trajectory_with_action_mask(
        self, messages: list[dict[str, str]]
    ) -> tuple[list[int], list[int]]:
        """Encode a multi-turn conversation, setting mask=1 only on assistant tokens."""

        def _align_mask(
            old_ids: list[int], old_mask: list[int], new_ids: list[int], new_label: int
        ) -> list[int]:
            matcher = difflib.SequenceMatcher(None, old_ids, new_ids, autojunk=False)
            aligned: list[int] = []
            for tag, i1, i2, j1, j2 in matcher.get_opcodes():
                if tag == "equal":
                    aligned.extend(old_mask[i1:i2])
                elif tag in ("insert", "replace"):
                    aligned.extend([new_label] * (j2 - j1))
            return aligned

        full_ids: list[int] = []
        action_mask: list[int] = []
        seen_user = False
        for idx, msg in enumerate(messages):
            if msg["role"] == "user":
                seen_user = True
            if not seen_user:
                continue
            prefix_ids = self._to_token_ids(
                self._apply_chat_template(messages[: idx + 1], tokenize=True, add_generation_prompt=False)
            )
            label = 1 if msg["role"] == "assistant" else 0
            if not full_ids:
                full_ids = prefix_ids
                action_mask = [label] * len(prefix_ids)
                continue
            if len(prefix_ids) >= len(full_ids) and prefix_ids[: len(full_ids)] == full_ids:
                action_mask.extend([label] * (len(prefix_ids) - len(full_ids)))
            else:
                action_mask = _align_mask(full_ids, action_mask, prefix_ids, label)
            full_ids = prefix_ids
        return full_ids, action_mask

    def _forward_logps(self, input_ids: Any, attention_mask: Any) -> Any:
        torch = self._torch
        F = self._F
        with torch.amp.autocast("cuda", dtype=self.amp_dtype, enabled=(self.device == "cuda")):
            logits = self.model(input_ids=input_ids, attention_mask=attention_mask, use_cache=False).logits
        shift_logits = logits[:, :-1, :].float()
        shift_labels = input_ids[:, 1:]
        log_probs = F.log_softmax(shift_logits, dim=-1)
        return torch.gather(log_probs, dim=-1, index=shift_labels.unsqueeze(-1)).squeeze(-1)

    def _enable_gradient_checkpointing(self) -> None:
        try:
            self.model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
        except TypeError:
            self.model.gradient_checkpointing_enable()

    def update_from_dapo_groups(
        self,
        groups: list[dict[str, Any]],
        *,
        kl_beta: float = 0.04,
        max_len: int = 3584,
        ppo_epochs: int = 2,
        clip_eps_low: float = 0.20,
        clip_eps_high: float = 0.28,
        mini_batch_size: int = 16,
        require_positive_pass: bool = True,
    ) -> dict[str, Any]:
        """Run Dr.GRPO + DAPO optimization over grouped multi-turn trajectories.

        Uses mean-centered advantages without `/std` rescaling, skips saturated
        all-solved or all-zero groups, clips ratios asymmetrically to
        `[1 - clip_eps_low, 1 + clip_eps_high]`, and normalizes per-token loss
        by total assistant tokens in each mini-batch.
        """
        torch = self._torch
        t0 = time.perf_counter()
        max_len_cap = int(max_len)

        all_group_advs: list[list[float]] = []
        all_group_act_counts: list[list[int]] = []
        active_items: list[tuple[list[int], list[int], float]] = []
        active_groups = 0
        skipped_all_solved = 0
        skipped_all_zero = 0
        skipped_flat = 0
        truncated_trajectories = 0
        seq_max_len = 0

        for grp in groups:
            trajs = grp["trajectories"]
            rewards = [float(r) for r in grp["rewards"]]
            pass_ratios = [float(p) for p in grp.get("pass_ratios", rewards)]
            encoded = [self._encode_trajectory_with_action_mask(tr) for tr in trajs]
            act_counts = [int(sum(amask)) for _, amask in encoded]
            all_group_act_counts.append(act_counts)
            for ids, _ in encoded:
                if len(ids) > max_len_cap:
                    truncated_trajectories += 1
                seq_max_len = max(seq_max_len, min(max_len_cap, len(ids)))

            if min(pass_ratios) >= 1.0 - 1e-6:
                skipped_all_solved += 1
                all_group_advs.append([0.0 for _ in rewards])
                continue
            if require_positive_pass and max(pass_ratios) <= 1e-6:
                skipped_all_zero += 1
                all_group_advs.append([0.0 for _ in rewards])
                continue
            if (max(rewards) - min(rewards)) < 1e-4:
                skipped_flat += 1
                all_group_advs.append([0.0 for _ in rewards])
                continue

            r_mean = sum(rewards) / len(rewards)
            advs = [max(-1.5, min(1.5, r - r_mean)) for r in rewards]
            all_group_advs.append([round(a, 4) for a in advs])
            active_groups += 1
            for (ids, amask), a in zip(encoded, advs):
                active_items.append((ids[:max_len_cap], amask[:max_len_cap], float(a)))

        if not active_items:
            return {
                "skipped": True,
                "active_groups": 0,
                "total_groups": len(groups),
                "skipped_all_solved": skipped_all_solved,
                "skipped_all_zero": skipped_all_zero,
                "skipped_flat": skipped_flat,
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
                mb_total_tokens = float(
                    max(
                        1,
                        sum(
                            sum(active_items[idx][1][1:])
                            for idx in mb_indices
                            if len(active_items[idx][0]) >= 2
                        ),
                    )
                )
                self.optimizer.zero_grad()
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
                    clipped_ratio = torch.clamp(ratio, 1.0 - clip_eps_low, 1.0 + clip_eps_high)
                    surr1 = ratio * adv_t
                    surr2 = clipped_ratio * adv_t
                    pg_obj = torch.minimum(surr1, surr2)

                    kl_diff = (ref_t - new_t).clamp(-10.0, 10.0)
                    per_token_kl = torch.exp(kl_diff) - kl_diff - 1.0
                    per_token_loss = -(pg_obj - kl_beta * per_token_kl)

                    item_loss = (per_token_loss * act_t).sum() / mb_total_tokens
                    item_kl = ((per_token_kl.detach() * act_t).sum() / mb_total_tokens).item()
                    is_clipped = ((ratio.detach() - clipped_ratio.detach()).abs() > 1e-6).float()
                    item_clip = ((is_clipped * act_t).sum() / mb_total_tokens).item()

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
            "skipped_all_solved": skipped_all_solved,
            "skipped_all_zero": skipped_all_zero,
            "skipped_flat": skipped_flat,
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
