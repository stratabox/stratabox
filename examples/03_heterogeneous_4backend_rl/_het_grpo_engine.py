"""Local GPU PyTorch + PEFT LoRA Clipped Grouped-GRPO policy engine."""

from __future__ import annotations

import gc
import os
import sys
import time
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _het_grpo_mask import _infer_model_size_b, _ModelTemplateMaskMixin  # noqa: E402


class LocalMultiTurnGRPOEngine(_ModelTemplateMaskMixin):
    """PyTorch + PEFT LoRA Clipped Grouped-GRPO engine with VRAM-adaptive 7B/9B/27B loading.

    `torch`, `transformers`, and `peft` are imported lazily inside `__init__` so
    `--mode dry-run` and `--oracle-preflight` run without GPU dependencies installed.
    """

    def __init__(
        self,
        model_name: str = "Qwen/Qwen3.5-9B",
        *,
        lr: float = 1.5e-5,
        lora_r: int = 16,
        enable_thinking: bool = False,
    ) -> None:
        os.environ.setdefault("HF_HUB_DISABLE_IMPLICIT_TOKEN", "1")
        try:
            import torch
            import torch.nn.functional as F
            import transformers
            from peft import LoraConfig, get_peft_model
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except ImportError as exc:
            raise ImportError(
                "`--mode local-gpu` requires PyTorch, Transformers, and PEFT. Install them with:\n"
                "  pip install -U torch transformers peft accelerate bitsandbytes"
            ) from exc

        self._torch = torch
        self._F = F
        self._transformers = transformers
        self.model_name = model_name
        self.enable_thinking = bool(enable_thinking)
        self._supports_enable_thinking: bool | None = None
        self.model_size_b = _infer_model_size_b(model_name)

        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        if self.device == "cuda":
            props = torch.cuda.get_device_properties(0)
            self.gpu_name = props.name
            self.vram_gb = props.total_memory / (1024**3)
            self.has_hw_bf16 = props.major >= 8
        else:
            self.gpu_name = "CPU"
            self.vram_gb = 0.0
            self.has_hw_bf16 = False

        self.amp_dtype = torch.bfloat16 if self.has_hw_bf16 else torch.float16
        print(
            f"[GPU Engine] Loading {model_name} (size={self.model_size_b:g}B, "
            f"enable_thinking={self.enable_thinking}) on {self.gpu_name} "
            f"({self.vram_gb:.1f} GiB VRAM, hw_bf16={self.has_hw_bf16})...",
            flush=True,
        )

        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        if self.tokenizer.pad_token_id is None:
            self.tokenizer.pad_token = self.tokenizer.eos_token
        self.tokenizer.padding_side = "left"

        # Enable 4-bit NF4 QLoRA automatically when available VRAM falls below BF16 headroom
        # thresholds (>=20B: 72 GiB, >=8B: 28 GiB, >=7B: 20 GiB).
        load_kwargs: dict[str, Any] = {"attn_implementation": "sdpa"}
        use_qlora = self.device == "cuda" and (
            (self.model_size_b >= 20.0 and self.vram_gb < 72.0)
            or (self.model_size_b >= 8.0 and self.vram_gb < 28.0)
            or (self.model_size_b >= 7.0 and self.vram_gb < 20.0)
        )
        self.use_qlora = use_qlora

        if use_qlora:
            from transformers import BitsAndBytesConfig

            threshold = (
                72.0
                if self.model_size_b >= 20.0
                else (28.0 if self.model_size_b >= 8.0 else 20.0)
            )
            print(
                f"[GPU Engine] VRAM {self.vram_gb:.1f} GiB < {threshold:.0f} GiB for "
                f"{self.model_size_b:g}B model -> enabling 4-bit NF4 QLoRA.",
                flush=True,
            )
            load_kwargs["quantization_config"] = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_use_double_quant=True,
                bnb_4bit_compute_dtype=self.amp_dtype,
            )
            load_kwargs["device_map"] = {"": 0}
            model_dtype = None
        else:
            model_dtype = torch.bfloat16 if self.has_hw_bf16 else torch.float32

        base_model = self._load_base_model(
            AutoModelForCausalLM, transformers, model_name, load_kwargs, model_dtype
        )
        if "device_map" not in load_kwargs:
            base_model = base_model.to(self.device)

        cfg = base_model.config
        text_cfg = getattr(cfg, "text_config", None)
        self.vocab_size = int(
            getattr(cfg, "vocab_size", None)
            or getattr(text_cfg, "vocab_size", None)
            or len(self.tokenizer)
        )

        lora_cfg = LoraConfig(
            r=lora_r,
            lora_alpha=lora_r * 2,
            lora_dropout=0.05,
            target_modules=[
                "q_proj",
                "k_proj",
                "v_proj",
                "o_proj",
                "gate_proj",
                "up_proj",
                "down_proj",
            ],
            task_type="CAUSAL_LM",
        )
        self.model = get_peft_model(base_model, lora_cfg)
        self.model.eval()

        trainable_params = [p for p in self.model.parameters() if p.requires_grad]
        num_trainable = sum(p.numel() for p in trainable_params)
        self.optimizer = torch.optim.AdamW(trainable_params, lr=float(lr), weight_decay=0.01)
        self.scaler = torch.amp.GradScaler(
            "cuda", enabled=(self.device == "cuda" and not self.has_hw_bf16)
        )

        alloc_gb = torch.cuda.memory_allocated(0) / (1024**3) if self.device == "cuda" else 0.0
        print(
            f"[GPU Engine] Ready | Trainable LoRA params: {num_trainable / 1e6:.2f}M | "
            f"Vocab: {self.vocab_size} | QLoRA: {self.use_qlora} | "
            f"Allocated VRAM: {alloc_gb:.2f}/{self.vram_gb:.1f} GiB",
            flush=True,
        )

    def info(self) -> dict[str, Any]:
        torch = self._torch
        return {
            "mode": "local-gpu",
            "model_name": self.model_name,
            "gpu_name": self.gpu_name,
            "vram_gb": round(self.vram_gb, 2),
            "hw_bf16": self.has_hw_bf16,
            "use_qlora": self.use_qlora,
            "vocab_size": self.vocab_size,
            "enable_thinking": self.enable_thinking,
            "lr": float(self.optimizer.param_groups[0]["lr"]),
            "allocated_gb": round(torch.cuda.memory_allocated(0) / (1024**3), 2)
            if self.device == "cuda"
            else 0.0,
        }

    def set_lr(self, lr: float) -> float:
        lr_val = float(lr)
        for group in self.optimizer.param_groups:
            group["lr"] = lr_val
        return lr_val

    def save_adapter(self, save_dir: str | Path) -> dict[str, Any]:
        save_path = Path(save_dir)
        save_path.mkdir(parents=True, exist_ok=True)
        self.model.save_pretrained(str(save_path))
        self.tokenizer.save_pretrained(str(save_path))
        return {"save_dir": str(save_path), "files": sorted(os.listdir(save_path))}

    def generate_actions(
        self,
        conversations: list[list[dict[str, str]]],
        max_new_tokens: int = 1024,
        temperature: float = 0.85,
        greedy: bool = False,
        max_batch_size: int = 48,
    ) -> dict[str, Any]:
        """Batched multi-turn generation with automatic OOM chunk-halving."""
        torch = self._torch
        t0 = time.perf_counter()
        if not conversations:
            return {
                "replies": [],
                "gen_token_counts": [],
                "truncated_flags": [],
                "gpu_gen_sec": 0.0,
                "effective_batch_size": 0,
            }

        prompts = [
            self._apply_chat_template(conv, tokenize=False, add_generation_prompt=True)
            for conv in conversations
        ]
        self.tokenizer.padding_side = "left"
        self.model.gradient_checkpointing_disable()
        self.model.eval()
        eos_token_id = (
            getattr(self.model.generation_config, "eos_token_id", None)
            or self.tokenizer.eos_token_id
        )
        gen_kwargs: dict[str, Any] = {
            "max_new_tokens": max_new_tokens,
            "use_cache": True,
            "pad_token_id": self.tokenizer.pad_token_id,
            "eos_token_id": eos_token_id,
        }
        if greedy:
            gen_kwargs["do_sample"] = False
        else:
            gen_kwargs.update({"do_sample": True, "temperature": temperature, "top_p": 0.95})

        chunk_bs = max(1, min(int(max_batch_size), len(prompts)))
        replies: list[str] = []
        gen_token_counts: list[int] = []
        truncated_flags: list[bool] = []
        idx = 0
        while idx < len(prompts):
            sub_prompts = prompts[idx : idx + chunk_bs]
            inputs = None
            out_ids = None
            try:
                inputs = self.tokenizer(sub_prompts, return_tensors="pt", padding=True).to(
                    self.device
                )
                prompt_len = inputs.input_ids.shape[1]
                with (
                    torch.no_grad(),
                    torch.amp.autocast(
                        "cuda", dtype=self.amp_dtype, enabled=(self.device == "cuda")
                    ),
                ):
                    out_ids = self.model.generate(**inputs, **gen_kwargs)
                for i in range(len(sub_prompts)):
                    seq = out_ids[i, prompt_len:]
                    non_pad = int((seq != self.tokenizer.pad_token_id).sum().item())
                    gen_token_counts.append(non_pad)
                    truncated_flags.append(bool(non_pad >= max_new_tokens))
                    replies.append(self.tokenizer.decode(seq, skip_special_tokens=True))
                del inputs, out_ids
                idx += len(sub_prompts)
            except torch.cuda.OutOfMemoryError:
                del inputs, out_ids
                gc.collect()
                if self.device == "cuda":
                    torch.cuda.empty_cache()
                if chunk_bs <= 1:
                    raise
                chunk_bs = max(1, chunk_bs // 2)
                print(
                    f"[GPU Engine] generate_actions OOM -> halving chunk_bs to {chunk_bs}",
                    flush=True,
                )

        if self.device == "cuda" and (self.model_size_b >= 20.0 or len(prompts) >= 16):
            torch.cuda.empty_cache()

        return {
            "replies": replies,
            "gen_token_counts": gen_token_counts,
            "truncated_flags": truncated_flags,
            "gpu_gen_sec": time.perf_counter() - t0,
            "effective_batch_size": chunk_bs,
        }

    def _forward_logps(self, input_ids: Any, attn_mask: Any) -> Any:
        torch = self._torch
        F = self._F
        with torch.amp.autocast("cuda", dtype=self.amp_dtype, enabled=(self.device == "cuda")):
            logits = self.model(input_ids=input_ids, attention_mask=attn_mask, use_cache=False).logits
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
        """Multi-task Clipped Grouped-GRPO update (`micro_bs=1`).

        Normalizes advantages within each task group, caches reference and old policy
        token log-probabilities on CPU, and accumulates gradients across `mini_batch_size`
        trajectories per optimizer step.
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
            for (ids, amask), a in zip(encoded, advs):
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
                    surr1 = ratio * adv_t
                    surr2 = clipped_ratio * adv_t
                    pg_obj = torch.minimum(surr1, surr2)

                    kl_diff = (ref_t - new_t).clamp(-10.0, 10.0)
                    per_token_kl = torch.exp(kl_diff) - kl_diff - 1.0
                    per_token_loss = -(pg_obj - kl_beta * per_token_kl)

                    denom = act_t.sum(dim=1).clamp(min=1.0)
                    item_loss = ((per_token_loss * act_t).sum(dim=1) / denom).mean() / mb_n
                    item_kl = ((per_token_kl.detach() * act_t).sum(dim=1) / denom).mean().item() / mb_n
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
