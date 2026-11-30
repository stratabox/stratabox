"""PyTorch + PEFT LoRA action-masked multi-turn GRPO engine with lazy GPU imports."""

from __future__ import annotations

import os
import re
import sys
import time
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _swe_dryrun import encode_trajectory_with_action_mask  # noqa: E402


def _infer_model_size_b(model_name: str) -> float:
    """Infer parameter count in billions from a HuggingFace repo ID (e.g. Qwen/Qwen3.5-9B -> 9.0)."""
    match = re.search(r"(?:^|[-_/])(\d+(?:\.\d+)?)B(?:[-_/]|$)", model_name, flags=re.IGNORECASE)
    return float(match.group(1)) if match else 0.0


class LocalMultiTurnGRPOEngine:
    """Action-masked multi-turn GRPO engine backed by PyTorch, Transformers, and PEFT LoRA.

    GPU libraries are imported inside `__init__` so CPU-only `--mode dry-run` executions only
    require `stratabox`.
    """

    def __init__(
        self,
        model_name: str = "Qwen/Qwen3.5-9B",
        *,
        lr: float = 1.8e-5,
        lora_r: int = 16,
        enable_thinking: bool = False,
    ) -> None:
        try:
            import torch
            import torch.nn.functional as F
            from peft import LoraConfig, get_peft_model
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except ImportError as exc:
            raise ImportError(
                "`--mode local-gpu` requires PyTorch, Transformers, and PEFT. Install them with:\n"
                "  pip install -U torch transformers peft accelerate bitsandbytes"
            ) from exc

        self._torch = torch
        self._F = F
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

        # Enable 4-bit NF4 QLoRA automatically when available VRAM cannot hold BF16 weights + 248k-vocab logits.
        load_kwargs: dict[str, Any] = {"attn_implementation": "sdpa"}
        use_qlora = self.device == "cuda" and (
            (self.model_size_b >= 8.0 and self.vram_gb < 28.0)
            or (self.model_size_b >= 7.0 and self.vram_gb < 20.0)
        )
        self.use_qlora = use_qlora

        if use_qlora:
            from transformers import BitsAndBytesConfig

            threshold = 28.0 if self.model_size_b >= 8.0 else 20.0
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

        base_model = self._load_base_model(AutoModelForCausalLM, model_name, load_kwargs, model_dtype)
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
        self.optimizer = torch.optim.AdamW(trainable_params, lr=lr, weight_decay=0.01)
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

    @staticmethod
    def _load_base_model(
        causal_cls: Any,
        model_name: str,
        load_kwargs: dict[str, Any],
        model_dtype: Any,
    ) -> Any:
        def _attempt(cls: Any, kwargs: dict[str, Any]) -> Any:
            try:
                return cls.from_pretrained(model_name, **kwargs)
            except TypeError as exc:
                if "dtype" in kwargs and "dtype" in str(exc):
                    fallback_kwargs = dict(kwargs)
                    fallback_kwargs["torch_dtype"] = fallback_kwargs.pop("dtype")
                    return cls.from_pretrained(model_name, **fallback_kwargs)
                raise

        kwargs = dict(load_kwargs)
        if model_dtype is not None:
            kwargs["dtype"] = model_dtype

        try:
            return _attempt(causal_cls, kwargs)
        except ValueError as exc:
            try:
                from transformers import AutoModelForImageTextToText
            except ImportError:
                raise exc from None
            print(
                f"[GPU Engine] AutoModelForCausalLM failed for {model_name} ({exc}); "
                "falling back to AutoModelForImageTextToText.",
                flush=True,
            )
            return _attempt(AutoModelForImageTextToText, kwargs)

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

    def _apply_chat_template(
        self,
        messages: list[dict[str, str]],
        *,
        tokenize: bool,
        add_generation_prompt: bool,
    ) -> Any:
        kwargs: dict[str, Any] = {
            "tokenize": tokenize,
            "add_generation_prompt": add_generation_prompt,
        }
        if self._supports_enable_thinking is not False:
            try:
                out = self.tokenizer.apply_chat_template(
                    messages, enable_thinking=self.enable_thinking, **kwargs
                )
                self._supports_enable_thinking = True
                return out
            except TypeError:
                self._supports_enable_thinking = False
        return self.tokenizer.apply_chat_template(messages, **kwargs)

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

    def generate_actions(
        self,
        conversations: list[list[dict[str, str]]],
        max_new_tokens: int = 1024,
        temperature: float = 0.85,
        greedy: bool = False,
    ) -> dict[str, Any]:
        torch = self._torch
        t0 = time.perf_counter()
        prompts = [
            self._apply_chat_template(conv, tokenize=False, add_generation_prompt=True)
            for conv in conversations
        ]
        self.tokenizer.padding_side = "left"
        inputs = self.tokenizer(prompts, return_tensors="pt", padding=True).to(self.device)
        prompt_len = inputs.input_ids.shape[1]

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

        with torch.no_grad(), torch.amp.autocast(
            "cuda", dtype=self.amp_dtype, enabled=(self.device == "cuda")
        ):
            out_ids = self.model.generate(**inputs, **gen_kwargs)

        replies: list[str] = []
        gen_token_counts: list[int] = []
        for i in range(len(conversations)):
            seq = out_ids[i, prompt_len:]
            non_pad = (seq != self.tokenizer.pad_token_id).sum().item()
            gen_token_counts.append(int(non_pad))
            replies.append(self.tokenizer.decode(seq, skip_special_tokens=True))

        return {
            "replies": replies,
            "gen_token_counts": gen_token_counts,
            "gpu_gen_sec": time.perf_counter() - t0,
        }

    def _encode_trajectory_with_action_mask(
        self,
        messages: list[dict[str, str]],
    ) -> tuple[list[int], list[int]]:
        def _render(prefix_msgs: list[dict[str, str]], add_gen_prompt: bool) -> list[int]:
            return self._to_token_ids(
                self._apply_chat_template(
                    prefix_msgs,
                    tokenize=True,
                    add_generation_prompt=add_gen_prompt,
                )
            )

        return encode_trajectory_with_action_mask(messages, _render)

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

    def update_from_trajectories(
        self,
        trajectories: list[list[dict[str, str]]],
        rewards: list[float],
        kl_beta: float = 0.02,
    ) -> dict[str, Any]:
        """Run one action-masked GRPO update step with a base-weight KL penalty."""
        torch = self._torch
        t0 = time.perf_counter()
        r_tensor = torch.tensor(rewards, dtype=torch.float32, device=self.device)
        r_std = r_tensor.std() if r_tensor.numel() > 1 else torch.tensor(0.0, device=self.device)
        encoded = [self._encode_trajectory_with_action_mask(traj) for traj in trajectories]
        action_token_counts = [int(sum(amask)) for _, amask in encoded]

        if r_std < 1e-6:
            return {
                "skipped": True,
                "loss": 0.0,
                "kl": 0.0,
                "advantages": [0.0 for _ in rewards],
                "action_token_counts": action_token_counts,
                "gpu_update_sec": time.perf_counter() - t0,
            }

        adv_1d = (r_tensor - r_tensor.mean()) / (r_std + 1e-8)
        advantages = adv_1d.unsqueeze(1)

        max_len = min(2048, max(len(ids) for ids, _ in encoded))
        pad_id = self.tokenizer.pad_token_id

        batch_ids, batch_attn, batch_act_mask = [], [], []
        for ids, amask in encoded:
            ids = ids[:max_len]
            amask = amask[:max_len]
            pad_n = max_len - len(ids)
            batch_ids.append(ids + [pad_id] * pad_n)
            batch_attn.append([1] * len(ids) + [0] * pad_n)
            shifted_amask = amask[1:] + [0] * pad_n
            batch_act_mask.append(shifted_amask[: max_len - 1])

        input_ids = torch.tensor(batch_ids, dtype=torch.long, device=self.device)
        attn_mask = torch.tensor(batch_attn, dtype=torch.long, device=self.device)
        act_mask = torch.tensor(batch_act_mask, dtype=torch.float32, device=self.device)

        g_size = input_ids.shape[0]
        # Bound peak logit memory on 248k-vocab / >=9B models when running on <46 GiB GPUs.
        is_large_vocab_or_9b = self.vocab_size >= 200_000 or self.model_size_b >= 9.0
        if self.device == "cuda" and self.vram_gb < 26.0:
            micro_bs = 1 if max_len > 1280 else min(2, g_size)
        elif self.device == "cuda" and self.vram_gb < 46.0 and is_large_vocab_or_9b:
            micro_bs = min(2, g_size)
        else:
            micro_bs = g_size

        # Compute reference log-probabilities against frozen base weights by disabling LoRA adapters.
        self.model.eval()
        with torch.no_grad(), self.model.disable_adapter():
            if micro_bs < g_size:
                ref_chunks = [
                    self._forward_logps(
                        input_ids[s : s + micro_bs], attn_mask[s : s + micro_bs]
                    )
                    for s in range(0, g_size, micro_bs)
                ]
                ref_logps = torch.cat(ref_chunks, dim=0)
            else:
                ref_logps = self._forward_logps(input_ids, attn_mask)

        self.model.train()
        self.model.enable_input_require_grads()
        self._enable_gradient_checkpointing()

        self.optimizer.zero_grad()
        total_loss_val = 0.0
        total_kl_val = 0.0

        for start in range(0, g_size, micro_bs):
            end = min(start + micro_bs, g_size)
            weight = (end - start) / g_size
            mb_ids = input_ids[start:end]
            mb_attn = attn_mask[start:end]
            mb_act = act_mask[start:end]
            mb_ref = ref_logps[start:end]
            mb_adv = advantages[start:end]

            new_logps = self._forward_logps(mb_ids, mb_attn)
            old_logps = new_logps.detach()

            ratio = torch.exp(new_logps - old_logps)
            per_token_kl = torch.exp(mb_ref - new_logps) - (mb_ref - new_logps) - 1.0
            per_token_loss = -(ratio * mb_adv - kl_beta * per_token_kl)

            denom = mb_act.sum(dim=1).clamp(min=1.0)
            mb_loss = ((per_token_loss * mb_act).sum(dim=1) / denom).mean() * weight
            mb_kl = ((per_token_kl.detach() * mb_act).sum(dim=1) / denom).mean().item() * weight

            self.scaler.scale(mb_loss).backward()
            total_loss_val += mb_loss.item()
            total_kl_val += mb_kl

        self.scaler.unscale_(self.optimizer)
        torch.nn.utils.clip_grad_norm_(
            [p for p in self.model.parameters() if p.requires_grad], max_norm=1.0
        )
        self.scaler.step(self.optimizer)
        self.scaler.update()

        self.model.gradient_checkpointing_disable()
        self.model.eval()
        return {
            "skipped": False,
            "loss": round(total_loss_val, 5),
            "kl": round(total_kl_val, 5),
            "advantages": [round(float(x), 4) for x in adv_1d.tolist()],
            "action_token_counts": action_token_counts,
            "gpu_update_sec": time.perf_counter() - t0,
        }
