"""Local PyTorch + PEFT LoRA Dr.GRPO + DAPO policy engine (`LocalDAPOEngine`)."""

from __future__ import annotations

import gc
import os
import re
import time
from pathlib import Path
from typing import Any

from _f27_dapo_loss import _DAPOUpdateMixin


def _infer_model_size_b(model_name: str) -> float:
    match = re.search(r"(?:^|[-_/])(\d+(?:\.\d+)?)B(?:[-_/]|$)", model_name, flags=re.IGNORECASE)
    return float(match.group(1)) if match else 0.0


class LocalDAPOEngine(_DAPOUpdateMixin):
    """PyTorch + PEFT LoRA Dr.GRPO + DAPO engine with VRAM-adaptive BF16/QLoRA loading."""

    def __init__(
        self,
        model_name: str = "Qwen/Qwen3.8-27B",
        *,
        lr: float = 8e-6,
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

        load_kwargs: dict[str, Any] = {"attn_implementation": "sdpa"}
        use_qlora = self.device == "cuda" and (
            (self.model_size_b >= 20.0 and self.vram_gb < 72.0)
            or (self.model_size_b >= 8.0 and self.vram_gb < 28.0)
            or (self.model_size_b >= 7.0 and self.vram_gb < 20.0)
        )
        self.use_qlora = use_qlora

        if use_qlora:
            from transformers import BitsAndBytesConfig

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

        base_model = self._load_base_model(AutoModelForCausalLM, transformers, model_name, load_kwargs, model_dtype)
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
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
            task_type="CAUSAL_LM",
        )
        self.model = get_peft_model(base_model, lora_cfg)
        self.model.eval()

        trainable_params = [p for p in self.model.parameters() if p.requires_grad]
        num_trainable = sum(p.numel() for p in trainable_params)
        self.optimizer = torch.optim.AdamW(trainable_params, lr=float(lr), weight_decay=0.01)
        self.scaler = torch.amp.GradScaler("cuda", enabled=(self.device == "cuda" and not self.has_hw_bf16))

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
        transformers_mod: Any,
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

        candidates: list[tuple[str, Any]] = [("AutoModelForCausalLM", causal_cls)]
        for cls_name in ("AutoModelForImageTextToText", "AutoModelForMultimodalLM"):
            cls_obj = getattr(transformers_mod, cls_name, None)
            if cls_obj is not None:
                candidates.append((cls_name, cls_obj))

        last_exc: Exception | None = None
        for idx, (cls_name, cls_obj) in enumerate(candidates):
            try:
                if idx > 0:
                    print(f"[GPU Engine] Falling back to {cls_name} for {model_name}...", flush=True)
                return _attempt(cls_obj, kwargs)
            except (ValueError, KeyError) as exc:
                last_exc = exc
                continue
        assert last_exc is not None
        raise last_exc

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
            "allocated_gb": round(torch.cuda.memory_allocated(0) / (1024**3), 2) if self.device == "cuda" else 0.0,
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

    def snapshot_lora_state(self) -> dict[str, Any]:
        self._best_lora_cpu = {
            k: v.detach().cpu().clone() for k, v in self.model.state_dict().items() if "lora_" in k
        }
        return {"saved_tensors": len(self._best_lora_cpu)}

    def restore_lora_state(self) -> dict[str, Any]:
        snap = getattr(self, "_best_lora_cpu", None)
        if not snap:
            return {"restored": False}
        _, unexpected = self.model.load_state_dict(snap, strict=False)
        return {"restored": True, "tensors": len(snap), "unexpected": len(unexpected)}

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
                out = self.tokenizer.apply_chat_template(messages, enable_thinking=self.enable_thinking, **kwargs)
                self._supports_enable_thinking = True
                return out
            except TypeError:
                self._supports_enable_thinking = False
        return self.tokenizer.apply_chat_template(messages, **kwargs)

    def generate_actions(
        self,
        conversations: list[list[dict[str, str]]],
        max_new_tokens: int = 1536,
        temperature: float = 0.80,
        greedy: bool = False,
        max_batch_size: int = 48,
    ) -> dict[str, Any]:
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
            self._apply_chat_template(conv, tokenize=False, add_generation_prompt=True) for conv in conversations
        ]
        self.tokenizer.padding_side = "left"
        self.model.gradient_checkpointing_disable()
        self.model.eval()
        eos_token_id = getattr(self.model.generation_config, "eos_token_id", None) or self.tokenizer.eos_token_id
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
                inputs = self.tokenizer(sub_prompts, return_tensors="pt", padding=True).to(self.device)
                prompt_len = inputs.input_ids.shape[1]
                with (
                    torch.no_grad(),
                    torch.amp.autocast("cuda", dtype=self.amp_dtype, enabled=(self.device == "cuda")),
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
                print(f"[GPU Engine] generate_actions OOM -> halving chunk_bs to {chunk_bs}", flush=True)

        if self.device == "cuda" and (self.model_size_b >= 20.0 or len(prompts) >= 16):
            torch.cuda.empty_cache()

        return {
            "replies": replies,
            "gen_token_counts": gen_token_counts,
            "truncated_flags": truncated_flags,
            "gpu_gen_sec": time.perf_counter() - t0,
            "effective_batch_size": chunk_bs,
        }
