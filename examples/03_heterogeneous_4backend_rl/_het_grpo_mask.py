"""Model size parsing, base model loader, chat template, and action-mask encoding helpers."""

from __future__ import annotations

import difflib
import re
import sys
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))


def _infer_model_size_b(model_name: str) -> float:
    """Infer model parameter scale in billions from HF repo ID (e.g. Qwen/Qwen3.8-27B -> 27.0)."""
    match = re.search(r"(?:^|[-_/])(\d+(?:\.\d+)?)B(?:[-_/]|$)", model_name, flags=re.IGNORECASE)
    return float(match.group(1)) if match else 0.0


class _ModelTemplateMaskMixin:
    """Base-model loading, chat-template application, and assistant action-mask alignment."""

    tokenizer: Any
    enable_thinking: bool
    _supports_enable_thinking: bool | None

    @staticmethod
    def _load_base_model(
        causal_cls: Any,
        transformers_mod: Any,
        model_name: str,
        load_kwargs: dict[str, Any],
        model_dtype: Any,
    ) -> Any:
        """Load causal or multimodal LM (`AutoModelForCausalLM` -> `ImageTextToText` -> `MultimodalLM`)."""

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
                    print(
                        f"[GPU Engine] Falling back to {cls_name} for {model_name}...",
                        flush=True,
                    )
                return _attempt(cls_obj, kwargs)
            except (ValueError, KeyError) as exc:
                last_exc = exc
                print(f"[GPU Engine] {cls_name} failed for {model_name} ({exc})", flush=True)
                continue
        assert last_exc is not None
        raise last_exc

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

    def _encode_trajectory_with_action_mask(
        self,
        messages: list[dict[str, str]],
    ) -> tuple[list[int], list[int]]:
        """Encode a multi-turn trajectory, marking assistant action tokens with `1`."""

        def _common_prefix_len(a: list[int], b: list[int]) -> int:
            limit = min(len(a), len(b))
            k = 0
            while k < limit and a[k] == b[k]:
                k += 1
            return k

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
            if not seen_user and msg["role"] != "assistant":
                continue
            upto_ids = self._to_token_ids(
                self._apply_chat_template(
                    messages[: idx + 1], tokenize=True, add_generation_prompt=False
                )
            )
            is_action = 1 if msg["role"] == "assistant" else 0
            if not full_ids:
                full_ids = upto_ids
                action_mask = [is_action] * len(upto_ids)
                continue

            if not is_action:
                if upto_ids[: len(full_ids)] == full_ids:
                    action_mask.extend([0] * (len(upto_ids) - len(full_ids)))
                    full_ids = upto_ids
                else:
                    action_mask = _align_mask(full_ids, action_mask, upto_ids, 0)
                    full_ids = upto_ids
            else:
                prefix_ids = self._to_token_ids(
                    self._apply_chat_template(
                        messages[:idx], tokenize=True, add_generation_prompt=True
                    )
                )
                lcp = _common_prefix_len(prefix_ids, upto_ids)
                if upto_ids[: len(full_ids)] == full_ids and lcp >= len(full_ids):
                    action_mask.extend([0] * (lcp - len(full_ids)))
                    action_mask.extend([1] * (len(upto_ids) - lcp))
                    full_ids = upto_ids
                else:
                    header_mask = _align_mask(full_ids, action_mask, upto_ids[:lcp], 0)
                    action_mask = header_mask + [1] * (len(upto_ids) - lcp)
                    full_ids = upto_ids
        return full_ids, action_mask
