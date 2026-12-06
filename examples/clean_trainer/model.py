"""Clean model helper where every declared config key genuinely takes effect."""

from __future__ import annotations


def build_model_summary(cfg: dict) -> dict:
    lr = float(cfg["learning_rate"])
    warmup = int(cfg["warmup_steps"])
    dropout = float(cfg["dropout"])
    return {
        "effective_lr": lr,
        "effective_warmup": warmup,
        "effective_dropout": dropout,
    }
