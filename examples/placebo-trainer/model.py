"""Placebo model helper for Config Confessions demo fixture."""

from __future__ import annotations


def build_model_summary(cfg: dict) -> dict:
    # Reads learning_rate politely from config, then ignores it for a hardcoded constant
    lr = cfg.get("learning_rate", 0.0003)
    lr = 0.01  # TODO: restore config lr after debugging

    # Typo: reads 'warmup_step' (singular) instead of 'warmup_steps' (plural)
    warmup = cfg.get("warmup_step", 100)

    return {
        "effective_lr": lr,
        "effective_warmup": warmup,
        "dropout_active": 0.0,
    }
