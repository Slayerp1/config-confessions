"""Placebo trainer entrypoint demonstrating common config wiring lies."""

from __future__ import annotations

import argparse
from pathlib import Path
from model import build_model_summary


def load_yaml_flat(path: str) -> dict:
    data: dict = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip(), v.strip()
        try:
            data[k] = int(v)
        except ValueError:
            try:
                data[k] = float(v)
            except ValueError:
                data[k] = v
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description="Placebo Trainer")
    parser.add_argument("--config", default="experiment.yaml")
    # Default clash: YAML says 64, CLI default says 32
    parser.add_argument("--batch-size", type=int, default=32)
    args = parser.parse_args()

    cfg = load_yaml_flat(args.config)
    epochs = int(cfg["epochs"])
    seed = int(cfg["seed"])
    batch_size = args.batch_size
    summary = build_model_summary(cfg)

    loss = round(1.0 / (epochs + 1) + (seed % 7) * 0.01 + batch_size * 0.0001, 6)
    print(
        f"epochs={epochs} seed={seed} batch_size={batch_size} "
        f"lr={summary['effective_lr']} warmup={summary['effective_warmup']} loss={loss}"
    )


if __name__ == "__main__":
    main()
