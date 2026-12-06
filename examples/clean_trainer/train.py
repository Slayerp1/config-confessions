"""Clean trainer entrypoint with honest config wiring and non-clashing CLI overrides."""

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
    parser = argparse.ArgumentParser(description="Clean Trainer")
    parser.add_argument("--config", default="experiment.yaml")
    # Uses default=None so experiment.yaml is never silently clobbered
    parser.add_argument("--batch-size", type=int, default=None)
    args = parser.parse_args()

    cfg = load_yaml_flat(args.config)
    batch_size = int(args.batch_size if args.batch_size is not None else cfg["batch_size"])
    epochs = int(cfg["epochs"])
    summary = build_model_summary(cfg)

    loss = round(
        summary["effective_lr"] * 100.0
        + summary["effective_dropout"]
        + (summary["effective_warmup"] / 10000.0)
        + (batch_size * 0.001)
        + (1.0 / max(1, epochs)),
        6,
    )
    print(
        f"epochs={epochs} batch_size={batch_size} lr={summary['effective_lr']} "
        f"warmup={summary['effective_warmup']} dropout={summary['effective_dropout']} loss={loss}"
    )


if __name__ == "__main__":
    main()
