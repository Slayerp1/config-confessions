# Worked Example — Interrogating `placebo-trainer`

## Input Fixture (`examples/placebo-trainer/`)

`experiment.yaml` declares six keys:
- `learning_rate: 0.0003`
- `batch_size: 64`
- `warmup_steps: 500`
- `dropout: 0.25`
- `epochs: 3`
- `seed: 42`

## Findings Extracted

1. **`learning_rate` -> `SHADOWED_KEY` + `PLACEBO_NO_EFFECT` (`FAIL`)**
   - `model.py:8` reads `lr = cfg.get("learning_rate", 0.0003)` and `model.py:9` immediately overwrites `lr = 0.01`.
2. **`warmup_steps` -> `TYPO_SUSPECT` + `PLACEBO_NO_EFFECT` (`FAIL`)**
   - `model.py:12` reads `cfg.get("warmup_step", 100)` (singular), missing `warmup_steps` (plural) at edit distance 1.
3. **`dropout` -> `DEAD_KEY` + `PLACEBO_NO_EFFECT` (`FAIL`)**
   - Declared at `experiment.yaml:5`, zero AST read sites in `train.py` or `model.py`.
4. **`batch_size` -> `DEFAULT_CLASH` + `PLACEBO_NO_EFFECT` (`FAIL`)**
   - `experiment.yaml:3` sets `64`, while `train.py:29` sets `parser.add_argument("--batch-size", type=int, default=32)` and reads `args.batch_size` unconditionally.
5. **`epochs` & `seed` -> `BEHAVIOR_VERIFIED` (`PASS`)**
   - Both are read at runtime and measurably change the printed `loss`.

## Repair Checklist

1. Remove `lr = 0.01` in `model.py`.
2. Rename `"warmup_step"` to `"warmup_steps"` in `model.py`.
3. Wire `cfg["dropout"]` into `build_model_summary` (or remove `dropout` from `experiment.yaml`).
4. Set `default=None` on `--batch-size` in `train.py` and fall back to `cfg["batch_size"]`.
