---
name: cfg
description: "Audit config-to-code wiring for dead YAML/JSON/TOML/INI keys, typo suspects, default clashes, and hardcoded shadowing. Run opt-in bounded runtime traces and single-key perturbation checks, and generate strict dataclass/Pydantic schemas plus non-mutating repair diffs (/cfg)."
---

# Config Confessions (`/cfg`)

*Your YAML made promises your Python never kept.*

Config Confessions interrogates configuration files against Python codebases to find every declared hyperparameter or setting that is silently ignored, misspelled, overridden by a hardcoded constant, or clobbered by a CLI default.

## Short Command and Host Syntax

- **Terminal CLI**: `cfg --help` (or `python <skill-dir>/scripts/cfg.py --help`)
- **Antigravity**: `/cfg`
- **Claude**: `/config-confessions:cfg`
- **ChatGPT / Codex**: Mention `Config Confessions` or `$cfg` with the target repository or `--config-file` and `--entry`

## Four-Stage Interrogation Workflow

### 1. Parse Config Safely & Run Static AST Wiring Audit
Run the zero-dependency static auditor across the config file (`YAML`, `JSON`, `TOML`, `INI`) and the Python entrypoint plus local imports:

```shell
python <skill-dir>/scripts/cfg.py audit --config-file experiment.yaml --entry train.py --verbose
```

Or auto-discover config and entrypoint in a project folder:

```shell
python <skill-dir>/scripts/cfg.py audit ./path/to/project --format json
python <skill-dir>/scripts/cfg.py audit ./path/to/project --format sarif --output cfg.sarif --fail-on-dead
```

Consult `references/wiring-patterns.md` for how `DEAD_KEY`, `GHOST_KEY`, `TYPO_SUSPECT`, `DEFAULT_CLASH`, and `SHADOWED_KEY` are classified. Secret values (`*key*`, `*token*`, `*secret*`, `*password*`) are automatically redacted in every output format.

### 2. Optional Bounded Runtime Wiretap (`trace`)
Run a short command inside an isolated temporary workspace to verify which keys are actually read at runtime and at which `file:line`:

```shell
python <skill-dir>/scripts/cfg.py trace --config-file experiment.yaml --entry train.py --smoke-cmd "python train.py --config experiment.yaml" --timeout 15
```

This distinguishes `OBSERVED_READ` from `UNOBSERVED` (`UNKNOWN`) without mutating any original workspace file.

### 3. Optional Single-Key Perturbation Polygraph (`perturb`)
Verify whether changing each non-secret key in an isolated temp copy actually alters stdout, logs, metrics, or exit code:

```shell
python <skill-dir>/scripts/cfg.py perturb --config-file experiment.yaml --entry train.py --smoke-cmd "python train.py --config experiment.yaml" --keys learning_rate,dropout,epochs
```

Keys that produce measurable deltas earn `BEHAVIOR_VERIFIED` (`PASS`); keys that produce zero delta are flagged as `PLACEBO_NO_EFFECT` (`FAIL`). Consult `references/precedence-guide.md` when resolving CLI vs env vs config clashes.

### 4. Generate Strict Schema & Non-Mutating Repair Diff (`schema-gen` / HTML Board)
Generate strict `dataclass` and `Pydantic` (`extra="forbid"`) schemas plus unified repair diffs without editing user files:

```shell
python <skill-dir>/scripts/cfg.py schema-gen --config-file experiment.yaml --entry train.py
python <skill-dir>/scripts/cfg.py audit --config-file experiment.yaml --entry train.py --format html --output lineage-board.html
```

See `references/worked-example.md` for a complete before-and-after confession and repair walkthrough.

## Offline Demo

Run the bundled placebo trainer interrogation anytime with zero setup:

```shell
python <skill-dir>/scripts/cfg.py demo --verbose
```
