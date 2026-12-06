# Config Wiring Patterns & Classification Rules

Config Confessions maps every parameter across four checkpoints:

```text
Config File -> CLI Flag (argparse) -> Python AST Read Sites -> Runtime Wiretap & Perturbation
```

## Static Classifications

| Finding Kind | Rule ID | Status | Meaning |
| --- | --- | --- | --- |
| `DEAD_KEY` | `CFG-DEAD-001` | `FAIL` | Declared in config file, zero AST read sites in entrypoint or local imports. |
| `GHOST_KEY` | `CFG-GHOST-001` | `WARNING` | Read in Python (`cfg["x"]`, `cfg.get("x")`, `args.x`), never declared in config. |
| `TYPO_SUSPECT` | `CFG-TYPO-001` | `FAIL` | Undeclared read key matches a dead config key within Levenshtein edit distance `<= 2`. |
| `DEFAULT_CLASH` | `CFG-CLASH-001..003` | `WARNING` | Config value disagrees with `argparse` default, `dataclass`/`BaseModel` default, or `.get()` fallback. |
| `SHADOWED_KEY` | `CFG-SHADOW-001` | `FAIL` | Config value is read into a variable or dict entry, then unconditionally overwritten by a hardcoded constant. |

## Runtime & Perturbation Classifications

| Classification | Status | Meaning |
| --- | --- | --- |
| `OBSERVED_READ` | `PASS` (if static clean) | Runtime wiretap recorded a read at `file:line` during `--smoke-cmd`. |
| `UNOBSERVED` | `UNKNOWN` | Static read exists, but `--smoke-cmd` did not execute that branch. |
| `BEHAVIOR_VERIFIED` | `PASS` | Perturbing the key in an isolated temp copy changed stdout, logs, artifacts, or exit code. |
| `PLACEBO_NO_EFFECT` | `FAIL` | Perturbing the key produced identical stdout, logs, and artifacts. |
| `NOT_RUN` | `NOT_RUN` | Optional runtime trace or perturbation check was not requested. |
