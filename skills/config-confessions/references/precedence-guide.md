# Precedence & Secret Handling Guide

## Recommended Parameter Precedence

To prevent `DEFAULT_CLASH` bugs where an `argparse` default silently overwrites a YAML/JSON/TOML value:

1. **CLI flags explicitly passed by the user** (`default=None` in `argparse` so unset flags do not clobber config files).
2. **Environment overrides** (`os.getenv(...)` for secrets and deployment targets).
3. **Config file values** (`experiment.yaml`, `config.toml`, `config.json`) validated through a strict schema (`extra="forbid"`).
4. **Canonical schema defaults** declared in one `dataclass` or `BaseModel` class.

### Safe `argparse` Merge Pattern

```python
parser.add_argument("--batch-size", type=int, default=None)
args = parser.parse_args()
batch_size = args.batch_size if args.batch_size is not None else cfg.batch_size
```

## Secret Redaction

Any key whose name or dot-path segment matches `*key*`, `*token*`, `*secret*`, or `*password*` is masked as `***REDACTED***` across terminal, JSON, Markdown, SARIF, and HTML reports, and is automatically skipped during `cfg perturb`.
