"""Unit tests for Config Confessions (`cfg`)."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
BASE_DIR = TESTS_DIR.parent

if (BASE_DIR / "src" / "cfg.py").is_file():
    SCRIPTS_DIR = BASE_DIR / "src"
elif (BASE_DIR / "config-confessions" / "scripts" / "cfg.py").is_file():
    SCRIPTS_DIR = BASE_DIR / "config-confessions" / "scripts"
else:
    SCRIPTS_DIR = BASE_DIR / "skills" / "cfg" / "scripts"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import cfg  # noqa: E402
from engine.parsers import parse_config_file  # noqa: E402
from engine.perturb_check import run_perturbation_check  # noqa: E402
from engine.smoke_tracer import run_smoke_trace  # noqa: E402

EXAMPLES_DIR = BASE_DIR / "examples"
PLACEBO_DIR = EXAMPLES_DIR / "placebo-trainer"
CLEAN_DIR = EXAMPLES_DIR / "clean_trainer"


class ConfigConfessionsTests(unittest.TestCase):
    def test_parsers_yaml_json_toml_ini_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            yaml_p = t / "c.yaml"
            yaml_p.write_text(
                "training:\n  lr: 0.001\n  epochs: 5\napi_key: supersecret_value_123\nauth_token: tok_999\n"
                "client_secret: sec_xyz\ndb_password: pw_abc\n",
                encoding="utf-8",
            )
            parsed = parse_config_file(yaml_p)
            self.assertEqual(parsed.entries["training.lr"].value, 0.001)
            self.assertEqual(parsed.entries["training.epochs"].value, 5)
            for sk in ("api_key", "auth_token", "client_secret", "db_password"):
                self.assertTrue(parsed.entries[sk].is_secret)
                self.assertEqual(parsed.entries[sk].display_value, "***REDACTED***")

            json_p = t / "c.json"
            json_p.write_text(json.dumps({"lr": 0.01, "service_token": "secret_tok"}), encoding="utf-8")
            pj = parse_config_file(json_p)
            self.assertEqual(pj.entries["lr"].value, 0.01)
            self.assertEqual(pj.entries["service_token"].display_value, "***REDACTED***")

            toml_p = t / "c.toml"
            toml_p.write_text('[train]\nepochs = 10\nwebhook_secret = "hidden_val"\n', encoding="utf-8")
            pt = parse_config_file(toml_p)
            self.assertEqual(pt.entries["train.epochs"].value, 10)
            self.assertEqual(pt.entries["train.webhook_secret"].display_value, "***REDACTED***")

            ini_p = t / "c.ini"
            ini_p.write_text("[model]\nlayers = 6\nadmin_password = hunter2\n", encoding="utf-8")
            pi = parse_config_file(ini_p)
            self.assertEqual(pi.entries["model.layers"].value, 6)
            self.assertEqual(pi.entries["model.admin_password"].display_value, "***REDACTED***")

    def test_clean_trainer_scores_100(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "clean.json"
            rc = cfg.main(
                [
                    "audit",
                    "--config-file",
                    str(CLEAN_DIR / "experiment.yaml"),
                    "--entry",
                    str(CLEAN_DIR / "train.py"),
                    "--format",
                    "json",
                    "--output",
                    str(out_json),
                    "--fail-on-dead",
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["wiring_fidelity_score"], 100)
            self.assertEqual(data["verdict"], "Under Oath")
            self.assertEqual(len(data["findings"]), 0)
            self.assertEqual(data["status_counts"]["PASS"], 5)

    def test_clean_trainer_trace_and_perturb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "clean_perturb.json"
            rc = cfg.main(
                [
                    "perturb",
                    "--config-file",
                    str(CLEAN_DIR / "experiment.yaml"),
                    "--entry",
                    str(CLEAN_DIR / "train.py"),
                    "--smoke-cmd",
                    "python train.py --config experiment.yaml",
                    "--keys",
                    "learning_rate,epochs",
                    "--format",
                    "json",
                    "--output",
                    str(out_json),
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["wiring_fidelity_score"], 100)
            by_key = {row["key"]: row for row in data["lineage"]}
            self.assertEqual(by_key["learning_rate"]["perturb_status"], "BEHAVIOR_VERIFIED")
            self.assertEqual(by_key["epochs"]["perturb_status"], "BEHAVIOR_VERIFIED")
            self.assertEqual(by_key["learning_rate"]["smoke_status"], "BEHAVIOR_VERIFIED")

    def test_placebo_trainer_catches_all_four_lies_and_fail_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "placebo.json"
            rc = cfg.main(
                [
                    "audit",
                    "--config-file",
                    str(PLACEBO_DIR / "experiment.yaml"),
                    "--entry",
                    str(PLACEBO_DIR / "train.py"),
                    "--format",
                    "json",
                    "--output",
                    str(out_json),
                    "--fail-on-dead",
                ]
            )
            self.assertEqual(rc, 1)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            kinds = {f["kind"] for f in data["findings"]}
            self.assertIn("SHADOWED_KEY", kinds)
            self.assertIn("TYPO_SUSPECT", kinds)
            self.assertIn("DEAD_KEY", kinds)
            self.assertIn("DEFAULT_CLASH", kinds)
            self.assertLess(data["wiring_fidelity_score"], 50)

    def test_default_clash_reported_per_subcommand_and_group(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "exp.yaml").write_text("lr: 0.001\nbatch_size: 64\nepochs: 5\nverbose: false\n", encoding="utf-8")
            (proj / "main.py").write_text(
                "import argparse\n"
                "\n"
                "parser = argparse.ArgumentParser()\n"
                "parser.add_argument('--config', default=None)\n"
                "sub = parser.add_subparsers(dest='command')\n"
                "train = sub.add_parser('train')\n"
                "train.add_argument('--lr', type=float, default=0.01)\n"
                "train.add_argument('--batch-size', type=int, default=64)\n"
                "evalp = sub.add_parser('eval')\n"
                "evalp.add_argument('--batch-size', type=int, default=32)\n"
                "evalp.set_defaults(epochs=1)\n"
                "mode = train.add_mutually_exclusive_group()\n"
                "mode.add_argument('--verbose', action='store_true', default=True)\n"
                "mode.add_argument('--quiet', action='store_true')\n"
                "args = parser.parse_args()\n"
                "print(args.lr, args.batch_size, args.epochs, args.verbose)\n",
                encoding="utf-8",
            )
            out_json = proj / "out.json"
            cfg.main(
                [
                    "audit",
                    "--config-file",
                    str(proj / "exp.yaml"),
                    "--entry",
                    str(proj / "main.py"),
                    "--format",
                    "json",
                    "--output",
                    str(out_json),
                ]
            )
            data = json.loads(out_json.read_text(encoding="utf-8"))
            clashes = {f["key"]: f for f in data["findings"] if f["kind"] == "DEFAULT_CLASH"}

            # train's --batch-size matches the config; only eval's default of 32 clashes
            self.assertIn("subcommand 'eval'", clashes["batch_size"]["title"])
            self.assertEqual(clashes["batch_size"]["line"], 10)
            self.assertEqual(
                sum(1 for f in data["findings"] if f["kind"] == "DEFAULT_CLASH" and f["key"] == "batch_size"), 1
            )
            self.assertIn("subcommand 'train'", clashes["lr"]["title"])
            # Subparser set_defaults() counts as a default
            self.assertIn("set_defaults(epochs=1)", clashes["epochs"]["message"])
            self.assertIn("subcommand 'eval'", clashes["epochs"]["message"])
            # Flags inside a mutually exclusive group keep their subcommand and group
            self.assertIn("subcommand 'train', mutually exclusive group", clashes["verbose"]["title"])

            by_key = {p["key"]: p for p in data["lineage"]}
            self.assertEqual(by_key["batch_size"]["cli_flag"], "--batch-size [subcommand 'train']; --batch-size [subcommand 'eval']")

    def test_reused_parser_names_do_not_cross_functions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "exp.yaml").write_text("lr: 0.001\nepochs: 5\n", encoding="utf-8")
            (proj / "main.py").write_text(
                "import argparse\n"
                "\n"
                "def add_train(sub):\n"
                "    p = sub.add_parser('train')\n"
                "    p.add_argument('--lr', type=float, default=0.01)\n"
                "\n"
                "def add_eval(sub):\n"
                "    p = sub.add_parser('eval')\n"
                "    p.add_argument('--epochs', type=int, default=1)\n"
                "\n"
                "def build_train():\n"
                "    parser = argparse.ArgumentParser()\n"
                "    sub = parser.add_subparsers()\n"
                "    p = sub.add_parser('train')\n"
                "    p.add_argument('--lr', type=float, default=0.01)\n"
                "\n"
                "def build_eval():\n"
                "    parser = argparse.ArgumentParser()\n"
                "    sub = parser.add_subparsers()\n"
                "    p = sub.add_parser('eval')\n"
                "    p.add_argument('--epochs', type=int, default=1)\n",
                encoding="utf-8",
            )
            out_json = proj / "out.json"
            cfg.main(["audit", "--config-file", str(proj / "exp.yaml"), "--entry", str(proj / "main.py"),
                      "--format", "json", "--output", str(out_json)])
            data = json.loads(out_json.read_text(encoding="utf-8"))
            titles = [f["title"] for f in data["findings"] if f["kind"] == "DEFAULT_CLASH" and f["key"] == "lr"]

            self.assertTrue(titles)
            for title in titles:
                self.assertNotIn("subcommand 'eval'", title)
            self.assertTrue(any("subcommand 'train'" in t for t in titles))

    def test_smoke_tracer_distinguishes_observed_vs_unobserved(self) -> None:
        res = run_smoke_trace(PLACEBO_DIR, "python train.py --config experiment.yaml", timeout=15.0)
        self.assertTrue(res.ran)
        self.assertEqual(res.returncode, 0)
        self.assertIn("learning_rate", res.observed_sites)
        self.assertIn("epochs", res.observed_sites)
        self.assertNotIn("dropout", res.observed_sites)

    def test_perturb_non_mutation_of_original_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            shutil.copytree(PLACEBO_DIR, proj)
            yaml_before = (proj / "experiment.yaml").read_bytes()
            train_before = (proj / "train.py").read_bytes()
            model_before = (proj / "model.py").read_bytes()

            parsed = parse_config_file(proj / "experiment.yaml")
            summary = run_perturbation_check(
                proj,
                parsed,
                "python train.py --config experiment.yaml",
                keys=["learning_rate", "epochs", "dropout"],
                timeout=15.0,
            )
            self.assertTrue(summary.ran)
            outcomes = {o.key: o.status for o in summary.outcomes}
            self.assertEqual(outcomes["learning_rate"], "PLACEBO_NO_EFFECT")
            self.assertEqual(outcomes["dropout"], "PLACEBO_NO_EFFECT")
            self.assertEqual(outcomes["epochs"], "BEHAVIOR_VERIFIED")

            self.assertEqual((proj / "experiment.yaml").read_bytes(), yaml_before)
            self.assertEqual((proj / "train.py").read_bytes(), train_before)
            self.assertEqual((proj / "model.py").read_bytes(), model_before)

    def test_secret_redacted_in_all_output_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "secproj"
            proj.mkdir()
            secret_val = "TOP_SECRET_VALUE_SHOULD_NOT_LEAK_9988"
            (proj / "experiment.yaml").write_text(
                f"epochs: 2\napi_key: {secret_val}\n",
                encoding="utf-8",
            )
            (proj / "train.py").write_text(
                "import argparse\nfrom pathlib import Path\n"
                "def main():\n"
                "    cfg = {'epochs': 2}\n"
                "    print(cfg['epochs'])\n"
                "if __name__ == '__main__':\n    main()\n",
                encoding="utf-8",
            )
            for fmt in ("terminal", "json", "markdown", "html", "sarif"):
                out_file = Path(tmp) / f"report.{fmt}"
                rc = cfg.main(
                    [
                        "audit",
                        str(proj),
                        "--format",
                        fmt,
                        "--output",
                        str(out_file),
                    ]
                )
                self.assertEqual(rc, 0)
                content = out_file.read_text(encoding="utf-8")
                self.assertNotIn(secret_val, content, f"Secret leaked in {fmt} output!")
                self.assertIn("***REDACTED***", content)

    def test_timeout_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "slowproj"
            proj.mkdir()
            (proj / "experiment.yaml").write_text("epochs: 2\n", encoding="utf-8")
            (proj / "train.py").write_text(
                "import time\ntime.sleep(3)\nprint('done')\n",
                encoding="utf-8",
            )
            smoke = run_smoke_trace(proj, "python train.py", timeout=0.25)
            self.assertTrue(smoke.timed_out)

            parsed = parse_config_file(proj / "experiment.yaml")
            pert = run_perturbation_check(proj, parsed, "python train.py", keys=["epochs"], timeout=0.25)
            self.assertFalse(pert.baseline_ok)

    def test_dry_run_never_writes_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "should_not_exist.html"
            rc = cfg.main(
                [
                    "audit",
                    "--config-file",
                    str(CLEAN_DIR / "experiment.yaml"),
                    "--entry",
                    str(CLEAN_DIR / "train.py"),
                    "--format",
                    "html",
                    "--output",
                    str(out_file),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertFalse(out_file.exists())

            ws = Path(tmp) / "ws"
            ws.mkdir()
            rc2 = cfg.main(["install-host", "claude", "--workspace", str(ws), "--dry-run"])
            self.assertEqual(rc2, 0)
            self.assertFalse((ws / ".claude" / "skills" / "cfg").exists())

    def test_cli_subcommands_and_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cfg_json = t / "cfg.json"
            cfg_json.write_text(json.dumps({"format": "json", "quiet": True}), encoding="utf-8")
            out_p = t / "schema.json"

            self.assertEqual(cfg.main(["doctor", "--format", "json"]), 0)
            self.assertEqual(cfg.main(["--config", str(cfg_json), "demo", "--quiet"]), 0)
            self.assertEqual(
                cfg.main(
                    [
                        "schema-gen",
                        "--config-file",
                        str(PLACEBO_DIR / "experiment.yaml"),
                        "--entry",
                        str(PLACEBO_DIR / "train.py"),
                        "--format",
                        "json",
                        "--output",
                        str(out_p),
                    ]
                ),
                0,
            )
            schema_data = json.loads(out_p.read_text(encoding="utf-8"))
            self.assertIn("class ExperimentConfig", schema_data["dataclass"])
            self.assertIn("extra=\"forbid\"", schema_data["pydantic"])
            self.assertIn("warmup_steps", schema_data["repair_diff"])

            # Verify --version and --help exit cleanly
            with self.assertRaises(SystemExit) as ctx_v:
                cfg.main(["--version"])
            self.assertEqual(ctx_v.exception.code, 0)

            with self.assertRaises(SystemExit) as ctx_h:
                cfg.main(["--help"])
            self.assertEqual(ctx_h.exception.code, 0)

            # Verify install-host writes skill cleanly
            ws = t / "host_ws"
            ws.mkdir()
            self.assertEqual(cfg.main(["install-host", "antigravity", "--workspace", str(ws)]), 0)
            self.assertTrue((ws / ".agents" / "skills" / "cfg" / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
