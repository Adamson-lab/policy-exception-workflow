import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from exceptionflow import demo  # noqa: E402
from exceptionflow.store import Store  # noqa: E402


class DemoTests(unittest.TestCase):
    def test_demo_covers_every_terminal_state_and_audit_is_intact(self):
        with tempfile.TemporaryDirectory() as d:
            eng = demo.run(Path(d), log=lambda *_: None)
            states = {r.state for r in eng.store.requests.values()}
            self.assertEqual(states, {"DRAFT", "IN_REVIEW", "ACTIVE", "REJECTED", "WITHDRAWN",
                                      "EXPIRED", "REVOKED", "CLOSED"})
            self.assertTrue(Store(Path(d) / "data").verify_audit()[0])

    def test_cli_gate_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            demo.run(Path(d), log=lambda *_: None)
            ok = Path(d) / "ok.json"
            bad = Path(d) / "bad.json"
            ok.write_text(json.dumps([{"policy_id": "GCP-LOC-003", "scope": "folders/ml-research/projects/p1"}]))
            bad.write_text(json.dumps([{"policy_id": "GCP-IAM-001", "scope": "projects/partner-integration-prod"}]))
            env = {"PYTHONPATH": str(ROOT / "src")}
            run = lambda f: subprocess.run([sys.executable, "-m", "exceptionflow", "--store", f"{d}/data",
                                            "--now", "2026-11-27T10:00:00Z", "gate", "--findings", str(f)],
                                           env=env, capture_output=True, text=True).returncode
            self.assertEqual(run(ok), 0)
            self.assertEqual(run(bad), 1)


if __name__ == "__main__":
    unittest.main()
