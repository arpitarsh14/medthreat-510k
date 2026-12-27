from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from medthreat.cli import main
from medthreat.engine import analyze_model
from medthreat.renderer import render_mermaid_dfd, render_risk_register_csv

ROOT = Path(__file__).resolve().parent.parent
MODEL = ROOT / "examples" / "neurostim-companion-system.json"


class TestMedthreat(unittest.TestCase):
    def test_analyze_neurostim_model_identifies_key_risks(self) -> None:
        model, threats = analyze_model(MODEL)
        self.assertEqual(model["device_class"], "Class III Connected Medical Device Ecosystem")
        self.assertGreaterEqual(len(threats), 8)
        titles = " ".join(t.title for t in threats)
        self.assertIn("Unsigned firmware", titles)
        self.assertIn("Unencrypted sensitive flow", titles)
        self.assertIn("Exposed physical debug interface", titles)
        self.assertIn("without encryption at rest", titles)

    def test_mermaid_and_csv_outputs(self) -> None:
        model, threats = analyze_model(MODEL)
        dfd = render_mermaid_dfd(model)
        self.assertIn("flowchart LR", dfd)
        self.assertIn("Trust Boundary: Patient Body", dfd)
        csv_text = render_risk_register_csv(threats)
        self.assertIn("ISO 14971 Safety Hazard", csv_text)
        self.assertIn("TM-001", csv_text)

    def test_cli_generates_all_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = main(["generate", str(MODEL), "--output-dir", tmp])
            self.assertEqual(rc, 0)
            self.assertTrue((Path(tmp) / "fda_510k_threat_model.md").exists())
            self.assertTrue((Path(tmp) / "iso14971_risk_register.csv").exists())
            self.assertTrue((Path(tmp) / "threats.json").exists())


if __name__ == "__main__":
    unittest.main()
