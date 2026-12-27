"""CLI entrypoint for medthreat-510k."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .engine import analyze_model, threats_to_dicts
from .renderer import render_risk_register_csv, render_submission_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="medthreat",
        description="Generate STRIDE + AAMI TIR57/ISO 14971 FDA 510(k) threat modeling artifacts from architecture JSON.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate Markdown submission packet, CSV risk register, and JSON.")
    gen.add_argument("model", help="Path to architecture model JSON file.")
    gen.add_argument("--output-dir", required=True, help="Directory to write generated artifacts.")

    args = parser.parse_args(argv)
    if args.command == "generate":
        model, threats = analyze_model(args.model)
        out_dir = Path(args.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        md_path = out_dir / "fda_510k_threat_model.md"
        csv_path = out_dir / "iso14971_risk_register.csv"
        json_path = out_dir / "threats.json"

        md_path.write_text(render_submission_markdown(model, threats), encoding="utf-8")
        csv_path.write_text(render_risk_register_csv(threats), encoding="utf-8")
        json_path.write_text(json.dumps({"system": model["system_name"], "threats": threats_to_dicts(threats)}, indent=2), encoding="utf-8")

        print(f"Generated {len(threats)} threat entries in {out_dir}")
        print(f"  - {md_path.name}")
        print(f"  - {csv_path.name}")
        print(f"  - {json_path.name}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
