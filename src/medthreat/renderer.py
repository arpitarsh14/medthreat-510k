"""Artifact renderers: Mermaid DFD, FDA 510(k) Markdown summary, and CSV risk register."""

from __future__ import annotations

import csv
import io

from .engine import ThreatItem


def render_mermaid_dfd(model: dict) -> str:
    boundaries: dict[str, list[dict]] = {}
    for comp in model.get("components", []):
        boundaries.setdefault(comp["trust_boundary"], []).append(comp)

    lines = ["flowchart LR"]
    for idx, (bname, comps) in enumerate(boundaries.items(), start=1):
        lines.append(f'    subgraph TB{idx}["Trust Boundary: {bname}"]')
        for c in comps:
            shape_open, shape_close = ("[", "]") if c.get("kind") == "process" else ("([", "])")
            lines.append(f'        {c["id"]}{shape_open}"{c["name"]}"{shape_close}')
        lines.append("    end")

    for flow in model.get("data_flows", []):
        label = f"{flow['id']}: {flow['protocol']} ({flow.get('data_type', 'data')})"
        if not flow.get("encrypted", False):
            label += " [UNENC]"
        lines.append(f'    {flow["source"]} -->|"{label}"| {flow["destination"]}')
    return "\n".join(lines)


def render_submission_markdown(model: dict, threats: list[ThreatItem]) -> str:
    stride_counts: dict[str, int] = {}
    initial_counts: dict[str, int] = {"UNACCEPTABLE": 0, "ALARP": 0, "ACCEPTABLE": 0}
    for t in threats:
        stride_counts[t.stride] = stride_counts.get(t.stride, 0) + 1
        initial_counts[t.initial_risk] = initial_counts.get(t.initial_risk, 0) + 1

    dfd = render_mermaid_dfd(model)
    lines = [
        f"# FDA 510(k) Premarket Cybersecurity Threat Model — {model['system_name']}",
        "",
        f"- **Device Class:** {model.get('device_class', 'Class II / III')}",
        f"- **Standards Referenced:** AAMI TIR57, ANSI/AAMI SW96, ISO 14971, IEC 62304, IEC 62443-4-2, FDA Section 524B",
        f"- **Total Identified Threats:** **{len(threats)}** "
        f"(Unacceptable: {initial_counts['UNACCEPTABLE']}, ALARP: {initial_counts['ALARP']}, Acceptable: {initial_counts['ACCEPTABLE']})",
        "",
        "## System Architecture & Trust Boundary Data Flow Diagram (DFD)",
        "",
        "```mermaid",
        dfd,
        "```",
        "",
        "## STRIDE Threat Distribution",
        "",
        "```mermaid",
        "pie showData",
        "    title Threats by STRIDE Category",
    ]
    for cat, cnt in sorted(stride_counts.items()):
        lines.append(f'    "{cat}" : {cnt}')
    lines.extend(
        [
            "```",
            "",
            "## ISO 14971 / AAMI TIR57 Traceability Matrix",
            "",
            "| ID | STRIDE | Element | Threat | CWE | Initial Risk | Control ID | Verification Test | Residual |",
            "| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :---: |",
        ]
    )
    for t in threats:
        lines.append(
            f"| `{t.threat_id}` | {t.stride} | {t.element} | {t.title} | `{t.cwe}` | "
            f"**{t.initial_risk}** | `{t.control_id}` | `{t.verification_test.split(':')[0]}` | `{t.residual_risk}` |"
        )

    lines.extend(["", "## Detailed Risk Controls & Verification Criteria", ""])
    for t in threats:
        lines.extend(
            [
                f"### `{t.threat_id}` — {t.title}",
                f"- **STRIDE / Mapping:** {t.stride} | `{t.cwe}` | `{t.capec}` | `{t.iec62443}` | {t.fda_ref}",
                f"- **Trust Boundary & Asset:** {t.trust_boundary} — `{t.asset}`",
                f"- **ISO 14971 Safety Hazard:** {t.safety_hazard} *(Severity: {t.severity}, Likelihood: {t.likelihood} → **{t.initial_risk}**)*",
                f"- **Required Control (`{t.control_id}`):** {t.control_description}",
                f"- **Verification:** {t.verification_test} *(Post-Mitigation Residual: **{t.residual_risk}**)*",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def render_risk_register_csv(threats: list[ThreatItem]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Threat ID",
            "STRIDE",
            "Title",
            "Element",
            "Trust Boundary",
            "Asset",
            "CWE",
            "CAPEC",
            "IEC 62443",
            "FDA Ref",
            "ISO 14971 Safety Hazard",
            "Severity",
            "Likelihood",
            "Initial Risk",
            "Control ID",
            "Control Description",
            "Verification Test",
            "Residual Risk",
        ]
    )
    for t in threats:
        writer.writerow(
            [
                t.threat_id,
                t.stride,
                t.title,
                t.element,
                t.trust_boundary,
                t.asset,
                t.cwe,
                t.capec,
                t.iec62443,
                t.fda_ref,
                t.safety_hazard,
                t.severity,
                t.likelihood,
                t.initial_risk,
                t.control_id,
                t.control_description,
                t.verification_test,
                t.residual_risk,
            ]
        )
    return buf.getvalue()
