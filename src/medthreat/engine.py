"""STRIDE + Embedded/MedTech Threat Analysis & ISO 14971 Traceability Engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path


@dataclass(frozen=True)
class ThreatItem:
    threat_id: str
    stride: str
    title: str
    element: str
    trust_boundary: str
    asset: str
    cwe: str
    capec: str
    iec62443: str
    fda_ref: str
    safety_hazard: str
    severity: str  # CATASTROPHIC | CRITICAL | SERIOUS | MINOR
    likelihood: str  # HIGH | MEDIUM | LOW
    initial_risk: str  # UNACCEPTABLE | ALARP | ACCEPTABLE
    control_id: str
    control_description: str
    verification_test: str
    residual_risk: str


def _risk_rating(severity: str, likelihood: str) -> str:
    sev_idx = {"MINOR": 1, "SERIOUS": 2, "CRITICAL": 3, "CATASTROPHIC": 4}.get(severity, 2)
    lik_idx = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}.get(likelihood, 2)
    score = sev_idx * lik_idx
    if score >= 8:
        return "UNACCEPTABLE"
    if score >= 4:
        return "ALARP"
    return "ACCEPTABLE"


def analyze_model(model_path: str | Path) -> tuple[dict, list[ThreatItem]]:
    model = json.loads(Path(model_path).read_text(encoding="utf-8"))
    components = {c["id"]: c for c in model["components"]}
    threats: list[ThreatItem] = []
    idx = 1

    def add_threat(**kwargs) -> None:
        nonlocal idx
        tid = f"TM-{idx:03d}"
        idx += 1
        threats.append(ThreatItem(threat_id=tid, **kwargs))

    # 1. Analyze Data Flows across Trust Boundaries
    for flow in model.get("data_flows", []):
        src = components[flow["source"]]
        dst = components[flow["destination"]]
        crosses = src["trust_boundary"] != dst["trust_boundary"]
        boundary_label = f"{src['trust_boundary']} -> {dst['trust_boundary']}" if crosses else src["trust_boundary"]
        safety = flow.get("safety_hazard", "Indirect patient-safety or clinical workflow disruption")
        sev = flow.get("safety_severity", "SERIOUS")
        encrypted = bool(flow.get("encrypted", False))
        mutual_auth = bool(flow.get("mutual_auth", False))
        signed_payload = bool(flow.get("signed_payload", False))
        rate_limited = bool(flow.get("rate_limited", False))
        audit_logged = bool(flow.get("audit_logged", False))
        contains_phi = bool(flow.get("contains_phi", False))
        is_firmware = flow.get("data_type", "") == "firmware"
        is_control = flow.get("data_type", "") == "therapy_command"
        proto = flow.get("protocol", "unknown")

        if crosses and not encrypted and (contains_phi or is_control or is_firmware):
            add_threat(
                stride="Information Disclosure",
                title=f"Unencrypted sensitive flow over {proto} ({flow['id']})",
                element=f"{src['name']} -> {dst['name']}",
                trust_boundary=boundary_label,
                asset=flow.get("data_type", "PHI/telemetry"),
                cwe="CWE-319",
                capec="CAPEC-117",
                iec62443="SR 4.1",
                fda_ref="FDA Sec. V.B.1 (Confidentiality)",
                safety_hazard=safety,
                severity=sev,
                likelihood="HIGH",
                initial_risk=_risk_rating(sev, "HIGH"),
                control_id="CTRL-ENC-01",
                control_description=f"Enforce TLS 1.3 / AES-256-GCM transport encryption on {proto} link.",
                verification_test=f"VT-{flow['id']}-ENC: Packet capture confirms zero cleartext PHI/commands.",
                residual_risk="ACCEPTABLE",
            )

        if crosses and not mutual_auth and (is_control or is_firmware or contains_phi):
            add_threat(
                stride="Spoofing",
                title=f"Missing mutual authentication on {proto} flow ({flow['id']})",
                element=f"{src['name']} -> {dst['name']}",
                trust_boundary=boundary_label,
                asset=flow.get("data_type", "control_channel"),
                cwe="CWE-306",
                capec="CAPEC-114",
                iec62443="SR 1.2 / SR 1.5",
                fda_ref="FDA Sec. V.B.1 (Authentication)",
                safety_hazard=safety,
                severity=sev,
                likelihood="HIGH" if is_control else "MEDIUM",
                initial_risk=_risk_rating(sev, "HIGH" if is_control else "MEDIUM"),
                control_id="CTRL-AUTH-01",
                control_description="Enforce device X.509 certificate mutual authentication (mTLS / BLE pairing MITM protection).",
                verification_test=f"VT-{flow['id']}-AUTH: Rogue client without valid cert/key is rejected.",
                residual_risk="ALARP" if sev == "CATASTROPHIC" else "ACCEPTABLE",
            )

        if is_firmware and not signed_payload:
            add_threat(
                stride="Tampering",
                title=f"Unsigned firmware/OTA update payload ({flow['id']})",
                element=f"{src['name']} -> {dst['name']}",
                trust_boundary=boundary_label,
                asset="firmware_image",
                cwe="CWE-347",
                capec="CAPEC-186",
                iec62443="SR 3.4",
                fda_ref="FDA Sec. V.B.2 (Code Integrity & Authenticity)",
                safety_hazard=safety,
                severity="CATASTROPHIC",
                likelihood="HIGH",
                initial_risk=_risk_rating("CATASTROPHIC", "HIGH"),
                control_id="CTRL-SIGN-01",
                control_description="Enforce ECDSA P-256 / RSA-3072 signature verification & anti-rollback counter before flashing.",
                verification_test=f"VT-{flow['id']}-SIGN: Tampered and downgraded firmware images are rejected on boot.",
                residual_risk="ACCEPTABLE",
            )

        if is_control and not signed_payload:
            add_threat(
                stride="Tampering",
                title=f"Unauthenticated/tamperable therapy command frame ({flow['id']})",
                element=f"{src['name']} -> {dst['name']}",
                trust_boundary=boundary_label,
                asset="therapy_command",
                cwe="CWE-345",
                capec="CAPEC-94",
                iec62443="SR 3.1",
                fda_ref="FDA Sec. V.B.2 (Integrity)",
                safety_hazard=safety,
                severity="CATASTROPHIC",
                likelihood="MEDIUM",
                initial_risk=_risk_rating("CATASTROPHIC", "MEDIUM"),
                control_id="CTRL-INT-01",
                control_description="Apply HMAC/AEAD authentication tag, sequence number, and safe dose/amplitude range bounds.",
                verification_test=f"VT-{flow['id']}-INT: Replayed and out-of-range commands fail validation safely.",
                residual_risk="ACCEPTABLE",
            )

        if crosses and not rate_limited:
            add_threat(
                stride="Denial of Service",
                title=f"Lack of rate limiting / DoS protection on {proto} ({flow['id']})",
                element=f"{src['name']} -> {dst['name']}",
                trust_boundary=boundary_label,
                asset=flow.get("data_type", "availability"),
                cwe="CWE-770",
                capec="CAPEC-125",
                iec62443="SR 7.1",
                fda_ref="FDA Sec. V.B (Availability)",
                safety_hazard=safety,
                severity=sev,
                likelihood="MEDIUM",
                initial_risk=_risk_rating(sev, "MEDIUM"),
                control_id="CTRL-AVAIL-01",
                control_description="Implement connection/rate limits, watchdog recovery, and fail-safe therapy state.",
                verification_test=f"VT-{flow['id']}-DOS: Fuzz/flood test maintains core therapy continuity.",
                residual_risk="ACCEPTABLE",
            )

        if crosses and not audit_logged and (is_control or is_firmware):
            add_threat(
                stride="Repudiation",
                title=f"Missing tamper-evident audit logging for {flow['id']}",
                element=f"{src['name']} -> {dst['name']}",
                trust_boundary=boundary_label,
                asset="audit_log",
                cwe="CWE-778",
                capec="CAPEC-93",
                iec62443="SR 2.8 / SR 6.1",
                fda_ref="FDA Sec. V.B (Event Detection & Logging)",
                safety_hazard="Delayed forensic investigation after malicious therapy modification",
                severity="SERIOUS",
                likelihood="MEDIUM",
                initial_risk=_risk_rating("SERIOUS", "MEDIUM"),
                control_id="CTRL-LOG-01",
                control_description="Log cryptographically chained event records for auth, therapy changes, and OTA events.",
                verification_test=f"VT-{flow['id']}-LOG: Security events appear accurately with UTC timestamp.",
                residual_risk="ACCEPTABLE",
            )

    # 2. Analyze Hardware / Embedded Component Exposure
    for comp in model.get("components", []):
        exposed_debug = comp.get("exposed_debug_interfaces", [])
        if exposed_debug:
            iface_list = ", ".join(exposed_debug)
            add_threat(
                stride="Elevation of Privilege",
                title=f"Exposed physical debug interface(s): {iface_list}",
                element=comp["name"],
                trust_boundary=comp["trust_boundary"],
                asset="firmware_and_keys",
                cwe="CWE-1191",
                capec="CAPEC-626",
                iec62443="SR 7.6",
                fda_ref="FDA Sec. V.B (Physical Security / Anti-Tamper)",
                safety_hazard="Firmware extraction, key theft, or unauthorized root shell access",
                severity="CRITICAL",
                likelihood="MEDIUM",
                initial_risk=_risk_rating("CRITICAL", "MEDIUM"),
                control_id="CTRL-HW-01",
                control_description=f"Disable/fuse {iface_list} in production or gate behind signed debug-unlock certificate.",
                verification_test=f"VT-{comp['id']}-HW: Hardware probe confirms {iface_list} disabled on prod unit.",
                residual_risk="ACCEPTABLE",
            )

        if comp.get("stores_phi") and not comp.get("encrypted_at_rest", False):
            add_threat(
                stride="Information Disclosure",
                title=f"PHI/secrets stored without encryption at rest on {comp['name']}",
                element=comp["name"],
                trust_boundary=comp["trust_boundary"],
                asset="PHI / cryptographic keys",
                cwe="CWE-312",
                capec="CAPEC-37",
                iec62443="SR 4.1",
                fda_ref="FDA Sec. V.B.1 / HIPAA",
                safety_hazard="Exposure of patient health data or device credentials upon physical loss",
                severity="SERIOUS",
                likelihood="MEDIUM",
                initial_risk=_risk_rating("SERIOUS", "MEDIUM"),
                control_id="CTRL-REST-01",
                control_description="Encrypt storage with AES-256 (LUKS/dm-crypt) backed by TPM/HSM-sealed keys.",
                verification_test=f"VT-{comp['id']}-REST: Raw disk image inspection reveals no plaintext PHI or keys.",
                residual_risk="ACCEPTABLE",
            )

    return model, threats


def threats_to_dicts(threats: list[ThreatItem]) -> list[dict]:
    return [asdict(t) for t in threats]
