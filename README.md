# medthreat-510k

> **Threat Model-as-Code for FDA 510(k) / AAMI TIR57 / ANSI/AAMI SW96 / ISO 14971 submissions.**  
> Define your medical device architecture once in JSON; generate a **Mermaid Data Flow Diagram**, **STRIDE + Embedded Threat Model**, **Traceability Matrix**, and **CSV Risk Register** automatically.

---

## Why I Built This

Threat models stored in static Word docs drift out of sync with engineering architecture immediately. `medthreat-510k` brings **Threat Modeling-as-Code** into medical device development:

- **Trust Boundary & Data Flow Rules:** Detects unencrypted PHI/command flows, missing mutual authentication, unsigned firmware OTA updates, tamperable therapy commands, missing rate limits, and missing tamper-evident audit logging.
- **Embedded / Hardware Security Rules:** Flags exposed physical debug interfaces (`SWD`, `JTAG`, `UART`) and unencrypted PHI/keys at rest.
- **Regulatory Traceability Out of the Box:** Every finding links `Asset → Trust Boundary → STRIDE → CWE / CAPEC → IEC 62443-4-2 → FDA Sec. V.B → ISO 14971 Safety Hazard → Control ID → Verification Test → Residual Risk`.
- **Submission-Ready Exports:** Generates Markdown (with GitHub-native Mermaid DFD & STRIDE chart), CSV (ready for Excel/Jama/DOORS/Polarion), and JSON.

---

## Sample Architecture Model (`NeuroStim Companion System`)

Running `medthreat` on `examples/neurostim-companion-system.json` (Class III implantable pulse generator + Yocto ARM bedside gateway + clinician tablet + AWS cloud) automatically generates **10 traceable threat entries** and this DFD:

```mermaid
flowchart LR
    subgraph TB1["Trust Boundary: Patient Body"]
        implant(["Implantable Pulse Generator (IPG)"])
    end
    subgraph TB2["Trust Boundary: Clinic / Home LAN"]
        gateway["Bedside Gateway (Yocto ARM Linux)"]
        clinician_app["Clinician Programmer Tablet"]
    end
    subgraph TB3["Trust Boundary: Cloud Backend"]
        cloud["AWS Telemetry & OTA Cloud"]
    end
    clinician_app -->|"DF-01: HTTPS/REST (therapy_command)"| gateway
    gateway -->|"DF-02: BLE 5.2 (therapy_command)"| implant
    gateway -->|"DF-03: MQTT/TLS (telemetry_phi) [UNENC]"| cloud
    cloud -->|"DF-04: HTTPS (firmware)"| gateway
```

Pre-generated sample outputs live in [`examples/output/`](examples/output/):
- [`fda_510k_threat_model.md`](examples/output/fda_510k_threat_model.md)
- [`iso14971_risk_register.csv`](examples/output/iso14971_risk_register.csv)
- [`threats.json`](examples/output/threats.json)

---

## Quick Start

```bash
# Run unit tests (Python 3.10+, zero external dependencies)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Generate FDA 510(k) threat model packet
PYTHONPATH=src python3 -m medthreat generate \
  examples/neurostim-companion-system.json \
  --output-dir examples/output
```

---

## Roadmap
- Add attack-tree generation in Mermaid for high-severity (`CATASTROPHIC`) hazards
- Add JSON Schema validation with rich line-level errors
- Add `diff` mode to highlight newly introduced threats on architecture PRs

## Author
**Arpit Sharma** — Medical Device Cybersecurity & Embedded Product Security Engineer  
[LinkedIn](https://www.linkedin.com/in/arpit-sharma-91455384) · [GitHub](https://github.com/arpitarsh14)

## License
MIT License — see [LICENSE](LICENSE).
