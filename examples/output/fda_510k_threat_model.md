# FDA 510(k) Premarket Cybersecurity Threat Model — NeuroStim Companion System (Implant + Yocto Bedside Gateway + Cloud)

- **Device Class:** Class III Connected Medical Device Ecosystem
- **Standards Referenced:** AAMI TIR57, ANSI/AAMI SW96, ISO 14971, IEC 62304, IEC 62443-4-2, FDA Section 524B
- **Total Identified Threats:** **10** (Unacceptable: 3, ALARP: 7, Acceptable: 0)

## System Architecture & Trust Boundary Data Flow Diagram (DFD)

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

## STRIDE Threat Distribution

```mermaid
pie showData
    title Threats by STRIDE Category
    "Denial of Service" : 1
    "Elevation of Privilege" : 2
    "Information Disclosure" : 2
    "Repudiation" : 1
    "Spoofing" : 1
    "Tampering" : 3
```

## ISO 14971 / AAMI TIR57 Traceability Matrix

| ID | STRIDE | Element | Threat | CWE | Initial Risk | Control ID | Verification Test | Residual |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :---: |
| `TM-001` | Tampering | Clinician Programmer Tablet -> Bedside Gateway (Yocto ARM Linux) | Unauthenticated/tamperable therapy command frame (DF-01) | `CWE-345` | **UNACCEPTABLE** | `CTRL-INT-01` | `VT-DF-01-INT` | `ACCEPTABLE` |
| `TM-002` | Tampering | Bedside Gateway (Yocto ARM Linux) -> Implantable Pulse Generator (IPG) | Unauthenticated/tamperable therapy command frame (DF-02) | `CWE-345` | **UNACCEPTABLE** | `CTRL-INT-01` | `VT-DF-02-INT` | `ACCEPTABLE` |
| `TM-003` | Information Disclosure | Bedside Gateway (Yocto ARM Linux) -> AWS Telemetry & OTA Cloud | Unencrypted sensitive flow over MQTT/TLS (DF-03) | `CWE-319` | **ALARP** | `CTRL-ENC-01` | `VT-DF-03-ENC` | `ACCEPTABLE` |
| `TM-004` | Spoofing | Bedside Gateway (Yocto ARM Linux) -> AWS Telemetry & OTA Cloud | Missing mutual authentication on MQTT/TLS flow (DF-03) | `CWE-306` | **ALARP** | `CTRL-AUTH-01` | `VT-DF-03-AUTH` | `ACCEPTABLE` |
| `TM-005` | Denial of Service | Bedside Gateway (Yocto ARM Linux) -> AWS Telemetry & OTA Cloud | Lack of rate limiting / DoS protection on MQTT/TLS (DF-03) | `CWE-770` | **ALARP** | `CTRL-AVAIL-01` | `VT-DF-03-DOS` | `ACCEPTABLE` |
| `TM-006` | Tampering | AWS Telemetry & OTA Cloud -> Bedside Gateway (Yocto ARM Linux) | Unsigned firmware/OTA update payload (DF-04) | `CWE-347` | **UNACCEPTABLE** | `CTRL-SIGN-01` | `VT-DF-04-SIGN` | `ACCEPTABLE` |
| `TM-007` | Repudiation | AWS Telemetry & OTA Cloud -> Bedside Gateway (Yocto ARM Linux) | Missing tamper-evident audit logging for DF-04 | `CWE-778` | **ALARP** | `CTRL-LOG-01` | `VT-DF-04-LOG` | `ACCEPTABLE` |
| `TM-008` | Elevation of Privilege | Implantable Pulse Generator (IPG) | Exposed physical debug interface(s): SWD | `CWE-1191` | **ALARP** | `CTRL-HW-01` | `VT-implant-HW` | `ACCEPTABLE` |
| `TM-009` | Elevation of Privilege | Bedside Gateway (Yocto ARM Linux) | Exposed physical debug interface(s): JTAG, UART | `CWE-1191` | **ALARP** | `CTRL-HW-01` | `VT-gateway-HW` | `ACCEPTABLE` |
| `TM-010` | Information Disclosure | Bedside Gateway (Yocto ARM Linux) | PHI/secrets stored without encryption at rest on Bedside Gateway (Yocto ARM Linux) | `CWE-312` | **ALARP** | `CTRL-REST-01` | `VT-gateway-REST` | `ACCEPTABLE` |

## Detailed Risk Controls & Verification Criteria

### `TM-001` — Unauthenticated/tamperable therapy command frame (DF-01)
- **STRIDE / Mapping:** Tampering | `CWE-345` | `CAPEC-94` | `SR 3.1` | FDA Sec. V.B.2 (Integrity)
- **Trust Boundary & Asset:** Clinic / Home LAN — `therapy_command`
- **ISO 14971 Safety Hazard:** Unauthorized stimulation amplitude change causing patient neurological injury *(Severity: CATASTROPHIC, Likelihood: MEDIUM → **UNACCEPTABLE**)*
- **Required Control (`CTRL-INT-01`):** Apply HMAC/AEAD authentication tag, sequence number, and safe dose/amplitude range bounds.
- **Verification:** VT-DF-01-INT: Replayed and out-of-range commands fail validation safely. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-002` — Unauthenticated/tamperable therapy command frame (DF-02)
- **STRIDE / Mapping:** Tampering | `CWE-345` | `CAPEC-94` | `SR 3.1` | FDA Sec. V.B.2 (Integrity)
- **Trust Boundary & Asset:** Clinic / Home LAN -> Patient Body — `therapy_command`
- **ISO 14971 Safety Hazard:** Replay or spoofing of stimulation parameters *(Severity: CATASTROPHIC, Likelihood: MEDIUM → **UNACCEPTABLE**)*
- **Required Control (`CTRL-INT-01`):** Apply HMAC/AEAD authentication tag, sequence number, and safe dose/amplitude range bounds.
- **Verification:** VT-DF-02-INT: Replayed and out-of-range commands fail validation safely. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-003` — Unencrypted sensitive flow over MQTT/TLS (DF-03)
- **STRIDE / Mapping:** Information Disclosure | `CWE-319` | `CAPEC-117` | `SR 4.1` | FDA Sec. V.B.1 (Confidentiality)
- **Trust Boundary & Asset:** Clinic / Home LAN -> Cloud Backend — `telemetry_phi`
- **ISO 14971 Safety Hazard:** Exposure of patient physiological telemetry and loss of clinician alerting *(Severity: SERIOUS, Likelihood: HIGH → **ALARP**)*
- **Required Control (`CTRL-ENC-01`):** Enforce TLS 1.3 / AES-256-GCM transport encryption on MQTT/TLS link.
- **Verification:** VT-DF-03-ENC: Packet capture confirms zero cleartext PHI/commands. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-004` — Missing mutual authentication on MQTT/TLS flow (DF-03)
- **STRIDE / Mapping:** Spoofing | `CWE-306` | `CAPEC-114` | `SR 1.2 / SR 1.5` | FDA Sec. V.B.1 (Authentication)
- **Trust Boundary & Asset:** Clinic / Home LAN -> Cloud Backend — `telemetry_phi`
- **ISO 14971 Safety Hazard:** Exposure of patient physiological telemetry and loss of clinician alerting *(Severity: SERIOUS, Likelihood: MEDIUM → **ALARP**)*
- **Required Control (`CTRL-AUTH-01`):** Enforce device X.509 certificate mutual authentication (mTLS / BLE pairing MITM protection).
- **Verification:** VT-DF-03-AUTH: Rogue client without valid cert/key is rejected. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-005` — Lack of rate limiting / DoS protection on MQTT/TLS (DF-03)
- **STRIDE / Mapping:** Denial of Service | `CWE-770` | `CAPEC-125` | `SR 7.1` | FDA Sec. V.B (Availability)
- **Trust Boundary & Asset:** Clinic / Home LAN -> Cloud Backend — `telemetry_phi`
- **ISO 14971 Safety Hazard:** Exposure of patient physiological telemetry and loss of clinician alerting *(Severity: SERIOUS, Likelihood: MEDIUM → **ALARP**)*
- **Required Control (`CTRL-AVAIL-01`):** Implement connection/rate limits, watchdog recovery, and fail-safe therapy state.
- **Verification:** VT-DF-03-DOS: Fuzz/flood test maintains core therapy continuity. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-006` — Unsigned firmware/OTA update payload (DF-04)
- **STRIDE / Mapping:** Tampering | `CWE-347` | `CAPEC-186` | `SR 3.4` | FDA Sec. V.B.2 (Code Integrity & Authenticity)
- **Trust Boundary & Asset:** Cloud Backend -> Clinic / Home LAN — `firmware_image`
- **ISO 14971 Safety Hazard:** Installation of malicious or corrupted bedside gateway firmware *(Severity: CATASTROPHIC, Likelihood: HIGH → **UNACCEPTABLE**)*
- **Required Control (`CTRL-SIGN-01`):** Enforce ECDSA P-256 / RSA-3072 signature verification & anti-rollback counter before flashing.
- **Verification:** VT-DF-04-SIGN: Tampered and downgraded firmware images are rejected on boot. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-007` — Missing tamper-evident audit logging for DF-04
- **STRIDE / Mapping:** Repudiation | `CWE-778` | `CAPEC-93` | `SR 2.8 / SR 6.1` | FDA Sec. V.B (Event Detection & Logging)
- **Trust Boundary & Asset:** Cloud Backend -> Clinic / Home LAN — `audit_log`
- **ISO 14971 Safety Hazard:** Delayed forensic investigation after malicious therapy modification *(Severity: SERIOUS, Likelihood: MEDIUM → **ALARP**)*
- **Required Control (`CTRL-LOG-01`):** Log cryptographically chained event records for auth, therapy changes, and OTA events.
- **Verification:** VT-DF-04-LOG: Security events appear accurately with UTC timestamp. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-008` — Exposed physical debug interface(s): SWD
- **STRIDE / Mapping:** Elevation of Privilege | `CWE-1191` | `CAPEC-626` | `SR 7.6` | FDA Sec. V.B (Physical Security / Anti-Tamper)
- **Trust Boundary & Asset:** Patient Body — `firmware_and_keys`
- **ISO 14971 Safety Hazard:** Firmware extraction, key theft, or unauthorized root shell access *(Severity: CRITICAL, Likelihood: MEDIUM → **ALARP**)*
- **Required Control (`CTRL-HW-01`):** Disable/fuse SWD in production or gate behind signed debug-unlock certificate.
- **Verification:** VT-implant-HW: Hardware probe confirms SWD disabled on prod unit. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-009` — Exposed physical debug interface(s): JTAG, UART
- **STRIDE / Mapping:** Elevation of Privilege | `CWE-1191` | `CAPEC-626` | `SR 7.6` | FDA Sec. V.B (Physical Security / Anti-Tamper)
- **Trust Boundary & Asset:** Clinic / Home LAN — `firmware_and_keys`
- **ISO 14971 Safety Hazard:** Firmware extraction, key theft, or unauthorized root shell access *(Severity: CRITICAL, Likelihood: MEDIUM → **ALARP**)*
- **Required Control (`CTRL-HW-01`):** Disable/fuse JTAG, UART in production or gate behind signed debug-unlock certificate.
- **Verification:** VT-gateway-HW: Hardware probe confirms JTAG, UART disabled on prod unit. *(Post-Mitigation Residual: **ACCEPTABLE**)*

### `TM-010` — PHI/secrets stored without encryption at rest on Bedside Gateway (Yocto ARM Linux)
- **STRIDE / Mapping:** Information Disclosure | `CWE-312` | `CAPEC-37` | `SR 4.1` | FDA Sec. V.B.1 / HIPAA
- **Trust Boundary & Asset:** Clinic / Home LAN — `PHI / cryptographic keys`
- **ISO 14971 Safety Hazard:** Exposure of patient health data or device credentials upon physical loss *(Severity: SERIOUS, Likelihood: MEDIUM → **ALARP**)*
- **Required Control (`CTRL-REST-01`):** Encrypt storage with AES-256 (LUKS/dm-crypt) backed by TPM/HSM-sealed keys.
- **Verification:** VT-gateway-REST: Raw disk image inspection reveals no plaintext PHI or keys. *(Post-Mitigation Residual: **ACCEPTABLE**)*
