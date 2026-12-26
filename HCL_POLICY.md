<!-- SPDX-License-Identifier: Apache-2.0 -->

# Global Hardware Compatibility List (`sigil-hcl`) Qualification Policy

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, and `SHOULD` in this document are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

`sigil-hcl` provides objective, vendor-neutral hardware profiles across six global homologation zones (`NA_US_CA`, `EU_EEA_UK`, `AU_NZ`, `JP`, `IN`, `BR`), allowing factories worldwide to purchase locally certified industrial power meters, non-invasive shop-floor sensors, cellular gateways, and Industrial PCs from regional electrical distributors. Listing is strictly merit-based with zero listing fees.

## Qualification Modes & Sensor Profiles

### Mode A — Cellular Sidecar (`hcl/gateways/`, `hcl/meters/`)
* **Topology:** External supply-side 3-phase power metering and non-invasive sensors covering up to 8 machines per bay (`1:8` RS-485 Modbus RTU fan-out, >= 2,500 Vrms galvanic isolation) with zero plant LAN or PLC wiring.
* **Metering:** Wide-range **200–690 V (50/60 Hz)** 3-phase support (covering 208/480 V US, **600 V Canadian industrial**, 400/415 V EU/AU, and **690 V heavy-industrial** feeders), active/reactive/distortion power (IEEE 1459), power factor, and harmonic telemetry up to order 25; operational accuracy Class <= 1.0% (`IEC 61557-12` PMD Class 0.2/0.5, `IEC 61000-4-30` PQ Class A/S, `IEC 62053-21/22`, `ANSI C12.20`, and optional `OIML D 31:2023` legally relevant software digests).
* **Connectivity:** Multi-band LTE-M / NB-IoT / **5G NR RedCap (3GPP Rel-17/18)** / 5G SA Private SNPN cellular gateway supporting GSMA SGP.32 v1.2 remote eSIM provisioning (`eIM` / `eUICC`) with outbound-only TLS 1.3 encrypted uplink.
* **Root of Trust & OT Cyber:** Hardware secure element, discrete ISO/IEC 11889 TPM 2.0, or TCG DICE v1.2 root of trust supporting NIST P-256 signing with customer owner-key sovereignty (`key_sovereignty.json`), production debug ports disabled (`RFC 9711` EAT posture), and `EN 18031-1:2024` / `SESIP` compliance.
* **Evidence:** Valid regional electrical/EMC/RF/cyber certifications (`cULus`/`CSA`, `CE RED`/`EN 18031-1`/`UKCA`/`UK PSTI`, `RCM`, `FCC`/`ISED`/`PTCRB`, `TELEC`/`JATE`, `BIS`/`WPC`/`TEC MTCTE`/`NCCS ITSAR`, `ANATEL`/`INMETRO`/`Act 77`), pinned SKU/firmware SHA-256 digest, and 72-hour offline replay conformance pass.

### Mode B — Inline Vault & Hardware Airlock (`hcl/gateways/`)
* **Topology:** Fanless dual-homed Industrial PC (physically isolated OT machine NIC + separate uplink NIC) supporting read-only MTConnect / OPC UA / ROS 2 (`SROS2` DDS-Security) / Sparkplug 3.0 / EtherNet/IP / PROFINET / Modbus ingestion, CNC/PLC controller Golden-Image backup, and `< 5 ms` equipment-protection holds.
* **Root of Trust & OT Cyber:** Mandatory discrete ISO/IEC 11889 TPM 2.0 chip (plus optional TCG DICE v1.2) supporting measured boot (SHA-256 PCR 0..7) and binary `TPMS_ATTEST` P-256 hardware quote attestation anchored to a verified TPM manufacturer EK root CA, `DMTF SPDM 1.4.1` bus authentication, `NIST SP 800-193` Platform Firmware Resiliency, `ISA/IEC 62443-4-2` capability vectors, and `FIPS 140-3` / `ISO/IEC 19790` physical tamper posture.
* **Evidence:** All Mode A certifications plus deterministic real-time jitter benchmark (`< 5 ms` sense-to-actuate loop budget), `EN ISO 13855:2024` stop-time telemetry, and Hardware-in-the-Loop (HIL) fault-injection logs.

### Shop-Floor Sensor Profiles (`hcl/sensors/`, `hcl/schema/sensor.json`)
* **Covered Phase 1 Modalities:** Tri-axial MEMS vibration & temperature pods (`TRIAXIAL_MEMS_VIBRATION_AND_TEMP`, `ISO 20816-1/-3`), high-frequency 2 MSPS piezo acoustic-emission transducers (`HIGH_FREQ_ACOUSTIC_EMISSION_PIEZO`), and enclosure/guard-door hall/microswitch tamper sensors (`CHASSIS_AND_GUARD_DOOR_TAMPER`).
* **Sensing, Cyber & Mounting Invariants:** Non-invasive mounting (magnetic base, stud, DIN clip, or strap), coherent SI engineering units (`Hz`, `m/s^2`, `Pa`, `K`), strict Nyquist anti-aliasing compliance (`bandwidth_max_hz <= sample_rate_max_hz / 2`), industrial ingress ratings (`IP65` / `IP67` / `IP69K`), and hardware root-of-trust, debug-port lockout, bus authentication, `ISO/IEC 19790`, and `NIST SP 800-193` PFR metadata.

## SKU Pinning & Lifecycle States

Every `sigil-hcl` entry is pinned to `(Manufacturer, Exact SKU / Hardware Rev, Verified Firmware Version / SHA-256 Digest, Regional Cert IDs, Conformance Suite Tag)`:

* **`PROVISIONAL`:** Submitted with valid certificates and vendor/community test logs (or born-clean synthetic reference profiles); awaiting independent bench reproduction.
* **`ACTIVE`:** Independently reproduced against the current conformance suite; eligible for Tier 3 `"Listed on sigil-hcl"` reference for the exact pinned SKU and firmware.
* **`DEPRECATED`:** Manufacturer EOL or superseded; retains existing 18-month LTS schema compatibility.
* **`SUSPENDED` / `DELISTED`:** Immediate suspension upon unpatched critical CVE, revoked certification, confirmed spoofing flaw, or breaking firmware drift.

## Mandatory Legal-Metrology, Functional-Safety & Statutory Filing Disclaimers

1. **Legal Metrology Non-Substitution:** Operational sub-meters listed on `sigil-hcl` reconcile against—and **NEVER substitute for**—utility-approved revenue billing meters certified under Measurement Canada, Australia NMI M 6, EU MID (2014/32/EU), OIML R 46 / `OIML D 31:2023`, or ANSI C12.1.
2. **Functional Human-Safety Non-Substitution:** Mode B equipment-protection triggers and `hcl/sensors/` transducers operate strictly **behind** certified physical E-stop circuits and human-safety relays engineered to `ISO 13849-1`, `IEC 62061`, `ISO 10218:2025`, `EN ISO 13855:2024`, and `Regulation (EU) 2023/1230` (with pre-alignment telemetry for `ISO/CD 25785-1` Committee Draft). Listing on `sigil-hcl` does not confer a PL/SIL functional-safety rating.
3. **Tax, Cost-Accounting & Statutory Filing Non-Substitution:** Declarative rulepack evaluations and Evidence-Graph bundles consuming `sigil-hcl` telemetry do not constitute legal, tax, or accounting advice or automatic government certification; all statutory filings remain customer-verified.

## EU Machinery Regulation `(EU) 2023/1230` Safety-Software Boundary (`BP-22`)

Mode-B Inline Vault profiles monitor controller configuration trees and emit tamper-evident `ParamDriftAlert` logs (setting `eu_2023_1230_safety_software_intervention_logged = true` when `SAFETY_INTERLOCK_CHECKSUMS`, `PMC_PLC_LADDER_LOGIC`, or `SAFETY_PLC_FSIGNATURE_PROGRAM` hunks mutate) to support Regulation `(EU) 2023/1230` Annex III software-corruption audit trails without replacing certified physical safety relays (`ISO 13849-1` / `IEC 62061`).
