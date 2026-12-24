<!-- SPDX-License-Identifier: Apache-2.0 -->

# `sigil-spec`

> **Maturity Status:** `v0.1.0-draft` (Pre-1.0 Working Draft). Normative schemas and wire formats are subject to revision prior to `v1.0.0`. Production and pilot deployments MUST pin an immutable release tag and verify its SHA-256 digest.

`sigil-spec` is the open, vendor-neutral specification repository for the **Sigil Protocol**—an industrial telemetry, physics-verification, and hardware-interoperability standard designed for independent manufacturing facilities worldwide.

In plain English, `sigil-spec` is the **shared dictionary and hardware compatibility rulebook** connecting heterogeneous shop-floor equipment (CNC mills, heat-treat furnaces, welders, presses, and metrology instruments) to open edge runtimes, cryptographic notaries, simulators, and external ERP/MES adapters without vendor lock-in.

## What `sigil-spec` Standardizes (Four Technical Pillars)

1. **Global Unit & Industrial Telemetry Normalization (`units/`, `telemetry/`):** Canonical SI-first internal representations (aligned with the BIPM SI Brochure), lossless imperial display-conversion metadata, ISA-95 / ISO 23247 asset hierarchies, semantic bridges for MTConnect and OPC UA, and offline 72-hour buffering timestamps.
2. **Multi-Process Proof of Mechanical Work (PoMW) Physics Schemas (`pomw/`):** Grid-frequency-normalized (50 Hz and 60 Hz) electrical and vibration telemetry schemas across four universal heavy-industry archetypes:
   * *Rotary / Subtractive* (CNC mills, lathes, grinders)
   * *Thermal / Batch* (heat-treat furnaces, ovens, autoclaves)
   * *Arc / Deposition* (heavy welders, plasma/laser tables, metal LPBF)
   * *Cyclic / Mechanical* (stamping presses, press brakes, cranes, hydraulic rigs)
3. **Legal-Metrology & Regulatory Reconciliation Tags (`metrology/`):** Explicit metadata classifications separating operational sub-meters from utility-approved revenue meters (Measurement Canada, NMI M 6, EU MID, ANSI C12.1), dimensional uncertainty fields (`U95` / ASME B89.7.3.1), and zero-CAD blinded commitment headers.
4. **Global Hardware Compatibility List (`hcl/`) & Synthetic Conformance Vectors (`conformance/`):** Objective, vendor-neutral profiles for locally certified off-the-shelf Mode A (Cellular Sidecar) and Mode B (Inline Vault) industrial hardware, paired with 100% synthetic JSON Schema test vectors.

## Repository Navigation & Reading Order

| Document | Type | Purpose |
| :--- | :--- | :--- |
| [`CHARTER.md`](CHARTER.md) | Normative / Scope | Project scope, four technical pillars, explicit non-goals, and synthetic-data mandate. |
| [`GOVERNANCE.md`](GOVERNANCE.md) | Governance | Decision authority, Stewarded Consensus model, and RFC review classes. |
| [`VERSIONING.md`](VERSIONING.md) | Normative | SemVer 2.0.0 stability rules, 90-day comment windows, and 18-month LTS gateway guarantees. |
| [`PROCESS.md`](PROCESS.md) | Process | How to author and submit specification RFCs (`rfcs/0000-template.md`). |
| [`HCL_POLICY.md`](HCL_POLICY.md) | Normative | Objective Mode A / Mode B hardware qualification rules, firmware pinning, and safety/metrology disclaimers. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Process | DCO v1.1 sign-off, SPDX headers, RFC 2119 keywords, and OSS license rules. |
| [`TRADEMARK.md`](TRADEMARK.md) | Legal | Apache-2.0 Section 6 brand reservation and conformance-claim rules. |
| [`SECURITY.md`](SECURITY.md) | Security | Private coordinated vulnerability disclosure process (ISO/IEC 29147). |

## License & Trademarks

All specification prose, machine-readable schemas, hardware profiles, and synthetic conformance vectors in this repository are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

Per Section 6 of the Apache License, Version 2.0, this license does not grant trademark rights. See [`TRADEMARK.md`](TRADEMARK.md) before using `"Sigil-Spec Compatible"` or `"Listed on sigil-hcl"` in product or marketing materials.
