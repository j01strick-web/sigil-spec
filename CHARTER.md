<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sigil-Spec Charter & Scope Boundaries

## 1. Mission

`sigil-spec` establishes an open, vendor-neutral data dictionary, multi-process industrial physics schema suite, legal-metrology tagging vocabulary, and Global Hardware Compatibility List (`sigil-hcl`) for heavy and precision manufacturing. Its goal is to allow any factory—regardless of geography, mains frequency (50 Hz or 60 Hz), or existing ERP software—to verify real physical production using off-the-shelf industrial hardware and open standards.

## 2. Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in normative sections of this repository are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

## 3. In-Scope Deliverables

* **Pillar 1 — Global Unit & Telemetry Normalization:** Canonical SI-first engineering units, lossless display metadata, ANSI/ISA-95 and ISO 23247 asset models, MTConnect / OPC UA semantic bridges, and monotonic time-base structures for offline buffering.
* **Pillar 2 — Multi-Process PoMW Physics Schemas:** Grid-normalized 3-phase electrical and vibration envelopes across Rotary/Subtractive, Thermal/Batch, Arc/Deposition, and Cyclic/Mechanical industrial archetypes.
* **Pillar 3 — Legal-Metrology & Provenance Tags:** Explicit enumerations distinguishing operational sub-meters from revenue-grade utility meters, dimensional measurement uncertainty (`U95`), calibration expiry tags, and zero-CAD blinded attestation headers.
* **Pillar 4 — Global Hardware Compatibility List (`sigil-hcl`) & Conformance Suite:** Machine-readable schemas for Mode A (Cellular Sidecar) and Mode B (Inline Vault) hardware profiles plus 100% synthetic positive and negative test vectors.

## 4. Explicit Non-Goals (Out of Scope)

To maintain vendor neutrality, legal clarity, and clean architectural separation, `sigil-spec` explicitly excludes:

1. **Commercial ERP / MRP Application Logic:** Quoting engines, finite-capacity scheduling solvers, job-margin calculations, pricing models, and proprietary UI workflows.
2. **Jurisdiction-Specific Tax & Compliance Rulepacks:** Statutory tax calculation logic (e.g., R&D tax credits), regional carbon-border filing formulas, and government accounting ledgers.
3. **Executable Edge Firmware & Smart Contracts:** Real-time shop-floor runtimes, safety-hold firmware, and blockchain contract deployments (maintained in separate implementation repositories).
4. **Proprietary Hardware Manufacturing & Statutory Certifications:** Custom PCB designs, functional human-safety certification (ISO 13849-1 / IEC 62061), or utility revenue-meter pattern approval.
5. **Real Customer Data or Export-Controlled Technical Data:** Customer 3D CAD models, G-code, proprietary part drawings, and any export-controlled technical data (ITAR, EAR-600, CUI, or equivalent national defense control lists).

## 5. Born-Clean Synthetic Mandate & One-Way Dependency Law

* **100% Synthetic Fixtures:** Every example payload, test vector, and benchmark dataset committed to `sigil-spec` MUST be synthetically generated or derived from public standards. Real factory logs or customer identifiers MUST NOT be committed.
* **One-Way Dependency:** Downstream open-source and commercial implementations MAY depend on immutable, versioned releases of `sigil-spec`. `sigil-spec` MUST NOT depend on any proprietary or closed-source downstream software.
