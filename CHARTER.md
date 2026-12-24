<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sigil-Spec Charter & Scope Boundaries

## 1. Mission

`sigil-spec` establishes the open, vendor-neutral Layer 0 contract spine—spanning canonical SI-unit wire schemas, multi-process industrial physics envelopes, legal-metrology tags, privacy-preserving cryptographic commitments, declarative rulepack interfaces, and the Global Hardware Compatibility List (`sigil-hcl`)—for heavy and precision manufacturing. Its goal is to allow any factory—regardless of geography, mains frequency (50 Hz or 60 Hz), or existing ERP software—to verify real physical production using off-the-shelf industrial hardware and open standards.

## 2. Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in normative sections of this repository are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

## 3. In-Scope Deliverables (10 Layer 0 Contract Domains)

1. **Contract Spine (`proto/sigil/v1/`, `abi/`, `schemas/json/v1/`, `gen/`):** Protobuf v3 wire definitions, JSON Schema Draft 2020-12 mirrors, Solidity ABI interfaces, OPA/Rego input stubs, and deterministic multi-language codegen (`Rust`, `TypeScript`, `Python`, `Solidity`).
2. **PoMW Physics (`proto/sigil/v1/pomw_archetypes.proto`, `spec/pomw/`):** Strict ISO 80000 SI-unit telemetry frames and dimensionless `f/f0` harmonic normalization (50 Hz / 60 Hz grid invariance) across Rotary/Subtractive, Thermal/Batch, Arc/Deposition, and Cyclic/Mechanical equipment.
3. **Metrology & Time (`proto/sigil/v1/metrology.proto`, `proto/sigil/v1/epoch_time.proto`):** Hard enumeration split between `OPERATIONAL_SUBMETER` and `TRADE_APPROVED_REVENUE` meters (`OIML R 46`, `MID`, `ANSI`, `CA_MC`, `AU_NMI`), dimensional uncertainty metadata, and GNSS/NTS `time_uncertainty_ms` envelopes for 72-hour offline catch-up.
4. **Crypto & Privacy (`proto/sigil/v1/genealogy_dag.proto`, `proto/sigil/v1/commitment.proto`):** Recursive parent-child lot-splitting Genealogy DAG schemas, XRF/OES alloy hash pointers, fixed-cadence chaff-padded Merkle commitments, and owner-key sovereignty descriptors.
5. **Global Hardware Compatibility List (`hcl/`):** Objective schemas and regional homologation maps for wide-range 200–690 V (50/60 Hz) sub-meters, line-side CTs, GSMA SGP.32 eSIM cellular gateways, and discrete ISO/IEC 11889 TPM 2.0 edge systems.
6. **Vault & Recovery (`proto/sigil/v1/vault_golden_image.proto`, `proto/sigil/v1/param_drift_alert.proto`):** Mode-B read-only CNC/PLC controller Golden-Image SHA-256 tree manifests and 1-byte unauthorized parameter-drift / ransomware diff alert contracts.
7. **Rulepack Spine (`schemas/rulepack/`):** Vendor-neutral declarative rulepack manifest schema (`sigil-pack.yaml`), JSON-LD Universal Evidence-Graph contract (`evidence_graph.jsonld`), and Ed25519/P-256 pack-signing lockfile format enabling plug-in compliance packs with zero hardcoded statutes.
8. **ZK Witnesses (`schemas/zk/`, `proto/sigil/v1/zk_proof_envelope.proto`):** Canonical field-element witness serialization across all four PoMW archetypes (Noir/Halo2), blinded proof/nullifier envelopes, and automated zero-G-code-leakage validation rules.
9. **Guilds & Recovery (`proto/sigil/v1/guild_clearing.proto`, `proto/sigil/v1/key_recovery_transfer.proto`):** K-anonymous (`K >= 5`) federated guild clearing bid schemas, AS9102 dual-qualification capability tags, M-of-N owner key recovery, dead-TPM rotation, and asset-sale provenance transfer envelopes.
10. **RFC & Conformance Suite (`rfcs/`, `tests/conformance/`):** Open IEEE/ISO-aligned formal specifications and 100% synthetic JSON/binary cross-vendor conformance test vectors.

## 4. Explicit Non-Goals (Out of Scope)

To maintain vendor neutrality, legal clarity, and clean architectural separation, `sigil-spec` explicitly excludes:

1. **Commercial ERP / MRP Application Logic:** Quoting engines, finite-capacity scheduling solvers, live job-margin engines, customer pricing models, and proprietary UI/copilot workflows.
2. **Proprietary Jurisdiction-Specific Tax & Regulatory Implementations:** Country-specific statutory calculation formulas (such as R&D tax-credit tables, regional carbon-tariff calculators, or government cost-accounting engines) implemented inside downstream rulepack repositories—only the open `sigil-pack.yaml` manifest and `evidence_graph.jsonld` interface contract live here.
3. **Executable Edge Firmware & Smart-Contract Bytecode:** Real-time shop-floor daemons, `< 5 ms` machine-hold Rust firmware, and deployed smart-contract implementation logic (maintained in separate downstream implementation repositories; `sigil-spec` publishes wire schemas and Solidity ABIs only).
4. **Proprietary Hardware Manufacturing & Statutory Certifications:** Custom PCB designs, functional human-safety certification (ISO 13849-1 / IEC 62061 / ISO 10218:2025), or utility revenue-meter pattern approval.
5. **Real Customer Data or Export-Controlled Technical Data:** Customer 3D CAD models, G-code, proprietary part drawings, and any export-controlled technical data (ITAR, EAR-600, CUI, or equivalent national defense control lists).

## 5. Born-Clean Synthetic Mandate & One-Way Dependency Law

* **100% Synthetic Fixtures:** Every example payload, FFT vector, vault diff fixture, and conformance test committed to `sigil-spec` MUST be synthetically generated or derived from public standards. Real factory logs or customer identifiers MUST NOT be committed.
* **One-Way Dependency:** Downstream open-source and commercial repositories MAY depend on immutable, versioned releases of `sigil-spec`. `sigil-spec` MUST NOT import from or depend on any downstream or proprietary codebase.
