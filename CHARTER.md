<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sigil-Spec Charter & Scope Boundaries

## 1. Mission

`sigil-spec` establishes the open, vendor-neutral Layer 0 contract spine—spanning canonical SI-unit wire schemas, multi-process industrial physics envelopes, legal-metrology tags, privacy-preserving cryptographic commitments, declarative rulepack interfaces, and the Global Hardware Compatibility List (`sigil-hcl`)—for heavy and precision manufacturing. Its goal is to allow any factory—regardless of geography, mains frequency (50 Hz or 60 Hz), or existing ERP software—to verify real physical production using off-the-shelf industrial hardware and open standards.

## 2. Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in normative sections of this repository are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

## 3. In-Scope Deliverables (10 Layer 0 Contract Domains)

1. **Contract Spine & SI Unit Catalog (`proto/sigil/v1/{common,envelope,telemetry_bridge}.proto`, `schemas/units/`, `schemas/json/v1/`, `abi/`, `gen/`):** Protobuf v3 wire definitions, machine-state & Shadow-Mode protocol bridges (MTConnect, OPC UA, ROS 2, Modbus, IO-Link), 23-quantity SI/UCUM/UNECE Rec 20 catalog, RE2-portable JSON Schema Draft 2020-12 mirrors, Solidity ABI interfaces, OPA/Rego v1 guards, and deterministic multi-language codegen (`Rust` `#![no_std]`, `TypeScript`, `Python`, `Solidity`).
2. **PoMW Physics & Edge Safety (`proto/sigil/v1/{pomw_archetypes,edge_reflex_safety}.proto`, `spec/pomw/`):** Strict ISO 80000 SI-unit telemetry frames, dual-mode dimensionless `f/f0` harmonic normalization (50 Hz / 60 Hz grid invariance) across Rotary/Subtractive, Thermal/Batch, Arc/Deposition, and Cyclic/Mechanical equipment, and `< 5 ms` equipment-protection / KERS blackout / ISO 10218:2025 & ISO/CD 25785-1 (Committee Draft) reflex records.
3. **Metrology, Time & Dimensional Inspection (`proto/sigil/v1/{metrology,epoch_time,dimensional_inspection}.proto`):** Hard enumeration split between `OPERATIONAL_SUBMETER` and `TRADE_APPROVED_REVENUE` meters (`OIML R 46`, `MID`, `ANSI`, `CA_MC`, `AU_NMI`, `JP_JEMIC`), GNSS/PTP/NTS `time_uncertainty_ms` envelopes for 72-hour offline catch-up, and zero-CAD ISO 23952 QIF 3.0 / ASME B89.7.3.1 `U95` inspection summaries.
4. **Crypto & Privacy (`proto/sigil/v1/{genealogy_dag,commitment}.proto`, `abi/ISigilDeviceKeyRegistryV1.abi.json`, `spec/security/`):** Recursive parent-child lot-splitting Genealogy DAG schemas, XRF/OES alloy PMI hash links, multi-facility OSP hops, fixed-cadence chaff-padded Merkle commitments, RFC 6962 Sec. 2.1 odd-leaf Merkle trees, RFC 8785 JCS transcripts with unique per-role domain tags, and owner-key sovereignty descriptors.
5. **Global Hardware Compatibility List (`hcl/meters/`, `hcl/gateways/`, `hcl/sensors/`, `hcl/schema/`, `hcl/regions.yaml`):** Objective schemas and 6-region homologation maps (`NA_US_CA`, `EU_EEA_UK`, `AU_NZ`, `JP`, `IN`, `BR`) for wide-range 200–690 V (50/60 Hz) sub-meters, line-side CTs, GSMA SGP.32 eSIM cellular gateways, discrete ISO/IEC 11889 TPM 2.0 edge systems, and non-invasive shop-floor vibration/acoustic/tamper sensors.
6. **Vault & Recovery (`proto/sigil/v1/{vault_golden_image,param_drift_alert}.proto`, `tests/vault/`):** Mode-B read-only CNC/PLC controller Golden-Image SHA-256 tree manifests (TPM 2.0 PCR 0..7 binary `TPMS_ATTEST` bindings) and 1-byte unauthorized parameter-drift / ransomware diff alert contracts.
7. **Rulepack Spine, Verifiable Credentials & Edge Infra (`schemas/rulepack/`, `schemas/credentials/`, `schemas/sdk/`, `proto/sigil/v1/verifiable_credentials_infra.proto`, `abi/ISigilMilestoneEscrowV1.abi.json`):** Vendor-neutral declarative rulepack manifest schema (`sigil-pack.yaml`), 10-vertex JSON-LD Universal Evidence-Graph (`evidence_graph.jsonld`), Ed25519/P-256 pack-signing lockfile, read-only ERP adapter schema, Chainlink CRE oracle & escrow ABIs, W3C VC v2.0 EU ESPR Digital Product Passports, hardware-bound WebAuthn FIDO2 HITL assertions, and dual-signed edge OTA manifests.
8. **ZK Witnesses (`schemas/zk/`, `proto/sigil/v1/{zk_witness,zk_proof_envelope}.proto`, `abi/ISigilZkPomwVerifierV1.abi.json`, `scripts/zk_schema_lint.py`):** Canonical prime-field witness serialization across all four PoMW archetypes (Noir/Halo2), chain-bound blinded proof/nullifier envelopes, and automated zero-G-code-leakage validation rules.
9. **Guilds & Continuity (`proto/sigil/v1/{guild_clearing,key_recovery_transfer}.proto`, `abi/ISigilGuildAndRecoveryV1.abi.json`):** K-anonymous (`K >= 5`) federated guild clearing bid schemas, AS9102 Rev C dual-qualification capability tags, M-of-N owner key recovery, dead-TPM rotation, and bilateral asset-sale provenance transfer envelopes.
10. **Standards, Simulation & Conformance (`spec/standards/`, `schemas/sim/`, `rfcs/`, `tests/conformance/`, `tests/security/`, `scripts/`):** International standards traceability matrix, `sigil-sim` fault/spoof benchmark schema, open RFC template and formal specifications, and 100% synthetic JSON/binary cross-vendor conformance, mutation, and fuzz test suites.

## 4. Explicit Non-Goals (Out of Scope)

To maintain vendor neutrality, legal clarity, and clean architectural separation, `sigil-spec` explicitly excludes:

1. **Commercial ERP / MRP Application Logic:** Quoting engines, finite-capacity scheduling solvers, live job-margin engines, customer pricing models, and proprietary UI/copilot workflows.
2. **Proprietary Jurisdiction-Specific Tax & Regulatory Implementations:** Country-specific statutory calculation formulas (such as R&D tax-credit tables, regional carbon-tariff calculators, or government cost-accounting engines) implemented inside downstream rulepack repositories—only the open `sigil-pack.yaml` manifest and `evidence_graph.jsonld` interface contract live here.
3. **Executable Edge Firmware & Smart-Contract Bytecode:** Real-time shop-floor daemons, `< 5 ms` machine-hold Rust firmware, and deployed smart-contract implementation logic (maintained in separate downstream implementation repositories; `sigil-spec` publishes wire schemas and Solidity ABIs only).
4. **Proprietary Hardware Manufacturing & Statutory Certifications:** Custom PCB designs, functional human-safety certification (ISO 13849-1 / IEC 62061 / ISO 10218:2025), utility revenue-meter pattern approval, or legal/tax/accounting advice (all statutory tax, cost-accounting, and regulatory filings produced by downstream rulepacks remain customer-verified).
5. **Real Customer Data or Export-Controlled Technical Data:** Customer 3D CAD models, G-code, proprietary part drawings, and any export-controlled technical data (ITAR, EAR-600, CUI, or equivalent national defense control lists).

## 5. Born-Clean Synthetic Mandate & One-Way Dependency Law

* **100% Synthetic Fixtures:** Every example payload, FFT vector, vault diff fixture, and conformance test committed to `sigil-spec` MUST be synthetically generated or derived from public standards. Real factory logs or customer identifiers MUST NOT be committed.
* **One-Way Dependency:** Downstream open-source and commercial repositories MAY depend on immutable, versioned releases of `sigil-spec`. `sigil-spec` MUST NOT import from or depend on any downstream or proprietary codebase.
