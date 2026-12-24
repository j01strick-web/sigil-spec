<!-- SPDX-License-Identifier: Apache-2.0 -->

# `sigil-spec`

> **Maturity Status:** `v0.4.2` (Whole-of-Sigil Layer 0 Ecosystem Complete — All 9 Phase 1 WPs, `GAP-SP1..SP4` & Cross-Product `Gaps A–F` Closed). All 9 Phase 1 Work Packages (`SPEC-01..05, 07..10`), Cross-Product Ecosystem `Gaps A–F`, 28 International Standards (`STD-01..10`), and Multi-Language Compiler/Cryptographic Audit Hardening (`AUD-01..12` + `SPEC-06.2`) are verified prior to `v1.0.0`. Pilot and downstream builds MUST pin an exact SemVer release tag and verify its SHA-256 digest.

`sigil-spec` is the open, vendor-neutral Layer 0 contract spine for the **Sigil Protocol**—an industrial telemetry, physics-verification, legal-metrology, and hardware-interoperability standard for manufacturing facilities worldwide.

In plain English, `sigil-spec` is the **shared wire dictionary and hardware compatibility rulebook** connecting heterogeneous shop-floor equipment (CNC mills, heat-treat furnaces, welders, presses, and metrology instruments) to edge runtimes, cryptographic notaries, virtual factory simulators, and external ERP/MES adapters without vendor lock-in.

## What `sigil-spec` Standardizes (10 Contract Domains)

| Domain | Canonical Paths | Scope |
| :--- | :--- | :--- |
| **1. Contract Spine** | `proto/sigil/v1/`, `abi/`, `schemas/json/v1/`, `gen/` | Core Protobuf v3 wire envelopes, JSON Schema Draft 2020-12 definitions, Solidity ABIs, and deterministic cross-language codegen (`Rust`, `TypeScript`, `Python`, `Solidity`) + Rego policy stubs. |
| **2. PoMW Physics** | `proto/sigil/v1/pomw_archetypes.proto`, `spec/pomw/` | Strict ISO 80000 SI-unit telemetry frames and dimensionless `f/f0` harmonic normalization (50 Hz / 60 Hz grid invariance) across Rotary/Subtractive, Thermal/Batch, Arc/Deposition, and Cyclic/Mechanical machines. |
| **3. Metrology & Time** | `proto/sigil/v1/metrology.proto`, `proto/sigil/v1/epoch_time.proto` | Explicit split between `OPERATIONAL_SUBMETER` and `TRADE_APPROVED_REVENUE` meters (`OIML R 46`, `MID`, `ANSI`, `CA_MC`, `AU_NMI`) plus GNSS/NTS `time_uncertainty_ms` offline catch-up bounds. |
| **4. Crypto & Privacy** | `proto/sigil/v1/genealogy_dag.proto`, `proto/sigil/v1/commitment.proto` | Recursive serial/heat-lot Genealogy DAG nodes (XRF/OES alloy hash links, OSP hops), fixed-cadence chaff-padded Merkle commitments, and owner-key sovereignty envelopes. |
| **5. Global HCL (`sigil-hcl`)** | `hcl/meters/`, `hcl/gateways/`, `hcl/schema/`, `hcl/regions.yaml` | Vendor-neutral profiles for wide-range 200–690 V (50/60 Hz) sub-meters (1:8 RS-485 Modbus RTU fan-out) and GSMA SGP.32 eSIM / TPM 2.0 gateways across global homologation regions. |
| **6. Vault & Recovery** | `proto/sigil/v1/vault_golden_image.proto`, `proto/sigil/v1/param_drift_alert.proto`, `tests/vault/` | Mode-B read-only CNC/PLC controller Golden-Image SHA-256 tree manifests and 1-byte unauthorized parameter-drift / ransomware diff alerts. |
| **7. Rulepack Spine** | `schemas/rulepack/` | Open declarative rulepack manifest (`sigil-pack.yaml`), JSON-LD Universal Evidence-Graph contract (`evidence_graph.jsonld`), and Ed25519/P-256 pack-signing lockfile spec (zero hardcoded statutes). |
| **8. ZK Witnesses** | `schemas/zk/`, `proto/sigil/v1/zk_proof_envelope.proto`, `scripts/` | Canonical field-element witness serialization for 4-archetype ZK-PoMW circuits (Noir/Halo2), blinded proof/nullifier envelopes, and zero-G-code-leakage schema linting. |
| **9. Guilds & Recovery** | `proto/sigil/v1/guild_clearing.proto`, `proto/sigil/v1/key_recovery_transfer.proto` | K-anonymous (`K >= 5`) federated guild clearing bids, AS9102 dual-qualification capability tags, M-of-N owner key recovery, dead-TPM rotation, and used-machine provenance handoff. |
| **10. RFC & Conformance** | `rfcs/`, `tests/conformance/`, `scripts/verify_spec.py` | Open IEEE/ISO-aligned RFC specifications (`RFC-0001..0008`) and cross-vendor JSON/binary synthetic conformance test vectors. |

## Repository Navigation & Reading Order

| Document | Type | Purpose |
| :--- | :--- | :--- |
| [`CHARTER.md`](CHARTER.md) | Normative / Scope | Mission, 10 contract domains, explicit non-goals, and born-clean synthetic mandate. |
| [`spec.manifest.json`](spec.manifest.json) | Manifest | Pinned SemVer version (`0.4.2`), schema namespace URIs, and artifact inventory. |
| [`GOVERNANCE.md`](GOVERNANCE.md) | Governance | Decision authority, Stewarded Consensus model, and 4-class RFC review gates. |
| [`VERSIONING.md`](VERSIONING.md) | Normative | SemVer 2.0.0 stability rules, 90-day RC windows, and 18-month LTS gateway guarantees. |
| [`PROCESS.md`](PROCESS.md) | Process | How to author and submit specification RFCs (`rfcs/0000-template.md`). |
| [`HCL_POLICY.md`](HCL_POLICY.md) | Normative | Objective Mode A / Mode B hardware qualification rules and safety/metrology disclaimers. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Process | DCO v1.1 sign-off, SPDX headers, Buf / JSON Schema linting, and OSS license rules. |
| [`TRADEMARK.md`](TRADEMARK.md) | Legal | Apache-2.0 Section 6 brand reservation and conformance-claim tiers. |
| [`SECURITY.md`](SECURITY.md) | Security | Private coordinated vulnerability disclosure process (ISO/IEC 29147). |

## Quick Verification

```bash
# Lint Protobuf v3 contracts under Buf STANDARD rules
buf lint

# Check backwards compatibility against a baseline tag or main
buf breaking --against '.git#branch=main'

# Note for direct protoc invocations (proto/zk_witness.proto is a path mirror of proto/sigil/v1/zk_witness.proto):
# Pass `-I proto proto/sigil/v1/*.proto` rather than globbing `proto/**/*.proto`.
```

## License & Trademarks

All specification prose, Protobuf/JSON/JSON-LD schemas, Solidity ABIs, hardware profiles, and synthetic conformance vectors in this repository are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

Per Section 6 of the Apache License, Version 2.0, this license does not grant trademark rights. See [`TRADEMARK.md`](TRADEMARK.md) before using `"Sigil-Spec Compatible"` or `"Listed on sigil-hcl"` in product or marketing materials.
