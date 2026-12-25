<!-- SPDX-License-Identifier: Apache-2.0 -->

# `sigil-spec`

> **Maturity Status:** `v0.6.2` (Phase 1 Freeze — Stage 2 Pilot Candidate). All 9 Phase 1 Work Packages (`SPEC-01..05, 07..10`), Cross-Product Ecosystem `Gaps A–F`, 66 International Standards (`STD-01..10`), and Multi-Compiler / Cryptographic / Mutation / Fuzz Hardening are frozen and verified; `SPEC-06.1` (`rfcs/RFC-0001..0008.md` formal open RFC prose for `v1.0.0`) is scheduled for Phase 2. Pilot and downstream builds MUST pin an exact SemVer release tag and verify its SHA-256 digest.

`sigil-spec` is the open, vendor-neutral Layer 0 contract spine for the **Sigil Protocol**—an industrial telemetry, physics-verification, legal-metrology, and hardware-interoperability standard for manufacturing facilities worldwide.

In plain English, `sigil-spec` is the **shared wire dictionary and hardware compatibility rulebook** connecting heterogeneous shop-floor equipment (CNC mills, heat-treat furnaces, welders, presses, robots, and metrology instruments) to edge runtimes, cryptographic notaries, virtual factory simulators, and external ERP/MES adapters without vendor lock-in.

## What `sigil-spec` Standardizes (10 Contract Domains)

| Domain | Canonical Paths | Scope |
| :--- | :--- | :--- |
| **1. Contract Spine & Units** | `proto/sigil/v1/{common,envelope,telemetry_bridge}.proto`, `schemas/units/`, `schemas/json/v1/`, `abi/`, `gen/` | Core Protobuf v3 wire envelopes (16 payload discriminators, 72h offline buffer, W3C `traceparent`), 8-state machine execution & 30-day Shadow Mode bridge, 23-quantity SI/UCUM/UNECE Rec 20 catalog, 5 Solidity ABIs, 16/16 OPA Rego v1 guards, and deterministic codegen (`Rust` `#![no_std]` 70-struct wire codec, `TypeScript` `*Json` + JCS, `Python`, `Solidity`). |
| **2. PoMW Physics & Edge Safety** | `proto/sigil/v1/{pomw_archetypes,edge_reflex_safety}.proto`, `spec/pomw/` | Strict ISO 80000 SI-unit telemetry frames (IEEE 1459 3-phase bounds, AMS2750H pyrometry), dual-mode `f/f0` harmonic normalization (IEC 61000-4-7 200 ms + 10-cycle PLL / Mode 2 async resampling across 50/60 Hz grids), and `< 5 ms` equipment-protection / KERS blackout Z-retract / ISO 10218:2025 & ISO/CD 25785-1 (Committee Draft) safety-reflex schemas. |
| **3. Metrology, Time & Inspection** | `proto/sigil/v1/{metrology,epoch_time,dimensional_inspection}.proto` | Hard split between `OPERATIONAL_SUBMETER` and `TRADE_APPROVED_REVENUE` meters (`OIML R 46`, `MID`, `ANSI`, `CA_MC`, `AU_NMI`, `JP_JEMIC`), GNSS/PTP/RFC 8915 NTS `time_uncertainty_ms` offline catch-up bounds, and zero-CAD ISO 23952 QIF 3.0 / ASME B89.7.3.1 `U95` dimensional inspection summaries. |
| **4. Crypto & Privacy** | `proto/sigil/v1/{genealogy_dag,commitment}.proto`, `abi/ISigilDeviceKeyRegistryV1.abi.json`, `spec/security/` | Recursive serial/heat-lot Genealogy DAG nodes (XRF/OES alloy PMI, EN 10204 3.1/3.2, multi-facility OSP hops), fixed-cadence chaff-padded Merkle commitments, RFC 6962 Sec. 2.1 odd-leaf trees, RFC 8785 JCS transcripts with unique per-role domain prefixes, and on-chain/local owner-key sovereignty (`key_sovereignty.json`). |
| **5. Global HCL (`sigil-hcl`)** | `hcl/meters/`, `hcl/gateways/`, `hcl/sensors/`, `hcl/schema/`, `hcl/regions.yaml` | Vendor-neutral profiles across 6 global homologation regions (`NA_US_CA`, `EU_EEA_UK`, `AU_NZ`, `JP`, `IN`, `BR`) for 200–690 V (50/60 Hz) sub-meters (`1:8` RS-485 Modbus RTU), GSMA SGP.32 v1.2 eSIM + discrete TPM 2.0 gateways, and non-invasive shop-floor vibration/acoustic/tamper sensors. |
| **6. Vault & Recovery** | `proto/sigil/v1/{vault_golden_image,param_drift_alert}.proto`, `tests/vault/` | Mode-B read-only CNC/PLC controller Golden-Image SHA-256 tree manifests (ISO/IEC 11889 binary `TPMS_ATTEST` PCR 0..7 quotes) and 1-byte unauthorized parameter-drift / `>= 7.80` bits/byte ransomware OT isolation alerts. |
| **7. Rulepacks, VCs & Infra** | `schemas/rulepack/`, `schemas/credentials/`, `schemas/sdk/`, `proto/sigil/v1/verifiable_credentials_infra.proto`, `abi/ISigilMilestoneEscrowV1.abi.json` | Declarative OPA/Rego rulepack manifest (`sigil-pack.yaml`), 10-vertex JSON-LD Universal Evidence-Graph (`evidence_graph.jsonld`), signed pack lockfile, read-only ERP adapter schema, Chainlink CRE oracle & fast-pay escrow ABIs, W3C VC v2.0 71+ point EU ESPR Digital Product Passports, hardware-bound WebAuthn AAL3 FIDO2 HITL assertions, and dual-signed anti-rollback edge OTA manifests. |
| **8. ZK Witnesses** | `schemas/zk/pomw_witness_v1.json`, `proto/sigil/v1/{zk_witness,zk_proof_envelope}.proto`, `abi/ISigilZkPomwVerifierV1.abi.json`, `scripts/zk_schema_lint.py` | Exact 256-bit BN254 & Pallas prime-field witness schemas across 4 PoMW archetypes (Noir `UltraHonk` & Halo2 `KZG`/`IPA`), chain-bound 7-input proof/nullifier envelopes, and iterative multi-encoding zero-G-code-leakage linting. |
| **9. Guilds & Continuity** | `proto/sigil/v1/{guild_clearing,key_recovery_transfer}.proto`, `abi/ISigilGuildAndRecoveryV1.abi.json` | K-anonymous (`K >= 5`) hour-bucketed federated guild clearing bids, AS9102 Rev C dual-qualification capability tags, 24h-timelocked M-of-N owner key recovery (initiate/execute/cancel), dead-TPM rotation, and bilateral Carfax asset-sale provenance handoff. |
| **10. Standards, Sim & Conformance** | `spec/standards/`, `schemas/sim/`, `tests/conformance/`, `tests/security/`, `rfcs/`, `scripts/` | 28-standard traceability matrix, `sigil-sim` fault/spoof benchmark schema, JSON + binary `.pb` conformance harness (`verify_spec.py`), 70 adversarial negative vectors, 15/15 mutation tests, 1,400+ property fuzzers, and the RFC template (`rfcs/0000-template.md`; `RFC-0001..0008` in Phase 2). |

## Repository Navigation & Reading Order

| Document | Type | Purpose |
| :--- | :--- | :--- |
| [`CHARTER.md`](CHARTER.md) | Normative / Scope | Mission, 10 contract domains, explicit non-goals, and born-clean synthetic mandate. |
| [`spec.manifest.json`](spec.manifest.json) | Manifest | Pinned SemVer version (`0.6.2`), schema namespace URIs, and complete artifact inventory. |
| [`GOVERNANCE.md`](GOVERNANCE.md) | Governance | Decision authority, Stewarded Consensus model, and 4-class RFC review gates. |
| [`VERSIONING.md`](VERSIONING.md) | Normative | SemVer 2.0.0 stability rules, 90-day RC windows, and 18-month LTS gateway guarantees. |
| [`PROCESS.md`](PROCESS.md) | Process | How to author and submit specification RFCs (`rfcs/0000-template.md`). |
| [`HCL_POLICY.md`](HCL_POLICY.md) | Normative | Objective Mode A / Mode B / sensor hardware qualification rules and safety/metrology disclaimers. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Process | DCO v1.1 sign-off, SPDX headers, local verification CLI commands, and OSS license rules. |
| [`TRADEMARK.md`](TRADEMARK.md) | Legal | Apache-2.0 Section 6 brand reservation and conformance-claim tiers. |
| [`SECURITY.md`](SECURITY.md) | Security | Private coordinated vulnerability disclosure process (ISO/IEC 29147). |

## Quick Verification

```bash
# 1. Lint & check backwards compatibility of Protobuf v3 contracts under Buf STANDARD / FILE rules
buf build && buf lint
buf breaking --against '.git#branch=main'
# Note for direct protoc invocations (proto/zk_witness.proto mirrors proto/sigil/v1/zk_witness.proto):
# Pass `-I proto proto/sigil/v1/*.proto` rather than globbing `proto/**/*.proto`.

# 2. Compile & test generated Rust crate (pure heapless #![no_std] + alloc 70-struct wire codec)
RUSTFLAGS="-D warnings" cargo check --manifest-path gen/rust/Cargo.toml --no-default-features
RUSTFLAGS="-D warnings" cargo test --manifest-path gen/rust/Cargo.toml

# 3. Run codegen lockfile check, ZK linter, cross-vendor verifier, mutation/fuzz suites & 15-gate CI
python3 scripts/codegen.py --check
python3 scripts/zk_schema_lint.py --check
python3 scripts/verify_spec.py
python3 scripts/test_mutations.py
python3 scripts/test_fuzz_properties.py
python3 scripts/ci_verify.py
sha256sum -c SHA256SUMS
```

## License & Trademarks

All specification prose, Protobuf/JSON/JSON-LD schemas, Solidity ABIs, hardware profiles, and synthetic conformance vectors in this repository are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

Per Section 6 of the Apache License, Version 2.0, this license does not grant trademark rights. See [`TRADEMARK.md`](TRADEMARK.md) before using `"Sigil-Spec Compatible"` or `"Listed on sigil-hcl"` in product or marketing materials.
