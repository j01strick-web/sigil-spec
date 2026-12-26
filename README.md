<!-- SPDX-License-Identifier: Apache-2.0 -->

# `sigil-spec`

> **Maturity Status:** `v0.6.10` (Phase 1 Freeze — Stage 2 Pilot Candidate). All 9 Phase 1 Work Packages (`SPEC-01..05, 07..10`), Cross-Product Ecosystem `Gaps A–F`, 66 Traced International Standards (`STD-01..10`, `BP-01..74`), Red-Team Passes 1–12, and Optimization Passes 1–4 are frozen and verified; `SPEC-06.1` (`rfcs/RFC-0001..0008.md` formal open RFC prose for `v1.0.0`) is scheduled for Phase 2. Pilot and downstream builds MUST pin an exact SemVer release tag and verify its `codegen.lock.json` Merkle root and `SHA256SUMS` digest.

`sigil-spec` is the open, vendor-neutral Layer 0 contract spine for the **Sigil Protocol**—an industrial telemetry, physics-verification, legal-metrology, and hardware-interoperability standard for manufacturing facilities worldwide.

In plain English, `sigil-spec` is the **shared wire dictionary and hardware compatibility rulebook** connecting heterogeneous shop-floor equipment (CNC mills, heat-treat furnaces, welders, presses, robots, and metrology instruments) to edge runtimes, cryptographic notaries, virtual factory simulators, and external ERP/MES adapters without vendor lock-in.

## What `sigil-spec` Standardizes (10 Contract Domains)

| Domain | Canonical Paths | Scope |
| :--- | :--- | :--- |
| **1. Contract Spine & Units** | `proto/sigil/v1/{common,envelope,telemetry_bridge}.proto`, `schemas/units/`, `schemas/json/v1/`, `schemas/schema_catalog.json`, `abi/`, `gen/` | Core Protobuf v3 wire envelopes (18 `.proto` files, 16 `EnvelopePayloadKind` discriminators, 72h offline buffer, W3C `traceparent`/`tracestate`), 8-state machine execution & Shadow Mode bridges (MTConnect v2.5/2.6, OPC UA, ROS 2, Sparkplug 3.0, EtherNet/IP, PROFINET, IEC 63278-1 AAS v3.1), 23-quantity SI/UCUM/UNECE Rec 20 catalog, 31 Draft 2020-12 JSON Schemas, offline air-gapped `schema_catalog.json`, 5 ERC-5267/ERC-165 Solidity ABIs, 9 OPA Rego v1 guard modules (`16/16` payloads), and deterministic codegen (`Rust` `#![no_std]` 72-struct wire codec with 27 heapless 32-bit ARM Cortex-M structs, `TypeScript` 70 `*Json` interfaces + JCS, `Python`, `Solidity`). |
| **2. PoMW Physics & Edge Safety** | `proto/sigil/v1/{pomw_archetypes,edge_reflex_safety}.proto`, `spec/pomw/` | Strict ISO 80000 SI-unit telemetry frames (IEEE 1459 3-phase bounds, ISO 14955, ISO 20816-1/-3, ISO 13399, ISO 17662/4063, SAE AMS2750H pyrometry), dual-mode `f/f0` harmonic normalization (IEC 61000-4-7 10-cycle PLL / Mode 2 Hann-sinc resampling + Goertzel DFT across 50/60 Hz grids), and `< 5 ms` equipment-protection / KERS blackout Z-retract / ISO 10218:2025, EN ISO 13855:2024, ISO/CD 25785-1 (Committee Draft), NFPA 660:2025 & ISO 8573-1 safety-reflex schemas. |
| **3. Metrology, Time & Inspection** | `proto/sigil/v1/{metrology,epoch_time,dimensional_inspection}.proto` | Hard split between `OPERATIONAL_SUBMETER` and `TRADE_APPROVED_REVENUE` meters (`OIML R 46`, `OIML D 31:2023`, `IEC 61557-12`, `MID`, `ANSI`, `CA_MC`, `AU_NMI`, `JP_JEMIC`, `PTB DCC v3.3+`), GNSS / `IEEE 1588-2019` anti-leap-smear PTP / RFC 8915 NTS `time_uncertainty_ms` offline catch-up bounds, and zero-CAD ISO 23952 QIF 3.0 / DMIS / STEP AP242 Ed. 4 / ASME B89.7.3.1 `U95` / SAE AS9103 `Cpk` dimensional inspection summaries. |
| **4. Crypto & Privacy** | `proto/sigil/v1/{genealogy_dag,commitment}.proto`, `abi/ISigilDeviceKeyRegistryV1.abi.json`, `spec/security/` | Recursive serial/heat-lot Genealogy DAG nodes (distinct parent digests, XRF/OES alloy PMI, EN 10204 3.1/3.2, ISO/ASTM 52904:2024 LPBF powder reuse, DICONDE NDT, UNTP/EPCIS 2.0, multi-facility OSP hops), fixed-cadence chaff-padded Merkle commitments, RFC 6962 Sec. 2.1 odd-leaf trees, RFC 8785 JCS transcripts with unique per-role domain prefixes, PQC crypto-agility (`FIPS 203` ML-KEM, `FIPS 204` ML-DSA-65 / `HYBRID_P256_ML_DSA_65`, `FIPS 205` SLH-DSA-128s, `BLAKE3`, `RFC 9591` FROST, `ERC-1271`/`7913`), CycloneDX v1.7 CBOM (`13` OID assets), and owner-key sovereignty (`key_sovereignty.json`). |
| **5. Global HCL (`sigil-hcl`)** | `hcl/meters/`, `hcl/gateways/`, `hcl/sensors/`, `hcl/schema/`, `hcl/regions.yaml` | Vendor-neutral profiles across 6 global homologation regions (`NA_US_CA`, `EU_EEA_UK`, `AU_NZ`, `JP`, `IN`, `BR`) for 200–690 V (50/60 Hz) sub-meters (`1:8` RS-485 Modbus RTU, `IEC 61557-12`), GSMA SGP.32 v1.2 eSIM / `5G NR RedCap` + discrete TPM 2.0 / TCG DICE v1.2 / SPDM 1.4.1 / `EN 18031-1:2024` / `ISA/IEC 62443-4-2` gateways, and non-invasive shop-floor vibration/acoustic/tamper sensors. |
| **6. Vault & Recovery** | `proto/sigil/v1/{vault_golden_image,param_drift_alert}.proto`, `tests/vault/` | Mode-B read-only CNC/PLC controller Golden-Image SHA-256 tree manifests (`IEC 61131-10` PLCopen XML, SEC Rule 17a-4(f) WORM, ISO/IEC 11889 binary `TPMS_ATTEST` PCR 0..7 quotes) and 1-byte unauthorized parameter-drift / `>= 7.80` bits/byte ransomware OT isolation alerts with `(EU) 2023/1230` logging. |
| **7. Rulepacks, VCs & Infra** | `schemas/rulepack/`, `schemas/credentials/`, `schemas/sdk/`, `proto/sigil/v1/verifiable_credentials_infra.proto`, `abi/ISigilMilestoneEscrowV1.abi.json` | Declarative OPA/Rego rulepack manifest (`sigil-pack.yaml`), 10-vertex W3C PROV-O / Dataspace Protocol / W3C ODRL 2.2 Evidence-Graph (`evidence_graph.jsonld`), SLSA v1.2 / SCITT signed pack lockfile, WASI 0.2/0.3 ERP adapter schema, Chainlink CRE & EnergyTag hourly Scope 2 oracles, pull-over-push milestone escrow ABI, W3C VC v2.0 / Bitstring Status List / EU ESPR DPP / `(EU) 2023/1542` Battery Passport / WBCSD PACT v3.0, EU AI Act Art. 14 WebAuthn AAL3 FIDO2 HITL assertions, and dual-signed IETF SUIT anti-rollback edge OTA manifests. |
| **8. ZK Witnesses** | `schemas/zk/pomw_witness_v1.json`, `proto/sigil/v1/{zk_witness,zk_proof_envelope}.proto`, `abi/ISigilZkPomwVerifierV1.abi.json`, `scripts/zk_schema_lint.py` | Canonical prime-field witness schemas across 4 PoMW archetypes (Noir `UltraHonk` BN254, Halo2 `KZG` BN254 / `IPA` Pallas, Plonky3 `FRI/STARK` BabyBear 8x31-bit, and Nova `IVC`), chain-bound 7-input proof/nullifier envelopes, and iterative multi-encoding zero-G-code/CAD/archive leakage linting. |
| **9. Guilds & Continuity** | `proto/sigil/v1/{guild_clearing,key_recovery_transfer}.proto`, `abi/ISigilGuildAndRecoveryV1.abi.json` | K-anonymous (`K >= 5`) hour-bucketed federated guild clearing bids, AS9102 Rev C / IA9100 / Nadcap / blinded SPRS dual-qualification capability tags, 24h-timelocked M-of-N owner key recovery (initiate/execute/cancel), dead-TPM rotation, and bilateral Carfax asset-sale provenance handoff (`NIST SP 800-88 Rev. 2` / `IEEE 2883`). |
| **10. Standards, Sim & Conformance** | `spec/standards/`, `schemas/sim/`, `tests/conformance/`, `tests/security/`, `rfcs/`, `scripts/` | **66-standard** traceability matrix, `sigil-sim` fault/spoof benchmark schema, JSON + binary `.pb` conformance harness (`verify_spec.py`), **78 schema + 3 crypto/semantic** adversarial negative vectors, **45/45** parallel mutation tests, **1,400+** seeded property fuzzers, unified `--full-suite` runner, benchmark harness (`benchmark_repo.py`), and RFC template (`rfcs/0000-template.md`; `RFC-0001..0008` in Phase 2). |

## Repository Navigation & Reading Order

| Document | Type | Purpose |
| :--- | :--- | :--- |
| [`CHARTER.md`](CHARTER.md) | Normative / Scope | Mission, 10 contract domains, explicit non-goals, and born-clean synthetic mandate. |
| [`spec.manifest.json`](spec.manifest.json) | Manifest | Pinned SemVer version (`0.6.10`), schema namespace URIs, and complete artifact inventory. |
| [`GOVERNANCE.md`](GOVERNANCE.md) | Governance | Decision authority, Stewarded Consensus model, 4-class RFC review gates, and 4-job zero-trust CI. |
| [`VERSIONING.md`](VERSIONING.md) | Normative | SemVer 2.0.0 stability rules, dual-reserved tags, offline schema catalog, PQC agility, and 18-month LTS guarantees. |
| [`PROCESS.md`](PROCESS.md) | Process | How to author and submit specification RFCs (`rfcs/0000-template.md`). |
| [`HCL_POLICY.md`](HCL_POLICY.md) | Normative | Objective Mode A / Mode B / sensor hardware qualification rules, OT cyber baselines, and statutory disclaimers. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Process | DCO v1.1 sign-off, OpenChain SPDX headers, ZDR AI provenance, local verification CLI, and OSS license rules. |
| [`TRADEMARK.md`](TRADEMARK.md) | Legal | Apache-2.0 Section 6 brand reservation and conformance-claim tiers. |
| [`SECURITY.md`](SECURITY.md) | Security | Private coordinated vulnerability disclosure (ISO/IEC 29147, OpenChain ISO/IEC 18974, EU CRA CSAF 2.0, CBOM). |

## Quick Verification

```bash
# 1. Lint & check backwards compatibility of Protobuf v3 contracts under Buf STANDARD / FILE rules
buf build && buf lint
buf breaking --against '.git#branch=main'
# Note for direct protoc invocations (proto/zk_witness.proto mirrors proto/sigil/v1/zk_witness.proto):
# Pass `-I proto proto/sigil/v1/*.proto` rather than globbing `proto/**/*.proto`.

# 2. Compile, lint & test generated Rust crate (pure heapless #![no_std] 32-bit ARM + alloc 72-struct wire codec)
RUSTFLAGS="-D warnings" cargo check --manifest-path gen/rust/Cargo.toml --no-default-features --target thumbv7em-none-eabihf
cargo clippy --manifest-path gen/rust/Cargo.toml --no-default-features -- -D warnings
RUSTFLAGS="-D warnings" cargo test --manifest-path gen/rust/Cargo.toml

# 3. Run unified in-process 15-gate + 45-mutant + 1,400+ fuzz verification suite & manifest check
python3 -B -W error scripts/ci_verify.py --full-suite
sha256sum -c SHA256SUMS

# (Optional) Run individual verification tools standalone
python3 -B scripts/codegen.py --check
python3 -B -W error scripts/zk_schema_lint.py --check
python3 -B scripts/verify_spec.py
python3 -B scripts/test_mutations.py
python3 -B scripts/test_fuzz_properties.py
python3 -B scripts/benchmark_repo.py --repeats 3
```

## License & Trademarks

All specification prose, Protobuf/JSON/JSON-LD schemas, Solidity ABIs, hardware profiles, and synthetic conformance vectors in this repository are licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

Per Section 6 of the Apache License, Version 2.0, this license does not grant trademark rights. See [`TRADEMARK.md`](TRADEMARK.md) before using `"Sigil-Spec Compatible"` or `"Listed on sigil-hcl"` in product or marketing materials.
