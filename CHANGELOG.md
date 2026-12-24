<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

All notable normative and editorial changes to `sigil-spec` are documented in this file. This project adheres to [Semantic Versioning 2.0.0](VERSIONING.md).

## [0.3.1] - 2026-12-24 (Standards & Cryptographic Compliance Patch — Closes `STD-01` through `STD-10`)

### Added & Hardened
- **`STD-01` EIP-7951 (`0x0100`), NIST FIPS 186-5 & RFC 8032 Public Key Material (`proto/sigil/v1/common.proto`, `commitment.proto`, `key_recovery_transfer.proto`):** Added `PublicKeyMaterial` (`p256_qx_be_32`, `p256_qy_be_32`, `ed25519_pk_32`, `rsa_spki_der`), on-curve `secp256r1` validation, domain-separated fingerprint derivation rules, and real 160-byte `P256VERIFY` cryptographic test vectors.
- **`STD-02` ISO/IEC 11889 TPM 2.0 `TPMS_ATTEST` Quote Binding (`proto/sigil/v1/vault_golden_image.proto`):** Added `tpms_attest_quote_bytes` (`magic = 0xff544347`, `type = 0x8018`, `extraData` tree-root nonce, `clockInfo.safe = 1`, `pcrDigest`) and binary unmarshaling + AK signature verification.
- **`STD-03` W3C WebAuthn / FIDO2 CTAP2 AAL3 Assertion Binding (`proto/sigil/v1/verifiable_credentials_infra.proto`):** Added raw `authenticator_data_bytes` (`>= 37` bytes, `UP = 0x01`, `UV = 0x04`), `client_data_json_bytes`, and `fido2_sign_count` verified over `authenticatorData || SHA-256(clientDataJSON)`.
- **`STD-04` IETF RFC 8785 (JCS) & W3C RDFC-1.0 Canonicalization (`spec/security/cryptographic_canonicalization.md`, `gen/python/`):** Standardized deterministic RFC 8785 JSON canonicalization and added `jcs_canonicalize_str` helpers + SHA-256 conformance vectors.
- **`STD-05` IEC 61000-4-7 200 ms (10/12-Cycle) Rectangular Window & IEEE 1459 Power (`proto/sigil/v1/pomw_archetypes.proto`, `spec/pomw/harmonic_normalization.md`):** Added `HarmonicWindowStandard` supporting 200 ms IEC 61000-4-7 (`10` cycles @ 50 Hz / `12` cycles @ 60 Hz) alongside 10-cycle PLL mode, plus `nonfundamental_distortion_power_va`.
- **`STD-06` Complete 23-Quantity ISO/IEC 80000, BIPM SI, UCUM & UNECE Rec 20 Unit Catalog (`schemas/units/si_unit_catalog.json`):** Expanded catalog from 14 to all 23 coherent SI wire quantities with exact UCUM and UNECE Rec 20 (OPC UA `EUInformation`) codes.
- **`STD-07` W3C VC Data Model v2.0 (15 May 2025 Recommendation) & EU ESPR DPP (`schemas/credentials/w3c_vc_v2_credential.schema.json`, `sigil_vc_v2_dpp.jsonld`):** Removed deprecated 2018 v1 namespace, enforced `@context[0] == "https://www.w3.org/ns/credentials/v2"`, RFC 3339 `validFrom`/`validUntil`, `relatedResource` `digestSRI`, `eddsa-jcs-2022` `DataIntegrityProof`, `DppGranularityLevel`, and ISO/IEC 15459 / IEC 61406 persistent product URIs.
- **`STD-08` ISO 23952:2020 (QIF 3.0), SAE AS9102 Rev C & SAE AMS2750H-2024 (`dimensional_inspection.proto`, `guild_clearing.proto`, `pomw_archetypes.proto`):** Added QIF 3.0 `QPId` commitments, `MetrologyDataFormat`, AS9102 Rev C `fai_type`, `part_type`, `<= 730`-day lapse cap, distinct reviewer/approver signatures, and AMS2750H furnace class (1–6), instrument type (A–E), and SAT/TUS expiry fields.
- **`STD-09` & `STD-10` IETF RFC 9562 UUIDv7/UUIDv4, W3C Trace Context, SemVer Harmonization & 28-Standard Matrix (`common.schema.json`, `spec/standards/standards_traceability_matrix.json`):** Blocked timestamp-leaking UUIDv7 on blinded ZK/Guild IDs, harmonized SemVer patterns across all JSON/YAML schemas, added Gate 14 verification, and expanded adversarial blocks to 54/54 (`ADV-45`..`ADV-54`).


### Added
- **`Gap A` — Canonical Machine-State Taxonomy, Lossless SI Unit Dictionary & MTConnect/OPC UA/ROS 2 Bridges (`proto/sigil/v1/telemetry_bridge.proto`, `schemas/json/v1/telemetry_bridge.schema.json`, `schemas/units/si_unit_catalog.json`):**
  - Added 8-state `MachineExecutionState` enum, `ShadowModeIngestPosture` (`PASSIVE_30DAY_SHADOW` vs. `ACTIVE_PRODUCTION_ENFORCED`), `ProtocolFieldMapping` for MTConnect v2, OPC UA (IEC 62541), ROS 2 DDS, Modbus, and IO-Link, and an exact rational BIPM SI / NIST SP 811 unit conversion dictionary across 14 industrial physical quantities.
- **`Gap B` — `< 5 ms` Hardware Safety Reflex, Black-Box Crash Log, KERS Blackout Retract & ISO 10218/25785 Separation (`proto/sigil/v1/edge_reflex_safety.proto`, `schemas/json/v1/edge_reflex_safety.schema.json`):**
  - Added `EdgeReflexInterrupt`, `KersBlackoutTelemetry`, and `RobotSafetySeparationTelemetry` covering `< 5 ms` (`2.85 ms`) spindle overload holds, 2 MSPS acoustic-emission tool fracture, RFID `CRC32` tool checks, `< 10 ms` KERS super-capacitor `G10.6` Z-retract, NFPA 484 wet-scrubber locks, ISO 10218:2025 Speed & Separation Monitoring, and ISO 25785-1 humanoid Zero-Energy Pose Collapse behind certified physical safety relays.
- **`Gap C` — `sigil-hcl` Auxiliary Vibration, 2 MSPS Acoustic Emission & Tamper Sensor Profiles (`hcl/schema/sensor.json`, `hcl/sensors/*.yaml`):**
  - Added schema and provisional profiles for magnetic clamp-on tri-axial MEMS vibration/temperature pods, 2 MSPS piezoelectric acoustic-emission transducers, and dual-channel chassis/door tamper sensors.
- **`Gap D` — Vendor-Neutral CMM & Dimensional Inspection Summary IR (`proto/sigil/v1/dimensional_inspection.proto`, `schemas/json/v1/dimensional_inspection.schema.json`):**
  - Standardized ASME B89.7.3.1 `U95`-guardbanded inspection summaries (`ACCEPTED_WITHIN_GUARDBAND`, `OPTICAL_REFEREE_GUARDBAND_HOLD`, `MRB_QUARANTINE`, `REJECTED_EXPIRED_GAGE_LOCKOUT`) bridging Zeiss CALYPSO, Hexagon PC-DMIS, optical referee, and touch-probe records to AS9102 Rev C Form 3 FAIRs with zero 3D CAD geometry exposure.
- **`Gap E` — `sigil-sdk` ~200-Line Adapter Manifest & `sigil-sim` Spoofing/Fault Benchmark Schemas (`schemas/sdk/sigil-adapter.schema.json`, `tests/sdk/sigil-adapter.sample.yaml`, `schemas/sim/fault_spoof_scenario.schema.json`, `tests/sim/aircut_and_drycycle_spoof_scenarios.json`):**
  - Defined read-only ERP/machine adapter manifests and deterministic virtual-factory anti-spoofing benchmark scenarios (Ti-6Al-4V air-cut spoof, dry-cycle molding spoof, and 24,000 RPM spindle crash hold).
- **`Gap F` — Milestone Escrow & Chainlink CRE ABI/Proto, W3C VC v2 / EU ESPR DPP, FIDO2 HITL MCP Gate & Sovereign OTA (`abi/ISigilMilestoneEscrowV1.abi.json`, `proto/sigil/v1/verifiable_credentials_infra.proto`, `schemas/credentials/sigil_vc_v2_dpp.jsonld`, `schemas/json/v1/verifiable_credentials_infra.schema.json`):**
  - Added `ISigilMilestoneEscrowV1` ABI, Byzantine-quorum `ExternalOracleAttestation`, 71+ attribute `DigitalProductPassportEnvelope` (EU ESPR, Scan-to-Verify badges, Worker Skill Passports), shift-bound `Fido2HumanApprovalAssertion` for MCP AI copilot drafts, dual-signed `SignedEdgeOtaAndResidencyManifest`, OPA guard `gen/rego/sigil/v1/safety_hitl_and_ota_guard.rego`, Gate 13 CI verification, and 10 new adversarial exploit vectors (`ADV-35`..`ADV-44`, blocking 44/44 negative schema exploits).


### Added
- **`SPEC-08.1` 4-Archetype ZK-PoMW Circuit Canonical Field-Element & Witness Input Schema (`proto/sigil/v1/zk_witness.proto`, `proto/zk_witness.proto`, `schemas/zk/pomw_witness_v1.json`):**
  - Locked public and private Noir (`UltraHonk` BN254) and Halo2 (`KZG` BN254 / `IPA` Pallas) witness serialization across Rotary/Subtractive, Thermal/Batch, Arc/Deposition, and Cyclic/Mechanical circuits with strict modulo-$p$ field-element bounds and coarse logarithmic `VerifiedWorkMagnitudeTier` bucketing.
- **`SPEC-08.2` Blinded ZK Proof Envelope, Nullifier Schema & Zero-G-Code-Leakage Validator (`proto/sigil/v1/zk_proof_envelope.proto`, `schemas/json/v1/zk_proof_envelope.schema.json`, `scripts/zk_schema_lint.py`, `tests/conformance/spec_08_zk_pomw_vectors.json`):**
  - Added `ZkPomwProofEnvelope` and `ZkNullifierRecord` bound directly to `ISigilZkPomwVerifierV1.verifyPomwProof` (`ONC-V3-08`), OPA guard `gen/rego/sigil/v1/zk_witness_privacy_guard.rego`, and standalone CLI/CI validator `scripts/zk_schema_lint.py` preventing accidental inclusion of G-code, 3D toolpath coordinates, or raw part cycle times.
- **`SPEC-09.1` K-Anonymous (`K >= 5`) Guild Clearing Bid & AS9102 Dual-Qualification Capability Schema (`proto/sigil/v1/guild_clearing.proto`, `schemas/json/v1/guild_clearing.schema.json`):**
  - Defined progressive Tier A/B/C federated guild trust badges, `KAnonymityCohortEnvelope` (`anonymity_set_size_k >= 5` floor, coarse `<= 4`-char geohash prefix), sealed price commitments, ZK capacity nullifiers, and mandatory `As9102DualQualificationRecord` constraints for Tier A aerospace overflow (`ONC-V3-07`).
- **`SPEC-09.2` Owner M-of-N Key-Recovery, Dead-TPM Rotation & Asset-Sale ('Carfax') Transfer Schema (`proto/sigil/v1/key_recovery_transfer.proto`, `schemas/json/v1/key_recovery_transfer.schema.json`, `abi/ISigilGuildAndRecoveryV1.abi.json`, `tests/conformance/spec_09_guild_and_recovery_vectors.json`):**
  - Standardized 24-hour-timelocked M-of-N guardian key recovery, dead-TPM 2.0 silicon/board swap attestations, and bilateral used-machine `AssetSaleCarfaxTransfer` handoffs transferring SI health pedigrees with `seller_jobs_and_customer_history_purged = true` and `seller_local_keys_and_buffers_zeroized = true` (`ONC-V3-09`), plus OPA guard `gen/rego/sigil/v1/guild_and_recovery_guard.rego`.
- **12-Gate CI & 34-Vector Adversarial Suite (`scripts/ci_verify.py`, `tests/security/adversarial_vectors.json`):**
  - Added Gate 12 end-to-end ZK/Guild/Recovery verification and 8 new adversarial exploit vectors (`ADV-27`..`ADV-34`, blocking 34/34 negative schema exploits).


### Added
- **`SPEC-07.1` Mode-B Controller Golden-Image Snapshot & SHA-256 Tree Manifest (`proto/sigil/v1/vault_golden_image.proto`, `schemas/json/v1/vault_golden_image.schema.json`):**
  - Standardized read-only backup envelopes across Fanuc FOCAS, Siemens Sinumerik, Haas NGC, Heidenhain TNC, Mazak Smooth, Okuma OSP, and IEC 61131-3 PLCs with WORM retention policies, strict CAD/G-code exclusion (`zero_part_program_gcode_included = true`), RFC 6962 domain-separated SHA-256 Merkle trees (`SIGIL:V1:VAULT_LEAF\x00`), and discrete TPM 2.0 PCR quote bindings (`tests/vault/golden_image_fanuc_siemens_haas_valid.json`).
- **`SPEC-07.2` Unauthorized Parameter-Drift & Ransomware Diff Alert (`proto/sigil/v1/param_drift_alert.proto`, `schemas/json/v1/param_drift_alert.schema.json`, `tests/vault/param_drift_1byte_and_ransomware_vectors.json`):**
  - Added `ParamDriftAlert` and `ByteRangeDiffHunk` validating 1-byte stealth parameter edits (`changed_byte_length = 1`), FIDO2-gated maintenance ECN windows, and high-entropy (`>= 7.80` bits/byte) ransomware encryption lockouts consumed by `sigil-nerve` (`NRV-V3-09`) and `sigil-mrp`, plus OPA guard `gen/rego/sigil/v1/vault_drift_guard.rego`.
- **`SPEC-10.1` Declarative Rulepack Manifest (`sigil-pack.yaml`) & Universal Evidence-Graph Contract (`schemas/rulepack/sigil-pack.schema.json`, `schemas/rulepack/evidence_graph.jsonld`, `schemas/rulepack/evidence_graph.schema.json`, `tests/rulepack/sigil-pack.sample.yaml`):**
  - Defined pure, deterministic OPA/Rego v1 rulepack manifest rules (`requires_raw_cad_or_gcode = false`, `network_and_wallclock_syscalls_prohibited = true`) and the `@protected` JSON-LD 1.1 Universal Evidence-Graph shared across `sigil-sdk`, `sigil-mrp`, and `sigil-packs`.
- **`SPEC-10.2` Rulepack Cryptographic Signing, Jurisdiction Effectivity-Date & Lockfile (`proto/sigil/v1/pack_signature.proto`, `schemas/rulepack/pack_signature.proto`, `schemas/rulepack/pack_signature.schema.json`, `schemas/rulepack/lockfile.schema.json`, `schemas/rulepack/lockfile.json`):**
  - Enforced canonical Ed25519 and NIST P-256 (EIP-7951 low-S) rulepack signatures, non-overlapping `[effective_from_unix_ms, effective_until_unix_ms)` statutory effectivity windows, `RulepackEvidenceAttestation` wire payloads, OPA guard `gen/rego/sigil/v1/rulepack_lockfile_guard.rego`, and conformance vectors (`tests/conformance/spec_10_rulepack_and_evidence_vectors.json`).
- **11-Gate CI & Adversarial Regression Expansion (`scripts/ci_verify.py`, `tests/security/adversarial_vectors.json`):**
  - Added Gate 11 end-to-end verification and 8 new adversarial exploit vectors (`ADV-19`..`ADV-26`, bringing total schema exploit blocks to 26/26).


### Security & Bug Fixes
- **On-Chain Calldata Privacy Fix (`SEC-01` — `abi/ISigilCommitmentAnchorV1.abi.json`):** Removed `uint32 chaffLeafCount` from `anchorEpochCommitment` calldata and replaced it with `blindedLeafCountCommitment`, `prevEpochMerkleRoot`, `epochWindowStartUnixMs`, `epochCadenceS`, and `fixedTreeDepth` so public EVM transactions leak zero shift-utilization volume; added `SignatureMalleabilityHighS` and `BrokenPreviousEpochChain` custom errors plus additive `target_chain_id` on `FixedCadenceEpochCommitment`.
- **Cryptographic Canonicalization & EIP-7951 Low-S Enforcement (`SEC-02` — `spec/security/cryptographic_canonicalization.md`, `gen/*`):** Standardized 7 domain-separation byte prefixes (`SIGIL:V1:*` with RFC 6962 `0x00`/`0x01` leaf-node separation), mandatory secp256r1/EIP-7951 `low-S` (`1 <= s <= floor(n/2)`) signature canonicalization, IEEE-754 `-0.0 -> +0.0` normalization and `NaN`/`+-Infinity` rejection, and canonicalized all positive conformance fixtures.
- **CI Supply-Chain & Multi-Commit DCO Hardening (`SEC-03` — `.github/workflows/codegen.yml`, `scripts/verify_minisign.py`):** Added cryptographic Ed25519 + BLAKE2b-512 Minisign verification of `buf` releases against Buf's official public key prior to binary execution, verified DCO `Signed-off-by` across full multi-commit push ranges, eliminated direct `${{ ... }}` shell interpolation in `run:` steps, set `persist-credentials: false`, and added `timeout-minutes: 10`.
- **Schema & OPA Rego Exploit Closures (`SEC-04`..`BUG-08` — `schemas/json/v1/*.json`, `hcl/schema/*.json`, `gen/rego/sigil/v1/*.rego`):**
  - Enforced exact scheme-specific even hex signature lengths (`128` hex for P-256/Ed25519; `512/768/1024` hex for RSA-PSS), strict RFC 4648 base64 `payload_base64`, URN regexes, JS 53-bit `SafeUint64` bounds, and source-device `signer_key_fingerprint` binding in `envelope_guard.rego`.
  - Enforced strict 1-of-4 archetype block exclusivity, active sub-meter calibration status, non-negative active power, and mandatory fundamental `r = 1.0` harmonic bin in `pomw_archetypes.schema.json`.
  - Enforced Mode B `dual_homed_ot_it_airlock = true` + `(0, 5.0] ms` reflex budget, all 6 regional homologation SKUs with exact region-to-authority pairing, and 690 V voltage/RS-485 baud consistency in `hcl/schema/{gateway,meter}.json`.
  - Enforced `2^D` leaf-count invariants in `commitment.schema.json` and `object.keys(input)` checks in `commitment_privacy_guard.rego`, `M <= N` quorum rules in `key_sovereignty.schema.json`, and root PMI / OSP receipt / multi-parent merge rules in `genealogy_dag.schema.json`.
- **10-Gate Verifier & Adversarial Fuzz Suite (`scripts/ci_verify.py`, `tests/security/adversarial_vectors.json`):** Added Trojan Source bidirectional Unicode (CVE-2021-42574) & NUL-byte scanning, bijective 1-to-1 `SHA256SUMS` verification, anti-YAML-bomb dual-parser differential checking, comment-safe `.proto` AST parsing in `scripts/codegen.py`, and Gate 10 executing 18+ adversarial exploit regression vectors on every build.


### Added
- **`SPEC-04.1` Cryptographic Genealogy DAG & Serial/Heat-Lot Linking (`proto/sigil/v1/genealogy_dag.proto`, `schemas/json/v1/genealogy_dag.schema.json`):**
  - Added `GenealogyDagNode`, `GenealogyParentEdge`, `AlloyPmiAttestation` (handheld XRF, spark OES, LIBS, ICP-MS, EN 10204 3.1/3.2 MTR digests), and `OspHopAttestation` (AMS 2750 heat treat, plating 4-hour hydrogen bake-out windows, HIP, NDT) with strict SI mass conservation (`kg`) across recursive lot splits.
- **`SPEC-04.2` Fixed-Cadence Chaff-Padded Epoch Commitment & Owner-Key Sovereignty (`proto/sigil/v1/commitment.proto`, `key_sovereignty.json`, `schemas/json/v1/commitment.schema.json`, `schemas/json/v1/key_sovereignty.schema.json`):**
  - Added constant-interval `2^D`-leaf `FixedCadenceEpochCommitment` omitting public `real_leaf_count`/`chaff_leaf_count` to prevent shift-timing leakage, paired with `PrivateEpochChaffOpeningWitness`, `OwnerKeySovereigntyEnvelope` (1-of-1 HSM or M-of-N guardian threshold, unilateral owner key revocation), `gen/rego/sigil/v1/commitment_privacy_guard.rego`, and conformance vectors (`tests/conformance/spec_04_crypto_genealogy_and_commitment_vectors.json`).
- **`SPEC-05.1` Global HCL (`sigil-hcl`) Wide-Range 200–690 V Sub-Meters & Line-Side CTs (`hcl/schema/meter.json`, `hcl/meters/*.yaml`):**
  - Added JSON Schema Draft 2020-12 and provisional reference profiles validating wide-range `200–690 V` (`50/60 Hz`, including `600 V` Canadian industrial supply), line-side Rogowski/split-core CTs, `1:8` RS-485 Modbus RTU bay fan-out, `IP65`/`IP67` enclosures, and `cULus`/`CSA`/`CE`/`RCM` safety/EMC compliance.
- **`SPEC-05.2` Global HCL Gateway Spec & Regional Homologation Map (`hcl/schema/gateway.json`, `hcl/schema/regions.json`, `hcl/regions.yaml`, `hcl/gateways/*.yaml`):**
  - Added Mode A Cellular Sidecar and Mode B Inline Vault (`< 5 ms` reflex behind certified safety relays) hardware schemas and profiles covering **GSMA SGP.32 v1.2 eSIM**, discrete **ISO/IEC 11889 TPM 2.0** Endorsement Key (EK) root CAs, and OEM-certified regional SKUs across `NA_US_CA` (`B4/B5/B12/B13`), `AU_NZ` & `EU_EEA_UK` (`B3/B28`), `JP` (`TELEC`), `IN` (`BIS`), and `BR` (`ANATEL`).
- **Gate 9 CI Verification (`scripts/ci_verify.py`, `.github/workflows/codegen.yml`):**
  - Added automated DAG mass-conservation/cycle verification, commitment zero-timing-leakage checks, owner key-revocation consistency checks, and Global `sigil-hcl` YAML schema validation.


### Added
- **`SPEC-02.1` ISO 80000 SI-Unit Telemetry Frame & 4 PoMW Archetypes (`proto/sigil/v1/pomw_archetypes.proto`, `schemas/json/v1/pomw_archetypes.schema.json`):**
  - Added `ThreePhaseElectricalFrame`, `NormalizedHarmonicBin`, `MechanicalVibrationFrame`, `RotarySubtractiveMetrics`, `ThermalBatchMetrics`, `ArcDepositionMetrics`, `CyclicMechanicalMetrics`, and `PomwTelemetryFrame` strictly in coherent SI units (`V`, `A`, `Hz`, `W`, `J`, `K`, `Pa`, `N`, `N*m`, `m`, `m/s`, `m/s^2`, `rad/s`, `m^3/s`, `kg/s`, `J/m^3`).
  - Added 4-archetype synthetic conformance vectors (`tests/conformance/spec_02_1_pomw_archetypes_valid.json`).
- **`SPEC-02.2` Dimensionless `f/f0` Harmonic Normalization (`spec/pomw/harmonic_normalization.md`, `tests/conformance/pomw_fft_50hz_60hz_vectors.json`):**
  - Specified IEC 61000-4-7 10-cycle dimensionless harmonic order mapping (`r = f / f0`, `Delta_r = 0.10`), fundamental-referenced phase invariance, and paired 50 Hz (AU/EU) / 60 Hz (CA/US) synthetic FFT vectors across all 4 industrial archetypes.
- **`SPEC-03.1` Global Legal-Metrology Authority & Class Split (`proto/sigil/v1/metrology.proto`, `schemas/json/v1/metrology.schema.json`):**
  - Enforced hard enum split between `METER_LEGAL_CLASS_OPERATIONAL_SUBMETER` and `METER_LEGAL_CLASS_TRADE_APPROVED_REVENUE` across `OIML R 46`, `EU MID`, `ANSI C12.1`, `CA_MC`, `AU_NMI`, `JP_JEMIC`, and extensible `ISO3166_AUTHORITY` codes, plus ASME B89.7.3.1 `U95` dimensional uncertainty and facility revenue-meter reconciliation frames.
- **`SPEC-03.2` GNSS/NTS Time-Sync & Explicit `time_uncertainty_ms` Envelope (`proto/sigil/v1/epoch_time.proto`, `schemas/json/v1/epoch_time.schema.json`):**
  - Added `EpochTimeEnvelope`, `TimeSyncSource`, `SettlementTimeClass`, `SettlementCatchUpDecision`, `gen/rego/sigil/v1/settlement_time_guard.rego`, and conformance vectors (`tests/conformance/spec_03_metrology_and_time_vectors.json`) rejecting time-critical settlement proofs exceeding `configured_max_uncertainty_ms` during 72-hour offline catch-up.
- **Codegen & 8-Gate CI Verification (`scripts/codegen.py`, `scripts/ci_verify.py`):**
  - Added topological `.proto` import sorting, automatic `no_std` Rust `f32`/`f64` `PartialEq` trait handling, and Gate 8 50/60 Hz DFT & settlement-catchup conformance verification.


### Added
- **Governance & 10-Domain Scope Alignment:** Updated `README.md`, `CHARTER.md`, `GOVERNANCE.md`, `CODEOWNERS`, `MAINTAINERS.md`, and `.gitattributes` (strict LF normalization) to match the 10-domain Layer 0 contract spine.
- **`SPEC-01.1` Core Contract Spine (`proto/sigil/v1/`, `schemas/json/v1/`, `abi/`):**
  - Added `buf.yaml`, `buf.gen.yaml`, and pinned `spec.manifest.json` (`0.1.0-alpha.2`).
  - Added `proto/sigil/v1/common.proto` and `proto/sigil/v1/envelope.proto`.
  - Added JSON Schema Draft 2020-12 mirrors (`schemas/json/v1/common.schema.json`, `schemas/json/v1/envelope.schema.json`) and synthetic conformance vector (`tests/conformance/spec_01_1_envelope_valid.json`).
  - Added core Solidity ABIs (`abi/ISigilCommitmentAnchorV1.abi.json`, `abi/ISigilZkPomwVerifierV1.abi.json`).
- **`SPEC-01.2` Cross-Language Codegen CI Lockfile & Cryptographic Hash Manifest (`gen/`, `.github/workflows/codegen.yml`):**
  - Added deterministic multi-language codegen & lockfile generator (`scripts/codegen.py`) producing `gen/rust/`, `gen/ts/`, `gen/python/`, `gen/solidity/`, `gen/rego/`, `codegen.lock.json`, and `SHA256SUMS`.
  - Added 7-gate CI verification harness (`scripts/ci_verify.py`) and SHA-pinned GitHub Actions workflow (`.github/workflows/codegen.yml`) enforcing Buf `STANDARD` lint/breaking checks, DCO v1.1 sign-off, SPDX `Apache-2.0` headers, LF byte parity, and bit-identical SHA-256 verification.
