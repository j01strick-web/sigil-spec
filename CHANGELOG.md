<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

All notable normative and editorial changes to `sigil-spec` are documented in this file. This project adheres to [Semantic Versioning 2.0.0](VERSIONING.md).

## [0.1.0-beta.1] - 2026-12-24 (`P1-SPINE` Complete)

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
