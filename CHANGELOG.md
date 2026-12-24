<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

All notable normative and editorial changes to `sigil-spec` are documented in this file. This project adheres to [Semantic Versioning 2.0.0](VERSIONING.md).

## [0.1.0-alpha.2] - 2026-12-24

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
