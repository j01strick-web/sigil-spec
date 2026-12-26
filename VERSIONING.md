<!-- SPDX-License-Identifier: Apache-2.0 -->

# Versioning & Stability Policy

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, and `MAY` in this document are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

`sigil-spec` adheres to **Semantic Versioning 2.0.0** (`MAJOR.MINOR.PATCH`) tailored to the operational lifespan of shop-floor industrial hardware.

## Version Semantics

* **Pre-1.0 Working Drafts & Phase 1 Freeze (`v0.y.z`):** Active specification maturation prior to commercial GA. Breaking refinements MAY occur between `v0.y` releases with documented migration notes. Pilot and downstream deployments MUST pin exact release tags (paired with the verified `codegen.lock.json` Bundle Merkle Root and `SHA256SUMS` digest) and embed explicit `schema_version` URIs in telemetry envelopes.
* **PATCH (`v1.x.Z`):** Non-breaking prose clarifications, CI/performance optimizations, synthetic test-vector additions, or `sigil-hcl` hardware entries with zero wire-format changes.
* **MINOR (`v1.Y.0`):** Strictly backwards-compatible additive changes (e.g., optional fields or new enum values protected by Rust `#[non_exhaustive]`). Every valid `v1.(Y-1).x` payload MUST remain valid under `v1.Y.0` validators.
* **MAJOR (`v2.0.0+`):** Required for any breaking schema change, unit-scaling revision, or serialization/canonicalization change.

## Field-Gateway Longevity Guarantees (Post-`v1.0.0`)

1. **Immutable Identifiers & Units:** Once published in a frozen MAJOR line, field names, numeric serialization tags, and SI base units SHALL NOT be reassigned to different physical quantities. Retired fields `MUST` permanently carry **both** a numeric tag reservation (`reserved <tag>;`) and a field-name reservation (`reserved "<field_name>";`) to prevent JSON/JCS key-reuse collisions across Protobuf and JSON Schema consumers (`BP-08`, enforced by Gate 4 and `buf breaking`).
2. **90-Day Release Candidate Comment Window:** No MAJOR breaking release (`v2.0.0+`) may be finalized without a minimum 90-calendar-day public Release Candidate review period.
3. **18-Month Long-Term Support (LTS) Window:** Following publication of a new MAJOR release, the prior MAJOR line receives at least 18 months of security fixes and dual-read interoperability support for deployed gateways.
4. **Immutable Historical Schemas & Air-Gapped Resolution:** Archived release tags remain permanently resolvable by version URI to support multi-year quality, energy, and cryptographic audit verification. Every release ships an offline, deterministic [`schemas/schema_catalog.json`](schemas/schema_catalog.json) mapping every `$id` URI to its local path and SHA-256 digest so air-gapped OT networks validate with zero WAN egress.
5. **Additive Post-Quantum Crypto-Agility:** Cryptographic agility upgrades (including `FIPS 203` ML-KEM, `FIPS 204` ML-DSA-65 / `HYBRID_P256_ML_DSA_65`, `FIPS 205` SLH-DSA-128s, `BLAKE3`, and Plonky3 STARKs) are introduced additively so legacy `EIP-7951` P-256 and Ed25519 hardware roots remain verifiable across multi-year retention windows.
