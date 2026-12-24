<!-- SPDX-License-Identifier: Apache-2.0 -->

# RFC-0000: [Short Descriptive Title]

* **Status:** `Draft` | `In Review` | `Accepted` | `Rejected` | `Superseded`
* **Change Class:** `Class 3 (Minor Additive)` | `Class 4 (Major Breaking)`
* **Target Version:** `vX.Y.Z`
* **Author(s):** [Name / Handle]
* **Date:** YYYY-MM-DD

## 1. Operational Motivation & Industrial Use Case
Describe the concrete shop-floor, metrology, or interoperability problem this RFC solves.

## 2. Exact Normative Schema Diff
Provide exact field additions, JSON Schema / serialization diffs, and normative RFC 2119 requirements.

## 3. SI Unit & 50/60 Hz Grid Normalization Verification
Confirm canonical SI representation, lossless display conversion rules, and frequency-ratio normalization across 50 Hz and 60 Hz grids.

## 4. Backwards-Compatibility & 72-Hour Offline Buffer Impact
Verify impact on existing `v1.x` parsers, deployed Mode A / Mode B gateways, historical Merkle canonicalization, and 72-hour offline replay buffers.

## 5. Security, Anti-Spoofing & Privacy Threat Analysis
Evaluate whether the change weakens PoMW physical verification bounds, introduces canonicalization ambiguity, or leaks sensitive facility order-book metadata.

## 6. Synthetic Conformance Test Vectors
Link to 100% synthetic positive and negative test fixtures included in this PR.

## 7. License & Clean-Room Attestation
- [ ] All commits include DCO `Signed-off-by` lines.
- [ ] Zero real customer logs, proprietary CAD/G-code, or export-controlled technical data included.
- [ ] All referenced dependencies comply with Green-Tier permissive licensing (`Apache-2.0` / `MIT` / `BSD`).
