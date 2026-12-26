<!-- SPDX-License-Identifier: Apache-2.0 -->

# Trademark & Conformance Branding Policy

## 1. Reservation of Trademark Rights

Pursuant to Section 6 of the Apache License, Version 2.0, the open-source license governing `sigil-spec` does **not** grant permission to use the trade names, trademarks, service marks, logos, or product names of **Sigil Systems, Inc.**—including `SIGIL`, `SIGIL PROTOCOL`, `SIGIL SYSTEMS`, `SIGIL-SPEC`, `SIGIL-HCL`, `SIGIL VAULT`, `SIGIL PROOF`, `SIGIL CORE`, `SIGIL RELAY`, and `SIGIL FORGE`—except as required for reasonable and customary use in describing the origin of the Work and reproducing the `NOTICE` file.

## 2. Permitted & Gated Conformance Claims

| Tier | Permitted Claim | Mandatory Requirements |
| :--- | :--- | :--- |
| **Tier 1: Nominative Fair Use** | `"Implements sigil-spec v0.6.x / v1.0.x schemas"` or `"Forked from sigil-protocol/sigil-spec"` | Plain text only; factually accurate; exact SemVer tag cited; no Sigil logos; no implied sponsorship or endorsement. |
| **Tier 2: Conformance-Gated** | `"[Product] is Sigil-Spec v0.6.x / v1.0.x Compatible"` | Must pass the published synthetic conformance suite (`scripts/verify_spec.py`) for the exact cited SemVer tag with reproducible verification logs. |
| **Tier 3: Profile-Gated** | `"[Hardware SKU] is Listed on sigil-hcl (Mode A / Mode B / Sensor / Region)"` | Requires an `ACTIVE` (independently verified) entry in `sigil-hcl`. Applies strictly to the exact pinned SKU, hardware revision, and firmware version. |

## 3. Prohibited Claims

The following claims are strictly prohibited without an executed written trademark license from Sigil Systems, Inc.:

* Implying official endorsement, partnership, or certification (e.g., `"Sigil Certified"`, `"Sigil Powered"`, `"Official Sigil Hardware"`).
* Claiming that compatibility with `sigil-spec` or listing on `sigil-hcl` constitutes **functional human-safety certification** (`ISO 13849-1` / `IEC 62061` / `ISO 10218:2025` / `Regulation (EU) 2023/1230`), **utility legal-metrology revenue-meter approval** (`Measurement Canada`, `Australia NMI M 6`, `EU MID`, `OIML R 46`, `OIML D 31:2023`, or `ANSI C12.1`), or **government tax/regulatory filing certification** (all statutory filings remain customer-verified).
* Using Sigil logos, wordmarks, or confusingly similar domain names or product titles.
