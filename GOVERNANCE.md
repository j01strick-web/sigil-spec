<!-- SPDX-License-Identifier: Apache-2.0 -->

# Governance Model

`sigil-spec` is stewarded by **Sigil Systems, Inc.** under a phased **Stewarded Consensus** model designed to balance rapid pre-1.0 convergence with long-term vendor neutrality for industrial adopters.

## Roles & Responsibilities

* **Lead Steward / Principal Architect:** Final technical tie-breaker on architectural direction, SemVer MAJOR freezes, and signed release publications.
* **Core Specification Maintainers:** Review and merge Editorial, Patch, and Minor changes; maintain `scripts/codegen.py`, 15-gate `ci_verify.py`, 45-mutant and 1,400+ fuzz suites, the 66-standard traceability matrix, the CycloneDX v1.7 CBOM, and `sigil-hcl` verification reviews (see [`MAINTAINERS.md`](MAINTAINERS.md)).
* **10-Domain `CODEOWNERS`:** Required reviewers for sensitive specification directories (`/proto/sigil/v1`, `/abi`, `/schemas`, `/spec`, `/hcl`, `/gen`, `/rfcs`, `/scripts`, `/tests`, `key_sovereignty.json`, `SECURITY-INSIGHTS.yml`, and legal notices).
* **Technical Steering Committee (Post-`v1.0.0`):** Upon freezing `v1.0.0`, Sigil Systems, Inc. will convene a 3–5 seat Technical Steering Committee including external OEM, distributor, and academic advisors to review MAJOR breaking RFCs and cross-vendor interoperability priorities.

## Change Classes & Review Authority

| Class | Scope | Required Artifact | Approval Gate | Target SLA |
| :--- | :--- | :--- | :--- | :--- |
| **Class 1: Editorial** | Typos, formatting, non-normative clarifications (0 schema diff) | Direct PR | 1 Maintainer + 4-Job CI + DCO v1.1 | `<= 5` bus. days (PATCH) |
| **Class 2: Patch / HCL** | Wire-compatible fixes, new synthetic vectors, or `sigil-hcl` SKU PRs | Patch / HCL PR Template | Domain `CODEOWNER` + 1 Maintainer + 4-Job CI | `<= 10` bus. days (PATCH) |
| **Class 3: Minor Additive** | Optional fields, new PoMW/sensor sub-profiles, additive enums | 5-Axis RFC (`rfcs/0000-template.md`) | 2 Maintainers + Lead Steward + 14-day comment window + conformance pass | `<= 30` cal. days (MINOR) |
| **Class 4: Major Breaking** | Breaking wire/unit/canonicalization changes (`v2.0.0+`) | Full RFC + Migration Plan | Lead Steward + Maintainer quorum (+ TSC post-`v1.0`) + 90-day RC window | MAJOR + `>= 18`-mo LTS |

## Cryptographic Release Integrity & 4-Job Zero-Trust CI

Protected branches (`main`) enforce signed commits, author/committer-matched DCO v1.1 (`%G? == G` merge verification), SPDX Apache-2.0 scanning across all tracked files, and a 4-job parallel least-privilege (`permissions: { contents: read }`) GitHub Actions pipeline with zero-trust verify-after-cache validation (Ed25519 Minisign for `buf`, SHA-512 zero-transitive tarballs for `typescript`/`solc`, SHA-256 verification for `opa`, 32-bit `thumbv7em-none-eabihf` Rust `#![no_std]` + `clippy -D warnings`, and `ci_verify.py --full-suite`). Official SemVer release tags are signed with hardware-backed keys and locked by `codegen.lock.json` Bundle Merkle Roots and bijective `SHA256SUMS` manifests.
