<!-- SPDX-License-Identifier: Apache-2.0 -->

# Governance Model

`sigil-spec` is stewarded by **Sigil Systems, Inc.** under a phased **Stewarded Consensus** model designed to balance rapid pre-1.0 convergence with long-term vendor neutrality for industrial adopters.

## Roles & Responsibilities

* **Lead Steward / Principal Architect:** Final technical tie-breaker on architectural direction, SemVer MAJOR freezes, and signed release publications.
* **Core Specification Maintainers:** Review and merge Editorial, Patch, and Minor changes; maintain schema linters, synthetic conformance suites, and `sigil-hcl` verification reviews (see `MAINTAINERS.md`).
* **Domain `CODEOWNERS`:** Required reviewers for sensitive specification directories (`/proto/sigil/v1`, `/abi`, `/schemas`, `/spec`, `/hcl`, `/rfcs`, `/scripts`).
* **Technical Steering Committee (Post-`v1.0.0`):** Upon freezing `v1.0.0`, Sigil Systems, Inc. will convene a 3–5 seat Technical Steering Committee including external OEM, distributor, and academic advisors to review MAJOR breaking RFCs and cross-vendor interoperability priorities.

## Change Classes & Review Authority

| Class | Scope | Required Artifact | Approval Gate |
| :--- | :--- | :--- | :--- |
| **Class 1: Editorial** | Typos, formatting, non-normative clarifications | Direct PR | 1 Maintainer + CI/DCO |
| **Class 2: Patch / HCL** | Wire-compatible fixes, new synthetic vectors, or `sigil-hcl` PRs | Patch / HCL PR Template | Domain `CODEOWNER` + 1 Maintainer + CI |
| **Class 3: Minor Additive** | Optional fields, new PoMW sub-profiles, additive enums | Full RFC (`rfcs/`) | 2 Maintainers + Lead Steward + 14-day comment window + conformance pass |
| **Class 4: Major Breaking** | Breaking wire/unit/canonicalization changes (`v2.0.0+`) | Full RFC + Migration Plan | Lead Steward + Maintainer quorum (+ TSC post-v1.0) + 90-day RC window |

## Cryptographic Release Integrity

Protected branches (`main`) require signed commits, automated DCO and SPDX checks, and SHA-pinned CI workflows. Official SemVer release tags are signed with hardware-backed keys and accompanied by SHA-256 artifact digests.
