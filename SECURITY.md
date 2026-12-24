<!-- SPDX-License-Identifier: Apache-2.0 -->

# Security & Vulnerability Disclosure Policy

## Scope

This policy covers design-level security vulnerabilities in `sigil-spec`, including:

* Schema canonicalization ambiguities that enable Merkle hash collisions or signature malleability.
* Flaws in PoMW physics envelopes that allow air-cut or dry-cycle energy spoofing.
* Weaknesses in hardware attestation or `sigil-hcl` device-profile verification criteria.

## Reporting a Vulnerability

**Do NOT report security vulnerabilities in public GitHub Issues or Pull Requests.**

Please submit reports privately in accordance with ISO/IEC 29147 coordinated vulnerability disclosure practices to:

* **Private Security Contact:** `[security@sigilprotocol.org]` *(replace with active monitored intake address before repo launch)*

## Response Targets

* **Acknowledgment:** Within 48 hours of receipt.
* **Triage & Severity Assessment:** Within 5 business days.
* **Coordinated Disclosure:** Security patches and advisories are coordinated with downstream protocol implementers prior to public disclosure.
