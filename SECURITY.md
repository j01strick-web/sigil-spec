<!-- SPDX-License-Identifier: Apache-2.0 -->

# Security & Vulnerability Disclosure Policy

## Scope

This policy covers design-level and schema-level security vulnerabilities in `sigil-spec`, including:

* Cryptographic canonicalization, domain-separation, or IEEE-754 float ambiguities enabling Merkle second-preimage collisions or signature malleability (see [`spec/security/cryptographic_canonicalization.md`](spec/security/cryptographic_canonicalization.md)).
* Flaws in PoMW physics or harmonic envelopes enabling air-cut, negative-power, or duplicate-bin THD spoofing.
* Shift-timing or utilization volume side-channel leaks in public epoch commitments or Solidity ABIs.
* Weaknesses in `OwnerKeySovereigntyEnvelope` quorum bounds, hardware attestation, or `sigil-hcl` Mode A / Mode B device qualification rules.
* Supply-chain or parser vulnerabilities in CI workflows and conformance verification scripts.

## Reporting a Vulnerability

**Do NOT report security vulnerabilities in public GitHub Issues or Pull Requests.**

Please submit reports privately in accordance with ISO/IEC 29147 coordinated vulnerability disclosure practices through either encrypted channel:

1. **GitHub Private Vulnerability Reporting (Preferred / Immediate):** Open the **Security** tab of this repository on GitHub and click **Report a vulnerability** to open a private encrypted advisory draft directly with the Lead Steward.
2. **Email Intake:** `security@sigilprotocol.org`

## Response Targets

* **Acknowledgment:** Within 48 hours of receipt.
* **Triage & Severity Assessment:** Within 5 business days.
* **Coordinated Disclosure:** Security patches, regression vectors under `tests/security/`, and signed advisories are coordinated with downstream protocol implementers prior to public disclosure.
