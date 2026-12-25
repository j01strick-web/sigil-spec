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

Please submit reports privately in accordance with **ISO/IEC 29147** coordinated vulnerability disclosure and **OpenChain ISO/IEC 18974:2023** security assurance practices through either encrypted channel (also indexed in [`.well-known/security.txt`](.well-known/security.txt)):

1. **GitHub Private Vulnerability Reporting (Preferred / Immediate):** Open the **Security** tab of this repository on GitHub and click **Report a vulnerability** to open a private encrypted advisory draft directly with the Lead Steward.
2. **Email Intake:** `security@sigilprotocol.org`

## Response & Advisory Targets

* **Standard Acknowledgment:** Within 48 hours of receipt; triage and severity assessment within 5 business days.
* **Actively Exploited Vulnerability Fast-Track (EU CRA Regulation (EU) 2024/2847 Art. 14 Alignment):** For actively exploited vulnerabilities affecting published specification releases or cryptographic bindings, early warning within **24 hours**, formal vulnerability notification within **72 hours**, and final remediation report within **14 days**.
* **Machine-Readable Advisories & Cryptographic Inventory:** Security advisories follow **OASIS CSAF 2.0 (ISO/IEC 20153:2025)** conventions alongside regression vectors under `tests/security/`, the machine-readable CycloneDX v1.7 CBOM (`spec/security/sigil-spec.cbom.json`), and signed release manifests (`SHA256SUMS` / `codegen.lock.json`).
