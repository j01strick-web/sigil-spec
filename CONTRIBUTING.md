<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to `sigil-spec`

Contributions from manufacturing engineers, hardware vendors, ERP integrators, and researchers are welcome.

## Contribution Rules

1. **Developer Certificate of Origin (DCO v1.1):** Every commit MUST include a real-name `Signed-off-by` trailer (`git commit -s`) certifying that you have the legal right to submit the contribution under the Apache License, Version 2.0.
2. **License Hygiene:** All files MUST include `SPDX-License-Identifier: Apache-2.0`. Copyleft code or schemas (GPL, AGPL, SSPL) and unlicensed third-party snippets are strictly prohibited and rejected automatically in CI.
3. **Born-Clean Synthetic Data Only:** Never submit real factory logs, customer names, proprietary CAD/G-code, or export-controlled technical data. All test vectors MUST be 100% synthetic.
4. **Normative Style:** Use uppercase RFC 2119 / RFC 8174 keywords (`MUST`, `SHOULD`, `MAY`) exclusively in normative sections. Follow [`PROCESS.md`](PROCESS.md) for Class 3 and Class 4 RFCs.
5. **Hardware Profile PRs:** Submissions to `hcl/` MUST follow [`HCL_POLICY.md`](HCL_POLICY.md) and attach regional certification references and conformance logs.
