<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to `sigil-spec`

Contributions from manufacturing engineers, hardware vendors, ERP integrators, and researchers are welcome.

## Contribution Rules

1. **Developer Certificate of Origin (DCO v1.1):** Every commit MUST include a real-name `Signed-off-by` trailer (`git commit -s`) certifying that you have the legal right to submit the contribution under the Apache License, Version 2.0.
2. **License Hygiene:** All files MUST include `SPDX-License-Identifier: Apache-2.0`. Copyleft code or schemas (`GPL`, `AGPL`, `LGPL`, `SSPL`, `EUPL`) and unlicensed third-party snippets are strictly prohibited and rejected automatically in CI.
3. **Born-Clean Synthetic Data Only:** Never submit real factory logs, customer names, proprietary CAD/G-code, or export-controlled technical data. All test vectors MUST be 100% synthetic.
4. **Normative Style & RE2 Portability:** Use uppercase RFC 2119 / RFC 8174 keywords (`MUST`, `SHOULD`, `MAY`) exclusively in normative sections. All JSON Schema and OPA Rego regular expressions MUST remain compatible with linear-time RE2 engines (zero PCRE lookarounds). Follow [`PROCESS.md`](PROCESS.md) for Class 3 and Class 4 RFCs.
5. **Hardware Profile PRs:** Submissions to `hcl/` MUST follow [`HCL_POLICY.md`](HCL_POLICY.md) and attach regional certification references and conformance logs.
6. **AI-Assisted Provenance & Export-Control Safe Harbor (`BP-37`):** Any AI-assisted authoring MUST use Zero-Data-Retention (ZDR) tooling with natural-person review and technical authorship under DCO v1.1. All submissions MUST remain strictly public-domain vendor-neutral specifications free of ITAR, EAR-600, CUI, or proprietary blueprints.

## Local Pre-PR Verification Commands

Run the local verification pipeline before opening a pull request to confirm zero codegen drift, compiler warnings, or conformance regressions:

```bash
# 1. Regenerate (if modifying .proto or .abi.json) or verify bit-identical codegen lockfile & SHA256SUMS
python3 scripts/codegen.py --check

# 2. Lint Protobuf v3 contracts under Buf STANDARD & FILE breaking rules
buf build && buf lint

# 3. Compile & test generated Rust crate (pure heapless #![no_std] + alloc 70-struct wire codec)
RUSTFLAGS="-D warnings" cargo check --manifest-path gen/rust/Cargo.toml --no-default-features
RUSTFLAGS="-D warnings" cargo test --manifest-path gen/rust/Cargo.toml

# 4. Run ZK zero-leakage linter, cross-vendor verifier, mutation/fuzz suites & 15-gate CI
python3 scripts/zk_schema_lint.py --check
python3 scripts/verify_spec.py
python3 scripts/test_mutations.py
python3 scripts/test_fuzz_properties.py
python3 scripts/ci_verify.py
sha256sum -c SHA256SUMS
```
