<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to `sigil-spec`

Contributions from manufacturing engineers, hardware vendors, ERP integrators, and researchers are welcome.

## Contribution Rules

1. **Developer Certificate of Origin (DCO v1.1):** Every commit MUST include a real-name `Signed-off-by` trailer (`git commit -s`) certifying that you have the legal right to submit the contribution under the Apache License, Version 2.0. CI enforces author/committer email matching on every commit and requires cryptographic GitHub merge verification (`%G? == G`) on merge commits. External contributions default to DCO v1.1 (personal-name CLAs are not used).
2. **License Hygiene & OpenChain Alignment:** All files MUST include `SPDX-License-Identifier: Apache-2.0` (or be annotated in [`REUSE.toml`](REUSE.toml)), aligned with **OpenChain ISO/IEC 5230:2020** and **ISO/IEC 18974:2023**. Red-tier copyleft and source-available licenses (`GPL`, `AGPL`, `LGPL`, `SSPL`, `EUPL`, `BSL`, non-commercial) and unlicensed third-party snippets are strictly prohibited and rejected automatically by Gate 1 in CI.
3. **Born-Clean Synthetic Data Only:** Never submit real factory logs, customer names, proprietary CAD/G-code, or export-controlled technical data. All test vectors MUST be 100% synthetic (enforced by Gate 3 and `scripts/zk_schema_lint.py`).
4. **Normative Style & RE2 Portability:** Use uppercase RFC 2119 / RFC 8174 keywords (`MUST`, `SHOULD`, `MAY`) exclusively in normative sections. All JSON Schema and OPA Rego regular expressions MUST remain compatible with linear-time RE2 engines (zero PCRE lookarounds and zero CWE-1333 ReDoS constructs). Follow [`PROCESS.md`](PROCESS.md) for Class 3 and Class 4 RFCs.
5. **Hardware Profile PRs:** Submissions to `hcl/` MUST follow [`HCL_POLICY.md`](HCL_POLICY.md) and attach regional certification references and conformance logs.
6. **AI-Assisted Provenance & Export-Control Safe Harbor (`BP-37`):** Any AI-assisted authoring MUST use Zero-Data-Retention (ZDR) tooling with natural-person review and technical authorship under DCO v1.1. All submissions MUST remain strictly public-domain vendor-neutral specifications free of ITAR, EAR-600, CUI, or proprietary blueprints.

## Local Pre-PR Verification Commands

Run the local verification pipeline before opening a pull request to confirm zero codegen drift, compiler warnings, or conformance regressions:

```bash
# 1. Regenerate (if modifying .proto or .abi.json) or verify bit-identical codegen lockfile & SHA256SUMS
python3 -B scripts/codegen.py --check

# 2. Lint Protobuf v3 contracts under Buf STANDARD & FILE breaking rules
buf build && buf lint

# 3. Compile, lint & test generated Rust crate (pure heapless #![no_std] 32-bit ARM + alloc 72-struct wire codec)
RUSTFLAGS="-D warnings" cargo check --manifest-path gen/rust/Cargo.toml --no-default-features --target thumbv7em-none-eabihf
cargo clippy --manifest-path gen/rust/Cargo.toml --no-default-features -- -D warnings
RUSTFLAGS="-D warnings" cargo test --manifest-path gen/rust/Cargo.toml

# 4. Run unified 15-gate + 45-mutant + 1,400+ fuzz suite (or standalone scripts) & verify SHA256SUMS
python3 -B -W error scripts/ci_verify.py --full-suite
sha256sum -c SHA256SUMS
```
