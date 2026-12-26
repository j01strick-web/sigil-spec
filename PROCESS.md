<!-- SPDX-License-Identifier: Apache-2.0 -->

# Specification Change & RFC Process

All normative additions (Class 3) and breaking changes (Class 4) MUST enter `sigil-spec` via a Request for Comments (RFC) pull request under `rfcs/`.

## Workflow

1. **Draft RFC:** Copy [`rfcs/0000-template.md`](rfcs/0000-template.md) to `rfcs/NNNN-short-title.md` and complete all seven required sections—including the 5-Axis Security, Anti-Spoofing & Privacy Threat Analysis (Canonicalization, Cross-Chain Replay, Side-Channel Privacy, Cryptographic/PQC Agility, and IP/Export Firewall).
2. **Open Draft PR:** Submit a pull request signed with DCO v1.1 (`git commit -s`), including the exact schema diff, regenerated `gen/*` / `codegen.lock.json` / `SHA256SUMS` artifacts, and 100% born-clean synthetic conformance test vectors.
3. **Automated 4-Job CI & Review:** Pass all four parallel least-privilege verification jobs—`dco-and-buf` (DCO + `buf lint`/`buf breaking`), `rust-nostd-arm-clippy` (`thumbv7em-none-eabihf` `#![no_std]` + `clippy -D warnings`), `ts-solc-and-opa` (`tsc`/`solc` + `opa --strict-builtin-errors`), and `python-15gate-security` (`ci_verify.py --full-suite` covering 15 gates, 45 mutants, 78+3 adversarial vectors, and 1,400+ fuzz probes).
4. **Public Comment Window:** Allow at least 14 calendar days for Class 3 (Minor) RFCs and 90 calendar days for Class 4 (Major) RFCs.
5. **Decision & Release:** Upon quorum sign-off, the RFC transitions to `Accepted`, normative schemas merge into `main`, and the change ships in the next hardware-signed SemVer release tag.
