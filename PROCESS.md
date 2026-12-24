<!-- SPDX-License-Identifier: Apache-2.0 -->

# Specification Change & RFC Process

All normative additions (Class 3) and breaking changes (Class 4) MUST enter `sigil-spec` via a Request for Comments (RFC) pull request under `rfcs/`.

## Workflow

1. **Draft RFC:** Copy [`rfcs/0000-template.md`](rfcs/0000-template.md) to `rfcs/NNNN-short-title.md` and complete all seven required sections.
2. **Open Draft PR:** Submit a pull request signed with DCO (`git commit -s`) including the exact schema diff and 100% synthetic conformance test vectors.
3. **Automated CI & Review:** Pass JSON Schema linting, breaking-change AST checks, SPDX/license scanning, and cross-repo simulator validation.
4. **Public Comment Window:** Allow at least 14 calendar days for Class 3 (Minor) RFCs and 90 calendar days for Class 4 (Major) RFCs.
5. **Decision & Release:** Upon quorum sign-off, the RFC transitions to `Accepted`, normative schemas merge into `main`, and the change ships in the next signed SemVer release tag.
