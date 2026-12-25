<!-- SPDX-License-Identifier: Apache-2.0 -->

# Cryptographic Canonicalization, Domain Separation & Anti-Malleability Specification

* **Specification Status:** Normative (`v0.4.3` — Unique Per-Message/Per-Role Domains, RFC 8785 JCS, RFC 6962 Sec. 2.1, EIP-7951, ISO/IEC 11889 TPM 2.0 & W3C WebAuthn Verified)
* **Applies To:** `proto/sigil/v1/*.proto`, `schemas/**/*.json`, `abi/*.abi.json`, `gen/*`
* **Adversarial Conformance Vectors:** `tests/security/adversarial_vectors.json`

## 1. Threat Model & Scope

Because `sigil-spec` bridges embedded shop-floor sensors (`no_std` Rust), cloud/ERP JSON pipelines (TypeScript/Python), Zero-Knowledge circuits (Noir/Halo2), and EVM smart contracts (Solidity / EIP-7951), subtle encoding ambiguities create four classes of security vulnerabilities if left unspecified:

1. **Merkle Second-Preimage & Cross-Role Signature Confusion:** Without unique per-message and per-role domain tags, a seller release signature could collide with a buyer acceptance signature, or a 3-leaf odd Merkle tree could collide with a 4-leaf duplicated tree (CVE-2012-2459).
2. **Protobuf Unknown-Field & Tag-Order Signing Fragility:** Hashing raw binary Protobuf across `MINOR` additive releases breaks 18-month LTS dual-read gateways. Sigil signs **IETF RFC 8785 (JSON Canonicalization Scheme — JCS)** transcripts (or hardware-native binary structures for TPM 2.0 `TPMS_ATTEST` and W3C WebAuthn assertions).
3. **ECDSA P-256 & Ed25519 Signature Malleability:** Every valid secp256r1 signature `(r, s)` has a malleable twin `(r, n - s)` unless `low-S` normalization is enforced, and Ed25519 requires RFC 8032 canonical scalar reduction `0 <= S < L`.
4. **IEEE-754 Floating-Point Divergence & JS 53-Bit Integer Truncation:** Unsanitized `NaN` values bypass checks, `-0.0` diverges hashes, Python vs. ECMA-262 float printing diverges outside exact RFC 8785 rules, and JSON integers above `2^53 - 1` (`9007199254740991`) round silently.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, and `SHOULD` in this document are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174).

## 2. Mandatory Unique Per-Message & Per-Role Domain-Separation Prefixes (`SEC-01`)

Every cryptographic hash, Merkle node, and signing role in `sigil.v1` `MUST` prepend its unique ASCII domain-separation prefix (terminated by `0x00` for leaves/signatures or `0x01` for internal Merkle nodes). No signing prefix `SHALL` be reused across distinct message types or signing roles:

| Context / Signing Role | Exact Unique Byte Prefix | Canonical Preimage Construction |
| :--- | :--- | :--- |
| **Merkle Real Leaf / Chaff / Node** | `SIGIL:V1:MERKLE_LEAF\x00` / `MERKLE_CHAFF\x00` / `MERKLE_NODE\x01` | RFC 6962 `0x00` leaf vs. `0x01` internal node separation |
| **Telemetry Envelope Sig** | `SIGIL:V1:ENVELOPE_SIG\x00` | `SHA-256(prefix || JCS_unsigned(TelemetryEnvelope, {"hardware_signature"}))` |
| **Machine Bridge Frame Sig** | `SIGIL:V1:BRIDGE_FRAME_SIG\x00` | `SHA-256(prefix || JCS_unsigned(MachineStateAndBridgeFrame, {"gateway_signature"}))` |
| **External Oracle Attestation Sig** | `SIGIL:V1:ORACLE_ATTEST_SIG\x00` | `Ed25519_or_P256(prefix || JCS_unsigned(ExternalOracleAttestation, {"oracle_quorum_signature"}))` |
| **Digital Product Passport VC Sig** | `SIGIL:V1:DPP_VC_SIG\x00` | `SHA-256(prefix || JCS_unsigned(DigitalProductPassportEnvelope, {"issuer_signature"}))` |
| **Genealogy DAG Node** | `SIGIL:V1:GENEALOGY_NODE\x00` | `SHA-256(prefix || JCS_unsigned(GenealogyDagNode, {"node_digest", "node_signature"}))` |
| **Epoch Commitment Sig** | `SIGIL:V1:EPOCH_COMMITMENT_SIG\x00` | `SHA-256(prefix || JCS_unsigned(FixedCadenceEpochCommitment, {"gateway_hardware_signature"}))` |
| **Owner Sovereignty Envelope Sig** | `SIGIL:V1:OWNER_SOVEREIGNTY_SIG\x00` | `SHA-256(prefix || JCS_unsigned(OwnerKeySovereigntyEnvelope, {"owner_envelope_signature"}))` |
| **Delegated Device Grant Sig** | `SIGIL:V1:OWNER_GRANT_SIG\x00` | `SHA-256(prefix || JCS_unsigned(DelegatedDeviceKeyGrant, {"owner_authorization_signature"}))` |
| **Owner Key Revocation Sig** | `SIGIL:V1:OWNER_REVOCATION_SIG\x00` | `SHA-256(prefix || JCS_unsigned(OwnerKeyRevocationDirective, {"owner_revocation_signature"}))` |
| **Dead-TPM Replacement Quote Sig** | `SIGIL:V1:DEAD_TPM_REPLACEMENT_SIG\x00` | `SHA-256(prefix || JCS_unsigned(DeadTpmHardwareRotationAttestation, {"replacement_tpm_attestation_signature", "owner_authorization_signature"}))` |
| **Dead-TPM Owner Approval Sig** | `SIGIL:V1:DEAD_TPM_OWNER_SIG\x00` | `SHA-256(prefix || JCS_unsigned(DeadTpmHardwareRotationAttestation, {"replacement_tpm_attestation_signature", "owner_authorization_signature"}))` |
| **Vault Tree Leaf / Node** | `SIGIL:V1:VAULT_LEAF\x00` / `SIGIL:V1:VAULT_NODE\x01` | RFC 6962 Section 2.1 `MTH(D[n])` over `tree_entries` |
| **Param-Drift Alert Sig** | `SIGIL:V1:PARAM_DRIFT_SIG\x00` | `SHA-256(prefix || JCS_unsigned(ParamDriftAlert, {"vault_hardware_signature"}))` |
| **Rulepack Leaf / Node** | `SIGIL:V1:RULEPACK_LEAF\x00` / `SIGIL:V1:RULEPACK_NODE\x01` | RFC 6962 Section 2.1 `MTH(D[n])` over `modules` |
| **Rulepack Manifest Sig** | `SIGIL:V1:RULEPACK_SIG\x00` | `Ed25519_or_P256(prefix || JCS_unsigned(RulepackSignatureEnvelope, {"publisher_signature"}))` |
| **Rulepack Evaluation Attest Sig** | `SIGIL:V1:RULEPACK_ATTEST_SIG\x00` | `SHA-256(prefix || JCS_unsigned(RulepackEvidenceAttestation, {"evaluator_signature"}))` |
| **ZK-PoMW Nullifier** | `SIGIL:V1:ZK_NULLIFIER\x00` | `Poseidon2(prefix_fe, trapdoor_fe, leaf_index_fe, epoch_root_fe, scope_fe, chain_id_fe)` |
| **ZK Proof Envelope Sig** | `SIGIL:V1:ZK_PROOF_SIG\x00` | `SHA-256(prefix || JCS_unsigned(ZkPomwProofEnvelope, {"prover_signature"}))` |
| **Guild Clearing Bid Sig** | `SIGIL:V1:GUILD_BID_SIG\x00` | `Ed25519_or_P256(prefix || JCS_unsigned(GuildClearingBidEnvelope, {"bidder_ephemeral_signature"}))` |
| **AS9102 Quality Approver Sig** | `SIGIL:V1:AS9102_APPROVER_SIG\x00` | `SHA-256(prefix || JCS_unsigned(As9102DualQualificationRecord, {"quality_authority_signature", "independent_reviewer_signature"}))` |
| **AS9102 Independent Reviewer Sig** | `SIGIL:V1:AS9102_REVIEWER_SIG\x00` | `SHA-256(prefix || JCS_unsigned(As9102DualQualificationRecord, {"quality_authority_signature", "independent_reviewer_signature"}))` |
| **Guardian Recovery Share Sig** | `SIGIL:V1:GUARDIAN_RECOVERY\x00` | `SHA-256(prefix || JCS({**OwnerMOfNKeyRecoveryBundle_without_guardian_approvals, "approval_binding": GuardianRecoveryApproval_without_guardian_signature}))` |
| **Carfax Seller Release Sig** | `SIGIL:V1:CARFAX_SELLER_SIG\x00` | `SHA-256(prefix || JCS_unsigned(AssetSaleCarfaxTransfer, {"seller_release_signature", "buyer_acceptance_signature"}))` |
| **Carfax Buyer Acceptance Sig** | `SIGIL:V1:CARFAX_BUYER_SIG\x00` | `SHA-256(prefix || JCS_unsigned(AssetSaleCarfaxTransfer, {"seller_release_signature", "buyer_acceptance_signature"}))` |
| **Edge Reflex Safety Sig** | `SIGIL:V1:EDGE_REFLEX_SIG\x00` | `SHA-256(prefix || JCS_unsigned(EdgeReflexInterrupt, {"hardware_signature"}))` |
| **Dimensional CMM Sig** | `SIGIL:V1:CMM_INSPECTION_SIG\x00` | `SHA-256(prefix || JCS_unsigned(DimensionalInspectionSummary, {"inspector_or_cmm_signature"}))` |
| **TPM 2.0 Quote Nonce** | `SIGIL:V1:TPM_QUOTE_NONCE\x00` | Hardware `TPM2_Quote` signs raw `TPMS_ATTEST` (`0xff5443478018...`) with `extraData = SHA-256(prefix || tree_merkle_root)` |
| **FIDO2 HITL Commit** | `SIGIL:V1:FIDO2_MCP_HITL\x00` | Hardware WebAuthn key signs `authenticator_data_bytes || SHA-256(client_data_json_bytes)` binding `challenge` to `SHA-256(prefix || draft || shift)` |
| **Signed Edge OTA Primary Sig** | `SIGIL:V1:OTA_PRIMARY_SIG\x00` | `Ed25519_or_P256(prefix || JCS_unsigned(SignedEdgeOtaAndResidencyManifest, {"primary_release_signature", "secondary_cosigner_signature"}))` |
| **Signed Edge OTA Co-Signer Sig** | `SIGIL:V1:OTA_COSIGNER_SIG\x00` | `Ed25519_or_P256(prefix || JCS_unsigned(SignedEdgeOtaAndResidencyManifest, {"primary_release_signature", "secondary_cosigner_signature"}))` |

## 3. Signature Canonicalization & Public-Key Fingerprint Derivation (`STD-01`)

1. **NIST P-256 / EIP-7951 (`SIGNATURE_SCHEME_ECDSA_P256_EIP7951`):**
   * Fingerprint: `SHA-256("SIGIL:V1:PK_FP_P256\x00" || 0x04 || p256_qx_be_32 || p256_qy_be_32)`. Verifiers `MUST` confirm `(qx, qy)` lies on `secp256r1` (`0 < qx, qy < p` and `qy^2 == qx^3 - 3*qx + b (mod p)`) prior to calling EVM `0x0100` (`msg_hash_32 || r_32 || s_32 || qx_32 || qy_32`, 160 bytes).
   * Low-`S` Bound: Raw `signature_bytes` `MUST` be 64 bytes (`r_be_32 || s_be_32`) with `1 <= r < n` and **`1 <= s <= floor(n / 2)`** (`0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8`).
2. **Ed25519 (`SIGNATURE_SCHEME_ED25519`):**
   * Fingerprint: `SHA-256("SIGIL:V1:PK_FP_ED25519\x00" || ed25519_pk_32)`. Compressed public keys `MUST` satisfy canonical `y < 2^255 - 19` and `MUST NOT` match any of the Curve25519 small-order torsion point encodings (`RT5-06`). Raw `signature_bytes` `MUST` be 64 bytes (`R_32 || S_le_32`) with `0 <= S < L` (`2^252 + 27742317777372353535851937790883648493`).
3. **TPM 2.0 RSA-PSS (`SIGNATURE_SCHEME_TPM2_RSAPSS`):**
   * Fingerprint: `SHA-256("SIGIL:V1:PK_FP_RSAPSS\x00" || rsa_spki_der)`. Public key modulus size `MUST` be `2048`, `3072`, or `4096` bits with odd public exponent `e >= 65537` (`RT5-06`). Raw `signature_bytes` `MUST` match RSA-2048 (`256` bytes), RSA-3072 (`384` bytes), or RSA-4096 (`512` bytes).
4. **Hedged Nonce Generation Guidance (`BP-52` — `NIST SP 800-90C` & `FIPS 186-5`):**
   * Edge signers (`sigil-nerve` Mode A / Mode B) `SHOULD` use **hedged ECDSA / EdDSA signing** (mixing fresh hardware TRNG entropy into deterministic `RFC 6979` / `RFC 8032` nonce derivation) to defend simultaneously against weak-RNG nonce reuse and physical fault-injection attacks on deterministic shop-floor silicon. Hedging is transparent to verifiers.
5. **EVM Cross-Chain & Same-Chain Domain Binding (`BP-06` & `BP-70` — `EIP-712` / `ERC-5267`):**
   * On-chain verifiers implementing `abi/ISigil*.abi.json` `MUST` expose `domainSeparator()`, `ERC-5267` `eip712Domain()`, and `ERC-165` `supportsInterface(bytes4)` and bind both `block.chainid` and `address(this)` (`verifyingContract`) in every on-chain EIP-7951 verification digest to prevent cross-chain and same-chain multi-deployment signature replay.
6. **Source-Key Binding Invariant:**
   * In `TelemetryEnvelope`, `hardware_signature.signer_key_fingerprint` `MUST` equal `header.source_asset.hardware_key_fingerprint`, and that device key `MUST` hold an active, non-revoked grant in `OwnerKeySovereigntyEnvelope` / `ISigilDeviceKeyRegistryV1`.

## 4. IEEE-754 Floating-Point, Prime-Field & JSON Integer Safety Rules

1. **Non-Finite Float Rejection & `-0.0` Canonicalization:** Every `float` and `double` `MUST` be finite (`isfinite(x) == true`), `-0.0` `MUST` normalize to `+0.0` (`0` in RFC 8785 JCS) prior to serialization, and raw binary Protobuf wire frames carrying `-0.0` (`0x8000000000000000`) `MUST` be rejected (`RT4-08`).
2. **Exact Prime-Field Reduction (`AUD-08`):** Every 32-byte ZK field element `MUST` satisfy strict integer reduction `< p_BN254` or `< p_Pallas`.
3. **JSON 53-Bit Safe Integer Ceiling:** Integer counters and timestamps in JSON `MUST` remain within `[0, 9007199254740991]` (`2^53 - 1`).

## 5. RFC 6962 Section 2.1 Variable-Leaf Merkle Tree Construction (`PEN-01`)

For variable-length ordered artifact lists `D[n] = {d(0), ..., d(n-1)}` (`n >= 1`, used in `VaultGoldenImageManifest` and `RulepackSignatureEnvelope`), implementations `MUST` compute `MTH(D[n])` strictly per **IETF RFC 6962 Section 2.1** (never duplicating odd trailing nodes):

* `MTH({d(0)}) = SHA-256(leaf_prefix || d(0))`
* For `n > 1`, let `k` be the largest power of two strictly less than `n` (`k < n <= 2k`):
  `MTH(D[n]) = SHA-256(node_prefix || MTH(D[0:k]) || MTH(D[k:n]))`

## 6. Post-Quantum Transition, Poseidon2 Parameter Pinning & Constrained Transport (`BP-01`, `BP-14`, `BP-47`)

1. **NIST IR 8547 / FIPS 204 & FIPS 205 Crypto-Agility (`BP-01`):**
   * Long-lived WORM archives (7–10 year retention) and Digital Product Passports `MAY` adopt `SIGNATURE_SCHEME_ML_DSA_65_FIPS204` (`1952`-byte public key, `3309`-byte signature), `SIGNATURE_SCHEME_HYBRID_P256_ML_DSA_65` (dual-verified P-256 `low-S` + ML-DSA-65), or `SIGNATURE_SCHEME_SLH_DSA_SHA2_128S_FIPS205` (`32`-byte public key, `7856`-byte signature).
   * PQC and hybrid key fingerprints `MUST` use unique fixed-width domain prefixes (`RT12-04`):
     * `ML_DSA_65_FIPS204`: `SHA-256("SIGIL:V1:PK_FP_MLDSA65\x00" || pqc_public_key_bytes)` (`1,952`-byte ML-DSA-65 public key).
     * `HYBRID_P256_ML_DSA_65`: `SHA-256("SIGIL:V1:PK_FP_HYBRID_P256_MLDSA65\x00" || 0x04 || p256_qx_be_32 || p256_qy_be_32 || pqc_public_key_bytes)` (`2,017` fixed-width key bytes binding both classical `secp256r1` and `ML-DSA-65` components).
     * `SLH_DSA_SHA2_128S_FIPS205`: `SHA-256("SIGIL:V1:PK_FP_SLHDSA128S\x00" || pqc_public_key_bytes)` (`32`-byte SLH-DSA public key).
2. **Pinned Poseidon2 Algebraic Hash Profile (`BP-14`):**
   * `HASH_ALGORITHM_POSEIDON2_BN254_T3_D5` pins width $t = 3$, S-box exponent $d = 5$ ($x^5$), full rounds $R_F = 8$, and partial rounds $R_P = 56$ over the BN254 scalar field $\mathbb{F}_r$. ZK proofs using KZG trusted setups `SHOULD` pin `srs_ceremony_transcript_sha256` and `circuit_compiler_version`.
3. **Constrained NB-IoT `CBOR`/`COSE_Sign1` Transport & `RFC 9958` PQC Size Discipline (`BP-47`):**
   * **Single Canonical Transcript Rule:** `IETF RFC 8785 (JCS)` remains the sole canonical JSON signing transcript in `sigil.v1` to eliminate dual-canonicalization ambiguities.
   * Mode-A `LTE-NB2` / `LTE-Cat-M1` gateways `MAY` wrap binary Protobuf wire frames or `IETF SCITT` (`RFC 9943`) receipts inside `IETF RFC 8949` §4.2 Common Deterministic Encoding (`CDE`) CBOR / `RFC 9052` `COSE_Sign1` transport envelopes. Consistent with `RFC 9958`, PQC signatures (`3.3–7.9 KiB`) exceed single NB-IoT MTU frames and `MUST` be carried only over chunked/fragmented transport sessions bounded by `MAX_WIRE_MESSAGE_BYTES` (`1 MiB`).
