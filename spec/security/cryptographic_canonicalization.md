<!-- SPDX-License-Identifier: Apache-2.0 -->

# Cryptographic Canonicalization, Domain Separation & Anti-Malleability Specification

* **Specification Status:** Normative (`v0.3.1` — EIP-7951, ISO/IEC 11889 TPM 2.0, W3C WebAuthn & RFC 8785 JCS Verified)
* **Applies To:** `proto/sigil/v1/*.proto`, `schemas/json/v1/*.schema.json`, `abi/*.abi.json`, `gen/*`
* **Adversarial Conformance Vectors:** `tests/security/adversarial_vectors.json`

## 1. Threat Model & Scope

Because `sigil-spec` bridges embedded shop-floor sensors (`no_std` Rust), cloud/ERP JSON pipelines (TypeScript/Python), Zero-Knowledge circuits (Noir/Halo2), and EVM smart contracts (Solidity / EIP-7951), subtle encoding ambiguities create four classes of security vulnerabilities if left unspecified:

1. **Merkle Second-Preimage & Cross-Context Hash Collisions:** Without domain-separation tags, a 64-byte leaf payload can collide with an internal binary Merkle node `H(left_32 || right_32)` (RFC 6962), or a signature over a diagnostic frame can be replayed across contexts.
2. **ECDSA P-256 & Ed25519 Signature Malleability:** Every valid secp256r1 signature `(r, s)` has a malleable twin `(r, n - s)` unless `low-S` normalization is enforced, permitting envelope-hash mutation and transaction griefing.
3. **IEEE-754 Floating-Point Hash Non-Determinism & `NaN` Filter Bypass:** IEEE-754 defines `+0.0` (`0x0000000000000000`), `-0.0` (`0x8000000000000000`), `+-Infinity`, and `2^52 - 1` distinct `NaN` bit patterns. Unsanitized `NaN` values evaluate comparisons (`NaN > max_limit`) to `false`, bypassing threshold checks while corrupting deterministic hashes.
4. **JavaScript 53-Bit Integer Truncation & Cross-Chain Replay:** Unbounded 64-bit JSON integers above `2^53 - 1` (`9007199254740991`) silently round in IEEE-754 JSON parsers, while unbound epoch commitments risk replay across testnets and L2 chains.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, and `SHOULD` in this document are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174).

## 2. Mandatory Domain-Separation Prefixes

Every cryptographic hash and signing preimage in `sigil.v1` `MUST` prepend its fixed ASCII domain-separation prefix (terminated by an explicit byte discriminator `0x00` or `0x01`) prior to hashing:

| Context | Exact Byte Prefix (ASCII + Discriminator) | Canonical Preimage Construction |
| :--- | :--- | :--- |
| **Merkle Real Leaf** | `SIGIL:V1:MERKLE_LEAF\x00` (21 bytes) | `H(prefix || uint32_be(slot_index) || payload_kind_u16_be || event_digest_32)` |
| **Merkle Chaff Leaf** | `SIGIL:V1:MERKLE_CHAFF\x00` (22 bytes) | `HMAC-SHA256(epoch_chaff_prf_seed_32, prefix || uint64_be(epoch_index) || uint32_be(slot_index))` |
| **Merkle Internal Node** | `SIGIL:V1:MERKLE_NODE\x01` (21 bytes) | `H(prefix || left_child_32 || right_child_32)` (RFC 6962 `0x01` separation from `0x00` leaves) |
| **Telemetry Envelope Sig** | `SIGIL:V1:ENVELOPE_SIG\x00` (22 bytes) | `SHA-256(prefix || det_proto(EnvelopeHeader) || uint32_be(payload_kind) || payload_digest_32)` |
| **Genealogy DAG Node** | `SIGIL:V1:GENEALOGY_NODE\x00` (24 bytes) | `SHA-256(prefix || det_proto(GenealogyDagNode_without_fields_1_and_12))` |
| **Epoch Commitment Sig** | `SIGIL:V1:EPOCH_COMMITMENT_SIG\x00` (30 bytes) | `SHA-256(prefix || uint64_be(target_chain_id) || det_proto(FixedCadenceEpochCommitment_without_field_12))` |
| **Owner Sovereignty Sig** | `SIGIL:V1:OWNER_SOVEREIGNTY_SIG\x00` (31 bytes) | `SHA-256(prefix || det_proto(Grant_or_Revocation_or_Envelope_without_trailing_signature))` |
| **Vault Tree Leaf** | `SIGIL:V1:VAULT_LEAF\x00` (20 bytes) | `SHA-256(prefix || len16(path) || path || len16(cat) || cat || uint64_be(size) || uint32_be(regs) || file_sha256)` |
| **Vault Tree Node** | `SIGIL:V1:VAULT_NODE\x01` (20 bytes) | `SHA-256(prefix || left_child_32 || right_child_32)` |
| **Param-Drift Alert Sig** | `SIGIL:V1:PARAM_DRIFT_SIG\x00` (25 bytes) | `SHA-256(prefix || det_proto(ParamDriftAlert_without_field_17))` |
| **Rulepack Leaf / Node** | `SIGIL:V1:RULEPACK_LEAF\x00` / `SIGIL:V1:RULEPACK_NODE\x01` | `SHA-256(prefix || len16(path) || path || uint64_be(size) || module_sha256)` |
| **Rulepack Manifest Sig** | `SIGIL:V1:RULEPACK_SIG\x00` (22 bytes) | `SHA-256(prefix || det_proto(RulepackSignatureEnvelope_without_field_13))` |
| **ZK-PoMW Nullifier** | `SIGIL:V1:ZK_NULLIFIER\x00` (22 bytes) | `Poseidon2(prefix_fe, trapdoor_fe, leaf_index_fe, epoch_root_fe, scope_fe)` |
| **ZK Proof Envelope Sig** | `SIGIL:V1:ZK_PROOF_SIG\x00` (22 bytes) | `SHA-256(prefix || det_proto(ZkPomwProofEnvelope_without_field_16))` |
| **Guild Clearing Bid Sig** | `SIGIL:V1:GUILD_BID_SIG\x00` (23 bytes) | `SHA-256(prefix || det_proto(GuildClearingBidEnvelope_without_field_16))` |
| **Guardian Recovery Sig** | `SIGIL:V1:GUARDIAN_RECOVERY\x00` (27 bytes) | `SHA-256(prefix || facility_urn || old_owner_32 || new_owner_32 || uint64_be(new_seq))` |
| **Carfax Transfer Sig** | `SIGIL:V1:CARFAX_TRANSFER\x00` (25 bytes) | `SHA-256(prefix || chassis_32 || seller_32 || buyer_32 || closing_root_32 || opening_root_32)` |
| **Edge Reflex Sig** | `SIGIL:V1:EDGE_REFLEX_SIG\x00` (25 bytes) | `SHA-256(prefix || det_proto(EdgeReflexInterrupt_without_field_14))` |
| **Dimensional CMM Sig** | `SIGIL:V1:CMM_INSPECTION_SIG\x00` (28 bytes) | `SHA-256(prefix || det_proto(DimensionalInspectionSummary_without_field_17))` |
| **FIDO2 HITL Commit** | `SIGIL:V1:FIDO2_MCP_HITL\x00` (24 bytes) | `SHA-256(prefix || webauthn_auth_data_32 || mcp_draft_32 || shift_session_32)` |
| **Signed Edge OTA** | `SIGIL:V1:EDGE_OTA_RELEASE\x00` (26 bytes) | `SHA-256(prefix || det_proto(SignedEdgeOtaAndResidencyManifest_without_fields_12_13))` |

## 3. Signature Canonicalization & Key-Binding Rules

1. **NIST P-256 / EIP-7951 (`SIGNATURE_SCHEME_ECDSA_P256_EIP7951`):**
   * Raw `signature_bytes` `MUST` be exactly **64 bytes** (`128` lowercase hex characters in JSON): `r_be_32 || s_be_32`.
   * Let `n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551` denote the secp256r1 curve order and `half_n = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8` denote `floor(n / 2)`.
   * Verifiers `MUST` reject any signature where `r == 0`, `r >= n`, `s == 0`, or **`s > half_n`** (`SignatureMalleabilityHighS`). Signers `MUST` normalize `s := min(s, n - s)` prior to emission.
2. **Ed25519 (`SIGNATURE_SCHEME_ED25519`):**
   * Raw `signature_bytes` `MUST` be exactly **64 bytes** (`128` lowercase hex characters): `R_32 || S_le_32`.
   * Verifiers `MUST` enforce RFC 8032 canonical scalar bounds `0 <= S < L` where `L = 2^252 + 27742317777372353535851937790883648493` and reject small-order public keys.
3. **TPM 2.0 RSA-PSS (`SIGNATURE_SCHEME_TPM2_RSAPSS`):**
   * Raw `signature_bytes` `MUST` be an exact byte multiple matching RSA-2048 (`256` bytes / `512` hex), RSA-3072 (`384` bytes / `768` hex), or RSA-4096 (`512` bytes / `1024` hex).
4. **Source-Key Binding Invariant:**
   * In `TelemetryEnvelope`, `hardware_signature.signer_key_fingerprint` `MUST` equal `header.source_asset.hardware_key_fingerprint`, and that device key `MUST` hold an active, non-revoked `DelegatedDeviceKeyGrant` under the facility's `OwnerKeySovereigntyEnvelope`.

## 4. IEEE-754 Floating-Point & JSON Integer Safety Rules

1. **Non-Finite Float Rejection:** Every `float` (`f32`) and `double` (`f64`) field across all `sigil.v1` messages `MUST` be finite (`isfinite(x) == true`). `NaN`, `+Infinity`, and `-Infinity` `MUST` be rejected prior to Protobuf serialization or digest calculation.
2. **Negative-Zero Normalization:** `-0.0` (`-0.0 == 0.0` with sign bit `1`) `MUST` be canonicalized to `+0.0` (`0x0000000000000000`) before Protobuf binary serialization so semantically identical zero measurements always yield identical SHA-256 digests.
3. **JSON 53-Bit Safe Integer Ceiling:** In JSON Schema serializations, integer counters and Unix millisecond timestamps `MUST` remain within `[0, 9007199254740991]` (`2^53 - 1`, covering UTC timestamps through year `287,396 AD`) so standard RFC 8259 JSON parsers cannot silently corrupt least-significant bits.

## 5. Public-Key Fingerprint Derivation, Hardware Quotes & JSON Canonicalization (`STD-01`–`STD-04`)

1. **Deterministic Public-Key Fingerprints & EIP-7951 (`0x0100`) Verification (`STD-01`):**
   * `SIGNATURE_SCHEME_ECDSA_P256_EIP7951`: `SHA-256("SIGIL:V1:PK_FP_P256\x00" || 0x04 || p256_qx_be_32 || p256_qy_be_32)`. Verifiers `MUST` confirm `(qx, qy)` is not the point at infinity, `0 < qx < p`, `0 < qy < p`, and `qy^2 == qx^3 - 3*qx + b (mod p)` prior to calling EVM `0x0100` (`msg_hash_32 || r_32 || s_32 || qx_32 || qy_32`, 160 bytes).
   * `SIGNATURE_SCHEME_ED25519`: `SHA-256("SIGIL:V1:PK_FP_ED25519\x00" || ed25519_pk_32)`.
   * `SIGNATURE_SCHEME_TPM2_RSAPSS`: `SHA-256("SIGIL:V1:PK_FP_RSAPSS\x00" || rsa_spki_der)`.
2. **ISO/IEC 11889 TPM 2.0 `TPM2_Quote` / `TPMS_ATTEST` Verification (`STD-02`):**
   * Restricted TPM 2.0 Attestation Keys sign marshaled `TPMS_ATTEST` bytes (`tpms_attest_quote_bytes`). Verifiers `MUST` check `magic == 0xff544347` (`TPM_GENERATED_VALUE`), `type == 0x8018` (`TPM_ST_ATTEST_QUOTE`), `extraData == SHA-256("SIGIL:V1:TPM_QUOTE_NONCE\x00" || tree_merkle_root)`, `clockInfo.safe == 0x01`, `attested.quote.pcrDigest == pcr_composite_digest`, and verify `tpm_quote_signature` over `SHA-256(tpms_attest_quote_bytes)`.
3. **W3C WebAuthn / FIDO2 CTAP2 Assertion Verification (`STD-03`):**
   * Hardware FIDO2 authenticators sign `authenticator_data_bytes || SHA-256(client_data_json_bytes)`. Verifiers `MUST` verify `len(authenticator_data_bytes) >= 37`, check flags byte `authenticator_data_bytes[32]` has both User Presence (`UP = 0x01`) and User Verification (`UV = 0x04`) bits asserted, check monotonic `signCount` (`authenticator_data_bytes[33..37]`), and verify `clientDataJSON.challenge` equals base64url-unpadded `SHA-256("SIGIL:V1:FIDO2_MCP_HITL\x00" || mcp_draft_proposal_sha256 || shift_session_binding_digest)`.
4. **JSON & JSON-LD Canonicalization (`STD-04`):**
   * All JSON documents hashed or signed outside binary Protobuf (`key_sovereignty.json`, `lockfile.json`, and W3C VC Data Integrity `ecdsa-jcs-2019` / `eddsa-jcs-2022` proofs) `MUST` be canonicalized per **IETF RFC 8785 (JSON Canonicalization Scheme — JCS)** prior to SHA-256 hashing. RDF/JSON-LD dataset comparisons across independent graph serializers `SHOULD` apply **W3C RDF Dataset Canonicalization 1.0 (RDFC-1.0)** or RFC 8785 JCS over the `@protected` JSON-LD 1.1 document tree.
