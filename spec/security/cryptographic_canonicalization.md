<!-- SPDX-License-Identifier: Apache-2.0 -->

# Cryptographic Canonicalization, Domain Separation & Anti-Malleability Specification

* **Specification Status:** Normative (`v0.4.2` — RFC 8785 JCS Transcripts, EIP-7951, ISO/IEC 11889 TPM 2.0 & W3C WebAuthn Verified)
* **Applies To:** `proto/sigil/v1/*.proto`, `schemas/**/*.json`, `abi/*.abi.json`, `gen/*`
* **Adversarial Conformance Vectors:** `tests/security/adversarial_vectors.json`

## 1. Threat Model & Scope

Because `sigil-spec` bridges embedded shop-floor sensors (`no_std` Rust), cloud/ERP JSON pipelines (TypeScript/Python), Zero-Knowledge circuits (Noir/Halo2), and EVM smart contracts (Solidity / EIP-7951), subtle encoding ambiguities create four classes of security vulnerabilities if left unspecified:

1. **Merkle Second-Preimage & Cross-Context Hash Collisions:** Without domain-separation tags, a 64-byte leaf payload can collide with an internal binary Merkle node `H(left_32 || right_32)` (RFC 6962), or a signature over a diagnostic frame can be replayed across contexts.
2. **Protobuf Unknown-Field & Tag-Order Signing Fragility:** Hashing raw binary Protobuf (`det_proto`) across `MINOR` additive releases breaks 18-month LTS dual-read gateways whenever unknown fields are stripped or re-emitted. Sigil eliminates this fragility by signing **IETF RFC 8785 (JSON Canonicalization Scheme — JCS)** transcripts (or hardware-native binary structures for TPM 2.0 `TPMS_ATTEST` and W3C WebAuthn assertions).
3. **ECDSA P-256 & Ed25519 Signature Malleability:** Every valid secp256r1 signature `(r, s)` has a malleable twin `(r, n - s)` unless `low-S` normalization is enforced, permitting envelope-hash mutation and transaction griefing.
4. **IEEE-754 Floating-Point Hash Non-Determinism & JS 53-Bit Integer Truncation:** Unsanitized `NaN` values bypass threshold checks, `-0.0` vs. `+0.0` diverges binary representations, and JSON integers above `2^53 - 1` (`9007199254740991`) silently round in IEEE-754 parsers.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, and `SHOULD` in this document are to be interpreted as described in IETF BCP 14 (RFC 2119 and RFC 8174).

## 2. Mandatory Domain-Separation Prefixes & Canonical Signing Transcripts (`AUD-04`)

Every cryptographic hash and signing preimage in `sigil.v1` `MUST` prepend its fixed ASCII domain-separation prefix (terminated by `0x00` for leaves/signatures or `0x01` for internal Merkle nodes). For structured application messages, `JCS_unsigned(obj, excluded_keys)` denotes the UTF-8 **RFC 8785 JCS** serialization of `obj` after removing the detached signature property(ies) listed in `excluded_keys`:

| Context | Exact Byte Prefix (ASCII + Discriminator) | Canonical Preimage Construction |
| :--- | :--- | :--- |
| **Merkle Real Leaf** | `SIGIL:V1:MERKLE_LEAF\x00` (21 bytes) | `H(prefix || uint32_be(slot_index) || payload_kind_u16_be || event_digest_32)` |
| **Merkle Chaff Leaf** | `SIGIL:V1:MERKLE_CHAFF\x00` (22 bytes) | `HMAC-SHA256(epoch_chaff_prf_seed_32, prefix || uint64_be(epoch_index) || uint32_be(slot_index))` |
| **Merkle Internal Node** | `SIGIL:V1:MERKLE_NODE\x01` (21 bytes) | `H(prefix || left_child_32 || right_child_32)` (RFC 6962 `0x01` separation from `0x00` leaves) |
| **Telemetry Envelope Sig** | `SIGIL:V1:ENVELOPE_SIG\x00` (22 bytes) | `SHA-256(prefix || JCS_unsigned(TelemetryEnvelope, {"hardware_signature"}))` |
| **Genealogy DAG Node** | `SIGIL:V1:GENEALOGY_NODE\x00` (24 bytes) | `SHA-256(prefix || JCS_unsigned(GenealogyDagNode, {"node_digest", "node_signature"}))` |
| **Epoch Commitment Sig** | `SIGIL:V1:EPOCH_COMMITMENT_SIG\x00` (30 bytes) | `SHA-256(prefix || JCS_unsigned(FixedCadenceEpochCommitment, {"gateway_hardware_signature"}))` |
| **Owner Sovereignty Sig** | `SIGIL:V1:OWNER_SOVEREIGNTY_SIG\x00` (31 bytes) | `SHA-256(prefix || JCS_unsigned(Grant_or_Revocation_or_Envelope, {active_sig_field}))` |
| **Vault Tree Leaf / Node** | `SIGIL:V1:VAULT_LEAF\x00` / `SIGIL:V1:VAULT_NODE\x01` | `SHA-256(prefix || len16(path) || path || len16(cat) || cat || uint64_be(size) || uint32_be(regs) || file_sha256)` |
| **Param-Drift Alert Sig** | `SIGIL:V1:PARAM_DRIFT_SIG\x00` (25 bytes) | `SHA-256(prefix || JCS_unsigned(ParamDriftAlert, {"vault_hardware_signature"}))` |
| **Rulepack Leaf / Node** | `SIGIL:V1:RULEPACK_LEAF\x00` / `SIGIL:V1:RULEPACK_NODE\x01` | `SHA-256(prefix || len16(path) || path || uint64_be(size) || module_sha256)` |
| **Rulepack Manifest Sig** | `SIGIL:V1:RULEPACK_SIG\x00` (22 bytes) | `Ed25519_or_P256(prefix || JCS_unsigned(RulepackSignatureEnvelope, {"publisher_signature"}))` |
| **ZK-PoMW Nullifier** | `SIGIL:V1:ZK_NULLIFIER\x00` (22 bytes) | `Poseidon2(prefix_fe, trapdoor_fe, leaf_index_fe, epoch_root_fe, scope_fe)` |
| **ZK Proof Envelope Sig** | `SIGIL:V1:ZK_PROOF_SIG\x00` (22 bytes) | `SHA-256(prefix || JCS_unsigned(ZkPomwProofEnvelope, {"prover_signature"}))` |
| **Guild Clearing Bid Sig** | `SIGIL:V1:GUILD_BID_SIG\x00` (23 bytes) | `Ed25519_or_P256(prefix || JCS_unsigned(GuildClearingBidEnvelope, {"bidder_ephemeral_signature"}))` |
| **Guardian Recovery Sig** | `SIGIL:V1:GUARDIAN_RECOVERY\x00` (27 bytes) | `SHA-256(prefix || JCS_unsigned(OwnerMOfNKeyRecoveryBundle, {"guardian_approvals"}))` |
| **Carfax Transfer Sig** | `SIGIL:V1:CARFAX_TRANSFER\x00` (25 bytes) | `SHA-256(prefix || JCS_unsigned(AssetSaleCarfaxTransfer, {"seller_release_signature", "buyer_acceptance_signature"}))` |
| **Edge Reflex Sig** | `SIGIL:V1:EDGE_REFLEX_SIG\x00` (25 bytes) | `SHA-256(prefix || JCS_unsigned(EdgeReflexInterrupt, {"hardware_signature"}))` |
| **Dimensional CMM Sig** | `SIGIL:V1:CMM_INSPECTION_SIG\x00` (28 bytes) | `SHA-256(prefix || JCS_unsigned(DimensionalInspectionSummary, {"inspector_or_cmm_signature"}))` |
| **TPM 2.0 Quote Sig** | `SIGIL:V1:TPM_QUOTE_NONCE\x00` (25 bytes) | Hardware `TPM2_Quote` signs raw `TPMS_ATTEST` (`0xff5443478018...`) with `extraData = SHA-256(prefix || tree_merkle_root)` |
| **FIDO2 HITL Commit** | `SIGIL:V1:FIDO2_MCP_HITL\x00` (24 bytes) | Hardware WebAuthn key signs `authenticator_data_bytes || SHA-256(client_data_json_bytes)` binding `challenge` to `SHA-256(prefix || draft || shift)` |
| **Signed Edge OTA** | `SIGIL:V1:EDGE_OTA_RELEASE\x00` (26 bytes) | `Ed25519_or_P256(prefix || JCS_unsigned(SignedEdgeOtaAndResidencyManifest, {"primary_release_signature", "secondary_cosigner_signature"}))` |

## 3. Signature Canonicalization & Public-Key Fingerprint Derivation (`STD-01`)

1. **NIST P-256 / EIP-7951 (`SIGNATURE_SCHEME_ECDSA_P256_EIP7951`):**
   * Fingerprint: `SHA-256("SIGIL:V1:PK_FP_P256\x00" || 0x04 || p256_qx_be_32 || p256_qy_be_32)`. Verifiers `MUST` confirm `(qx, qy)` lies on `secp256r1` (`0 < qx, qy < p` and `qy^2 == qx^3 - 3*qx + b (mod p)`) prior to calling EVM `0x0100` (`msg_hash_32 || r_32 || s_32 || qx_32 || qy_32`, 160 bytes).
   * Low-`S` Bound: Raw `signature_bytes` `MUST` be 64 bytes (`r_be_32 || s_be_32`) with `1 <= r < n` and **`1 <= s <= floor(n / 2)`** (`0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8`).
2. **Ed25519 (`SIGNATURE_SCHEME_ED25519`):**
   * Fingerprint: `SHA-256("SIGIL:V1:PK_FP_ED25519\x00" || ed25519_pk_32)`. Raw `signature_bytes` `MUST` be 64 bytes (`R_32 || S_le_32`) with `0 <= S < L` (`2^252 + 27742317777372353535851937790883648493`).
3. **TPM 2.0 RSA-PSS (`SIGNATURE_SCHEME_TPM2_RSAPSS`):**
   * Fingerprint: `SHA-256("SIGIL:V1:PK_FP_RSAPSS\x00" || rsa_spki_der)`. Raw `signature_bytes` `MUST` match RSA-2048 (`256` bytes), RSA-3072 (`384` bytes), or RSA-4096 (`512` bytes).
4. **Source-Key Binding Invariant:**
   * In `TelemetryEnvelope`, `hardware_signature.signer_key_fingerprint` `MUST` equal `header.source_asset.hardware_key_fingerprint`, and that device key `MUST` hold an active, non-revoked grant in `OwnerKeySovereigntyEnvelope` / `ISigilDeviceKeyRegistryV1`.

## 4. IEEE-754 Floating-Point, Prime-Field & JSON Integer Safety Rules

1. **Non-Finite Float Rejection & `-0.0` Normalization:** Every `float` and `double` `MUST` be finite (`isfinite(x) == true`), and `-0.0` `MUST` normalize to `+0.0` (`0` in RFC 8785 JCS) prior to serialization.
2. **Exact Prime-Field Reduction (`AUD-08`):** Every 32-byte ZK field element `MUST` satisfy strict integer reduction `< p_BN254` (`0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`) or `< p_Pallas` (`0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001`).
3. **JSON 53-Bit Safe Integer Ceiling:** Integer counters and timestamps in JSON `MUST` remain within `[0, 9007199254740991]` (`2^53 - 1`).

## 5. RFC 6962 Section 2.1 Variable-Leaf Merkle Tree Construction (`PEN-01`)

For variable-length ordered artifact lists `D[n] = {d(0), ..., d(n-1)}` (`n >= 1`, used in `VaultGoldenImageManifest` and `RulepackSignatureEnvelope`), implementations `MUST` compute the Merkle Tree Hash `MTH(D[n])` strictly per **IETF RFC 6962 Section 2.1** (never duplicating odd trailing nodes, which causes CVE-2012-2459 `[A, B, C] == [A, B, C, C]` second-preimage collisions):

* `MTH({d(0)}) = SHA-256(leaf_prefix || d(0))`
* For `n > 1`, let `k` be the largest power of two strictly less than `n` (`k < n <= 2k`):
  `MTH(D[n]) = SHA-256(node_prefix || MTH(D[0:k]) || MTH(D[k:n]))`
