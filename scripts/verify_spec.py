#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
# Cross-Vendor JSON/Binary Conformance, IEEE 1459 Physics & JCS Cryptographic Verifier (SPEC-06.2 — v0.4.0).

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

ALPHABET_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58btc_decode_z(multibase_str: str) -> bytes:
    if not multibase_str.startswith("z"):
        raise ValueError("Expected multibase base58btc `z` prefix")
    body = multibase_str[1:]
    n = 0
    for ch in body:
        n = n * 58 + ALPHABET_B58.index(ch)
    pad = len(body) - len(body.lstrip("1"))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return (b"\x00" * pad) + raw


def loads_strict_json(text: str):
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON object key prohibited: {k!r}")
            out[k] = v
        return out
    return json.loads(text, object_pairs_hook=_no_dups)



def verify_ieee1459_three_phase_physics() -> list[str]:
    errs: list[str] = []
    frames_doc = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_02_1_pomw_archetypes_valid.json").read_text(encoding="utf-8"))
    for idx, frame in enumerate(frames_doc["frames"]):
        el = frame["electrical"]
        v_ll = float(el["rms_line_voltage_v"])
        ia, ib, ic = float(el["phase_a_current_a"]), float(el["phase_b_current_a"]), float(el["phase_c_current_a"])
        p_w = float(el["active_power_w"])
        q_var = float(el.get("reactive_power_var", 0.0))
        d_va = float(el.get("nonfundamental_distortion_power_va", 0.0))
        s_va = float(el["apparent_power_va"])
        pf = float(el["true_power_factor"])

        if v_ll < 100.0:
            errs.append(f"[IEEE-1459] Frame {idx}: rms_line_voltage_v ({v_ll} V) below 100 V industrial floor")
        if s_va * s_va + 1.0 < (p_w * p_w + q_var * q_var + d_va * d_va) * 0.999:
            errs.append(f"[IEEE-1459] Frame {idx}: S^2 < P^2 + Q1^2 + D^2 power-triangle violation")
        max_physical_s = (v_ll / math.sqrt(3.0)) * (ia + ib + ic) * 1.08
        if s_va > max_physical_s:
            errs.append(f"[IEEE-1459] Frame {idx}: apparent_power_va ({s_va}) exceeds V_LL * I_phase ceiling ({max_physical_s:.1f})")
        if s_va > 0.0 and abs((p_w / s_va) - pf) > 0.015:
            errs.append(f"[IEEE-1459] Frame {idx}: true_power_factor ({pf}) inconsistent with P / S ({p_w / s_va:.4f})")
    return errs


def verify_jcs_cryptographic_signatures_and_binary_vectors() -> list[str]:
    errs: list[str] = []
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import (
        DOMAIN_AS9102_APPROVER_SIG,
        DOMAIN_AS9102_REVIEWER_SIG,
        DOMAIN_BRIDGE_FRAME_SIG,
        DOMAIN_CARFAX_BUYER_SIG,
        DOMAIN_CARFAX_SELLER_SIG,
        DOMAIN_CMM_INSPECTION_SIG,
        DOMAIN_DEAD_TPM_OWNER_SIG,
        DOMAIN_DEAD_TPM_REPLACEMENT_SIG,
        DOMAIN_DPP_VC_SIG,
        DOMAIN_EDGE_REFLEX_SIG,
        DOMAIN_ENVELOPE_SIG,
        DOMAIN_EPOCH_COMMITMENT_SIG,
        DOMAIN_GENEALOGY_NODE,
        DOMAIN_GUARDIAN_RECOVERY,
        DOMAIN_GUILD_BID_SIG,
        DOMAIN_ORACLE_ATTEST_SIG,
        DOMAIN_OTA_COSIGNER_SIG,
        DOMAIN_OTA_PRIMARY_SIG,
        DOMAIN_OWNER_GRANT_SIG,
        DOMAIN_OWNER_REVOCATION_SIG,
        DOMAIN_OWNER_SOVEREIGNTY_SIG,
        DOMAIN_PARAM_DRIFT_SIG,
        DOMAIN_RULEPACK_ATTEST_SIG,
        DOMAIN_RULEPACK_SIG,
        DOMAIN_ZK_PROOF_SIG,
        build_protobuf_classes,
        is_canonical_p256_low_s_hex,
        jcs_canonicalize_str,
    )

    ks_keys = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "synthetic_test_keystore.json").read_text(encoding="utf-8"))["keys_by_fingerprint"]

    def _verify_sig(domain: bytes, obj: dict, sig_field: str, extra_exclude: set[str] | None = None) -> None:
        excl = {sig_field} | (extra_exclude or set())
        sig = obj[sig_field]
        fp = sig["signer_key_fingerprint"]
        if fp not in ks_keys:
            raise KeyError(f"Unknown signer_key_fingerprint {fp} on {sig_field}")
        key_rec = ks_keys[fp]["public_key"]
        preimage = domain + jcs_canonicalize_str({k: v for k, v in obj.items() if k not in excl}).encode("utf-8")
        if sig["scheme"] == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951":
            if not is_canonical_p256_low_s_hex(sig["signature_hex"]):
                raise ValueError(f"Non-canonical high-S P-256 signature on {sig_field}")
            nums = ec.EllipticCurvePublicNumbers(int(key_rec["p256_qx_hex"], 16), int(key_rec["p256_qy_hex"], 16), ec.SECP256R1())
            r_i, s_i = int(sig["signature_hex"][:64], 16), int(sig["signature_hex"][64:], 16)
            nums.public_key().verify(utils.encode_dss_signature(r_i, s_i), hashlib.sha256(preimage).digest(), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        elif sig["scheme"] == "SIGNATURE_SCHEME_ED25519":
            pk = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_rec["ed25519_pk_hex"]))
            pk.verify(bytes.fromhex(sig["signature_hex"]), preimage)
        else:
            raise ValueError(f"Unexpected signature scheme in JCS verifier: {sig['scheme']}")

    try:
        ks = loads_strict_json((REPO_ROOT / "key_sovereignty.json").read_text(encoding="utf-8"))
        for g in ks["delegated_device_grants"]:
            _verify_sig(DOMAIN_OWNER_GRANT_SIG, g, "owner_authorization_signature")
        for r in ks["active_revocations"]:
            _verify_sig(DOMAIN_OWNER_REVOCATION_SIG, r, "owner_revocation_signature")
        _verify_sig(DOMAIN_OWNER_SOVEREIGNTY_SIG, ks, "owner_envelope_signature", {"$comment"})

        import base64 as _b64
        revoked_device_fps = {r["revoked_device_key_fingerprint"] for r in ks["active_revocations"]}
        active_device_grants = {
            g["device_public_key_fingerprint"]: g
            for g in ks["delegated_device_grants"]
            if g["status"] == "DELEGATED_KEY_STATUS_ACTIVE" and g["device_public_key_fingerprint"] not in revoked_device_fps
        }

        def _assert_active_delegated_device(device_fp: str, at_unix_ms: int, label: str) -> None:
            if device_fp in revoked_device_fps:
                raise PermissionError(f"{label} signed by owner-revoked device key {device_fp}")
            grant = active_device_grants.get(device_fp)
            if not grant:
                raise PermissionError(f"{label} signer {device_fp} lacks active DelegatedDeviceKeyGrant")
            if not (int(grant["valid_from_unix_ms"]) <= at_unix_ms < int(grant["valid_until_unix_ms"])):
                raise PermissionError(f"{label} timestamp {at_unix_ms} outside grant window")

        # Negative check: ensure revoked key `vault_revoked_bay02` is blocked by _assert_active_delegated_device!
        for rev_fp in revoked_device_fps:
            blocked = False
            try:
                _assert_active_delegated_device(rev_fp, 1798156800000, "neg-test")
            except PermissionError:
                blocked = True
            if not blocked:
                raise RuntimeError("Revoked device key bypassed sovereignty revocation check")

        f01 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_01_1_envelope_valid.json").read_text(encoding="utf-8"))
        _assert_active_delegated_device(
            f01["hardware_signature"]["signer_key_fingerprint"],
            int(f01["header"]["observed_unix_ms"]),
            "TelemetryEnvelope",
        )
        if "payload_base64" in f01:
            raw_pl = _b64.b64decode(f01["payload_base64"], validate=True)
            if hashlib.sha256(raw_pl).hexdigest() != f01["payload_digest"]:
                raise ValueError("TelemetryEnvelope payload_base64 SHA-256 != payload_digest")
        _verify_sig(DOMAIN_ENVELOPE_SIG, f01, "hardware_signature")

        f04 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_04_crypto_genealogy_and_commitment_vectors.json").read_text(encoding="utf-8"))
        for gn in f04["genealogy_dag_trace"]:
            _verify_sig(DOMAIN_GENEALOGY_NODE, gn, "node_signature", {"node_digest"})
        for cm in f04["fixed_cadence_commitment_sequence"]:
            _assert_active_delegated_device(
                cm["gateway_hardware_signature"]["signer_key_fingerprint"],
                int(cm["epoch_window_start_unix_ms"]),
                f"FixedCadenceEpochCommitment[{cm['epoch_index']}]",
            )
            _verify_sig(DOMAIN_EPOCH_COMMITMENT_SIG, cm, "gateway_hardware_signature")

        pd = loads_strict_json((REPO_ROOT / "tests" / "vault" / "param_drift_1byte_and_ransomware_vectors.json").read_text(encoding="utf-8"))
        for al in pd["alerts"]:
            _verify_sig(DOMAIN_PARAM_DRIFT_SIG, al, "vault_hardware_signature")

        lock = loads_strict_json((REPO_ROOT / "schemas" / "rulepack" / "lockfile.json").read_text(encoding="utf-8"))
        for rp in lock["pinned_rulepacks"]:
            _verify_sig(DOMAIN_RULEPACK_SIG, rp, "publisher_signature")
        f10 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_10_rulepack_and_evidence_vectors.json").read_text(encoding="utf-8"))
        _verify_sig(DOMAIN_RULEPACK_ATTEST_SIG, f10["rulepack_evidence_attestation"], "evaluator_signature")

        f08 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_08_zk_pomw_vectors.json").read_text(encoding="utf-8"))
        for pe in f08["proof_envelopes"]:
            _verify_sig(DOMAIN_ZK_PROOF_SIG, pe, "prover_signature")

        f09 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_09_guild_and_recovery_vectors.json").read_text(encoding="utf-8"))
        for bid in f09["guild_clearing_bids"]:
            _verify_sig(DOMAIN_GUILD_BID_SIG, bid, "bidder_ephemeral_signature")
            if "as9102_dual_qualification" in bid:
                dq = bid["as9102_dual_qualification"]
                _verify_sig(DOMAIN_AS9102_APPROVER_SIG, dq, "quality_authority_signature", {"independent_reviewer_signature"})
                _verify_sig(DOMAIN_AS9102_REVIEWER_SIG, dq, "independent_reviewer_signature", {"quality_authority_signature"})
        rec_b = f09["continuity_and_transfer_envelopes"][0]["owner_key_recovery"]
        for ga in rec_b["guardian_approvals"]:
            g_wrap = {**{k: v for k, v in rec_b.items() if k != "guardian_approvals"}, "gsig": ga["guardian_signature"]}
            _verify_sig(DOMAIN_GUARDIAN_RECOVERY, g_wrap, "gsig")
        rot_b = f09["continuity_and_transfer_envelopes"][1]["dead_tpm_rotation"]
        _verify_sig(DOMAIN_DEAD_TPM_REPLACEMENT_SIG, rot_b, "replacement_tpm_attestation_signature", {"owner_authorization_signature"})
        _verify_sig(DOMAIN_DEAD_TPM_OWNER_SIG, rot_b, "owner_authorization_signature", {"replacement_tpm_attestation_signature"})
        cfx_b = f09["continuity_and_transfer_envelopes"][2]["asset_sale_transfer"]
        _verify_sig(DOMAIN_CARFAX_SELLER_SIG, cfx_b, "seller_release_signature", {"buyer_acceptance_signature"})
        _verify_sig(DOMAIN_CARFAX_BUYER_SIG, cfx_b, "buyer_acceptance_signature", {"seller_release_signature"})

        fv030 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_v030_ecosystem_gaps_vectors.json").read_text(encoding="utf-8"))
        _verify_sig(DOMAIN_BRIDGE_FRAME_SIG, fv030["machine_state_bridge_frame"], "gateway_signature")
        for rx in fv030["edge_reflex_events"]:
            _verify_sig(DOMAIN_EDGE_REFLEX_SIG, rx, "hardware_signature")
        _verify_sig(DOMAIN_CMM_INSPECTION_SIG, fv030["dimensional_inspection_summary"], "inspector_or_cmm_signature")
        _verify_sig(DOMAIN_ORACLE_ATTEST_SIG, fv030["vc_and_infra_envelopes"][0]["external_oracle"], "oracle_quorum_signature")
        _verify_sig(DOMAIN_DPP_VC_SIG, fv030["vc_and_infra_envelopes"][1]["dpp_credential"], "issuer_signature")
        ota = fv030["vc_and_infra_envelopes"][3]["ota_residency_manifest"]
        _verify_sig(DOMAIN_OTA_PRIMARY_SIG, ota, "primary_release_signature", {"secondary_cosigner_signature"})
        _verify_sig(DOMAIN_OTA_COSIGNER_SIG, ota, "secondary_cosigner_signature", {"primary_release_signature"})

        bin_doc = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "binary_wire_vectors.json").read_text(encoding="utf-8"))
        pb = build_protobuf_classes()
        for bvec in bin_doc["vectors"]:
            cls = pb[bvec["message_type"]]
            raw_wire = bytes.fromhex(bvec["canonical_protobuf_hex"])
            if hashlib.sha256(raw_wire).hexdigest() != bvec["expected_sha256"]:
                errs.append(f"[Binary Wire] SHA-256 mismatch on {bvec['vector_id']}")
            inst = cls()
            inst.ParseFromString(raw_wire)
            if inst.SerializeToString(deterministic=True) != raw_wire:
                errs.append(f"[Binary Wire] Non-deterministic re-serialization on {bvec['vector_id']}")

        # 10. Cryptographically verify W3C VC v2.0 DataIntegrityProof (eddsa-jcs-2022 base58btc `proofValue` — PEN-07)
        fv031 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_v031_standards_crypto_vectors.json").read_text(encoding="utf-8"))
        vc_doc = fv031["w3c_vc_v2_espr_dpp_credential"]
        vc_ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(fv031["rfc8032_ed25519_vector"]["public_key"]["ed25519_pk_hex"]))
        vc_unsigned = {k: v for k, v in vc_doc.items() if k != "proof"}
        vc_sig_raw = b58btc_decode_z(vc_doc["proof"]["proofValue"])
        vc_ed_pk.verify(vc_sig_raw, jcs_canonicalize_str(vc_unsigned).encode("utf-8"))
    except Exception as exc:
        errs.append(f"[VERIFY_SPEC Crypto/Wire] {type(exc).__name__}: {exc}")

    return errs


def main() -> int:
    errs: list[str] = []
    errs.extend(verify_ieee1459_three_phase_physics())
    errs.extend(verify_jcs_cryptographic_signatures_and_binary_vectors())
    if errs:
        print(f"[VERIFY_SPEC FAIL] {len(errs)} error(s):", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("[VERIFY_SPEC PASS] 100% pass across IEEE 1459 physics, JCS ECDSA/Ed25519 signatures & binary Protobuf vectors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
