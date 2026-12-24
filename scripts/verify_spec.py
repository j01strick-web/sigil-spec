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


def verify_ieee1459_three_phase_physics() -> list[str]:
    errs: list[str] = []
    frames_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_02_1_pomw_archetypes_valid.json").read_text(encoding="utf-8"))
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
        DOMAIN_CARFAX_TRANSFER,
        DOMAIN_CMM_INSPECTION_SIG,
        DOMAIN_EDGE_OTA_RELEASE,
        DOMAIN_EDGE_REFLEX_SIG,
        DOMAIN_ENVELOPE_SIG,
        DOMAIN_EPOCH_COMMITMENT_SIG,
        DOMAIN_GENEALOGY_NODE,
        DOMAIN_GUARDIAN_RECOVERY,
        DOMAIN_GUILD_BID_SIG,
        DOMAIN_OWNER_SOVEREIGNTY_SIG,
        DOMAIN_PARAM_DRIFT_SIG,
        DOMAIN_RULEPACK_SIG,
        DOMAIN_ZK_PROOF_SIG,
        build_protobuf_classes,
        is_canonical_p256_low_s_hex,
        jcs_canonicalize_str,
    )

    ks_keys = json.loads((REPO_ROOT / "tests" / "conformance" / "synthetic_test_keystore.json").read_text(encoding="utf-8"))["keys_by_fingerprint"]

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
        ks = json.loads((REPO_ROOT / "key_sovereignty.json").read_text(encoding="utf-8"))
        for g in ks["delegated_device_grants"]:
            _verify_sig(DOMAIN_OWNER_SOVEREIGNTY_SIG, g, "owner_authorization_signature")
        for r in ks["active_revocations"]:
            _verify_sig(DOMAIN_OWNER_SOVEREIGNTY_SIG, r, "owner_revocation_signature")
        _verify_sig(DOMAIN_OWNER_SOVEREIGNTY_SIG, ks, "owner_envelope_signature", {"$comment"})

        f01 = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_01_1_envelope_valid.json").read_text(encoding="utf-8"))
        _verify_sig(DOMAIN_ENVELOPE_SIG, f01, "hardware_signature")

        f04 = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_04_crypto_genealogy_and_commitment_vectors.json").read_text(encoding="utf-8"))
        for gn in f04["genealogy_dag_trace"]:
            _verify_sig(DOMAIN_GENEALOGY_NODE, gn, "node_signature", {"node_digest"})
        for cm in f04["fixed_cadence_commitment_sequence"]:
            _verify_sig(DOMAIN_EPOCH_COMMITMENT_SIG, cm, "gateway_hardware_signature")

        pd = json.loads((REPO_ROOT / "tests" / "vault" / "param_drift_1byte_and_ransomware_vectors.json").read_text(encoding="utf-8"))
        for al in pd["alerts"]:
            _verify_sig(DOMAIN_PARAM_DRIFT_SIG, al, "vault_hardware_signature")

        lock = json.loads((REPO_ROOT / "schemas" / "rulepack" / "lockfile.json").read_text(encoding="utf-8"))
        for rp in lock["pinned_rulepacks"]:
            _verify_sig(DOMAIN_RULEPACK_SIG, rp, "publisher_signature")
        f10 = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_10_rulepack_and_evidence_vectors.json").read_text(encoding="utf-8"))
        _verify_sig(DOMAIN_RULEPACK_SIG, f10["rulepack_evidence_attestation"], "evaluator_signature")

        f08 = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_08_zk_pomw_vectors.json").read_text(encoding="utf-8"))
        for pe in f08["proof_envelopes"]:
            _verify_sig(DOMAIN_ZK_PROOF_SIG, pe, "prover_signature")

        f09 = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_09_guild_and_recovery_vectors.json").read_text(encoding="utf-8"))
        for bid in f09["guild_clearing_bids"]:
            _verify_sig(DOMAIN_GUILD_BID_SIG, bid, "bidder_ephemeral_signature")
            if "as9102_dual_qualification" in bid:
                dq = bid["as9102_dual_qualification"]
                _verify_sig(DOMAIN_GUILD_BID_SIG, dq, "quality_authority_signature", {"independent_reviewer_signature"})
                _verify_sig(DOMAIN_GUILD_BID_SIG, dq, "independent_reviewer_signature", {"quality_authority_signature"})
        rec_b = f09["continuity_and_transfer_envelopes"][0]["owner_key_recovery"]
        for ga in rec_b["guardian_approvals"]:
            g_wrap = {**{k: v for k, v in rec_b.items() if k != "guardian_approvals"}, "gsig": ga["guardian_signature"]}
            _verify_sig(DOMAIN_GUARDIAN_RECOVERY, g_wrap, "gsig")
        rot_b = f09["continuity_and_transfer_envelopes"][1]["dead_tpm_rotation"]
        _verify_sig(DOMAIN_OWNER_SOVEREIGNTY_SIG, rot_b, "replacement_tpm_attestation_signature", {"owner_authorization_signature"})
        _verify_sig(DOMAIN_OWNER_SOVEREIGNTY_SIG, rot_b, "owner_authorization_signature", {"replacement_tpm_attestation_signature"})
        cfx_b = f09["continuity_and_transfer_envelopes"][2]["asset_sale_transfer"]
        _verify_sig(DOMAIN_CARFAX_TRANSFER, cfx_b, "seller_release_signature", {"buyer_acceptance_signature"})
        _verify_sig(DOMAIN_CARFAX_TRANSFER, cfx_b, "buyer_acceptance_signature", {"seller_release_signature"})

        fv030 = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_v030_ecosystem_gaps_vectors.json").read_text(encoding="utf-8"))
        _verify_sig(DOMAIN_ENVELOPE_SIG, fv030["machine_state_bridge_frame"], "gateway_signature")
        for rx in fv030["edge_reflex_events"]:
            _verify_sig(DOMAIN_EDGE_REFLEX_SIG, rx, "hardware_signature")
        _verify_sig(DOMAIN_CMM_INSPECTION_SIG, fv030["dimensional_inspection_summary"], "inspector_or_cmm_signature")
        _verify_sig(DOMAIN_ENVELOPE_SIG, fv030["vc_and_infra_envelopes"][0]["external_oracle"], "oracle_quorum_signature")
        _verify_sig(DOMAIN_ENVELOPE_SIG, fv030["vc_and_infra_envelopes"][1]["dpp_credential"], "issuer_signature")
        ota = fv030["vc_and_infra_envelopes"][3]["ota_residency_manifest"]
        _verify_sig(DOMAIN_EDGE_OTA_RELEASE, ota, "primary_release_signature", {"secondary_cosigner_signature"})
        _verify_sig(DOMAIN_EDGE_OTA_RELEASE, ota, "secondary_cosigner_signature", {"primary_release_signature"})

        bin_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "binary_wire_vectors.json").read_text(encoding="utf-8"))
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
    except Exception as exc:
        errs.append(f"[VERIFY_SPEC Crypto/Wire] {exc}")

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
