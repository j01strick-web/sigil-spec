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

_MODE2_M_OFFS = tuple(range(7, -9, -1))
_MODE2_HANN_COS_M = tuple(math.cos(math.pi * 0.125 * m) for m in _MODE2_M_OFFS)
_MODE2_HANN_SIN_M = tuple(math.sin(math.pi * 0.125 * m) for m in _MODE2_M_OFFS)
_MODE2_SINC_SIGN_OVER_PI = tuple((-1.0 / math.pi) if (m & 1) else (1.0 / math.pi) for m in _MODE2_M_OFFS)


def _goertzel_mag(samples: list[float], k_bin: int) -> float:
    n = len(samples)
    w = 2.0 * math.pi * k_bin / n
    cw = math.cos(w)
    sw = math.sin(w)
    coeff = 2.0 * cw
    s1 = 0.0
    s2 = 0.0
    for x in samples:
        s0 = x + coeff * s1 - s2
        s2 = s1
        s1 = s0
    return math.hypot(cw * s1 - s2, sw * s1)


def b58btc_decode_z(multibase_str: str) -> bytes:
    if not multibase_str.startswith("z"):
        raise ValueError("Expected multibase base58btc `z` prefix")
    body = multibase_str[1:]
    n = 0
    for ch in body:
        n = n * 58 + ALPHABET_B58.index(ch)
    pad = len(body) - len(body.lstrip("1"))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    decoded = (b"\x00" * pad) + raw
    n_chk = int.from_bytes(decoded, "big")
    enc_chars = []
    while n_chk > 0:
        n_chk, rem = divmod(n_chk, 58)
        enc_chars.append(ALPHABET_B58[rem])
    z_pad = len(decoded) - len(decoded.lstrip(b"\x00"))
    if ("z" + ("1" * z_pad) + "".join(reversed(enc_chars))) != multibase_str:
        raise ValueError("Non-canonical over-padded base58btc multibase encoding prohibited")
    return decoded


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
        arch = frame.get("process_archetype")
        obs_ms = int(frame["epoch_time"]["observed_unix_ms"])
        ratio = float(frame.get("physics_consistency_ratio", 0.0))
        if arch == "PROCESS_ARCHETYPE_THERMAL_BATCH" and "thermal_batch" in frame:
            tb = frame["thermal_batch"]
            if int(tb["tus_expiry_unix_ms"]) <= obs_ms or int(tb["sat_expiry_unix_ms"]) <= obs_ms:
                errs.append(f"[AMS2750H RT5-05] Frame {idx}: expired TUS/SAT calibration timestamp on ThermalBatch")
        elif arch == "PROCESS_ARCHETYPE_ARC_DEPOSITION" and "arc_deposition" in frame:
            ad = frame["arc_deposition"]
            p_arc = float(ad["arc_or_beam_voltage_v"]) * float(ad["arc_or_beam_current_a"]) * float(ad["duty_cycle_ratio"])
            p_heat = float(ad["linear_heat_input_j_per_m"]) * float(ad["travel_scan_velocity_m_per_s"])
            if ratio >= 0.50 and (p_arc < 0.15 * p_w or p_heat < 0.15 * p_w):
                errs.append(f"[ArcDeposition RT5-05] Frame {idx}: air-weld spoof (P_arc={p_arc:.1f} W, P_heat={p_heat:.1f} W vs P_active={p_w:.1f} W)")
        elif arch == "PROCESS_ARCHETYPE_CYCLIC_MECHANICAL" and "cyclic_mechanical" in frame:
            cm = frame["cyclic_mechanical"]
            p_cyc = float(cm["mechanical_work_per_cycle_j"]) / float(cm["cycle_period_s"])
            max_stroke_w = float(cm["peak_cycle_force_n"]) * float(cm["stroke_displacement_m"]) * 1.05
            if ratio >= 0.50 and (p_cyc < 0.15 * p_w or float(cm["mechanical_work_per_cycle_j"]) > max_stroke_w):
                errs.append(f"[CyclicMechanical RT5-05] Frame {idx}: dry-press or work>F*d spoof (P_cyc={p_cyc:.1f} W vs P_active={p_w:.1f} W)")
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
        is_valid_ed25519_public_key_hex,
        jcs_canonicalize_str,
    )

    ks_keys = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "synthetic_test_keystore.json").read_text(encoding="utf-8"))["keys_by_fingerprint"]

    def _verify_sig(
        domain: bytes,
        obj: dict,
        sig_field: str,
        extra_exclude: set[str] | None = None,
        allowed_role_prefixes: tuple[str, ...] | None = None,
    ) -> None:
        excl = {sig_field} | (extra_exclude or set())
        sig = obj[sig_field]
        fp = sig["signer_key_fingerprint"]
        if fp not in ks_keys:
            raise KeyError(f"Unknown signer_key_fingerprint {fp} on {sig_field}")
        role = str(ks_keys[fp].get("role", ""))
        if allowed_role_prefixes is not None and not role.startswith(allowed_role_prefixes):
            raise PermissionError(f"Key role `{role}` is not authorized for signing context `{sig_field}` (expected {allowed_role_prefixes})")
        key_rec = ks_keys[fp]["public_key"]
        preimage = domain + jcs_canonicalize_str({k: v for k, v in obj.items() if k not in excl}).encode("utf-8")
        if sig["scheme"] == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951":
            if not is_canonical_p256_low_s_hex(sig["signature_hex"]):
                raise ValueError(f"Non-canonical high-S P-256 signature on {sig_field}")
            nums = ec.EllipticCurvePublicNumbers(int(key_rec["p256_qx_hex"], 16), int(key_rec["p256_qy_hex"], 16), ec.SECP256R1())
            r_i, s_i = int(sig["signature_hex"][:64], 16), int(sig["signature_hex"][64:], 16)
            nums.public_key().verify(utils.encode_dss_signature(r_i, s_i), hashlib.sha256(preimage).digest(), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        elif sig["scheme"] == "SIGNATURE_SCHEME_ED25519":
            if not is_valid_ed25519_public_key_hex(key_rec["ed25519_pk_hex"]):
                raise ValueError(f"Small-order torsion or non-canonical Ed25519 public key prohibited on {sig_field} (RT5-06)")
            pk = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_rec["ed25519_pk_hex"]))
            pk.verify(bytes.fromhex(sig["signature_hex"]), preimage)
        else:
            raise ValueError(f"Unexpected signature scheme in JCS verifier: {sig['scheme']}")

    try:
        DEVICE_ROLES = ("gw_", "vault_")
        OWNER_ROLES = ("owner_",)
        PUBLISHER_ROLES = ("steward_", "partner_")

        ks = loads_strict_json((REPO_ROOT / "key_sovereignty.json").read_text(encoding="utf-8"))
        for g in ks["delegated_device_grants"]:
            _verify_sig(DOMAIN_OWNER_GRANT_SIG, g, "owner_authorization_signature", allowed_role_prefixes=OWNER_ROLES)
        for r in ks["active_revocations"]:
            _verify_sig(DOMAIN_OWNER_REVOCATION_SIG, r, "owner_revocation_signature", allowed_role_prefixes=OWNER_ROLES)
        _verify_sig(DOMAIN_OWNER_SOVEREIGNTY_SIG, ks, "owner_envelope_signature", {"$comment"}, allowed_role_prefixes=OWNER_ROLES)

        import base64 as _b64
        revoked_device_fps = {r["revoked_device_key_fingerprint"] for r in ks["active_revocations"]}
        active_device_grants = {
            g["device_public_key_fingerprint"]: g
            for g in ks["delegated_device_grants"]
            if g["status"] == "DELEGATED_KEY_STATUS_ACTIVE" and g["device_public_key_fingerprint"] not in revoked_device_fps
        }

        def _assert_active_delegated_device(
            device_fp: str,
            at_unix_ms: int | None,
            label: str,
            asset_or_fp: dict | str | None = None,
        ) -> None:
            expected_asset_fp = asset_or_fp.get("hardware_key_fingerprint") if isinstance(asset_or_fp, dict) else asset_or_fp
            if expected_asset_fp is not None and device_fp != expected_asset_fp:
                raise PermissionError(f"{label} signer {device_fp} != asset hardware_key_fingerprint {expected_asset_fp}")
            if device_fp in revoked_device_fps:
                raise PermissionError(f"{label} signed by owner-revoked device key {device_fp}")
            grant = active_device_grants.get(device_fp)
            if not grant:
                raise PermissionError(f"{label} signer {device_fp} lacks active DelegatedDeviceKeyGrant")
            if at_unix_ms is not None and not (int(grant["valid_from_unix_ms"]) <= at_unix_ms < int(grant["valid_until_unix_ms"])):
                raise PermissionError(f"{label} timestamp {at_unix_ms} outside grant window")
            if isinstance(asset_or_fp, dict):
                td = grant["target_device"]
                if asset_or_fp.get("deployment_mode") != td.get("deployment_mode"):
                    raise PermissionError(
                        f"{label} deployment_mode `{asset_or_fp.get('deployment_mode')}` escalates grant `{td.get('deployment_mode')}` (RT3-01)"
                    )
                if asset_or_fp.get("process_archetype") != td.get("process_archetype"):
                    raise PermissionError(
                        f"{label} process_archetype `{asset_or_fp.get('process_archetype')}` mismatches grant `{td.get('process_archetype')}` (RT3-01)"
                    )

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
            f01["header"]["source_asset"],
        )
        if "payload_base64" in f01:
            raw_pl = _b64.b64decode(f01["payload_base64"], validate=True)
            if hashlib.sha256(raw_pl).hexdigest() != f01["payload_digest"]:
                raise ValueError("TelemetryEnvelope payload_base64 SHA-256 != payload_digest")
        _verify_sig(DOMAIN_ENVELOPE_SIG, f01, "hardware_signature", allowed_role_prefixes=DEVICE_ROLES)

        f04 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_04_crypto_genealogy_and_commitment_vectors.json").read_text(encoding="utf-8"))
        for gn in f04["genealogy_dag_trace"]:
            gn_unsigned = {k: v for k, v in gn.items() if k not in ("node_digest", "node_signature")}
            calc_gn_digest = hashlib.sha256(DOMAIN_GENEALOGY_NODE + jcs_canonicalize_str(gn_unsigned).encode("utf-8")).hexdigest()
            if calc_gn_digest != gn["node_digest"]:
                raise ValueError(f"GenealogyDagNode node_digest forgery detected: {gn['node_digest']} != {calc_gn_digest}")
            _assert_active_delegated_device(
                gn["node_signature"]["signer_key_fingerprint"],
                int(gn["event_time"]["observed_unix_ms"]),
                "GenealogyDagNode",
                gn["executing_asset"],
            )
            _verify_sig(DOMAIN_GENEALOGY_NODE, gn, "node_signature", {"node_digest"}, allowed_role_prefixes=DEVICE_ROLES)
        for cm in f04["fixed_cadence_commitment_sequence"]:
            if cm["facility_owner_key_fingerprint"] != ks["owner_master_key_fingerprint"]:
                raise PermissionError(
                    f"FixedCadenceEpochCommitment[{cm['epoch_index']}] cross-tenant facility_owner_key_fingerprint mismatch (RT3-01)"
                )
            _assert_active_delegated_device(
                cm["gateway_hardware_signature"]["signer_key_fingerprint"],
                int(cm["epoch_window_start_unix_ms"]),
                f"FixedCadenceEpochCommitment[{cm['epoch_index']}]",
            )
            _verify_sig(DOMAIN_EPOCH_COMMITMENT_SIG, cm, "gateway_hardware_signature", allowed_role_prefixes=DEVICE_ROLES)

        fv30_for_pda = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_v030_ecosystem_gaps_vectors.json").read_text(encoding="utf-8"))
        fido2_valid_digests = {
            hashlib.sha256(jcs_canonicalize_str(item["fido2_approval"]).encode("utf-8")).hexdigest()
            for item in fv30_for_pda["vc_and_infra_envelopes"]
            if "fido2_approval" in item
        }
        pd = loads_strict_json((REPO_ROOT / "tests" / "vault" / "param_drift_1byte_and_ransomware_vectors.json").read_text(encoding="utf-8"))
        for al in pd["alerts"]:
            _assert_active_delegated_device(
                al["vault_hardware_signature"]["signer_key_fingerprint"],
                int(al["detected_time"]["observed_unix_ms"]),
                f"ParamDriftAlert[{al['alert_id']}]",
                al["vault_ipc_asset"],
            )
            if al.get("authorized_maintenance_window_active") and al.get("fido2_maintenance_approval_digest") not in fido2_valid_digests:
                raise PermissionError(f"ParamDriftAlert[{al['alert_id']}] fido2_maintenance_approval_digest does not match verified Fido2HumanApprovalAssertion (RT6-08)")
            _verify_sig(DOMAIN_PARAM_DRIFT_SIG, al, "vault_hardware_signature", allowed_role_prefixes=DEVICE_ROLES)

        lock = loads_strict_json((REPO_ROOT / "schemas" / "rulepack" / "lockfile.json").read_text(encoding="utf-8"))
        for rp in lock["pinned_rulepacks"]:
            _verify_sig(DOMAIN_RULEPACK_SIG, rp, "publisher_signature", allowed_role_prefixes=PUBLISHER_ROLES)
        f10 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_10_rulepack_and_evidence_vectors.json").read_text(encoding="utf-8"))
        ra = f10["rulepack_evidence_attestation"]
        lf_roots = {rp["bundle_merkle_root"] for rp in lock["pinned_rulepacks"]}
        if ra["pack_bundle_merkle_root"] not in lf_roots:
            raise PermissionError(f"RulepackEvidenceAttestation pack_bundle_merkle_root {ra['pack_bundle_merkle_root']} not pinned in lockfile.json (RT4-02)")
        if int(ra["evaluated_vertex_count"]) != len(f10["evidence_graph_bundle"]["vertices"]):
            raise ValueError("RulepackEvidenceAttestation evaluated_vertex_count != evidence_graph_bundle vertex count (RT4-02)")
        fido2_fps = {fp for fp, rec in ks_keys.items() if str(rec.get("role", "")).startswith("fido2_supervisor")}
        for vtx in f10["evidence_graph_bundle"]["vertices"]:
            vfp = vtx["hardware_signer_fingerprint"]
            if vfp in revoked_device_fps or (vfp not in active_device_grants and vfp not in fido2_fps):
                raise PermissionError(f"EvidenceGraphBundle vertex {vtx['vertex_id']} signed by revoked or unauthorized key {vfp} (RT5-04)")
        _assert_active_delegated_device(
            ra["evaluator_signature"]["signer_key_fingerprint"],
            int(ra["evaluated_time"]["observed_unix_ms"]),
            "RulepackEvidenceAttestation",
        )
        _verify_sig(DOMAIN_RULEPACK_ATTEST_SIG, ra, "evaluator_signature", allowed_role_prefixes=DEVICE_ROLES)

        f08 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_08_zk_pomw_vectors.json").read_text(encoding="utf-8"))
        for pe in f08["proof_envelopes"]:
            _assert_active_delegated_device(
                pe["prover_signature"]["signer_key_fingerprint"],
                None,
                f"ZkPomwProofEnvelope[{pe['proof_id']}]",
            )
            _verify_sig(DOMAIN_ZK_PROOF_SIG, pe, "prover_signature", allowed_role_prefixes=DEVICE_ROLES)

        f09 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_09_guild_and_recovery_vectors.json").read_text(encoding="utf-8"))
        for bid in f09["guild_clearing_bids"]:
            _verify_sig(DOMAIN_GUILD_BID_SIG, bid, "bidder_ephemeral_signature", allowed_role_prefixes=("guild_ephemeral_",))
            if "as9102_dual_qualification" in bid:
                dq = bid["as9102_dual_qualification"]
                _verify_sig(DOMAIN_AS9102_APPROVER_SIG, dq, "quality_authority_signature", {"independent_reviewer_signature"}, allowed_role_prefixes=("as9102_quality_authority",))
                _verify_sig(DOMAIN_AS9102_REVIEWER_SIG, dq, "independent_reviewer_signature", {"quality_authority_signature"}, allowed_role_prefixes=("as9102_independent_reviewer",))

        env_rec = f09["continuity_and_transfer_envelopes"][0]
        rec_b = env_rec["owner_key_recovery"]
        if rec_b["operation_id"] != env_rec["operation_id"] or rec_b["target_chain_id"] != env_rec["target_chain_id"]:
            raise ValueError("OwnerMOfNKeyRecoveryBundle operation_id / target_chain_id mismatch vs outer envelope (RT2-03)")
        g_ids_vs = [ga["guardian_id"] for ga in rec_b["guardian_approvals"]]
        if len(g_ids_vs) != len(set(g_ids_vs)):
            raise PermissionError("Duplicate guardian_id in OwnerMOfNKeyRecoveryBundle (RT7-07)")
        rec_hdr = {k: v for k, v in rec_b.items() if k != "guardian_approvals"}
        for ga in rec_b["guardian_approvals"]:
            approval_binding = {k: v for k, v in ga.items() if k != "guardian_signature"}
            g_wrap = {**rec_hdr, "approval_binding": approval_binding, "gsig": ga["guardian_signature"]}
            _verify_sig(DOMAIN_GUARDIAN_RECOVERY, g_wrap, "gsig", allowed_role_prefixes=("guardian_",))

        env_rot = f09["continuity_and_transfer_envelopes"][1]
        rot_b = env_rot["dead_tpm_rotation"]
        if rot_b["operation_id"] != env_rot["operation_id"] or rot_b["target_chain_id"] != env_rot["target_chain_id"]:
            raise ValueError("DeadTpmHardwareRotationAttestation operation_id / target_chain_id mismatch vs outer envelope (RT2-03)")
        _verify_sig(DOMAIN_DEAD_TPM_REPLACEMENT_SIG, rot_b, "replacement_tpm_attestation_signature", {"owner_authorization_signature"}, allowed_role_prefixes=("vault_replacement_tpm",))
        _verify_sig(DOMAIN_DEAD_TPM_OWNER_SIG, rot_b, "owner_authorization_signature", {"replacement_tpm_attestation_signature"}, allowed_role_prefixes=OWNER_ROLES)

        env_cfx = f09["continuity_and_transfer_envelopes"][2]
        cfx_b = env_cfx["asset_sale_transfer"]
        if cfx_b["operation_id"] != env_cfx["operation_id"] or cfx_b["target_chain_id"] != env_cfx["target_chain_id"]:
            raise ValueError("AssetSaleCarfaxTransfer operation_id / target_chain_id mismatch vs outer envelope (RT2-03)")
        _verify_sig(DOMAIN_CARFAX_SELLER_SIG, cfx_b, "seller_release_signature", {"buyer_acceptance_signature"}, allowed_role_prefixes=OWNER_ROLES)
        _verify_sig(DOMAIN_CARFAX_BUYER_SIG, cfx_b, "buyer_acceptance_signature", {"seller_release_signature"}, allowed_role_prefixes=OWNER_ROLES)

        fv030 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_v030_ecosystem_gaps_vectors.json").read_text(encoding="utf-8"))
        mb = fv030["machine_state_bridge_frame"]
        _assert_active_delegated_device(
            mb["gateway_signature"]["signer_key_fingerprint"],
            int(mb["event_time"]["observed_unix_ms"]),
            "MachineStateAndBridgeFrame",
            mb["asset"],
        )
        _verify_sig(DOMAIN_BRIDGE_FRAME_SIG, mb, "gateway_signature", allowed_role_prefixes=DEVICE_ROLES)
        for rx in fv030["edge_reflex_events"]:
            _assert_active_delegated_device(
                rx["hardware_signature"]["signer_key_fingerprint"],
                int(rx["triggered_time"]["observed_unix_ms"]),
                f"EdgeReflexInterrupt[{rx['interrupt_id']}]",
                rx["vault_or_cell_asset"],
            )
            _verify_sig(DOMAIN_EDGE_REFLEX_SIG, rx, "hardware_signature", allowed_role_prefixes=DEVICE_ROLES)
        cmm = fv030["dimensional_inspection_summary"]
        _assert_active_delegated_device(
            cmm["inspector_or_cmm_signature"]["signer_key_fingerprint"],
            int(cmm["inspected_time"]["observed_unix_ms"]),
            "DimensionalInspectionSummary",
            cmm["metrology_asset"],
        )
        _verify_sig(DOMAIN_CMM_INSPECTION_SIG, cmm, "inspector_or_cmm_signature", allowed_role_prefixes=DEVICE_ROLES)
        _verify_sig(DOMAIN_ORACLE_ATTEST_SIG, fv030["vc_and_infra_envelopes"][0]["external_oracle"], "oracle_quorum_signature", allowed_role_prefixes=("cre_don_quorum",))
        _verify_sig(DOMAIN_DPP_VC_SIG, fv030["vc_and_infra_envelopes"][1]["dpp_credential"], "issuer_signature", allowed_role_prefixes=OWNER_ROLES)
        ota = fv030["vc_and_infra_envelopes"][3]["ota_residency_manifest"]
        _verify_sig(DOMAIN_OTA_PRIMARY_SIG, ota, "primary_release_signature", {"secondary_cosigner_signature"}, allowed_role_prefixes=PUBLISHER_ROLES)
        _verify_sig(DOMAIN_OTA_COSIGNER_SIG, ota, "secondary_cosigner_signature", {"primary_release_signature"}, allowed_role_prefixes=PUBLISHER_ROLES)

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
        import struct as _struct
        from cryptography.hazmat.primitives import serialization as _ser
        from cryptography.hazmat.primitives.asymmetric import padding as _pad
        from sigil_spec.v1.types import DOMAIN_FIDO2_MCP_HITL, DOMAIN_PK_FP_RSAPSS, DOMAIN_TPM_QUOTE_NONCE

        from urllib.parse import urlparse as _urlparse
        fv031 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_v031_standards_crypto_vectors.json").read_text(encoding="utf-8"))
        vc_doc = fv031["w3c_vc_v2_espr_dpp_credential"]
        issuer_id = vc_doc["issuer"]["id"] if isinstance(vc_doc["issuer"], dict) else vc_doc["issuer"]
        if "validUntil" in vc_doc and vc_doc["validUntil"] <= vc_doc["validFrom"]:
            raise ValueError("W3C VC v2.0 validUntil must be strictly after validFrom (RT10-05)")
        if vc_doc["proof"]["created"] < vc_doc["validFrom"]:
            raise ValueError("W3C VC v2.0 proof.created predates validFrom (RT10-05)")
        vm_did = vc_doc["proof"]["verificationMethod"].split("#")[0]
        if not vm_did.startswith("did:key:z") or vm_did != issuer_id:
            raise ValueError("W3C VC v2.0 proof.verificationMethod controller must equal issuer DID (RT-08)")
        mk_decoded = b58btc_decode_z(vm_did[len("did:key:"):])
        if len(mk_decoded) != 34 or mk_decoded[:2] != b"\xed\x01":
            raise ValueError("W3C did:key 0xed01 multicodec public key invalid")
        if not is_valid_ed25519_public_key_hex(mk_decoded[2:].hex()):
            raise ValueError("W3C did:key carries small-order torsion or non-canonical Ed25519 public key (RT5-06)")
        vc_ed_pk = ed25519.Ed25519PublicKey.from_public_bytes(mk_decoded[2:])
        vc_unsigned = {k: v for k, v in vc_doc.items() if k != "proof"}
        proof_cfg = {**{k: v for k, v in vc_doc["proof"].items() if k != "proofValue"}, "@context": vc_unsigned["@context"]}
        w3c_hash_data = (
            hashlib.sha256(jcs_canonicalize_str(proof_cfg).encode("utf-8")).digest()
            + hashlib.sha256(jcs_canonicalize_str(vc_unsigned).encode("utf-8")).digest()
        )
        vc_sig_raw = b58btc_decode_z(vc_doc["proof"]["proofValue"])
        if len(vc_sig_raw) != 64:
            raise ValueError("W3C eddsa-jcs-2022 signature must be exactly 64 bytes")
        vc_ed_pk.verify(vc_sig_raw, w3c_hash_data)

        # 11. Bounds-safe cryptographic verification of ALL 4 Mode-B Golden-Image `TPMS_ATTEST` quotes + qualifiedSigner + AK sigs (M03, SEC-03, RT-09)
        vg_doc = loads_strict_json((REPO_ROOT / "tests" / "vault" / "golden_image_fanuc_siemens_haas_valid.json").read_text(encoding="utf-8"))
        for snap in vg_doc["snapshots"]:
            tb = snap["tpm_binding"]
            qt = bytes.fromhex(tb["tpms_attest_quote_hex"])
            if len(qt) < 45:
                raise ValueError(f"Truncated TPMS_ATTEST header on {snap['snapshot_id']}")
            magic, att_type = _struct.unpack_from(">IH", qt, 0)
            if magic != 0xFF544347 or att_type != 0x8018:
                raise ValueError(f"Invalid TPMS_ATTEST magic/type on {snap['snapshot_id']}")
            off = 6
            qname_len = _struct.unpack_from(">H", qt, off)[0]
            if off + 2 + qname_len + 2 > len(qt):
                raise ValueError(f"TPMS_ATTEST qualifiedSigner length out of bounds on {snap['snapshot_id']}")
            qname_b = qt[off + 2 : off + 2 + qname_len]
            if qname_b != (b"\x00\x0b" + bytes.fromhex(tb["tpm_ak_fingerprint"])):
                raise ValueError(f"TPMS_ATTEST qualifiedSigner does not match SHA-256 AK Name on {snap['snapshot_id']} (RT-09)")
            off += 2 + qname_len
            extra_len = _struct.unpack_from(">H", qt, off)[0]
            if off + 2 + extra_len + 29 > len(qt):
                raise ValueError(f"TPMS_ATTEST extraData/clockInfo out of bounds on {snap['snapshot_id']}")
            extra_data = qt[off + 2 : off + 2 + extra_len]
            off += 2 + extra_len
            if extra_data != hashlib.sha256(DOMAIN_TPM_QUOTE_NONCE + bytes.fromhex(snap["tree_merkle_root"])).digest():
                raise ValueError(f"TPMS_ATTEST extraData mismatch on {snap['snapshot_id']}")
            _, _, _, clk_safe = _struct.unpack_from(">QIIB", qt, off)
            if clk_safe != 1:
                raise ValueError(f"TPMS_ATTEST clockInfo.safe != 1 on {snap['snapshot_id']}")
            off += 25
            pcr_cnt = _struct.unpack_from(">I", qt, off)[0]
            off += 4
            has_sha256_pcr0_7 = False
            for _ in range(pcr_cnt):
                if off + 3 > len(qt):
                    raise ValueError(f"TPMS_ATTEST PCR selection header out of bounds on {snap['snapshot_id']}")
                halg, sel_sz = _struct.unpack_from(">HB", qt, off)
                if off + 3 + sel_sz > len(qt):
                    raise ValueError(f"TPMS_ATTEST PCR selection mask out of bounds on {snap['snapshot_id']}")
                sel_b = qt[off + 3 : off + 3 + sel_sz]
                if halg == 0x000B and sel_sz >= 1 and (sel_b[0] & 0xFF) == 0xFF:
                    has_sha256_pcr0_7 = True
                off += 3 + sel_sz
            if not has_sha256_pcr0_7 or off + 2 > len(qt):
                raise ValueError(f"TPMS_ATTEST missing SHA-256 PCR 0..7 selection mask on {snap['snapshot_id']}")
            pdig_len = _struct.unpack_from(">H", qt, off)[0]
            if off + 2 + pdig_len != len(qt):
                raise ValueError(f"TPMS_ATTEST trailing bytes or truncated pcrDigest on {snap['snapshot_id']} (RT-09)")
            if qt[off + 2 : off + 2 + pdig_len].hex() != tb["pcr_composite_digest"]:
                raise ValueError(f"TPMS_ATTEST pcrDigest mismatch on {snap['snapshot_id']}")
            ak_sig = tb["tpm_quote_signature"]
            if ak_sig["signer_key_fingerprint"] != tb["tpm_ak_fingerprint"]:
                raise ValueError(f"TPM AK signer mismatch on {snap['snapshot_id']}")
            _assert_active_delegated_device(
                ak_sig["signer_key_fingerprint"],
                int(snap["captured_time"]["observed_unix_ms"]),
                f"VaultGoldenImageManifest[{snap['snapshot_id']}]",
                snap["vault_ipc_asset"],
            )
            ak_pub = ks_keys[ak_sig["signer_key_fingerprint"]]["public_key"]
            ak_nums = ec.EllipticCurvePublicNumbers(int(ak_pub["p256_qx_hex"], 16), int(ak_pub["p256_qy_hex"], 16), ec.SECP256R1())
            r_i, s_i = int(ak_sig["signature_hex"][:64], 16), int(ak_sig["signature_hex"][64:], 16)
            ak_nums.public_key().verify(utils.encode_dss_signature(r_i, s_i), hashlib.sha256(qt).digest(), ec.ECDSA(utils.Prehashed(hashes.SHA256())))

        # 12. Cryptographically verify `spec_v030` FIDO2 WebAuthn assertion + rpIdHash anti-phishing binding (M04, SEC-04, RT-04)
        fa = fv030["vc_and_infra_envelopes"][2]["fido2_approval"]
        ad_b = bytes.fromhex(fa["authenticator_data_hex"])
        rp_id = str(fa["relying_party_id"])
        if len(ad_b) < 37 or hashlib.sha256(ad_b).hexdigest() != fa["webauthn_authenticator_data_sha256"]:
            raise ValueError("FIDO2 authenticatorData length or SHA-256 mismatch")
        if ad_b[:32] != hashlib.sha256(rp_id.encode("utf-8")).digest():
            raise ValueError("FIDO2 WebAuthn rpIdHash mismatch against relying_party_id (phishing blocked — RT-04)")
        f_flags, f_cnt = _struct.unpack_from(">BI", ad_b, 32)
        if (f_flags & 0x1D) != 0x05 or f_cnt != int(fa["fido2_sign_count"]):
            raise ValueError(f"FIDO2 AAL3 hardware-bound flags violated (flags=0x{f_flags:02x}; requires UP=1, UV=1, BE=0, BS=0)")
        cd_obj = loads_strict_json(fa["client_data_json_utf8"])
        parsed_orig = _urlparse(str(cd_obj.get("origin", "")))
        orig_host = (parsed_orig.hostname or "").lower()
        if parsed_orig.scheme != "https" or not (orig_host == rp_id or orig_host.endswith("." + rp_id)):
            raise ValueError(f"FIDO2 clientDataJSON origin `{cd_obj.get('origin')}` does not match relying_party_id `{rp_id}` (RT-04)")
        exp_chal = _b64.urlsafe_b64encode(
            hashlib.sha256(DOMAIN_FIDO2_MCP_HITL + bytes.fromhex(fa["mcp_draft_proposal_sha256"]) + bytes.fromhex(fa["shift_session_binding_digest"])).digest()
        ).rstrip(b"=").decode("ascii")
        if cd_obj.get("type") != "webauthn.get" or cd_obj.get("challenge") != exp_chal or cd_obj.get("crossOrigin") is not False:
            raise ValueError("FIDO2 clientDataJSON challenge or crossOrigin verification failed")
        f_sig = fa["fido2_hardware_signature"]
        if not str(ks_keys[f_sig["signer_key_fingerprint"]].get("role", "")).startswith("fido2_supervisor"):
            raise PermissionError("FIDO2 HITL assertion must be signed by a physical fido2_supervisor hardware key")
        f_pub = ks_keys[f_sig["signer_key_fingerprint"]]["public_key"]
        f_nums = ec.EllipticCurvePublicNumbers(int(f_pub["p256_qx_hex"], 16), int(f_pub["p256_qy_hex"], 16), ec.SECP256R1())
        rf_i, sf_i = int(f_sig["signature_hex"][:64], 16), int(f_sig["signature_hex"][64:], 16)
        wa_digest = hashlib.sha256(ad_b + hashlib.sha256(fa["client_data_json_utf8"].encode("utf-8")).digest()).digest()
        f_nums.public_key().verify(utils.encode_dss_signature(rf_i, sf_i), wa_digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))

        # 13. Cryptographically verify real RSA-2048 PSS positive vector (`cryptographic_canonicalization.md:L56`)
        rsa_v = fv031["tpm2_rsapss_2048_vector"]
        rsa_der = bytes.fromhex(rsa_v["public_key"]["rsa_spki_der_hex"])
        if hashlib.sha256(DOMAIN_PK_FP_RSAPSS + rsa_der).hexdigest() != rsa_v["expected_key_fingerprint"]:
            raise ValueError("RSA-PSS public key fingerprint mismatch")
        rsa_pub = _ser.load_der_public_key(rsa_der)
        rsa_nums = rsa_pub.public_numbers()
        if rsa_pub.key_size not in (2048, 3072, 4096) or rsa_nums.e < 65537 or (rsa_nums.e % 2) == 0:
            raise ValueError(f"Weak RSA-PSS public key rejected (bits={rsa_pub.key_size}, e={rsa_nums.e} — RT5-06)")
        rsa_pub.verify(
            bytes.fromhex(rsa_v["signature_256_hex"]),
            bytes.fromhex(rsa_v["message_hex"]),
            _pad.PSS(mgf=_pad.MGF1(hashes.SHA256()), salt_length=int(rsa_v["pss_salt_length_bytes"])),
            hashes.SHA256(),
        )

        # 13B. RT6-01: Verify RFC 8785 JCS roundtrip idempotency on official vector (1.5e+20 -> 150000000000000000000 -> idempotent!)
        jcs_v = fv031["rfc8785_jcs_vector"]
        if jcs_canonicalize_str(loads_strict_json(jcs_v["expected_jcs_utf8"])) != jcs_v["expected_jcs_utf8"]:
            raise ValueError("RFC 8785 JCS roundtrip idempotency failed on expected_jcs_utf8 (RT6-01)")

        # 14. Verify Mode 2 Fixed-Rate Asynchronous ADC Resampling (`harmonic_normalization.md:L35`, f_s=8000 Hz, off-nominal 49.73/60.29 Hz)
        m2 = fv031["mode2_async_adc_resampling_vector"]
        fs_adc = float(m2["fixed_adc_sample_rate_hz"])
        n_resamp = int(m2["resample_grid_samples"])
        recipe = m2["harmonic_recipe"]
        def _run_mode2(f0_hz: float) -> dict[float, float]:
            two_pi = 2.0 * math.pi
            pi = math.pi
            pi_over_8 = pi * 0.125
            cos_fn = math.cos
            sin_fn = math.sin
            t_win = 10.0 / f0_hz
            n_adc = int(math.ceil(t_win * fs_adc)) + 16
            t0 = 0.0031
            inv_fs = 1.0 / fs_adc
            raw_x = [0.0] * n_adc
            for c in recipe:
                r_f = float(c["r"])
                amp = float(c["amp_ratio"])
                w_step = two_pi * r_f * f0_hz * inv_fs
                ph0 = two_pi * r_f * f0_hz * t0 + float(c["phase_rad"])
                two_cw = 2.0 * cos_fn(w_step)
                c_prev2 = amp * cos_fn(ph0)
                c_prev1 = amp * cos_fn(ph0 + w_step)
                raw_x[0] += c_prev2
                if n_adc > 1:
                    raw_x[1] += c_prev1
                for k in range(2, n_adc):
                    c_cur = two_cw * c_prev1 - c_prev2
                    raw_x[k] += c_cur
                    c_prev2 = c_prev1
                    c_prev1 = c_cur

            u_step = (t_win / n_resamp) * fs_adc
            grid = [0.0] * n_resamp
            for m_i in range(n_resamp):
                u = m_i * u_step + 8.0
                k0 = int(u)
                frac = u - k0
                if frac < 1e-12:
                    grid[m_i] = raw_x[k0] if k0 < n_adc else 0.0
                    continue
                sin_pi_frac = sin_fn(pi * frac)
                cf = cos_fn(pi_over_8 * frac)
                sf = sin_fn(pi_over_8 * frac)
                base_j = k0 - 7
                acc = 0.0
                if base_j >= 0 and base_j + 16 <= n_adc:
                    for idx_tap in range(16):
                        d = frac + (7 - idx_tap)
                        sinc = (sin_pi_frac * _MODE2_SINC_SIGN_OVER_PI[idx_tap]) / d
                        win = 0.5 * (1.0 + cf * _MODE2_HANN_COS_M[idx_tap] - sf * _MODE2_HANN_SIN_M[idx_tap])
                        acc += raw_x[base_j + idx_tap] * sinc * win
                else:
                    for idx_tap in range(16):
                        j = base_j + idx_tap
                        if 0 <= j < n_adc:
                            d = frac + (7 - idx_tap)
                            sinc = (sin_pi_frac * _MODE2_SINC_SIGN_OVER_PI[idx_tap]) / d
                            win = 0.5 * (1.0 + cf * _MODE2_HANN_COS_M[idx_tap] - sf * _MODE2_HANN_SIN_M[idx_tap])
                            acc += raw_x[j] * sinc * win
                grid[m_i] = acc

            m_fund = _goertzel_mag(grid, 10)
            out_r: dict[float, float] = {}
            for c in recipe:
                r_ord = float(c["r"])
                k_b = int(round(r_ord * 10))
                out_r[r_ord] = 1.0 if k_b == 10 else (_goertzel_mag(grid, k_b) / m_fund)
            return out_r

        m2_50 = _run_mode2(float(m2["grid_50hz_off_nominal_hz"]))
        m2_60 = _run_mode2(float(m2["grid_60hz_off_nominal_hz"]))
        for c in recipe:
            r_ord = float(c["r"])
            if abs(m2_50[r_ord] - m2_60[r_ord]) > float(m2["max_allowed_amplitude_diff"]):
                raise ValueError(f"Mode 2 async resampling drift exceeded 5e-4 at r={r_ord}")

        # 15. Verify `spec_03` TCXO holdover drift floor & metrology calibration discipline (AUDIT2-05, M08, M09)
        f03 = loads_strict_json((REPO_ROOT / "tests" / "conformance" / "spec_03_metrology_and_time_vectors.json").read_text(encoding="utf-8"))
        for mc in f03["metrology_cases"]:
            if mc["expect_valid"] and mc["tag"]["legal_class"] == "METER_LEGAL_CLASS_TRADE_APPROVED_REVENUE":
                if mc["tag"]["calibration_status"] != "CALIBRATION_STATUS_VALID":
                    raise ValueError(f"Trade-approved revenue meter {mc['case_id']} must carry CALIBRATION_STATUS_VALID")
        for tc_case in f03["epoch_time_settlement_cases"]:
            ev = tc_case["envelope"]
            min_drift_ms = int(math.floor(float(ev["oscillator_drift_ppm"]) * 1e-6 * float(ev["holdover_elapsed_ms"])))
            if int(ev["time_uncertainty_ms"]) < min_drift_ms:
                raise ValueError(f"Physically impossible time_uncertainty_ms < TCXO drift floor on {tc_case['case_id']}")
            if ev["sync_source"] not in ("TIME_SYNC_SOURCE_UNSPECIFIED", "TIME_SYNC_SOURCE_UNTRUSTED_RTC"):
                obs_t, sync_t, hold_t = int(ev["observed_unix_ms"]), int(ev["last_authenticated_sync_unix_ms"]), int(ev["holdover_elapsed_ms"])
                if obs_t < sync_t or abs((obs_t - sync_t) - hold_t) > 1000:
                    raise ValueError(f"EpochTimeEnvelope holdover_elapsed_ms ({hold_t}) inconsistent with observed - last_sync ({obs_t - sync_t}) on {tc_case['case_id']} (RT5-07)")
        for rc_case in f03.get("metrology_reconciliation_cases", []):
            fr = rc_case["frame"]
            tag_ok = (
                fr["revenue_meter_tag"]["legal_class"] == "METER_LEGAL_CLASS_TRADE_APPROVED_REVENUE"
                and fr["revenue_meter_tag"]["authority"] != "LEGAL_METROLOGY_AUTHORITY_NONE_OPERATIONAL"
                and fr["revenue_meter_tag"]["calibration_status"] == "CALIBRATION_STATUS_VALID"
            )
            rev_e = float(fr["revenue_meter_energy_j"])
            sub_e = float(fr["summed_submeter_energy_j"])
            unm_e = float(fr["unmetered_balance_energy_j"])
            calc_res = (rev_e - sub_e) / rev_e
            math_ok = (
                int(fr["period_end_unix_ms"]) > int(fr["period_start_unix_ms"])
                and abs((sub_e + unm_e) - rev_e) <= max(1.0, 1e-5 * rev_e)
                and abs(calc_res - float(fr["reconciliation_residual_ratio"])) <= 1e-6
            )
            if (tag_ok and math_ok) != bool(rc_case["expect_valid"]):
                raise ValueError(f"MetrologyReconciliationFrame case {rc_case['case_id']} validation mismatch (RT7-03)")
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
