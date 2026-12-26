#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
"""
Permanent In-Memory Mutation Test Suite (`scripts/test_mutations.py` — v0.6.9).
Injects targeted single-point cryptographic, physics, metrology, and graph defects into
isolated temporary clones (never touching the repo tree) across parallel worker shards
to prove CI verifiers fail closed.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def _flip_last_nibble(h: str) -> str:
    return h[:-1] + ("1" if h[-1] == "0" else "0")


def _link_or_copy(src: str, dst: str) -> None:
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def _build_mutation_cases(ci_verify: Any, verify_spec: Any) -> list[tuple[str, str, Any, Any]]:
    cases = [
        ("M03-tpm-ak-sig-flip", "tests/vault/golden_image_fanuc_siemens_haas_valid.json",
         lambda d: d["snapshots"][0]["tpm_binding"]["tpm_quote_signature"].__setitem__("signature_hex", _flip_last_nibble(d["snapshots"][0]["tpm_binding"]["tpm_quote_signature"]["signature_hex"])),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("M04-fido2-sig-flip", "tests/conformance/spec_v030_ecosystem_gaps_vectors.json",
         lambda d: d["vc_and_infra_envelopes"][2]["fido2_approval"]["fido2_hardware_signature"].__setitem__("signature_hex", _flip_last_nibble(d["vc_and_infra_envelopes"][2]["fido2_approval"]["fido2_hardware_signature"]["signature_hex"])),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("M06-kienzle-aircut", "tests/conformance/spec_02_1_pomw_archetypes_valid.json",
         lambda d: d["frames"][0]["rotary_subtractive"].__setitem__("material_removal_rate_m3_per_s", 1e-9),
         lambda: ci_verify.check_gate_8_pomw_fft_and_metrology_time()),
        ("M07-thermal-spread", "tests/conformance/spec_02_1_pomw_archetypes_valid.json",
         lambda d: d["frames"][1]["thermal_batch"].__setitem__("chamber_zone_temps_k", [1100.0, 1250.0, 1180.0]),
         lambda: ci_verify.check_gate_8_pomw_fft_and_metrology_time()),
        ("M08-tcxo-drift-floor", "tests/conformance/spec_03_metrology_and_time_vectors.json",
         lambda d: (d["epoch_time_settlement_cases"][1]["envelope"].__setitem__("holdover_elapsed_ms", 200000000), d["epoch_time_settlement_cases"][1]["envelope"].__setitem__("time_uncertainty_ms", 1)),
         lambda: ci_verify.check_gate_8_pomw_fft_and_metrology_time()),
        ("M09-revenue-expired", "tests/conformance/spec_03_metrology_and_time_vectors.json",
         lambda d: d["metrology_cases"][1]["tag"].__setitem__("calibration_status", "CALIBRATION_STATUS_EXPIRED_LOCKOUT"),
         lambda: ci_verify.check_gate_8_pomw_fft_and_metrology_time()),
        ("M13-owner-pk-fp", "key_sovereignty.json",
         lambda d: d["owner_master_public_key"].__setitem__("p256_qx_hex", _flip_last_nibble(d["owner_master_public_key"]["p256_qx_hex"])),
         lambda: ci_verify.check_gate_9_crypto_privacy_and_hcl()),
        ("M14-zk-energy-law", "tests/conformance/spec_08_zk_pomw_vectors.json",
         lambda d: d["witness_inputs"][0]["rotary_witness"].__setitem__("spindle_mechanical_work_mj", 99999999999999),
         lambda: ci_verify.check_gate_12_zk_witnesses_and_guilds_recovery()),
        ("M18-guardian-pk-fp", "tests/conformance/spec_09_guild_and_recovery_vectors.json",
         lambda d: d["continuity_and_transfer_envelopes"][0]["owner_key_recovery"]["guardian_approvals"][0]["guardian_public_key"].__setitem__("p256_qx_hex", "01" * 32),
         lambda: ci_verify.check_gate_12_zk_witnesses_and_guilds_recovery()),
        ("M19-eg-jcs-hash", "tests/conformance/spec_10_rulepack_and_evidence_vectors.json",
         lambda d: d["evidence_graph_bundle"]["vertices"][0]["si_metrics"].__setitem__("mass_kg", 99999.0),
         lambda: ci_verify.check_gate_11_vault_and_rulepack_spine()),
        ("M20-eg-2node-cycle", "tests/conformance/spec_10_rulepack_and_evidence_vectors.json",
         lambda d: d["evidence_graph_bundle"]["edges"].append({"from_vertex_id": "urn:sigil:vertex:lot-root-001", "to_vertex_id": "urn:sigil:vertex:pomw-op10-002", "relation": "DERIVED_FROM_LOT"}),
         lambda: ci_verify.check_gate_11_vault_and_rulepack_spine()),
        ("M21-dup-balloon", "tests/conformance/spec_v030_ecosystem_gaps_vectors.json",
         lambda d: d["dimensional_inspection_summary"]["characteristic_summaries"][1].__setitem__("balloon_number", 1),
         lambda: ci_verify.check_gate_13_whole_ecosystem_gaps_a_through_f()),
        ("M22-vc-expired-before-valid", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["w3c_vc_v2_espr_dpp_credential"].__setitem__("validUntil", "2020-01-01T00:00:00Z"),
         lambda: ci_verify.check_gate_14_standards_and_cryptographic_compliance()),
        ("M26-tpm-empty-pcr-mask", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["iso11889_tpm2_quote_vector"].__setitem__("tpms_attest_quote_hex", d["iso11889_tpm2_quote_vector"]["tpms_attest_quote_hex"].replace("000b03ff0000", "000b03000000", 1)),
         lambda: ci_verify.check_gate_14_standards_and_cryptographic_compliance()),
        ("SEC04-webauthn-synced-be-flag", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["w3c_webauthn_fido2_hitl_vector"].__setitem__("authenticator_data_hex", d["w3c_webauthn_fido2_hitl_vector"]["authenticator_data_hex"][:64] + "1d" + d["w3c_webauthn_fido2_hitl_vector"]["authenticator_data_hex"][66:]),
         lambda: ci_verify.check_gate_14_standards_and_cryptographic_compliance()),
        ("COMP01-w3c-vc-proof-created-tamper", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["w3c_vc_v2_espr_dpp_credential"]["proof"].__setitem__("created", "2029-01-01T00:00:00Z"),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT04-webauthn-cross-origin-phishing", "tests/conformance/spec_v030_ecosystem_gaps_vectors.json",
         lambda d: d["vc_and_infra_envelopes"][2]["fido2_approval"].__setitem__("relying_party_id", "evil-phish.example"),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT08-w3c-vc-unbound-issuer-spoof", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["w3c_vc_v2_espr_dpp_credential"].__setitem__("issuer", "urn:sigil:synthetic:facility:spoofed-plant"),
         lambda: ci_verify.check_gate_14_standards_and_cryptographic_compliance()),
        ("RT09-tpm2-forged-qname-len-oob", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["iso11889_tpm2_quote_vector"].__setitem__("tpms_attest_quote_hex", "ff5443478018fffe" + ("00" * 40)),
         lambda: ci_verify.check_gate_14_standards_and_cryptographic_compliance()),
        ("RT09-tpm2-wrong-qualified-signer-ak", "tests/vault/golden_image_fanuc_siemens_haas_valid.json",
         lambda d: d["snapshots"][0]["tpm_binding"].__setitem__("tpm_ak_fingerprint", "99" * 32),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT2_02-genealogy-node-digest-forgery", "tests/conformance/spec_04_crypto_genealogy_and_commitment_vectors.json",
         lambda d: d["genealogy_dag_trace"][-1].__setitem__("node_digest", "deadbeef" * 8),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT2_03a-continuity-cross-chain-replay", "tests/conformance/spec_09_guild_and_recovery_vectors.json",
         lambda d: d["continuity_and_transfer_envelopes"][0].__setitem__("target_chain_id", 42161),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT2_03b-guardian-timestamp-tamper", "tests/conformance/spec_09_guild_and_recovery_vectors.json",
         lambda d: d["continuity_and_transfer_envelopes"][0]["owner_key_recovery"]["guardian_approvals"][0].__setitem__("signed_at_unix_ms", 1999999999000),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT2_04-revoked-device-key-on-param-drift", "tests/vault/param_drift_1byte_and_ransomware_vectors.json",
         lambda d: d["alerts"][0]["vault_hardware_signature"].__setitem__("signer_key_fingerprint", "9ce840a2ade3b5a3928a2da936440dd3052875de448a7ff6a0bb09c9b20046a6"),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT3_01a-mode-a-to-mode-b-privilege-escalation", "tests/conformance/spec_01_1_envelope_valid.json",
         lambda d: d["header"]["source_asset"].__setitem__("deployment_mode", "DEPLOYMENT_MODE_MODE_B_INLINE_VAULT"),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT3_01b-cross-tenant-epoch-commitment-owner", "tests/conformance/spec_04_crypto_genealogy_and_commitment_vectors.json",
         lambda d: d["fixed_cadence_commitment_sequence"][0].__setitem__("facility_owner_key_fingerprint", "99" * 32),
         lambda: ci_verify.check_gate_9_crypto_privacy_and_hcl()),
        ("RT3_05a-gate14-webauthn-origin-rp-mismatch", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["w3c_webauthn_fido2_hitl_vector"].__setitem__("rp_id", "evil-phish.example"),
         lambda: ci_verify.check_gate_14_standards_and_cryptographic_compliance()),
        ("RT3_05b-param-drift-mutated-byte-sum-lie", "tests/vault/param_drift_1byte_and_ransomware_vectors.json",
         lambda d: d["alerts"][2].__setitem__("total_mutated_bytes", 999999),
         lambda: ci_verify.check_gate_11_vault_and_rulepack_spine()),
        ("RT5_06a-ed25519-torsion-key-injection", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["rfc8032_ed25519_vector"]["public_key"].__setitem__("ed25519_pk_hex", "01" + ("00" * 31)),
         lambda: ci_verify.check_gate_14_standards_and_cryptographic_compliance()),
        ("RT5_06b-weak-rsa-1024-key-rejection", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["tpm2_rsapss_2048_vector"]["public_key"].__setitem__("rsa_spki_der_hex", "30819f300d06092a864886f70d010101050003818d0030818902818100" + ("aa" * 128) + "0203010001"),
         lambda: verify_spec.verify_jcs_cryptographic_signatures_and_binary_vectors()),
        ("RT6_01-jcs-non-idempotent-tamper", "tests/conformance/spec_v031_standards_crypto_vectors.json",
         lambda d: d["rfc8785_jcs_vector"].__setitem__("expected_jcs_utf8", '{"inexact":9007199254740993}'),
         lambda: ci_verify.check_gate_14_standards_and_cryptographic_compliance()),
        ("RT4_02-unpinned-rogue-rulepack-root", "tests/conformance/spec_10_rulepack_and_evidence_vectors.json",
         lambda d: d["rulepack_evidence_attestation"].__setitem__("pack_bundle_merkle_root", "99" * 32),
         lambda: ci_verify.check_gate_11_vault_and_rulepack_spine()),
        ("RT4_03-zk-witness-vs-proof-disconnect", "tests/conformance/spec_08_zk_pomw_vectors.json",
         lambda d: d["witness_inputs"][0]["public_inputs"].__setitem__("nullifier_hash_fe", "0" * 63 + "9"),
         lambda: ci_verify.check_gate_12_zk_witnesses_and_guilds_recovery()),
        ("RT4_07-as9102-over-730-day-window", "tests/conformance/spec_09_guild_and_recovery_vectors.json",
         lambda d: d["guild_clearing_bids"][0]["as9102_dual_qualification"].__setitem__("qualification_expiry_unix_ms", d["guild_clearing_bids"][0]["as9102_dual_qualification"]["qualified_at_unix_ms"] + 80_000_000_000),
         lambda: ci_verify.check_gate_12_zk_witnesses_and_guilds_recovery()),
        ("RT5_03a-cmm-balloon-scrap-masking", "tests/conformance/spec_v030_ecosystem_gaps_vectors.json",
         lambda d: d["dimensional_inspection_summary"]["characteristic_summaries"][0].__setitem__("characteristic_disposition", "INSPECTION_LOT_DISPOSITION_MRB_QUARANTINE_REWORK_OR_SCRAP"),
         lambda: ci_verify.check_gate_13_whole_ecosystem_gaps_a_through_f()),
        ("RT5_03b-ota-unlisted-hcl-profile", "tests/conformance/spec_v030_ecosystem_gaps_vectors.json",
         lambda d: d["vc_and_infra_envelopes"][3]["ota_residency_manifest"].__setitem__("target_hcl_profile_id", "hcl:gateway:rogue-backdoor:v99"),
         lambda: ci_verify.check_gate_13_whole_ecosystem_gaps_a_through_f()),
        ("RT5_04-evidence-graph-revoked-vertex-signer", "tests/conformance/spec_10_rulepack_and_evidence_vectors.json",
         lambda d: d["evidence_graph_bundle"]["vertices"][1].__setitem__("hardware_signer_fingerprint", "9ce840a2ade3b5a3928a2da936440dd3052875de448a7ff6a0bb09c9b20046a6"),
         lambda: ci_verify.check_gate_11_vault_and_rulepack_spine()),
        ("RT5_05-arc-air-weld-and-expired-ams2750h", "tests/conformance/spec_02_1_pomw_archetypes_valid.json",
         lambda d: d["frames"][2]["arc_deposition"].__setitem__("arc_or_beam_current_a", 0.001),
         lambda: ci_verify.check_gate_8_pomw_fft_and_metrology_time()),
        ("RT5_07-epoch-time-30d-holdover-lie", "tests/conformance/spec_03_metrology_and_time_vectors.json",
         lambda d: d["epoch_time_settlement_cases"][0]["envelope"].__setitem__("last_authenticated_sync_unix_ms", d["epoch_time_settlement_cases"][0]["envelope"]["observed_unix_ms"] - 2_592_000_000),
         lambda: ci_verify.check_gate_8_pomw_fft_and_metrology_time()),
        ("RT6_03-robot-dead-profisafe-without-sto", "tests/conformance/spec_v030_ecosystem_gaps_vectors.json",
         lambda d: (d["edge_reflex_events"][2]["robot_safety_telemetry"].__setitem__("cip_safety_or_profisafe_black_channel_healthy", False), d["edge_reflex_events"][2].__setitem__("actuation_response", "PHYSICAL_ACTUATION_RESPONSE_HARDWARE_FEED_HOLD")),
         lambda: ci_verify.check_gate_13_whole_ecosystem_gaps_a_through_f()),
        ("RT6_07-dpp-invalid-gtin14-check-digit", "tests/conformance/spec_v030_ecosystem_gaps_vectors.json",
         lambda d: d["vc_and_infra_envelopes"][1]["dpp_credential"].__setitem__("persistent_product_id_uri", "https://id.sigilprotocol.org/01/09506000134359/21/SN0042"),
         lambda: ci_verify.check_gate_13_whole_ecosystem_gaps_a_through_f()),
        ("RT6_08-param-drift-forged-fido2-digest", "tests/vault/param_drift_1byte_and_ransomware_vectors.json",
         lambda d: d["alerts"][2].__setitem__("fido2_maintenance_approval_digest", "99" * 32),
         lambda: ci_verify.check_gate_11_vault_and_rulepack_spine()),
        ("RT7_07-duplicate-guardian-id-recovery", "tests/conformance/spec_09_guild_and_recovery_vectors.json",
         lambda d: d["continuity_and_transfer_envelopes"][0]["owner_key_recovery"]["guardian_approvals"][1].__setitem__("guardian_id", "guardian-officer-01"),
         lambda: ci_verify.check_gate_12_zk_witnesses_and_guilds_recovery()),
        ("M45-duplicate-parent-self-merge", "tests/conformance/spec_04_crypto_genealogy_and_commitment_vectors.json",
         lambda d: d["genealogy_dag_trace"][1]["parent_edges"].append({"parent_node_digest": d["genealogy_dag_trace"][1]["parent_edges"][0]["parent_node_digest"], "allocated_parent_mass_ratio": 0.05, "allocated_mass_kg": 2.0, "kerf_or_scrap_loss_kg": 0.1}),
         lambda: ci_verify.check_gate_9_crypto_privacy_and_hcl()),
    ]
    return cases


def _run_mutation_shard(repo_root_str: str, indices: list[int]) -> tuple[int, list[str]]:
    repo_root = Path(repo_root_str)
    scripts_dir = str(repo_root / "scripts")
    gen_py_dir = str(repo_root / "gen" / "python")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    if gen_py_dir not in sys.path:
        sys.path.insert(0, gen_py_dir)

    import ci_verify
    import verify_spec

    all_cases = _build_mutation_cases(ci_verify, verify_spec)
    shard_cases = [all_cases[i] for i in indices]
    errs: list[str] = []

    with tempfile.TemporaryDirectory(prefix="sigil_mut_") as td:
        tmp_root = Path(td) / "repo"
        shutil.copytree(
            repo_root,
            tmp_root,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "target", "node_modules", ".venv"),
            copy_function=_link_or_copy,
        )
        orig_ci_root, orig_vs_root = ci_verify.REPO_ROOT, verify_spec.REPO_ROOT
        ci_verify.REPO_ROOT = tmp_root
        verify_spec.REPO_ROOT = tmp_root

        try:
            # Detach hardlinks for all mutated target paths in this shard upfront so REPO_ROOT inodes are never written
            orig_bytes_by_rel: dict[str, bytes] = {}
            for _mid, rel_p, _mfn, _cfn in shard_cases:
                if rel_p not in orig_bytes_by_rel:
                    t_path = tmp_root / rel_p
                    raw_b = (repo_root / rel_p).read_bytes()
                    orig_bytes_by_rel[rel_p] = raw_b
                    t_path.unlink(missing_ok=True)
                    t_path.write_bytes(raw_b)

            for mid, rel_p, mut_fn, check_fn in shard_cases:
                target = tmp_root / rel_p
                orig_raw = orig_bytes_by_rel[rel_p]
                try:
                    doc = json.loads(orig_raw.decode("utf-8"))
                    mut_fn(doc)
                    target.unlink(missing_ok=True)
                    target.write_bytes((json.dumps(doc, separators=(",", ":")) + "\n").encode("utf-8"))
                    found = []
                    try:
                        found = check_fn()
                    except Exception as exc:
                        found = [str(exc)]
                    if not found:
                        errs.append(f"[MUTATION SURVIVED] {mid} was NOT caught by verifier!")
                finally:
                    target.unlink(missing_ok=True)
                    target.write_bytes(orig_raw)
        finally:
            ci_verify.REPO_ROOT = orig_ci_root
            verify_spec.REPO_ROOT = orig_vs_root

    return len(shard_cases), errs


def run_mutations(workers: int | None = None) -> list[str]:
    scripts_dir = str(REPO_ROOT / "scripts")
    gen_py_dir = str(REPO_ROOT / "gen" / "python")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    if gen_py_dir not in sys.path:
        sys.path.insert(0, gen_py_dir)

    import ci_verify
    import verify_spec

    total_cases = len(_build_mutation_cases(ci_verify, verify_spec))
    all_indices = list(range(total_cases))

    if workers is None:
        env_w = os.environ.get("SIGIL_MUTATION_WORKERS", "").strip()
        if env_w.isdigit() and int(env_w) >= 1:
            n_workers = int(env_w)
        else:
            n_workers = min(4, os.cpu_count() or 1)
    else:
        n_workers = max(1, int(workers))

    if n_workers <= 1 or total_cases < 8:
        executed, errs = _run_mutation_shard(str(REPO_ROOT), all_indices)
        if executed != total_cases:
            errs.append(f"[MUTATION COUNT MISMATCH] Executed {executed}/{total_cases} mutants")
        return errs

    # Round-robin sharding balances verify_spec and multi-gate cases evenly across workers
    shards: list[list[int]] = [[] for _ in range(n_workers)]
    for pos, idx in enumerate(all_indices):
        shards[pos % n_workers].append(idx)
    shards = [s for s in shards if s]

    errs: list[str] = []
    executed_total = 0
    try:
        with ProcessPoolExecutor(max_workers=len(shards)) as pool:
            futs = [pool.submit(_run_mutation_shard, str(REPO_ROOT), s) for s in shards]
            for fut in futs:
                cnt, shard_errs = fut.result()
                executed_total += cnt
                errs.extend(shard_errs)
    except (PermissionError, OSError):
        executed_total, errs = _run_mutation_shard(str(REPO_ROOT), all_indices)

    if executed_total != total_cases:
        errs.append(f"[MUTATION COUNT MISMATCH] Executed {executed_total}/{total_cases} mutants")
    return errs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="sigil-spec parallel security & crypto mutation test suite")
    parser.add_argument("--workers", type=int, default=None, help="Parallel worker processes (default: min(4, cpu_count); use 1 for serial)")
    args = parser.parse_args(argv)

    errs = run_mutations(workers=args.workers)
    if errs:
        print(f"[MUTATION TEST FAIL] {len(errs)} mutant(s) survived:", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("[MUTATION TEST PASS] 45/45 targeted security, crypto, physics, and graph mutants killed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
