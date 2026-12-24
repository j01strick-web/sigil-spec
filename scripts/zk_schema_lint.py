#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
"""
Zero-G-Code-Leakage, Prime-Field-Element & ONC-V3-08 ABI Binding Validator (SPEC-08.2 & PEN-05/06 — v0.4.2).

Enforces five security invariants across ZK schemas, .proto definitions, and proof/witness payloads:
  1. Zero toolpath, G-code/M-code, 3D CAD coordinate, or part cycle-time fields (including camelCase/PascalCase/kebab-case).
  2. Zero raw OR Base64-encoded RS-274 / Fanuc / Siemens / Heidenhain G-code or STEP CAD payloads inside string values.
  3. Zero RFC 8259 duplicate JSON object keys.
  4. Canonical prime scalar field reduction (0 <= fe < p_BN254 or p_Pallas) across all 32-byte field elements.
  5. Zero private witness field leakage inside public `ZkPomwProofEnvelope` instances + ONC-V3-08 ABI parity.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

BN254_FR_MODULUS = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001
PALLAS_FP_MODULUS = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001

FORBIDDEN_ZK_KEY_PATTERNS = [
    re.compile(r"(?:^|_)(?:gcode|g_code|mcode|m_code|nc_program|nc_block|eia_iso)(?:$|_)", re.IGNORECASE),
    re.compile(r"(?:^|_)(?:toolpath|tool_path|cutter_location|xyz_coord|axis_position|tcp_pose|nurbs|cad_mesh|stl_vertices|step_brep)(?:$|_)", re.IGNORECASE),
    re.compile(r"(?:^|_)(?:cycle_time|part_cycle|exact_duration|feedrate_trace|rpm_timeseries|spindle_speed_trace)(?:$|_)", re.IGNORECASE),
]

FORBIDDEN_GCODE_VALUE_PATTERNS = [
    re.compile(r"\bG0?[0-3]\s*[XYZ][-+]?\d", re.IGNORECASE),
    re.compile(r"\bN\d{2,5}\s+G\d{1,3}\b", re.IGNORECASE),
    re.compile(r"(?:^|\n)\s*%\s*\n\s*O\d{3,5}\b"),
    re.compile(r"\bO\d{4,5}\s*\([^)\n]{2,64}\)"),
    re.compile(r"\bG9[01]\s+G5[4-9]\b", re.IGNORECASE),
    re.compile(r"\b(?:BLK\s+FORM|TOOL\s+CALL|CYCLE800|TRAORI)\b", re.IGNORECASE),
    re.compile(r"\bM0?[35689]\b.*\bS\d{3,5}\b", re.IGNORECASE),
    re.compile(r"ISO-10303-21|HEADER;\s*FILE_DESCRIPTION", re.IGNORECASE),
]

PRIVATE_ONLY_WITNESS_KEYS = {
    "secret_nullifier_trapdoor_fe",
    "witness_blinding_salt_fe",
    "merkle_leaf_index",
    "merkle_authentication_path",
    "electrical_input_energy_mj",
    "rotary_witness",
    "thermal_witness",
    "arc_witness",
    "cyclic_witness",
}


def loads_strict_json(text: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON object key prohibited (RFC 8259 differential risk): {k!r}")
            out[k] = v
        return out
    return json.loads(text, object_pairs_hook=_no_dups)


def normalize_identifier_to_snake(key: str) -> str:
    s1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", key.replace("-", "_").replace(".", "_"))
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def check_field_element_hex(fe_hex: str, scalar_field: str, ctx: str) -> list[str]:
    if not isinstance(fe_hex, str) or len(fe_hex) != 64 or not re.fullmatch(r"[0-9a-f]{64}", fe_hex):
        return [f"{ctx}: invalid 64-hex field element `{fe_hex}`"]
    val = int(fe_hex, 16)
    modulus = PALLAS_FP_MODULUS if scalar_field == "ZK_SCALAR_FIELD_PALLAS_FP" else BN254_FR_MODULUS
    if val >= modulus:
        return [f"{ctx}: field element >= {scalar_field} prime modulus ({fe_hex})"]
    return []


def scan_string_for_gcode_or_base64_leak(s: str, path: str) -> list[str]:
    errs: list[str] = []
    for vpat in FORBIDDEN_GCODE_VALUE_PATTERNS:
        if vpat.search(s):
            errs.append(f"[ZK G-Code Payload Leak] Raw CNC G-code or STEP CAD string detected at {path}")
            return errs
    # Inspect candidate Base64 blobs (skip lowercase hex digests/signatures)
    if (
        len(s) >= 16
        and len(s) % 4 == 0
        and not re.match(r"^[0-9a-f]+$", s)
        and re.match(r"^[A-Za-z0-9+/]+={0,2}$", s)
    ):
        try:
            decoded = base64.b64decode(s, validate=True).decode("utf-8")
            for vpat in FORBIDDEN_GCODE_VALUE_PATTERNS:
                if vpat.search(decoded):
                    errs.append(f"[ZK Base64 G-Code Leak] Base64-encoded CNC G-code or STEP CAD detected at {path}")
                    break
        except Exception:
            pass
    return errs


def lint_json_object(obj: Any, scalar_field: str = "ZK_SCALAR_FIELD_BN254_FR", is_public_proof: bool = False, path: str = "$") -> list[str]:
    errs: list[str] = []
    if isinstance(obj, dict):
        active_field = obj.get("scalar_field", scalar_field)
        if not isinstance(active_field, str) or not active_field.startswith("ZK_SCALAR_FIELD_"):
            active_field = scalar_field

        for k, v in obj.items():
            cur = f"{path}.{k}"
            norm_k = normalize_identifier_to_snake(k)
            if k != "$comment":
                for kpat in FORBIDDEN_ZK_KEY_PATTERNS:
                    if kpat.search(norm_k):
                        errs.append(f"[ZK Leak] Prohibited G-code / toolpath / cycle-time field `{k}` at {cur}")
            if is_public_proof and norm_k in PRIVATE_ONLY_WITNESS_KEYS:
                errs.append(f"[ZK Witness Leak] Private witness key `{k}` leaked inside public proof envelope at {cur}")
            if norm_k.endswith("_fe") and isinstance(v, str):
                errs.extend(check_field_element_hex(v, active_field, cur))
            elif norm_k in ("merkle_authentication_path", "solidity_public_inputs") and isinstance(v, list):
                for idx, item in enumerate(v):
                    if isinstance(item, str):
                        errs.extend(check_field_element_hex(item, active_field, f"{cur}[{idx}]"))
            errs.extend(lint_json_object(v, active_field, is_public_proof, cur))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            errs.extend(lint_json_object(item, scalar_field, is_public_proof, f"{path}[{idx}]"))
    elif isinstance(obj, str) and not path.endswith((".$comment", ".description", ".pattern")):
        errs.extend(scan_string_for_gcode_or_base64_leak(obj, path))
    return errs


def lint_zk_proto_definitions() -> list[str]:
    errs: list[str] = []
    p_canon = REPO_ROOT / "proto" / "sigil" / "v1" / "zk_witness.proto"
    p_mirror = REPO_ROOT / "proto" / "zk_witness.proto"
    p_env = REPO_ROOT / "proto" / "sigil" / "v1" / "zk_proof_envelope.proto"

    for req in (p_canon, p_mirror, p_env):
        if not req.exists():
            return [f"[ZK Proto] Missing required file {req.relative_to(REPO_ROOT).as_posix()}"]

    if p_canon.read_bytes() != p_mirror.read_bytes():
        errs.append("[ZK Proto] proto/zk_witness.proto out of sync with proto/sigil/v1/zk_witness.proto")

    for pf in (p_canon, p_env):
        rel = pf.relative_to(REPO_ROOT).as_posix()
        no_comments = re.sub(r"//[^\n]*", "", pf.read_text(encoding="utf-8"))
        for fm in re.finditer(r"^(?:\s*repeated\s+|\s*)[A-Za-z0-9_.]+\s+([A-Za-z0-9_]+)\s*=\s*\d+\s*;", no_comments, flags=re.MULTILINE):
            fname = fm.group(1)
            if fname == "zero_gcode_and_cycle_time_leakage_verified":
                continue
            norm_f = normalize_identifier_to_snake(fname)
            for kpat in FORBIDDEN_ZK_KEY_PATTERNS:
                if kpat.search(norm_f):
                    errs.append(f"[ZK Proto Leak] Prohibited G-code / cycle-time field `{fname}` in {rel}")
    return errs


def verify_onc_v3_08_abi_binding() -> list[str]:
    errs: list[str] = []
    abi_path = REPO_ROOT / "abi" / "ISigilZkPomwVerifierV1.abi.json"
    if not abi_path.exists():
        return ["[ONC-V3-08] Missing abi/ISigilZkPomwVerifierV1.abi.json"]
    abi = loads_strict_json(abi_path.read_text(encoding="utf-8"))
    fns = {item["name"]: item for item in abi if item.get("type") == "function"}
    if "verifyPomwProof" not in fns or "isNullifierConsumed" not in fns:
        return ["[ONC-V3-08] Missing verifyPomwProof or isNullifierConsumed in ISigilZkPomwVerifierV1"]
    expected_inputs = [
        ("processArchetype", "uint8"),
        ("epochCommitmentId", "bytes32"),
        ("nullifierHash", "bytes32"),
        ("publicInputs", "bytes32[]"),
        ("proofBytes", "bytes"),
    ]
    actual_inputs = [(i["name"], i["type"]) for i in fns["verifyPomwProof"]["inputs"]]
    if actual_inputs != expected_inputs:
        errs.append(f"[ONC-V3-08] verifyPomwProof ABI signature drift: got {actual_inputs}, expected {expected_inputs}")
    return errs


def run_repository_zk_lint() -> list[str]:
    errs: list[str] = []
    errs.extend(lint_zk_proto_definitions())
    errs.extend(verify_onc_v3_08_abi_binding())

    for schema_p in (
        REPO_ROOT / "schemas" / "zk" / "pomw_witness_v1.json",
        REPO_ROOT / "schemas" / "json" / "v1" / "zk_proof_envelope.schema.json",
    ):
        if not schema_p.exists():
            errs.append(f"[ZK Schema] Missing {schema_p.relative_to(REPO_ROOT).as_posix()}")
        else:
            raw_txt = schema_p.read_text(encoding="utf-8").replace("zero_gcode_and_cycle_time_leakage_verified", "leakage_flag")
            errs.extend(lint_json_object(loads_strict_json(raw_txt), is_public_proof=False, path=schema_p.name))

    vec_path = REPO_ROOT / "tests" / "conformance" / "spec_08_zk_pomw_vectors.json"
    if vec_path.exists():
        vdoc = loads_strict_json(vec_path.read_text(encoding="utf-8"))
        for idx, w in enumerate(vdoc.get("witness_inputs", [])):
            errs.extend(lint_json_object(w, w.get("scalar_field", "ZK_SCALAR_FIELD_BN254_FR"), is_public_proof=False, path=f"witness_inputs[{idx}]"))
        for idx, p in enumerate(vdoc.get("proof_envelopes", [])):
            p_clean = dict(p)
            p_clean.pop("zero_gcode_and_cycle_time_leakage_verified", None)
            errs.extend(lint_json_object(p_clean, p.get("scalar_field", "ZK_SCALAR_FIELD_BN254_FR"), is_public_proof=True, path=f"proof_envelopes[{idx}]"))
    return errs


def main() -> int:
    parser = argparse.ArgumentParser(description="sigil-spec ZK-PoMW zero-G-code-leakage & field-element validator")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="Validate all ZK schemas, protos, ABI bindings & conformance vectors")
    group.add_argument("--scan-json", type=str, help="Scan an arbitrary JSON proof or witness file for G-code/field-element violations")
    parser.add_argument("--public-proof", action="store_true", help="Enforce public proof envelope rules (reject any private witness fields)")
    args = parser.parse_args()

    if args.check:
        errs = run_repository_zk_lint()
        if errs:
            print(f"[ZK LINT FAIL] {len(errs)} violation(s):", file=sys.stderr)
            for e in errs:
                print(f"  - {e}", file=sys.stderr)
            return 1
        print("[ZK LINT OK] Zero G-code/cycle-time leaks, camelCase/Base64 guards, prime-field bounds & ONC-V3-08 ABI verified.")
        return 0

    target = Path(args.scan_json)
    data = loads_strict_json(target.read_text(encoding="utf-8"))
    data_copy = dict(data) if isinstance(data, dict) else data
    if isinstance(data_copy, dict):
        data_copy.pop("zero_gcode_and_cycle_time_leakage_verified", None)
    errs = lint_json_object(data_copy, is_public_proof=args.public_proof, path=target.name)
    if errs:
        print(f"[ZK LINT FAIL] {len(errs)} violation(s) in {target}:", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"[ZK LINT OK] {target} passed zero-G-code-leakage and prime-field validation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
