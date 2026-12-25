#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
"""
Zero-G-Code-Leakage, Prime-Field-Element & ONC-V3-08 ABI Binding Validator (SPEC-08.2, SEC-06, RT-07, RT2-06, RT3-04 & RT4-04 — v0.5.6).
"""

from __future__ import annotations

import argparse
import base64
import functools
import bz2
import json
import lzma
import re
import sys
import unicodedata
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent

BN254_FR_MODULUS = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001
PALLAS_FP_MODULUS = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001
BABYBEAR_31_PRIME = 0x78000001
MAX_NESTING_DEPTH = 64
MAX_DECOMPRESSED_BYTES = 65536

ZERO_WIDTH_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
INLINE_NC_COMMENT_RE = re.compile(r";[^\n]*|\([^)\n]{0,80}\)")
NUM_PAT = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)"

FORBIDDEN_ZK_KEY_PATTERNS = [
    re.compile(r"(?:^|_)(?:gcode|g_code|mcode|m_code|nc_program|nc_block|eia_iso)(?:$|_)", re.IGNORECASE),
    re.compile(r"(?:^|_)(?:toolpath|tool_path|cutter_location|xyz_coord|axis_position|tcp_pose|nurbs|cad_mesh|stl_vertices|step_brep)(?:$|_)", re.IGNORECASE),
    re.compile(r"(?:^|_)(?:cycle_time|part_cycle|exact_duration|feedrate_trace|rpm_timeseries|spindle_speed_trace)(?:$|_)", re.IGNORECASE),
]

FORBIDDEN_GCODE_VALUE_PATTERNS = [
    re.compile(rf"(?:^|[^A-Za-z_])G0?[0-3]\s*[XYZABCIJKUW]\s*=?\s*{NUM_PAT}", re.IGNORECASE),
    re.compile(rf"(?:^|[^A-Za-z0-9_])X\s*=?\s*{NUM_PAT}\s*Y\s*=?\s*{NUM_PAT}(?:\s*[ZF]\s*=?\s*{NUM_PAT}|\s|$)", re.IGNORECASE),
    re.compile(rf"(?:^|[^A-Za-z0-9_])X\s*=?\s*{NUM_PAT}\s*Z\s*=?\s*{NUM_PAT}(?:\s*F\s*=?\s*{NUM_PAT}|\s*\n\s*X\s*=?\s*{NUM_PAT}\s*Z\s*=?\s*{NUM_PAT})", re.IGNORECASE),
    re.compile(rf"(?:^|[^A-Za-z_])G(?:7[0-6]|8[1-9])\s*[XYZUWPRQF]\s*=?\s*{NUM_PAT}", re.IGNORECASE),
    re.compile(rf"(?:^|[^A-Za-z0-9_])[ABC]\s*=?\s*{NUM_PAT}\s+[ABCFS]\s*=?\s*{NUM_PAT}", re.IGNORECASE),
    re.compile(rf"#\d{{3,4}}\s*=\s*{NUM_PAT}[\s\S]{{0,120}}(?:WHILE\s*\[|DO\s*[1-3]\b|GOTO\s*\d|#\d{{3,4}}\s*=\s*{NUM_PAT})", re.IGNORECASE),
    re.compile(r"\bN\d{2,5}\s*G\d{1,3}\b", re.IGNORECASE),
    re.compile(r"(?:^|\n)\s*%\s*\n\s*O\d{3,5}\b"),
    re.compile(r"\bO\d{4,5}\s*\([^)\n]{2,64}\)"),
    re.compile(r"\bG9[01]\s*G5[4-9]\b", re.IGNORECASE),
    re.compile(r"\bT\d{1,3}\s*M0?6\b", re.IGNORECASE),
    re.compile(r"\bG43\s*H\d{1,3}\b", re.IGNORECASE),
    re.compile(r"\b(?:BLK\s+FORM|TOOL\s+CALL|CYCLE800|TRAORI)\b", re.IGNORECASE),
    re.compile(r"\bM0?[35689]\b.*\bS\d{3,5}\b", re.IGNORECASE),
    re.compile(r"ISO-10303-21|HEADER;\s*FILE_DESCRIPTION", re.IGNORECASE),
    re.compile(r"(?m)^.{72}[SGDP]\s*\d+\s*$"),
    re.compile(r"\bfacet\s+normal\b[\s\S]{0,160}\bvertex\s+[-+]?(?:\d|\.\d)", re.IGNORECASE),
    re.compile(r"(?:^|\n)\s*v\s+[-+]?\d+\.\d+\s+[-+]?\d+\.\d+\s+[-+]?\d+\.\d+"),
    re.compile(r"(?:^|\n)\s*0\s*\n\s*SECTION\s*\n\s*2\s*\n\s*(?:ENTITIES|BLOCKS)\b", re.IGNORECASE),
    re.compile(rf"<path\b[^>]*\bd\s*=\s*['\"]\s*[Mm]\s*{NUM_PAT}[\s,]+{NUM_PAT}[\s,]*[LlHhVvCcQqAa]\s*{NUM_PAT}", re.IGNORECASE),
    re.compile(r"%FSLA[XY]\d{2}[XY]\d{2}\*%|X[-+]?\d{4,}Y[-+]?\d{4,}D0[1-3]\*", re.IGNORECASE),
    re.compile(rf"\b(?:GOTO|GODLTA|FEDRAT|RAPID|CUTTER)\s*/\s*{NUM_PAT}(?:\s*,\s*{NUM_PAT}){{1,5}}", re.IGNORECASE),
    re.compile(r"\b(?:difference|union|intersection)\s*\(\s*\)\s*\{[\s\S]{0,200}\b(?:cylinder|cube|sphere|polyhedron|translate|rotate|linear_extrude)\s*\(", re.IGNORECASE),
    re.compile(r'"meshes"\s*:\s*\[[\s\S]{0,200}"primitives"\s*:\s*\[[\s\S]{0,200}"POSITION"|<mesh\b[\s\S]{0,160}<vertices\b', re.IGNORECASE),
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

COORD_AXIS_KEYS = {"x", "y", "z", "a", "b", "c", "u", "w", "i", "j", "k"}

FORBIDDEN_ZK_KEY_MASTER_RE = re.compile(
    "|".join(f"(?:{p.pattern})" for p in FORBIDDEN_ZK_KEY_PATTERNS),
    re.IGNORECASE,
)
_GCODE_ICASE_RE = re.compile(
    "|".join(f"(?:{p.pattern.replace('(?m)', '')})" for p in FORBIDDEN_GCODE_VALUE_PATTERNS if (p.flags & re.IGNORECASE)),
    re.IGNORECASE | re.MULTILINE,
)
_GCODE_CASE_RE = re.compile(
    "|".join(f"(?:{p.pattern.replace('(?m)', '')})" for p in FORBIDDEN_GCODE_VALUE_PATTERNS if not (p.flags & re.IGNORECASE)),
    re.MULTILINE,
)
_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_LOWER_HEX_RE = re.compile(r"\A[0-9a-f]+\Z")
_B32_RE = re.compile(r"\A[A-Z2-7]+=*\Z")
_B64_RE = re.compile(r"\A[A-Za-z0-9+/_-]+={0,2}\Z")
_B85_PUNCT_RE = re.compile(r"[!#$%&()*;<=>?@^_`{|}~]")
_B85_FULL_RE = re.compile(r"\A[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+\Z")
_A85_FULL_RE = re.compile(r"\A[!-uz]+\Z")
_WS_ANY_RE = re.compile(r"\s")
_FE_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SNAKE_RE1 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_SNAKE_RE2 = re.compile(r"([a-z0-9])([A-Z])")
_WS_STRIP_TABLE = str.maketrans("", "", " \t\n")


def loads_strict_json(text: str) -> Any:
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON object key prohibited (RFC 8259 differential risk): {k!r}")
            out[k] = v
        return out
    return json.loads(text, object_pairs_hook=_no_dups)


def _fold_unicode_for_matching(s: str) -> str:
    if s.isascii() and "\r" not in s and "\\u" not in s and _CTRL_CHAR_RE.search(s) is None:
        return s
    cleaned = s.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = ZERO_WIDTH_RE.sub("", cleaned)
    if "\\u" in cleaned:
        cleaned = UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), cleaned)
    if cleaned.isascii():
        return cleaned
    nfkc = unicodedata.normalize("NFKC", cleaned)
    nfkd = unicodedata.normalize("NFKD", nfkc)
    return "".join(ch for ch in nfkd if unicodedata.category(ch) != "Mn")


@functools.lru_cache(maxsize=2048)
def normalize_identifier_to_snake(key: str) -> str:
    folded = _fold_unicode_for_matching(key)
    s1 = _SNAKE_RE1.sub(r"\1_\2", folded.replace("-", "_").replace(".", "_"))
    return _SNAKE_RE2.sub(r"\1_\2", s1).lower()


def check_field_element_hex(fe_hex: str, scalar_field: str, ctx: str) -> list[str]:
    if not isinstance(fe_hex, str) or len(fe_hex) != 64 or _FE_HEX64_RE.match(fe_hex) is None:
        return [f"{ctx}: invalid 64-hex field element `{fe_hex}`"]
    if scalar_field == "ZK_SCALAR_FIELD_BABYBEAR_31_PACKED":
        for lane_i in range(8):
            lane = int(fe_hex[lane_i * 8 : (lane_i + 1) * 8], 16)
            if lane >= BABYBEAR_31_PRIME:
                return [f"{ctx}: BabyBear lane {lane_i} (0x{lane:08x}) >= 0x78000001 (RT8-06)"]
        return []
    val = int(fe_hex, 16)
    modulus = PALLAS_FP_MODULUS if scalar_field == "ZK_SCALAR_FIELD_PALLAS_FP" else BN254_FR_MODULUS
    if val >= modulus:
        return [f"{ctx}: field element >= {scalar_field} prime modulus ({fe_hex})"]
    return []


def _matches_gcode_pattern(s: str) -> bool:
    if _LOWER_HEX_RE.match(s) is not None:
        return False
    if _GCODE_ICASE_RE.search(s) or _GCODE_CASE_RE.search(s):
        return True
    if ";" in s or "(" in s:
        stripped_nc = INLINE_NC_COMMENT_RE.sub(" ", s)
        if _GCODE_ICASE_RE.search(stripped_nc) or _GCODE_CASE_RE.search(stripped_nc):
            return True
    return False


def _extract_raw_or_compressed_utf8(raw_bytes: bytes, tag: str) -> list[tuple[str, str]]:
    res: list[tuple[str, str]] = []
    if (
        (len(raw_bytes) >= 4 and raw_bytes[:4] in (b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18", b"PK\x03\x04"))
        or (len(raw_bytes) >= 6 and raw_bytes[:6] in (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07"))
    ):
        res.append((f"{tag}+OpaqueArchiveBlob", "G01 X0 Y0 Z0"))
    if len(raw_bytes) >= 4 and (raw_bytes[:2] == b"\x1f\x8b" or (raw_bytes[0] == 0x78 and raw_bytes[1] in (0x01, 0x5E, 0x9C, 0xDA))):
        wbits = 31 if raw_bytes[:2] == b"\x1f\x8b" else 15
        try:
            dobj = zlib.decompressobj(wbits)
            decomp = dobj.decompress(raw_bytes, MAX_DECOMPRESSED_BYTES + 1)
            if len(decomp) > MAX_DECOMPRESSED_BYTES or dobj.unconsumed_tail:
                res.append((f"{tag}+CompressedBomb", "G01 X0 Y0 Z0"))
            else:
                res.append((f"{tag}+Gzip/Zlib", _fold_unicode_for_matching(decomp.decode("utf-8", errors="ignore"))))
        except Exception:
            pass
    if len(raw_bytes) >= 4 and raw_bytes[:3] == b"BZh":
        try:
            bzd = bz2.BZ2Decompressor()
            decomp = bzd.decompress(raw_bytes, max_length=MAX_DECOMPRESSED_BYTES + 1)
            if len(decomp) > MAX_DECOMPRESSED_BYTES or not bzd.eof:
                res.append((f"{tag}+Bzip2Bomb", "G01 X0 Y0 Z0"))
            else:
                res.append((f"{tag}+Bzip2", _fold_unicode_for_matching(decomp.decode("utf-8", errors="ignore"))))
        except Exception:
            pass
    if len(raw_bytes) >= 6 and (raw_bytes[:6] == b"\xfd7zXZ\x00" or raw_bytes[:3] == b"\x5d\x00\x00"):
        try:
            lzd = lzma.LZMADecompressor()
            decomp = lzd.decompress(raw_bytes, max_length=MAX_DECOMPRESSED_BYTES + 1)
            if len(decomp) > MAX_DECOMPRESSED_BYTES or not lzd.eof:
                res.append((f"{tag}+LzmaBomb", "G01 X0 Y0 Z0"))
            else:
                res.append((f"{tag}+Lzma", _fold_unicode_for_matching(decomp.decode("utf-8", errors="ignore"))))
        except Exception:
            pass
    try:
        txt = raw_bytes.decode("utf-8")
        res.append((tag, _fold_unicode_for_matching(txt)))
    except Exception:
        pass
    if len(raw_bytes) >= 16 and (len(raw_bytes) & 1) == 0 and raw_bytes.count(0) >= len(raw_bytes) // 4:
        for enc_name in ("utf-16-le", "utf-16-be"):
            try:
                utxt = raw_bytes.decode(enc_name)
                res.append((f"{tag}+{enc_name}", _fold_unicode_for_matching(utxt)))
            except Exception:
                pass
    return res


def _decode_candidates_one_layer(folded: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    is_lower_hex = _LOWER_HEX_RE.match(folded) is not None

    if not is_lower_hex and "%" in folded:
        u = _fold_unicode_for_matching(unquote(folded))
        if u != folded:
            out.append(("URL", u))

    if len(folded) >= 16 and (len(folded) & 1) == 0 and (is_lower_hex or _HEX_RE.match(folded) is not None):
        try:
            out.extend(_extract_raw_or_compressed_utf8(bytes.fromhex(folded), "Hex"))
        except Exception:
            pass

    if is_lower_hex:
        return out

    if len(folded) >= 16 and _B32_RE.match(folded) is not None:
        pad32 = folded + ("=" * ((8 - (len(folded) % 8)) % 8))
        try:
            out.extend(_extract_raw_or_compressed_utf8(base64.b32decode(pad32), "Base32"))
        except Exception:
            pass

    b64_cand = folded.translate(_WS_STRIP_TABLE) if ("\n" in folded or "\t" in folded) else folded
    if (
        len(b64_cand) >= 12
        and _LOWER_HEX_RE.match(b64_cand) is None
        and _B64_RE.match(b64_cand) is not None
    ):
        padded = b64_cand + ("=" * ((4 - (len(b64_cand) % 4)) % 4))
        for tag, decoder in (("Base64", base64.b64decode), ("Base64url", base64.urlsafe_b64decode)):
            try:
                for sub_tag, sub_txt in _extract_raw_or_compressed_utf8(decoder(padded), tag):
                    if sub_txt != folded:
                        out.append((sub_tag, sub_txt))
            except Exception:
                pass

    if (
        len(folded) >= 15
        and _WS_ANY_RE.search(folded) is None
        and not folded.startswith(("http://", "https://", "urn:", "did:"))
        and _B85_PUNCT_RE.search(folded) is not None
    ):
        if _B85_FULL_RE.match(folded) is not None:
            try:
                for sub_tag, sub_txt in _extract_raw_or_compressed_utf8(base64.b85decode(folded), "Base85"):
                    if sub_txt != folded:
                        out.append((sub_tag, sub_txt))
            except Exception:
                pass
        if _A85_FULL_RE.match(folded) is not None:
            try:
                for sub_tag, sub_txt in _extract_raw_or_compressed_utf8(base64.a85decode(folded), "Ascii85"):
                    if sub_txt != folded:
                        out.append((sub_tag, sub_txt))
            except Exception:
                pass
    return out


def _detect_gcode_or_encoded_leak_raw(s: str, max_layers: int = 3) -> tuple[str, int] | None:
    frontier: list[tuple[str, str, int]] = [("Raw", _fold_unicode_for_matching(s), 0)]
    seen: set[str] = set()

    while frontier:
        mode, cur, layer = frontier.pop()
        if cur in seen:
            continue
        seen.add(cur)
        if _matches_gcode_pattern(cur):
            return (mode, layer)
        if layer < max_layers:
            for nxt_mode, nxt_txt in _decode_candidates_one_layer(cur):
                if nxt_txt not in seen:
                    frontier.append((nxt_mode, nxt_txt, layer + 1))
    return None


def scan_string_for_gcode_or_encoded_leak(
    s: str,
    path: str,
    max_layers: int = 3,
    _cache: dict[tuple[str, int], tuple[str, int] | None] | None = None,
) -> list[str]:
    key = (s, max_layers)
    if _cache is not None and key in _cache:
        hit = _cache[key]
    else:
        hit = _detect_gcode_or_encoded_leak_raw(s, max_layers)
        if _cache is not None:
            _cache[key] = hit
    if hit is not None:
        mode, layer = hit
        return [f"[ZK {mode} G-Code/CAD Leak] CNC toolpath or 3D CAD geometry detected at {path} (layer={layer})"]
    return []


def _is_coordinate_point_dict(d: Any) -> bool:
    if not isinstance(d, dict) or len(d) < 2:
        return False
    axis_hits = 0
    for k, v in d.items():
        if normalize_identifier_to_snake(str(k)) in COORD_AXIS_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool):
            axis_hits += 1
    return axis_hits >= 2


def _is_numeric_coordinate_tuple_matrix(lst: list[Any]) -> bool:
    """Detects >= 3 nested numeric [x, y] or [x, y, z] polyline/mesh coordinate tuples (RT4-04)."""
    if len(lst) < 3:
        return False
    first_len = len(lst[0]) if isinstance(lst[0], list) else -1
    if first_len not in (2, 3):
        return False
    for row in lst:
        if not isinstance(row, list) or len(row) != first_len:
            return False
        if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in row):
            return False
    return True


def lint_json_object(
    obj: Any,
    scalar_field: str = "ZK_SCALAR_FIELD_BN254_FR",
    is_public_proof: bool = False,
    path: str = "$",
    max_depth: int = MAX_NESTING_DEPTH,
) -> list[str]:
    errs: list[str] = []
    str_cache: dict[tuple[str, int], tuple[str, int] | None] = {}
    stack: list[tuple[Any, str, str, int]] = [(obj, scalar_field, path, 0)]

    while stack:
        cur_obj, cur_field, cur_path, depth = stack.pop()
        if depth > max_depth:
            errs.append(f"[ZK Depth DoS] Nesting depth exceeded limit ({max_depth}) at {cur_path}")
            continue

        if isinstance(cur_obj, dict):
            if _is_coordinate_point_dict(cur_obj):
                errs.append(f"[ZK Coordinate Point Leak] Multi-axis toolpath/CAD point object detected at {cur_path}")
            active_field = cur_obj.get("scalar_field", cur_field)
            if not isinstance(active_field, str) or not active_field.startswith("ZK_SCALAR_FIELD_"):
                active_field = cur_field

            for k, v in reversed(list(cur_obj.items())):
                nxt_path = f"{cur_path}.{k}"
                norm_k = normalize_identifier_to_snake(k)
                if k != "$comment" and FORBIDDEN_ZK_KEY_MASTER_RE.search(norm_k):
                    errs.append(f"[ZK Leak] Prohibited G-code / toolpath / cycle-time field `{k}` at {nxt_path}")
                if is_public_proof and norm_k in PRIVATE_ONLY_WITNESS_KEYS:
                    errs.append(f"[ZK Witness Leak] Private witness key `{k}` leaked inside public proof envelope at {nxt_path}")
                if norm_k.endswith("_fe") and isinstance(v, str):
                    errs.extend(check_field_element_hex(v, active_field, nxt_path))
                elif norm_k in ("merkle_authentication_path", "solidity_public_inputs") and isinstance(v, list):
                    for idx, item in enumerate(v):
                        if isinstance(item, str):
                            errs.extend(check_field_element_hex(item, active_field, f"{nxt_path}[{idx}]"))
                stack.append((v, active_field, nxt_path, depth + 1))
        elif isinstance(cur_obj, list):
            if _is_numeric_coordinate_tuple_matrix(cur_obj):
                errs.append(f"[ZK Coordinate Matrix Leak] Numeric 2D/3D polyline or mesh tuple array detected at {cur_path} (RT4-04)")
            elif (
                len(cur_obj) >= 12
                and all(isinstance(x, int) and not isinstance(x, bool) and (x in (9, 10, 13) or 32 <= x <= 126) for x in cur_obj)
            ):
                ascii_str = bytes(cur_obj).decode("ascii")
                errs.extend(scan_string_for_gcode_or_encoded_leak(ascii_str, f"{cur_path}[ascii_bytes]", _cache=str_cache))
            elif (
                len(cur_obj) >= 3
                and all(isinstance(x, str) and len(x) <= 64 for x in cur_obj)
                and not cur_path.endswith((".required", ".enum", ".merkle_authentication_path", ".solidity_public_inputs"))
            ):
                joined_tokens = " ".join(cur_obj)
                errs.extend(scan_string_for_gcode_or_encoded_leak(joined_tokens, f"{cur_path}[joined_tokens]", max_layers=1, _cache=str_cache))
            for idx in range(len(cur_obj) - 1, -1, -1):
                stack.append((cur_obj[idx], cur_field, f"{cur_path}[{idx}]", depth + 1))
        elif isinstance(cur_obj, str) and not cur_path.endswith((".$comment", ".description", ".pattern")):
            errs.extend(scan_string_for_gcode_or_encoded_leak(cur_obj, cur_path, _cache=str_cache))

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
    for req_fn in ("verifyPomwProof", "verifyPomwProofView", "isNullifierConsumed", "getVerifiedNullifierRecord"):
        if req_fn not in fns:
            return [f"[ONC-V3-08] Missing `{req_fn}` in ISigilZkPomwVerifierV1"]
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
        print("[ZK LINT OK] Zero G-code/CAD leaks (milling, 2-axis lathe, SVG/Gerber/APT/OpenSCAD/glTF, Base85, gzip/bz2/lzma/zstd & XYZ-matrices), prime bounds & ABI verified.")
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
