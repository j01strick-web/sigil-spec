#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
# Deterministic Cross-Language Codegen, OPA Rego v1 Suite & SHA-256 Lockfile Generator (v0.4.0).

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "node_modules", "target", "__pycache__", ".buf", "buf_remote"}
SKIP_FILENAMES = {"Cargo.lock", "package-lock.json", ".DS_Store", "Thumbs.db"}

_PROTO_COMMENT_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*(?:"|\Z)|\'(?:\\.|[^\'\\])*(?:\'|\Z)|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)'
)
_NAMED_BLOCK_RES: dict[str, re.Pattern[str]] = {
    "enum": re.compile(r"\benum\s+([A-Za-z0-9_]+)\s*\{"),
    "message": re.compile(r"\bmessage\s+([A-Za-z0-9_]+)\s*\{"),
}
_PKG_RE = re.compile(r"^package\s+([a-zA-Z0-9_.]+)\s*;", flags=re.MULTILINE)
_IMP_RE = re.compile(r'^import\s+"([^"]+)"\s*;', flags=re.MULTILINE)
_ENUM_VAL_RE = re.compile(r"^([A-Z0-9_]+)\s*=\s*(\d+)\s*;")
_NESTED_DECL_RE = re.compile(r"^(?:message|enum)\s+")
_ONEOF_START_RE = re.compile(r"^oneof\s+([a-z0-9_]+)\s*\{\s*$")
_FIELD_DECL_RE = re.compile(r"^(repeated\s+)?([A-Za-z0-9_.]+)\s+([a-z0-9_]+)\s*=\s*(\d+)\s*;")
_PASCAL_S1_RE = re.compile(r"(.)([A-Z][a-z]+)")
_PASCAL_S2_RE = re.compile(r"([a-z0-9])([A-Z])")
_UNSUPPORTED_PROTO_SCALARS = frozenset({"float", "sint32", "sint64", "fixed32", "fixed64", "sfixed32", "sfixed64"})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_lf(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def _read_lf_cached(root: Path, rel: str, raw_cache: dict[str, bytes] | None) -> str:
    if raw_cache is not None and rel in raw_cache:
        raw = raw_cache[rel]
        s = raw.decode("utf-8")
        return s.replace("\r\n", "\n") if "\r" in s else s
    return read_lf(root / rel)


def _comment_token_repl(m: re.Match[str]) -> str:
    tok = m.group(0)
    c0 = tok[0]
    if c0 == '"' or c0 == "'":
        return tok
    if tok[1] == "/":
        return ""
    return "\n" * tok.count("\n")


def strip_proto_comments(text: str) -> str:
    """Single-pass C-regex Protobuf lexical comment stripper preserving string literals and line-comment precedence (RT5-02, T2-1)."""
    return _PROTO_COMMENT_TOKEN_RE.sub(_comment_token_repl, text)


def extract_named_blocks(text: str, keyword: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    pattern = _NAMED_BLOCK_RES.get(keyword) or re.compile(rf"\b{keyword}\s+([A-Za-z0-9_]+)\s*\{{")
    pos = 0
    n = len(text)
    while True:
        m = pattern.search(text, pos)
        if not m:
            break
        name = m.group(1)
        bstart = m.end() - 1
        depth = 1
        cur = bstart + 1
        while cur < n and depth > 0:
            nxt_open = text.find("{", cur)
            nxt_close = text.find("}", cur)
            if nxt_close == -1:
                raise ValueError(f"Unclosed {keyword} {name}")
            if nxt_open != -1 and nxt_open < nxt_close:
                depth += 1
                cur = nxt_open + 1
            else:
                depth -= 1
                if depth == 0:
                    results.append((name, text[bstart + 1 : nxt_close]))
                    pos = nxt_close + 1
                    break
                cur = nxt_close + 1
        else:
            if depth != 0:
                raise ValueError(f"Unclosed {keyword} {name}")
    return results


def parse_proto_file(rel_path: str, raw_text: str) -> dict[str, Any]:
    text = strip_proto_comments(raw_text)
    pkg_m = _PKG_RE.search(text)
    package = pkg_m.group(1) if pkg_m else "sigil.v1"
    imports = _IMP_RE.findall(text)

    enums: list[dict[str, Any]] = []
    for ename, ebody in extract_named_blocks(text, "enum"):
        values = []
        for line in ebody.splitlines():
            s = line.strip()
            vm = _ENUM_VAL_RE.match(s)
            if vm:
                values.append({"name": vm.group(1), "number": int(vm.group(2))})
        enums.append({"name": ename, "values": values})

    messages: list[dict[str, Any]] = []
    for mname, mbody in extract_named_blocks(text, "message"):
        oneofs: list[dict[str, Any]] = []
        fields: list[dict[str, Any]] = []
        cur_oneof_idx: int | None = None
        for line in mbody.splitlines():
            s = line.strip()
            if not s or s.startswith("reserved "):
                continue
            if _NESTED_DECL_RE.match(s):
                raise ValueError(f"Nested message/enum prohibited in {rel_path}:{mname} (RT10-03): {s}")
            if s.startswith("map<"):
                raise ValueError(f"Non-deterministic Protobuf map<> field prohibited in {rel_path}:{mname} (RT10-03): {s}")
            om = _ONEOF_START_RE.match(s)
            if om:
                cur_oneof_idx = len(oneofs)
                oneofs.append({"name": om.group(1), "fields": []})
                continue
            if cur_oneof_idx is not None and s == "}":
                cur_oneof_idx = None
                continue
            fm = _FIELD_DECL_RE.match(s)
            if fm:
                ftype = fm.group(2)
                if ftype in _UNSUPPORTED_PROTO_SCALARS:
                    raise ValueError(f"Unsupported Protobuf scalar `{ftype}` in {rel_path}:{mname} (RT10-03)")
                fld = {
                    "repeated": bool(fm.group(1)),
                    "type": ftype,
                    "name": fm.group(3),
                    "number": int(fm.group(4)),
                    "oneof_index": cur_oneof_idx,
                }
                fields.append(fld)
                if cur_oneof_idx is not None:
                    oneofs[cur_oneof_idx]["fields"].append(fld)
            else:
                raise ValueError(f"Unrecognized proto3 declaration in {rel_path}:{mname} (RT10-03): {s}")
        messages.append({"name": mname, "fields": fields, "oneofs": oneofs})

    return {
        "path": rel_path,
        "package": package,
        "imports": imports,
        "enums": enums,
        "messages": messages,
    }


@functools.lru_cache(maxsize=4096)
def snake_to_pascal(s: str) -> str:
    return "".join(part.capitalize() for part in s.split("_"))


@functools.lru_cache(maxsize=4096)
def snake_to_camel(s: str) -> str:
    parts = s.split("_")
    return parts[0] + "".join(p.capitalize() for p in parts[1:])


@functools.lru_cache(maxsize=4096)
def _enum_upper_prefix(enum_name: str) -> str:
    s1 = _PASCAL_S1_RE.sub(r"\1_\2", enum_name)
    return _PASCAL_S2_RE.sub(r"\1_\2", s1).upper() + "_"


@functools.lru_cache(maxsize=4096)
def enum_variant_clean(enum_name: str, val_name: str) -> str:
    prefix = _enum_upper_prefix(enum_name)
    trimmed = val_name[len(prefix):] if val_name.startswith(prefix) else val_name
    cand = snake_to_pascal(trimmed.lower())
    return f"V{cand}" if cand and cand[0].isdigit() else cand


def generate_rust(version: str, protos: list[dict[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    out["gen/rust/Cargo.toml"] = (
        "# SPDX-License-Identifier: Apache-2.0\n"
        f"# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version})\n\n"
        "[package]\n"
        'name = "sigil-spec"\n'
        f'version = "{version}"\n'
        'edition = "2021"\n'
        'rust-version = "1.85.0"\n'
        'license = "Apache-2.0"\n'
        'description = "Layer 0 Rust wire types, enums, and no_std Protobuf v3 wire codec for sigil-spec"\n'
        "publish = false\n\n"
        "[features]\n"
        'default = ["alloc"]\n'
        "alloc = []\n"
        'std = ["alloc"]\n\n'
        "[lints.rust]\n"
        'unsafe_code = "forbid"\n'
    )

    out["gen/rust/src/lib.rs"] = (
        "// SPDX-License-Identifier: Apache-2.0\n"
        "// DO NOT EDIT — Deterministically generated by scripts/codegen.py.\n\n"
        "#![forbid(unsafe_code)]\n"
        '#![cfg_attr(not(any(feature = "std", test)), no_std)]\n\n'
        '#[cfg(feature = "alloc")]\n'
        "extern crate alloc;\n\n"
        "pub mod sigil_v1;\n"
        "pub mod wire;\n"
    )

    # Defer wire.rs generation until after msg_map, enum_names, and _needs_alloc are constructed below
    rs_type_map = {
        "uint32": "u32",
        "uint64": "u64",
        "int32": "i32",
        "int64": "i64",
        "bool": "bool",
        "float": "f32",
        "double": "f64",
        "string": "String",
        "bytes": "Vec<u8>",
    }
    STACK_FIXED_BYTES_MSGS = {"Sha256Digest", "ZkFieldElement"}
    enum_names = {e["name"] for p in protos for e in p["enums"]}
    msg_map = {m["name"]: m for mp in protos for m in mp["messages"]}

    def _has_float(mname: str, seen: set[str] | None = None) -> bool:
        s = seen or set()
        if mname in s or mname not in msg_map:
            return False
        s.add(mname)
        for fld in msg_map[mname]["fields"]:
            if fld["type"] in ("float", "double"):
                return True
            if fld["type"] in msg_map and _has_float(fld["type"], set(s)):
                return True
        return False

    def _needs_alloc(mname: str, seen: set[str] | None = None) -> bool:
        if mname in STACK_FIXED_BYTES_MSGS:
            return False
        s = seen or set()
        if mname in s or mname not in msg_map:
            return False
        s.add(mname)
        for fld in msg_map[mname]["fields"]:
            if fld["repeated"] or fld["type"] in ("string", "bytes"):
                return True
            if fld["type"] in msg_map and _needs_alloc(fld["type"], set(s)):
                return True
        return False

    lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        f"// DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).",
        "",
        '#[cfg(feature = "alloc")]',
        "use alloc::{string::String, vec::Vec};",
        "",
        f'pub const SIGIL_SPEC_VERSION: &str = "{version}";',
        "",
    ]

    for p in protos:
        lines.append(f"// --- Source: {p['path']} ---")
        lines.append("")
        for e in p["enums"]:
            lines.append("#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]")
            lines.append("#[non_exhaustive]")
            lines.append("#[repr(i32)]")
            lines.append(f"pub enum {e['name']} {{")
            for v_idx, v in enumerate(e["values"]):
                v_rs = enum_variant_clean(e["name"], v["name"])
                if v_idx == 0:
                    lines.append("    #[default]")
                lines.append(f"    {v_rs} = {v['number']},")
            lines.append("}")
            lines.append("")
            lines.append(f"impl {e['name']} {{")
            lines.append("    #[inline]")
            lines.append("    pub const fn from_i32(val: i32) -> Option<Self> {")
            lines.append("        match val {")
            for v in e["values"]:
                v_rs = enum_variant_clean(e["name"], v["name"])
                lines.append(f"            {v['number']} => Some(Self::{v_rs}),")
            lines.append("            _ => None,")
            lines.append("        }")
            lines.append("    }")
            lines.append("}")
            lines.append("")

        for m in p["messages"]:
            mname = m["name"]
            if mname in STACK_FIXED_BYTES_MSGS:
                fld_name = m["fields"][0]["name"]
                lines.append("#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]")
                lines.append(f"pub struct {mname} {{")
                lines.append("    /// Fixed 32-byte stack buffer (zero heap allocation in `#![no_std]`)")
                lines.append(f"    pub {fld_name}: [u8; 32],")
                lines.append("}")
                lines.append("")
                continue

            m_alloc = _needs_alloc(mname)
            m_float = _has_float(mname)

            for o in m.get("oneofs", []):
                o_enum_name = f"{mname}{snake_to_pascal(o['name'])}"
                o_alloc = any(
                    vf["repeated"] or vf["type"] in ("string", "bytes") or (vf["type"] in msg_map and _needs_alloc(vf["type"]))
                    for vf in o["fields"]
                )
                o_float = any(
                    vf["type"] in ("float", "double") or (vf["type"] in msg_map and _has_float(vf["type"]))
                    for vf in o["fields"]
                )
                if o_alloc:
                    lines.append('#[cfg(feature = "alloc")]')
                o_derives = "Clone, Debug, PartialEq" if o_float else "Clone, Debug, PartialEq, Eq"
                lines.append(f"#[derive({o_derives})]")
                lines.append("#[allow(clippy::large_enum_variant)]")
                lines.append(f"pub enum {o_enum_name} {{")
                for vf in o["fields"]:
                    v_pascal = snake_to_pascal(vf["name"])
                    vt = rs_type_map.get(vf["type"], vf["type"])
                    lines.append(f"    /// Protobuf tag = {vf['number']}")
                    lines.append(f"    {v_pascal}({vt}),")
                lines.append("}")
                lines.append("")

            if m_alloc:
                lines.append('#[cfg(feature = "alloc")]')
            derive_traits = "Clone, Debug, Default, PartialEq" if m_float else "Clone, Debug, Default, PartialEq, Eq"
            lines.append(f"#[derive({derive_traits})]")
            lines.append(f"pub struct {mname} {{")
            for f in m["fields"]:
                if f.get("oneof_index") is not None:
                    continue
                ft = f["type"]
                if ft in rs_type_map:
                    base_t = rs_type_map[ft]
                elif ft in enum_names:
                    base_t = ft
                else:
                    base_t = f"Option<{ft}>"

                if f["repeated"]:
                    inner = rs_type_map[ft] if ft in rs_type_map else ft
                    field_t = f"Vec<{inner}>"
                else:
                    field_t = base_t
                lines.append(f"    /// Protobuf tag = {f['number']}")
                lines.append(f"    pub {f['name']}: {field_t},")
            for o in m.get("oneofs", []):
                o_enum_name = f"{mname}{snake_to_pascal(o['name'])}"
                lines.append(f"    /// Native Protobuf oneof `{o['name']}`")
                lines.append(f"    pub {o['name']}: Option<{o_enum_name}>,")
            lines.append("}")
            lines.append("")

    lines.append("""
/// Domain-separation prefixes preventing RFC 6962 Merkle second-preimage & cross-context replay.
pub const DOMAIN_MERKLE_LEAF: &[u8] = b"SIGIL:V1:MERKLE_LEAF\\x00";
pub const DOMAIN_MERKLE_CHAFF: &[u8] = b"SIGIL:V1:MERKLE_CHAFF\\x00";
pub const DOMAIN_MERKLE_NODE: &[u8] = b"SIGIL:V1:MERKLE_NODE\\x01";
pub const DOMAIN_ENVELOPE_SIG: &[u8] = b"SIGIL:V1:ENVELOPE_SIG\\x00";
pub const DOMAIN_GENEALOGY_NODE: &[u8] = b"SIGIL:V1:GENEALOGY_NODE\\x00";
pub const DOMAIN_EPOCH_COMMITMENT_SIG: &[u8] = b"SIGIL:V1:EPOCH_COMMITMENT_SIG\\x00";
pub const DOMAIN_OWNER_SOVEREIGNTY_SIG: &[u8] = b"SIGIL:V1:OWNER_SOVEREIGNTY_SIG\\x00";
pub const DOMAIN_VAULT_LEAF: &[u8] = b"SIGIL:V1:VAULT_LEAF\\x00";
pub const DOMAIN_VAULT_NODE: &[u8] = b"SIGIL:V1:VAULT_NODE\\x01";
pub const DOMAIN_PARAM_DRIFT_SIG: &[u8] = b"SIGIL:V1:PARAM_DRIFT_SIG\\x00";
pub const DOMAIN_RULEPACK_LEAF: &[u8] = b"SIGIL:V1:RULEPACK_LEAF\\x00";
pub const DOMAIN_RULEPACK_NODE: &[u8] = b"SIGIL:V1:RULEPACK_NODE\\x01";
pub const DOMAIN_RULEPACK_SIG: &[u8] = b"SIGIL:V1:RULEPACK_SIG\\x00";
pub const DOMAIN_ZK_NULLIFIER: &[u8] = b"SIGIL:V1:ZK_NULLIFIER\\x00";
pub const DOMAIN_ZK_PROOF_SIG: &[u8] = b"SIGIL:V1:ZK_PROOF_SIG\\x00";
pub const DOMAIN_GUILD_BID_SIG: &[u8] = b"SIGIL:V1:GUILD_BID_SIG\\x00";
pub const DOMAIN_GUARDIAN_RECOVERY: &[u8] = b"SIGIL:V1:GUARDIAN_RECOVERY\\x00";
pub const DOMAIN_CARFAX_TRANSFER: &[u8] = b"SIGIL:V1:CARFAX_TRANSFER\\x00";
pub const DOMAIN_EDGE_REFLEX_SIG: &[u8] = b"SIGIL:V1:EDGE_REFLEX_SIG\\x00";
pub const DOMAIN_CMM_INSPECTION_SIG: &[u8] = b"SIGIL:V1:CMM_INSPECTION_SIG\\x00";
pub const DOMAIN_FIDO2_MCP_HITL: &[u8] = b"SIGIL:V1:FIDO2_MCP_HITL\\x00";
pub const DOMAIN_EDGE_OTA_RELEASE: &[u8] = b"SIGIL:V1:EDGE_OTA_RELEASE\\x00";
pub const DOMAIN_BRIDGE_FRAME_SIG: &[u8] = b"SIGIL:V1:BRIDGE_FRAME_SIG\\x00";
pub const DOMAIN_ORACLE_ATTEST_SIG: &[u8] = b"SIGIL:V1:ORACLE_ATTEST_SIG\\x00";
pub const DOMAIN_DPP_VC_SIG: &[u8] = b"SIGIL:V1:DPP_VC_SIG\\x00";
pub const DOMAIN_OWNER_GRANT_SIG: &[u8] = b"SIGIL:V1:OWNER_GRANT_SIG\\x00";
pub const DOMAIN_OWNER_REVOCATION_SIG: &[u8] = b"SIGIL:V1:OWNER_REVOCATION_SIG\\x00";
pub const DOMAIN_DEAD_TPM_REPLACEMENT_SIG: &[u8] = b"SIGIL:V1:DEAD_TPM_REPLACEMENT_SIG\\x00";
pub const DOMAIN_DEAD_TPM_OWNER_SIG: &[u8] = b"SIGIL:V1:DEAD_TPM_OWNER_SIG\\x00";
pub const DOMAIN_AS9102_APPROVER_SIG: &[u8] = b"SIGIL:V1:AS9102_APPROVER_SIG\\x00";
pub const DOMAIN_AS9102_REVIEWER_SIG: &[u8] = b"SIGIL:V1:AS9102_REVIEWER_SIG\\x00";
pub const DOMAIN_RULEPACK_ATTEST_SIG: &[u8] = b"SIGIL:V1:RULEPACK_ATTEST_SIG\\x00";
pub const DOMAIN_CARFAX_SELLER_SIG: &[u8] = b"SIGIL:V1:CARFAX_SELLER_SIG\\x00";
pub const DOMAIN_CARFAX_BUYER_SIG: &[u8] = b"SIGIL:V1:CARFAX_BUYER_SIG\\x00";
pub const DOMAIN_OTA_PRIMARY_SIG: &[u8] = b"SIGIL:V1:OTA_PRIMARY_SIG\\x00";
pub const DOMAIN_OTA_COSIGNER_SIG: &[u8] = b"SIGIL:V1:OTA_COSIGNER_SIG\\x00";
pub const DOMAIN_PK_FP_P256: &[u8] = b"SIGIL:V1:PK_FP_P256\\x00";
pub const DOMAIN_PK_FP_ED25519: &[u8] = b"SIGIL:V1:PK_FP_ED25519\\x00";
pub const DOMAIN_PK_FP_RSAPSS: &[u8] = b"SIGIL:V1:PK_FP_RSAPSS\\x00";
pub const DOMAIN_TPM_QUOTE_NONCE: &[u8] = b"SIGIL:V1:TPM_QUOTE_NONCE\\x00";

pub const P256_ORDER_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
pub const P256_HALF_ORDER_BE: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42,
    0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

#[inline]
pub fn canonicalize_f64(val: f64) -> Result<f64, &'static str> {
    if !val.is_finite() {
        return Err("non-finite IEEE-754 float prohibited in sigil.v1");
    }
    if val == 0.0 {
        Ok(0.0)
    } else {
        Ok(val)
    }
}

#[inline]
#[must_use]
pub fn is_canonical_p256_low_s(sig_64: &[u8]) -> bool {
    if sig_64.len() != 64 {
        return false;
    }
    let (r, s) = sig_64.split_at(32);
    let zero = [0u8; 32];
    r > zero.as_slice()
        && r < P256_ORDER_BE.as_slice()
        && s > zero.as_slice()
        && s <= P256_HALF_ORDER_BE.as_slice()
}

pub const P256_FIELD_PRIME_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

pub const ED25519_L_ORDER_BE: [u8; 32] = [
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6,
    0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed,
];

/// Validates 64-byte Ed25519 signature (R || S_le) satisfies RFC 8032 canonical scalar bound S < L.
#[inline]
#[must_use]
pub fn is_canonical_ed25519(sig_64: &[u8]) -> bool {
    if sig_64.len() != 64 {
        return false;
    }
    let mut s_be = [0u8; 32];
    for (i, dst) in s_be.iter_mut().enumerate() {
        *dst = sig_64[63 - i];
    }
    s_be.as_slice() < ED25519_L_ORDER_BE.as_slice()
}

/// Validates secp256r1 affine coordinates (qx, qy) satisfy 0 < qx, qy < p (field range guard in pure no_std).
#[inline]
#[must_use]
pub fn is_valid_p256_coordinate_bounds(qx_be: &[u8; 32], qy_be: &[u8; 32]) -> bool {
    let zero = [0u8; 32];
    qx_be.as_slice() > zero.as_slice()
        && qx_be.as_slice() < P256_FIELD_PRIME_BE.as_slice()
        && qy_be.as_slice() > zero.as_slice()
        && qy_be.as_slice() < P256_FIELD_PRIME_BE.as_slice()
}

const P256_P_LIMBS: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

const P256_B_LIMBS: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

#[inline]
fn be32_to_u64_limbs(b: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
    ]
}

#[inline]
fn limbs_ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    let mut i = 4usize;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[inline]
fn limbs_add_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    let mut i = 0usize;
    while i < 4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
        i += 1;
    }
    (out, carry as u64)
}

#[inline]
fn limbs_sub_raw(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = false;
    let mut i = 0usize;
    while i < 4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        out[i] = d2;
        borrow = b1 || b2;
        i += 1;
    }
    (out, borrow)
}

#[inline]
fn p256_mod_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (s, c) = limbs_add_raw(&a, &b);
    if c != 0 || limbs_ge(&s, &P256_P_LIMBS) {
        limbs_sub_raw(&s, &P256_P_LIMBS).0
    } else {
        s
    }
}

#[inline]
fn p256_mod_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (d, borrow) = limbs_sub_raw(&a, &b);
    if borrow {
        limbs_add_raw(&d, &P256_P_LIMBS).0
    } else {
        d
    }
}

fn p256_mod_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut acc = [0u64; 4];
    let mut limb_idx = 4usize;
    while limb_idx > 0 {
        limb_idx -= 1;
        let w = b[limb_idx];
        let mut bit = 64u32;
        while bit > 0 {
            bit -= 1;
            acc = p256_mod_add(acc, acc);
            if ((w >> bit) & 1) != 0 {
                acc = p256_mod_add(acc, a);
            }
        }
    }
    acc
}

/// Pure `#![no_std]` `unsafe`-free NIST P-256 (secp256r1) Weierstrass curve verifier:
/// enforces `0 < qx, qy < p` AND `qy^2 == qx^3 - 3*qx + b (mod p)` (blocks invalid-curve twists — RT6-02).
#[must_use]
pub fn is_valid_p256_public_key_point(qx_be: &[u8; 32], qy_be: &[u8; 32]) -> bool {
    if !is_valid_p256_coordinate_bounds(qx_be, qy_be) {
        return false;
    }
    let qx = be32_to_u64_limbs(qx_be);
    let qy = be32_to_u64_limbs(qy_be);
    let lhs = p256_mod_mul(qy, qy);
    let x2 = p256_mod_mul(qx, qx);
    let x3 = p256_mod_mul(x2, qx);
    let three_x = p256_mod_add(p256_mod_add(qx, qx), qx);
    let rhs = p256_mod_add(p256_mod_sub(x3, three_x), P256_B_LIMBS);
    lhs == rhs
}

/// All 10 Curve25519 small-order torsion encodings (8 canonical + 2 x=0 sign-bit-1 — RT5-06).
const ED25519_SMALL_ORDER_TORSION_POINTS: [[u8; 32]; 10] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
    [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
    [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05],
    [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85],
    [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a],
    [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa],
    [0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
    [0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
];

/// Validates a 32-byte RFC 8032 Ed25519 compressed public key is canonical (`y < 2^255 - 19`)
/// and is not one of the Curve25519 small-order torsion points (RT5-06).
#[must_use]
pub fn is_valid_ed25519_public_key(pk_32: &[u8; 32]) -> bool {
    let mut y_ge_p = (pk_32[31] & 0x7f) == 0x7f && pk_32[0] >= 0xed;
    if y_ge_p {
        let mut i = 1usize;
        while i < 31 {
            if pk_32[i] != 0xff {
                y_ge_p = false;
                break;
            }
            i += 1;
        }
    }
    if y_ge_p {
        return false;
    }
    let mut idx = 0usize;
    while idx < ED25519_SMALL_ORDER_TORSION_POINTS.len() {
        if pk_32 == &ED25519_SMALL_ORDER_TORSION_POINTS[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Pure `#![no_std]` zero-allocation IETF RFC 6962 Section 2.1 variable-leaf Merkle Tree Hash `MTH(D[n])`.
pub fn rfc6962_merkle_root<F>(
    leaves: &[&[u8]],
    leaf_domain: &[u8],
    node_domain: &[u8],
    hash_parts: &F,
) -> Option<[u8; 32]>
where
    F: Fn(&[u8], &[u8], &[u8]) -> [u8; 32],
{
    if leaves.is_empty() {
        return None;
    }
    fn mth<F: Fn(&[u8], &[u8], &[u8]) -> [u8; 32]>(
        seq: &[&[u8]],
        ld: &[u8],
        nd: &[u8],
        h: &F,
    ) -> [u8; 32] {
        let n = seq.len();
        if n == 1 {
            return h(ld, seq[0], &[]);
        }
        let mut k = 1usize;
        while k < n - k {
            k <<= 1;
        }
        let left = mth(&seq[..k], ld, nd, h);
        let right = mth(&seq[k..], ld, nd, h);
        h(nd, &left, &right)
    }
    Some(mth(leaves, leaf_domain, node_domain, hash_parts))
}
""")


    wire_lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        f"// DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).",
        "// Full 70-message zero-dependency `#![no_std]` + `alloc` Protobuf v3 binary wire codec (FEAT-03).",
        "",
        "use core::fmt;",
        '#[cfg(feature = "alloc")]',
        "use alloc::{string::String, vec::Vec};",
        "use crate::sigil_v1::*;",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "#[non_exhaustive]",
        "pub enum WireError {",
        "    BufferTooSmall,",
        "    UnexpectedEof,",
        "    VarintOverflow,",
        "    NonCanonicalVarint,",
        "    TrailingBytes,",
        "    InvalidWireType,",
        "    InvalidFieldNumber,",
        "    InvalidLength,",
        "    InvalidValue,",
        "    InvalidUtf8,",
        "    NonFiniteFloat,",
        "    TooManyRepeatedElements,",
        "}",
        "",
        "impl fmt::Display for WireError {",
        "    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {",
        "        match self {",
        '            Self::BufferTooSmall => f.write_str("destination slice too small"),',
        '            Self::UnexpectedEof => f.write_str("unexpected end of wire buffer"),',
        '            Self::VarintOverflow => f.write_str("varint exceeded target integer range"),',
        '            Self::NonCanonicalVarint => f.write_str("overlong non-canonical varint prohibited"),',
        '            Self::TrailingBytes => f.write_str("unconsumed trailing bytes after fixed frame"),',
        '            Self::InvalidWireType => f.write_str("unexpected Protobuf wire type"),',
        '            Self::InvalidFieldNumber => f.write_str("invalid Protobuf field number"),',
        '            Self::InvalidLength => f.write_str("invalid length-delimited frame size"),',
        '            Self::InvalidValue => f.write_str("invalid scalar wire value"),',
        '            Self::InvalidUtf8 => f.write_str("invalid UTF-8 string on wire"),',
        '            Self::NonFiniteFloat => f.write_str("NaN or Infinity prohibited on sigil.v1 wire"),',
        '            Self::TooManyRepeatedElements => f.write_str("repeated field exceeded MAX_REPEATED_ELEMENTS DoS cap"),',
        "        }",
        "    }",
        "}",
        "",
        "pub const WIRE_TYPE_VARINT: u32 = 0;",
        "pub const WIRE_TYPE_FIXED64: u32 = 1;",
        "pub const WIRE_TYPE_LEN: u32 = 2;",
        "pub const WIRE_TYPE_FIXED32: u32 = 5;",
        "pub const MAX_REPEATED_ELEMENTS: usize = 4096;",
        "pub const MAX_WIRE_MESSAGE_BYTES: usize = 1_048_576;",
        "",
        "#[inline]",
        "pub const fn varint_len(mut value: u64) -> usize {",
        "    let mut n = 1usize;",
        "    while value >= 0x80 {",
        "        value >>= 7;",
        "        n += 1;",
        "    }",
        "    n",
        "}",
        "",
        "#[inline]",
        "pub const fn tag_len(field_number: u32) -> usize {",
        "    varint_len((field_number as u64) << 3)",
        "}",
        "",
        "#[inline]",
        "pub const fn u64_field_len(field_number: u32, value: u64) -> usize {",
        "    if value == 0 { 0 } else { tag_len(field_number) + varint_len(value) }",
        "}",
        "",
        "#[inline]",
        "pub const fn bool_field_len(field_number: u32, value: bool) -> usize {",
        "    if value { tag_len(field_number) + 1 } else { 0 }",
        "}",
        "",
        "#[inline]",
        "pub fn f64_field_len(field_number: u32, value: f64) -> Result<usize, WireError> {",
        "    let canon = canonicalize_f64(value).map_err(|_| WireError::NonFiniteFloat)?; ",
        "    Ok(if canon == 0.0 { 0 } else { tag_len(field_number) + 8 })",
        "}",
        "",
        "#[inline]",
        "pub fn bytes_field_len(field_number: u32, data: &[u8]) -> usize {",
        "    if data.is_empty() { 0 } else { tag_len(field_number) + varint_len(data.len() as u64) + data.len() }",
        "}",
        "",
        "#[inline]",
        "pub fn encode_varint(mut value: u64, out: &mut [u8]) -> Result<usize, WireError> {",
        "    let mut i = 0usize;",
        "    loop {",
        "        if i >= out.len() {",
        "            return Err(WireError::BufferTooSmall);",
        "        }",
        "        if value < 0x80 {",
        "            out[i] = value as u8;",
        "            return Ok(i + 1);",
        "        }",
        "        out[i] = ((value as u8) & 0x7f) | 0x80;",
        "        value >>= 7;",
        "        i += 1;",
        "    }",
        "}",
        "",
        "#[inline]",
        "pub fn decode_varint(input: &[u8]) -> Result<(u64, usize), WireError> {",
        "    let mut result = 0u64;",
        "    let mut shift = 0u32;",
        "    for (idx, &byte) in input.iter().enumerate() {",
        "        if idx >= 10 || (idx == 9 && byte > 0x01) {",
        "            return Err(WireError::VarintOverflow);",
        "        }",
        "        if (byte & 0x80) == 0 && idx > 0 && byte == 0 {",
        "            return Err(WireError::NonCanonicalVarint);",
        "        }",
        "        result |= ((byte & 0x7f) as u64) << shift;",
        "        if (byte & 0x80) == 0 {",
        "            return Ok((result, idx + 1));",
        "        }",
        "        shift += 7;",
        "    }",
        "    Err(WireError::UnexpectedEof)",
        "}",
        "",
        "#[inline]",
        "pub fn encode_tag(field_number: u32, wire_type: u32, out: &mut [u8]) -> Result<usize, WireError> {",
        "    encode_varint(((field_number as u64) << 3) | (wire_type as u64), out)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_tag(input: &[u8]) -> Result<(u32, u32, usize), WireError> {",
        "    let (raw, used) = decode_varint(input)?; ",
        "    let field_no = raw >> 3;",
        "    if field_no == 0 || field_no > 0x1fff_ffff {",
        "        return Err(WireError::InvalidFieldNumber);",
        "    }",
        "    Ok((field_no as u32, (raw & 0x07) as u32, used))",
        "}",
        "",
        "#[inline]",
        "pub fn encode_u64_field(field_number: u32, value: u64, out: &mut [u8]) -> Result<usize, WireError> {",
        "    if value == 0 {",
        "        return Ok(0);",
        "    }",
        "    let mut off = encode_tag(field_number, WIRE_TYPE_VARINT, out)?; ",
        "    off += encode_varint(value, &mut out[off..])?; ",
        "    Ok(off)",
        "}",
        "",
        "#[inline]",
        "pub fn encode_bool_field(field_number: u32, value: bool, out: &mut [u8]) -> Result<usize, WireError> {",
        "    if !value {",
        "        return Ok(0);",
        "    }",
        "    let mut off = encode_tag(field_number, WIRE_TYPE_VARINT, out)?; ",
        "    off += encode_varint(1, &mut out[off..])?; ",
        "    Ok(off)",
        "}",
        "",
        "#[inline]",
        "pub fn encode_f64_field(field_number: u32, value: f64, out: &mut [u8]) -> Result<usize, WireError> {",
        "    let canon = canonicalize_f64(value).map_err(|_| WireError::NonFiniteFloat)?; ",
        "    if canon == 0.0 {",
        "        return Ok(0);",
        "    }",
        "    let off = encode_tag(field_number, WIRE_TYPE_FIXED64, out)?; ",
        "    if off + 8 > out.len() {",
        "        return Err(WireError::BufferTooSmall);",
        "    }",
        "    out[off..off + 8].copy_from_slice(&canon.to_le_bytes());",
        "    Ok(off + 8)",
        "}",
        "",
        "#[inline]",
        "pub fn encode_bytes_field(field_number: u32, data: &[u8], out: &mut [u8]) -> Result<usize, WireError> {",
        "    if data.is_empty() {",
        "        return Ok(0);",
        "    }",
        "    let mut off = encode_tag(field_number, WIRE_TYPE_LEN, out)?; ",
        "    off += encode_varint(data.len() as u64, &mut out[off..])?; ",
        "    if off + data.len() > out.len() {",
        "        return Err(WireError::BufferTooSmall);",
        "    }",
        "    out[off..off + data.len()].copy_from_slice(data);",
        "    Ok(off + data.len())",
        "}",
        "",
        "#[inline]",
        "pub fn decode_f64_value(input: &[u8]) -> Result<(f64, usize), WireError> {",
        "    if input.len() < 8 {",
        "        return Err(WireError::UnexpectedEof);",
        "    }",
        "    let mut arr = [0u8; 8];",
        "    arr.copy_from_slice(&input[..8]);",
        "    if u64::from_le_bytes(arr) == 0x8000_0000_0000_0000 {",
        "        return Err(WireError::InvalidValue);",
        "    }",
        "    let val = canonicalize_f64(f64::from_le_bytes(arr)).map_err(|_| WireError::NonFiniteFloat)?; ",
        "    Ok((val, 8))",
        "}",
        "",
        "#[inline]",
        "pub fn decode_len_slice(input: &[u8]) -> Result<(&[u8], usize), WireError> {",
        "    let (len, used) = decode_varint(input)?; ",
        "    let len_usize = usize::try_from(len).map_err(|_| WireError::InvalidLength)?; ",
        "    let end = used.checked_add(len_usize).ok_or(WireError::InvalidLength)?; ",
        "    if end > input.len() {",
        "        return Err(WireError::UnexpectedEof);",
        "    }",
        "    Ok((&input[used..end], end))",
        "}",
        "",
        "#[inline]",
        "pub fn skip_unknown_field(wire_type: u32, input: &[u8]) -> Result<usize, WireError> {",
        "    match wire_type {",
        "        WIRE_TYPE_VARINT => {",
        "            let (_, used) = decode_varint(input)?; ",
        "            Ok(used)",
        "        }",
        "        WIRE_TYPE_FIXED64 => {",
        "            if input.len() < 8 { Err(WireError::UnexpectedEof) } else { Ok(8) }",
        "        }",
        "        WIRE_TYPE_LEN => {",
        "            let (_, end) = decode_len_slice(input)?; ",
        "            Ok(end)",
        "        }",
        "        WIRE_TYPE_FIXED32 => {",
        "            if input.len() < 4 { Err(WireError::UnexpectedEof) } else { Ok(4) }",
        "        }",
        "        _ => Err(WireError::InvalidWireType),",
        "    }",
        "}",
        "",
        "pub trait WireMessage: Default + Sized {",
        "    fn encoded_len(&self) -> Result<usize, WireError>;",
        "    fn encode_proto(&self, out: &mut [u8]) -> Result<usize, WireError>;",
        "    fn merge_proto(&mut self, input: &[u8]) -> Result<(), WireError>;",
        "}",
        "",
        "#[inline]",
        "pub fn submsg_field_len<T: WireMessage>(field_number: u32, sub: &T) -> Result<usize, WireError> {",
        "    let sub_len = sub.encoded_len()?;",
        "    Ok(tag_len(field_number) + varint_len(sub_len as u64) + sub_len)",
        "}",
        "",
        "#[inline]",
        "pub fn opt_submsg_len<T: WireMessage>(field_number: u32, opt: &Option<T>) -> Result<usize, WireError> {",
        "    match opt {",
        "        Some(sub) => submsg_field_len(field_number, sub),",
        "        None => Ok(0),",
        "    }",
        "}",
        "",
        "macro_rules! impl_wire_trait {",
        "    ($ty:ty) => {",
        "        impl WireMessage for $ty {",
        "            #[inline] fn encoded_len(&self) -> Result<usize, WireError> { Self::encoded_len(self) }",
        "            #[inline] fn encode_proto(&self, out: &mut [u8]) -> Result<usize, WireError> { Self::encode_proto(self, out) }",
        "            #[inline] fn merge_proto(&mut self, input: &[u8]) -> Result<(), WireError> { Self::merge_proto(self, input) }",
        "        }",
        "    };",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "macro_rules! merge_oneof_arm {",
        "    ($wtype:expr, $slice:expr, $dst:expr, $enum_ty:ident :: $var_ident:ident, $sub_ty:ident) => {{",
        "        if $wtype != WIRE_TYPE_LEN {",
        "            return Err(WireError::InvalidWireType);",
        "        }",
        "        let (b, n) = decode_len_slice($slice)?;",
        "        if let Some($enum_ty::$var_ident(existing)) = &mut $dst {",
        "            existing.merge_proto(b)?;",
        "        } else {",
        "            $dst = Some($enum_ty::$var_ident($sub_ty::decode_proto(b)?));",
        "        }",
        "        n",
        "    }};",
        "}",
        "",
        "#[inline]",
        "pub fn encode_submsg_field<T: WireMessage>(field_number: u32, sub: &T, out: &mut [u8]) -> Result<usize, WireError> {",
        "    let tag_off = encode_tag(field_number, WIRE_TYPE_LEN, out)?;",
        "    if tag_off >= out.len() {",
        "        return Err(WireError::BufferTooSmall);",
        "    }",
        "    let sub_len = sub.encode_proto(&mut out[tag_off + 1..])?;",
        "    if sub_len > out.len() - (tag_off + 1) {",
        "        return Err(WireError::BufferTooSmall);",
        "    }",
        "    if sub_len < 0x80 {",
        "        out[tag_off] = sub_len as u8;",
        "        return Ok(tag_off + 1 + sub_len);",
        "    }",
        "    let vlen = varint_len(sub_len as u64);",
        "    if out.len() - tag_off - sub_len < vlen {",
        "        return Err(WireError::BufferTooSmall);",
        "    }",
        "    out.copy_within(tag_off + 1..tag_off + 1 + sub_len, tag_off + vlen);",
        "    let _ = encode_varint(sub_len as u64, &mut out[tag_off..tag_off + vlen])?;",
        "    Ok(tag_off + vlen + sub_len)",
        "}",
        "",
        "#[inline]",
        "pub fn encode_opt_submsg<T: WireMessage>(field_number: u32, opt: &Option<T>, out: &mut [u8]) -> Result<usize, WireError> {",
        "    match opt {",
        "        Some(sub) => encode_submsg_field(field_number, sub, out),",
        "        None => Ok(0),",
        "    }",
        "}",
        "",
        "#[inline]",
        "pub fn merge_opt_submsg<T: WireMessage>(wtype: u32, input: &[u8], dst: &mut Option<T>) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_LEN {",
        "        return Err(WireError::InvalidWireType);",
        "    }",
        "    let (b, n) = decode_len_slice(input)?;",
        "    if let Some(existing) = dst {",
        "        existing.merge_proto(b)?;",
        "    } else {",
        "        let mut tmp = T::default();",
        "        tmp.merge_proto(b)?;",
        "        *dst = Some(tmp);",
        "    }",
        "    Ok(n)",
        "}",
        "",
        "#[inline]",
        "pub const fn opt_fixed32_len<T>(field_number: u32, opt: &Option<T>) -> usize {",
        "    if opt.is_some() { tag_len(field_number) + 35 } else { 0 }",
        "}",
        "",
        "#[inline]",
        "pub fn encode_opt_sha256(field_number: u32, opt: &Option<Sha256Digest>, out: &mut [u8]) -> Result<usize, WireError> {",
        "    let Some(sub) = opt else { return Ok(0); };",
        "    let mut off = encode_tag(field_number, WIRE_TYPE_LEN, out)?;",
        "    off += encode_varint(34, &mut out[off..])?;",
        "    if off + 34 > out.len() {",
        "        return Err(WireError::BufferTooSmall);",
        "    }",
        "    off += sub.encode_always_32(&mut out[off..off + 34])?;",
        "    Ok(off)",
        "}",
        "",
        "#[inline]",
        "pub fn encode_opt_zkfe(field_number: u32, opt: &Option<ZkFieldElement>, out: &mut [u8]) -> Result<usize, WireError> {",
        "    let Some(sub) = opt else { return Ok(0); };",
        "    let mut off = encode_tag(field_number, WIRE_TYPE_LEN, out)?;",
        "    off += encode_varint(34, &mut out[off..])?;",
        "    if off + 34 > out.len() {",
        "        return Err(WireError::BufferTooSmall);",
        "    }",
        "    off += sub.encode_always_32(&mut out[off..off + 34])?;",
        "    Ok(off)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_u32_field(wtype: u32, input: &[u8], dst: &mut u32) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_VARINT { return Err(WireError::InvalidWireType); }",
        "    let (v, n) = decode_varint(input)?;",
        "    *dst = u32::try_from(v).map_err(|_| WireError::VarintOverflow)?;",
        "    Ok(n)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_u64_field(wtype: u32, input: &[u8], dst: &mut u64) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_VARINT { return Err(WireError::InvalidWireType); }",
        "    let (v, n) = decode_varint(input)?;",
        "    *dst = v;",
        "    Ok(n)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_i32_field(wtype: u32, input: &[u8], dst: &mut i32) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_VARINT { return Err(WireError::InvalidWireType); }",
        "    let (v, n) = decode_varint(input)?;",
        "    if v > (i32::MAX as u64) && v < ((i32::MIN as i64) as u64) {",
        "        return Err(WireError::VarintOverflow);",
        "    }",
        "    *dst = v as i32;",
        "    Ok(n)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_i64_field(wtype: u32, input: &[u8], dst: &mut i64) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_VARINT { return Err(WireError::InvalidWireType); }",
        "    let (v, n) = decode_varint(input)?;",
        "    *dst = v as i64;",
        "    Ok(n)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_bool_field(wtype: u32, input: &[u8], dst: &mut bool) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_VARINT { return Err(WireError::InvalidWireType); }",
        "    let (v, n) = decode_varint(input)?;",
        "    *dst = match v { 0 => false, 1 => true, _ => return Err(WireError::InvalidValue) };",
        "    Ok(n)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_f64_field(wtype: u32, input: &[u8], dst: &mut f64) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_FIXED64 { return Err(WireError::InvalidWireType); }",
        "    let (v, n) = decode_f64_value(input)?;",
        "    *dst = v;",
        "    Ok(n)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_enum_field<E>(wtype: u32, input: &[u8], from_i32: fn(i32) -> Option<E>, dst: &mut E) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_VARINT { return Err(WireError::InvalidWireType); }",
        "    let (v, n) = decode_varint(input)?;",
        "    let ev = i32::try_from(v).map_err(|_| WireError::VarintOverflow)?;",
        "    *dst = from_i32(ev).ok_or(WireError::InvalidValue)?;",
        "    Ok(n)",
        "}",
        "",
        "#[inline]",
        "pub fn decode_msg_checked<T: WireMessage>(input: &[u8]) -> Result<T, WireError> {",
        "    if input.len() > MAX_WIRE_MESSAGE_BYTES { return Err(WireError::InvalidLength); }",
        "    let mut msg = T::default();",
        "    msg.merge_proto(input)?;",
        "    Ok(msg)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn encode_msg_to_vec<T: WireMessage>(msg: &T) -> Result<Vec<u8>, WireError> {",
        "    let n = msg.encoded_len()?;",
        "    let mut buf = alloc::vec![0u8; n];",
        "    let written = msg.encode_proto(&mut buf)?;",
        "    debug_assert_eq!(written, n);",
        "    Ok(buf)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn decode_string_field(wtype: u32, input: &[u8], dst: &mut String) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_LEN { return Err(WireError::InvalidWireType); }",
        "    let (b, n) = decode_len_slice(input)?;",
        "    let s = core::str::from_utf8(b).map_err(|_| WireError::InvalidUtf8)?;",
        "    *dst = String::from(s);",
        "    Ok(n)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn decode_bytes_field(wtype: u32, input: &[u8], dst: &mut Vec<u8>) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_LEN { return Err(WireError::InvalidWireType); }",
        "    let (b, n) = decode_len_slice(input)?;",
        "    *dst = Vec::from(b);",
        "    Ok(n)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn repeated_f64_len(field_number: u32, vals: &[f64]) -> Result<usize, WireError> {",
        "    if vals.is_empty() { return Ok(0); }",
        "    for &v in vals {",
        "        let _ = canonicalize_f64(v).map_err(|_| WireError::NonFiniteFloat)?;",
        "    }",
        "    let payload_len = vals.len() * 8;",
        "    Ok(tag_len(field_number) + varint_len(payload_len as u64) + payload_len)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn encode_repeated_f64(field_number: u32, vals: &[f64], out: &mut [u8]) -> Result<usize, WireError> {",
        "    if vals.is_empty() { return Ok(0); }",
        "    let payload_len = vals.len() * 8;",
        "    let mut off = encode_tag(field_number, WIRE_TYPE_LEN, out)?;",
        "    off += encode_varint(payload_len as u64, &mut out[off..])?;",
        "    if off + payload_len > out.len() { return Err(WireError::BufferTooSmall); }",
        "    for &v in vals {",
        "        let canon = canonicalize_f64(v).map_err(|_| WireError::NonFiniteFloat)?;",
        "        out[off..off + 8].copy_from_slice(&canon.to_le_bytes());",
        "        off += 8;",
        "    }",
        "    Ok(off)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn merge_repeated_f64(wtype: u32, input: &[u8], dst: &mut Vec<f64>) -> Result<usize, WireError> {",
        "    if wtype == WIRE_TYPE_LEN {",
        "        let (b, n) = decode_len_slice(input)?;",
        "        if (b.len() & 7) != 0 { return Err(WireError::InvalidLength); }",
        "        let add_cnt = b.len() / 8;",
        "        if dst.len().saturating_add(add_cnt) > MAX_REPEATED_ELEMENTS {",
        "            return Err(WireError::TooManyRepeatedElements);",
        "        }",
        "        for chunk in b.chunks_exact(8) {",
        "            let (v, _) = decode_f64_value(chunk)?;",
        "            dst.push(v);",
        "        }",
        "        Ok(n)",
        "    } else if wtype == WIRE_TYPE_FIXED64 {",
        "        if dst.len() >= MAX_REPEATED_ELEMENTS { return Err(WireError::TooManyRepeatedElements); }",
        "        let (v, n) = decode_f64_value(input)?;",
        "        dst.push(v);",
        "        Ok(n)",
        "    } else {",
        "        Err(WireError::InvalidWireType)",
        "    }",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn repeated_string_len(field_number: u32, vals: &[String]) -> usize {",
        "    let mut total = 0usize;",
        "    for elem in vals {",
        "        let b = elem.as_bytes();",
        "        total += tag_len(field_number) + varint_len(b.len() as u64) + b.len();",
        "    }",
        "    total",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn encode_repeated_string(field_number: u32, vals: &[String], out: &mut [u8]) -> Result<usize, WireError> {",
        "    let mut off = 0usize;",
        "    for elem in vals {",
        "        let b = elem.as_bytes();",
        "        off += encode_tag(field_number, WIRE_TYPE_LEN, &mut out[off..])?;",
        "        off += encode_varint(b.len() as u64, &mut out[off..])?;",
        "        if off + b.len() > out.len() { return Err(WireError::BufferTooSmall); }",
        "        out[off..off + b.len()].copy_from_slice(b);",
        "        off += b.len();",
        "    }",
        "    Ok(off)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn merge_repeated_string(wtype: u32, input: &[u8], dst: &mut Vec<String>) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_LEN { return Err(WireError::InvalidWireType); }",
        "    if dst.len() >= MAX_REPEATED_ELEMENTS { return Err(WireError::TooManyRepeatedElements); }",
        "    let (b, n) = decode_len_slice(input)?;",
        "    let s = core::str::from_utf8(b).map_err(|_| WireError::InvalidUtf8)?;",
        "    dst.push(String::from(s));",
        "    Ok(n)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn repeated_bytes_len(field_number: u32, vals: &[Vec<u8>]) -> usize {",
        "    let mut total = 0usize;",
        "    for elem in vals {",
        "        total += tag_len(field_number) + varint_len(elem.len() as u64) + elem.len();",
        "    }",
        "    total",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn encode_repeated_bytes(field_number: u32, vals: &[Vec<u8>], out: &mut [u8]) -> Result<usize, WireError> {",
        "    let mut off = 0usize;",
        "    for elem in vals {",
        "        off += encode_tag(field_number, WIRE_TYPE_LEN, &mut out[off..])?;",
        "        off += encode_varint(elem.len() as u64, &mut out[off..])?;",
        "        if off + elem.len() > out.len() { return Err(WireError::BufferTooSmall); }",
        "        out[off..off + elem.len()].copy_from_slice(elem);",
        "        off += elem.len();",
        "    }",
        "    Ok(off)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn merge_repeated_bytes(wtype: u32, input: &[u8], dst: &mut Vec<Vec<u8>>) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_LEN { return Err(WireError::InvalidWireType); }",
        "    if dst.len() >= MAX_REPEATED_ELEMENTS { return Err(WireError::TooManyRepeatedElements); }",
        "    let (b, n) = decode_len_slice(input)?;",
        "    dst.push(b.to_vec());",
        "    Ok(n)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn repeated_submsg_len<T: WireMessage>(field_number: u32, vals: &[T]) -> Result<usize, WireError> {",
        "    let mut total = 0usize;",
        "    for elem in vals {",
        "        total += submsg_field_len(field_number, elem)?;",
        "    }",
        "    Ok(total)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn encode_repeated_submsg<T: WireMessage>(field_number: u32, vals: &[T], out: &mut [u8]) -> Result<usize, WireError> {",
        "    let mut off = 0usize;",
        "    for elem in vals {",
        "        off += encode_submsg_field(field_number, elem, &mut out[off..])?;",
        "    }",
        "    Ok(off)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn merge_repeated_submsg<T: WireMessage>(wtype: u32, input: &[u8], dst: &mut Vec<T>) -> Result<usize, WireError> {",
        "    if wtype != WIRE_TYPE_LEN { return Err(WireError::InvalidWireType); }",
        "    if dst.len() >= MAX_REPEATED_ELEMENTS { return Err(WireError::TooManyRepeatedElements); }",
        "    let (b, n) = decode_len_slice(input)?;",
        "    dst.push(decode_msg_checked::<T>(b)?);",
        "    Ok(n)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn encode_repeated_sha256(field_number: u32, vals: &[Sha256Digest], out: &mut [u8]) -> Result<usize, WireError> {",
        "    let mut off = 0usize;",
        "    for elem in vals {",
        "        off += encode_tag(field_number, WIRE_TYPE_LEN, &mut out[off..])?;",
        "        off += encode_varint(34, &mut out[off..])?;",
        "        if off + 34 > out.len() { return Err(WireError::BufferTooSmall); }",
        "        off += elem.encode_always_32(&mut out[off..off + 34])?;",
        "    }",
        "    Ok(off)",
        "}",
        "",
        "#[cfg(feature = \"alloc\")]",
        "#[inline]",
        "pub fn encode_repeated_zkfe(field_number: u32, vals: &[ZkFieldElement], out: &mut [u8]) -> Result<usize, WireError> {",
        "    let mut off = 0usize;",
        "    for elem in vals {",
        "        off += encode_tag(field_number, WIRE_TYPE_LEN, &mut out[off..])?;",
        "        off += encode_varint(34, &mut out[off..])?;",
        "        if off + 34 > out.len() { return Err(WireError::BufferTooSmall); }",
        "        off += elem.encode_always_32(&mut out[off..off + 34])?;",
        "    }",
        "    Ok(off)",
        "}",
        "",
        "impl Sha256Digest {",
        "    #[inline]",
        "    pub fn encoded_len(&self) -> Result<usize, WireError> {",
        "        Ok(if self.raw_bytes == [0u8; 32] { 0 } else { 34 })",
        "    }",
        "",
        "    #[inline]",
        "    pub fn encode_always_32(&self, out: &mut [u8]) -> Result<usize, WireError> {",
        "        let mut off = encode_tag(1, WIRE_TYPE_LEN, out)?; ",
        "        off += encode_varint(32, &mut out[off..])?; ",
        "        if off + 32 > out.len() {",
        "            return Err(WireError::BufferTooSmall);",
        "        }",
        "        out[off..off + 32].copy_from_slice(&self.raw_bytes);",
        "        Ok(off + 32)",
        "    }",
        "",
        "    pub fn encode_proto(&self, out: &mut [u8]) -> Result<usize, WireError> {",
        "        if self.raw_bytes == [0u8; 32] {",
        "            return Ok(0);",
        "        }",
        "        self.encode_always_32(out)",
        "    }",
        "",
        '    #[cfg(feature = "alloc")]',
        "    pub fn encode_proto_vec(&self) -> Result<Vec<u8>, WireError> {",
        "        let n = self.encoded_len()?; ",
        "        let mut buf = alloc::vec![0u8; n];",
        "        let written = self.encode_proto(&mut buf)?; ",
        "        debug_assert_eq!(written, n);",
        "        Ok(buf)",
        "    }",
        "",
        "    pub fn merge_proto(&mut self, input: &[u8]) -> Result<(), WireError> {",
        "        if input.len() > MAX_WIRE_MESSAGE_BYTES { return Err(WireError::InvalidLength); }",
        "        let mut off = 0usize;",
        "        let mut seen_raw_bytes = false;",
        "        while off < input.len() {",
        "            let (field_no, wtype, used) = decode_tag(&input[off..])?; ",
        "            off += used;",
        "            match field_no {",
        "                1 => {",
        "                    if wtype != WIRE_TYPE_LEN {",
        "                        return Err(WireError::InvalidWireType);",
        "                    }",
        "                    let (b, n) = decode_len_slice(&input[off..])?; ",
        "                    off += n;",
        "                    if b.len() != 32 {",
        "                        return Err(WireError::InvalidLength);",
        "                    }",
        "                    self.raw_bytes.copy_from_slice(b);",
        "                    seen_raw_bytes = true;",
        "                }",
        "                _ => {",
        "                    off += skip_unknown_field(wtype, &input[off..])?; ",
        "                }",
        "            }",
        "        }",
        "        if !seen_raw_bytes {",
        "            return Err(WireError::InvalidLength);",
        "        }",
        "        Ok(())",
        "    }",
        "",
        "    pub fn decode_proto(input: &[u8]) -> Result<Self, WireError> {",
        "        if input.len() > MAX_WIRE_MESSAGE_BYTES { return Err(WireError::InvalidLength); }",
        "        let mut msg = Self::default();",
        "        msg.merge_proto(input)?; ",
        "        Ok(msg)",
        "    }",
        "}",
        "",
        "impl ZkFieldElement {",
        "    #[inline]",
        "    pub fn encoded_len(&self) -> Result<usize, WireError> {",
        "        Ok(if self.be_bytes_32 == [0u8; 32] { 0 } else { 34 })",
        "    }",
        "",
        "    #[inline]",
        "    pub fn encode_always_32(&self, out: &mut [u8]) -> Result<usize, WireError> {",
        "        let mut off = encode_tag(1, WIRE_TYPE_LEN, out)?; ",
        "        off += encode_varint(32, &mut out[off..])?; ",
        "        if off + 32 > out.len() {",
        "            return Err(WireError::BufferTooSmall);",
        "        }",
        "        out[off..off + 32].copy_from_slice(&self.be_bytes_32);",
        "        Ok(off + 32)",
        "    }",
        "",
        "    pub fn encode_proto(&self, out: &mut [u8]) -> Result<usize, WireError> {",
        "        if self.be_bytes_32 == [0u8; 32] {",
        "            return Ok(0);",
        "        }",
        "        self.encode_always_32(out)",
        "    }",
        "",
        '    #[cfg(feature = "alloc")]',
        "    pub fn encode_proto_vec(&self) -> Result<Vec<u8>, WireError> {",
        "        let n = self.encoded_len()?; ",
        "        let mut buf = alloc::vec![0u8; n];",
        "        let written = self.encode_proto(&mut buf)?; ",
        "        debug_assert_eq!(written, n);",
        "        Ok(buf)",
        "    }",
        "",
        "    pub fn merge_proto(&mut self, input: &[u8]) -> Result<(), WireError> {",
        "        let mut d = Sha256Digest { raw_bytes: self.be_bytes_32 };",
        "        d.merge_proto(input)?; ",
        "        self.be_bytes_32 = d.raw_bytes;",
        "        Ok(())",
        "    }",
        "",
        "    pub fn decode_proto(input: &[u8]) -> Result<Self, WireError> {",
        "        decode_msg_checked(input)",
        "    }",
        "}",
        "",
        "impl_wire_trait!(Sha256Digest);",
        "impl_wire_trait!(ZkFieldElement);",
        "",
    ]

    for p in protos:
        for m in p["messages"]:
            mname = m["name"]
            if mname in STACK_FIXED_BYTES_MSGS:
                continue
            m_alloc = _needs_alloc(mname)
            fields_sorted = sorted(m["fields"], key=lambda x: x["number"])
            oneofs = m.get("oneofs", [])

            if m_alloc:
                wire_lines.append('#[cfg(feature = "alloc")]')
            wire_lines.append(f"impl {mname} {{")

            wire_lines.append("    pub fn encoded_len(&self) -> Result<usize, WireError> {")
            wire_lines.append("        let mut total = 0usize;")
            emitted_oneofs_len: set[int] = set()
            for f in fields_sorted:
                num = f["number"]
                fn_rs = f["name"]
                ft = f["type"]
                oi = f.get("oneof_index")
                if oi is not None:
                    if oi in emitted_oneofs_len:
                        continue
                    emitted_oneofs_len.add(oi)
                    o = oneofs[oi]
                    o_enum = f"{mname}{snake_to_pascal(o['name'])}"
                    wire_lines.append(f"        if let Some(ov) = &self.{o['name']} {{")
                    wire_lines.append("            total += match ov {")
                    for vf in o["fields"]:
                        vp = snake_to_pascal(vf["name"])
                        wire_lines.append(f"                {o_enum}::{vp}(sub) => submsg_field_len({vf['number']}, sub)?,")
                    wire_lines.append("            };")
                    wire_lines.append("        }")
                    continue

                if f["repeated"]:
                    if ft == "double":
                        wire_lines.append(f"        total += repeated_f64_len({num}, &self.{fn_rs})?;")
                    elif ft in STACK_FIXED_BYTES_MSGS:
                        wire_lines.append(f"        total += self.{fn_rs}.len() * (tag_len({num}) + 35);")
                    elif ft == "string":
                        wire_lines.append(f"        total += repeated_string_len({num}, &self.{fn_rs});")
                    elif ft == "bytes":
                        wire_lines.append(f"        total += repeated_bytes_len({num}, &self.{fn_rs});")
                    else:
                        wire_lines.append(f"        total += repeated_submsg_len({num}, &self.{fn_rs})?;")
                elif ft == "uint32":
                    wire_lines.append(f"        total += u64_field_len({num}, self.{fn_rs} as u64);")
                elif ft == "uint64":
                    wire_lines.append(f"        total += u64_field_len({num}, self.{fn_rs});")
                elif ft == "int32":
                    wire_lines.append(f"        total += u64_field_len({num}, (self.{fn_rs} as i64) as u64);")
                elif ft == "int64":
                    wire_lines.append(f"        total += u64_field_len({num}, self.{fn_rs} as u64);")
                elif ft == "bool":
                    wire_lines.append(f"        total += bool_field_len({num}, self.{fn_rs});")
                elif ft == "double":
                    wire_lines.append(f"        total += f64_field_len({num}, self.{fn_rs})?;")
                elif ft == "string":
                    wire_lines.append(f"        total += bytes_field_len({num}, self.{fn_rs}.as_bytes());")
                elif ft == "bytes":
                    wire_lines.append(f"        total += bytes_field_len({num}, &self.{fn_rs});")
                elif ft in enum_names:
                    wire_lines.append(f"        total += u64_field_len({num}, (self.{fn_rs} as i32) as u64);")
                elif ft in STACK_FIXED_BYTES_MSGS:
                    wire_lines.append(f"        total += opt_fixed32_len({num}, &self.{fn_rs});")
                else:
                    wire_lines.append(f"        total += opt_submsg_len({num}, &self.{fn_rs})?;")
            wire_lines.append("        Ok(total)")
            wire_lines.append("    }")
            wire_lines.append("")

            wire_lines.append("    pub fn encode_proto(&self, out: &mut [u8]) -> Result<usize, WireError> {")
            wire_lines.append("        let mut off = 0usize;")
            emitted_oneofs_enc: set[int] = set()
            for f in fields_sorted:
                num = f["number"]
                fn_rs = f["name"]
                ft = f["type"]
                oi = f.get("oneof_index")
                if oi is not None:
                    if oi in emitted_oneofs_enc:
                        continue
                    emitted_oneofs_enc.add(oi)
                    o = oneofs[oi]
                    o_enum = f"{mname}{snake_to_pascal(o['name'])}"
                    wire_lines.append(f"        if let Some(ov) = &self.{o['name']} {{")
                    wire_lines.append("            off += match ov {")
                    for vf in o["fields"]:
                        vp = snake_to_pascal(vf["name"])
                        wire_lines.append(f"                {o_enum}::{vp}(sub) => encode_submsg_field({vf['number']}, sub, &mut out[off..])?,")
                    wire_lines.append("            };")
                    wire_lines.append("        }")
                    continue

                if f["repeated"]:
                    if ft == "double":
                        wire_lines.append(f"        off += encode_repeated_f64({num}, &self.{fn_rs}, &mut out[off..])?;")
                    elif ft == "Sha256Digest":
                        wire_lines.append(f"        off += encode_repeated_sha256({num}, &self.{fn_rs}, &mut out[off..])?;")
                    elif ft == "ZkFieldElement":
                        wire_lines.append(f"        off += encode_repeated_zkfe({num}, &self.{fn_rs}, &mut out[off..])?;")
                    elif ft == "string":
                        wire_lines.append(f"        off += encode_repeated_string({num}, &self.{fn_rs}, &mut out[off..])?;")
                    elif ft == "bytes":
                        wire_lines.append(f"        off += encode_repeated_bytes({num}, &self.{fn_rs}, &mut out[off..])?;")
                    else:
                        wire_lines.append(f"        off += encode_repeated_submsg({num}, &self.{fn_rs}, &mut out[off..])?;")
                elif ft == "uint32":
                    wire_lines.append(f"        off += encode_u64_field({num}, self.{fn_rs} as u64, &mut out[off..])?;")
                elif ft == "uint64":
                    wire_lines.append(f"        off += encode_u64_field({num}, self.{fn_rs}, &mut out[off..])?;")
                elif ft == "int32":
                    wire_lines.append(f"        off += encode_u64_field({num}, (self.{fn_rs} as i64) as u64, &mut out[off..])?;")
                elif ft == "int64":
                    wire_lines.append(f"        off += encode_u64_field({num}, self.{fn_rs} as u64, &mut out[off..])?;")
                elif ft == "bool":
                    wire_lines.append(f"        off += encode_bool_field({num}, self.{fn_rs}, &mut out[off..])?;")
                elif ft == "double":
                    wire_lines.append(f"        off += encode_f64_field({num}, self.{fn_rs}, &mut out[off..])?;")
                elif ft == "string":
                    wire_lines.append(f"        off += encode_bytes_field({num}, self.{fn_rs}.as_bytes(), &mut out[off..])?;")
                elif ft == "bytes":
                    wire_lines.append(f"        off += encode_bytes_field({num}, &self.{fn_rs}, &mut out[off..])?;")
                elif ft in enum_names:
                    wire_lines.append(f"        off += encode_u64_field({num}, (self.{fn_rs} as i32) as u64, &mut out[off..])?;")
                elif ft == "Sha256Digest":
                    wire_lines.append(f"        off += encode_opt_sha256({num}, &self.{fn_rs}, &mut out[off..])?;")
                elif ft == "ZkFieldElement":
                    wire_lines.append(f"        off += encode_opt_zkfe({num}, &self.{fn_rs}, &mut out[off..])?;")
                else:
                    wire_lines.append(f"        off += encode_opt_submsg({num}, &self.{fn_rs}, &mut out[off..])?;")
            wire_lines.append("        Ok(off)")
            wire_lines.append("    }")
            wire_lines.append("")

            if not m_alloc:
                wire_lines.append('    #[cfg(feature = "alloc")]')
            wire_lines.append("    pub fn encode_proto_vec(&self) -> Result<Vec<u8>, WireError> { encode_msg_to_vec(self) }")
            wire_lines.append("")

            wire_lines.append("    pub fn merge_proto(&mut self, input: &[u8]) -> Result<(), WireError> {")
            wire_lines.append("        if input.len() > MAX_WIRE_MESSAGE_BYTES { return Err(WireError::InvalidLength); }")
            wire_lines.append("        let mut off = 0usize;")
            wire_lines.append("        while off < input.len() {")
            wire_lines.append("            let (field_no, wtype, used) = decode_tag(&input[off..])?;")
            wire_lines.append("            off += used;")
            wire_lines.append("            match field_no {")
            for f in fields_sorted:
                num = f["number"]
                fn_rs = f["name"]
                ft = f["type"]
                oi = f.get("oneof_index")
                if oi is not None:
                    o = oneofs[oi]
                    o_enum = f"{mname}{snake_to_pascal(o['name'])}"
                    vp = snake_to_pascal(fn_rs)
                    wire_lines.append(
                        f"                {num} => off += merge_oneof_arm!(wtype, &input[off..], self.{o['name']}, {o_enum}::{vp}, {ft}),"
                    )
                elif f["repeated"]:
                    if ft == "double":
                        wire_lines.append(f"                {num} => off += merge_repeated_f64(wtype, &input[off..], &mut self.{fn_rs})?,")
                    elif ft == "string":
                        wire_lines.append(f"                {num} => off += merge_repeated_string(wtype, &input[off..], &mut self.{fn_rs})?,")
                    elif ft == "bytes":
                        wire_lines.append(f"                {num} => off += merge_repeated_bytes(wtype, &input[off..], &mut self.{fn_rs})?,")
                    else:
                        wire_lines.append(f"                {num} => off += merge_repeated_submsg(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft == "uint32":
                    wire_lines.append(f"                {num} => off += decode_u32_field(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft == "uint64":
                    wire_lines.append(f"                {num} => off += decode_u64_field(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft == "int32":
                    wire_lines.append(f"                {num} => off += decode_i32_field(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft == "int64":
                    wire_lines.append(f"                {num} => off += decode_i64_field(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft == "bool":
                    wire_lines.append(f"                {num} => off += decode_bool_field(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft == "double":
                    wire_lines.append(f"                {num} => off += decode_f64_field(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft == "string":
                    wire_lines.append(f"                {num} => off += decode_string_field(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft == "bytes":
                    wire_lines.append(f"                {num} => off += decode_bytes_field(wtype, &input[off..], &mut self.{fn_rs})?,")
                elif ft in enum_names:
                    wire_lines.append(f"                {num} => off += decode_enum_field(wtype, &input[off..], {ft}::from_i32, &mut self.{fn_rs})?,")
                else:
                    wire_lines.append(f"                {num} => off += merge_opt_submsg(wtype, &input[off..], &mut self.{fn_rs})?,")
            wire_lines.append("                _ => off += skip_unknown_field(wtype, &input[off..])?,")
            wire_lines.append("            }")
            wire_lines.append("        }")
            wire_lines.append("        Ok(())")
            wire_lines.append("    }")
            wire_lines.append("")
            wire_lines.append("    pub fn decode_proto(input: &[u8]) -> Result<Self, WireError> { decode_msg_checked(input) }")
            wire_lines.append("}")
            wire_lines.append("")
            if m_alloc:
                wire_lines.append('#[cfg(feature = "alloc")]')
            wire_lines.append(f"impl_wire_trait!({mname});")
            wire_lines.append("")

    wire_lines.append("""#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "alloc")]
    fn hex_to_vec(hex_s: &str) -> Vec<u8> {
        assert_eq!(hex_s.len() & 1, 0);
        let bytes = hex_s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let mut i = 0usize;
        while i < bytes.len() {
            let hi = match bytes[i] {
                b'0'..=b'9' => bytes[i] - b'0',
                b'a'..=b'f' => bytes[i] - b'a' + 10,
                _ => panic!("invalid hex char"),
            };
            let lo = match bytes[i + 1] {
                b'0'..=b'9' => bytes[i + 1] - b'0',
                b'a'..=b'f' => bytes[i + 1] - b'a' + 10,
                _ => panic!("invalid hex char"),
            };
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    #[test]
    fn test_heapless_sha256_and_stack_struct_roundtrips() {
        assert_eq!(core::mem::size_of::<Sha256Digest>(), 32);
        assert_eq!(core::mem::size_of::<ZkFieldElement>(), 32);
        assert_eq!(core::mem::size_of::<KersBlackoutTelemetry>(), 40);

        let orig = Sha256Digest { raw_bytes: [0x5a; 32] };
        let mut buf = [0u8; 40];
        let written = orig.encode_proto(&mut buf).expect("encode");
        assert_eq!(written, 34);
        let decoded = Sha256Digest::decode_proto(&buf[..written]).expect("decode");
        assert_eq!(decoded, orig);

        // Pure stack-only `#![no_std]` KersBlackoutTelemetry roundtrip + LTS unknown-field forward compatibility
        let kers = KersBlackoutTelemetry {
            dc_bus_trip_voltage_v: 576.0,
            supercap_available_energy_j: 307_625.0,
            retract_consumed_energy_j: 1_350.1,
            z_retract_displacement_m: 0.025,
            retract_completion_latency_s: 0.0085,
        };
        let mut kbuf = [0u8; 128];
        let kn = kers.encode_proto(&mut kbuf).expect("kers encode");
        assert_eq!(kn, kers.encoded_len().expect("kers len"));
        let kdec = KersBlackoutTelemetry::decode_proto(&kbuf[..kn]).expect("kers decode");
        assert_eq!(kdec, kers);

        // Append an unknown future minor-version field (tag 99 varint = 7) and verify 18-month LTS forward compatibility!
        let mut lts_off = kn;
        lts_off += encode_u64_field(99, 7, &mut kbuf[lts_off..]).expect("unknown tag");
        let kdec_lts = KersBlackoutTelemetry::decode_proto(&kbuf[..lts_off]).expect("lts decode");
        assert_eq!(kdec_lts, kers);

        // Pure stack-only OfflineBufferState roundtrip
        let obs = OfflineBufferState {
            replayed_from_offline_buffer: true,
            boot_generation: 3,
            buffered_duration_ms: 14_400_000,
        };
        let mut obuf = [0u8; 32];
        let on = obs.encode_proto(&mut obuf).expect("obs encode");
        assert_eq!(OfflineBufferState::decode_proto(&obuf[..on]).expect("obs decode"), obs);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn test_cross_language_binary_wire_vectors_parity_and_truncation_safety() {
        // Vector 1: TelemetryEnvelope (349 bytes — exact match against Python google.protobuf deterministic wire!)
        let bin01 = hex_to_vec("0aad010a021004122430313934303061302d303030302d373030302d383030302d303030303030303030303031182a2080a0fdd3aa34280432520a2675726e3a736967696c3a73796e7468657469633a6261792d30313a636e632d6d696c6c2d30311005180120012a220a20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3a220a20bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb10011a1b736967696c2d76302e342e302d63616e6f6e6963616c2d706f6d7722220a20f53bba019b42616dbd0fbca4bd95a4855c71a645a16da91f2b76700fb876c69a2a68080112220a20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1a4021212121212121212121212121212121212121212121212121212121212121211f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f");
        assert_eq!(bin01.len(), 349);
        let env_msg = TelemetryEnvelope::decode_proto(&bin01).expect("decode bin-01");
        assert_eq!(env_msg.header.as_ref().expect("hdr").monotonic_seq, 42);
        assert_eq!(env_msg.payload_kind, EnvelopePayloadKind::PomwTelemetryFrame);
        assert_eq!(env_msg.encode_proto_vec().expect("re-encode bin-01"), bin01);

        // Truncation fuzzing: slicing bin01 at every byte boundary 0..349 MUST never panic, and too-small output slices return BufferTooSmall
        for cut in 0..bin01.len() {
            let _ = TelemetryEnvelope::decode_proto(&bin01[..cut]);
        }
        let mut tiny = [0u8; 12];
        assert_eq!(env_msg.encode_proto(&mut tiny), Err(WireError::BufferTooSmall));
        let mut exact_349 = [0u8; 349];
        assert_eq!(env_msg.encode_proto(&mut exact_349), Ok(349));
        assert_eq!(&exact_349[..], &bin01[..]);
        let mut short_sub_hdr = [0u8; 175]; // header sub_len=173 requires 1(tag)+2(varint)+173 = 176 bytes
        assert_eq!(encode_submsg_field(1, env_msg.header.as_ref().expect("hdr"), &mut short_sub_hdr), Err(WireError::BufferTooSmall));

        // Vector 2: PomwTelemetryFrame with native `oneof archetype_metrics` (78 bytes)
        let bin02 = hex_to_vec("2001319a9999999999c93f3a2d090000000000c08240290000000000004e4031000000000011d240410000000040add240590000000000e8ac405212093b43d5598ca2a340110000000000802040");
        assert_eq!(bin02.len(), 78);
        let pomw_msg = PomwTelemetryFrame::decode_proto(&bin02).expect("decode bin-02");
        assert_eq!(pomw_msg.process_archetype, ProcessArchetype::RotarySubtractive);
        match pomw_msg.archetype_metrics.as_ref().expect("oneof") {
            PomwTelemetryFrameArchetypeMetrics::RotarySubtractive(rot) => {
                assert!((rot.spindle_torque_n_m - 8.25).abs() < 1e-12);
            }
            _ => panic!("expected RotarySubtractive oneof variant"),
        }
        assert_eq!(pomw_msg.encode_proto_vec().expect("re-encode bin-02"), bin02);

        // Vector 3: FixedCadenceEpochCommitment (129 bytes)
        let bin03 = hex_to_vec("18642080a0fdd3aa3428901c300a38800840014a220a20515151515151515151515151515151515151515151515151515151515151515152220a2061616161616161616161616161616161616161616161616161616161616161615a220a2050505050505050505050505050505050505050505050505050505050505050506801");
        assert_eq!(bin03.len(), 129);
        let com_msg = FixedCadenceEpochCommitment::decode_proto(&bin03).expect("decode bin-03");
        assert_eq!(com_msg.epoch_index, 100);
        assert_eq!(com_msg.fixed_padded_leaf_count, 1024);
        assert_eq!(com_msg.target_chain_id, 1);
        assert_eq!(com_msg.encode_proto_vec().expect("re-encode bin-03"), bin03);

        let bin04 = hex_to_vec("0a0410051801120c72782d6b6572732d303030312803300339613255302aa9633f417b14ae47e17a743f49b81e85eb51b8f63f52220a2044444444444444444444444444444444444444444444444444444444444444445801622d0900000000000082401100000000a4c61241196666666666189540219a9999999999993f299cc420b07268813f");
        let rx_msg = EdgeReflexInterrupt::decode_proto(&bin04).expect("decode bin-04");
        assert!(rx_msg.behind_certified_physical_safety_relays);
        assert_eq!(rx_msg.encode_proto_vec().expect("re-encode bin-04"), bin04);

        let bin05 = hex_to_vec("120d636d6d2d716966332d3030303120014801500168017a3c080110011907d38b35b79dd13e211eb241590aded63e280132220a205555555555555555555555555555555555555555555555555555555555555555800101900101");
        let cmm_msg = DimensionalInspectionSummary::decode_proto(&bin05).expect("decode bin-05");
        assert_eq!(cmm_msg.characteristic_summaries.len(), 1);
        assert_eq!(cmm_msg.encode_proto_vec().expect("re-encode bin-05"), bin05);

        let bin06 = hex_to_vec("120e7667692d66616e75632d303030312001300142430a1466616e75632f7372616d5f706172616d2e70726d10011880800422220a20888888888888888888888888888888888888888888888888888888888888888828b0094880800452220a20777777777777777777777777777777777777777777777777777777777777777762060803100128016a6c0a220a20999999999999999999999999999999999999999999999999999999999999999922220a20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa42220a20bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let vgi_msg = VaultGoldenImageManifest::decode_proto(&bin06).expect("decode bin-06");
        assert_eq!(vgi_msg.total_snapshot_bytes, 65536);
        assert_eq!(vgi_msg.encode_proto_vec().expect("re-encode bin-06"), bin06);

        let bin07 = hex_to_vec("120c7a6b2d706f6d772d3030303118012001280132220a2012121212121212121212121212121212121212121212121212121212121212123a220a2001010101010101010101010101010101010101010101010101010101010101014a4e0a220a20121212121212121212121212121212121212121212121212121212121212121212220a20010101010101010101010101010101010101010101010101010101010101010128013003380152220a20000000000000000000000000000000000000000000000000000000000000000152220a20000000000000000000000000000000000000000000000000000000000000000252220a20000000000000000000000000000000000000000000000000000000000000000352220a20000000000000000000000000000000000000000000000000000000000000000452220a20000000000000000000000000000000000000000000000000000000000000000552220a20000000000000000000000000000000000000000000000000000000000000000652220a2000000000000000000000000000000000000000000000000000000000000000076220deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef68017801");
        let zk_msg = ZkPomwProofEnvelope::decode_proto(&bin07).expect("decode bin-07");
        assert_eq!(zk_msg.solidity_public_inputs.len(), 7);
        assert_eq!(zk_msg.encode_proto_vec().expect("re-encode bin-07"), bin07);

        let bin08 = hex_to_vec("12106361726661782d786665722d303030311803200142dc010a220a200a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a12220a2009090909090909090909090909090909090909090909090909090909090909091a220a20717171717171717171717171717171717171717171717171717171717171717122220a203f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f2a220a20bfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbfbf32220a200d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d40014801");
        let kr_msg = KeyRecoveryOrTransferEnvelope::decode_proto(&bin08).expect("decode bin-08");
        assert_eq!(kr_msg.encode_proto_vec().expect("re-encode bin-08"), bin08);

        // RT-01: Duplicate submessage tags MUST merge (Protobuf v3 MergeFrom parity, never wipe earlier submessage fields)
        let h1 = EnvelopeHeader {
            envelope_id: String::from("merged-id-0001"),
            monotonic_seq: 777,
            ..EnvelopeHeader::default()
        };
        let h2 = EnvelopeHeader {
            time_uncertainty_ms: 9,
            ..EnvelopeHeader::default()
        };
        let e1 = TelemetryEnvelope { header: Some(h1), ..TelemetryEnvelope::default() }.encode_proto_vec().expect("e1");
        let e2 = TelemetryEnvelope { header: Some(h2), ..TelemetryEnvelope::default() }.encode_proto_vec().expect("e2");
        let mut two_hdrs = Vec::with_capacity(e1.len() + e2.len());
        two_hdrs.extend_from_slice(&e1);
        two_hdrs.extend_from_slice(&e2);
        let merged_env = TelemetryEnvelope::decode_proto(&two_hdrs).expect("merge two headers");
        let mh = merged_env.header.expect("merged hdr");
        assert_eq!(mh.envelope_id, "merged-id-0001");
        assert_eq!(mh.monotonic_seq, 777);
        assert_eq!(mh.time_uncertainty_ms, 9);

        // RT-01: Repeated submessage heap-amplification DoS bomb (> MAX_REPEATED_ELEMENTS) MUST return TooManyRepeatedElements
        let mut bomb = Vec::with_capacity((MAX_REPEATED_ELEMENTS + 2) * 2);
        for _ in 0..=MAX_REPEATED_ELEMENTS {
            bomb.push(0x62);
            bomb.push(0x00);
        }
        assert_eq!(ThreePhaseElectricalFrame::decode_proto(&bomb), Err(WireError::TooManyRepeatedElements));

        // RT2-01: Off-chain ZK proof (`target_chain_id = 0`, `solidity_public_inputs[6] == [0u8; 32]`) exact protoc roundtrip parity!
        let bin09 = hex_to_vec("12167a6b2d6f6666636861696e2d6775696c642d3030303918012001280132220a2022222222222222222222222222222222222222222222222222222222222222223a220a2002020202020202020202020202020202020202020202020202020202020202024a4c0a220a20222222222222222222222222222222222222222222222222222222222222222212220a2002020202020202020202020202020202020202020202020202020202020202022801300352220a20000000000000000000000000000000000000000000000000000000000000000152220a20000000000000000000000000000000000000000000000000000000000000000252220a20000000000000000000000000000000000000000000000000000000000000000352220a20000000000000000000000000000000000000000000000000000000000000000452220a20000000000000000000000000000000000000000000000000000000000000000552220a20000000000000000000000000000000000000000000000000000000000000000652220a2000000000000000000000000000000000000000000000000000000000000000006220cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe7801");
        let zk0_msg = ZkPomwProofEnvelope::decode_proto(&bin09).expect("decode bin-09");
        assert_eq!(zk0_msg.target_chain_id, 0);
        assert_eq!(zk0_msg.solidity_public_inputs.len(), 7);
        assert_eq!(zk0_msg.solidity_public_inputs[6].be_bytes_32, [0u8; 32]);
        assert_eq!(zk0_msg.encode_proto_vec().expect("re-encode bin-09"), bin09);

        // RT3-02: Singular explicit 32-zero-byte Sha256Digest (`prev_golden_image_root = Some([0u8; 32])`) exact protoc roundtrip!
        let bin10 = hex_to_vec("12107667692d67656e657369732d303031302001300148802052220a2066666666666666666666666666666666666666666666666666666666666666665a220a200000000000000000000000000000000000000000000000000000000000000000");
        let vgi10 = VaultGoldenImageManifest::decode_proto(&bin10).expect("decode bin-10");
        assert_eq!(vgi10.prev_golden_image_root, Some(Sha256Digest { raw_bytes: [0u8; 32] }));
        assert_eq!(vgi10.encode_proto_vec().expect("re-encode bin-10"), bin10);

        // Corrupted 64-bit / negative varint on enum tag (tag 2 payload_kind on TelemetryEnvelope) MUST fail with VarintOverflow
        let bad_enum_wire = [0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(TelemetryEnvelope::decode_proto(&bad_enum_wire), Err(WireError::VarintOverflow));

        // RT4-01: Empty 0-byte Sha256Digest submessage (`5a 00`) & unknown positive enum (`payload_kind = 99`) MUST be rejected
        assert_eq!(VaultGoldenImageManifest::decode_proto(&[0x5a, 0x00]), Err(WireError::InvalidLength));
        assert_eq!(Sha256Digest::decode_proto(&[]), Err(WireError::InvalidLength));
        assert_eq!(TelemetryEnvelope::decode_proto(&[0x10, 0x63]), Err(WireError::InvalidValue));

        // RT4-08: Raw wire IEEE-754 `-0.0` on double field MUST be rejected with InvalidValue (prevents protoc byte-length drift)
        let neg_zero_f64 = [0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80];
        assert_eq!(PomwTelemetryFrame::decode_proto(&neg_zero_f64), Err(WireError::InvalidValue));

        // BP-08: Frames exceeding MAX_WIRE_MESSAGE_BYTES (1 MiB) MUST fail fast before parsing
        let oversized = alloc::vec![0u8; MAX_WIRE_MESSAGE_BYTES + 1];
        assert_eq!(TelemetryEnvelope::decode_proto(&oversized), Err(WireError::InvalidLength));

        // Drop F: `repeated string` wire parity (including empty-string element preservation per Protobuf v3)
        let rep_str_wire = hex_to_vec("700378018a01064143373130328a01064143373130388a0100");
        let dq_dec = As9102DualQualificationRecord::decode_proto(&rep_str_wire).expect("decode repeated string");
        assert_eq!(dq_dec.nadcap_commodity_codes, alloc::vec![String::from("AC7102"), String::from("AC7108"), String::new()]);
        assert_eq!(dq_dec.encode_proto_vec().expect("re-encode repeated string"), rep_str_wire);

        // RT8-08: Direct `merge_proto` on > MAX_WIRE_MESSAGE_BYTES MUST fail fast
        let mut direct_env = TelemetryEnvelope::default();
        assert_eq!(direct_env.merge_proto(&oversized), Err(WireError::InvalidLength));

        // RT9-06: `merge_opt_submsg` error path MUST NOT poison `None` -> `Some(Default)` & `decode_i32_field` rejects 33-bit varint
        let mut clean_vgi = VaultGoldenImageManifest::default();
        assert_eq!(clean_vgi.merge_proto(&[0x5a, 0x00]), Err(WireError::InvalidLength));
        assert!(clean_vgi.prev_golden_image_root.is_none());
        let mut i32_out = 0i32;
        let overflow_i32_varint = [0x81, 0x80, 0x80, 0x80, 0x10]; // 0x1_0000_0001
        assert_eq!(decode_i32_field(WIRE_TYPE_VARINT, &overflow_i32_varint, &mut i32_out), Err(WireError::VarintOverflow));
    }

    #[test]
    fn test_p256_ed25519_varint_and_float_guards() {
        let norm_zero = canonicalize_f64(-0.0).expect("neg zero");
        assert_eq!(norm_zero.to_bits(), 0.0f64.to_bits());
        assert!(canonicalize_f64(f64::NAN).is_err());

        let mut sig = [0x11u8; 64];
        sig[32..64].copy_from_slice(&P256_HALF_ORDER_BE);
        assert!(is_canonical_p256_low_s(&sig));
        sig[63] = sig[63].wrapping_add(1);
        assert!(!is_canonical_p256_low_s(&sig));

        let overflow_2_pow_64 = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        assert_eq!(decode_varint(&overflow_2_pow_64), Err(WireError::VarintOverflow));
        assert_eq!(decode_varint(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]), Ok((u64::MAX, 10)));
        assert_eq!(decode_varint(&[0x80, 0x00]), Err(WireError::NonCanonicalVarint));
        assert_eq!(decode_tag(&[0x00]), Err(WireError::InvalidFieldNumber));

        let orig = Sha256Digest { raw_bytes: [0x33; 32] };
        let mut buf = [0u8; 44];
        let n = orig.encode_proto(&mut buf).expect("encode");
        buf[n] = 0x99;
        assert_eq!(Sha256Digest::decode_proto(&buf[..n + 1]), Err(WireError::UnexpectedEof));
        let unk_n = encode_u64_field(99, 7, &mut buf[n..]).expect("unk");
        assert_eq!(Sha256Digest::decode_proto(&buf[..n + unk_n]), Ok(orig));

        let mut explicit_zero_32 = [0u8; 34];
        explicit_zero_32[0] = 0x0a;
        explicit_zero_32[1] = 0x20;
        assert_eq!(Sha256Digest::decode_proto(&explicit_zero_32), Ok(Sha256Digest { raw_bytes: [0u8; 32] }));

        let mut ed_ok = [0x33u8; 64];
        ed_ok[32..64].copy_from_slice(&[0x01; 32]);
        ed_ok[63] = 0x00;
        assert!(is_canonical_ed25519(&ed_ok));
        let mut ed_bad = [0x33u8; 64];
        for (i, &b) in ED25519_L_ORDER_BE.iter().enumerate() {
            ed_bad[63 - i] = b;
        }
        assert!(!is_canonical_ed25519(&ed_bad));
        assert!(!is_valid_p256_coordinate_bounds(&[0u8; 32], &[1u8; 32]));
        assert!(!is_valid_p256_coordinate_bounds(&P256_FIELD_PRIME_BE, &[1u8; 32]));
        assert!(is_valid_p256_coordinate_bounds(&[1u8; 32], &[2u8; 32]));

        // RT6-02: Pure `#![no_std]` NIST P-256 Weierstrass curve verifier accepts generator G and rejects off-curve twist (1, 2)
        let p256_gx: [u8; 32] = [
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
            0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
        ];
        let p256_gy: [u8; 32] = [
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
            0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ];
        assert!(is_valid_p256_public_key_point(&p256_gx, &p256_gy));
        let mut twist_x = [0u8; 32];
        let mut twist_y = [0u8; 32];
        twist_x[31] = 1;
        twist_y[31] = 2;
        assert!(!is_valid_p256_public_key_point(&twist_x, &twist_y));

        // RT5-06: Ed25519 small-order torsion & non-canonical y >= 2^255-19 rejection
        let mut ed_id = [0u8; 32];
        ed_id[0] = 0x01;
        assert!(!is_valid_ed25519_public_key(&ed_id));
        let mut ed_noncanon = [0xffu8; 32];
        ed_noncanon[0] = 0xed;
        ed_noncanon[31] = 0x7f;
        assert!(!is_valid_ed25519_public_key(&ed_noncanon));
        let ed_valid: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
            0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
        ];
        assert!(is_valid_ed25519_public_key(&ed_valid));

        let toy_hash = |p: &[u8], a: &[u8], b: &[u8]| -> [u8; 32] {
            let mut acc = [0u8; 32];
            for (idx, &byte) in p.iter().chain(a.iter()).chain(b.iter()).enumerate() {
                acc[idx % 32] = acc[idx % 32].wrapping_mul(31).wrapping_add(byte).wrapping_add(idx as u8);
            }
            acc
        };
        assert!(rfc6962_merkle_root(&[], DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE, &toy_hash).is_none());
        let r1 = rfc6962_merkle_root(&[b"A"], DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE, &toy_hash).expect("r1");
        let r2 = rfc6962_merkle_root(&[b"A", b"B"], DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE, &toy_hash).expect("r2");
        let r3 = rfc6962_merkle_root(&[b"A", b"B", b"C"], DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE, &toy_hash).expect("r3");
        let r4 = rfc6962_merkle_root(&[b"A", b"B", b"C", b"C"], DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE, &toy_hash).expect("r4");
        let r5 = rfc6962_merkle_root(&[b"A", b"B", b"C", b"D", b"E"], DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE, &toy_hash).expect("r5");
        let r6 = rfc6962_merkle_root(&[b"A", b"B", b"C", b"D", b"E", b"E"], DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE, &toy_hash).expect("r6");
        assert_ne!(r1, r2);
        assert_ne!(r3, r4);
        assert_ne!(r5, r6);
    }
}""")

    out["gen/rust/src/wire.rs"] = "\n".join(wire_lines).rstrip() + "\n"

    out["gen/rust/src/sigil_v1.rs"] = "\n".join(lines).rstrip() + "\n"
    return out


def generate_ts(version: str, protos: list[dict[str, Any]], abis: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    out["gen/ts/package.json"] = json.dumps({
        "name": "@sigil-protocol/sigil-spec",
        "version": version,
        "license": "Apache-2.0",
        "description": "Deterministic TypeScript proto & JSON-Schema wire bindings + Solidity ABIs for sigil-spec",
        "type": "module",
        "sideEffects": False,
        "main": "./src/index.ts",
        "types": "./src/index.ts",
        "exports": {
            ".": {
                "types": "./src/index.ts",
                "default": "./src/index.ts"
            },
            "./v1": {
                "types": "./src/sigil_v1.ts",
                "default": "./src/sigil_v1.ts"
            }
        },
        "private": True
    }, indent=2) + "\n"

    out["gen/ts/tsconfig.json"] = json.dumps({
        "compilerOptions": {
            "target": "ES2022",
            "lib": ["ES2022"],
            "types": [],
            "module": "ES2022",
            "moduleResolution": "bundler",
            "strict": True,
            "declaration": True,
            "exactOptionalPropertyTypes": True,
            "isolatedModules": True,
            "noImplicitOverride": True,
            "verbatimModuleSyntax": True,
            "noUncheckedIndexedAccess": True,
            "noUnusedLocals": True,
            "noUnusedParameters": True,
            "skipLibCheck": True
        },
        "include": ["src/**/*.ts"]
    }, indent=2) + "\n"

    ts_proto_map = {
        "uint32": "number",
        "int32": "number",
        "float": "number",
        "double": "number",
        "uint64": "bigint | number",
        "int64": "bigint | number",
        "bool": "boolean",
        "string": "string",
        "bytes": "Uint8Array | string",
    }
    ts_json_map = {
        "uint32": "number",
        "int32": "number",
        "float": "number",
        "double": "number",
        "uint64": "number",
        "int64": "number",
        "bool": "boolean",
        "string": "string",
        "bytes": "string",
        "Sha256Digest": "Sha256Hex",
        "ZkFieldElement": "FieldElementHex32",
    }
    enum_names = {e["name"] for p in protos for e in p["enums"]}

    lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        f"// DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).",
        "",
        f'export const SIGIL_SPEC_VERSION = "{version}" as const;',
        "export type Sha256Hex = string;",
        "export type FieldElementHex32 = string;",
        "",
    ]

    for p in protos:
        lines.append(f"// --- Source: {p['path']} ---")
        lines.append("")
        for e in p["enums"]:
            lines.append(f"export const {e['name']} = {{")
            for v in e["values"]:
                lines.append(f'  {v["name"]}: "{v["name"]}",')
            lines.append("} as const;")
            lines.append(f"export type {e['name']} = (typeof {e['name']})[keyof typeof {e['name']}];")
            lines.append("")
            lines.append(f"export const {e['name']}Number: Record<{e['name']}, number> = {{")
            for v in e["values"]:
                lines.append(f"  {v['name']}: {v['number']},")
            lines.append("};")
            lines.append("")

        for m in p["messages"]:
            lines.append(f"export interface {m['name']} {{")
            for f in m["fields"]:
                if f.get("oneof_index") is not None:
                    continue
                ft = f["type"]
                base_t = ts_proto_map.get(ft, ft)
                opt = "?" if (ft not in ts_proto_map and ft not in enum_names and not f["repeated"]) else ""
                arr = "readonly " if f["repeated"] else ""
                suffix = "[]" if f["repeated"] else ""
                prop = snake_to_camel(f["name"])
                lines.append(f"  readonly {prop}{opt}: {arr}{base_t}{suffix};")
            for o in m.get("oneofs", []):
                oprop = snake_to_camel(o["name"])
                variants = " | ".join(
                    f'{{ readonly case: "{snake_to_camel(vf["name"])}"; readonly value: {ts_proto_map.get(vf["type"], vf["type"])} }}'
                    for vf in o["fields"]
                )
                lines.append(f"  readonly {oprop}?: {variants};")
            lines.append("}")
            lines.append("")

            json_field_overrides: dict[tuple[str, str], tuple[str, bool]] = {
                ("TelemetryEnvelope", "payload_bytes"): ("payload_base64", True),
                ("CryptographicSignature", "signature_bytes"): ("signature_hex", False),
                ("PublicKeyMaterial", "p256_qx_be_32"): ("p256_qx_hex", True),
                ("PublicKeyMaterial", "p256_qy_be_32"): ("p256_qy_hex", True),
                ("PublicKeyMaterial", "ed25519_pk_32"): ("ed25519_pk_hex", True),
                ("PublicKeyMaterial", "rsa_spki_der"): ("rsa_spki_der_hex", True),
                ("TpmAttestationBinding", "tpms_attest_quote_bytes"): ("tpms_attest_quote_hex", True),
                ("Fido2HumanApprovalAssertion", "authenticator_data_bytes"): ("authenticator_data_hex", True),
                ("Fido2HumanApprovalAssertion", "client_data_json_bytes"): ("client_data_json_utf8", True),
                ("PublicKeyMaterial", "pqc_public_key_bytes"): ("pqc_public_key_hex", True),
                ("RulepackSignatureEnvelope", "scitt_transparency_receipt"): ("scitt_transparency_receipt_hex", True),
            }
            if m["name"] not in ("Sha256Digest", "ZkFieldElement"):
                lines.append(f"export interface {m['name']}Json {{")
                for f in m["fields"]:
                    ft = f["type"]
                    if ft in ts_json_map:
                        j_base = ts_json_map[ft]
                    elif ft in enum_names:
                        j_base = ft
                    else:
                        j_base = f"{ft}Json"
                    ov_key = (m["name"], f["name"])
                    if ov_key in json_field_overrides:
                        j_name, is_opt = json_field_overrides[ov_key]
                    else:
                        is_opt = (f.get("oneof_index") is not None) or (ft not in ts_json_map and ft not in enum_names and not f["repeated"])
                        j_name = f["name"]
                        if ft == "bytes" and not j_name.endswith(("_hex", "_base64", "_utf8")):
                            j_name = f"{j_name}_hex"
                    opt = "?" if is_opt else ""
                    arr = "readonly " if f["repeated"] else ""
                    suffix = "[]" if f["repeated"] else ""
                    lines.append(f"  readonly {j_name}{opt}: {arr}{j_base}{suffix};")
                lines.append("}")
                lines.append("")

    for abi_path, abi_obj in sorted(abis.items()):
        stem = Path(abi_path).name.replace(".abi.json", "")
        const_name = f"{stem}_ABI"
        abi_json = json.dumps(abi_obj, separators=(",", ":"))
        lines.append(f"// --- ABI Source: {abi_path} ---")
        lines.append(f"export const {const_name} = /*#__PURE__*/ {abi_json} as const;")
        lines.append("")

    lines.append("""// --- Cryptographic Domain-Separation, EIP-7951 Low-S & RFC 8785 JCS Helpers ---
export const SIGIL_DOMAINS = {
  MERKLE_LEAF: "SIGIL:V1:MERKLE_LEAF\\x00",
  MERKLE_CHAFF: "SIGIL:V1:MERKLE_CHAFF\\x00",
  MERKLE_NODE: "SIGIL:V1:MERKLE_NODE\\x01",
  ENVELOPE_SIG: "SIGIL:V1:ENVELOPE_SIG\\x00",
  GENEALOGY_NODE: "SIGIL:V1:GENEALOGY_NODE\\x00",
  EPOCH_COMMITMENT_SIG: "SIGIL:V1:EPOCH_COMMITMENT_SIG\\x00",
  OWNER_SOVEREIGNTY_SIG: "SIGIL:V1:OWNER_SOVEREIGNTY_SIG\\x00",
  VAULT_LEAF: "SIGIL:V1:VAULT_LEAF\\x00",
  VAULT_NODE: "SIGIL:V1:VAULT_NODE\\x01",
  PARAM_DRIFT_SIG: "SIGIL:V1:PARAM_DRIFT_SIG\\x00",
  RULEPACK_LEAF: "SIGIL:V1:RULEPACK_LEAF\\x00",
  RULEPACK_NODE: "SIGIL:V1:RULEPACK_NODE\\x01",
  RULEPACK_SIG: "SIGIL:V1:RULEPACK_SIG\\x00",
  ZK_NULLIFIER: "SIGIL:V1:ZK_NULLIFIER\\x00",
  ZK_PROOF_SIG: "SIGIL:V1:ZK_PROOF_SIG\\x00",
  GUILD_BID_SIG: "SIGIL:V1:GUILD_BID_SIG\\x00",
  GUARDIAN_RECOVERY: "SIGIL:V1:GUARDIAN_RECOVERY\\x00",
  CARFAX_TRANSFER: "SIGIL:V1:CARFAX_TRANSFER\\x00",
  EDGE_REFLEX_SIG: "SIGIL:V1:EDGE_REFLEX_SIG\\x00",
  CMM_INSPECTION_SIG: "SIGIL:V1:CMM_INSPECTION_SIG\\x00",
  FIDO2_MCP_HITL: "SIGIL:V1:FIDO2_MCP_HITL\\x00",
  EDGE_OTA_RELEASE: "SIGIL:V1:EDGE_OTA_RELEASE\\x00",
  BRIDGE_FRAME_SIG: "SIGIL:V1:BRIDGE_FRAME_SIG\\x00",
  ORACLE_ATTEST_SIG: "SIGIL:V1:ORACLE_ATTEST_SIG\\x00",
  DPP_VC_SIG: "SIGIL:V1:DPP_VC_SIG\\x00",
  OWNER_GRANT_SIG: "SIGIL:V1:OWNER_GRANT_SIG\\x00",
  OWNER_REVOCATION_SIG: "SIGIL:V1:OWNER_REVOCATION_SIG\\x00",
  DEAD_TPM_REPLACEMENT_SIG: "SIGIL:V1:DEAD_TPM_REPLACEMENT_SIG\\x00",
  DEAD_TPM_OWNER_SIG: "SIGIL:V1:DEAD_TPM_OWNER_SIG\\x00",
  AS9102_APPROVER_SIG: "SIGIL:V1:AS9102_APPROVER_SIG\\x00",
  AS9102_REVIEWER_SIG: "SIGIL:V1:AS9102_REVIEWER_SIG\\x00",
  RULEPACK_ATTEST_SIG: "SIGIL:V1:RULEPACK_ATTEST_SIG\\x00",
  CARFAX_SELLER_SIG: "SIGIL:V1:CARFAX_SELLER_SIG\\x00",
  CARFAX_BUYER_SIG: "SIGIL:V1:CARFAX_BUYER_SIG\\x00",
  OTA_PRIMARY_SIG: "SIGIL:V1:OTA_PRIMARY_SIG\\x00",
  OTA_COSIGNER_SIG: "SIGIL:V1:OTA_COSIGNER_SIG\\x00",
  PK_FP_P256: "SIGIL:V1:PK_FP_P256\\x00",
  PK_FP_ED25519: "SIGIL:V1:PK_FP_ED25519\\x00",
  PK_FP_RSAPSS: "SIGIL:V1:PK_FP_RSAPSS\\x00",
  TPM_QUOTE_NONCE: "SIGIL:V1:TPM_QUOTE_NONCE\\x00",
} as const;

export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
export const P256_HALF_ORDER = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8n;

export function canonicalizeF64(val: number): number {
  if (!Number.isFinite(val)) {
    throw new RangeError("Non-finite IEEE-754 float prohibited in sigil.v1");
  }
  return Object.is(val, -0) ? 0 : val;
}

export function assertSafeUint64(val: number): number {
  if (!Number.isSafeInteger(val) || val < 0) {
    throw new RangeError("SafeUint64 must be an integer in [0, 9007199254740991]");
  }
  return val;
}

export const P256_FIELD_PRIME = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
export const P256_CURVE_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const ED25519_L_ORDER = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;

const HEX_64_RE = /^[0-9a-f]{64}$/;
const HEX_128_RE = /^[0-9a-f]{128}$/;
const ED25519_NONCANON_Y_RE = /^(?:e[d-f]|f[0-9a-f])f{60}[7f]f$/;

export function isCanonicalP256LowSHex(sigHex: string): boolean {
  if (sigHex.length !== 128 || !HEX_128_RE.test(sigHex)) return false;
  const r = BigInt("0x" + sigHex.slice(0, 64));
  const s = BigInt("0x" + sigHex.slice(64, 128));
  return r >= 1n && r < P256_ORDER && s >= 1n && s <= P256_HALF_ORDER;
}

export function isCanonicalEd25519Hex(sigHex: string): boolean {
  if (sigHex.length !== 128 || !HEX_128_RE.test(sigHex)) return false;
  let sBeHex = "";
  for (let i = 126; i >= 64; i -= 2) {
    sBeHex += sigHex.slice(i, i + 2);
  }
  const sLe = BigInt("0x" + sBeHex);
  return sLe >= 0n && sLe < ED25519_L_ORDER;
}

const ED25519_SMALL_ORDER_TORSION_HEX = new Set<string>([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]);

export function isValidEd25519PublicKeyHex(pkHex: string): boolean {
  if (pkHex.length !== 64 || !HEX_64_RE.test(pkHex)) return false;
  if (ED25519_NONCANON_Y_RE.test(pkHex)) return false;
  return !ED25519_SMALL_ORDER_TORSION_HEX.has(pkHex);
}

export function isValidP256PublicKeyPoint(qxHex: string, qyHex: string): boolean {
  if (qxHex.length !== 64 || qyHex.length !== 64) return false;
  if (!HEX_64_RE.test(qxHex) || !HEX_64_RE.test(qyHex)) return false;
  const qx = BigInt("0x" + qxHex);
  const qy = BigInt("0x" + qyHex);
  if (qx <= 0n || qx >= P256_FIELD_PRIME || qy <= 0n || qy >= P256_FIELD_PRIME) return false;
  const lhs = (qy * qy) % P256_FIELD_PRIME;
  const x3 = (((qx * qx) % P256_FIELD_PRIME) * qx) % P256_FIELD_PRIME;
  const rhs = (x3 - (3n * qx) + P256_CURVE_B + (3n * P256_FIELD_PRIME)) % P256_FIELD_PRIME;
  return lhs === rhs;
}

export function assertNoLoneSurrogates(s: string): void {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const nxt = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (nxt < 0xdc00 || nxt > 0xdfff) {
        throw new RangeError("Lone high UTF-16 surrogate prohibited in RFC 8785 JCS");
      }
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new RangeError("Lone low UTF-16 surrogate prohibited in RFC 8785 JCS");
    }
  }
}

export function jcsCanonicalize(val: unknown, depth = 0): string {
  if (depth > 64) {
    throw new RangeError("JSON nesting depth exceeded safe RFC 8785 limit (64)");
  }
  if (val === null) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "bigint") {
    if (val < -9007199254740991n || val > 9007199254740991n) {
      throw new RangeError("BigInt exceeds RFC 8785 53-bit safe integer range");
    }
    return val === 0n ? "0" : val.toString(10);
  }
  if (typeof val === "number") {
    const f = canonicalizeF64(val);
    return JSON.stringify(f);
  }
  if (typeof val === "string") {
    assertNoLoneSurrogates(val);
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    const parts: string[] = [];
    for (let i = 0; i < val.length; i++) {
      if (!(i in val) || val[i] === undefined) {
        throw new TypeError("Sparse array hole or undefined element prohibited in strict RFC 8785 JCS");
      }
      parts.push(jcsCanonicalize(val[i], depth + 1));
    }
    return "[" + parts.join(",") + "]";
  }
  if (typeof val === "object") {
    const proto = Object.getPrototypeOf(val);
    if (proto !== null && proto !== Object.prototype) {
      throw new TypeError("Non-plain object prototype prohibited in RFC 8785 JCS serializer");
    }
    const rec = val as Record<string, unknown>;
    const rawKeys = Object.keys(rec);
    for (const k of rawKeys) {
      if (rec[k] === undefined) {
        throw new TypeError("Undefined property value prohibited in strict RFC 8785 JCS input");
      }
      assertNoLoneSurrogates(k);
    }
    const keys = rawKeys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcsCanonicalize(rec[k], depth + 1)).join(",") + "}";
  }
  throw new TypeError("Unsupported value in RFC 8785 JCS serializer");
}

export function rfc6962MerkleRoot(
  leaves: readonly Uint8Array[],
  leafDomain: Uint8Array,
  nodeDomain: Uint8Array,
  sha256Fn: (data: Uint8Array) => Uint8Array,
): Uint8Array {
  if (leaves.length === 0) {
    throw new RangeError("RFC 6962 Merkle tree requires at least 1 leaf");
  }
  const concat2 = (a: Uint8Array, b: Uint8Array): Uint8Array => {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  };
  const concat3 = (a: Uint8Array, b: Uint8Array, c: Uint8Array): Uint8Array => {
    const out = new Uint8Array(a.length + b.length + c.length);
    out.set(a, 0);
    out.set(b, a.length);
    out.set(c, a.length + b.length);
    return out;
  };
  const mth = (start: number, end: number): Uint8Array => {
    const n = end - start;
    if (n === 1) {
      const leaf = leaves[start];
      if (leaf === undefined) {
        throw new RangeError("RFC 6962 Merkle leaf index out of bounds");
      }
      return sha256Fn(concat2(leafDomain, leaf));
    }
    let k = 1;
    while (k * 2 < n) k *= 2;
    return sha256Fn(concat3(nodeDomain, mth(start, start + k), mth(start + k, end)));
  };
  return mth(0, leaves.length);
}
""")

    out["gen/ts/src/sigil_v1.ts"] = "\n".join(lines).rstrip() + "\n"
    out["gen/ts/src/index.ts"] = (
        "// SPDX-License-Identifier: Apache-2.0\n"
        "// DO NOT EDIT — Deterministically generated by scripts/codegen.py.\n\n"
        'export * from "./sigil_v1";\n'
    )
    return out


def generate_python(version: str, protos: list[dict[str, Any]], abis: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    pep440_ver = version.replace("-alpha.", "a").replace("-beta.", "b").replace("-rc.", "rc")
    out["gen/python/pyproject.toml"] = (
        "# SPDX-License-Identifier: Apache-2.0\n"
        f"# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version})\n\n"
        "[build-system]\n"
        'requires = ["setuptools>=77.0.3"]\n'
        'build-backend = "setuptools.build_meta"\n\n'
        "[project]\n"
        'name = "sigil-spec"\n'
        f'version = "{pep440_ver}"\n'
        'description = "Deterministic Python types, Protobuf v3 descriptors, and ABIs for sigil-spec Layer 0"\n'
        'license = "Apache-2.0"\n'
        'requires-python = ">=3.10"\n'
        "dependencies = [\n"
        '  "protobuf>=4.25.0",\n'
        "]\n"
    )

    out["gen/python/sigil_spec/__init__.py"] = (
        "# SPDX-License-Identifier: Apache-2.0\n"
        f'__version__ = "{version}"\n'
    )

    out["gen/python/sigil_spec/v1/__init__.py"] = (
        "# SPDX-License-Identifier: Apache-2.0\n"
        "from .types import *  # noqa: F401,F403\n"
    )

    py_map = {
        "uint32": ("int", "0"),
        "uint64": ("int", "0"),
        "int32": ("int", "0"),
        "int64": ("int", "0"),
        "bool": ("bool", "False"),
        "float": ("float", "0.0"),
        "double": ("float", "0.0"),
        "string": ("str", '""'),
        "bytes": ("bytes", 'b""'),
    }
    pb_type_const = {
        "double": 1,
        "float": 2,
        "int64": 3,
        "uint64": 4,
        "int32": 5,
        "bool": 8,
        "string": 9,
        "message": 11,
        "bytes": 12,
        "uint32": 13,
        "enum": 14,
    }
    enum_defaults = {e["name"]: f"{e['name']}.{e['values'][0]['name']}" for p in protos for e in p["enums"]}
    enum_names = set(enum_defaults.keys())

    lines = [
        "# SPDX-License-Identifier: Apache-2.0",
        f"# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).",
        "",
        "from __future__ import annotations",
        "",
        "from dataclasses import dataclass, field",
        "from enum import IntEnum",
        "from typing import Any",
        "",
        f'SIGIL_SPEC_VERSION: str = "{version}"',
        "",
    ]

    for p in protos:
        lines.append(f"# --- Source: {p['path']} ---")
        lines.append("")
        for e in p["enums"]:
            lines.append(f"class {e['name']}(IntEnum):")
            for v in e["values"]:
                lines.append(f"    {v['name']} = {v['number']}")
            lines.append("")

        for m in p["messages"]:
            lines.append("@dataclass(slots=True)")
            lines.append(f"class {m['name']}:")
            if not m["fields"]:
                lines.append("    pass")
            for f in m["fields"]:
                ft = f["type"]
                if f["repeated"]:
                    inner_t = py_map[ft][0] if ft in py_map else ft
                    lines.append(f"    {f['name']}: list[{inner_t}] = field(default_factory=list)")
                elif ft in py_map and f.get("oneof_index") is None:
                    t_str, d_str = py_map[ft]
                    lines.append(f"    {f['name']}: {t_str} = {d_str}")
                elif ft in enum_names and f.get("oneof_index") is None:
                    lines.append(f"    {f['name']}: {ft} = {enum_defaults[ft]}")
                else:
                    base_py = py_map[ft][0] if ft in py_map else ft
                    lines.append(f"    {f['name']}: {base_py} | None = None")
            lines.append("")

    abis_dict = {Path(k).name.replace(".abi.json", ""): v for k, v in sorted(abis.items())}
    compact_abis_json = json.dumps(abis_dict, separators=(",", ":"))
    compact_protos = [
        [
            fs["path"],
            fs["package"],
            fs["imports"],
            [[e["name"], [[v["name"], v["number"]] for v in e["values"]]] for e in fs["enums"]],
            [
                [
                    m["name"],
                    [o["name"] for o in m.get("oneofs", [])],
                    [
                        [1 if f["repeated"] else 0, f["type"], f["name"], f["number"], -1 if f["oneof_index"] is None else f["oneof_index"]]
                        for f in m["fields"]
                    ],
                ]
                for m in fs["messages"]
            ],
        ]
        for fs in protos
    ]
    compact_protos_json = json.dumps(compact_protos, separators=(",", ":"))
    lines.extend([
        "import hashlib as _hashlib",
        "import json as _j",
        "import math as _math",
        "import re as _re",
        "",
        "def _unpack_proto_ast_specs(raw_rows: list[Any]) -> list[dict[str, Any]]:",
        "    out_specs: list[dict[str, Any]] = []",
        "    for p_path, pkg, imps, enums, msgs in raw_rows:",
        "        m_list: list[dict[str, Any]] = []",
        "        for mname, onames, flds in msgs:",
        "            f_dicts = [",
        '                {"repeated": bool(rep), "type": ft, "name": fn, "number": fnum, "oneof_index": None if oi < 0 else oi}',
        "                for rep, ft, fn, fnum, oi in flds",
        "            ]",
        "            o_dicts = [",
        '                {"name": oname, "fields": [fd for fd in f_dicts if fd["oneof_index"] == oidx]}',
        "                for oidx, oname in enumerate(onames)",
        "            ]",
        '            m_list.append({"name": mname, "fields": f_dicts, "oneofs": o_dicts})',
        "        out_specs.append({",
        '            "path": p_path,',
        '            "package": pkg,',
        '            "imports": imps,',
        '            "enums": [{"name": en, "values": [{"name": vn, "number": vnum} for vn, vnum in evals]} for en, evals in enums],',
        '            "messages": m_list,',
        "        })",
        "    return out_specs",
        "",
        f"SOLIDITY_ABIS: dict[str, Any] = _j.loads({compact_abis_json!r})",
        "",
        f"PROTO_AST_SPECS: list[dict[str, Any]] = _unpack_proto_ast_specs(_j.loads({compact_protos_json!r}))",
        "",
        "_PROTOBUF_CLASSES_CACHE: dict[str, Any] | None = None",
        "",
        "def build_protobuf_classes() -> dict[str, Any]:",
        "    global _PROTOBUF_CLASSES_CACHE",
        "    if _PROTOBUF_CLASSES_CACHE is not None:",
        "        return dict(_PROTOBUF_CLASSES_CACHE)",
        "    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory",
        "",
        "    pool = descriptor_pool.DescriptorPool()",
        f"    pb_types = {pb_type_const!r}",
        f"    known_enums = {sorted(enum_names)!r}",
        "    for fspec in PROTO_AST_SPECS:",
        "        fdp = descriptor_pb2.FileDescriptorProto()",
        '        fdp.name = fspec["path"].replace("proto/", "", 1)',
        '        fdp.package = fspec["package"]',
        '        fdp.syntax = "proto3"',
        '        for imp in fspec["imports"]:',
        "            fdp.dependency.append(imp)",
        '        for espec in fspec["enums"]:',
        "            edp = fdp.enum_type.add()",
        '            edp.name = espec["name"]',
        '            for vspec in espec["values"]:',
        "                vdp = edp.value.add()",
        '                vdp.name = vspec["name"]',
        '                vdp.number = vspec["number"]',
        '        for mspec in fspec["messages"]:',
        "            mdp = fdp.message_type.add()",
        '            mdp.name = mspec["name"]',
        '            for ospec in mspec.get("oneofs", []):',
        "                odp = mdp.oneof_decl.add()",
        '                odp.name = ospec["name"]',
        '            for fld in mspec["fields"]:',
        "                fp = mdp.field.add()",
        '                fp.name = fld["name"]',
        '                fp.number = fld["number"]',
        "                fp.label = (",
        "                    descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED",
        '                    if fld["repeated"]',
        "                    else descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL",
        "                )",
        '                ft = fld["type"]',
        "                if ft in pb_types:",
        "                    fp.type = pb_types[ft]",
        "                elif ft in known_enums:",
        '                    fp.type = pb_types["enum"]',
        "                    fp.type_name = f\".{fspec['package']}.{ft}\"",
        "                else:",
        '                    fp.type = pb_types["message"]',
        "                    fp.type_name = f\".{fspec['package']}.{ft}\"",
        '                if fld.get("oneof_index") is not None:',
        '                    fp.oneof_index = fld["oneof_index"]',
        "        pool.Add(fdp)",
        "    classes: dict[str, Any] = {}",
        "    for fspec in PROTO_AST_SPECS:",
        '        for mspec in fspec["messages"]:',
        "            desc = pool.FindMessageTypeByName(f\"{fspec['package']}.{mspec['name']}\")",
        '            classes[mspec["name"]] = message_factory.GetMessageClass(desc)',
        "    _PROTOBUF_CLASSES_CACHE = classes",
        "    return dict(classes)",
    ])

    lines.append("""
DOMAIN_MERKLE_LEAF: bytes = b"SIGIL:V1:MERKLE_LEAF\\x00"
DOMAIN_MERKLE_CHAFF: bytes = b"SIGIL:V1:MERKLE_CHAFF\\x00"
DOMAIN_MERKLE_NODE: bytes = b"SIGIL:V1:MERKLE_NODE\\x01"
DOMAIN_ENVELOPE_SIG: bytes = b"SIGIL:V1:ENVELOPE_SIG\\x00"
DOMAIN_GENEALOGY_NODE: bytes = b"SIGIL:V1:GENEALOGY_NODE\\x00"
DOMAIN_EPOCH_COMMITMENT_SIG: bytes = b"SIGIL:V1:EPOCH_COMMITMENT_SIG\\x00"
DOMAIN_OWNER_SOVEREIGNTY_SIG: bytes = b"SIGIL:V1:OWNER_SOVEREIGNTY_SIG\\x00"
DOMAIN_VAULT_LEAF: bytes = b"SIGIL:V1:VAULT_LEAF\\x00"
DOMAIN_VAULT_NODE: bytes = b"SIGIL:V1:VAULT_NODE\\x01"
DOMAIN_PARAM_DRIFT_SIG: bytes = b"SIGIL:V1:PARAM_DRIFT_SIG\\x00"
DOMAIN_RULEPACK_LEAF: bytes = b"SIGIL:V1:RULEPACK_LEAF\\x00"
DOMAIN_RULEPACK_NODE: bytes = b"SIGIL:V1:RULEPACK_NODE\\x01"
DOMAIN_RULEPACK_SIG: bytes = b"SIGIL:V1:RULEPACK_SIG\\x00"
DOMAIN_ZK_NULLIFIER: bytes = b"SIGIL:V1:ZK_NULLIFIER\\x00"
DOMAIN_ZK_PROOF_SIG: bytes = b"SIGIL:V1:ZK_PROOF_SIG\\x00"
DOMAIN_GUILD_BID_SIG: bytes = b"SIGIL:V1:GUILD_BID_SIG\\x00"
DOMAIN_GUARDIAN_RECOVERY: bytes = b"SIGIL:V1:GUARDIAN_RECOVERY\\x00"
DOMAIN_CARFAX_TRANSFER: bytes = b"SIGIL:V1:CARFAX_TRANSFER\\x00"
DOMAIN_EDGE_REFLEX_SIG: bytes = b"SIGIL:V1:EDGE_REFLEX_SIG\\x00"
DOMAIN_CMM_INSPECTION_SIG: bytes = b"SIGIL:V1:CMM_INSPECTION_SIG\\x00"
DOMAIN_FIDO2_MCP_HITL: bytes = b"SIGIL:V1:FIDO2_MCP_HITL\\x00"
DOMAIN_EDGE_OTA_RELEASE: bytes = b"SIGIL:V1:EDGE_OTA_RELEASE\\x00"
DOMAIN_BRIDGE_FRAME_SIG: bytes = b"SIGIL:V1:BRIDGE_FRAME_SIG\\x00"
DOMAIN_ORACLE_ATTEST_SIG: bytes = b"SIGIL:V1:ORACLE_ATTEST_SIG\\x00"
DOMAIN_DPP_VC_SIG: bytes = b"SIGIL:V1:DPP_VC_SIG\\x00"
DOMAIN_OWNER_GRANT_SIG: bytes = b"SIGIL:V1:OWNER_GRANT_SIG\\x00"
DOMAIN_OWNER_REVOCATION_SIG: bytes = b"SIGIL:V1:OWNER_REVOCATION_SIG\\x00"
DOMAIN_DEAD_TPM_REPLACEMENT_SIG: bytes = b"SIGIL:V1:DEAD_TPM_REPLACEMENT_SIG\\x00"
DOMAIN_DEAD_TPM_OWNER_SIG: bytes = b"SIGIL:V1:DEAD_TPM_OWNER_SIG\\x00"
DOMAIN_AS9102_APPROVER_SIG: bytes = b"SIGIL:V1:AS9102_APPROVER_SIG\\x00"
DOMAIN_AS9102_REVIEWER_SIG: bytes = b"SIGIL:V1:AS9102_REVIEWER_SIG\\x00"
DOMAIN_RULEPACK_ATTEST_SIG: bytes = b"SIGIL:V1:RULEPACK_ATTEST_SIG\\x00"
DOMAIN_CARFAX_SELLER_SIG: bytes = b"SIGIL:V1:CARFAX_SELLER_SIG\\x00"
DOMAIN_CARFAX_BUYER_SIG: bytes = b"SIGIL:V1:CARFAX_BUYER_SIG\\x00"
DOMAIN_OTA_PRIMARY_SIG: bytes = b"SIGIL:V1:OTA_PRIMARY_SIG\\x00"
DOMAIN_OTA_COSIGNER_SIG: bytes = b"SIGIL:V1:OTA_COSIGNER_SIG\\x00"
DOMAIN_PK_FP_P256: bytes = b"SIGIL:V1:PK_FP_P256\\x00"
DOMAIN_PK_FP_ED25519: bytes = b"SIGIL:V1:PK_FP_ED25519\\x00"
DOMAIN_PK_FP_RSAPSS: bytes = b"SIGIL:V1:PK_FP_RSAPSS\\x00"
DOMAIN_TPM_QUOTE_NONCE: bytes = b"SIGIL:V1:TPM_QUOTE_NONCE\\x00"

P256_FIELD_PRIME: int = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_CURVE_B: int = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_ORDER: int = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_ORDER: int = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8
ED25519_L_ORDER: int = (1 << 252) + 27742317777372353535851937790883648493
BN254_FR_MODULUS: int = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001
PALLAS_FP_MODULUS: int = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001


def canonicalize_f64(val: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not _math.isfinite(float(val)):
        raise ValueError(f"Non-finite IEEE-754 float prohibited in sigil.v1: {val!r}")
    fval = float(val)
    return 0.0 if fval == 0.0 else fval


_HEX128_LOWER_RE = _re.compile(r"\\A[0-9a-f]{128}\\Z")
_HEX64_LOWER_RE = _re.compile(r"\\A[0-9a-f]{64}\\Z")
_ED25519_NONCANON_Y_RE = _re.compile(r"\\A(?:e[d-f]|f[0-9a-f])f{60}[7f]f\\Z")


def is_canonical_p256_low_s_hex(sig_hex: str) -> bool:
    if not isinstance(sig_hex, str) or len(sig_hex) != 128 or _HEX128_LOWER_RE.match(sig_hex) is None:
        return False
    r = int(sig_hex[:64], 16)
    s = int(sig_hex[64:], 16)
    return 1 <= r < P256_ORDER and 1 <= s <= P256_HALF_ORDER


def is_canonical_ed25519_hex(sig_hex: str) -> bool:
    if not isinstance(sig_hex, str) or len(sig_hex) != 128 or _HEX128_LOWER_RE.match(sig_hex) is None:
        return False
    s_le = int.from_bytes(bytes.fromhex(sig_hex[64:]), "little")
    return 0 <= s_le < ED25519_L_ORDER


ED25519_SMALL_ORDER_TORSION_HEX: frozenset[str] = frozenset({
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
})


def is_valid_ed25519_public_key_hex(pk_hex: str) -> bool:
    if not isinstance(pk_hex, str) or len(pk_hex) != 64 or _HEX64_LOWER_RE.match(pk_hex) is None:
        return False
    if _ED25519_NONCANON_Y_RE.match(pk_hex) is not None:
        return False
    return pk_hex not in ED25519_SMALL_ORDER_TORSION_HEX


def is_valid_p256_public_key_point(qx: int, qy: int) -> bool:
    if not (0 < qx < P256_FIELD_PRIME and 0 < qy < P256_FIELD_PRIME):
        return False
    lhs = (qy * qy) % P256_FIELD_PRIME
    rhs = (pow(qx, 3, P256_FIELD_PRIME) - 3 * qx + P256_CURVE_B) % P256_FIELD_PRIME
    return lhs == rhs


def format_rfc8785_float(val: float) -> str:
    f = canonicalize_f64(val)
    if f == 0.0:
        return "0"
    sign = "-" if f < 0.0 else ""
    s_repr = repr(abs(f)).lower()
    mant_str, exp_10 = (s_repr.split("e", 1)[0], int(s_repr.split("e", 1)[1])) if "e" in s_repr else (s_repr, 0)
    if "." in mant_str:
        ip, fp = mant_str.split(".", 1)
        digits, dec_shift = ip + fp, len(fp)
    else:
        digits, dec_shift = mant_str, 0
    p10 = exp_10 - dec_shift
    digits = digits.lstrip("0")
    while len(digits) > 1 and digits.endswith("0"):
        digits = digits[:-1]
        p10 += 1
    k = len(digits)
    n = p10 + k
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n < k:
        body = digits[:n] + "." + digits[n:]
    elif -5 <= n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        mant = digits[0] if k == 1 else (digits[0] + "." + digits[1:])
        e_val = n - 1
        body = f"{mant}e{'+' if e_val > 0 else '-'}{abs(e_val)}"
    return sign + body


_JCS_SAFE_ASCII_RE = _re.compile(r"\\A[\\x20-\\x21\\x23-\\x5b\\x5d-\\x7e]*\\Z")


def _assert_no_lone_surrogates(s: str) -> None:
    if not s.isascii():
        try:
            s.encode("utf-16-be")
        except UnicodeEncodeError as exc:
            raise ValueError("Lone UTF-16 surrogate prohibited in RFC 8785 JCS") from exc


def _jcs_quote_str(s: str) -> str:
    if s.isascii():
        if _JCS_SAFE_ASCII_RE.match(s) is not None:
            return f'"{s}"'
        return _j.dumps(s, ensure_ascii=False)
    try:
        s.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise ValueError("Lone UTF-16 surrogate prohibited in RFC 8785 JCS") from exc
    return _j.dumps(s, ensure_ascii=False)


def _jcs_u16_key(k: str) -> bytes:
    if not isinstance(k, str):
        raise TypeError(f"Unsupported JCS object key type: {type(k)}")
    try:
        return k.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise ValueError("Lone UTF-16 surrogate prohibited in RFC 8785 JCS") from exc


def jcs_canonicalize_str(val: Any, _depth: int = 0) -> str:
    if _depth > 64:
        raise ValueError("JSON nesting depth exceeded safe RFC 8785 limit (64)")
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        if -9007199254740991 <= val <= 9007199254740991:
            return str(val)
        if abs(val) < 10**21 and int(float(val)) == val:
            return format_rfc8785_float(float(val))
        raise ValueError("Integer exceeds RFC 8785 safe range")
    if isinstance(val, float):
        return format_rfc8785_float(val)
    if isinstance(val, str):
        return _jcs_quote_str(val)
    if isinstance(val, list):
        return "[" + ",".join(jcs_canonicalize_str(x, _depth + 1) for x in val) + "]"
    if isinstance(val, dict):
        if all(isinstance(k, str) and k.isascii() for k in val):
            sorted_keys = sorted(val)
        else:
            sorted_keys = sorted(val, key=_jcs_u16_key)
        return "{" + ",".join(f"{_jcs_quote_str(k)}:{jcs_canonicalize_str(val[k], _depth + 1)}" for k in sorted_keys) + "}"
    raise TypeError(f"Unsupported JCS type: {type(val)}")


def rfc6962_merkle_root(leaves: list[bytes], leaf_domain: bytes, node_domain: bytes) -> bytes:
    if not leaves:
        raise ValueError("RFC 6962 Merkle tree requires at least 1 leaf")

    def _mth(seq: list[bytes]) -> bytes:
        n = len(seq)
        if n == 1:
            return _hashlib.sha256(leaf_domain + seq[0]).digest()
        k = 1 << ((n - 1).bit_length() - 1)
        return _hashlib.sha256(node_domain + _mth(seq[:k]) + _mth(seq[k:])).digest()

    return _mth(leaves)
""")

    out["gen/python/sigil_spec/v1/types.py"] = "\n".join(lines).rstrip() + "\n"
    return out


SOL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
SOL_TYPE_RE = re.compile(r"^(?:address|bool|bytes(?:[1-9]|[12][0-9]|3[0-2])?|string|u?int(?:8|16|32|64|128|256)?)(?:\[\])?$")


def assert_safe_sol_ident(val: str, ctx: str) -> str:
    if not SOL_IDENT_RE.fullmatch(val):
        raise ValueError(f"Unsafe Solidity identifier `{val}` in {ctx}")
    return val


def assert_safe_sol_type(val: str, ctx: str) -> str:
    if not SOL_TYPE_RE.fullmatch(val):
        raise ValueError(f"Unsafe Solidity type `{val}` in {ctx}")
    return val


def sol_param_decl(param: dict[str, Any], is_interface_fn: bool = True) -> str:
    t = assert_safe_sol_type(param["type"], "param.type")
    name = assert_safe_sol_ident(param["name"], "param.name") if param.get("name") else "" 
    needs_loc = is_interface_fn and (t in ("bytes", "string") or t.endswith("[]"))
    loc = " calldata" if needs_loc else ""
    return f"{t}{loc} {name}".strip()


def generate_solidity(version: str, protos: list[dict[str, Any]], abis: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    type_lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        f"// DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).",
        "pragma solidity ^0.8.24;",
        "",
        "/// @title SigilTypesV1",
        "/// @notice Canonical Layer 0 Solidity enums synchronized with proto/sigil/v1/*.proto.",
        "/// @custom:security-contact security@sigilprotocol.org",
        "library SigilTypesV1 {",
        "    uint256 internal constant P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;",
        "    uint256 internal constant P256_HALF_ORDER = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;",
        "    uint256 internal constant BN254_FR_MODULUS = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001;",
        "    uint32 internal constant MIN_GUILD_K_ANONYMITY = 5;",
        "    uint32 internal constant MIN_RECOVERY_TIMELOCK_S = 86400;",
        "",
    ]
    for p in protos:
        for e in p["enums"]:
            type_lines.append(f"    enum {e['name']} {{")
            for idx, v in enumerate(e["values"]):
                v_sol = enum_variant_clean(e["name"], v["name"])
                comma = "," if idx < len(e["values"]) - 1 else ""
                type_lines.append(f"        {v_sol}{comma}")
            type_lines.append("    }")
            type_lines.append("")
    if type_lines[-1] == "":
        type_lines.pop()
    type_lines.append("}")
    out["gen/solidity/SigilTypesV1.sol"] = "\n".join(type_lines) + "\n"

    for abi_path, items in sorted(abis.items()):
        iface_name = assert_safe_sol_ident(Path(abi_path).name.replace(".abi.json", ""), f"{abi_path}:interface")
        ilines = [
            "// SPDX-License-Identifier: Apache-2.0",
            f"// DO NOT EDIT — Deterministically generated from {abi_path} (sigil-spec {version}).",
            "pragma solidity ^0.8.24;",
            "",
            f"/// @title {iface_name}",
            "/// @custom:security-contact security@sigilprotocol.org",
            f"interface {iface_name} {{",
        ]
        for entry in items:
            etype = entry["type"]
            assert_safe_sol_ident(entry["name"], f"{abi_path}:{etype}")
            if etype == "event":
                eparams = []
                for inp in entry.get("inputs", []):
                    pt = assert_safe_sol_type(inp["type"], f"{abi_path}:event:{entry['name']}.type")
                    pn = assert_safe_sol_ident(inp["name"], f"{abi_path}:event:{entry['name']}.name") if inp.get("name") else ""
                    idx_kw = " indexed" if inp.get("indexed") else ""
                    eparams.append(f"{pt}{idx_kw} {pn}".strip())
                ilines.append(f"    event {entry['name']}({', '.join(eparams)});")
            elif etype == "error":
                err_params = []
                for inp in entry.get("inputs", []):
                    pt = assert_safe_sol_type(inp["type"], f"{abi_path}:error:{entry['name']}.type")
                    pn = assert_safe_sol_ident(inp["name"], f"{abi_path}:error:{entry['name']}.name") if inp.get("name") else ""
                    err_params.append(f"{pt} {pn}".strip())
                ilines.append(f"    error {entry['name']}({', '.join(err_params)});")
            elif etype == "function":
                in_decls = [sol_param_decl(inp, True) for inp in entry.get("inputs", [])]
                mut = entry.get("stateMutability", "nonpayable")
                mut_str = f" {mut}" if mut in ("view", "pure", "payable") else ""
                outs = entry.get("outputs", [])
                if outs:
                    out_decls = []
                    for o in outs:
                        ot = assert_safe_sol_type(o["type"], f"{abi_path}:output:{entry['name']}.type")
                        loc = " memory" if (ot in ("bytes", "string") or ot.endswith("[]")) else ""
                        out_ctx = abi_path + ":output:" + entry["name"] + ".name"
                        oname = (" " + assert_safe_sol_ident(o["name"], out_ctx)) if o.get("name") else ""
                        out_decls.append(f"{ot}{loc}{oname}")
                    ret_str = f" returns ({', '.join(out_decls)})"
                else:
                    ret_str = ""
                ilines.append(f"    function {entry['name']}({', '.join(in_decls)}) external{mut_str}{ret_str};")
        ilines.append("}")
        out[f"gen/solidity/{iface_name}.sol"] = "\n".join(ilines) + "\n"

    return out


def generate_rego(version: str, protos: list[dict[str, Any]]) -> dict[str, str]:
    enum_lookup: dict[str, list[str]] = {}
    for p in protos:
        for e in p["enums"]:
            enum_lookup[e["name"]] = [v["name"] for v in e["values"] if v["number"] != 0]

    def _rego_set(items: list[str]) -> str:
        return "{\n" + ",\n".join(f'  "{x}"' for x in items) + ",\n}"
    kinds = _rego_set(enum_lookup.get("EnvelopePayloadKind", []))
    modes = _rego_set(enum_lookup.get("DeploymentMode", []))
    archetypes = _rego_set(enum_lookup.get("ProcessArchetype", []))

    crypto_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).
# Pure OPA v1.x Cryptographic Primitives: EIP-7951 low-S, Ed25519, RSA-PSS & Exact BN254/Pallas Bounds (AUD-11).

package sigil.v1.crypto_primitives

p256_zero_hex := "0000000000000000000000000000000000000000000000000000000000000000"
p256_order_hex := "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
p256_half_order_hex := "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"
bn254_modulus_hex := "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
pallas_modulus_hex := "40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001"

has_field(obj, field_name) if {{
  is_object(obj)
  is_string(field_name)
  val := obj[field_name]
  val == val
}}

is_hex64(s) if {{
  is_string(s)
  count(s) == 64
  regex.match("^[0-9a-f]{{64}}$", s)
}}

is_hex128(s) if {{
  is_string(s)
  count(s) == 128
  regex.match("^[0-9a-f]{{128}}$", s)
}}

valid_p256_low_s_pair(r_hex, s_hex) if {{
  r_hex > p256_zero_hex
  r_hex < p256_order_hex
  s_hex > p256_zero_hex
  s_hex <= p256_half_order_hex
}}

valid_canonical_signature(sig) if {{
  sig.scheme == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951"
  is_hex64(sig.signer_key_fingerprint)
  is_hex128(sig.signature_hex)
  valid_p256_low_s_pair(substring(sig.signature_hex, 0, 64), substring(sig.signature_hex, 64, 64))
}}

ed25519_l_order_be_hex := "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"

reverse_hex32_bytes(h) := concat("", [substring(h, 62 - (i * 2), 2) | is_string(h); count(h) >= 64; some i in numbers.range(0, 31)])

valid_canonical_signature(sig) if {{
  sig.scheme == "SIGNATURE_SCHEME_ED25519"
  is_hex64(sig.signer_key_fingerprint)
  is_hex128(sig.signature_hex)
  s_le_hex := substring(sig.signature_hex, 64, 64)
  reverse_hex32_bytes(s_le_hex) < ed25519_l_order_be_hex
}}

rsa_pss_hex_lengths := {{512, 768, 1024}}

valid_canonical_signature(sig) if {{
  sig.scheme == "SIGNATURE_SCHEME_TPM2_RSAPSS"
  is_hex64(sig.signer_key_fingerprint)
  is_string(sig.signature_hex)
  count(sig.signature_hex) in rsa_pss_hex_lengths
  regex.match("^[0-9a-f]+$", sig.signature_hex)
}}

valid_canonical_signature(sig) if {{
  sig.scheme == "SIGNATURE_SCHEME_ML_DSA_65_FIPS204"
  is_hex64(sig.signer_key_fingerprint)
  is_string(sig.signature_hex)
  count(sig.signature_hex) == 6618
  regex.match("^[0-9a-f]+$", sig.signature_hex)
}}

valid_canonical_signature(sig) if {{
  sig.scheme == "SIGNATURE_SCHEME_HYBRID_P256_ML_DSA_65"
  is_hex64(sig.signer_key_fingerprint)
  is_string(sig.signature_hex)
  count(sig.signature_hex) == 6746
  regex.match("^[0-9a-f]+$", sig.signature_hex)
  valid_p256_low_s_pair(substring(sig.signature_hex, 0, 64), substring(sig.signature_hex, 64, 64))
}}

valid_canonical_signature(sig) if {{
  sig.scheme == "SIGNATURE_SCHEME_SLH_DSA_SHA2_128S_FIPS205"
  is_hex64(sig.signer_key_fingerprint)
  is_string(sig.signature_hex)
  count(sig.signature_hex) == 15712
  regex.match("^[0-9a-f]+$", sig.signature_hex)
}}

valid_bn254_fe(fe_hex) if {{
  is_hex64(fe_hex)
  fe_hex < bn254_modulus_hex
}}

valid_pallas_fe(fe_hex) if {{
  is_hex64(fe_hex)
  fe_hex < pallas_modulus_hex
}}

valid_babybear_packed_fe(fe_hex) if {{
  is_string(fe_hex)
  count(fe_hex) == 64
  regex.match("^(?:(?:[0-6][0-9a-f]{{7}}|7[0-7][0-9a-f]{{6}}|78000000)){{8}}$", fe_hex)
}}

ed25519_small_order_torsion_keys := {{
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
}}

valid_ed25519_public_key(pk_hex) if {{
  is_hex64(pk_hex)
  not regex.match("^(?:e[d-f]|f[0-9a-f])f{{60}}[7f]f$", pk_hex)
  not (pk_hex in ed25519_small_order_torsion_keys)
}}
"""

    envelope_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).

package sigil.v1.envelope_guard

import data.sigil.v1.commitment_privacy_guard
import data.sigil.v1.crypto_primitives
import data.sigil.v1.guild_and_recovery_guard
import data.sigil.v1.rulepack_lockfile_guard
import data.sigil.v1.safety_hitl_and_ota_guard
import data.sigil.v1.settlement_time_guard
import data.sigil.v1.vault_drift_guard
import data.sigil.v1.zk_witness_privacy_guard

max_offline_buffer_ms := 259200000
max_safe_uint64 := 9007199254740991

valid_payload_kinds := {kinds}

valid_deployment_modes := {modes}

valid_process_archetypes := {archetypes}

default allow_envelope := false

allow_envelope if {{
  valid_header
  valid_payload
  valid_hardware_signature
  valid_offline_window
}}

valid_header if {{
  input.header.schema_version.major >= 0
  is_string(input.header.envelope_id)
  regex.match("^[A-Za-z0-9._:-]{{8,128}}$", input.header.envelope_id)
  input.header.monotonic_seq >= 0
  input.header.monotonic_seq <= max_safe_uint64
  input.header.observed_unix_ms > 0
  input.header.observed_unix_ms <= max_safe_uint64
  input.header.time_uncertainty_ms >= 0
  input.header.time_uncertainty_ms <= max_offline_buffer_ms
  is_string(input.header.prev_envelope_digest)
  regex.match("^[0-9a-f]{{64}}$", input.header.prev_envelope_digest)
  is_string(input.header.source_asset.asset_urn)
  regex.match("^urn:sigil:[a-z0-9][a-z0-9:._-]{{2,245}}$", input.header.source_asset.asset_urn)
  input.header.source_asset.deployment_mode in valid_deployment_modes
  input.header.source_asset.process_archetype in valid_process_archetypes
  is_string(input.header.source_asset.hardware_key_fingerprint)
  regex.match("^[0-9a-f]{{64}}$", input.header.source_asset.hardware_key_fingerprint)
}}

blinded_payload_kinds := {{
  "ENVELOPE_PAYLOAD_KIND_EPOCH_COMMITMENT",
  "ENVELOPE_PAYLOAD_KIND_ZK_PROOF_ENVELOPE",
  "ENVELOPE_PAYLOAD_KIND_GUILD_CLEARING_BID",
}}

valid_payload if {{
  input.payload_kind in valid_payload_kinds
  is_string(input.payload_digest)
  regex.match("^[0-9a-f]{{64}}$", input.payload_digest)
  valid_optional_payload_base64
  valid_optional_traceparent
  valid_optional_tracestate
  valid_blinded_privacy_headers
}}

valid_optional_tracestate if {{
  not crypto_primitives.has_field(input.header, "w3c_tracestate")
}}

valid_optional_tracestate if {{
  crypto_primitives.has_field(input.header, "w3c_traceparent")
  is_string(input.header.w3c_tracestate)
  count(input.header.w3c_tracestate) >= 3
  count(input.header.w3c_tracestate) <= 512
}}

valid_blinded_privacy_headers if {{
  not (input.payload_kind in blinded_payload_kinds)
}}

valid_blinded_privacy_headers if {{
  input.payload_kind in blinded_payload_kinds
  not crypto_primitives.has_field(input.header, "w3c_traceparent")
  not crypto_primitives.has_field(input.header, "w3c_tracestate")
  not crypto_primitives.has_field(input.header, "dataspace_agreement_id")
  not crypto_primitives.has_field(input.header, "odrl_usage_policy_sha256")
}}

valid_optional_payload_base64 if {{
  not crypto_primitives.has_field(input, "payload_base64")
}}

valid_optional_payload_base64 if {{
  is_string(input.payload_base64)
  regex.match("^(?:[A-Za-z0-9+/]{{4}})*(?:[A-Za-z0-9+/]{{2}}==|[A-Za-z0-9+/]{{3}}=)?$", input.payload_base64)
  crypto.sha256(base64.decode(input.payload_base64)) == input.payload_digest
}}

valid_optional_traceparent if {{
  not crypto_primitives.has_field(input.header, "w3c_traceparent")
}}

valid_optional_traceparent if {{
  tp := input.header.w3c_traceparent
  is_string(tp)
  count(tp) == 55
  regex.match("^00-[0-9a-f]{{32}}-[0-9a-f]{{16}}-[0-9a-f]{{2}}$", tp)
  substring(tp, 3, 32) != "00000000000000000000000000000000"
  substring(tp, 36, 16) != "0000000000000000"
}}

valid_hardware_signature if {{
  input.hardware_signature.signer_key_fingerprint == input.header.source_asset.hardware_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.hardware_signature)
}}

valid_offline_window if {{
  not crypto_primitives.has_field(input.header, "offline_state")
}}

valid_offline_window if {{
  input.header.offline_state.replayed_from_offline_buffer == false
  input.header.offline_state.boot_generation >= 1
  input.header.offline_state.buffered_duration_ms == 0
}}

valid_offline_window if {{
  input.header.offline_state.replayed_from_offline_buffer == true
  input.header.offline_state.boot_generation >= 1
  input.header.offline_state.buffered_duration_ms >= 1
  input.header.offline_state.buffered_duration_ms <= max_offline_buffer_ms
}}

default allow_dispatched_envelope_and_payload := false

allow_dispatched_envelope_and_payload if {{
  allow_envelope with input as input.envelope
  valid_dispatched_source_binding(input.envelope, input.decoded_payload)
  valid_dispatched_payload(input.envelope.payload_kind, input.decoded_payload)
}}

inner_payload_asset_fields := {{"asset", "executing_asset", "vault_ipc_asset", "vault_or_cell_asset", "metrology_asset"}}

asset_field_matches_envelope(_, p, f) if {{
  not crypto_primitives.has_field(p, f)
}}

asset_field_matches_envelope(env, p, f) if {{
  crypto_primitives.has_field(p, f)
  p[f].hardware_key_fingerprint == env.header.source_asset.hardware_key_fingerprint
  optional_asset_deployment_mode_matches(env, p[f])
}}

optional_asset_deployment_mode_matches(_, asset_obj) if {{
  not crypto_primitives.has_field(asset_obj, "deployment_mode")
}}

optional_asset_deployment_mode_matches(env, asset_obj) if {{
  asset_obj.deployment_mode == env.header.source_asset.deployment_mode
}}

optional_epoch_commitment_signer_matches(env, _) if {{
  env.payload_kind != "ENVELOPE_PAYLOAD_KIND_EPOCH_COMMITMENT"
}}

optional_epoch_commitment_signer_matches(env, p) if {{
  env.payload_kind == "ENVELOPE_PAYLOAD_KIND_EPOCH_COMMITMENT"
  p.gateway_hardware_signature.signer_key_fingerprint == env.header.source_asset.hardware_key_fingerprint
}}

payload_device_sig_fields := {{"prover_signature", "evaluator_signature", "inspector_or_cmm_signature", "node_signature"}}

sig_field_matches_envelope(_, p, sf) if {{
  not crypto_primitives.has_field(p, sf)
}}

sig_field_matches_envelope(env, p, sf) if {{
  crypto_primitives.has_field(p, sf)
  p[sf].signer_key_fingerprint == env.header.source_asset.hardware_key_fingerprint
}}

valid_dispatched_source_binding(env, p) if {{
  is_object(env)
  is_object(p)
  every f in inner_payload_asset_fields {{
    asset_field_matches_envelope(env, p, f)
  }}
  every sf in payload_device_sig_fields {{
    sig_field_matches_envelope(env, p, sf)
  }}
  optional_epoch_commitment_signer_matches(env, p)
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_POMW_TELEMETRY_FRAME", p) if {{
  safety_hitl_and_ota_guard.allow_pomw_frame with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_METROLOGY_RECONCILIATION", p) if {{
  settlement_time_guard.allow_metrology_reconciliation with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_GENEALOGY_DAG_NODE", p) if {{
  safety_hitl_and_ota_guard.allow_genealogy_node with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_EPOCH_COMMITMENT", p) if {{
  commitment_privacy_guard.allow_public_commitment with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_VAULT_GOLDEN_IMAGE", p) if {{
  vault_drift_guard.allow_golden_image with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_PARAM_DRIFT_ALERT", p) if {{
  vault_drift_guard.allow_param_drift_alert with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_ZK_PROOF_ENVELOPE", p) if {{
  zk_witness_privacy_guard.allow_public_zk_proof with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_GUILD_CLEARING_BID", p) if {{
  guild_and_recovery_guard.allow_guild_clearing_bid with input as p
}}

continuity_oneof_count(p) := count([b |
  some b in ["owner_key_recovery", "dead_tpm_rotation", "asset_sale_transfer"]
  crypto_primitives.has_field(p, b)
])

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_KEY_RECOVERY_TRANSFER", p) if {{
  continuity_oneof_count(p) == 1
  p.continuity_kind == "LIFECYCLE_CONTINUITY_KIND_OWNER_M_OF_N_KEY_RECOVERY"
  crypto_primitives.has_field(p, "owner_key_recovery")
  p.owner_key_recovery.operation_id == p.operation_id
  p.owner_key_recovery.target_chain_id == p.target_chain_id
  guild_and_recovery_guard.allow_owner_recovery with input as p.owner_key_recovery
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_KEY_RECOVERY_TRANSFER", p) if {{
  continuity_oneof_count(p) == 1
  p.continuity_kind == "LIFECYCLE_CONTINUITY_KIND_DEAD_TPM_HARDWARE_ROTATION"
  crypto_primitives.has_field(p, "dead_tpm_rotation")
  p.dead_tpm_rotation.operation_id == p.operation_id
  p.dead_tpm_rotation.target_chain_id == p.target_chain_id
  guild_and_recovery_guard.allow_dead_tpm_rotation with input as p.dead_tpm_rotation
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_KEY_RECOVERY_TRANSFER", p) if {{
  continuity_oneof_count(p) == 1
  p.continuity_kind == "LIFECYCLE_CONTINUITY_KIND_ASSET_SALE_CARFAX_TRANSFER"
  crypto_primitives.has_field(p, "asset_sale_transfer")
  p.asset_sale_transfer.operation_id == p.operation_id
  p.asset_sale_transfer.target_chain_id == p.target_chain_id
  guild_and_recovery_guard.allow_carfax_transfer with input as p.asset_sale_transfer
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_RULEPACK_EVIDENCE_ATTESTATION", p) if {{
  rulepack_lockfile_guard.allow_rulepack_attestation with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_MACHINE_STATE_AND_BRIDGE", p) if {{
  safety_hitl_and_ota_guard.allow_machine_state_bridge with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_EDGE_REFLEX_SAFETY_EVENT", p) if {{
  safety_hitl_and_ota_guard.allow_edge_reflex_event with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_DIMENSIONAL_INSPECTION", p) if {{
  safety_hitl_and_ota_guard.allow_cmm_inspection with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_EXTERNAL_ORACLE_ATTESTATION", p) if {{
  safety_hitl_and_ota_guard.allow_cre_oracle_attestation with input as p
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_DIGITAL_PRODUCT_PASSPORT_VC", p) if {{
  safety_hitl_and_ota_guard.allow_espr_dpp_credential with input as p
}}

directive_oneof_count(p) := count([b |
  some b in ["fido2_approval", "ota_residency_manifest"]
  crypto_primitives.has_field(p, b)
])

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_FIDO2_HITL_AND_OTA_DIRECTIVE", p) if {{
  directive_oneof_count(p) == 1
  crypto_primitives.has_field(p, "fido2_approval")
  safety_hitl_and_ota_guard.allow_mcp_copilot_commit with input as p.fido2_approval
}}

valid_dispatched_payload("ENVELOPE_PAYLOAD_KIND_FIDO2_HITL_AND_OTA_DIRECTIVE", p) if {{
  directive_oneof_count(p) == 1
  crypto_primitives.has_field(p, "ota_residency_manifest")
  safety_hitl_and_ota_guard.allow_edge_ota_install with input as p.ota_residency_manifest
}}
"""

    settlement_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).

package sigil.v1.settlement_time_guard

import data.sigil.v1.crypto_primitives

max_island_mode_holdover_ms := 259200000

trusted_sync_sources := {{
  "TIME_SYNC_SOURCE_GNSS_PPS",
  "TIME_SYNC_SOURCE_PTP_IEEE1588",
  "TIME_SYNC_SOURCE_NTS_RFC8915",
  "TIME_SYNC_SOURCE_CELLULAR_NITZ",
  "TIME_SYNC_SOURCE_HOLDOVER_TCXO",
}}

default allow_settlement_proof := false

allow_settlement_proof if {{
  input.sync_source in trusted_sync_sources
  is_number(input.holdover_elapsed_ms)
  input.holdover_elapsed_ms >= 0
  input.holdover_elapsed_ms <= max_island_mode_holdover_ms
  is_number(input.time_uncertainty_ms)
  is_number(input.configured_max_uncertainty_ms)
  input.time_uncertainty_ms >= 0
  input.configured_max_uncertainty_ms >= 1
  input.time_uncertainty_ms <= input.configured_max_uncertainty_ms
  valid_optional_holdover_sync_delta
  valid_catchup_decision
}}

valid_optional_holdover_sync_delta if {{
  not crypto_primitives.has_field(input, "observed_unix_ms")
}}

valid_optional_holdover_sync_delta if {{
  not crypto_primitives.has_field(input, "last_authenticated_sync_unix_ms")
}}

valid_optional_holdover_sync_delta if {{
  is_number(input.observed_unix_ms)
  is_number(input.last_authenticated_sync_unix_ms)
  input.observed_unix_ms >= input.last_authenticated_sync_unix_ms
  abs((input.observed_unix_ms - input.last_authenticated_sync_unix_ms) - input.holdover_elapsed_ms) <= 1000
}}

valid_catchup_decision if {{
  input.replayed_during_offline_catchup == false
  input.catch_up_decision == "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_LIVE"
}}

valid_catchup_decision if {{
  input.replayed_during_offline_catchup == true
  input.catch_up_decision == "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_CATCHUP_WITHIN_TOLERANCE"
}}

default valid_revenue_meter_tag := false

valid_revenue_meter_tag if {{
  input.legal_class == "METER_LEGAL_CLASS_TRADE_APPROVED_REVENUE"
  input.authority != "LEGAL_METROLOGY_AUTHORITY_NONE_OPERATIONAL"
  input.calibration_status == "CALIBRATION_STATUS_VALID"
  is_string(input.pattern_approval_id)
  count(input.pattern_approval_id) >= 2
  valid_extensible_authority
}}

valid_extensible_authority if {{
  input.authority != "LEGAL_METROLOGY_AUTHORITY_EXTENSIBLE_CUSTOM"
  not crypto_primitives.has_field(input, "extensible_authority_code")
}}

valid_extensible_authority if {{
  input.authority == "LEGAL_METROLOGY_AUTHORITY_EXTENSIBLE_CUSTOM"
  is_string(input.extensible_authority_code)
  regex.match("^[A-Z]{{2}}_[A-Z0-9_]{{2,32}}$", input.extensible_authority_code)
}}

default allow_metrology_reconciliation := false

allow_metrology_reconciliation if {{
  valid_revenue_meter_tag with input as input.revenue_meter_tag
  is_number(input.period_start_unix_ms)
  is_number(input.period_end_unix_ms)
  input.period_end_unix_ms > input.period_start_unix_ms
  is_number(input.revenue_meter_energy_j)
  is_number(input.summed_submeter_energy_j)
  is_number(input.unmetered_balance_energy_j)
  is_number(input.reconciliation_residual_ratio)
  input.revenue_meter_energy_j > 0
  input.summed_submeter_energy_j >= 0
  abs((input.summed_submeter_energy_j + input.unmetered_balance_energy_j) - input.revenue_meter_energy_j) <= max([1.0, 0.00001 * input.revenue_meter_energy_j])
  abs(((input.revenue_meter_energy_j - input.summed_submeter_energy_j) / input.revenue_meter_energy_j) - input.reconciliation_residual_ratio) <= 0.000001
}}
"""

    commitment_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).

package sigil.v1.commitment_privacy_guard

import data.sigil.v1.crypto_primitives

allowed_cadence_seconds := {{300, 900, 1800, 3600}}

default allow_public_commitment := false

allow_public_commitment if {{
  input.epoch_cadence_s in allowed_cadence_seconds
  is_number(input.fixed_tree_depth)
  floor(input.fixed_tree_depth) == input.fixed_tree_depth
  input.fixed_tree_depth >= 4
  input.fixed_tree_depth <= 20
  input.fixed_padded_leaf_count == bits.lsh(1, input.fixed_tree_depth)
  not crypto_primitives.has_field(input, "real_leaf_count")
  not crypto_primitives.has_field(input, "chaff_leaf_count")
  is_string(input.blinded_merkle_root)
  is_string(input.blinded_leaf_count_commitment)
  is_string(input.prev_epoch_merkle_root)
  regex.match("^[0-9a-f]{{64}}$", input.blinded_merkle_root)
  regex.match("^[0-9a-f]{{64}}$", input.blinded_leaf_count_commitment)
  regex.match("^[0-9a-f]{{64}}$", input.prev_epoch_merkle_root)
  crypto_primitives.valid_canonical_signature(input.gateway_hardware_signature)
}}

default valid_owner_sovereignty := false

valid_owner_sovereignty if {{
  input.external_vendor_key_escrow_prohibited == true
  valid_quorum_bounds
  is_string(input.owner_master_key_fingerprint)
  regex.match("^[0-9a-f]{{64}}$", input.owner_master_key_fingerprint)
  input.owner_envelope_signature.signer_key_fingerprint == input.owner_master_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.owner_envelope_signature)
}}

valid_quorum_bounds if {{
  input.custody_model == "OWNER_KEY_CUSTODY_MODEL_SINGLE_HARDWARE_HSM"
  input.threshold_m == 1
  input.total_guardians_n == 1
}}

valid_quorum_bounds if {{
  input.custody_model in {{"OWNER_KEY_CUSTODY_MODEL_THRESHOLD_M_OF_N", "OWNER_KEY_CUSTODY_MODEL_MPC_FROST_THRESHOLD_SINGLE_PK"}}
  is_number(input.threshold_m)
  floor(input.threshold_m) == input.threshold_m
  is_number(input.total_guardians_n)
  floor(input.total_guardians_n) == input.total_guardians_n
  input.threshold_m >= 2
  input.threshold_m <= input.total_guardians_n
  input.total_guardians_n <= 15
}}

valid_quorum_bounds if {{
  input.custody_model == "OWNER_KEY_CUSTODY_MODEL_ERC1271_SMART_ACCOUNT"
  is_number(input.threshold_m)
  floor(input.threshold_m) == input.threshold_m
  is_number(input.total_guardians_n)
  floor(input.total_guardians_n) == input.total_guardians_n
  input.threshold_m >= 1
  input.threshold_m <= input.total_guardians_n
  input.total_guardians_n <= 15
}}
"""

    vault_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).

package sigil.v1.vault_drift_guard

import data.sigil.v1.crypto_primitives

ransomware_entropy_threshold_bpb := 7.80

default allow_golden_image := false

allow_golden_image if {{
  input.vault_ipc_asset.deployment_mode == "DEPLOYMENT_MODE_MODE_B_INLINE_VAULT"
  input.access_posture == "VAULT_BACKUP_ACCESS_POSTURE_STRICT_READ_ONLY_PULL"
  input.retention.zero_part_program_gcode_included == true
  valid_worm_retention_lock
  input.retention.retain_until_unix_ms > input.captured_time.observed_unix_ms
  input.tpm_binding.tpm_clock_safe == true
  input.tpm_binding.tpm_ak_fingerprint == input.vault_ipc_asset.hardware_key_fingerprint
  input.tpm_binding.tpm_quote_signature.signer_key_fingerprint == input.tpm_binding.tpm_ak_fingerprint
  input.tpm_binding.tpm_ek_fingerprint != input.tpm_binding.tpm_ak_fingerprint
  count(input.tree_entries) >= 1
  crypto_primitives.valid_canonical_signature(input.tpm_binding.tpm_quote_signature)
}}

default allow_param_drift_alert := false

allow_param_drift_alert if {{
  input.vault_ipc_asset.deployment_mode == "DEPLOYMENT_MODE_MODE_B_INLINE_VAULT"
  input.baseline_tree_merkle_root != input.observed_tree_merkle_root
  input.total_mutated_bytes >= 1
  is_array(input.diff_hunks)
  count(input.diff_hunks) >= 1
  every hunk in input.diff_hunks {{
    is_number(hunk.observed_shannon_entropy_bpb)
    valid_hunk_slice_inequality(hunk)
    valid_hunk_changed_length(hunk)
  }}
  input.vault_hardware_signature.signer_key_fingerprint == input.vault_ipc_asset.hardware_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.vault_hardware_signature)
  valid_maintenance_authorization
  valid_ransomware_escalation
}}

valid_maintenance_authorization if {{
  input.authorized_maintenance_window_active == false
  input.severity != "DRIFT_SEVERITY_INFO_AUTHORIZED_ECN"
}}

regulated_worm_classes := {{
  "VAULT_RETENTION_CLASS_REGULATED_WORM_7Y",
  "VAULT_RETENTION_CLASS_FLIGHT_CRITICAL_WORM_10Y",
}}

valid_worm_retention_lock if {{
  not (input.retention.retention_class in regulated_worm_classes)
}}

valid_worm_retention_lock if {{
  input.retention.retention_class in regulated_worm_classes
  input.retention.worm_immutable_lock == true
}}

valid_hunk_slice_inequality(hunk) if {{
  not crypto_primitives.has_field(hunk, "baseline_slice_sha256")
  not crypto_primitives.has_field(hunk, "observed_slice_sha256")
}}

valid_hunk_slice_inequality(hunk) if {{
  is_string(hunk.baseline_slice_sha256)
  is_string(hunk.observed_slice_sha256)
  hunk.baseline_slice_sha256 != hunk.observed_slice_sha256
}}

valid_hunk_changed_length(hunk) if {{
  not crypto_primitives.has_field(hunk, "changed_byte_length")
}}

valid_hunk_changed_length(hunk) if {{
  is_number(hunk.changed_byte_length)
  hunk.changed_byte_length >= 1
}}

valid_maintenance_authorization if {{
  input.authorized_maintenance_window_active == true
  is_string(input.fido2_maintenance_approval_digest)
  regex.match("^[0-9a-f]{{64}}$", input.fido2_maintenance_approval_digest)
}}

high_entropy_hunk_present if {{
  some hunk in input.diff_hunks
  hunk.observed_shannon_entropy_bpb >= ransomware_entropy_threshold_bpb
}}

valid_ransomware_escalation if {{
  not high_entropy_hunk_present
}}

valid_ransomware_escalation if {{
  high_entropy_hunk_present
  input.severity == "DRIFT_SEVERITY_CRITICAL_SAFETY_OR_RANSOMWARE_LOCKOUT"
  input.recommended_containment == "VAULT_CONTAINMENT_ACTION_ISOLATE_OT_NIC_AND_STAGE_GOLDEN_RESTORE"
}}
"""

    rulepack_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).

package sigil.v1.rulepack_lockfile_guard

import data.sigil.v1.crypto_primitives

allowed_pack_signature_schemes := {{
  "SIGNATURE_SCHEME_ED25519",
  "SIGNATURE_SCHEME_ECDSA_P256_EIP7951",
  "SIGNATURE_SCHEME_ML_DSA_65_FIPS204",
  "SIGNATURE_SCHEME_HYBRID_P256_ML_DSA_65",
}}

default allow_signed_rulepack := false

allow_signed_rulepack if {{
  input.pack.zero_hardcoded_jurisdiction_branching == true
  input.pack.publisher_signature.scheme in allowed_pack_signature_schemes
  crypto_primitives.valid_canonical_signature(input.pack.publisher_signature)
  pack_currently_in_force
}}

pack_currently_in_force if {{
  is_number(input.eval_unix_ms)
  input.eval_unix_ms >= 1
  is_number(input.pack.effectivity_window.effective_from_unix_ms)
  input.pack.effectivity_window.effective_from_unix_ms >= 1
  input.eval_unix_ms >= input.pack.effectivity_window.effective_from_unix_ms
  input.pack.effectivity_window.effective_until_unix_ms == 0
}}

pack_currently_in_force if {{
  is_number(input.eval_unix_ms)
  input.eval_unix_ms >= 1
  is_number(input.pack.effectivity_window.effective_from_unix_ms)
  input.pack.effectivity_window.effective_from_unix_ms >= 1
  input.eval_unix_ms >= input.pack.effectivity_window.effective_from_unix_ms
  input.pack.effectivity_window.effective_until_unix_ms > input.pack.effectivity_window.effective_from_unix_ms
  input.eval_unix_ms < input.pack.effectivity_window.effective_until_unix_ms
}}

default allow_rulepack_attestation := false

allow_rulepack_attestation if {{
  input.evaluated_vertex_count >= 1
  valid_rulepack_compliance_verdict
  crypto_primitives.valid_canonical_signature(input.evaluator_signature)
}}

valid_rulepack_compliance_verdict if {{
  input.compliant == true
  input.violation_count == 0
  input.effectivity_status == "EFFECTIVITY_WINDOW_STATUS_ACTIVE_IN_FORCE"
}}

valid_rulepack_compliance_verdict if {{
  input.compliant == false
}}
"""

    zk_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).

package sigil.v1.zk_witness_privacy_guard

import data.sigil.v1.crypto_primitives

forbidden_private_keys := {{
  "secret_nullifier_trapdoor_fe",
  "witness_blinding_salt_fe",
  "merkle_leaf_index",
  "merkle_authentication_path",
  "electrical_input_energy_mj",
  "rotary_witness",
  "thermal_witness",
  "arc_witness",
  "cyclic_witness",
}}

default allow_public_zk_proof := false

allow_public_zk_proof if {{
  valid_optional_blinded_proof_id
  input.zero_gcode_and_cycle_time_leakage_verified == true
  count(input.solidity_public_inputs) == 7
  input.solidity_public_inputs[1] == input.nullifier_hash_fe
  valid_active_scalar_field_inputs
  valid_optional_outer_archetype
  valid_optional_structured_public_inputs
  not leaked_private_witness_key
  crypto_primitives.valid_canonical_signature(input.prover_signature)
}}

valid_optional_blinded_proof_id if {{
  not crypto_primitives.has_field(input, "proof_id")
}}

valid_optional_blinded_proof_id if {{
  is_string(input.proof_id)
  not regex.match("[0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-7[0-9a-fA-F]{{3}}-[89abAB][0-9a-fA-F]{{3}}-[0-9a-fA-F]{{12}}", input.proof_id)
}}

valid_active_scalar_field_inputs if {{
  input.scalar_field == "ZK_SCALAR_FIELD_BN254_FR"
  crypto_primitives.valid_bn254_fe(input.nullifier_hash_fe)
  every fe in input.solidity_public_inputs {{
    crypto_primitives.valid_bn254_fe(fe)
  }}
}}

valid_active_scalar_field_inputs if {{
  input.scalar_field == "ZK_SCALAR_FIELD_PALLAS_FP"
  crypto_primitives.valid_pallas_fe(input.nullifier_hash_fe)
  every fe in input.solidity_public_inputs {{
    crypto_primitives.valid_pallas_fe(fe)
  }}
}}

valid_active_scalar_field_inputs if {{
  input.scalar_field == "ZK_SCALAR_FIELD_BABYBEAR_31_PACKED"
  crypto_primitives.valid_babybear_packed_fe(input.nullifier_hash_fe)
  every fe in input.solidity_public_inputs {{
    crypto_primitives.valid_babybear_packed_fe(fe)
  }}
}}

archetype_fe_map := {{
  "PROCESS_ARCHETYPE_ROTARY_SUBTRACTIVE": "0000000000000000000000000000000000000000000000000000000000000001",
  "PROCESS_ARCHETYPE_THERMAL_BATCH": "0000000000000000000000000000000000000000000000000000000000000002",
  "PROCESS_ARCHETYPE_ARC_DEPOSITION": "0000000000000000000000000000000000000000000000000000000000000003",
  "PROCESS_ARCHETYPE_CYCLIC_MECHANICAL": "0000000000000000000000000000000000000000000000000000000000000004",
}}

work_tier_fe_map := {{
  "VERIFIED_WORK_MAGNITUDE_TIER_MICRO_10KJ_TO_1MJ": "0000000000000000000000000000000000000000000000000000000000000001",
  "VERIFIED_WORK_MAGNITUDE_TIER_STANDARD_1MJ_TO_50MJ": "0000000000000000000000000000000000000000000000000000000000000002",
  "VERIFIED_WORK_MAGNITUDE_TIER_HEAVY_50MJ_TO_500MJ": "0000000000000000000000000000000000000000000000000000000000000003",
  "VERIFIED_WORK_MAGNITUDE_TIER_INDUSTRIAL_500MJ_PLUS": "0000000000000000000000000000000000000000000000000000000000000004",
}}

valid_optional_envelope_chain_id if {{
  not crypto_primitives.has_field(input, "target_chain_id")
}}

valid_optional_envelope_chain_id if {{
  is_number(input.target_chain_id)
  floor(input.target_chain_id) == input.target_chain_id
  input.target_chain_id >= 0
  input.solidity_public_inputs[6] == sprintf("%064x", [input.target_chain_id])
}}

valid_optional_structured_public_inputs if {{
  valid_optional_envelope_chain_id
  not crypto_primitives.has_field(input, "structured_public_inputs")
}}

valid_optional_outer_archetype if {{
  not crypto_primitives.has_field(input, "process_archetype")
}}

valid_optional_outer_archetype if {{
  input.solidity_public_inputs[4] == archetype_fe_map[input.process_archetype]
}}

valid_optional_outer_inner_archetype_match if {{
  not crypto_primitives.has_field(input, "process_archetype")
}}

valid_optional_outer_inner_archetype_match if {{
  input.structured_public_inputs.process_archetype == input.process_archetype
}}

valid_optional_outer_inner_chain_match if {{
  not crypto_primitives.has_field(input, "target_chain_id")
}}

valid_optional_outer_inner_chain_match if {{
  input.structured_public_inputs.target_chain_id == input.target_chain_id
}}

valid_optional_structured_public_inputs if {{
  valid_optional_envelope_chain_id
  valid_optional_outer_inner_archetype_match
  valid_optional_outer_inner_chain_match
  input.solidity_public_inputs[0] == input.structured_public_inputs.blinded_epoch_root_fe
  input.solidity_public_inputs[1] == input.structured_public_inputs.nullifier_hash_fe
  input.solidity_public_inputs[2] == input.structured_public_inputs.circuit_vk_hash_fe
  input.solidity_public_inputs[3] == input.structured_public_inputs.policy_or_alloy_commitment_fe
  input.solidity_public_inputs[4] == archetype_fe_map[input.structured_public_inputs.process_archetype]
  input.solidity_public_inputs[5] == work_tier_fe_map[input.structured_public_inputs.work_magnitude_tier]
  is_number(input.structured_public_inputs.target_chain_id)
  floor(input.structured_public_inputs.target_chain_id) == input.structured_public_inputs.target_chain_id
  input.structured_public_inputs.target_chain_id >= 0
  input.solidity_public_inputs[6] == sprintf("%064x", [input.structured_public_inputs.target_chain_id])
}}

leaked_private_witness_key if {{
  walk(input, [path, _])
  some seg in path
  seg in forbidden_private_keys
}}
"""

    guild_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).

package sigil.v1.guild_and_recovery_guard

import data.sigil.v1.crypto_primitives

min_k_anonymity := 5
min_recovery_timelock_s := 86400

default allow_guild_clearing_bid := false

allow_guild_clearing_bid if {{
  is_string(input.bid_id)
  not regex.match("[0-9a-fA-F]{{8}}-[0-9a-fA-F]{{4}}-7[0-9a-fA-F]{{3}}-[89abAB][0-9a-fA-F]{{3}}-[0-9a-fA-F]{{12}}", input.bid_id)
  input.k_anonymity_cohort.anonymity_set_size_k >= min_k_anonymity
  is_string(input.k_anonymity_cohort.coarse_region_geohash_prefix)
  regex.match("^[0-9bcdefghjkmnpqrstuvwxyz]{{2,4}}$", input.k_anonymity_cohort.coarse_region_geohash_prefix)
  input.window_latest_completion_unix_ms > input.window_earliest_start_unix_ms
  (input.window_earliest_start_unix_ms % 3600000) == 0
  (input.window_latest_completion_unix_ms % 3600000) == 0
  input.bid_scoped_nullifier_verified == true
  crypto_primitives.valid_pallas_fe(input.historical_capacity_nullifier_fe)
  crypto_primitives.valid_canonical_signature(input.bidder_ephemeral_signature)
  valid_tier_a_dual_qualification
}}

valid_tier_a_dual_qualification if {{
  input.trust_tier != "GUILD_TRUST_TIER_TIER_A_AEROSPACE_AS9102_AUDITED"
}}

valid_tier_a_dual_qualification if {{
  input.trust_tier == "GUILD_TRUST_TIER_TIER_A_AEROSPACE_AS9102_AUDITED"
  input.as9102_dual_qualification.qualification_status == "AS9102_QUALIFICATION_STATUS_ACTIVE_DUAL_QUALIFIED"
  input.as9102_dual_qualification.qualification_expiry_unix_ms > input.window_latest_completion_unix_ms
  crypto_primitives.valid_canonical_signature(input.as9102_dual_qualification.quality_authority_signature)
  valid_optional_independent_reviewer(input.as9102_dual_qualification)
}}

valid_optional_independent_reviewer(dq) if {{
  not crypto_primitives.has_field(dq, "independent_reviewer_signature")
}}

valid_optional_independent_reviewer(dq) if {{
  dq.independent_reviewer_signature.signer_key_fingerprint != dq.quality_authority_signature.signer_key_fingerprint
  crypto_primitives.valid_canonical_signature(dq.independent_reviewer_signature)
}}

default allow_carfax_transfer := false

allow_carfax_transfer if {{
  input.seller_jobs_and_customer_history_purged == true
  input.seller_local_keys_and_buffers_zeroized == true
  input.seller_owner_key_fingerprint != input.buyer_owner_key_fingerprint
  input.seller_release_signature.signer_key_fingerprint == input.seller_owner_key_fingerprint
  input.buyer_acceptance_signature.signer_key_fingerprint == input.buyer_owner_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.seller_release_signature)
  crypto_primitives.valid_canonical_signature(input.buyer_acceptance_signature)
}}

default allow_owner_recovery := false

allow_owner_recovery if {{
  is_number(input.threshold_m)
  floor(input.threshold_m) == input.threshold_m
  is_number(input.total_guardians_n)
  floor(input.total_guardians_n) == input.total_guardians_n
  input.threshold_m >= 2
  input.threshold_m <= input.total_guardians_n
  input.total_guardians_n <= 15
  input.contestation_timelock_s >= min_recovery_timelock_s
  count(input.guardian_approvals) >= input.threshold_m
  valid_guardian_approvals := [ga |
    some ga in input.guardian_approvals
    is_string(ga.guardian_id)
    ga.guardian_signature.signer_key_fingerprint == ga.guardian_public_key_fingerprint
    crypto_primitives.valid_canonical_signature(ga.guardian_signature)
    valid_guardian_approval_timestamp(ga)
  ]
  unique_valid_guardian_fps := {{ga.guardian_public_key_fingerprint | some ga in valid_guardian_approvals}}
  unique_valid_guardian_ids := {{ga.guardian_id | some ga in valid_guardian_approvals}}
  unique_valid_guardian_sigs := {{ga.guardian_signature.signature_hex | some ga in valid_guardian_approvals}}
  count(unique_valid_guardian_fps) >= input.threshold_m
  count(unique_valid_guardian_ids) >= input.threshold_m
  count(unique_valid_guardian_sigs) >= input.threshold_m
  input.lost_or_rotating_owner_key_fingerprint != input.replacement_owner_key_fingerprint
}}

valid_guardian_approval_timestamp(_) if {{
  not crypto_primitives.has_field(input, "effective_after_unix_ms")
}}

valid_guardian_approval_timestamp(ga) if {{
  is_number(input.effective_after_unix_ms)
  is_number(ga.signed_at_unix_ms)
  ga.signed_at_unix_ms < input.effective_after_unix_ms
}}

default allow_dead_tpm_rotation := false

allow_dead_tpm_rotation if {{
  input.failed_tpm_ek_fingerprint != input.replacement_tpm_ek_fingerprint
  input.failed_device_signing_key_fingerprint != input.replacement_device_signing_key_fingerprint
  input.replacement_tpm_attestation_signature.signer_key_fingerprint == input.replacement_device_signing_key_fingerprint
  input.owner_authorization_signature.signer_key_fingerprint != input.replacement_device_signing_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.replacement_tpm_attestation_signature)
  crypto_primitives.valid_canonical_signature(input.owner_authorization_signature)
}}
"""

    ecosystem_rego = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).

package sigil.v1.safety_hitl_and_ota_guard

import data.sigil.v1.crypto_primitives

max_shift_ttl_ms := 57600000

default allow_edge_reflex_event := false

allow_edge_reflex_event if {{
  input.behind_certified_physical_safety_relays == true
  input.sense_to_actuate_latency_s > 0
  input.sense_to_actuate_latency_s <= input.configured_latency_budget_s
  input.observed_threshold_ratio >= 1.0
  input.hardware_signature.signer_key_fingerprint == input.vault_or_cell_asset.hardware_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.hardware_signature)
  valid_optional_kers_energy
  valid_optional_robot_safety_telemetry
  valid_optional_utility_interlock
}}

utility_interlock_triggers := {{
  "REFLEX_TRIGGER_KIND_COMPRESSED_AIR_DEWPOINT_BREACH",
  "REFLEX_TRIGGER_KIND_NFPA484_WET_SCRUBBER_HYDROGEN_LOCK",
}}

valid_optional_utility_interlock if {{
  not crypto_primitives.has_field(input, "utility_interlock_telemetry")
  not (input.trigger_kind in utility_interlock_triggers)
}}

valid_optional_utility_interlock if {{
  ut := input.utility_interlock_telemetry
  is_number(ut.observed_pressure_dewpoint_k)
  ut.observed_pressure_dewpoint_k >= 150.0
  ut.observed_pressure_dewpoint_k <= 400.0
  is_number(ut.iso8573_water_purity_class)
  ut.iso8573_water_purity_class >= 1
  ut.iso8573_water_purity_class <= 9
  is_number(ut.wet_scrubber_airflow_m3_per_s)
  ut.wet_scrubber_airflow_m3_per_s >= 0.0
  is_number(ut.hydrogen_lel_fraction)
  ut.hydrogen_lel_fraction >= 0.0
  ut.hydrogen_lel_fraction <= 1.0
}}

valid_optional_kers_energy if {{
  not crypto_primitives.has_field(input, "kers_telemetry")
  input.trigger_kind != "REFLEX_TRIGGER_KIND_DC_BUS_KERS_BLACKOUT_RETRACT"
  input.actuation_response != "PHYSICAL_ACTUATION_RESPONSE_KERS_G10_6_Z_RETRACT"
}}

valid_optional_kers_energy if {{
  input.kers_telemetry.retract_consumed_energy_j < input.kers_telemetry.supercap_available_energy_j
}}

robot_failsafe_responses := {{
  "PHYSICAL_ACTUATION_RESPONSE_SAFE_TORQUE_OFF_STO",
  "PHYSICAL_ACTUATION_RESPONSE_SAFETY_LIMITED_SPEED_SLS",
  "PHYSICAL_ACTUATION_RESPONSE_ZERO_ENERGY_POSE_COLLAPSE",
  "PHYSICAL_ACTUATION_RESPONSE_CONTROLLED_NORMAL_STOP",
}}

valid_optional_robot_safety_telemetry if {{
  not crypto_primitives.has_field(input, "robot_safety_telemetry")
  not (input.trigger_kind in {{"REFLEX_TRIGGER_KIND_ROBOT_SSM_SLS_OR_STO_ZONE_BREACH", "REFLEX_TRIGGER_KIND_HUMANOID_ZERO_ENERGY_POSE_COLLAPSE"}})
}}

valid_optional_robot_safety_telemetry if {{
  rt := input.robot_safety_telemetry
  rt.cip_safety_or_profisafe_black_channel_healthy == true
  rt.observed_human_separation_m >= rt.required_protective_separation_sp_m
}}

valid_optional_robot_safety_telemetry if {{
  crypto_primitives.has_field(input, "robot_safety_telemetry")
  input.actuation_response in robot_failsafe_responses
}}

default allow_cmm_inspection := false

allow_cmm_inspection if {{
  input.zero_raw_cad_coordinates_exposed == true
  input.instrument_metrology.calibration_status in {{"CALIBRATION_STATUS_VALID", "CALIBRATION_STATUS_EXPIRING_WARNING"}}
  is_number(input.total_characteristics_inspected)
  floor(input.total_characteristics_inspected) == input.total_characteristics_inspected
  input.total_characteristics_inspected >= 1
  input.accepted_within_guardband_count >= 0
  input.guardband_referee_hold_count >= 0
  input.out_of_tolerance_count >= 0
  (input.accepted_within_guardband_count + input.guardband_referee_hold_count + input.out_of_tolerance_count) == input.total_characteristics_inspected
  valid_cmm_disposition_consistency
  valid_optional_cmm_balloon_tallies
  crypto_primitives.valid_canonical_signature(input.inspector_or_cmm_signature)
}}

valid_optional_cmm_balloon_tallies if {{
  not crypto_primitives.has_field(input, "characteristic_summaries")
}}

valid_optional_cmm_balloon_tallies if {{
  is_array(input.characteristic_summaries)
  count(input.characteristic_summaries) == input.total_characteristics_inspected
  acc_n := count([cs | some cs in input.characteristic_summaries; cs.characteristic_disposition == "INSPECTION_LOT_DISPOSITION_ACCEPTED_WITHIN_GUARDBAND"; cs.remaining_guardband_margin_m > 0])
  hold_n := count([cs | some cs in input.characteristic_summaries; cs.characteristic_disposition == "INSPECTION_LOT_DISPOSITION_OPTICAL_REFEREE_GUARDBAND_HOLD"])
  oot_n := count([cs | some cs in input.characteristic_summaries; cs.characteristic_disposition in {{"INSPECTION_LOT_DISPOSITION_MRB_QUARANTINE_REWORK_OR_SCRAP", "INSPECTION_LOT_DISPOSITION_REJECTED_EXPIRED_GAGE_LOCKOUT"}}])
  acc_n == input.accepted_within_guardband_count
  hold_n == input.guardband_referee_hold_count
  oot_n == input.out_of_tolerance_count
}}

valid_cmm_disposition_consistency if {{
  input.out_of_tolerance_count == 0
  input.guardband_referee_hold_count == 0
}}

valid_cmm_disposition_consistency if {{
  input.out_of_tolerance_count == 0
  input.guardband_referee_hold_count > 0
  input.overall_disposition != "INSPECTION_LOT_DISPOSITION_ACCEPTED_WITHIN_GUARDBAND"
}}

valid_cmm_disposition_consistency if {{
  input.out_of_tolerance_count > 0
  input.overall_disposition in {{"INSPECTION_LOT_DISPOSITION_MRB_QUARANTINE_REWORK_OR_SCRAP", "INSPECTION_LOT_DISPOSITION_REJECTED_EXPIRED_GAGE_LOCKOUT"}}
}}

default allow_cre_oracle_attestation := false

allow_cre_oracle_attestation if {{
  is_number(input.don_quorum_signers_m)
  floor(input.don_quorum_signers_m) == input.don_quorum_signers_m
  is_number(input.don_total_nodes_n)
  floor(input.don_total_nodes_n) == input.don_total_nodes_n
  input.don_quorum_signers_m >= 3
  input.don_quorum_signers_m <= input.don_total_nodes_n
  input.don_total_nodes_n <= 31
  (2 * input.don_quorum_signers_m) > input.don_total_nodes_n
  crypto_primitives.valid_canonical_signature(input.oracle_quorum_signature)
}}

default allow_espr_dpp_credential := false

allow_espr_dpp_credential if {{
  input.zero_raw_cad_or_pii_exposed == true
  is_number(input.populated_passport_attribute_count)
  floor(input.populated_passport_attribute_count) == input.populated_passport_attribute_count
  input.populated_passport_attribute_count >= 71
  valid_optional_dpp_carbon_and_recycled
  crypto_primitives.valid_canonical_signature(input.issuer_signature)
}}

valid_optional_dpp_carbon_and_recycled if {{
  not crypto_primitives.has_field(input, "embedded_carbon_kg_co2e")
  not crypto_primitives.has_field(input, "recycled_content_ratio")
}}

valid_optional_dpp_carbon_and_recycled if {{
  is_number(input.embedded_carbon_kg_co2e)
  input.embedded_carbon_kg_co2e >= 0
  is_number(input.recycled_content_ratio)
  input.recycled_content_ratio >= 0
  input.recycled_content_ratio <= 1.0
}}

default allow_mcp_copilot_commit := false

allow_mcp_copilot_commit if {{
  input.autonomous_unapproved_write_prohibited == true
  input.fido2_hardware_signature.scheme == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951"
  input.fido2_hardware_signature.signer_key_fingerprint == input.fido2_authenticator_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.fido2_hardware_signature)
  input.shift_bound_expires_unix_ms > input.approved_at_unix_ms
  (input.shift_bound_expires_unix_ms - input.approved_at_unix_ms) <= max_shift_ttl_ms
  valid_optional_webauthn_aal3_flags
}}

valid_optional_webauthn_aal3_flags if {{
  not crypto_primitives.has_field(input, "authenticator_data_hex")
}}

valid_optional_webauthn_aal3_flags if {{
  is_string(input.authenticator_data_hex)
  count(input.authenticator_data_hex) >= 74
  regex.match("^[0-9a-f]+$", input.authenticator_data_hex)
  regex.match("^[02468ace][57]$", substring(input.authenticator_data_hex, 64, 2))
  valid_optional_webauthn_rpid_hash
}}

valid_optional_webauthn_rpid_hash if {{
  not crypto_primitives.has_field(input, "relying_party_id")
}}

valid_optional_webauthn_rpid_hash if {{
  is_string(input.relying_party_id)
  substring(input.authenticator_data_hex, 0, 64) == crypto.sha256(input.relying_party_id)
}}

default allow_edge_ota_install := false

allow_edge_ota_install if {{
  input.cross_region_plaintext_egress_prohibited == true
  is_number(input.ab_rollback_watchdog_timeout_s)
  floor(input.ab_rollback_watchdog_timeout_s) == input.ab_rollback_watchdog_timeout_s
  input.ab_rollback_watchdog_timeout_s >= 15
  input.ab_rollback_watchdog_timeout_s <= 600
  is_number(input.security_rollback_index)
  floor(input.security_rollback_index) == input.security_rollback_index
  input.security_rollback_index >= 1
  valid_optional_ota_manifest_expiry
  input.primary_release_signature.signer_key_fingerprint != input.secondary_cosigner_signature.signer_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.primary_release_signature)
  crypto_primitives.valid_canonical_signature(input.secondary_cosigner_signature)
}}

valid_optional_ota_manifest_expiry if {{
  not crypto_primitives.has_field(input, "manifest_expires_unix_ms")
}}

valid_optional_ota_manifest_expiry if {{
  is_number(input.manifest_expires_unix_ms)
  is_number(input.published_time.observed_unix_ms)
  input.manifest_expires_unix_ms > input.published_time.observed_unix_ms
}}

default allow_pomw_frame := false

allow_pomw_frame if {{
  input.integration_window_s > 0
  input.electrical.rms_line_voltage_v >= 100.0
  input.electrical.rms_line_voltage_v <= 690.0
  input.electrical.fundamental_grid_freq_hz >= 47.0
  input.electrical.fundamental_grid_freq_hz <= 63.0
  input.electrical.active_power_w >= 0
  input.electrical.apparent_power_va >= 0
  input.electrical.apparent_power_va >= input.electrical.active_power_w
  valid_optional_pomw_baseload
}}

valid_optional_pomw_baseload if {{
  not crypto_primitives.has_field(input, "iso14955_auxiliary_baseload_power_w")
}}

valid_optional_pomw_baseload if {{
  is_number(input.iso14955_auxiliary_baseload_power_w)
  input.iso14955_auxiliary_baseload_power_w >= 0
  input.iso14955_auxiliary_baseload_power_w <= input.electrical.active_power_w
}}

default allow_genealogy_node := false

allow_genealogy_node if {{
  input.output_mass_kg >= 0
  crypto_primitives.valid_canonical_signature(input.node_signature)
  valid_optional_distinct_parents
  valid_optional_lot_merge_arity
  valid_optional_osp_time_order
}}

valid_optional_distinct_parents if {{
  not crypto_primitives.has_field(input, "parent_edges")
}}

valid_optional_distinct_parents if {{
  is_array(input.parent_edges)
  unique_parents := {{pe.parent_node_digest | some pe in input.parent_edges}}
  count(unique_parents) == count(input.parent_edges)
}}

valid_optional_lot_merge_arity if {{
  not crypto_primitives.has_field(input, "node_kind")
}}

valid_optional_lot_merge_arity if {{
  input.node_kind != "GENEALOGY_NODE_KIND_LOT_MERGE_ASSEMBLY"
}}

valid_optional_lot_merge_arity if {{
  input.node_kind == "GENEALOGY_NODE_KIND_LOT_MERGE_ASSEMBLY"
  is_array(input.parent_edges)
  count(input.parent_edges) >= 2
}}

valid_optional_osp_time_order if {{
  not crypto_primitives.has_field(input, "osp_hop")
}}

valid_optional_osp_time_order if {{
  input.osp_hop.inbound_receipt_unix_ms >= input.osp_hop.outbound_dispatch_unix_ms
}}

default allow_machine_state_bridge := false

allow_machine_state_bridge if {{
  input.previous_state_dwell_s >= 0
  valid_optional_state_transition
  count(input.active_protocol_mappings) >= 1
  input.gateway_signature.signer_key_fingerprint == input.asset.hardware_key_fingerprint
  crypto_primitives.valid_canonical_signature(input.gateway_signature)
}}

valid_optional_state_transition if {{
  not crypto_primitives.has_field(input, "previous_state")
}}

valid_optional_state_transition if {{
  input.previous_state != input.current_state
}}
"""

    rego_tests = f"""# SPDX-License-Identifier: Apache-2.0
# DO NOT EDIT — Deterministically generated by scripts/codegen.py (sigil-spec {version}).
# Native OPA v1.x Unit & Adversarial Policy Test Suite (`opa test --fail-on-empty -v gen/rego/`).

package sigil.v1.policies_test

import data.sigil.v1.commitment_privacy_guard
import data.sigil.v1.crypto_primitives
import data.sigil.v1.envelope_guard
import data.sigil.v1.guild_and_recovery_guard
import data.sigil.v1.rulepack_lockfile_guard
import data.sigil.v1.safety_hitl_and_ota_guard
import data.sigil.v1.settlement_time_guard
import data.sigil.v1.vault_drift_guard
import data.sigil.v1.zk_witness_privacy_guard

canon_low_s_sig := {{
  "scheme": "SIGNATURE_SCHEME_ECDSA_P256_EIP7951",
  "signer_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "signature_hex": "21212121212121212121212121212121212121212121212121212121212121211f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f",
}}

malleable_high_s_sig := {{
  "scheme": "SIGNATURE_SCHEME_ECDSA_P256_EIP7951",
  "signer_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "signature_hex": "21212121212121212121212121212121212121212121212121212121212121218000000000000000000000000000000000000000000000000000000000000001",
}}

test_crypto_low_s_accepted_and_high_s_rejected if {{
  crypto_primitives.valid_canonical_signature(canon_low_s_sig)
  not crypto_primitives.valid_canonical_signature(malleable_high_s_sig)
  crypto_primitives.valid_bn254_fe("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000")
  not crypto_primitives.valid_bn254_fe("3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
  crypto_primitives.valid_pallas_fe("4000000000000000000000000000000011111111111111111111111111111111")
  crypto_primitives.valid_canonical_signature({{
    "scheme": "SIGNATURE_SCHEME_ED25519",
    "signer_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "signature_hex": "33333333333333333333333333333333333333333333333333333333333333330101010101010101010101010101010101010101010101010101010101010100",
  }})
  not crypto_primitives.valid_canonical_signature({{
    "scheme": "SIGNATURE_SCHEME_ED25519",
    "signer_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "signature_hex": "3333333333333333333333333333333333333333333333333333333333333333ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  }})
  crypto_primitives.valid_ed25519_public_key("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
  not crypto_primitives.valid_ed25519_public_key("0100000000000000000000000000000000000000000000000000000000000000")
  not crypto_primitives.valid_ed25519_public_key("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
}}

test_envelope_guard_binds_device_key_and_low_s if {{
  valid_env := {{
    "header": {{
      "schema_version": {{"major": 0, "minor": 4, "patch": 0}},
      "envelope_id": "env-00000001",
      "monotonic_seq": 1,
      "observed_unix_ms": 1798156800000,
      "time_uncertainty_ms": 4,
      "prev_envelope_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "source_asset": {{
        "asset_urn": "urn:sigil:synthetic:bay-01:cnc-01",
        "deployment_mode": "DEPLOYMENT_MODE_MODE_A_SIDECAR",
        "process_archetype": "PROCESS_ARCHETYPE_ROTARY_SUBTRACTIVE",
        "hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      }},
    }},
    "payload_kind": "ENVELOPE_PAYLOAD_KIND_POMW_TELEMETRY_FRAME",
    "payload_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "hardware_signature": canon_low_s_sig,
  }}
  envelope_guard.allow_envelope with input as valid_env
  bad_env := json.patch(valid_env, [{{"op": "replace", "path": "/hardware_signature", "value": malleable_high_s_sig}}])
  not envelope_guard.allow_envelope with input as bad_env
  traced_env := json.patch(valid_env, [{{"op": "add", "path": "/header/w3c_traceparent", "value": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}}])
  envelope_guard.allow_envelope with input as traced_env
  bad_tp_env := json.patch(valid_env, [{{"op": "add", "path": "/header/w3c_traceparent", "value": "00-00000000000000000000000000000000-00f067aa0ba902b7-01"}}])
  not envelope_guard.allow_envelope with input as bad_tp_env
  envelope_guard.allow_dispatched_envelope_and_payload with input as {{
    "envelope": valid_env,
    "decoded_payload": {{
      "integration_window_s": 0.2,
      "electrical": {{"rms_line_voltage_v": 600.0, "fundamental_grid_freq_hz": 60.0, "active_power_w": 18500.0, "apparent_power_va": 19125.0}},
    }},
  }}
  not envelope_guard.allow_dispatched_envelope_and_payload with input as {{
    "envelope": valid_env,
    "decoded_payload": {{
      "integration_window_s": 0.2,
      "electrical": {{"rms_line_voltage_v": 600.0, "fundamental_grid_freq_hz": 40.0, "active_power_w": 18500.0, "apparent_power_va": 19125.0}},
    }},
  }}
  good_b64_env := object.union(valid_env, {{
    "payload_digest": "a81940220cf6f23a41bb0e9781882ae18871784b702597adf1707b372193e52b",
    "payload_base64": "c2lnaWwtdjAuNC4yLXN5bnRoZXRpYy1wb213LWZyYW1l",
  }})
  envelope_guard.allow_envelope with input as good_b64_env
  bad_b64_env := object.union(valid_env, {{"payload_base64": "c2lnaWwtdjAuNC4yLXN5bnRoZXRpYy1wb213LWZyYW1l"}})
  not envelope_guard.allow_envelope with input as bad_b64_env
  not envelope_guard.allow_dispatched_envelope_and_payload with input as {{
    "envelope": valid_env,
    "decoded_payload": {{
      "asset": {{"hardware_key_fingerprint": "9999999999999999999999999999999999999999999999999999999999999999"}},
      "integration_window_s": 0.2,
      "electrical": {{"rms_line_voltage_v": 600.0, "fundamental_grid_freq_hz": 60.0, "active_power_w": 18500.0, "apparent_power_va": 19125.0}},
    }},
  }}
  not envelope_guard.allow_dispatched_envelope_and_payload with input as {{
    "envelope": valid_env,
    "decoded_payload": {{
      "asset": {{"hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
      "vault_ipc_asset": {{"hardware_key_fingerprint": "9999999999999999999999999999999999999999999999999999999999999999"}},
      "integration_window_s": 0.2,
      "electrical": {{"rms_line_voltage_v": 600.0, "fundamental_grid_freq_hz": 60.0, "active_power_w": 18500.0, "apparent_power_va": 19125.0}},
    }},
  }}
  dir_env := object.union(valid_env, {{"payload_kind": "ENVELOPE_PAYLOAD_KIND_FIDO2_HITL_AND_OTA_DIRECTIVE"}})
  not envelope_guard.allow_dispatched_envelope_and_payload with input as {{
    "envelope": dir_env,
    "decoded_payload": {{
      "fido2_approval": {{
        "autonomous_unapproved_write_prohibited": true,
        "fido2_authenticator_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "fido2_hardware_signature": canon_low_s_sig,
        "approved_at_unix_ms": 1000,
        "shift_bound_expires_unix_ms": 2000,
      }},
      "ota_residency_manifest": {{"security_rollback_index": 0}},
    }},
  }}
}}

test_commitment_blocks_zero_or_false_leaf_count_leak if {{
  valid_cm := {{
    "epoch_cadence_s": 3600,
    "fixed_tree_depth": 10,
    "fixed_padded_leaf_count": 1024,
    "blinded_merkle_root": "5151515151515151515151515151515151515151515151515151515151515151",
    "blinded_leaf_count_commitment": "6161616161616161616161616161616161616161616161616161616161616161",
    "prev_epoch_merkle_root": "5050505050505050505050505050505050505050505050505050505050505050",
    "gateway_hardware_signature": canon_low_s_sig,
  }}
  commitment_privacy_guard.allow_public_commitment with input as valid_cm
  leaked_cm := object.union(valid_cm, {{"real_leaf_count": 0}})
  not commitment_privacy_guard.allow_public_commitment with input as leaked_cm
}}

test_settlement_and_rulepack_and_vault_guards if {{
  settlement_time_guard.allow_settlement_proof with input as {{
    "sync_source": "TIME_SYNC_SOURCE_NTS_RFC8915",
    "holdover_elapsed_ms": 5000,
    "time_uncertainty_ms": 4,
    "configured_max_uncertainty_ms": 250,
    "replayed_during_offline_catchup": false,
    "catch_up_decision": "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_LIVE",
  }}
  rulepack_lockfile_guard.allow_signed_rulepack with input as {{
    "eval_unix_ms": 1798156800000,
    "pack": {{
      "zero_hardcoded_jurisdiction_branching": true,
      "publisher_signature": canon_low_s_sig,
      "effectivity_window": {{"effective_from_unix_ms": 1767225600000, "effective_until_unix_ms": 0}},
    }},
  }}
  not vault_drift_guard.allow_param_drift_alert with input as {{
    "vault_ipc_asset": {{"deployment_mode": "DEPLOYMENT_MODE_MODE_B_INLINE_VAULT", "hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
    "baseline_tree_merkle_root": "1111111111111111111111111111111111111111111111111111111111111111",
    "observed_tree_merkle_root": "2222222222222222222222222222222222222222222222222222222222222222",
    "total_mutated_bytes": 1024,
    "authorized_maintenance_window_active": false,
    "severity": "DRIFT_SEVERITY_WARN_NON_CRITICAL_SETTING",
    "recommended_containment": "VAULT_CONTAINMENT_ACTION_LOG_AND_ALERT_ONLY",
    "diff_hunks": [{{"observed_shannon_entropy_bpb": 7.98}}],
    "vault_hardware_signature": canon_low_s_sig,
  }}
}}

test_zk_guild_and_ecosystem_guards if {{
  zk_witness_privacy_guard.allow_public_zk_proof with input as {{
    "proof_id": "zk-ok-0001",
    "scalar_field": "ZK_SCALAR_FIELD_BN254_FR",
    "zero_gcode_and_cycle_time_leakage_verified": true,
    "nullifier_hash_fe": "0000000000000000000000000000000000000000000000000000000000000002",
    "solidity_public_inputs": ["0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001"],
    "prover_signature": canon_low_s_sig,
  }}
  not zk_witness_privacy_guard.allow_public_zk_proof with input as {{
    "proof_id": "zk-bad-elem0",
    "scalar_field": "ZK_SCALAR_FIELD_BN254_FR",
    "zero_gcode_and_cycle_time_leakage_verified": true,
    "nullifier_hash_fe": "0000000000000000000000000000000000000000000000000000000000000002",
    "solidity_public_inputs": ["3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001"],
    "prover_signature": canon_low_s_sig,
  }}
  not zk_witness_privacy_guard.allow_public_zk_proof with input as {{
    "proof_id": "urn:uuid:019400a0-1234-7000-8000-000000000001",
    "scalar_field": "ZK_SCALAR_FIELD_BN254_FR",
    "zero_gcode_and_cycle_time_leakage_verified": true,
    "nullifier_hash_fe": "0000000000000000000000000000000000000000000000000000000000000002",
    "solidity_public_inputs": ["0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001"],
    "prover_signature": canon_low_s_sig,
  }}
  not zk_witness_privacy_guard.allow_public_zk_proof with input as {{
    "proof_id": "zk-chain-mismatch",
    "target_chain_id": 42161,
    "scalar_field": "ZK_SCALAR_FIELD_BN254_FR",
    "zero_gcode_and_cycle_time_leakage_verified": true,
    "nullifier_hash_fe": "0000000000000000000000000000000000000000000000000000000000000002",
    "solidity_public_inputs": ["0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001"],
    "prover_signature": canon_low_s_sig,
  }}
  not safety_hitl_and_ota_guard.allow_mcp_copilot_commit with input as {{
    "autonomous_unapproved_write_prohibited": true,
    "fido2_authenticator_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "fido2_hardware_signature": canon_low_s_sig,
    "approved_at_unix_ms": 1000,
    "shift_bound_expires_unix_ms": 5000,
    "authenticator_data_hex": "9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a1d00000001",
  }}
  not zk_witness_privacy_guard.allow_public_zk_proof with input as {{
    "proof_id": "zk-nested-leak",
    "scalar_field": "ZK_SCALAR_FIELD_BN254_FR",
    "zero_gcode_and_cycle_time_leakage_verified": true,
    "nullifier_hash_fe": "0000000000000000000000000000000000000000000000000000000000000002",
    "solidity_public_inputs": ["0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001"],
    "nested_meta": {{"rotary_witness": {{"spindle_mechanical_work_mj": 100}}}},
    "prover_signature": canon_low_s_sig,
  }}
  not guild_and_recovery_guard.allow_guild_clearing_bid with input as {{
    "trust_tier": "GUILD_TRUST_TIER_TIER_C_REMNANT_AND_ROUGHING",
    "k_anonymity_cohort": {{"anonymity_set_size_k": 3, "coarse_region_geohash_prefix": "dpz8"}},
    "window_earliest_start_unix_ms": 100,
    "window_latest_completion_unix_ms": 200,
    "bidder_ephemeral_signature": canon_low_s_sig,
  }}
  safety_hitl_and_ota_guard.allow_cre_oracle_attestation with input as {{
    "don_quorum_signers_m": 5,
    "don_total_nodes_n": 7,
    "oracle_quorum_signature": canon_low_s_sig,
  }}
  not safety_hitl_and_ota_guard.allow_cre_oracle_attestation with input as {{
    "don_quorum_signers_m": 3,
    "don_total_nodes_n": 7,
    "oracle_quorum_signature": canon_low_s_sig,
  }}
  not safety_hitl_and_ota_guard.allow_cre_oracle_attestation with input as {{
    "don_quorum_signers_m": 5,
    "don_total_nodes_n": 3,
    "oracle_quorum_signature": canon_low_s_sig,
  }}
  safety_hitl_and_ota_guard.allow_pomw_frame with input as {{
    "integration_window_s": 0.2,
    "electrical": {{"rms_line_voltage_v": 600.0, "fundamental_grid_freq_hz": 60.0, "active_power_w": 18500.0, "apparent_power_va": 19125.0}},
  }}
  not safety_hitl_and_ota_guard.allow_genealogy_node with input as {{
    "output_mass_kg": 10.0,
    "node_signature": canon_low_s_sig,
    "osp_hop": {{"outbound_dispatch_unix_ms": 2000, "inbound_receipt_unix_ms": 1000}},
  }}
  safety_hitl_and_ota_guard.allow_machine_state_bridge with input as {{
    "previous_state_dwell_s": 120.0,
    "active_protocol_mappings": [{{"source_protocol": "INDUSTRIAL_FIELD_PROTOCOL_MTCONNECT_V2"}}],
    "asset": {{"hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
    "gateway_signature": canon_low_s_sig,
  }}
  rulepack_lockfile_guard.allow_rulepack_attestation with input as {{
    "evaluated_vertex_count": 5,
    "compliant": true,
    "violation_count": 0,
    "effectivity_status": "EFFECTIVITY_WINDOW_STATUS_ACTIVE_IN_FORCE",
    "evaluator_signature": canon_low_s_sig,
  }}
  guild_and_recovery_guard.allow_dead_tpm_rotation with input as {{
    "failed_tpm_ek_fingerprint": "1111111111111111111111111111111111111111111111111111111111111111",
    "replacement_tpm_ek_fingerprint": "2222222222222222222222222222222222222222222222222222222222222222",
    "failed_device_signing_key_fingerprint": "3333333333333333333333333333333333333333333333333333333333333333",
    "replacement_device_signing_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "replacement_tpm_attestation_signature": canon_low_s_sig,
    "owner_authorization_signature": {{
      "scheme": "SIGNATURE_SCHEME_ECDSA_P256_EIP7951",
      "signer_key_fingerprint": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "signature_hex": canon_low_s_sig.signature_hex,
    }},
  }}
  # RT7-01: Omitting diff_hunks or passing [] MUST NOT bypass ransomware lockout via negation-as-failure
  not vault_drift_guard.allow_param_drift_alert with input as {{
    "vault_ipc_asset": {{"deployment_mode": "DEPLOYMENT_MODE_MODE_B_INLINE_VAULT", "hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
    "baseline_tree_merkle_root": "1111111111111111111111111111111111111111111111111111111111111111",
    "observed_tree_merkle_root": "2222222222222222222222222222222222222222222222222222222222222222",
    "total_mutated_bytes": 1024,
    "authorized_maintenance_window_active": false,
    "severity": "DRIFT_SEVERITY_WARN_NON_CRITICAL_SETTING",
    "recommended_containment": "VAULT_CONTAINMENT_ACTION_LOG_AND_ALERT_ONLY",
    "diff_hunks": [],
    "vault_hardware_signature": canon_low_s_sig,
  }}
  # RT4-05: WebAuthn rpIdHash mismatch MUST be rejected in Rego
  not safety_hitl_and_ota_guard.allow_mcp_copilot_commit with input as {{
    "autonomous_unapproved_write_prohibited": true,
    "fido2_authenticator_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "fido2_hardware_signature": canon_low_s_sig,
    "approved_at_unix_ms": 1000,
    "shift_bound_expires_unix_ms": 5000,
    "relying_party_id": "mrp.sigilprotocol.org",
    "authenticator_data_hex": "00000000000000000000000000000000000000000000000000000000000000000500000001",
  }}
  # RT6-03: Dead PROFIsafe black-channel without STO/SLS/PoseCollapse MUST be rejected
  not safety_hitl_and_ota_guard.allow_edge_reflex_event with input as {{
    "behind_certified_physical_safety_relays": true,
    "sense_to_actuate_latency_s": 0.002,
    "configured_latency_budget_s": 0.005,
    "observed_threshold_ratio": 1.2,
    "trigger_kind": "REFLEX_TRIGGER_KIND_ROBOT_SSM_SLS_OR_STO_ZONE_BREACH",
    "actuation_response": "PHYSICAL_ACTUATION_RESPONSE_HARDWARE_FEED_HOLD",
    "vault_or_cell_asset": {{"hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
    "hardware_signature": canon_low_s_sig,
    "robot_safety_telemetry": {{
      "observed_human_separation_m": 0.10,
      "required_protective_separation_sp_m": 1.25,
      "cip_safety_or_profisafe_black_channel_healthy": false,
    }},
  }}
  # RT7-05: Bridge self-transition (previous_state == current_state) MUST be rejected
  not safety_hitl_and_ota_guard.allow_machine_state_bridge with input as {{
    "previous_state": "MACHINE_EXECUTION_STATE_ACTIVE_EXECUTING",
    "current_state": "MACHINE_EXECUTION_STATE_ACTIVE_EXECUTING",
    "previous_state_dwell_s": 10.0,
    "active_protocol_mappings": [{{"source_protocol": "INDUSTRIAL_FIELD_PROTOCOL_MTCONNECT_V2"}}],
    "asset": {{"hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
    "gateway_signature": canon_low_s_sig,
  }}
  # RT5-07: Forged holdover_elapsed_ms != (observed - last_sync) MUST be rejected
  not settlement_time_guard.allow_settlement_proof with input as {{
    "sync_source": "TIME_SYNC_SOURCE_NTS_RFC8915",
    "observed_unix_ms": 1798156800000,
    "last_authenticated_sync_unix_ms": 1795564800000,
    "holdover_elapsed_ms": 5000,
    "time_uncertainty_ms": 4,
    "configured_max_uncertainty_ms": 250,
    "replayed_during_offline_catchup": false,
    "catch_up_decision": "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_LIVE",
  }}
  # BP-13: Expired OTA manifest (manifest_expires_unix_ms <= published_time.observed_unix_ms) MUST be rejected
  not safety_hitl_and_ota_guard.allow_edge_ota_install with input as {{
    "cross_region_plaintext_egress_prohibited": true,
    "ab_rollback_watchdog_timeout_s": 180,
    "security_rollback_index": 4,
    "published_time": {{"observed_unix_ms": 1798156800000}},
    "manifest_expires_unix_ms": 1798156800000,
    "primary_release_signature": canon_low_s_sig,
    "secondary_cosigner_signature": {{
      "scheme": "SIGNATURE_SCHEME_ECDSA_P256_EIP7951",
      "signer_key_fingerprint": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "signature_hex": canon_low_s_sig.signature_hex,
    }},
  }}
  # RT8-06: BabyBear 8x31-bit lane prime bound
  crypto_primitives.valid_babybear_packed_fe("780000000000000077ffffff0000000100000002000000030000000400000005")
  not crypto_primitives.valid_babybear_packed_fe("7800000100000000000000000000000000000000000000000000000000000000")
  # RT9-04: Negative holdover_elapsed_ms MUST be rejected in settlement_time_guard
  not settlement_time_guard.allow_settlement_proof with input as {{
    "sync_source": "TIME_SYNC_SOURCE_NTS_RFC8915",
    "holdover_elapsed_ms": -5000,
    "time_uncertainty_ms": 4,
    "configured_max_uncertainty_ms": 250,
    "replayed_during_offline_catchup": false,
    "catch_up_decision": "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_LIVE",
  }}
  # RT9-03: MetrologyReconciliationFrame forged residual MUST be rejected
  not settlement_time_guard.allow_metrology_reconciliation with input as {{
    "period_start_unix_ms": 1000,
    "period_end_unix_ms": 2000,
    "revenue_meter_tag": {{
      "legal_class": "METER_LEGAL_CLASS_TRADE_APPROVED_REVENUE",
      "authority": "LEGAL_METROLOGY_AUTHORITY_CA_MC",
      "calibration_status": "CALIBRATION_STATUS_VALID",
      "pattern_approval_id": "MC-AE-2491",
    }},
    "revenue_meter_energy_j": 500000000.0,
    "summed_submeter_energy_j": 420000000.0,
    "unmetered_balance_energy_j": 80000000.0,
    "reconciliation_residual_ratio": 0.01,
  }}
  # RT9-04: Fractional security_rollback_index MUST be rejected
  not safety_hitl_and_ota_guard.allow_edge_ota_install with input as {{
    "cross_region_plaintext_egress_prohibited": true,
    "ab_rollback_watchdog_timeout_s": 180,
    "security_rollback_index": 1.5,
    "primary_release_signature": canon_low_s_sig,
    "secondary_cosigner_signature": {{
      "scheme": "SIGNATURE_SCHEME_ECDSA_P256_EIP7951",
      "signer_key_fingerprint": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "signature_hex": canon_low_s_sig.signature_hex,
    }},
  }}
  # RT11-02: Non-string fields MUST evaluate cleanly to false under --strict-builtin-errors
  not crypto_primitives.valid_canonical_signature({{
    "scheme": "SIGNATURE_SCHEME_ECDSA_P256_EIP7951",
    "signer_key_fingerprint": 12345,
    "signature_hex": false,
  }})
  # RT11-03: NFPA 660 wet-scrubber H2 lock without utility_interlock_telemetry MUST be rejected
  not safety_hitl_and_ota_guard.allow_edge_reflex_event with input as {{
    "behind_certified_physical_safety_relays": true,
    "sense_to_actuate_latency_s": 0.002,
    "configured_latency_budget_s": 0.005,
    "observed_threshold_ratio": 1.2,
    "trigger_kind": "REFLEX_TRIGGER_KIND_NFPA484_WET_SCRUBBER_HYDROGEN_LOCK",
    "actuation_response": "PHYSICAL_ACTUATION_RESPONSE_HARD_BLOCK_CYCLE_START",
    "vault_or_cell_asset": {{"hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
    "hardware_signature": canon_low_s_sig,
  }}
  # RT12-01: LOT_MERGE_ASSEMBLY duplicate parent_node_digest self-merge MUST be rejected
  not safety_hitl_and_ota_guard.allow_genealogy_node with input as {{
    "node_kind": "GENEALOGY_NODE_KIND_LOT_MERGE_ASSEMBLY",
    "output_mass_kg": 20.0,
    "parent_edges": [
      {{"parent_node_digest": "1111111111111111111111111111111111111111111111111111111111111111"}},
      {{"parent_node_digest": "1111111111111111111111111111111111111111111111111111111111111111"}},
    ],
    "node_signature": canon_low_s_sig,
  }}
  # RT12-02: Outer process_archetype split-brain vs solidity_public_inputs[4] MUST be rejected
  not zk_witness_privacy_guard.allow_public_zk_proof with input as {{
    "proof_id": "zk-arch-split-brain",
    "process_archetype": "PROCESS_ARCHETYPE_THERMAL_BATCH",
    "scalar_field": "ZK_SCALAR_FIELD_BN254_FR",
    "zero_gcode_and_cycle_time_leakage_verified": true,
    "nullifier_hash_fe": "0000000000000000000000000000000000000000000000000000000000000002",
    "solidity_public_inputs": ["0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000001"],
    "prover_signature": canon_low_s_sig,
  }}
  # RT12-03: Zero-diff hunk (baseline_slice_sha256 == observed_slice_sha256) MUST be rejected
  not vault_drift_guard.allow_param_drift_alert with input as {{
    "vault_ipc_asset": {{"deployment_mode": "DEPLOYMENT_MODE_MODE_B_INLINE_VAULT", "hardware_key_fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
    "baseline_tree_merkle_root": "1111111111111111111111111111111111111111111111111111111111111111",
    "observed_tree_merkle_root": "2222222222222222222222222222222222222222222222222222222222222222",
    "total_mutated_bytes": 1,
    "authorized_maintenance_window_active": false,
    "severity": "DRIFT_SEVERITY_HIGH_QUALITY_METROLOGY_HOLD",
    "recommended_containment": "VAULT_CONTAINMENT_ACTION_BLOCK_NEXT_CYCLE_START",
    "diff_hunks": [{{"observed_shannon_entropy_bpb": 1.0, "changed_byte_length": 1, "baseline_slice_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "observed_slice_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}],
    "vault_hardware_signature": canon_low_s_sig,
  }}
}}
"""

    return {
        "gen/rego/sigil/v1/crypto_primitives.rego": crypto_rego,
        "gen/rego/sigil/v1/envelope_guard.rego": envelope_rego,
        "gen/rego/sigil/v1/settlement_time_guard.rego": settlement_rego,
        "gen/rego/sigil/v1/commitment_privacy_guard.rego": commitment_rego,
        "gen/rego/sigil/v1/vault_drift_guard.rego": vault_rego,
        "gen/rego/sigil/v1/rulepack_lockfile_guard.rego": rulepack_rego,
        "gen/rego/sigil/v1/zk_witness_privacy_guard.rego": zk_rego,
        "gen/rego/sigil/v1/guild_and_recovery_guard.rego": guild_rego,
        "gen/rego/sigil/v1/safety_hitl_and_ota_guard.rego": ecosystem_rego,
        "gen/rego/sigil/v1/policies_test.rego": rego_tests,
    }


def _collect_repo_raw_bytes(root: Path) -> dict[str, bytes]:
    raw_map: dict[str, bytes] = {}
    root_str = str(root)
    for dirpath, dirnames, filenames in os.walk(root_str, topdown=True, followlinks=False):
        kept_dirs: list[str] = []
        for d in dirnames:
            if d in SKIP_DIRS:
                continue
            dp = os.path.join(dirpath, d)
            if os.path.islink(dp):
                raise ValueError(f"Symlink prohibited inside repository: {Path(dp).relative_to(root).as_posix()}")
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in filenames:
            if fn in SKIP_FILENAMES or fn.endswith(".tsbuildinfo"):
                continue
            fp = os.path.join(dirpath, fn)
            if os.path.islink(fp):
                raise ValueError(f"Symlink prohibited inside repository: {Path(fp).relative_to(root).as_posix()}")
            rel = os.path.relpath(fp, root_str).replace("\\", "/")
            with open(fp, "rb") as fh:
                raw_map[rel] = fh.read()
    return raw_map


def compute_all_artifacts(root: Path, raw_cache: dict[str, bytes] | None = None) -> tuple[dict[str, str], str]:
    manifest = json.loads(_read_lf_cached(root, "spec.manifest.json", raw_cache))
    version = manifest["version"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        raise ValueError(f"Unsafe or invalid SemVer version in spec.manifest.json: {version!r}")

    if raw_cache is not None:
        proto_rel_paths = sorted(rp for rp in raw_cache if rp.startswith("proto/sigil/") and rp.endswith(".proto"))
    else:
        proto_rel_paths = sorted(
            p.relative_to(root).as_posix()
            for p in (root / "proto" / "sigil").rglob("*.proto")
        )
    raw_protos = {rp: parse_proto_file(rp, _read_lf_cached(root, rp, raw_cache)) for rp in proto_rel_paths}
    visited: set[str] = set()
    protos: list[dict[str, Any]] = []

    def _visit(rp: str) -> None:
        if rp in visited:
            return
        visited.add(rp)
        for imp in raw_protos[rp]["imports"]:
            imp_rp = f"proto/{imp}"
            if imp_rp in raw_protos:
                _visit(imp_rp)
        protos.append(raw_protos[rp])

    for rp in proto_rel_paths:
        _visit(rp)

    if raw_cache is not None:
        abi_rel_paths = sorted(rp for rp in raw_cache if rp.startswith("abi/") and rp.endswith(".abi.json"))
    else:
        abi_rel_paths = sorted(
            p.relative_to(root).as_posix()
            for p in (root / "abi").rglob("*.abi.json")
        )
    abis = {rp: json.loads(_read_lf_cached(root, rp, raw_cache)) for rp in abi_rel_paths}

    generated: dict[str, str] = {}
    generated.update(generate_rust(version, protos))
    generated.update(generate_ts(version, protos, abis))
    generated.update(generate_python(version, protos, abis))
    generated.update(generate_solidity(version, protos, abis))
    generated.update(generate_rego(version, protos))

    # BP-38: Deterministic offline air-gapped JSON Schema $id -> path + SHA-256 catalog
    schema_catalog_entries: dict[str, dict[str, Any]] = {}
    if raw_cache is not None:
        schema_cat_rels = sorted(
            rp for rp in raw_cache
            if (rp.startswith("schemas/") and rp.endswith(".schema.json"))
            or (rp.startswith("schemas/zk/") and rp.endswith(".json") and "/" not in rp[len("schemas/zk/"):])
            or (rp.startswith("hcl/schema/") and rp.endswith(".json") and "/" not in rp[len("hcl/schema/"):])
        )
    else:
        schema_cat_rels = sorted(
            sp.relative_to(root).as_posix()
            for sp in (
                list((root / "schemas").rglob("*.schema.json"))
                + list((root / "schemas" / "zk").glob("*.json"))
                + list((root / "hcl" / "schema").glob("*.json"))
            )
        )
    for s_rel in schema_cat_rels:
        s_txt = _read_lf_cached(root, s_rel, raw_cache)
        raw_sb = s_txt.encode("utf-8")
        sd = json.loads(s_txt)
        if "$id" in sd:
            schema_catalog_entries[sd["$id"]] = {
                "relative_path": s_rel,
                "sha256": sha256_bytes(raw_sb),
                "bytes": len(raw_sb),
                "dialect": sd.get("$schema", ""),
            }
    generated["schemas/schema_catalog.json"] = json.dumps({
        "$comment": "SPDX-License-Identifier: Apache-2.0 | Deterministic Offline Air-Gapped JSON Schema Catalog (BP-38 — DO NOT EDIT)",
        "spec_version": version,
        "schema_count": len(schema_catalog_entries),
        "schemas_by_id": dict(sorted(schema_catalog_entries.items())),
    }, indent=2) + "\n"

    # BP-43: Deterministic ECMA-424 (CycloneDX v1.7) Cryptographic Bill of Materials (CBOM)
    generated["spec/security/sigil-spec.cbom.json"] = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "component": {
                "type": "specification",
                "name": "sigil-spec",
                "version": version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            }
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:ecdsa-p256-eip7951",
                "name": "ECDSA-P256-SHA256-LowS",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "secp256r1",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 0,
                        "cryptoFunctions": ["sign", "verify"],
                    },
                    "oid": "1.2.840.10045.4.3.2",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:ed25519-rfc8032",
                "name": "Ed25519-Canonical-NoTorsion",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "Ed25519",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 0,
                        "cryptoFunctions": ["sign", "verify"],
                    },
                    "oid": "1.3.101.112",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:rsapss-tpm2-2048-4096",
                "name": "RSASSA-PSS-SHA256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "2048-4096",
                        "classicalSecurityLevel": 112,
                        "nistQuantumSecurityLevel": 0,
                        "cryptoFunctions": ["sign", "verify"],
                    },
                    "oid": "1.2.840.113549.1.1.10",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:sha256-rfc6962",
                "name": "SHA-256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "hash",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 2,
                        "cryptoFunctions": ["digest"],
                    },
                    "oid": "2.16.840.1.101.3.4.2.1",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:keccak256-evm",
                "name": "Keccak-256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "hash",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 2,
                        "cryptoFunctions": ["digest"],
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:poseidon2-bn254-pallas",
                "name": "Poseidon2-BN254Fr-PallasFp",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "hash",
                        "parameterSetIdentifier": "BN254-Fr/Pallas-Fp",
                        "classicalSecurityLevel": 128,
                        "cryptoFunctions": ["digest"],
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:aes-256-gcm",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "mode": "gcm",
                        "classicalSecurityLevel": 256,
                        "nistQuantumSecurityLevel": 5,
                        "cryptoFunctions": ["encrypt", "decrypt"],
                    },
                    "oid": "2.16.840.1.101.3.4.1.46",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:chacha20-poly1305",
                "name": "ChaCha20-Poly1305 (RFC 8439)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "classicalSecurityLevel": 256,
                        "nistQuantumSecurityLevel": 5,
                        "cryptoFunctions": ["encrypt", "decrypt"],
                    },
                    "oid": "1.2.840.113549.1.9.16.3.18",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:ml-dsa-65-fips204",
                "name": "ML-DSA-65 (NIST FIPS 204 / Hybrid P-256)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "65",
                        "classicalSecurityLevel": 192,
                        "nistQuantumSecurityLevel": 3,
                        "cryptoFunctions": ["sign", "verify"],
                    },
                    "oid": "2.16.840.1.101.3.4.3.18",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:slh-dsa-sha2-128s-fips205",
                "name": "SLH-DSA-SHA2-128s (NIST FIPS 205)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "SHA2-128s",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 1,
                        "cryptoFunctions": ["sign", "verify"],
                    },
                    "oid": "2.16.840.1.101.3.4.3.20",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:ml-kem-768-fips203",
                "name": "ML-KEM-768 (NIST FIPS 203)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "768",
                        "classicalSecurityLevel": 192,
                        "nistQuantumSecurityLevel": 3,
                        "cryptoFunctions": ["encapsulate", "decapsulate"],
                    },
                    "oid": "2.16.840.1.101.3.4.4.2",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:ml-kem-1024-fips203",
                "name": "ML-KEM-1024 (NIST FIPS 203)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "1024",
                        "classicalSecurityLevel": 256,
                        "nistQuantumSecurityLevel": 5,
                        "cryptoFunctions": ["encapsulate", "decapsulate"],
                    },
                    "oid": "2.16.840.1.101.3.4.4.3",
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:blake3-256",
                "name": "BLAKE3-256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "hash",
                        "classicalSecurityLevel": 128,
                        "nistQuantumSecurityLevel": 2,
                        "cryptoFunctions": ["digest"],
                    },
                },
            },
        ],
    }, indent=2) + "\n"

    if raw_cache is not None:
        extra_inputs = []
        if "key_sovereignty.json" in raw_cache:
            extra_inputs.append("key_sovereignty.json")
        if "proto/zk_witness.proto" in raw_cache:
            extra_inputs.append("proto/zk_witness.proto")
        extra_inputs.extend(
            rp for rp in raw_cache
            if (rp.startswith("spec/") and rp.endswith((".md", ".json")) and not rp.endswith("/sigil-spec.cbom.json"))
            or (rp.startswith("hcl/") and rp.endswith((".json", ".yaml", ".yml")))
            or (rp.startswith("scripts/") and "/" not in rp[len("scripts/"):] and rp.endswith((".py", ".mjs")))
        )
        schema_inputs = [
            rp for rp in raw_cache
            if rp.startswith("schemas/")
            and rp.endswith((".json", ".jsonld", ".proto", ".yaml", ".yml"))
            and not rp.endswith("/schema_catalog.json")
        ]
    else:
        extra_inputs = []
        if (root / "key_sovereignty.json").exists():
            extra_inputs.append("key_sovereignty.json")
        if (root / "proto" / "zk_witness.proto").exists():
            extra_inputs.append("proto/zk_witness.proto")
        if (root / "spec").exists():
            extra_inputs.extend(
                p.relative_to(root).as_posix()
                for p in (root / "spec").rglob("*")
                if p.is_file() and p.suffix in (".md", ".json") and p.name != "sigil-spec.cbom.json"
            )
        if (root / "hcl").exists():
            extra_inputs.extend(
                p.relative_to(root).as_posix()
                for p in (root / "hcl").rglob("*")
                if p.is_file() and p.suffix in (".json", ".yaml", ".yml")
            )
        if (root / "scripts").exists():
            extra_inputs.extend(
                p.relative_to(root).as_posix()
                for p in (root / "scripts").glob("*")
                if p.is_file() and p.suffix in (".py", ".mjs")
            )
        schema_inputs = [
            p.relative_to(root).as_posix()
            for p in (root / "schemas").rglob("*")
            if p.is_file() and p.suffix in (".json", ".jsonld", ".proto", ".yaml", ".yml") and p.name != "schema_catalog.json"
        ]
    input_paths = sorted(
        ["spec.manifest.json", "buf.yaml", "buf.gen.yaml"]
        + extra_inputs
        + proto_rel_paths
        + abi_rel_paths
        + schema_inputs
    )
    inputs_meta = {}
    for rp in input_paths:
        raw = _read_lf_cached(root, rp, raw_cache).encode("utf-8")
        inputs_meta[rp] = {"sha256": sha256_bytes(raw), "bytes": len(raw)}

    outputs_meta = {}
    for rp in sorted(generated.keys()):
        raw = generated[rp].encode("utf-8")
        outputs_meta[rp] = {"sha256": sha256_bytes(raw), "bytes": len(raw)}

    generator_raw = _read_lf_cached(root, "scripts/codegen.py", raw_cache).encode("utf-8")
    tree_concat = "".join(
        f"{k}:{v['sha256']}\n"
        for k, v in sorted({**inputs_meta, **outputs_meta}.items())
    ).encode("utf-8")

    lock_obj = {
        "$comment": "SPDX-License-Identifier: Apache-2.0 | Deterministic Codegen Lockfile (SPEC-01.2 — v0.4.0)",
        "spec_version": version,
        "generator": "scripts/codegen.py",
        "generator_sha256": sha256_bytes(generator_raw),
        "bundle_merkle_root_sha256": sha256_bytes(tree_concat),
        "inputs": inputs_meta,
        "outputs": outputs_meta,
    }
    generated["codegen.lock.json"] = json.dumps(lock_obj, indent=2) + "\n"
    return generated, version


def compute_sha256sums(
    root: Path,
    pending_files: dict[str, str] | None = None,
    raw_cache: dict[str, bytes] | None = None,
) -> str:
    pending = pending_files or {}
    source_map = raw_cache if raw_cache is not None else _collect_repo_raw_bytes(root)
    tracked: dict[str, bytes] = {}
    for rel, raw in source_map.items():
        if rel == "SHA256SUMS":
            continue
        if b"\r\n" in raw:
            tracked[rel] = raw.decode("utf-8").replace("\r\n", "\n").encode("utf-8")
        else:
            raw.decode("utf-8")
            tracked[rel] = raw
    for rel, content in pending.items():
        if rel != "SHA256SUMS":
            tracked[rel] = content.encode("utf-8")
    return "\n".join(f"{sha256_bytes(tracked[rel])}  {rel}" for rel in sorted(tracked.keys())) + "\n"


def check_artifacts(root: Path, raw_cache: dict[str, bytes] | None = None) -> tuple[list[str], int, str]:
    """Verify all generated artifacts, codegen.lock.json, and SHA256SUMS in-process with a single filesystem pass."""
    raw_map = raw_cache if raw_cache is not None else _collect_repo_raw_bytes(root)
    generated, version = compute_all_artifacts(root, raw_cache=raw_map)
    drifted: list[str] = []
    for rel, expected in sorted(generated.items()):
        if rel not in raw_map:
            drifted.append(f"MISSING: {rel}")
        elif _read_lf_cached(root, rel, raw_map) != expected:
            drifted.append(f"DRIFTED: {rel}")
    expected_sums = compute_sha256sums(root, raw_cache=raw_map)
    if "SHA256SUMS" not in raw_map:
        drifted.append("MISSING: SHA256SUMS")
    elif _read_lf_cached(root, "SHA256SUMS", raw_map) != expected_sums:
        drifted.append("DRIFTED: SHA256SUMS")
    return drifted, len(generated), version


def main() -> int:
    parser = argparse.ArgumentParser(description="sigil-spec deterministic codegen & SHA-256 lockfile tool")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Write gen/*, codegen.lock.json, and SHA256SUMS")
    mode.add_argument("--check", action="store_true", help="Verify gen/*, codegen.lock.json, and SHA256SUMS are up to date")
    args = parser.parse_args()

    if args.write:
        raw_map = _collect_repo_raw_bytes(REPO_ROOT)
        generated, version = compute_all_artifacts(REPO_ROOT, raw_cache=raw_map)
        for rel, content in sorted(generated.items()):
            dest = REPO_ROOT / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            raw_b = content.encode("utf-8")
            dest.write_bytes(raw_b)
            raw_map[rel] = raw_b
        sums = compute_sha256sums(REPO_ROOT, raw_cache=raw_map)
        (REPO_ROOT / "SHA256SUMS").write_bytes(sums.encode("utf-8"))
        print(f"[OK] Generated {len(generated)} deterministic artifacts + SHA256SUMS for sigil-spec {version}.")
        return 0

    drifted, gen_count, version = check_artifacts(REPO_ROOT)
    generated = [None] * gen_count

    if drifted:
        print("[FAIL] Codegen or SHA256SUMS drift detected:", file=sys.stderr)
        for item in drifted:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(f"[OK] Bit-identical codegen lockfile & SHA256SUMS verified ({len(generated)} artifacts, sigil-spec {version}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
