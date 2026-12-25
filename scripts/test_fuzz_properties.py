#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
"""
Seeded Deterministic Property-Based & Adversarial Fuzzer (`scripts/test_fuzz_properties.py` — v0.4.4).
Runs fixed-seed fuzz tests across YAML parsing, RFC 8785 floats + depth caps, `\n` trailing-newline locks,
RFC 6962 odd-leaf Merkle trees, ZK multi-encoding evasion/depth guards, and 256-bit prime bounds.
"""

from __future__ import annotations

import base64
import bz2
import gzip
import lzma
import math
import random
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_fuzz_suite() -> list[str]:
    errs: list[str] = []
    rng = random.Random(20261224)

    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))

    import ci_verify
    import zk_schema_lint
    import sigil_spec.v1.types as py_types

    for bad_yaml, label in [
        ("", "empty"),
        ("# comment only\n", "comment-only"),
        ("a:\n\tb: 1\n", "tab-indent"),
        ("items:\n  - k: 1\n    k: 2\n", "nested-list-dup-key"),
        ("a: 'single'\n", "single-quoted-scalar"),
        ("a: []\n", "flow-list"),
        ("a: {x: 1}\n", "flow-map"),
        ("a: True\n", "non-canonical-bool"),
        ("a: null\n", "null-scalar"),
        ("a: 0123\n", "leading-zero-int"),
        ("x: 1e-6\n", "yaml11-vs-yaml12-ambiguous-dotless-sci"),
        ("x: 1.0e6\n", "yaml11-vs-yaml12-ambiguous-signless-sci"),
        ("sub:\na: 1\n", "dangling-empty-mapping-key"),
        ("a: !custom value\n", "single-bang-custom-tag"),
        ("a:\n  <<: *base\n", "yaml-merge-key"),
        ("a: 0x10\n", "hex-int"),
        ("a: 1_000\n", "underscore-int"),
        ("a: 12:30\n", "yaml11-sexagesimal"),
    ]:
        ok = False
        try:
            ci_verify.parse_strict_hcl_yaml(bad_yaml)
            ok = True
        except ValueError:
            pass
        if ok:
            errs.append(f"[FUZZ YAML] Invalid YAML `{label}` was accepted")

    if ci_verify.parse_strict_hcl_yaml("x: 1.0e-6\n") != {"x": 1e-6}:
        errs.append("[FUZZ YAML] Canonical scientific float `1.0e-6` failed to parse as float")

    tokens = ["a: 1", 'b: "x"', "  - item", "  - k: v", "  sub:", "    z: true", "\tbad: 1", ""]
    for _ in range(400):
        blob = "\n".join(rng.choice(tokens) for _ in range(rng.randint(1, 10))) + "\n"
        try:
            ci_verify.parse_strict_hcl_yaml(blob)
        except ValueError:
            pass
        except Exception as exc:
            errs.append(f"[FUZZ YAML CRASH] Unhandled {type(exc).__name__}: {exc}")
            break

    for i in range(500):
        if i < 150:
            bits = rng.getrandbits(64)
            val = struct.unpack(">d", bits.to_bytes(8, "big"))[0]
            if not math.isfinite(val):
                try:
                    py_types.jcs_canonicalize_str(val)
                    errs.append(f"[FUZZ JCS] Non-finite {val!r} accepted")
                except ValueError:
                    pass
                continue
        else:
            exp = rng.choice([-8, -7, -6, -5, 0, 19, 20, 21, 22])
            val = rng.choice([-1.0, 1.0]) * rng.uniform(0.5, 9.999999) * (10.0 ** exp)
        s = py_types.format_rfc8785_float(val)
        if (val == 0.0 and s != "0") or (val != 0.0 and float(s) != val):
            errs.append(f"[FUZZ JCS] Bit-exact roundtrip failed for {val!r} -> {s!r}")
        if 1e-6 <= abs(val) < 1e21 and "e" in s:
            errs.append(f"[FUZZ JCS] Scientific notation inside [1e-6, 1e21): {s!r}")

    deep_j: object = 1
    for _ in range(120):
        deep_j = [deep_j]
    depth_caught = False
    try:
        py_types.jcs_canonicalize_str(deep_j)
    except ValueError:
        depth_caught = True
    if not depth_caught:
        errs.append("[FUZZ JCS] Depth-120 nested array was not rejected by ValueError")

    if py_types.is_canonical_p256_low_s_hex(("21" * 32) + ("1f" * 32) + "\n"):
        errs.append("[FUZZ NL] P-256 helper accepted trailing newline")
    if py_types.is_canonical_ed25519_hex(("33" * 32) + ("01" * 31 + "00") + "\n"):
        errs.append("[FUZZ NL] Ed25519 helper accepted trailing newline")
    if not zk_schema_lint.check_field_element_hex(("01" * 32) + "\n", "ZK_SCALAR_FIELD_BN254_FR", "$"):
        errs.append("[FUZZ NL] ZK field element checker accepted trailing newline")

    ld, nd = b"SIGIL:V1:VAULT_LEAF\x00", b"SIGIL:V1:VAULT_NODE\x01"
    for _ in range(200):
        n = rng.randint(1, 25)
        leaves = [rng.randbytes(rng.randint(1, 32)) for _ in range(n)]
        if ci_verify.compute_rfc6962_merkle_hex(leaves, ld, nd) == ci_verify.compute_rfc6962_merkle_hex(leaves + [leaves[-1]], ld, nd):
            errs.append(f"[FUZZ MERKLE] CVE-2012-2459 collision at n={n}")
            break

    evasions = [
        {"note": "G\u200b01 X10 Y20"},
        {"note": "\uff27\uff10\uff11 \uff38\uff11\uff10 \uff39\uff12\uff10"},
        {"note": "G01 X10.5 Y-4.2 Z-0.5 F400".encode().hex()},
        {"blob": base64.urlsafe_b64encode(b"G01 X12.4 Y-4.1 Z-0.5 F400").rstrip(b"=").decode()},
        {"note": "G01%20X12.4%20Y-4.1%20Z-0.5"},
        {"note": "T04 M06\nG43 H04 Z50.0"},
        {"cy\u00e7le_time": 12.0},
        {"trace": "X12.405 Y-4.112 Z-0.500 F400\nX12.810 Y-4.112 Z-0.500"},
        {"blob": base64.b64encode(base64.b64encode(b"G01 X12.4 Y-4.1 Z-0.5 F400")).decode()},
        {"blob": base64.b32encode(b"G01 X12.4 Y-4.1 Z-0.5 F400").decode()},
        {"bytes_arr": list(b"G01 X12.4 Y-4.1 Z-0.5 F400")},
        {"block": "A-15.250 C182.400 F1200"},
        {"nc": "G1 X=12.4 Y=-4.1 Z=-0.5 F=400"},
        {"mesh": "solid p\nfacet normal 0 0 1\nouter loop\nvertex 12.4 -4.1 0.5\nendloop\nendfacet"},
        {"cad": "0\nSECTION\n2\nENTITIES\n0\nLWPOLYLINE"},
        {"note": "N10G01X12.4Y-4.1Z-0.5F400"},
        {"note": "X12.405Y-4.112Z-0.500F400"},
        {"arc": "G2I12.5J0.0F300"},
        {"drill": "G83 Z-25.0 Q3.0 R2.0 F120"},
        {"macro": "#100=12.405\n#101=-4.112\nWHILE[#100LT50.0]DO1"},
        {"cad": (" " * 72) + "S      1\n1H,,1H;,7HP,11HP.IGS;" + (" " * 51) + "G      1"},
        {"lines": ["G01", "X12.4", "Y-4.1", "Z-0.5", "F400"]},
        {"blob": base64.b64encode(b'{"p":"\\u0047\\u0030\\u0031 \\u005810 \\u005920"}').decode()},
        {"gz": base64.b64encode(gzip.compress(b"G01 X12.4 Y-4.1 Z-0.5 F400")).decode()},
        {"nc": "G01 X.500 Y-.250 Z-.050 F12."},
        {"lathe": "X20.0 Z0.0 F0.15\nX25.0 Z-2.5\nX25.0 Z-40.0"},
        {"lathe_cyc": "G71 U2.0 R0.5\nG71 P10 Q20 U0.4 W0.1 F0.25"},
        {"siemens": "N100 ;ROUGHING\nX=12.405 Z=-30.200 F=0.18"},
        {"b85": base64.b85encode(b"G01 X12.4 Y-4.1 Z-0.5 F400").decode("ascii")},
        {"bz": base64.b64encode(bz2.compress(b"G01 X12.4 Y-4.1 Z-0.5 F400")).decode("ascii")},
        {"xz": base64.b64encode(lzma.compress(b"G01 X12.4 Y-4.1 Z-0.5 F400")).decode("ascii")},
        {"pts": [{"x": 12.4, "y": -4.1, "z": -0.5}, {"x": 15.0, "y": -4.1, "z": -0.8}]},
    ]
    for ev in evasions:
        if not zk_schema_lint.lint_json_object(ev, is_public_proof=True):
            errs.append(f"[FUZZ ZK] Evasion bypassed zk_schema_lint: {ev!r}")

    deep_zk: object = "ok"
    for _ in range(200):
        deep_zk = [deep_zk]
    if not zk_schema_lint.lint_json_object(deep_zk):
        errs.append("[FUZZ ZK] Depth-200 array did not trigger max_depth violation")

    for i in range(300):
        fld = rng.choice(["ZK_SCALAR_FIELD_BN254_FR", "ZK_SCALAR_FIELD_PALLAS_FP"])
        mod = zk_schema_lint.PALLAS_FP_MODULUS if fld == "ZK_SCALAR_FIELD_PALLAS_FP" else zk_schema_lint.BN254_FR_MODULUS
        val = max(0, mod + rng.randint(-3, 3)) if i % 2 == 0 else rng.getrandbits(256)
        hx = format(val, "064x")
        if (len(zk_schema_lint.check_field_element_hex(hx, fld, "$")) == 0) != (0 <= val < mod):
            errs.append(f"[FUZZ PRIME] Prime bound mismatch on {fld} {hx}")
            break

    return errs


def main() -> int:
    errs = run_fuzz_suite()
    if errs:
        print(f"[FUZZ FAIL] {len(errs)} anomaly(ies):", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("[FUZZ PASS] 1,400+ deterministic YAML, JCS, Merkle, ZK-evasion & 256-bit prime-field fuzz probes passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
