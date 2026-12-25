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
    import codegen
    import verify_minisign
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
        ('a: 1\n"a": 2\n', "quoted-dup-key"),
        ("flag: y\n", "yaml11-y-bool"),
        ("\ufeffa: 1\n", "utf8-bom"),
        ("x: -0.0\n", "neg-zero-float"),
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
        {"pts": [[12.405, -4.112, -0.500], [15.010, -4.112, -0.800], [18.220, -3.950, -1.000]]},
        {"svg": '<path d="M 12.4 -4.1 L 15.0 -4.1 L 18.2 10.5 Z"/>'},
        {"gerber": "%FSLAX24Y24*%\nX124000Y-41000D01*\nX150000Y-41000D01*"},
        {"apt": "FEDRAT / 400.0\nGOTO / 12.405, -4.112, -0.500\nGOTO / 15.010, -4.112, -0.800"},
        {"scad": "difference() { cylinder(h=25, r=10); translate([0,0,-1]) cylinder(h=27, r=6); }"},
        {"gltf": '{"asset":{"version":"2.0"},"meshes":[{"primitives":[{"attributes":{"POSITION":0}}]}]}'},
        {"zst": base64.b64encode(b"\x28\xb5\x2f\xfd\x20\x15\xa9\x00\x00G01 X12.4 Y-4.1 Z-0.5").decode("ascii")},
        {"dnc": "X20.0 Z0.0\rX25.0 Z-2.5\rX25.0 Z-40.0"},
        {"nul": "G\x0001 X\x0012.4 Y\x00-4.1 Z\x00-0.5 F400"},
        {"u16": base64.b64encode("G01 X12.4 Y-4.1 Z-0.5 F400".encode("utf-16-le")).decode("ascii")},
        {"zip": base64.b64encode(b"PK\x03\x04\x14\x00\x00\x00part.nc").decode("ascii")},
        {"mime_b64": "RzAxIFgxMi40\nIFktNC4xIFot\nMC41IEY0MDA="},
        {"7z": base64.b64encode(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 24).decode("ascii")},
        {"rar5": base64.b64encode(b"Rar!\x1a\x07\x01\x00" + b"\x00" * 24).decode("ascii")},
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

    # RT5-02: Single-pass .proto comment lexer MUST NOT delete messages between `// ... /*` and `// ... */`
    lex_proto = (
        'syntax = "proto3";\npackage sigil.v1;\n'
        '// disallow glob proto/*/*.proto\n'
        'message PreservedSecurityMsg { uint64 nonce = 1; }\n'
        '// see */ above\n'
    )
    lex_ast = codegen.parse_proto_file("lex_test.proto", lex_proto)
    if [m["name"] for m in lex_ast["messages"]] != ["PreservedSecurityMsg"]:
        errs.append(f"[FUZZ RT5-02] Proto comment lexer dropped message: {lex_ast['messages']}")

    # RT5-06: Ed25519 small-order torsion & non-canonical y >= 2^255-19 rejection
    for bad_ed in (
        "01" + ("00" * 31),
        "00" * 32,
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "ed" + ("ff" * 30) + "7f",
    ):
        if py_types.is_valid_ed25519_public_key_hex(bad_ed):
            errs.append(f"[FUZZ RT5-06] Small-order or non-canonical Ed25519 key accepted: {bad_ed}")

    # RT6-01: Python RFC 8785 JCS idempotency on exact IEEE-754 integer-valued doubles vs 2^53+1 rejection
    if py_types.jcs_canonicalize_str({"big_exact": 150000000000000000000}) != '{"big_exact":150000000000000000000}':
        errs.append("[FUZZ RT6-01] JCS failed on exact IEEE-754 integer-valued double 1.5e20")
    inexact_rejected = False
    try:
        py_types.jcs_canonicalize_str({"inexact": 9007199254740993})
    except ValueError:
        inexact_rejected = True
    if not inexact_rejected:
        errs.append("[FUZZ RT6-01] Inexact 54-bit integer 2^53+1 was not rejected by JCS")

    # RT5-08: Hardened Minisign dual-filename spoofing, timestamp:0, and ANSI escape rejection
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as _fser
    import hashlib as _fh
    sk_m = Ed25519PrivateKey.generate()
    pk_m = sk_m.public_key().public_bytes(_fser.Encoding.Raw, _fser.PublicFormat.Raw)
    kid_m = b"SIGIL001"
    pub_b64 = base64.b64encode(b"Ed" + kid_m + pk_m).decode("ascii")
    art_m = b"buf-sha256-manifest"
    sig_m = sk_m.sign(_fh.blake2b(art_m, digest_size=64).digest())

    def _mk_msig(tc: str) -> str:
        gs = sk_m.sign(sig_m + tc.encode("utf-8"))
        return "\n".join([
            "untrusted comment: test",
            base64.b64encode(b"ED" + kid_m + sig_m).decode("ascii"),
            f"trusted comment: {tc}",
            base64.b64encode(gs).decode("ascii"),
        ])

    verify_minisign.verify_minisign_bytes(pub_b64, art_m, _mk_msig("timestamp:1731523892\tfile:sha256.txt\thashed"), expected_filename="sha256.txt")
    for bad_tc, lbl in [
        ("timestamp:1731523892\tfile:evil.txt\tnote:replaces file:sha256.txt", "dual-file-spoof"),
        ("timestamp:0\tfile:sha256.txt\thashed", "zero-timestamp"),
        ("timestamp:1731523892\tfile:sha256.txt\t\x1b[31mred", "ansi-escape"),
        ("timestamp:1731523892\tfile:sha256.txt\tnote:\u202etxt.live", "bidi-rtl-override"),
        ("timestamp:1731523892\tfile:sha256.txt\tnote:\u200bfile:evil.txt", "zwsp-smuggle"),
    ]:
        passed_bad = False
        try:
            verify_minisign.verify_minisign_bytes(pub_b64, art_m, _mk_msig(bad_tc), expected_filename="sha256.txt")
            passed_bad = True
        except ValueError:
            pass
        if passed_bad:
            errs.append(f"[FUZZ RT5-08] Minisign accepted malicious trusted comment ({lbl})")

    # RT9-01: Minisign MUST reject Curve25519 order-1 identity torsion public key wildcard forgery
    t_pub = base64.b64encode(b"Ed" + kid_m + bytes.fromhex("01" + "00" * 31)).decode("ascii")
    t_sig = bytes.fromhex("01" + "00" * 31 + "00" * 32)
    t_msig = "\n".join(["untrusted comment: t", base64.b64encode(b"ED" + kid_m + t_sig).decode("ascii"), "trusted comment: timestamp:1731523892\tfile:sha256.txt", base64.b64encode(t_sig).decode("ascii")])
    torsion_passed = False
    try:
        verify_minisign.verify_minisign_bytes(t_pub, art_m, t_msig, expected_filename="sha256.txt")
        torsion_passed = True
    except ValueError:
        pass
    if torsion_passed:
        errs.append("[FUZZ RT9-01] Minisign accepted Ed25519 small-order torsion wildcard forgery!")

    # RT8-06: BabyBear 8x31-bit lane overflow check
    if not zk_schema_lint.check_field_element_hex("78000001" + ("00000000" * 7), "ZK_SCALAR_FIELD_BABYBEAR_31_PACKED", "$"):
        errs.append("[FUZZ RT8-06] BabyBear lane 0x78000001 was not rejected")

    # RT10-01: Solidity generator MUST reject injected event/error/output parameter code
    for bad_abi in (
        {"abi/IEvil.abi.json": [{"type": "event", "name": "E", "inputs": [{"name": "x); drain();//", "type": "uint256"}]}]},
        {"abi/IEvil.abi.json": [{"type": "error", "name": "E", "inputs": [{"name": "y); boom();//", "type": "bytes32"}]}]},
        {"abi/IEvil.abi.json": [{"type": "function", "name": "f", "stateMutability": "view", "inputs": [], "outputs": [{"name": "z) {}//", "type": "uint256"}]}]},
    ):
        sol_inj = False
        try:
            codegen.generate_solidity("0.6.4", [], bad_abi)
            sol_inj = True
        except ValueError:
            pass
        if sol_inj:
            errs.append("[FUZZ RT10-01] Solidity codegen allowed ABI parameter injection!")

    # RT10-03: Proto3 parser MUST reject map<>, nested message, and unsupported float/sint32
    for bad_p in (
        'syntax = "proto3";\npackage sigil.v1;\nmessage M { map<string, uint64> k = 1; }\n',
        'syntax = "proto3";\npackage sigil.v1;\nmessage M { float f = 1; }\n',
        'syntax = "proto3";\npackage sigil.v1;\nmessage M { message N { uint32 x = 1; } }\n',
    ):
        proto_ok = False
        try:
            codegen.parse_proto_file("bad.proto", bad_p)
            proto_ok = True
        except ValueError:
            pass
        if proto_ok:
            errs.append(f"[FUZZ RT10-03] Proto parser silently accepted unsupported construct: {bad_p!r}")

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
