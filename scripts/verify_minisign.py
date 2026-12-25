#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
# Hardened Ed25519 + BLAKE2b-512 Minisign Verifier for Supply-Chain Artifact Integrity (SEC-05, RT5-08 & RT9-01 — v0.6.4).

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path

FILE_TOKEN_SMUGGLE_RE = re.compile(r"(?:^|\s)file(?:name)?:", re.IGNORECASE)
POSITIVE_TS_RE = re.compile(r"^timestamp:[1-9][0-9]{0,18}$")
ED25519_L_ORDER = (1 << 252) + 27742317777372353535851937790883648493
ED25519_NONCANON_Y_RE = re.compile(r"^(?:e[d-f]|f[0-9a-f])f{60}[7f]f$")
ED25519_SMALL_ORDER_TORSION_HEX = frozenset({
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


def _assert_canonical_ed25519_pubkey(pk_32: bytes) -> None:
    pk_hex = pk_32.hex()
    if pk_hex in ED25519_SMALL_ORDER_TORSION_HEX or ED25519_NONCANON_Y_RE.fullmatch(pk_hex):
        raise ValueError("Curve25519 small-order torsion or non-canonical Ed25519 public key prohibited (RT9-01)")


def _assert_canonical_ed25519_sig(sig_64: bytes, label: str) -> None:
    if len(sig_64) != 64:
        raise ValueError(f"Expected 64-byte Ed25519 {label} signature")
    s_le = int.from_bytes(sig_64[32:64], "little")
    if s_le >= ED25519_L_ORDER:
        raise ValueError(f"Non-canonical Ed25519 {label} signature scalar S >= L (RT9-01)")


def verify_minisign_bytes(
    public_key_b64: str,
    artifact_bytes: bytes,
    minisig_text: str,
    expected_filename: str | None = None,
) -> str:
    """
    Verify both the prehashed `ED` (BLAKE2b-512) Ed25519 payload signature and the global
    Ed25519 trusted-comment signature of a Minisign `.minisig` file.
    Enforces strict Base64 validation, rejects legacy non-prehashed `Ed` downgrades,
    rejects Curve25519 small-order torsion public keys and non-canonical `S >= L` signatures,
    restricts trusted comments to printable ASCII + TAB (blocking Bidi/ZWSP/ANSI smuggling),
    requires positive `timestamp:<unix_s>`, and strictly binds a single tab-delimited
    `file:<basename>` token with zero space-smuggled duplicates (RT5-08 & RT9-01).
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pub_raw = base64.b64decode(public_key_b64.strip(), validate=True)
    if len(pub_raw) != 42 or pub_raw[:2] != b"Ed":
        raise ValueError("Invalid 42-byte Ed25519 Minisign public key")
    expected_key_id = pub_raw[2:10]
    _assert_canonical_ed25519_pubkey(pub_raw[10:])
    pub_key = Ed25519PublicKey.from_public_bytes(pub_raw[10:])

    # Preserve exact line content (strip only trailing CR/LF, NEVER trailing spaces inside trusted comment!)
    raw_lines = [ln.rstrip("\r\n") for ln in minisig_text.splitlines()]
    while raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    if len(raw_lines) != 4 or not raw_lines[0].startswith("untrusted comment:") or not raw_lines[2].startswith("trusted comment: "):
        raise ValueError("Malformed 4-line .minisig signature file")

    sig_block = base64.b64decode(raw_lines[1].strip(), validate=True)
    if len(sig_block) != 74:
        raise ValueError(f"Expected 74-byte Minisign signature block, got {len(sig_block)}")

    alg = sig_block[:2]
    sig_key_id = sig_block[2:10]
    sig_bytes = sig_block[10:74]
    if sig_key_id != expected_key_id:
        raise ValueError(f"Minisign Key ID mismatch: expected {expected_key_id.hex()}, got {sig_key_id.hex()}")

    if alg != b"ED":
        raise ValueError(f"Only prehashed BLAKE2b-512 Minisign `ED` signatures are permitted (got {alg!r})")

    _assert_canonical_ed25519_sig(sig_bytes, "payload")
    signed_payload = hashlib.blake2b(artifact_bytes, digest_size=64).digest()
    pub_key.verify(sig_bytes, signed_payload)

    trusted_comment = raw_lines[2][len("trusted comment: "):]
    if any(not ((0x20 <= ord(ch) <= 0x7E) or ch == "\t") for ch in trusted_comment):
        raise ValueError("Non-printable, control, Bidi, or non-ASCII character prohibited in Minisign trusted comment (RT9-01)")

    global_sig = base64.b64decode(raw_lines[3].strip(), validate=True)
    _assert_canonical_ed25519_sig(global_sig, "global trusted-comment")
    pub_key.verify(global_sig, sig_bytes + trusted_comment.encode("utf-8"))

    tab_fields = trusted_comment.split("\t")
    ts_fields = [f for f in tab_fields if f.startswith("timestamp:")]
    if len(ts_fields) != 1 or not POSITIVE_TS_RE.fullmatch(ts_fields[0]):
        raise ValueError(f"Minisign trusted comment must carry exactly one positive `timestamp:<unix_s>` token ({trusted_comment!r})")

    if expected_filename is not None:
        if any(ch in expected_filename for ch in ("\t", "\r", "\n", " ", "/", "\\")):
            raise ValueError(f"Invalid expected_filename basename: {expected_filename!r}")
        file_fields = []
        for field in tab_fields:
            if field.startswith(("file:", "filename:")):
                if any(ch.isspace() for ch in field):
                    raise ValueError(f"Whitespace prohibited inside Minisign file binding token ({field!r})")
                file_fields.append(field)
            elif FILE_TOKEN_SMUGGLE_RE.search(field):
                raise ValueError(f"Smuggled secondary file:/filename: token inside trusted comment field ({field!r})")
        accepted_tags = {f"file:{expected_filename}", f"filename:{expected_filename}"}
        if len(file_fields) != 1 or file_fields[0] not in accepted_tags:
            raise ValueError(f"Trusted comment must bind exactly one file/filename:{expected_filename} ({trusted_comment!r})")

    return trusted_comment


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a Minisign (.minisig) Ed25519 signature")
    parser.add_argument("--pubkey", required=True, help="Base64-encoded Minisign Ed25519 public key (RWQ...)")
    parser.add_argument("--file", required=True, help="Path to signed file (e.g. sha256.txt)")
    parser.add_argument("--sig", required=True, help="Path to .minisig signature file (e.g. sha256.txt.minisig)")
    parser.add_argument("--expected-filename", default=None, help="Optional filename expected in `file:<name>` trusted comment")
    args = parser.parse_args()

    try:
        trusted = verify_minisign_bytes(
            args.pubkey,
            Path(args.file).read_bytes(),
            Path(args.sig).read_text(encoding="utf-8"),
            expected_filename=args.expected_filename,
        )
    except Exception as exc:
        print(f"[MINISIGN FAIL] Signature verification failed: {exc}", file=sys.stderr)
        return 1

    print(f"[MINISIGN OK] Verified prehashed ED Ed25519 signature on {args.file} ({trusted})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
