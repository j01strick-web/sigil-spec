#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
# Hardened Ed25519 + BLAKE2b-512 Minisign Verifier for Supply-Chain Artifact Integrity (SEC-05 & RT5-08 — v0.5.5).

from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from pathlib import Path

FILE_TOKEN_SMUGGLE_RE = re.compile(r"(?:^|\s)file(?:name)?:", re.IGNORECASE)
POSITIVE_TS_RE = re.compile(r"^timestamp:[1-9][0-9]{0,18}$")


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
    rejects control/ANSI characters, requires positive `timestamp:<unix_s>`, and strictly
    binds a single tab-delimited `file:<basename>` token with zero space-smuggled duplicates (RT5-08).
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pub_raw = base64.b64decode(public_key_b64.strip(), validate=True)
    if len(pub_raw) != 42 or pub_raw[:2] != b"Ed":
        raise ValueError("Invalid 42-byte Ed25519 Minisign public key")
    expected_key_id = pub_raw[2:10]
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

    signed_payload = hashlib.blake2b(artifact_bytes, digest_size=64).digest()
    pub_key.verify(sig_bytes, signed_payload)

    trusted_comment = raw_lines[2][len("trusted comment: "):]
    if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in trusted_comment):
        raise ValueError("Prohibited ASCII control or ANSI escape character in Minisign trusted comment (RT5-08)")

    global_sig = base64.b64decode(raw_lines[3].strip(), validate=True)
    if len(global_sig) != 64:
        raise ValueError("Expected 64-byte global trusted-comment signature")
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
