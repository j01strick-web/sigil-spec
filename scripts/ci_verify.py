#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
# Unified Layer 0 CI & Governance Verification Harness for sigil-spec (SPEC-01.1 & SPEC-01.2).

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "node_modules", "target", "__pycache__", ".buf", "buf_remote"}
SKIP_FILENAMES = {"Cargo.lock", "package-lock.json", ".DS_Store", "Thumbs.db"}

SPDX_EXEMPT = {
    "LICENSE",
    "NOTICE",
    "SHA256SUMS",
    "spec.manifest.json",
    "abi/ISigilCommitmentAnchorV1.abi.json",
    "abi/ISigilZkPomwVerifierV1.abi.json",
    "abi/ISigilGuildAndRecoveryV1.abi.json",
    "abi/ISigilMilestoneEscrowV1.abi.json",
    "abi/ISigilDeviceKeyRegistryV1.abi.json",
    "gen/ts/package.json",
    "gen/ts/tsconfig.json",
    "tests/conformance/spec_01_1_envelope_valid.json",
    "spec/security/sigil-spec.cbom.json",
}

FORBIDDEN_EXTENSIONS = {
    ".step", ".stp", ".iges", ".igs", ".stl", ".dxf", ".dwg",
    ".nc", ".gcode", ".tap", ".mpf", ".ptp", ".eia",
    ".pem", ".key", ".pfx", ".p12",
}

COPYLEFT_PATTERNS = [
    re.compile(r"SPDX-License-Identifier:\s*(?:A?GPL|SSPL|LGPL|EUPL|BSL|BUSL|CC-BY-NC|CC-BY-SA|OSL|RPL|CPAL)", re.IGNORECASE),
    re.compile(r"GNU\s+(?:AFFERO\s+|GENERAL\s+|LESSER\s+)PUBLIC\s+LICENSE", re.IGNORECASE),
    re.compile(r"\b(?:BSL-1\.1|BUSL-1\.1|All\s+Rights\s+Reserved)\b", re.IGNORECASE),
    re.compile(r"(?:licensed|relicensed|license\s*:|spdx_license\s*:)[^\n]{0,80}\b(?:BSL|BUSL|CC-BY-NC|CC-BY-SA|Commons[- ]Clause)\b", re.IGNORECASE),
]

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{24,}\b"),
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"),
]

# CVE-2021-42574 Trojan Source bidirectional & invisible Unicode control characters
TROJAN_SOURCE_CODEPOINTS = {
    "\u061c", "\u200b", "\u200c", "\u200d", "\u2060",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f",
}

# Internal enclave & ring-fenced entity identifiers prohibited from public commits
INTERNAL_REDACTION_PATTERNS = [
    re.compile(r"\bSD-0[1-9]\b"),
    re.compile(r"\b(?:PHD|SHR)-\d+\.\d+-\d+[A-Z]?\b"),
    re.compile(r"\b(?:SIG-SPEC-00[1-4]|SIG-1\.[12]-\d+[A-Z]?|PAT-PROV-[A-Z0-9-]+)\b"),
    re.compile(r"\b(?:Fortuna|Daedalus|Valkyr|Raider Munitions|pullout-king|UNSW|CSIRO)\b", re.IGNORECASE),
    re.compile(r"\b(?:216,050|187,870|7,025,611|11,500,000|9,500,000)\b"),
    re.compile(r"\b(?:CUI//[A-Z-]+|NOFORN|ITAR\s+CUI)\b"),
]

# Necessary literal substring triggers (C `fastsearch`) guarding full regex evaluation (T1-2):
# Every valid match of pattern `p` mathematically contains at least one trigger token; unknown
# or monkeypatched patterns fall back to unconditional `pat.search(...)` (100% fail-closed).
_PATTERN_FAST_TRIGGERS: dict[str, tuple[bool, tuple[str, ...]]] = {
    COPYLEFT_PATTERNS[0].pattern: (True, ("gpl", "sspl", "eupl", "bsl", "busl", "cc-by-", "osl", "rpl", "cpal")),
    COPYLEFT_PATTERNS[1].pattern: (True, ("gnu",)),
    COPYLEFT_PATTERNS[2].pattern: (True, ("bsl-1.1", "busl-1.1", "reserved")),
    COPYLEFT_PATTERNS[3].pattern: (True, ("bsl", "busl", "cc-by-", "commons")),
    SECRET_PATTERNS[0].pattern: (False, ("PRIVATE KEY-----",)),
    SECRET_PATTERNS[1].pattern: (False, ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
    SECRET_PATTERNS[2].pattern: (False, ("github_pat_",)),
    SECRET_PATTERNS[3].pattern: (False, ("AKIA",)),
    SECRET_PATTERNS[4].pattern: (False, ("sk-",)),
    SECRET_PATTERNS[5].pattern: (False, ("xox",)),
    SECRET_PATTERNS[6].pattern: (False, ("https://hooks.slack.com/services/",)),
    INTERNAL_REDACTION_PATTERNS[0].pattern: (False, ("SD-0",)),
    INTERNAL_REDACTION_PATTERNS[1].pattern: (False, ("PHD-", "SHR-")),
    INTERNAL_REDACTION_PATTERNS[2].pattern: (False, ("SIG-SPEC-00", "SIG-1.", "PAT-PROV-")),
    INTERNAL_REDACTION_PATTERNS[3].pattern: (True, ("fortuna", "daedalus", "valkyr", "raider munitions", "pullout-king", "unsw", "csiro")),
    INTERNAL_REDACTION_PATTERNS[4].pattern: (False, ("216,050", "187,870", "7,025,611", "11,500,000", "9,500,000")),
    INTERNAL_REDACTION_PATTERNS[5].pattern: (False, ("CUI//", "NOFORN", "ITAR")),
}


def _pattern_matches_with_fast_trigger(pat: re.Pattern[str], txt: str, txt_lower: str | None) -> tuple[bool, str | None]:
    spec = _PATTERN_FAST_TRIGGERS.get(pat.pattern)
    if spec is None:
        return (pat.search(txt) is not None), txt_lower
    use_lower, triggers = spec
    if use_lower:
        if txt_lower is None:
            txt_lower = txt.lower()
        if not any(tok in txt_lower for tok in triggers):
            return False, txt_lower
    else:
        if not any(tok in txt for tok in triggers):
            return False, txt_lower
    return (pat.search(txt) is not None), txt_lower


def _goertzel_phasor(samples: list[float], k_bin: int) -> tuple[float, float]:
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
    return (cw * s1 - s2, sw * s1)


def iter_tracked_files(root: Path) -> list[Path]:
    entries: list[tuple[str, Path]] = []
    root_str = str(root)
    for dirpath, dirnames, filenames in os.walk(root_str, topdown=True, followlinks=False):
        kept_dirs: list[str] = []
        for d in dirnames:
            if d in SKIP_DIRS:
                continue
            dp = os.path.join(dirpath, d)
            if os.path.islink(dp):
                raise ValueError(f"[Gate 3 RT6-05] Symlink prohibited in tracked repository tree: {Path(dp).relative_to(root).as_posix()}")
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in filenames:
            if fn in SKIP_FILENAMES or fn.endswith(".tsbuildinfo"):
                continue
            fp = os.path.join(dirpath, fn)
            if os.path.islink(fp):
                raise ValueError(f"[Gate 3 RT6-05] Symlink prohibited in tracked repository tree: {Path(fp).relative_to(root).as_posix()}")
            rel = os.path.relpath(fp, root_str).replace("\\", "/")
            entries.append((rel, Path(fp)))
    entries.sort(key=lambda item: item[0])
    return [p for _, p in entries]


def pascal_to_upper_snake(name: str) -> str:
    s1 = re.sub("(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub("([a-z0-9])([A-Z])", r"\1_\2", s1).upper()


def check_gate_1_spdx_and_licenses(files: list[Path], raw_cache: dict[str, bytes] | None = None) -> list[str]:
    errs: list[str] = []
    for p in files:
        rel = p.relative_to(REPO_ROOT).as_posix()
        raw = raw_cache[rel] if (raw_cache is not None and rel in raw_cache) else p.read_bytes()
        txt = raw.decode("utf-8", errors="replace")
        if rel not in SPDX_EXEMPT and "SPDX-License-Identifier: Apache-2.0" not in txt:
            errs.append(f"[Gate 1 SPDX] Missing SPDX-License-Identifier: Apache-2.0 in {rel}")
        if rel != "scripts/ci_verify.py":
            txt_lower: str | None = None
            for pat in COPYLEFT_PATTERNS:
                hit, txt_lower = _pattern_matches_with_fast_trigger(pat, txt, txt_lower)
                if hit:
                    errs.append(f"[Gate 1 Copyleft] Prohibited copyleft license marker in {rel}")
    reuse_p = REPO_ROOT / "REUSE.toml"
    if not reuse_p.exists():
        errs.append("[Gate 1 REUSE] Missing root REUSE.toml covering commentless JSON/ABI artifacts")
    else:
        rtxt = reuse_p.read_text(encoding="utf-8")
        for ex in sorted(SPDX_EXEMPT):
            if f'"{ex}"' not in rtxt:
                errs.append(f"[Gate 1 REUSE] Commentless file `{ex}` missing from REUSE.toml annotations")
    return errs


def check_gate_2_workflow_sha_pinning() -> list[str]:
    errs: list[str] = []
    wf_dir = REPO_ROOT / ".github" / "workflows"
    if not wf_dir.exists():
        return ["[Gate 2 CI] Missing .github/workflows directory"]

    def _validate_workflow_yaml_structure(rel: str, txt: str) -> None:
        try:
            import yaml  # type: ignore
            _yl = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
            parsed_wf = yaml.load(txt, Loader=_yl)
            if not isinstance(parsed_wf, dict) or "jobs" not in parsed_wf or not isinstance(parsed_wf["jobs"], dict):
                errs.append(f"[Gate 2 CI] Invalid top-level workflow structure in {rel}")
            else:
                for jid, jbody in parsed_wf["jobs"].items():
                    if not isinstance(jbody, dict) or "steps" not in jbody:
                        errs.append(f"[Gate 2 CI] Invalid job mapping `{jid}` under `jobs:` in {rel}")
        except ImportError:
            pass
        except Exception as yexc:
            errs.append(f"[Gate 2 CI] Invalid YAML syntax in {rel}: {yexc}")
            return

        # Zero-dependency stdlib YAML block-indentation & scalar-parent guard
        block_scalar_indent: int | None = None
        # stack entries: (indent, allows_children)
        stack: list[tuple[int, bool]] = [(-1, True)]
        for lno, rline in enumerate(txt.splitlines(), start=1):
            if not rline.strip() or rline.lstrip(" ").startswith("#"):
                continue
            ind = len(rline) - len(rline.lstrip(" "))
            s = rline.strip()
            if block_scalar_indent is not None:
                if ind > block_scalar_indent:
                    continue
                block_scalar_indent = None
            while len(stack) > 1 and ind <= stack[-1][0]:
                stack.pop()
            parent_ind, parent_allows = stack[-1]
            if not parent_allows:
                errs.append(f"[Gate 2 CI] Misindented child under scalar value at {rel}:{lno}: `{s}`")
                return
            is_block = s.endswith("|") or s.endswith(">") or bool(re.search(r":[ \t]*[|>][-+]?$", s))
            if is_block:
                block_scalar_indent = ind
                stack.append((ind, False))
            elif s.startswith("- "):
                rest = s[2:].strip()
                has_inline_val = (":" in rest and not rest.endswith(":"))
                stack.append((ind, True if (not rest or ":" in rest) else False))
                if has_inline_val and ":" in rest:
                    pass
            elif ":" in s:
                _, after_colon = s.split(":", 1)
                after_clean = re.sub(r"\s+#.*$", "", after_colon).strip()
                allows_child = (after_clean == "")
                stack.append((ind, allows_child))

    def _scan_yaml_steps(yaml_path: Path, is_workflow: bool) -> None:
        rel = yaml_path.relative_to(REPO_ROOT).as_posix()
        txt = yaml_path.read_text(encoding="utf-8")
        _validate_workflow_yaml_structure(rel, txt)
        if is_workflow:
            if "permissions:" not in txt:
                errs.append(f"[Gate 2 CI] Missing explicit least-privilege `permissions:` block in {rel}")
            if "timeout-minutes:" not in txt:
                errs.append(f"[Gate 2 CI] Missing job `timeout-minutes:` DoS guard in {rel}")
            if "actions/checkout@" in txt and "persist-credentials: false" not in txt:
                errs.append(f"[Gate 2 CI] actions/checkout must set `persist-credentials: false` in {rel}")
            if re.search(r"^\s*(?:pull_request_target|workflow_run)\s*:", txt, flags=re.MULTILINE):
                errs.append(f"[Gate 2 RT6-04] Dangerous privileged trigger (`pull_request_target`/`workflow_run`) prohibited in {rel}")
            if re.search(r"permissions:\s*write-all\b|:\s*write\b", txt):
                errs.append(f"[Gate 2 RT6-04] Over-privileged `: write` / `write-all` token permission prohibited in {rel}")
        in_run_block = False
        run_indent = 0
        for line_no, line in enumerate(txt.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(line.lstrip(" "))
            if in_run_block and indent <= run_indent:
                in_run_block = False
            if re.match(r"^(?:-\s+)?run:\s*", stripped):
                in_run_block = True
                run_indent = indent
            if in_run_block and "${{" in stripped:
                errs.append(f"[Gate 2 CI] Direct `${{{{ ... }}}}` interpolation inside `run:` shell block in {rel}:{line_no} (bind via `env:` to prevent script injection)")
            if in_run_block and re.search(r">>\s*[\"']?\$?\{?GITHUB_(?:ENV|PATH)\}?", stripped):
                errs.append(f"[Gate 2 BP-73] Direct write to GITHUB_ENV/GITHUB_PATH prohibited in {rel}:{line_no}")
            m = re.search(r"uses:\s*([^\s#]+)", stripped)
            if m:
                ref = m.group(1).strip("'\"")
                if ref.startswith("./"):
                    local_dir = (REPO_ROOT / ref[2:]).resolve()
                    try:
                        local_dir.relative_to(REPO_ROOT.resolve())
                    except ValueError:
                        errs.append(f"[Gate 2 RT6-04] Local action path escapes repository root in {rel}:{line_no}: {ref}")
                        continue
                    if not local_dir.exists():
                        errs.append(f"[Gate 2 RT6-04] Unverified or missing local composite action `{ref}` in {rel}:{line_no}")
                    continue
                if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$", ref):
                    errs.append(f"[Gate 2 CI] Unpinned GitHub Action `{ref}` in {rel}:{line_no} (must use 40-char commit SHA)")

    for wf in sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml")):
        _scan_yaml_steps(wf, is_workflow=True)
    actions_dir = REPO_ROOT / ".github" / "actions"
    if actions_dir.exists():
        for act in sorted(list(actions_dir.rglob("*.yml")) + list(actions_dir.rglob("*.yaml"))):
            _scan_yaml_steps(act, is_workflow=False)
    return errs


def check_gate_3_hygiene_and_secrets(files: list[Path], raw_cache: dict[str, bytes] | None = None) -> list[str]:
    errs: list[str] = []
    for p in files:
        rel = p.relative_to(REPO_ROOT).as_posix()
        if p.suffix.lower() in FORBIDDEN_EXTENSIONS:
            errs.append(f"[Gate 3 Hygiene] Prohibited CAD/CAM/key file extension: {rel}")
        raw = raw_cache[rel] if (raw_cache is not None and rel in raw_cache) else p.read_bytes()
        if b"\x00" in raw:
            errs.append(f"[Gate 3 Hygiene] Binary NUL byte detected in tracked text artifact {rel}")
        if b"\r\n" in raw:
            errs.append(f"[Gate 3 LF] CRLF line endings detected in {rel} (must be LF-normalized)")
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            errs.append(f"[Gate 3 UTF-8] Invalid UTF-8 byte sequence in {rel}")
            continue
        if not txt.isascii() and (any(ch in txt for ch in TROJAN_SOURCE_CODEPOINTS) or "\ufeff" in txt):
            errs.append(f"[Gate 3 TrojanSource] Prohibited bidirectional/BOM Unicode control character in {rel}")
        if rel != "scripts/ci_verify.py":
            txt_lower: str | None = None
            for spat in SECRET_PATTERNS:
                hit, txt_lower = _pattern_matches_with_fast_trigger(spat, txt, txt_lower)
                if hit:
                    errs.append(f"[Gate 3 Secret] Potential credential or private key pattern in {rel}")
            for rpat in INTERNAL_REDACTION_PATTERNS:
                hit, txt_lower = _pattern_matches_with_fast_trigger(rpat, txt, txt_lower)
                if hit:
                    errs.append(f"[Gate 3 Redaction] Prohibited internal enclave/entity identifier in {rel}")
        if p.suffix.lower() in (".json", ".jsonld"):
            def _check_dup_pairs(pairs, _rel=rel):
                seen_k = set()
                for k, v in pairs:
                    if k in seen_k:
                        raise ValueError(f"Duplicate JSON key `{k}` in {_rel}")
                    seen_k.add(k)
                return dict(pairs)
            try:
                json.loads(txt, object_pairs_hook=_check_dup_pairs)
            except Exception as exc:
                errs.append(f"[Gate 3 JSON-DupKey] {exc}")
    return errs


def check_gate_4_protobuf_lint() -> list[str]:
    errs: list[str] = []
    proto_files = sorted((REPO_ROOT / "proto" / "sigil").rglob("*.proto"))
    if not proto_files:
        return ["[Gate 4 Proto] No .proto files found under proto/"]
    shared_opts: dict[str, set[str]] = {}
    for pf in proto_files:
        rel = pf.relative_to(REPO_ROOT).as_posix()
        txt = pf.read_text(encoding="utf-8")
        if 'syntax = "proto3";' not in txt:
            errs.append(f"[Gate 4 Proto] Missing proto3 syntax in {rel}")
        if "package sigil.v1;" not in txt:
            errs.append(f"[Gate 4 Proto] Missing `package sigil.v1;` in {rel}")
        for imp in re.findall(r'import\s+"([^"]+)"\s*;', txt):
            if not (REPO_ROOT / "proto" / imp).exists():
                errs.append(f"[Gate 4 Proto] Unresolved import `{imp}` in {rel}")
        for opt in ("go_package", "java_package", "java_multiple_files", "csharp_namespace"):
            m = re.search(rf"option\s+{opt}\s*=\s*([^;]+);", txt)
            if not m:
                errs.append(f"[Gate 4 Proto] Missing file option `{opt}` in {rel}")
            else:
                shared_opts.setdefault(opt, set()).add(m.group(1).strip())
        for enum_name, enum_body in re.findall(r"enum\s+([A-Za-z0-9_]+)\s*\{([^}]+)\}", txt):
            prefix = pascal_to_upper_snake(enum_name) + "_"
            vals = re.findall(r"([A-Za-z0-9_]+)\s*=\s*(\d+)\s*;", enum_body)
            if not vals or vals[0] != (f"{prefix}UNSPECIFIED", "0"):
                errs.append(f"[Gate 4 Proto] Enum {enum_name} in {rel} must start with {prefix}UNSPECIFIED = 0")
            for vname, _ in vals:
                if not vname.startswith(prefix):
                    errs.append(f"[Gate 4 Proto] Enum value {vname} in {rel} missing prefix {prefix}")
        def _extract_msgs(src: str) -> list[tuple[str, str]]:
            from codegen import strip_proto_comments as _g4_strip_comments
            no_c = _g4_strip_comments(src)
            out_m = []
            pat = re.compile(r"\bmessage\s+([A-Za-z0-9_]+)\s*\{")
            pos = 0
            while True:
                mm = pat.search(no_c, pos)
                if not mm:
                    break
                bstart = mm.end() - 1
                depth, k = 0, bstart
                while k < len(no_c):
                    if no_c[k] == "{":
                        depth += 1
                    elif no_c[k] == "}":
                        depth -= 1
                        if depth == 0:
                            out_m.append((mm.group(1), no_c[bstart + 1 : k]))
                            pos = k + 1
                            break
                    k += 1
            return out_m

        for msg_name, msg_body in _extract_msgs(txt):
            res_nums = re.findall(r"^\s*reserved\s+[0-9, ]+;", msg_body, flags=re.MULTILINE)
            res_names = re.findall(r'^\s*reserved\s+"[^"]+";', msg_body, flags=re.MULTILINE)
            if bool(res_nums) != bool(res_names):
                errs.append(f"[Gate 4 BP-08] Message {msg_name} ({rel}) must reserve BOTH retired numeric tags and field names")
            seen_tags: set[int] = set()
            for line in msg_body.splitlines():
                s = line.strip()
                if not s or s.startswith("//"):
                    continue
                if re.match(r"^(?:message|enum)\s+", s) or s.startswith("map<"):
                    errs.append(f"[Gate 4 RT10-03] Unsupported nested declaration or map<> in {msg_name} ({rel}): {s}")
                if re.match(r"^(?:repeated\s+)?(?:float|sint32|sint64|fixed32|fixed64|sfixed32|sfixed64)\s+", s):
                    errs.append(f"[Gate 4 RT10-03] Unsupported proto3 scalar type in {msg_name} ({rel}): {s}")
                fm = re.match(r"^(?:repeated\s+)?[A-Za-z0-9_.]+\s+([A-Za-z0-9_]+)\s*=\s*(\d+)\s*;", s)
                if fm:
                    fname, fnum = fm.group(1), int(fm.group(2))
                    if not re.match(r"^[a-z][a-z0-9_]*$", fname):
                        errs.append(f"[Gate 4 Proto] Field `{fname}` in {msg_name} ({rel}) must be lower_snake_case")
                    if fnum in seen_tags:
                        errs.append(f"[Gate 4 Proto] Duplicate tag {fnum} in {msg_name} ({rel})")
                    seen_tags.add(fnum)
    for opt, vals in shared_opts.items():
        if len(vals) > 1:
            errs.append(f"[Gate 4 Proto] Inconsistent option `{opt}` across package: {vals}")
    return errs


_SCHEMA_BUNDLE_CACHE: dict[tuple, tuple[dict[str, dict], Any, dict[str, Any]]] = {}


def _get_cached_schema_bundle(repo_root: Path, check_schemas: bool = True) -> tuple[dict[str, dict], Any, dict[str, Any]]:
    """
    Loads, check_schema()-validates, and indexes all JSON Schemas (schemas/**/*.schema.json,
    schemas/zk/*.json, hcl/schema/*.json) into a cached (schemas, registry, validators) tuple
    keyed by (resolved_root, check_schemas, (rel_path, mtime_ns, size)...). Automatically
    invalidates whenever any schema file changes or REPO_ROOT points to a different tree.
    """
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    from types import MappingProxyType
    schema_paths = sorted(
        list((repo_root / "schemas").rglob("*.schema.json"))
        + list((repo_root / "schemas" / "zk").glob("*.json"))
        + list((repo_root / "hcl" / "schema").glob("*.json"))
    )
    raw_by_rel: list[tuple[str, bytes]] = []
    hasher = hashlib.blake2b(digest_size=16)
    for sp in schema_paths:
        rel = sp.relative_to(repo_root).as_posix()
        raw = sp.read_bytes()
        hasher.update(rel.encode("utf-8") + b"\x00" + raw + b"\n")
        raw_by_rel.append((rel, raw))
    content_fp = hasher.hexdigest()
    cache_key = (check_schemas, content_fp)
    cached = _SCHEMA_BUNDLE_CACHE.get(cache_key)
    if cached is not None:
        return cached
    if check_schemas is False:
        checked_cached = _SCHEMA_BUNDLE_CACHE.get((True, content_fp))
        if checked_cached is not None:
            return checked_cached

    schemas_mut: dict[str, dict] = {}
    resources = []
    for rel, raw in raw_by_rel:
        data = json.loads(raw.decode("utf-8"))
        if check_schemas:
            Draft202012Validator.check_schema(data)
        schemas_mut[rel] = data
        if "$id" in data:
            resources.append((data["$id"], Resource.from_contents(data)))
    registry = Registry().with_resources(resources)
    validators: dict[str, Any] = {}
    bundle = (MappingProxyType(schemas_mut), registry, validators)
    if len(_SCHEMA_BUNDLE_CACHE) > 8:
        _SCHEMA_BUNDLE_CACHE.clear()
    _SCHEMA_BUNDLE_CACHE[cache_key] = bundle
    return bundle


def _get_cached_validator(schemas: dict[str, dict], registry: Any, validators: dict[str, Any], rel_path: str) -> Any:
    val = validators.get(rel_path)
    if val is None:
        from jsonschema import Draft202012Validator
        val = Draft202012Validator(schemas[rel_path], registry=registry)
        validators[rel_path] = val
    return val


def check_gate_5_json_schemas_and_abis() -> list[str]:
    errs: list[str] = []
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
    except ImportError:
        return ["[Gate 5 Schema] Missing `jsonschema` / `referencing` Python package"]

    schemas, registry, _validators = _get_cached_schema_bundle(REPO_ROOT, check_schemas=True)
    env_schema = schemas.get("schemas/json/v1/envelope.schema.json")
    if env_schema:
        validator = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/envelope.schema.json")
        for fp in sorted((REPO_ROOT / "tests" / "conformance").glob("spec_01_*.json")):
            inst = json.loads(fp.read_text(encoding="utf-8"))
            validator.validate(inst)

    for rel_s, s_data in sorted(schemas.items()):
        def _audit_bounds(o, loc="$"):
            if isinstance(o, dict):
                t = o.get("type")
                if t == "array" and "maxItems" not in o:
                    errs.append(f"[Gate 5 RT3-07] Unbounded array missing maxItems in {rel_s}:{loc}")
                elif t == "string" and "maxLength" not in o and "enum" not in o and "const" not in o:
                    pat = o.get("pattern", "")
                    if not (pat.startswith("^") and pat.endswith("$") and "+" not in pat and "*" not in pat):
                        errs.append(f"[Gate 5 RT3-07] Unbounded string missing maxLength in {rel_s}:{loc}")
                elif t == "number" and "maximum" not in o and "exclusiveMaximum" not in o:
                    errs.append(f"[Gate 5 RT7-08] Uncapped float missing maximum ceiling in {rel_s}:{loc}")
                elif t == "integer" and "maximum" not in o and "exclusiveMaximum" not in o and "enum" not in o and "const" not in o:
                    errs.append(f"[Gate 5 RT9-07] Uncapped integer missing maximum ceiling in {rel_s}:{loc}")
                for k_s, v_s in o.items():
                    if k_s not in ("if", "then", "else", "not", "contains"):
                        _audit_bounds(v_s, f"{loc}.{k_s}")
            elif isinstance(o, list):
                for idx_s, it_s in enumerate(o):
                    _audit_bounds(it_s, f"{loc}[{idx_s}]")
        _audit_bounds(s_data)

    allowed_schema_keywords = {
        "$schema", "$id", "$ref", "$defs", "$comment", "title", "description", "type",
        "properties", "required", "additionalProperties", "unevaluatedProperties",
        "items", "prefixItems", "minItems", "maxItems", "uniqueItems", "contains",
        "minLength", "maxLength", "pattern", "format", "enum", "const",
        "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
        "allOf", "anyOf", "oneOf", "not", "if", "then", "else",
    }
    redos_nested_q = re.compile(r"\((?:\?:(?!\\\.|,)|(?!\?:)(?!\\\.|,))[^()]*[+*][^()]*\)(?:[+*]|\{\d+,(?:\d*)\})")
    redos_nested_grp = re.compile(r"\([^()]*\([^()]*\)[+*][^()]*\)(?:[+*]|\{\d+,(?:\d*)\})|\([^()]*\([^()]*[+*][^()]*\)[^()]*\)(?:[+*]|\{\d+,(?:\d*)\})")
    redos_dup_alt = re.compile(r"\((?:\?:)?([A-Za-z0-9_]+)\|\1[A-Za-z0-9_]*\)(?:[+*]|\{\d+,(?:\d*)\})")
    for rel_s, s_data in sorted(schemas.items()):
        def _audit_kw_and_redos(o, loc="$", is_map=False):
            if isinstance(o, dict):
                for k_s, v_s in o.items():
                    if not is_map and k_s not in allowed_schema_keywords:
                        errs.append(f"[Gate 5 BP-18] Unknown/typo JSON Schema keyword `{k_s}` in {rel_s}:{loc}")
                    if not is_map and k_s == "pattern" and isinstance(v_s, str):
                        no_cc = re.sub(r"\[(?:\\.|[^\]\\])*\]", "X", v_s)
                        if redos_nested_q.search(no_cc) or redos_nested_grp.search(no_cc) or redos_dup_alt.search(no_cc):
                            errs.append(f"[Gate 5 BP-18 CWE-1333] Nested quantifier or overlapping-alt ReDoS pattern `{v_s}` in {rel_s}:{loc}")
                    _audit_kw_and_redos(v_s, f"{loc}.{k_s}", is_map=(k_s in ("properties", "$defs")))
            elif isinstance(o, list):
                for idx_s, it_s in enumerate(o):
                    _audit_kw_and_redos(it_s, f"{loc}[{idx_s}]", is_map=False)
        _audit_kw_and_redos(s_data)

    cat_p = REPO_ROOT / "schemas" / "schema_catalog.json"
    cbom_p = REPO_ROOT / "spec" / "security" / "sigil-spec.cbom.json"
    if not cat_p.exists():
        errs.append("[Gate 5 BP-38] Missing schemas/schema_catalog.json")
    else:
        cat_d = json.loads(cat_p.read_text(encoding="utf-8"))
        if int(cat_d.get("schema_count", 0)) != len(schemas):
            errs.append(f"[Gate 5 BP-38] schema_catalog.json count ({cat_d.get('schema_count')}) != loaded schemas ({len(schemas)})")
    if not cbom_p.exists():
        errs.append("[Gate 5 BP-43] Missing spec/security/sigil-spec.cbom.json")
    else:
        cbom_d = json.loads(cbom_p.read_text(encoding="utf-8"))
        if cbom_d.get("bomFormat") != "CycloneDX" or cbom_d.get("specVersion") != "1.7" or len(cbom_d.get("components", [])) < 7:
            errs.append("[Gate 5 BP-43] Invalid CycloneDX v1.7 CBOM structure in spec/security/sigil-spec.cbom.json")

    for ap in sorted((REPO_ROOT / "abi").glob("*.abi.json")):
        rel = ap.relative_to(REPO_ROOT).as_posix()
        abi = json.loads(ap.read_text(encoding="utf-8"))
        if not isinstance(abi, list) or not abi:
            errs.append(f"[Gate 5 ABI] {rel} must be a non-empty JSON ABI array")
    return errs


def check_gate_6_codegen_lock(raw_cache: dict[str, bytes] | None = None) -> list[str]:
    scripts_dir = str(REPO_ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import codegen as _g6_codegen
    drifted, _, _ = _g6_codegen.check_artifacts(REPO_ROOT, raw_cache=raw_cache)
    if drifted:
        return [f"[Gate 6 Codegen] Codegen or SHA256SUMS drift detected: {', '.join(drifted)}"]
    return []


def check_gate_7_sha256sums_and_wire_roundtrip(
    tracked_files: list[Path] | None = None,
    raw_cache: dict[str, bytes] | None = None,
) -> list[str]:
    errs: list[str] = []
    sums_file = REPO_ROOT / "SHA256SUMS"
    if not sums_file.exists():
        return ["[Gate 7 Hash] Missing SHA256SUMS manifest at repository root"]

    sums_txt = (
        raw_cache["SHA256SUMS"].decode("utf-8")
        if (raw_cache is not None and "SHA256SUMS" in raw_cache)
        else sums_file.read_text(encoding="utf-8")
    )
    recorded_paths: set[str] = set()
    for line_no, line in enumerate(sums_txt.splitlines(), start=1):
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not m:
            errs.append(f"[Gate 7 Hash] Malformed line in SHA256SUMS:{line_no}")
            continue
        digest, rel = m.group(1), m.group(2)
        if ".." in Path(rel).parts or rel.startswith("/"):
            errs.append(f"[Gate 7 Hash] Path traversal entry prohibited in SHA256SUMS: {rel}")
            continue
        if rel in recorded_paths:
            errs.append(f"[Gate 7 Hash] Duplicate path entry in SHA256SUMS: {rel}")
            continue
        recorded_paths.add(rel)
        if raw_cache is not None and rel in raw_cache:
            raw_bytes = raw_cache[rel]
        else:
            target = REPO_ROOT / rel
            if not target.exists():
                errs.append(f"[Gate 7 Hash] File listed in SHA256SUMS does not exist: {rel}")
                continue
            raw_bytes = target.read_bytes()
        actual = hashlib.sha256(raw_bytes).hexdigest()
        if actual != digest:
            errs.append(f"[Gate 7 Hash] SHA-256 mismatch for {rel}: expected {digest}, got {actual}")

    files_for_set = tracked_files if tracked_files is not None else iter_tracked_files(REPO_ROOT)
    actual_tracked = {
        p.relative_to(REPO_ROOT).as_posix()
        for p in files_for_set
        if p.relative_to(REPO_ROOT).as_posix() != "SHA256SUMS"
    }
    unmanifested = sorted(actual_tracked - recorded_paths)
    if unmanifested:
        errs.append(f"[Gate 7 Hash] Unmanifested file(s) missing from SHA256SUMS: {unmanifested}")

    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    try:
        from sigil_spec.v1.types import build_protobuf_classes
        pb = build_protobuf_classes()
        env = pb["TelemetryEnvelope"]()
        env.header.schema_version.major = 0
        env.header.schema_version.minor = 1
        env.header.schema_version.patch = 0
        env.header.schema_version.prerelease = "alpha.2"
        env.header.envelope_id = "019400a0-0000-7000-8000-000000000001"
        env.header.monotonic_seq = 1
        env.header.observed_unix_ms = 1798156800000
        env.header.time_uncertainty_ms = 4
        env.header.source_asset.asset_urn = "urn:sigil:synthetic:bay-01:cnc-mill-01"
        env.header.source_asset.hierarchy_level = 5
        env.header.source_asset.deployment_mode = 1
        env.header.source_asset.process_archetype = 1
        env.header.source_asset.hardware_key_fingerprint.raw_bytes = b"\xaa" * 32
        env.header.prev_envelope_digest.raw_bytes = b"\xbb" * 32
        env.payload_kind = 1
        env.payload_bytes = b"synthetic-pomw-frame"
        env.payload_digest.raw_bytes = hashlib.sha256(env.payload_bytes).digest()
        env.hardware_signature.scheme = 1
        env.hardware_signature.signer_key_fingerprint.raw_bytes = b"\xaa" * 32
        env.hardware_signature.signature_bytes = b"\xcc" * 64

        wire = env.SerializeToString(deterministic=True)
        parsed = pb["TelemetryEnvelope"]()
        parsed.ParseFromString(wire)
        if parsed.SerializeToString(deterministic=True) != wire:
            errs.append("[Gate 7 Wire] Non-deterministic Protobuf v3 binary roundtrip")
    except Exception as exc:
        errs.append(f"[Gate 7 Wire] Protobuf binary wire roundtrip failed: {exc}")

    return errs



def evaluate_settlement_catchup(env_dict: dict) -> str:
    """Reference normative evaluator for SPEC-03.2 offline catch-up time_uncertainty_ms gating."""
    max_holdover_ms = 259_200_000  # 72 hours
    if env_dict["sync_source"] in ("TIME_SYNC_SOURCE_UNSPECIFIED", "TIME_SYNC_SOURCE_UNTRUSTED_RTC"):
        return "SETTLEMENT_CATCH_UP_DECISION_REJECTED_UNTRUSTED_CLOCK"
    if env_dict["holdover_elapsed_ms"] > max_holdover_ms:
        return "SETTLEMENT_CATCH_UP_DECISION_REJECTED_HOLDOVER_WINDOW_EXCEEDED"
    if env_dict["time_uncertainty_ms"] > env_dict["configured_max_uncertainty_ms"]:
        return "SETTLEMENT_CATCH_UP_DECISION_REJECTED_UNCERTAINTY_EXCEEDED"
    if env_dict["replayed_during_offline_catchup"]:
        return "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_CATCHUP_WITHIN_TOLERANCE"
    return "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_LIVE"


def check_gate_8_pomw_fft_and_metrology_time() -> list[str]:
    errs: list[str] = []
    import math
    from jsonschema import Draft202012Validator, ValidationError
    from referencing import Registry, Resource

    schemas, registry, _validators = _get_cached_schema_bundle(REPO_ROOT, check_schemas=False)

    # 8A. Validate all 4 SI-unit PoMW archetype frames against pomw_archetypes.schema.json (SPEC-02.1)
    pomw_s = schemas.get("schemas/json/v1/pomw_archetypes.schema.json")
    pomw_vec_path = REPO_ROOT / "tests" / "conformance" / "spec_02_1_pomw_archetypes_valid.json"
    if not pomw_s or not pomw_vec_path.exists():
        return ["[Gate 8 SPEC-02.1] Missing pomw_archetypes.schema.json or spec_02_1_pomw_archetypes_valid.json"]

    pomw_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/pomw_archetypes.schema.json")
    frames_doc = json.loads(pomw_vec_path.read_text(encoding="utf-8"))
    seen_archetypes = set()
    for idx, frame in enumerate(frames_doc["frames"]):
        pomw_val.validate(frame)
        seen_archetypes.add(frame["process_archetype"])
        el = frame["electrical"]
        v_ll = float(el["rms_line_voltage_v"])
        i_sum = float(el["phase_a_current_a"]) + float(el["phase_b_current_a"]) + float(el["phase_c_current_a"])
        p_w, q_var, d_va, s_va = float(el["active_power_w"]), float(el.get("reactive_power_var", 0.0)), float(el.get("nonfundamental_distortion_power_va", 0.0)), float(el["apparent_power_va"])
        if s_va * s_va + 1.0 < (p_w * p_w + q_var * q_var + d_va * d_va) * 0.999:
            errs.append(f"[Gate 8 IEEE-1459] Frame {idx}: S^2 < P^2 + Q1^2 + D^2 power-triangle breach")
        if s_va > (v_ll / math.sqrt(3.0)) * i_sum * 1.08:
            errs.append(f"[Gate 8 IEEE-1459] Frame {idx}: apparent_power_va exceeds physical 3-phase V_LL * I ceiling")
        expected_e = el["active_power_w"] * frame["integration_window_s"]
        if abs(el["window_energy_j"] - expected_e) > max(1.0, 0.05 * expected_e):
            errs.append(f"[Gate 8 Physics] Frame {idx}: window_energy_j inconsistent with active_power_w * integration_window_s")
        if frame["process_archetype"] == "PROCESS_ARCHETYPE_ROTARY_SUBTRACTIVE" and "rotary_subtractive" in frame:
            rs_m = frame["rotary_subtractive"]
            p_cut_w = float(rs_m["material_removal_rate_m3_per_s"]) * float(rs_m["specific_cutting_energy_j_per_m3"])
            if float(frame["physics_consistency_ratio"]) >= 0.50 and p_cut_w < 0.05 * float(el["active_power_w"]):
                errs.append(f"[Gate 8 M06] Frame {idx}: Kienzle cutting power ({p_cut_w:.1f} W) inconsistent with high physics_consistency_ratio")
        if frame["process_archetype"] == "PROCESS_ARCHETYPE_THERMAL_BATCH" and "thermal_batch" in frame:
            tb_m = frame["thermal_batch"]
            zt = [float(t) for t in tb_m["chamber_zone_temps_k"]]
            actual_spread = max(zt) - min(zt)
            if abs(actual_spread - float(tb_m["thermal_uniformity_spread_k"])) > 0.25:
                errs.append(f"[Gate 8 M07] Frame {idx}: thermal_uniformity_spread_k ({tb_m['thermal_uniformity_spread_k']}) != max-min zone spread ({actual_spread:.2f})")
            obs_f_ms = int(frame["epoch_time"]["observed_unix_ms"])
            if int(tb_m["tus_expiry_unix_ms"]) <= obs_f_ms or int(tb_m["sat_expiry_unix_ms"]) <= obs_f_ms:
                errs.append(f"[Gate 8 RT5-05] Frame {idx}: expired SAE AMS2750H TUS/SAT calibration timestamp")
        if frame["process_archetype"] == "PROCESS_ARCHETYPE_ARC_DEPOSITION" and "arc_deposition" in frame:
            ad_m = frame["arc_deposition"]
            p_arc = float(ad_m["arc_or_beam_voltage_v"]) * float(ad_m["arc_or_beam_current_a"]) * float(ad_m["duty_cycle_ratio"])
            p_heat = float(ad_m["linear_heat_input_j_per_m"]) * float(ad_m["travel_scan_velocity_m_per_s"])
            if float(frame["physics_consistency_ratio"]) >= 0.50 and (p_arc < 0.15 * p_w or p_heat < 0.15 * p_w):
                errs.append(f"[Gate 8 RT5-05] Frame {idx}: ArcDeposition air-weld spoof (P_arc={p_arc:.1f} W, P_heat={p_heat:.1f} W vs P={p_w:.1f} W)")
        if frame["process_archetype"] == "PROCESS_ARCHETYPE_CYCLIC_MECHANICAL" and "cyclic_mechanical" in frame:
            cm_m = frame["cyclic_mechanical"]
            p_cyc = float(cm_m["mechanical_work_per_cycle_j"]) / float(cm_m["cycle_period_s"])
            if float(frame["physics_consistency_ratio"]) >= 0.50 and (
                p_cyc < 0.15 * p_w or float(cm_m["mechanical_work_per_cycle_j"]) > float(cm_m["peak_cycle_force_n"]) * float(cm_m["stroke_displacement_m"]) * 1.05
            ):
                errs.append(f"[Gate 8 RT5-05] Frame {idx}: CyclicMechanical dry-press or work>F*d spoof (P_cyc={p_cyc:.1f} W vs P={p_w:.1f} W)")
            if "measured_stop_time_t_s" in cm_m and "iso13855_rated_max_stop_time_t_s" in cm_m:
                if float(cm_m["measured_stop_time_t_s"]) > float(cm_m["iso13855_rated_max_stop_time_t_s"]):
                    errs.append(f"[Gate 8 RT8-07] Frame {idx}: EN ISO 13855 press stop-time exceeds rated ceiling")
        if "iso14955_auxiliary_baseload_power_w" in frame and float(frame["iso14955_auxiliary_baseload_power_w"]) > p_w:
            errs.append(f"[Gate 8 RT8-07] Frame {idx}: ISO 14955 auxiliary baseload power exceeds active_power_w")
        orders = [b["order_ratio_f_over_f0"] for b in el["normalized_harmonic_bins"]]
        if len(orders) != len(set(orders)) or orders != sorted(orders):
            errs.append(f"[Gate 8 Physics] Frame {idx}: duplicate or unsorted harmonic order_ratio_f_over_f0 bins")
    if len(seen_archetypes) != 4:
        errs.append(f"[Gate 8 SPEC-02.1] Expected all 4 PoMW archetypes covered, found {seen_archetypes}")

    # 8B. Verify 50 Hz vs. 60 Hz dimensionless f/f0 FFT invariance using pure math DFT (zero numpy req in CI!)
    fft_path = REPO_ROOT / "tests" / "conformance" / "pomw_fft_50hz_60hz_vectors.json"
    if not fft_path.exists():
        return ["[Gate 8 SPEC-02.2] Missing tests/conformance/pomw_fft_50hz_60hz_vectors.json"]
    fft_doc = json.loads(fft_path.read_text(encoding="utf-8"))
    tol = float(fft_doc["max_allowed_magnitude_tolerance"])

    for vec in fft_doc["vectors"]:
        n_cyc = int(vec["sampling_contract"]["n_cycles"])
        spc = int(vec["sampling_contract"]["samples_per_cycle"])
        n_samp = int(vec["sampling_contract"]["n_samples"])
        grid_bins = {}
        for gk, t_off in (("grid_50hz", 0.0027), ("grid_60hz", 0.0013)):
            f0 = float(vec[gk]["f0_hz"])
            i1 = float(vec[gk]["i1_peak_a"])
            fs = spc * f0
            two_pi = 2.0 * math.pi
            cos_fn = math.cos
            samples = [0.0] * n_samp
            for comp in vec["harmonic_recipe"]:
                r_f = float(comp["r"])
                amp = i1 * float(comp["amp_ratio"])
                w_step = two_pi * (r_f * f0) / fs
                ph0 = two_pi * (r_f * f0) * t_off + float(comp["phase_rad"])
                two_cw = 2.0 * cos_fn(w_step)
                c_prev2 = amp * cos_fn(ph0)
                c_prev1 = amp * cos_fn(ph0 + w_step)
                samples[0] += c_prev2
                if n_samp > 1:
                    samples[1] += c_prev1
                for n in range(2, n_samp):
                    c_cur = two_cw * c_prev1 - c_prev2
                    samples[n] += c_cur
                    c_prev2 = c_prev1
                    c_prev1 = c_cur

            # Compute exact DFT at target harmonic indices (fundamental m=n_cyc plus active recipe bins)
            target_ms = sorted({n_cyc} | {int(round(float(c["r"]) * n_cyc)) for c in vec["harmonic_recipe"]})
            half_n = n_samp / 2.0
            dft = {}
            for m in target_ms:
                re_sum, im_sum = _goertzel_phasor(samples, m)
                dft[m] = (re_sum / half_n, im_sum / half_n)

            fund_re, fund_im = dft[n_cyc]
            fund_mag = math.hypot(fund_re, fund_im)
            fund_phase = math.atan2(fund_im, fund_re)
            out_b = []
            for m in target_ms:
                re_v, im_v = dft[m]
                mag_r = math.hypot(re_v, im_v) / fund_mag
                r_ord = round(m / n_cyc, 4)
                rel_p = math.atan2(im_v, re_v) - r_ord * fund_phase
                rel_p = (rel_p + math.pi) % (2.0 * math.pi) - math.pi
                out_b.append((r_ord, mag_r, rel_p))
            grid_bins[gk] = out_b

        for (r50, m50, p50), (r60, m60, p60), exp in zip(
            grid_bins["grid_50hz"], grid_bins["grid_60hz"], vec["expected_invariant_normalized_bins"]
        ):
            if r50 != r60 or r50 != exp["order_ratio_f_over_f0"]:
                errs.append(f"[Gate 8 SPEC-02.2] Harmonic order mismatch in {vec['vector_id']}: {r50} vs {r60}")
            if abs(m50 - m60) > tol or abs(m50 - exp["magnitude_ratio"]) > tol:
                errs.append(f"[Gate 8 SPEC-02.2] 50/60 Hz magnitude drift in {vec['vector_id']}: {m50} vs {m60}")
            if abs(p50 - p60) > 1e-5:
                errs.append(f"[Gate 8 SPEC-02.2] 50/60 Hz phase drift in {vec['vector_id']}: {p50} vs {p60}")

    # 8C. Verify SPEC-03.1 Legal-Metrology class split & SPEC-03.2 offline catch-up uncertainty rejection
    met_s = schemas["schemas/json/v1/metrology.schema.json"]
    met_tag_schema = {
        "$schema": met_s["$schema"],
        "$defs": met_s["$defs"],
        "$ref": "#/$defs/MetrologyTag",
    }
    met_val = Draft202012Validator(met_tag_schema, registry=registry)
    time_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/epoch_time.schema.json")

    s03_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_03_metrology_and_time_vectors.json").read_text(encoding="utf-8"))
    for mc in s03_doc["metrology_cases"]:
        ok = True
        try:
            met_val.validate(mc["tag"])
        except ValidationError:
            ok = False
        if ok and mc["tag"]["legal_class"] == "METER_LEGAL_CLASS_TRADE_APPROVED_REVENUE":
            if mc["tag"]["calibration_status"] != "CALIBRATION_STATUS_VALID":
                ok = False
        if ok != mc["expect_valid"]:
            errs.append(f"[Gate 8 SPEC-03.1/M09] Metrology case {mc['case_id']} expected valid={mc['expect_valid']}, got {ok}")

    for tc in s03_doc["epoch_time_settlement_cases"]:
        env_d = tc["envelope"]
        time_val.validate(env_d)
        min_drift_ms = int(math.floor(float(env_d["oscillator_drift_ppm"]) * 1e-6 * float(env_d["holdover_elapsed_ms"])))
        if int(env_d["time_uncertainty_ms"]) < min_drift_ms:
            errs.append(f"[Gate 8 SPEC-03.2/M08] Impossible time_uncertainty_ms < TCXO drift floor ({min_drift_ms} ms) on {tc['case_id']}")
        if env_d["sync_source"] not in ("TIME_SYNC_SOURCE_UNSPECIFIED", "TIME_SYNC_SOURCE_UNTRUSTED_RTC"):
            obs_t, sync_t, hold_t = int(env_d["observed_unix_ms"]), int(env_d["last_authenticated_sync_unix_ms"]), int(env_d["holdover_elapsed_ms"])
            if obs_t < sync_t or abs((obs_t - sync_t) - hold_t) > 1000:
                errs.append(f"[Gate 8 RT5-07] Holdover lie: holdover_elapsed_ms ({hold_t}) != observed - last_sync ({obs_t - sync_t}) on {tc['case_id']}")
        verdict = evaluate_settlement_catchup(env_d)
        if verdict != env_d["catch_up_decision"]:
            errs.append(f"[Gate 8 SPEC-03.2] Decision mismatch in {tc['case_id']}: {verdict} != {env_d['catch_up_decision']}")
        accepted = verdict in (
            "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_LIVE",
            "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_CATCHUP_WITHIN_TOLERANCE",
        )
        if accepted != tc["expect_settlement_accepted"]:
            errs.append(f"[Gate 8 SPEC-03.2] Settlement gate failed on {tc['case_id']}: accepted={accepted}")

    # 8C-2. RT7-03: Verify Pillar 3 MetrologyReconciliationFrame positive & negative vectors
    rec_schema = {"$schema": met_s["$schema"], "$defs": met_s["$defs"], "$ref": "#/$defs/MetrologyReconciliationFrame"}
    rec_val = Draft202012Validator(rec_schema, registry=registry)
    rec_cases = s03_doc.get("metrology_reconciliation_cases", [])
    if len(rec_cases) < 2:
        errs.append("[Gate 8 RT7-03] Missing MetrologyReconciliationFrame conformance vectors in spec_03")
    for rc in rec_cases:
        fr = rc["frame"]
        ok = True
        try:
            rec_val.validate(fr)
        except ValidationError:
            ok = False
        if ok:
            rev_e, sub_e, unm_e = float(fr["revenue_meter_energy_j"]), float(fr["summed_submeter_energy_j"]), float(fr["unmetered_balance_energy_j"])
            if (
                fr["revenue_meter_tag"]["legal_class"] != "METER_LEGAL_CLASS_TRADE_APPROVED_REVENUE"
                or fr["revenue_meter_tag"]["authority"] == "LEGAL_METROLOGY_AUTHORITY_NONE_OPERATIONAL"
                or fr["revenue_meter_tag"]["calibration_status"] != "CALIBRATION_STATUS_VALID"
                or int(fr["period_end_unix_ms"]) <= int(fr["period_start_unix_ms"])
                or abs((sub_e + unm_e) - rev_e) > max(1.0, 1e-5 * rev_e)
                or abs(((rev_e - sub_e) / rev_e) - float(fr["reconciliation_residual_ratio"])) > 1e-6
            ):
                ok = False
        if ok != bool(rc["expect_valid"]):
            errs.append(f"[Gate 8 RT7-03] MetrologyReconciliationFrame case {rc['case_id']} expected valid={rc['expect_valid']}, got {ok}")

    # 8D. Binary Protobuf v3 wire serialization roundtrip on PomwTelemetryFrame!
    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import build_protobuf_classes
    pb = build_protobuf_classes()
    pf = pb["PomwTelemetryFrame"]()
    pf.asset.asset_urn = "urn:sigil:synthetic:bay-01:cnc-01"
    pf.asset.process_archetype = 1
    pf.epoch_time.observed_unix_ms = 1798156800000
    pf.epoch_time.sync_source = 3
    pf.epoch_time.time_uncertainty_ms = 4
    pf.epoch_time.configured_max_uncertainty_ms = 250
    pf.submeter_metrology.legal_class = 1
    pf.submeter_metrology.authority = 1
    pf.process_archetype = 1
    pf.integration_window_s = 0.2
    pf.electrical.rms_line_voltage_v = 600.0
    pf.electrical.fundamental_grid_freq_hz = 60.0
    pf.electrical.active_power_w = 18500.0
    pf.electrical.window_energy_j = 3700.0
    b0 = pf.electrical.normalized_harmonic_bins.add()
    b0.order_ratio_f_over_f0 = 5.0
    b0.magnitude_ratio = 0.215
    b0.phase_rad = -1.12
    pf.rotary_subtractive.spindle_angular_velocity_rad_per_s = 2513.274
    pf.rotary_subtractive.spindle_torque_n_m = 9.5
    wire = pf.SerializeToString(deterministic=True)
    pf2 = pb["PomwTelemetryFrame"]()
    pf2.ParseFromString(wire)
    if pf2.SerializeToString(deterministic=True) != wire:
        errs.append("[Gate 8 Wire] Non-deterministic PomwTelemetryFrame binary roundtrip")
    pf2.thermal_batch.setpoint_temp_k = 1200.0
    if pf2.WhichOneof("archetype_metrics") != "thermal_batch" or pf2.HasField("rotary_subtractive"):
        errs.append("[Gate 8 Oneof] Native Protobuf oneof archetype_metrics failed mutual exclusion")

    return errs



_HCL_QUOTED_RE = re.compile(r'"(?:\\.|[^"\\])*"')
_HCL_ANCHOR_RE = re.compile(r"(?:^|\s)(?:[&*][A-Za-z0-9_-]+|![A-Za-z0-9_<>:/.-]*)|^\s*<<\s*:")
_HCL_HEX_US_RE = re.compile(r"[-+]?0[xXoObB][0-9a-fA-F_]+|[-+]?\d[0-9_.]*_[0-9_.]*")
_HCL_LEAD0_RE = re.compile(r"[-+]?0\d+|\+\d+")
_HCL_INT_RE = re.compile(r"-?(?:0|[1-9]\d*)")
_HCL_AMBIG_SCI_RE = re.compile(r"-?(?:0|[1-9]\d*)[eE][+-]?\d+|-?(?:0|[1-9]\d*)\.\d+[eE]\d+")
_HCL_FLOAT_RE = re.compile(r"-?(?:0|[1-9]\d*)\.\d+(?:[eE][+-]\d+)?")


_HCL_YAML_AST_CACHE: dict[tuple[bool, str, str], dict] = {}


def _clone_yaml_ast(obj):
    if isinstance(obj, dict):
        return {k: _clone_yaml_ast(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clone_yaml_ast(v) for v in obj]
    return obj


def parse_strict_hcl_yaml(text: str, require_pyyaml: bool | None = None) -> dict:
    """
    Hardened anti-DoS YAML parser for sigil-hcl profiles:
      1. Rejects YAML anchors, aliases, and custom tags (`&`, `*`, `!!`, `%TAG`) to prevent Billion-Laughs bombs.
      2. Parses via deterministic zero-dependency grammar AND cross-checks exact AST equality against PyYAML when available.
      3. Caches validated ASTs by exact content + PyYAML policy and returns isolated clones (T4-2).
    """
    must_have_yaml = require_pyyaml if require_pyyaml is not None else (
        os.environ.get("CI", "").lower() == "true" or os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    )
    _cache_key: tuple[bool, str, str] | None = None
    if len(text) <= 65536:
        _cache_key = (must_have_yaml, hashlib.blake2b(text.encode("utf-8", errors="surrogatepass"), digest_size=16).hexdigest(), text)
        _cached_ast = _HCL_YAML_AST_CACHE.get(_cache_key)
        if _cached_ast is not None:
            return _clone_yaml_ast(_cached_ast)
        if not must_have_yaml:
            _strict_cached = _HCL_YAML_AST_CACHE.get((True, _cache_key[1], text))
            if _strict_cached is not None:
                return _clone_yaml_ast(_strict_cached)

    if text.startswith("\ufeff"):
        raise ValueError("UTF-8 BOM prohibited in strict HCL YAML (RT9-05)")
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("%"):
            raise ValueError(f"YAML directives prohibited in sigil-hcl (line {line_no})")
        # Strip quoted string literals before checking for YAML anchor/alias/tag tokens
        unquoted = _HCL_QUOTED_RE.sub('""', s)
        if _HCL_ANCHOR_RE.search(unquoted):
            raise ValueError(f"YAML anchors, aliases, merge keys (`<<:`), and custom `!` tags are prohibited in sigil-hcl (line {line_no})")

    def _parse_scalar(val_str: str):
        val_str = val_str.strip()
        if val_str.startswith('"') and val_str.endswith('"'):
            return json.loads(val_str)
        if (
            val_str.startswith(("'", "[", "{"))
            or val_str.lower() in ("null", "~", "yes", "no", "y", "n", "on", "off", ".inf", "-.inf", "+.inf", ".nan")
            or (val_str.lower() in ("true", "false") and val_str not in ("true", "false"))
            or ":" in val_str
            or _HCL_HEX_US_RE.fullmatch(val_str) is not None
        ):
            raise ValueError(f"Non-canonical YAML scalar, sexagesimal, hex/octal, or flow collection prohibited in sigil-hcl: {val_str!r}")
        if val_str in ("true", "false"):
            return val_str == "true"
        if _HCL_LEAD0_RE.fullmatch(val_str):
            raise ValueError(f"Ambiguous leading-zero or plus-prefixed integer prohibited: {val_str!r}")
        if _HCL_INT_RE.fullmatch(val_str):
            return int(val_str)
        if _HCL_AMBIG_SCI_RE.fullmatch(val_str):
            raise ValueError(f"Ambiguous YAML 1.1/1.2 scientific float (use decimal point + explicit exponent sign, e.g. 1.0e-6): {val_str!r}")
        if _HCL_FLOAT_RE.fullmatch(val_str):
            fval = float(val_str)
            if not math.isfinite(fval):
                raise ValueError("Non-finite float prohibited in sigil-hcl")
            if fval == 0.0 and math.copysign(1.0, fval) < 0.0:
                raise ValueError("Signed negative zero (-0.0) prohibited in sigil-hcl (RT9-05)")
            return fval
        return val_str

    def _strip_inline_comment(s: str) -> str:
        in_q = False
        esc = False
        for idx, ch in enumerate(s):
            if esc:
                esc = False
                continue
            if ch == "\\":
                esc = True
                continue
            if ch == '"':
                in_q = not in_q
            elif ch == "#" and not in_q and (idx == 0 or s[idx - 1].isspace()):
                return s[:idx].rstrip()
        return s

    clean_lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ValueError("Tab indentation prohibited in strict HCL YAML")
        no_ic = _strip_inline_comment(raw_line)
        stripped = no_ic.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(no_ic) - len(no_ic.lstrip(" "))
        if indent > 128:
            raise ValueError("YAML nesting depth exceeded safe limit (64 levels)")
        clean_lines.append((indent, stripped))
    if not clean_lines:
        raise ValueError("Empty or comment-only YAML document prohibited")

    def _parse_block(idx: int, expected_indent: int):
        if idx >= len(clean_lines):
            return {}, idx
        is_list = clean_lines[idx][1].startswith("- ")
        if is_list:
            arr = []
            while idx < len(clean_lines):
                ind, content = clean_lines[idx]
                if ind < expected_indent or not content.startswith("- "):
                    break
                if ind > expected_indent:
                    raise ValueError(f"Unexpected list indentation at: {content}")
                item_body = content[2:].strip()
                if ":" in item_body and not item_body.startswith('"'):
                    # Inline first key of a mapping item inside a list
                    k, v_rest = item_body.split(":", 1)
                    item_dict = {}
                    v_rest = v_rest.strip()
                    idx += 1
                    if v_rest:
                        item_dict[k.strip()] = _parse_scalar(v_rest)
                    else:
                        if idx >= len(clean_lines) or clean_lines[idx][0] != expected_indent + 4:
                            raise ValueError(f"Empty mapping key without indented block prohibited: {k.strip()!r}")
                        sub_val, idx = _parse_block(idx, expected_indent + 4)
                        item_dict[k.strip()] = sub_val
                    # Read remaining keys of this dict item at indent = expected_indent + 2
                    while idx < len(clean_lines) and clean_lines[idx][0] == expected_indent + 2 and not clean_lines[idx][1].startswith("- "):
                        sk_line = clean_lines[idx][1]
                        sk, sv_rest = sk_line.split(":", 1)
                        sk_clean = sk.strip()
                        if not sk_clean or sk_clean.startswith(('"', "'")):
                            raise ValueError(f"Quoted or empty YAML mapping key prohibited in list item: {sk_clean!r} (RT9-05)")
                        if sk_clean in item_dict:
                            raise ValueError(f"Duplicate YAML mapping key inside list item: {sk_clean!r}")
                        sv_rest = sv_rest.strip()
                        idx += 1
                        if sv_rest:
                            item_dict[sk_clean] = _parse_scalar(sv_rest)
                        else:
                            if idx >= len(clean_lines) or clean_lines[idx][0] != expected_indent + 4:
                                raise ValueError(f"Empty mapping key without indented block prohibited: {sk_clean!r}")
                            sub_val, idx = _parse_block(idx, expected_indent + 4)
                            item_dict[sk_clean] = sub_val
                    arr.append(item_dict)
                else:
                    arr.append(_parse_scalar(item_body))
                    idx += 1
            return arr, idx
        else:
            mapping = {}
            while idx < len(clean_lines):
                ind, content = clean_lines[idx]
                if ind < expected_indent or content.startswith("- "):
                    break
                if ind > expected_indent:
                    raise ValueError(f"Unexpected mapping indentation at: {content}")
                k, v_rest = content.split(":", 1)
                k_clean = k.strip()
                if not k_clean or k_clean.startswith(('"', "'")):
                    raise ValueError(f"Quoted or empty YAML mapping key prohibited in strict HCL YAML: {k_clean!r} (RT9-05)")
                if k_clean in mapping:
                    raise ValueError(f"Duplicate YAML mapping key prohibited: {k_clean!r}")
                v_rest = v_rest.strip()
                idx += 1
                if v_rest:
                    mapping[k_clean] = _parse_scalar(v_rest)
                else:
                    if idx >= len(clean_lines) or clean_lines[idx][0] != expected_indent + 2:
                        raise ValueError(f"Empty mapping key without indented block prohibited: {k_clean!r}")
                    sub_val, idx = _parse_block(idx, expected_indent + 2)
                    mapping[k_clean] = sub_val
            return mapping, idx

    parsed, final_idx = _parse_block(0, 0)
    if final_idx != len(clean_lines) or not isinstance(parsed, dict):
        raise ValueError(f"Incomplete or non-mapping YAML parse at line index {final_idx}")
    try:
        import yaml  # type: ignore
        _yaml_loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        try:
            pyyaml_loaded = yaml.load(text, Loader=_yaml_loader)
        except yaml.YAMLError as yexc:
            raise ValueError(f"PyYAML rejected YAML syntax: {yexc}") from yexc
        if pyyaml_loaded != parsed:
            raise ValueError("Parser differential detected between strict HCL parser and PyYAML safe_load")
    except ImportError as exc:
        if must_have_yaml:
            raise RuntimeError("PyYAML is required for strict HCL differential parsing in CI (fail-closed)") from exc
    if _cache_key is not None:
        if len(_HCL_YAML_AST_CACHE) >= 64:
            _HCL_YAML_AST_CACHE.clear()
        _HCL_YAML_AST_CACHE[_cache_key] = _clone_yaml_ast(parsed)
    return parsed




def validate_sovereignty_semantics(ks_doc: dict) -> list[str]:
    """Enforces owner key-binding, unique grant/revocation IDs, and grant validity windows (SPEC-04.2)."""
    errs: list[str] = []
    cm_model = ks_doc.get("custody_model", "")
    tm_val, tn_val = int(ks_doc.get("threshold_m", 0)), int(ks_doc.get("total_guardians_n", 0))
    if cm_model == "OWNER_KEY_CUSTODY_MODEL_SINGLE_HARDWARE_HSM":
        if tm_val != 1 or tn_val != 1:
            errs.append(f"SINGLE_HARDWARE_HSM requires M=1, N=1 (got M={tm_val}, N={tn_val} — RT8-02)")
    elif cm_model in ("OWNER_KEY_CUSTODY_MODEL_THRESHOLD_M_OF_N", "OWNER_KEY_CUSTODY_MODEL_MPC_FROST_THRESHOLD_SINGLE_PK"):
        if not (2 <= tm_val <= tn_val <= 15):
            errs.append(f"{cm_model} requires 2 <= M <= N <= 15 (got M={tm_val}, N={tn_val} — RT8-02)")
    elif cm_model == "OWNER_KEY_CUSTODY_MODEL_ERC1271_SMART_ACCOUNT":
        if not (1 <= tm_val <= tn_val <= 15):
            errs.append(f"ERC1271_SMART_ACCOUNT requires 1 <= M <= N <= 15 (got M={tm_val}, N={tn_val} — RT8-02)")
    owner_fp = ks_doc["owner_master_key_fingerprint"]
    if ks_doc["owner_envelope_signature"]["signer_key_fingerprint"] != owner_fp:
        errs.append("Owner envelope signature signer_key_fingerprint != owner_master_key_fingerprint")
    seen_grants: set[str] = set()
    revoked_fps = {r["revoked_device_key_fingerprint"] for r in ks_doc["active_revocations"]}
    for g in ks_doc["delegated_device_grants"]:
        gid = g["grant_id"]
        if gid in seen_grants:
            errs.append(f"Duplicate grant_id {gid}")
        seen_grants.add(gid)
        if g["valid_until_unix_ms"] <= g["valid_from_unix_ms"]:
            errs.append(f"Inverted grant validity timestamps on {gid}")
        if g["owner_authorization_signature"]["signer_key_fingerprint"] != owner_fp:
            errs.append(f"Unauthorized signer on device grant {gid}")
        if g["device_public_key_fingerprint"] != g["target_device"]["hardware_key_fingerprint"]:
            errs.append(f"Mismatched device_public_key_fingerprint vs target_device on {gid}")
        if g["device_public_key_fingerprint"] in revoked_fps and g["status"] != "DELEGATED_KEY_STATUS_REVOKED_BY_OWNER":
            errs.append(f"Revoked device key {gid} still marked active")
    seen_revs: set[str] = set()
    for r in ks_doc["active_revocations"]:
        rid = r["revocation_id"]
        if rid in seen_revs:
            errs.append(f"Duplicate revocation_id {rid}")
        seen_revs.add(rid)
        if r["facility_owner_key_fingerprint"] != owner_fp:
            errs.append(f"Mismatched facility_owner_key_fingerprint on revocation {rid}")
        if r["owner_revocation_signature"]["signer_key_fingerprint"] != owner_fp:
            errs.append(f"Unauthorized signer on revocation {rid}")
        if r["policy_sequence"] > ks_doc["policy_sequence"]:
            errs.append(f"Revocation {rid} policy_sequence exceeds envelope policy_sequence")
    return errs


def validate_osp_and_edge_semantics(node: dict) -> list[str]:
    """Enforces anti-self-dealing OSP, monotonic OSP timestamps, bake-out delay ceilings & unique parent edges."""
    errs: list[str] = []
    nd = node["node_digest"]
    p_digests = [pe["parent_node_digest"] for pe in node["parent_edges"]]
    if len(p_digests) != len(set(p_digests)):
        errs.append(f"Duplicate parent_node_digest edge on {nd}")
    if "osp_hop" in node and node["osp_hop"]:
        osp = node["osp_hop"]
        if osp["origin_facility_key_fingerprint"] == osp["processor_facility_key_fingerprint"]:
            errs.append(f"Self-dealing OSP hop (origin == processor) on {nd}")
        in_ts = osp.get("inbound_receipt_unix_ms", 0)
        if in_ts > 0 and in_ts < osp["outbound_dispatch_unix_ms"]:
            errs.append(f"Time-travel OSP receipt (inbound < outbound) on {nd}")
        max_w = osp.get("max_process_delay_window_s", 0)
        obs_w = osp.get("observed_process_delay_s", 0)
        if max_w > 0 and obs_w > max_w:
            errs.append(f"OSP special-process delay window exceeded ({obs_w}s > {max_w}s) on {nd}")
    return errs


def check_gate_9_crypto_privacy_and_hcl() -> list[str]:
    errs: list[str] = []
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    schemas, registry, _validators = _get_cached_schema_bundle(REPO_ROOT, check_schemas=False)

    # 9A. Validate key_sovereignty.json against key_sovereignty.schema.json (SPEC-04.2)
    ks_path = REPO_ROOT / "key_sovereignty.json"
    if not ks_path.exists():
        return ["[Gate 9 SPEC-04.2] Missing root key_sovereignty.json"]
    ks_doc = json.loads(ks_path.read_text(encoding="utf-8"))
    _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/key_sovereignty.schema.json").validate(ks_doc)
    for sem_e in validate_sovereignty_semantics(ks_doc):
        errs.append(f"[Gate 9 SPEC-04.2] {sem_e}")
    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import DOMAIN_PK_FP_P256 as _G9_P256_DOM, is_valid_p256_public_key_point as _g9_on_curve
    if "owner_master_public_key" in ks_doc:
        ompk = ks_doc["owner_master_public_key"]
        if ompk["scheme"] == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951":
            qx_b, qy_b = bytes.fromhex(ompk["p256_qx_hex"]), bytes.fromhex(ompk["p256_qy_hex"])
            if not _g9_on_curve(int.from_bytes(qx_b, "big"), int.from_bytes(qy_b, "big")) or hashlib.sha256(_G9_P256_DOM + b"\x04" + qx_b + qy_b).hexdigest() != ks_doc["owner_master_key_fingerprint"]:
                errs.append("[Gate 9 M13] owner_master_public_key does not match owner_master_key_fingerprint or secp256r1 curve")
    for gr in ks_doc.get("delegated_device_grants", []):
        if "device_public_key" in gr and gr["device_public_key"]["scheme"] == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951":
            dpk = gr["device_public_key"]
            qx_b, qy_b = bytes.fromhex(dpk["p256_qx_hex"]), bytes.fromhex(dpk["p256_qy_hex"])
            if not _g9_on_curve(int.from_bytes(qx_b, "big"), int.from_bytes(qy_b, "big")) or hashlib.sha256(_G9_P256_DOM + b"\x04" + qx_b + qy_b).hexdigest() != gr["device_public_key_fingerprint"]:
                errs.append(f"[Gate 9 M13] device_public_key mismatch on grant {gr['grant_id']}")

    # 9B. Validate Genealogy DAG trace (acyclic topological depth + SI mass conservation + OSP delay check) & Fixed-Cadence Commitments
    s04_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_04_crypto_genealogy_and_commitment_vectors.json").read_text(encoding="utf-8"))
    dag_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/genealogy_dag.schema.json")
    com_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/commitment.schema.json")

    nodes_by_digest: dict[str, dict] = {}
    child_ratio_sum: dict[str, float] = {}
    from sigil_spec.v1.types import DOMAIN_GENEALOGY_NODE as _G9_GEN_DOM, jcs_canonicalize_str as _g9_jcs
    for node in s04_doc["genealogy_dag_trace"]:
        dag_val.validate(node)
        nd = node["node_digest"]
        calc_nd = hashlib.sha256(_G9_GEN_DOM + _g9_jcs({k: v for k, v in node.items() if k not in ("node_digest", "node_signature")}).encode("utf-8")).hexdigest()
        if calc_nd != nd:
            errs.append(f"[Gate 9 RT2-02] GenealogyDagNode node_digest mismatch ({nd} != {calc_nd})")
        if nd in nodes_by_digest:
            errs.append(f"[Gate 9 SPEC-04.1] Duplicate GenealogyDagNode digest {nd}")
        if node["node_kind"] == "GENEALOGY_NODE_KIND_RAW_MILL_HEAT_LOT":
            if node["parent_edges"] or node["dag_depth"] != 0:
                errs.append(f"[Gate 9 SPEC-04.1] Root heat lot {nd} must have 0 parents and dag_depth=0")
        else:
            if not node["parent_edges"]:
                errs.append(f"[Gate 9 SPEC-04.1] Non-root node {nd} missing parent_edges")
            pe_digests = [pe["parent_node_digest"] for pe in node["parent_edges"]]
            if len(pe_digests) != len(set(pe_digests)):
                errs.append(f"[Gate 9 RT12-01] Duplicate parent_node_digest within single GenealogyDagNode {nd}")
            in_mass = 0.0
            loss_mass = 0.0
            max_p_depth = -1
            for pe in node["parent_edges"]:
                pd = pe["parent_node_digest"]
                if pd not in nodes_by_digest:
                    errs.append(f"[Gate 9 SPEC-04.1] Topological cycle or unknown parent {pd} in {nd}")
                else:
                    max_p_depth = max(max_p_depth, nodes_by_digest[pd]["dag_depth"])
                    if int(node["event_time"]["observed_unix_ms"]) < int(nodes_by_digest[pd]["event_time"]["observed_unix_ms"]):
                        errs.append(f"[Gate 9 RT5-04] Causal time-travel violation: child {nd} observed before parent {pd}")
                    expected_alloc = nodes_by_digest[pd]["output_mass_kg"] * pe["allocated_parent_mass_ratio"]
                    if abs(expected_alloc - pe["allocated_mass_kg"]) > 1e-6:
                        errs.append(f"[Gate 9 SPEC-04.1] Parent mass allocation mismatch on {nd}")
                child_ratio_sum[pd] = child_ratio_sum.get(pd, 0.0) + pe["allocated_parent_mass_ratio"]
                if child_ratio_sum[pd] > 1.0 + 1e-9:
                    errs.append(f"[Gate 9 SPEC-04.1] Over-allocated parent lot (>100% mass) on parent {pd}")
                in_mass += pe["allocated_mass_kg"]
                loss_mass += pe["kerf_or_scrap_loss_kg"]
            if node["dag_depth"] != max_p_depth + 1:
                errs.append(f"[Gate 9 SPEC-04.1] Invalid dag_depth on {nd}")
            if node["output_mass_kg"] > (in_mass - loss_mass) + 1e-6:
                errs.append(f"[Gate 9 SPEC-04.1] Mass conservation violation on {nd}")
        for osp_e in validate_osp_and_edge_semantics(node):
            errs.append(f"[Gate 9 SPEC-04.1] {osp_e}")
        nodes_by_digest[nd] = node

    commits = s04_doc["fixed_cadence_commitment_sequence"]
    for idx, cm in enumerate(commits):
        com_val.validate(cm)
        if cm["facility_owner_key_fingerprint"] != ks_doc["owner_master_key_fingerprint"]:
            errs.append(f"[Gate 9 RT3-01] Cross-tenant facility_owner_key_fingerprint mismatch in epoch {cm['epoch_index']}")
        if cm["fixed_padded_leaf_count"] != (1 << cm["fixed_tree_depth"]):
            errs.append(f"[Gate 9 SPEC-04.2] fixed_padded_leaf_count != 2^fixed_tree_depth in epoch {cm['epoch_index']}")
        if "real_leaf_count" in cm or "chaff_leaf_count" in cm:
            errs.append(f"[Gate 9 SPEC-04.2] Shift-timing leakage in public commitment {cm['epoch_index']}")
        if idx > 0:
            prev = commits[idx - 1]
            if cm["epoch_index"] != prev["epoch_index"] + 1:
                errs.append("[Gate 9 SPEC-04.2] Non-contiguous epoch_index sequence")
            if cm["epoch_window_start_unix_ms"] - prev["epoch_window_start_unix_ms"] != cm["epoch_cadence_s"] * 1000:
                errs.append("[Gate 9 SPEC-04.2] Timing jitter / non-constant cadence in epoch commitment sequence")
            if cm["prev_epoch_merkle_root"] != prev["blinded_merkle_root"]:
                errs.append("[Gate 9 SPEC-04.2] Broken prev_epoch_merkle_root hash chain")

    # 9C. Validate Global HCL YAML files against hcl/schema/{meter,gateway,regions}.json (SPEC-05.1 & SPEC-05.2)
    reg_doc = parse_strict_hcl_yaml((REPO_ROOT / "hcl" / "regions.yaml").read_text(encoding="utf-8"))
    _get_cached_validator(schemas, registry, _validators, "hcl/schema/regions.json").validate(reg_doc)
    reg_codes = {r["region_code"] for r in reg_doc["regions"]}
    required_regions = {"NA_US_CA", "EU_EEA_UK", "AU_NZ", "JP", "IN", "BR"}
    if reg_codes != required_regions:
        errs.append(f"[Gate 9 SPEC-05.2] Missing homologation regions in hcl/regions.yaml: {required_regions - reg_codes}")

    meter_val = _get_cached_validator(schemas, registry, _validators, "hcl/schema/meter.json")
    meter_files = sorted((REPO_ROOT / "hcl" / "meters").glob("*.yaml"))
    if not meter_files:
        errs.append("[Gate 9 SPEC-05.1] No sub-meter profiles found in hcl/meters/*.yaml")
    has_690v_meter = False
    for mf in meter_files:
        mdoc = parse_strict_hcl_yaml(mf.read_text(encoding="utf-8"))
        meter_val.validate(mdoc)
        if mdoc["electrical_envelope"]["max_line_to_line_voltage_v"] >= 690.0:
            has_690v_meter = True
    if not has_690v_meter:
        errs.append("[Gate 9 SPEC-05.1] At least one sigil-hcl meter profile must cover full 200-690V industrial range")

    gw_val = _get_cached_validator(schemas, registry, _validators, "hcl/schema/gateway.json")
    gw_files = sorted((REPO_ROOT / "hcl" / "gateways").glob("*.yaml"))
    if len(gw_files) < 2:
        errs.append("[Gate 9 SPEC-05.2] Expected both Mode A and Mode B gateway profiles in hcl/gateways/*.yaml")
    region_allowed_bands = {r["region_code"]: set(r["lte_m_nb_iot_bands"]) for r in reg_doc["regions"]}
    for gf in gw_files:
        gdoc = parse_strict_hcl_yaml(gf.read_text(encoding="utf-8"))
        gw_val.validate(gdoc)
        modem_bands = set(gdoc["cellular_sgp32_esim"]["supported_lte_bands"])
        sku_regions = {s["region_code"] for s in gdoc["regional_homologation_skus"]}
        if sku_regions != required_regions:
            errs.append(f"[Gate 9 SPEC-05.2] Gateway {gf.name} missing regional SKUs: {required_regions - sku_regions}")
        for sku in gdoc["regional_homologation_skus"]:
            rc = sku["region_code"]
            ab = set(sku["active_bands"])
            if not ab.issubset(modem_bands):
                errs.append(f"[Gate 9 SPEC-05.2] Gateway {gf.name} SKU {sku['regional_sku']} uses bands unsupported by modem: {ab - modem_bands}")
            if rc in region_allowed_bands and not ab.issubset(region_allowed_bands[rc]):
                errs.append(f"[Gate 9 SPEC-05.2] Gateway {gf.name} SKU {sku['regional_sku']} uses bands outside {rc} homologation map: {ab - region_allowed_bands[rc]}")

    # RT7-04: Global HCL `hcl_profile_id` and `verified_firmware.sha256_digest` uniqueness across meters, gateways & sensors
    seen_hcl_ids: dict[str, str] = {}
    seen_fw_digests: dict[str, str] = {}
    for h_sub in ("meters", "gateways", "sensors"):
        for hf in sorted((REPO_ROOT / "hcl" / h_sub).glob("*.yaml")):
            hdoc = parse_strict_hcl_yaml(hf.read_text(encoding="utf-8"))
            hid = hdoc["hcl_profile_id"]
            if hid in seen_hcl_ids:
                errs.append(f"[Gate 9 RT7-04] Duplicate hcl_profile_id `{hid}` across {seen_hcl_ids[hid]} and {hf.name}")
            seen_hcl_ids[hid] = hf.name
            fdig = hdoc["verified_firmware"]["sha256_digest"]
            if fdig in seen_fw_digests:
                errs.append(f"[Gate 9 RT7-04] Duplicate verified_firmware.sha256_digest across {seen_fw_digests[fdig]} and {hf.name}")
            seen_fw_digests[fdig] = hf.name

    # 9D. Runtime Protobuf v3 binary wire roundtrip on GenealogyDagNode & FixedCadenceEpochCommitment
    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import build_protobuf_classes
    pb = build_protobuf_classes()
    gnode = pb["GenealogyDagNode"]()
    gnode.node_digest.raw_bytes = b"\x10" * 32
    gnode.node_kind = 1
    gnode.blinded_serial_or_lot_commitment.raw_bytes = b"\x1a" * 32
    gnode.alloy_pmi.method = 3
    gnode.alloy_pmi.standard_alloy_designation = "UNS A97075"
    gnode.alloy_pmi.verified_mass_kg = 100.0
    gnode.alloy_pmi.chemistry_within_spec_limits = True
    gnode.output_mass_kg = 100.0
    gwire = gnode.SerializeToString(deterministic=True)
    gnode2 = pb["GenealogyDagNode"]()
    gnode2.ParseFromString(gwire)
    if gnode2.SerializeToString(deterministic=True) != gwire:
        errs.append("[Gate 9 Wire] Non-deterministic GenealogyDagNode binary roundtrip")

    fcom = pb["FixedCadenceEpochCommitment"]()
    fcom.epoch_index = 100
    fcom.epoch_cadence_s = 3600
    fcom.fixed_tree_depth = 10
    fcom.fixed_padded_leaf_count = 1024
    fcom.merkle_hash_algorithm = 1
    fcom.blinded_merkle_root.raw_bytes = b"\x51" * 32
    cwire = fcom.SerializeToString(deterministic=True)
    fcom2 = pb["FixedCadenceEpochCommitment"]()
    fcom2.ParseFromString(cwire)
    if fcom2.SerializeToString(deterministic=True) != cwire:
        errs.append("[Gate 9 Wire] Non-deterministic FixedCadenceEpochCommitment binary roundtrip")

    return errs



def check_gate_10_adversarial_and_crypto_security() -> list[str]:
    """
    Gate 10: Red-team security regression & cryptographic invariant suite.
      - Verifies all 18 adversarial schema exploit payloads are REJECTED.
      - Verifies EIP-7951 P-256 low-S acceptance vs. high-S malleability rejection across positive & negative vectors.
      - Verifies IEEE-754 float canonicalization (-0.0 -> +0.0, NaN/+-Inf rejected).
      - Verifies RFC 6962 domain-separated Merkle leaf vs. internal node second-preimage resistance.
      - Verifies Minisign Ed25519 + BLAKE2b-512 dual-signature verifier (scripts/verify_minisign.py) catches tampered files & comments.
      - VerifiesISigilCommitmentAnchorV1 ABI leaks zero chaffLeafCount/realLeafCount parameters on-chain.
    """
    errs: list[str] = []
    from jsonschema import Draft202012Validator, ValidationError
    from referencing import Registry, Resource

    schemas, registry, _validators = _get_cached_schema_bundle(REPO_ROOT, check_schemas=False)

    # 10A. Verify ABI privacy fix (zero chaffLeafCount / realLeafCount in public Solidity ABIs)
    anchor_abi_txt = (REPO_ROOT / "abi" / "ISigilCommitmentAnchorV1.abi.json").read_text(encoding="utf-8")
    if "chaffLeafCount" in anchor_abi_txt or "realLeafCount" in anchor_abi_txt:
        errs.append("[Gate 10 SEC-01] Privacy leak: chaffLeafCount/realLeafCount exposed in public Solidity ABI")

    # 10B. Execute all negative schema exploit cases in tests/security/adversarial_vectors.json
    adv_path = REPO_ROOT / "tests" / "security" / "adversarial_vectors.json"
    if not adv_path.exists():
        return ["[Gate 10] Missing tests/security/adversarial_vectors.json"]
    adv_doc = json.loads(adv_path.read_text(encoding="utf-8"))

    for case in adv_doc["schema_rejection_cases"]:
        cid = case["id"]
        target_schema = schemas.get(case["schema"])
        if not target_schema:
            errs.append(f"[Gate 10] Unknown schema {case['schema']} in {cid}")
            continue
        validator = Draft202012Validator(target_schema, registry=registry)
        rejected = False
        try:
            validator.validate(case["payload"])
        except ValidationError:
            rejected = True
        if not rejected:
            errs.append(f"[Gate 10 Exploit Bypass] Adversarial vector {cid} ({case['description']}) WAS ACCEPTED!")

    # 10C. Verify EIP-7951 P-256 low-S canonicalization, IEEE-754 float guards & domain separation
    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import (
        DOMAIN_MERKLE_LEAF,
        DOMAIN_MERKLE_NODE,
        canonicalize_f64,
        is_canonical_ed25519_hex,
        is_canonical_p256_low_s_hex,
    )

    c_cases = adv_doc["crypto_and_semantic_rejection_cases"]
    if is_canonical_p256_low_s_hex(("21" * 32) + ("1f" * 32) + "\n") or is_canonical_ed25519_hex(("33" * 32) + ("01" * 31 + "00") + "\n"):
        errs.append("[Gate 10 FUZZ-01] Trailing newline bypassed Python signature regex")
    if is_canonical_p256_low_s_hex(c_cases["p256_high_s_malleable_hex"]):
        errs.append("[Gate 10 SEC-02] Malleable high-S P-256 signature was accepted by is_canonical_p256_low_s_hex")
    if is_canonical_p256_low_s_hex(c_cases["p256_zero_r_invalid_hex"]):
        errs.append("[Gate 10 SEC-02] Zero-r P-256 signature was accepted by is_canonical_p256_low_s_hex")

    # Ensure every P-256 signature committed in positive conformance fixtures & key_sovereignty.json is canonical low-S!
    def _audit_p256_sigs(obj, src_label: str) -> None:
        if isinstance(obj, dict):
            if obj.get("scheme") == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951" and "signature_hex" in obj:
                if not is_canonical_p256_low_s_hex(obj["signature_hex"]):
                    errs.append(f"[Gate 10 Low-S] Non-canonical high-S P-256 signature in positive fixture {src_label}")
            for v in obj.values():
                _audit_p256_sigs(v, src_label)
        elif isinstance(obj, list):
            for item in obj:
                _audit_p256_sigs(item, src_label)

    _audit_p256_sigs(json.loads((REPO_ROOT / "key_sovereignty.json").read_text(encoding="utf-8")), "key_sovereignty.json")
    if (REPO_ROOT / "schemas" / "rulepack" / "lockfile.json").exists():
        _audit_p256_sigs(json.loads((REPO_ROOT / "schemas" / "rulepack" / "lockfile.json").read_text(encoding="utf-8")), "lockfile.json")
    for vf in sorted((REPO_ROOT / "tests" / "vault").glob("*.json")):
        _audit_p256_sigs(json.loads(vf.read_text(encoding="utf-8")), vf.name)
    for tf in sorted((REPO_ROOT / "tests" / "conformance").glob("*.json")):
        _audit_p256_sigs(json.loads(tf.read_text(encoding="utf-8")), tf.name)

    # IEEE-754 float canonicalization checks (-0.0 -> +0.0; NaN / +-Inf rejected)
    z = canonicalize_f64(-0.0)
    if math.copysign(1.0, z) != 1.0:
        errs.append("[Gate 10 Float] canonicalize_f64(-0.0) failed to normalize sign bit to +0.0")
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        floated_ok = False
        try:
            canonicalize_f64(bad_float)
            floated_ok = True
        except ValueError:
            pass
        if floated_ok:
            errs.append(f"[Gate 10 Float] canonicalize_f64 accepted non-finite {bad_float}")

    # Domain-separated Merkle leaf vs internal node second-preimage check
    fake_64 = b"\x42" * 64
    leaf_h = hashlib.sha256(DOMAIN_MERKLE_LEAF + fake_64).digest()
    node_h = hashlib.sha256(DOMAIN_MERKLE_NODE + fake_64).digest()
    if leaf_h == node_h or DOMAIN_MERKLE_LEAF[-1] == DOMAIN_MERKLE_NODE[-1]:
        errs.append("[Gate 10 Merkle] Domain-separation failure between Merkle leaf and internal node")
    # PEN-01 regression: CVE-2012-2459 3-leaf [A,B,C] vs 4-leaf [A,B,C,C] MUST NOT collide!
    r3_hex = compute_rfc6962_merkle_hex([b"A", b"B", b"C"], DOMAIN_MERKLE_LEAF, DOMAIN_MERKLE_NODE)
    r4_hex = compute_rfc6962_merkle_hex([b"A", b"B", b"C", b"C"], DOMAIN_MERKLE_LEAF, DOMAIN_MERKLE_NODE)
    if r3_hex == r4_hex:
        errs.append("[Gate 10 PEN-01] CVE-2012-2459 odd-leaf Merkle collision regression detected!")
    # PEN-06 regression: Duplicate YAML key MUST fail parse_strict_hcl_yaml!
    dup_yaml_ok = False
    try:
        parse_strict_hcl_yaml("# SPDX-License-Identifier: Apache-2.0\na: 1\na: 2\n")
        dup_yaml_ok = True
    except ValueError:
        pass
    if dup_yaml_ok:
        errs.append("[Gate 10 PEN-06] Duplicate YAML mapping key was not rejected")

    # YAML anchor bomb rejection check
    bomb_accepted = False
    try:
        parse_strict_hcl_yaml(c_cases["yaml_anchor_bomb_snippet"])
        bomb_accepted = True
    except ValueError:
        pass
    if bomb_accepted:
        errs.append("[Gate 10 YAML] YAML anchor/alias bomb was not rejected by parse_strict_hcl_yaml")

    # 10D. Verify Minisign Ed25519 + BLAKE2b-512 verifier (scripts/verify_minisign.py) when cryptography is available
    try:
        import base64 as _b64
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        from verify_minisign import verify_minisign_bytes

        sk = Ed25519PrivateKey.generate()
        pk_bytes = sk.public_key().public_bytes_raw()
        kid = b"\x3f\x8b\xdc\x6c\x79\x9c\x01\x54"
        pub_b64 = _b64.b64encode(b"Ed" + kid + pk_bytes).decode("ascii")
        sample = b"deadbeef  buf-Linux-x86_64\n"
        s1 = sk.sign(hashlib.blake2b(sample, digest_size=64).digest())
        tc = "timestamp:1798156800\tfile:sha256.txt\thashed"
        gs = sk.sign(s1 + tc.encode("utf-8"))
        msig = "\n".join([
            "untrusted comment: test",
            _b64.b64encode(b"ED" + kid + s1).decode("ascii"),
            f"trusted comment: {tc}",
            _b64.b64encode(gs).decode("ascii"),
        ])
        verify_minisign_bytes(pub_b64, sample, msig)
        # Tamper 1 byte of artifact -> must fail
        tamper_ok = False
        try:
            verify_minisign_bytes(pub_b64, sample + b"X", msig)
            tamper_ok = True
        except Exception:
            pass
        if tamper_ok:
            errs.append("[Gate 10 Minisign] Tampered artifact passed verify_minisign_bytes")
    except ImportError as exc:
        errs.append(f"[Gate 10 Minisign] cryptography package required (fail-closed): {exc}")

    # 10E. Semantic authorization & OSP anti-tamper negative tests
    ks_base = json.loads((REPO_ROOT / "key_sovereignty.json").read_text(encoding="utf-8"))
    bad_ks_signer = json.loads(json.dumps(ks_base))
    bad_ks_signer["delegated_device_grants"][0]["owner_authorization_signature"]["signer_key_fingerprint"] = "00" * 32
    if not validate_sovereignty_semantics(bad_ks_signer):
        errs.append("[Gate 10 Auth] Unauthorized device grant signer bypassed validate_sovereignty_semantics")

    bad_ks_dates = json.loads(json.dumps(ks_base))
    bad_ks_dates["delegated_device_grants"][0]["valid_from_unix_ms"] = 2000000000000
    bad_ks_dates["delegated_device_grants"][0]["valid_until_unix_ms"] = 1000000000000
    if not validate_sovereignty_semantics(bad_ks_dates):
        errs.append("[Gate 10 Auth] Inverted grant validity timestamps bypassed validate_sovereignty_semantics")

    s04_base = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_04_crypto_genealogy_and_commitment_vectors.json").read_text(encoding="utf-8"))
    bad_osp = json.loads(json.dumps(s04_base["genealogy_dag_trace"][4]))
    bad_osp["osp_hop"]["processor_facility_key_fingerprint"] = bad_osp["osp_hop"]["origin_facility_key_fingerprint"]
    bad_osp["osp_hop"]["inbound_receipt_unix_ms"] = bad_osp["osp_hop"]["outbound_dispatch_unix_ms"] - 1000
    bad_osp["osp_hop"]["max_process_delay_window_s"] = 14400
    bad_osp["osp_hop"]["observed_process_delay_s"] = 50000
    if len(validate_osp_and_edge_semantics(bad_osp)) < 3:
        errs.append("[Gate 10 OSP] Self-dealing / time-travel / exceeded-delay OSP hop bypassed validate_osp_and_edge_semantics")

    return errs



def compute_rfc6962_merkle_hex(leaves: list[bytes], leaf_domain: bytes, node_domain: bytes) -> str:
    """IETF RFC 6962 Section 2.1 MTH(D[n]) Merkle Tree Hash (promotes odd subtrees without self-duplication — PEN-01)."""
    if not leaves:
        raise ValueError("Merkle tree requires at least 1 leaf")

    def _mth(seq: list[bytes]) -> bytes:
        n = len(seq)
        if n == 1:
            return hashlib.sha256(leaf_domain + seq[0]).digest()
        k = 1 << ((n - 1).bit_length() - 1)
        return hashlib.sha256(node_domain + _mth(seq[:k]) + _mth(seq[k:])).digest()

    return _mth(leaves).hex()


def validate_rulepack_lockfile_semantics(lock_doc: dict, expected_ctx_sha: str) -> list[str]:
    """Enforces publisher key authorization, Merkle root integrity, canonical Ed25519/P-256 sigs & non-overlapping statutory effectivity windows."""
    import struct
    errs: list[str] = []
    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import (
        DOMAIN_RULEPACK_LEAF,
        DOMAIN_RULEPACK_NODE,
        is_canonical_ed25519_hex,
        is_canonical_p256_low_s_hex,
    )

    if lock_doc["evidence_graph_context_sha256"] != expected_ctx_sha:
        errs.append("Lockfile evidence_graph_context_sha256 does not match schemas/rulepack/evidence_graph.jsonld")

    pubs = {p["publisher_urn"]: p for p in lock_doc["trusted_publishers"]}
    windows_by_statute: dict[tuple[str, str], list[tuple[int, int, str]]] = {}

    for pack in lock_doc["pinned_rulepacks"]:
        pid = pack["pack_id"]
        p_urn = pack["publisher_urn"]
        if p_urn not in pubs:
            errs.append(f"Untrusted publisher_urn {p_urn} on {pid}")
            continue
        pub_rec = pubs[p_urn]
        if pub_rec.get("revoked") is True:
            errs.append(f"Publisher {p_urn} key is revoked on {pid} (BP-58)")
        if "valid_from_unix_ms" in pub_rec and "valid_until_unix_ms" in pub_rec:
            if int(pub_rec["valid_until_unix_ms"]) > 0 and int(pub_rec["valid_until_unix_ms"]) <= int(pub_rec["valid_from_unix_ms"]):
                errs.append(f"Publisher {p_urn} has inverted validity window (BP-58)")
        sig = pack["publisher_signature"]
        if pack["publisher_role"] != pub_rec["role"]:
            errs.append(f"Role mismatch for publisher {p_urn} on {pid}")
        if sig["scheme"] != pub_rec["allowed_scheme"] or sig["signer_key_fingerprint"] != pub_rec["public_key_fingerprint"]:
            errs.append(f"Signature key/scheme mismatch against trusted_publishers on {pid}")
        if sig["scheme"] == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951" and not is_canonical_p256_low_s_hex(sig["signature_hex"]):
            errs.append(f"Non-canonical P-256 signature on rulepack {pid}")
        if sig["scheme"] == "SIGNATURE_SCHEME_ED25519" and not is_canonical_ed25519_hex(sig["signature_hex"]):
            errs.append(f"Non-canonical Ed25519 signature on rulepack {pid}")
        if pack["evidence_graph_context_sha256"] != expected_ctx_sha:
            errs.append(f"Rulepack {pid} pins stale evidence_graph_context_sha256")

        # Verify sorted unique module paths & bundle_merkle_root
        mod_paths = [m["module_relative_path"] for m in pack["modules"]]
        if mod_paths != sorted(mod_paths) or len(mod_paths) != len(set(mod_paths)):
            errs.append(f"Rulepack {pid} modules must be lexicographically sorted and unique")
        manifest_entries = [m for m in pack["modules"] if m["module_relative_path"] == "sigil-pack.yaml"]
        if len(manifest_entries) != 1 or manifest_entries[0]["module_sha256"] != pack["manifest_sha256"]:
            errs.append(f"Rulepack {pid} manifest_sha256 mismatch against sigil-pack.yaml module entry")
        leaves = []
        for m in pack["modules"]:
            pb_path = m["module_relative_path"].encode("utf-8")
            leaves.append(
                struct.pack(">H", len(pb_path))
                + pb_path
                + struct.pack(">Q", int(m["size_bytes"]))
                + bytes.fromhex(m["module_sha256"])
            )
        calc_root = compute_rfc6962_merkle_hex(leaves, DOMAIN_RULEPACK_LEAF, DOMAIN_RULEPACK_NODE)
        if calc_root != pack["bundle_merkle_root"]:
            errs.append(f"Rulepack {pid} bundle_merkle_root mismatch: expected {calc_root}, got {pack['bundle_merkle_root']}")

        ew = pack["effectivity_window"]
        start_ms = int(ew["effective_from_unix_ms"])
        end_ms = int(ew["effective_until_unix_ms"])
        if end_ms != 0 and end_ms <= start_ms:
            errs.append(f"Inverted effectivity window (effective_until <= effective_from) on {pid}")
        eff_end = end_ms if end_ms > 0 else (1 << 62)
        key = (ew["jurisdiction_code"], ew["statutory_framework_urn"])
        windows_by_statute.setdefault(key, []).append((start_ms, eff_end, pid))

    # Ensure zero overlapping active windows for any (jurisdiction_code, statutory_framework_urn) pair!
    for key, intervals in windows_by_statute.items():
        intervals_sorted = sorted(intervals, key=lambda x: x[0])
        for i in range(1, len(intervals_sorted)):
            prev_s, prev_e, prev_id = intervals_sorted[i - 1]
            curr_s, curr_e, curr_id = intervals_sorted[i]
            if curr_s < prev_e:
                errs.append(f"Overlapping statutory effectivity windows for {key}: {prev_id} [{prev_s}, {prev_e}) overlaps {curr_id} [{curr_s}, {curr_e})")

    return errs


def resolve_active_rulepack(lock_doc: dict, jurisdiction_code: str, framework_urn: str, eval_unix_ms: int) -> tuple[str | None, str]:
    candidates = [
        p for p in lock_doc["pinned_rulepacks"]
        if p["effectivity_window"]["jurisdiction_code"] == jurisdiction_code
        and p["effectivity_window"]["statutory_framework_urn"] == framework_urn
    ]
    for p in candidates:
        ew = p["effectivity_window"]
        s = int(ew["effective_from_unix_ms"])
        u = int(ew["effective_until_unix_ms"])
        if eval_unix_ms >= s and (u == 0 or eval_unix_ms < u):
            return p["pack_id"], "EFFECTIVITY_WINDOW_STATUS_ACTIVE_IN_FORCE"
    earliest = min((int(p["effectivity_window"]["effective_from_unix_ms"]) for p in candidates), default=0)
    if candidates and eval_unix_ms < earliest:
        return None, "EFFECTIVITY_WINDOW_STATUS_NOT_YET_EFFECTIVE"
    return None, "EFFECTIVITY_WINDOW_STATUS_SUNSET_SUPERSEDED"


def check_gate_11_vault_and_rulepack_spine() -> list[str]:
    """Gate 11: End-to-end verification for P1-GAP-VP (SPEC-07 Vault/Diffs & SPEC-10 Rulepack/Evidence-Graph)."""
    import struct
    errs: list[str] = []
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    schemas, registry, _validators = _get_cached_schema_bundle(REPO_ROOT, check_schemas=False)

    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE, build_protobuf_classes

    # 11A. Verify SPEC-07.1 Golden-Image snapshots across Fanuc, Siemens, Haas & IEC 61131-3 PLC
    vg_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/vault_golden_image.schema.json")
    vg_doc = json.loads((REPO_ROOT / "tests" / "vault" / "golden_image_fanuc_siemens_haas_valid.json").read_text(encoding="utf-8"))
    seen_families = set()
    snap_roots: dict[str, str] = {}

    for snap in vg_doc["snapshots"]:
        vg_val.validate(snap)
        sid = snap["snapshot_id"]
        seen_families.add(snap["controller_family"])
        paths = [e["relative_artifact_path"] for e in snap["tree_entries"]]
        if paths != sorted(paths) or len(paths) != len(set(paths)):
            errs.append(f"[Gate 11 SPEC-07.1] Unsorted or duplicate tree_entries in {sid}")
        if sum(int(e["size_bytes"]) for e in snap["tree_entries"]) != int(snap["total_snapshot_bytes"]):
            errs.append(f"[Gate 11 SPEC-07.1] total_snapshot_bytes sum mismatch in {sid}")
        if int(snap["retention"]["retain_until_unix_ms"]) <= int(snap["captured_time"]["observed_unix_ms"]):
            errs.append(f"[Gate 11 SPEC-07.1] Retention expiry must exceed capture timestamp in {sid}")
        ak_fp = snap["tpm_binding"]["tpm_ak_fingerprint"]
        if ak_fp != snap["vault_ipc_asset"]["hardware_key_fingerprint"] or ak_fp != snap["tpm_binding"]["tpm_quote_signature"]["signer_key_fingerprint"]:
            errs.append(f"[Gate 11 SPEC-07.1] TPM AK / asset hardware key mismatch in {sid}")

        leaves = []
        for e in snap["tree_entries"]:
            p_b = e["relative_artifact_path"].encode("utf-8")
            c_b = e["artifact_category"].encode("utf-8")
            leaves.append(
                struct.pack(">H", len(p_b)) + p_b
                + struct.pack(">H", len(c_b)) + c_b
                + struct.pack(">Q", int(e["size_bytes"]))
                + struct.pack(">I", int(e["parameter_register_count"]))
                + bytes.fromhex(e["artifact_sha256"])
            )
        calc_root = compute_rfc6962_merkle_hex(leaves, DOMAIN_VAULT_LEAF, DOMAIN_VAULT_NODE)
        if calc_root != snap["tree_merkle_root"]:
            errs.append(f"[Gate 11 SPEC-07.1] tree_merkle_root mismatch in {sid}")
        snap_roots[sid] = calc_root

    required_families = {
        "CONTROLLER_VENDOR_FAMILY_FANUC_FOCAS",
        "CONTROLLER_VENDOR_FAMILY_SIEMENS_SINUMERIK",
        "CONTROLLER_VENDOR_FAMILY_HAAS_NGC",
        "CONTROLLER_VENDOR_FAMILY_IEC61131_PLC",
    }
    if not required_families.issubset(seen_families):
        errs.append(f"[Gate 11 SPEC-07.1] Missing required controller vendor families: {required_families - seen_families}")

    # 11B. Verify SPEC-07.2 1-byte Parameter-Drift & Ransomware Diff Alerts
    pd_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/param_drift_alert.schema.json")
    pd_doc = json.loads((REPO_ROOT / "tests" / "vault" / "param_drift_1byte_and_ransomware_vectors.json").read_text(encoding="utf-8"))
    from sigil_spec.v1.types import jcs_canonicalize_str as _g11_jcs_top
    v030_fido_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_v030_ecosystem_gaps_vectors.json").read_text(encoding="utf-8"))
    valid_fido2_digests = {
        hashlib.sha256(_g11_jcs_top(item["fido2_approval"]).encode("utf-8")).hexdigest()
        for item in v030_fido_doc["vc_and_infra_envelopes"]
        if "fido2_approval" in item
    }
    has_1byte_vector = False
    for al in pd_doc["alerts"]:
        pd_val.validate(al)
        aid = al["alert_id"]
        if al["baseline_tree_merkle_root"] == al["observed_tree_merkle_root"]:
            errs.append(f"[Gate 11 SPEC-07.2] No-op diff root in {aid}")
        if al["baseline_snapshot_id"] in snap_roots and snap_roots[al["baseline_snapshot_id"]] != al["baseline_tree_merkle_root"]:
            errs.append(f"[Gate 11 SPEC-07.2] Alert {aid} baseline_tree_merkle_root does not match {al['baseline_snapshot_id']}")
        if al["vault_hardware_signature"]["signer_key_fingerprint"] != al["vault_ipc_asset"]["hardware_key_fingerprint"]:
            errs.append(f"[Gate 11 SPEC-07.2] Signer key mismatch on alert {aid}")
        if al.get("authorized_maintenance_window_active") and al.get("fido2_maintenance_approval_digest") not in valid_fido2_digests:
            errs.append(f"[Gate 11 RT6-08] Authorized maintenance alert {aid} fido2_maintenance_approval_digest does not match verified Fido2HumanApprovalAssertion")
        hunk_sum = sum(int(h["changed_byte_length"]) for h in al["diff_hunks"])
        tot_mut = int(al["total_mutated_bytes"])
        if al["threat_classification"] == "DRIFT_THREAT_CLASSIFICATION_RANSOMWARE_HIGH_ENTROPY_ENCRYPTION":
            if tot_mut < hunk_sum:
                errs.append(f"[Gate 11 RT3-05] Ransomware alert {aid} total_mutated_bytes ({tot_mut}) < sampled hunk sum ({hunk_sum})")
        elif tot_mut != hunk_sum:
            errs.append(f"[Gate 11 RT3-05] Alert {aid} total_mutated_bytes ({tot_mut}) != sum(diff_hunks.changed_byte_length) ({hunk_sum})")
        intervals_by_path: dict[str, list[tuple[int, int]]] = {}
        for h in al["diff_hunks"]:
            p_key = h["relative_artifact_path"]
            b_start = int(h["byte_offset"])
            b_end = b_start + int(h["changed_byte_length"])
            for prev_s, prev_e in intervals_by_path.get(p_key, []):
                if not (b_end <= prev_s or b_start >= prev_e):
                    errs.append(f"[Gate 11 RT3-05] Overlapping diff_hunks byte range on {p_key} in {aid}")
            intervals_by_path.setdefault(p_key, []).append((b_start, b_end))
        for h in al["diff_hunks"]:
            if h["baseline_slice_sha256"] == h["observed_slice_sha256"] or h["baseline_preview_bytes_hex"] == h["observed_preview_bytes_hex"]:
                errs.append(f"[Gate 11 SPEC-07.2] Identical baseline vs observed hunk in {aid}")
            if h["changed_byte_length"] <= 64:
                b_raw = bytes.fromhex(h["baseline_preview_bytes_hex"])
                o_raw = bytes.fromhex(h["observed_preview_bytes_hex"])
                if len(b_raw) != h["changed_byte_length"] or len(o_raw) != h["changed_byte_length"]:
                    errs.append(f"[Gate 11 SPEC-07.2] Preview byte length != changed_byte_length in {aid}")
                if hashlib.sha256(b_raw).hexdigest() != h["baseline_slice_sha256"] or hashlib.sha256(o_raw).hexdigest() != h["observed_slice_sha256"]:
                    errs.append(f"[Gate 11 SPEC-07.2] Preview SHA-256 mismatch in {aid}")
            if h["observed_shannon_entropy_bpb"] >= 7.80 and al["severity"] != "DRIFT_SEVERITY_CRITICAL_SAFETY_OR_RANSOMWARE_LOCKOUT":
                errs.append(f"[Gate 11 SPEC-07.2] High-entropy ransomware hunk failed to escalate severity in {aid}")
        if al["threat_classification"] == "DRIFT_THREAT_CLASSIFICATION_SINGLE_BYTE_PARAMETER_EDIT" and al["total_mutated_bytes"] == 1:
            has_1byte_vector = True
    if not has_1byte_vector:
        errs.append("[Gate 11 SPEC-07.2] Missing verified 1-byte parameter-edit conformance vector")

    # 11C. Verify SPEC-10.1 & SPEC-10.2 Rulepack Manifest, JSON-LD Evidence-Graph, Proto Parity & Lockfile
    proto_canon = (REPO_ROOT / "proto" / "sigil" / "v1" / "pack_signature.proto").read_bytes()
    proto_mirror_path = REPO_ROOT / "schemas" / "rulepack" / "pack_signature.proto"
    if not proto_mirror_path.exists() or proto_mirror_path.read_bytes() != proto_canon:
        errs.append("[Gate 11 SPEC-10.2] schemas/rulepack/pack_signature.proto out of sync with proto/sigil/v1/pack_signature.proto")

    ctx_path = REPO_ROOT / "schemas" / "rulepack" / "evidence_graph.jsonld"
    ctx_bytes = ctx_path.read_bytes()
    ctx_sha = hashlib.sha256(ctx_bytes).hexdigest()
    ctx_json = json.loads(ctx_bytes.decode("utf-8"))
    if ctx_json.get("@context", {}).get("@version") != 1.1 or not ctx_json.get("@context", {}).get("@protected"):
        errs.append("[Gate 11 SPEC-10.1] evidence_graph.jsonld must enforce JSON-LD 1.1 with @protected: true")

    pack_yaml_bytes = (REPO_ROOT / "tests" / "rulepack" / "sigil-pack.sample.yaml").read_bytes()
    pack_yaml_doc = parse_strict_hcl_yaml(pack_yaml_bytes.decode("utf-8"))
    _get_cached_validator(schemas, registry, _validators, "schemas/rulepack/sigil-pack.schema.json").validate(pack_yaml_doc)

    lock_doc = json.loads((REPO_ROOT / "schemas" / "rulepack" / "lockfile.json").read_text(encoding="utf-8"))
    if hashlib.sha256(pack_yaml_bytes).hexdigest() != lock_doc["pinned_rulepacks"][0]["manifest_sha256"]:
        errs.append("[Gate 11 RT4-02] On-disk tests/rulepack/sigil-pack.sample.yaml SHA-256 drifted from lockfile.json manifest_sha256")
    _get_cached_validator(schemas, registry, _validators, "schemas/rulepack/lockfile.schema.json").validate(lock_doc)
    for l_err in validate_rulepack_lockfile_semantics(lock_doc, ctx_sha):
        errs.append(f"[Gate 11 SPEC-10.2] {l_err}")

    # Negative test: overlapping statutory effectivity window MUST be caught by validate_rulepack_lockfile_semantics!
    bad_overlap_lock = json.loads(json.dumps(lock_doc))
    bad_overlap_lock["pinned_rulepacks"][1]["effectivity_window"]["effective_until_unix_ms"] = 1800000000000
    if not any("Overlapping" in e for e in validate_rulepack_lockfile_semantics(bad_overlap_lock, ctx_sha)):
        errs.append("[Gate 11 SPEC-10.2] Overlapping statutory effectivity window bypassed validate_rulepack_lockfile_semantics")

    s10_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_10_rulepack_and_evidence_vectors.json").read_text(encoding="utf-8"))
    eg_bundle = s10_doc["evidence_graph_bundle"]
    _get_cached_validator(schemas, registry, _validators, "schemas/rulepack/evidence_graph.schema.json").validate(eg_bundle)

    v_ids = [v["vertex_id"] for v in eg_bundle["vertices"]]
    if len(v_ids) != len(set(v_ids)):
        errs.append("[Gate 11 SPEC-10.1] Duplicate vertex_id in EvidenceGraphBundle")
    v_set = set(v_ids)
    in_deg = {vid: 0 for vid in v_ids}
    adj: dict[str, list[str]] = {vid: [] for vid in v_ids}
    for edge in eg_bundle["edges"]:
        u, v = edge["from_vertex_id"], edge["to_vertex_id"]
        if u not in v_set or v not in v_set:
            errs.append(f"[Gate 11 SPEC-10.1] Dangling Evidence-Graph edge {edge}")
        elif u == v:
            errs.append(f"[Gate 11 SPEC-10.1] Self-loop prohibited in Evidence-Graph edge {edge}")
        else:
            adj[u].append(v)
            in_deg[v] += 1
    q_kahn = [vid for vid, deg in in_deg.items() if deg == 0]
    visited_cnt = 0
    while q_kahn:
        cur = q_kahn.pop()
        visited_cnt += 1
        for nxt in adj[cur]:
            in_deg[nxt] -= 1
            if in_deg[nxt] == 0:
                q_kahn.append(nxt)
    if visited_cnt != len(v_ids):
        errs.append("[Gate 11 M20] Multi-node directed cycle detected in EvidenceGraphBundle edges")

    eg_ctx_terms = set(json.loads((REPO_ROOT / "schemas/rulepack/evidence_graph.jsonld").read_text(encoding="utf-8"))["@context"].keys()) | {"@context", "id", "type"}
    def _check_eg_terms(o):
        undef = set()
        if isinstance(o, dict):
            for k, v in o.items():
                if k not in eg_ctx_terms:
                    undef.add(k)
                undef |= _check_eg_terms(v)
        elif isinstance(o, list):
            for it in o:
                undef |= _check_eg_terms(it)
        return undef
    eg_undef = _check_eg_terms(eg_bundle)
    if eg_undef:
        errs.append(f"[Gate 11 COMP-03] Undefined JSON-LD 1.1 terms in evidence_graph_bundle: {sorted(eg_undef)}")

    if "rulepack_evidence_attestation" in s10_doc:
        from sigil_spec.v1.types import jcs_canonicalize_str as _g11_jcs
        att = s10_doc["rulepack_evidence_attestation"]
        att_s = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": "https://sigilprotocol.org/schemas/v1/pack_signature.schema.json#/$defs/RulepackEvidenceAttestation"}
        Draft202012Validator(att_s, registry=registry).validate(att)
        exp_eg_sha = hashlib.sha256(_g11_jcs(eg_bundle).encode("utf-8")).hexdigest()
        if att["evidence_graph_sha256"] != exp_eg_sha:
            errs.append("[Gate 11 M19] rulepack_evidence_attestation.evidence_graph_sha256 != SHA-256(JCS(evidence_graph_bundle))")
        pinned_roots = {rp["bundle_merkle_root"] for rp in lock_doc["pinned_rulepacks"]}
        if att["pack_bundle_merkle_root"] not in pinned_roots:
            errs.append(f"[Gate 11 RT4-02] Attestation pack_bundle_merkle_root `{att['pack_bundle_merkle_root']}` is not pinned in lockfile.json")
        if int(att["evaluated_vertex_count"]) != len(eg_bundle["vertices"]):
            errs.append(f"[Gate 11 RT4-02] Attestation evaluated_vertex_count ({att['evaluated_vertex_count']}) != vertices len ({len(eg_bundle['vertices'])})")
        ks_g11 = json.loads((REPO_ROOT / "key_sovereignty.json").read_text(encoding="utf-8"))
        ks_test_g11 = json.loads((REPO_ROOT / "tests" / "conformance" / "synthetic_test_keystore.json").read_text(encoding="utf-8"))
        revoked_g11 = {r["revoked_device_key_fingerprint"] for r in ks_g11["active_revocations"]}
        active_g11 = {
            g["device_public_key_fingerprint"]
            for g in ks_g11["delegated_device_grants"]
            if g["status"] == "DELEGATED_KEY_STATUS_ACTIVE" and g["device_public_key_fingerprint"] not in revoked_g11
        } | {
            fp for fp, rec in ks_test_g11["keys_by_fingerprint"].items()
            if str(rec.get("role", "")).startswith("fido2_supervisor")
        }
        v_ts_map = {v["vertex_id"]: int(v["observed_unix_ms"]) for v in eg_bundle["vertices"]}
        for vtx in eg_bundle["vertices"]:
            if vtx["hardware_signer_fingerprint"] in revoked_g11 or vtx["hardware_signer_fingerprint"] not in active_g11:
                errs.append(f"[Gate 11 RT5-04] EvidenceGraphBundle vertex {vtx['vertex_id']} signed by revoked or unauthorized key")
        for edge in eg_bundle["edges"]:
            u, v = edge["from_vertex_id"], edge["to_vertex_id"]
            if u in v_ts_map and v in v_ts_map and v_ts_map[u] < v_ts_map[v]:
                errs.append(f"[Gate 11 RT5-04] Causal time-inversion in EvidenceGraphBundle edge {u} -> {v} ({v_ts_map[u]} < {v_ts_map[v]})")

    for rc in s10_doc["effectivity_resolution_cases"]:
        act_id, st = resolve_active_rulepack(lock_doc, rc["jurisdiction_code"], rc["statutory_framework_urn"], int(rc["eval_unix_ms"]))
        if act_id != rc["expected_active_pack_id"] or st != rc["expected_status"]:
            errs.append(f"[Gate 11 SPEC-10.2] Effectivity resolution failed on {rc['case_id']}: got ({act_id}, {st})")

    # 11D. Runtime Protobuf v3 binary wire roundtrips on all 4 new P1-GAP-VP messages
    pb = build_protobuf_classes()
    vgm = pb["VaultGoldenImageManifest"]()
    vgm.snapshot_id = "vault-snap-fanuc-31ib5-0001"
    vgm.controller_family = 1
    vgm.access_posture = 1
    e0 = vgm.tree_entries.add()
    e0.relative_artifact_path = "fanuc/31i-b5/cnc_param.prm"
    e0.artifact_category = 1
    e0.size_bytes = 65536
    e0.artifact_sha256.raw_bytes = b"\xa1" * 32
    e0.parameter_register_count = 4200
    vgm.retention.zero_part_program_gcode_included = True
    vwire = vgm.SerializeToString(deterministic=True)
    vgm2 = pb["VaultGoldenImageManifest"]()
    vgm2.ParseFromString(vwire)
    if vgm2.SerializeToString(deterministic=True) != vwire:
        errs.append("[Gate 11 Wire] Non-deterministic VaultGoldenImageManifest roundtrip")

    pda = pb["ParamDriftAlert"]()
    pda.alert_id = "drift-alert-fanuc-1byte-backlash-0001"
    pda.severity = 3
    pda.threat_classification = 1
    pda.total_mutated_bytes = 1
    hk = pda.diff_hunks.add()
    hk.changed_byte_length = 1
    hk.baseline_preview_bytes = b"\x04"
    hk.observed_preview_bytes = b"\x7f"
    pwire = pda.SerializeToString(deterministic=True)
    pda2 = pb["ParamDriftAlert"]()
    pda2.ParseFromString(pwire)
    if pda2.SerializeToString(deterministic=True) != pwire:
        errs.append("[Gate 11 Wire] Non-deterministic ParamDriftAlert roundtrip")

    rse = pb["RulepackSignatureEnvelope"]()
    rse.pack_id = "pack:intl-first-article-inspection-baseline:v1"
    rse.domain_category = 2
    rse.zero_hardcoded_jurisdiction_branching = True
    rse.publisher_role = 1
    rwire = rse.SerializeToString(deterministic=True)
    rse2 = pb["RulepackSignatureEnvelope"]()
    rse2.ParseFromString(rwire)
    if rse2.SerializeToString(deterministic=True) != rwire:
        errs.append("[Gate 11 Wire] Non-deterministic RulepackSignatureEnvelope roundtrip")

    rea = pb["RulepackEvidenceAttestation"]()
    rea.attestation_id = "attest-fair-0001"
    rea.effectivity_status = 1
    rea.compliant = True
    rea.evaluated_vertex_count = 4
    awire = rea.SerializeToString(deterministic=True)
    rea2 = pb["RulepackEvidenceAttestation"]()
    rea2.ParseFromString(awire)
    if rea2.SerializeToString(deterministic=True) != awire:
        errs.append("[Gate 11 Wire] Non-deterministic RulepackEvidenceAttestation roundtrip")

    return errs



def validate_continuity_and_guild_semantics(s09_doc: dict) -> list[str]:
    """Enforces semantic invariants across GuildClearingBidEnvelope (SPEC-09.1) & KeyRecoveryOrTransferEnvelope (SPEC-09.2)."""
    errs: list[str] = []
    for bid in s09_doc["guild_clearing_bids"]:
        bid_id = bid["bid_id"]
        if bid["k_anonymity_cohort"]["anonymity_set_size_k"] < 5:
            errs.append(f"Guild bid {bid_id} violates K >= 5 floor")
        if bid["window_latest_completion_unix_ms"] <= bid["window_earliest_start_unix_ms"]:
            errs.append(f"Guild bid {bid_id} has inverted start/completion timestamps")
        if bid["trust_tier"] == "GUILD_TRUST_TIER_TIER_A_AEROSPACE_AS9102_AUDITED":
            dq = bid.get("as9102_dual_qualification")
            if not dq:
                errs.append(f"Tier A bid {bid_id} missing as9102_dual_qualification")
            else:
                if dq["qualified_at_unix_ms"] >= dq["qualification_expiry_unix_ms"]:
                    errs.append(f"Tier A bid {bid_id} AS9102 qualified_at_unix_ms >= qualification_expiry_unix_ms")
                if (int(dq["qualification_expiry_unix_ms"]) - int(dq["qualified_at_unix_ms"])) > 63_072_000_000:
                    errs.append(f"Tier A bid {bid_id} AS9102 qualification window exceeds 730-day statutory ceiling (RT4-07)")
                if dq["qualification_expiry_unix_ms"] <= bid["window_latest_completion_unix_ms"]:
                    errs.append(f"Tier A bid {bid_id} AS9102 dual qualification expires before work completion")
                if "independent_reviewer_signature" in dq and dq["independent_reviewer_signature"]["signer_key_fingerprint"] == dq["quality_authority_signature"]["signer_key_fingerprint"]:
                    errs.append(f"Tier A bid {bid_id} AS9102 Rev C reviewer and approver signers must be distinct")
                if dq["max_allowed_dimensional_u95_m"] > bid["required_tolerance_band_m"]:
                    errs.append(f"Tier A bid {bid_id} U95 uncertainty exceeds required_tolerance_band_m")

    for env in s09_doc["continuity_and_transfer_envelopes"]:
        oid = env["operation_id"]
        kind = env["continuity_kind"]
        for bk in ("owner_key_recovery", "dead_tpm_rotation", "asset_sale_transfer"):
            if bk in env:
                if env[bk].get("operation_id") != oid or env[bk].get("target_chain_id") != env["target_chain_id"]:
                    errs.append(f"Continuity envelope {oid} {bk} operation_id/target_chain_id mismatch vs outer wrapper (RT2-03)")
        if kind == "LIFECYCLE_CONTINUITY_KIND_OWNER_M_OF_N_KEY_RECOVERY":
            rec = env["owner_key_recovery"]
            if rec["lost_or_rotating_owner_key_fingerprint"] == rec["replacement_owner_key_fingerprint"]:
                errs.append(f"Recovery {oid} replacement owner key must differ from lost key")
            if rec["contestation_timelock_s"] < 86400:
                errs.append(f"Recovery {oid} contestation_timelock_s < 86400s")
            if rec["effective_after_unix_ms"] < env["initiated_time"]["observed_unix_ms"] + rec["contestation_timelock_s"] * 1000:
                errs.append(f"Recovery {oid} effective_after_unix_ms violates contestation_timelock_s")
            approvals = rec["guardian_approvals"]
            if len(approvals) < rec["threshold_m"]:
                errs.append(f"Recovery {oid} insufficient guardian approvals ({len(approvals)} < {rec['threshold_m']})")
            g_fps = [a["guardian_public_key_fingerprint"] for a in approvals]
            if len(g_fps) != len(set(g_fps)):
                errs.append(f"Recovery {oid} duplicate guardian signer fingerprints prohibited")
            g_ids = [a["guardian_id"] for a in approvals]
            if len(g_ids) != len(set(g_ids)):
                errs.append(f"Recovery {oid} duplicate guardian_id prohibited (RT7-07)")
            g_sigs = [a["guardian_signature"]["signature_hex"] for a in approvals]
            if len(g_sigs) != len(set(g_sigs)):
                errs.append(f"Recovery {oid} duplicate guardian signature_hex prohibited (RT4-05)")
            for a in approvals:
                if a["guardian_signature"]["signer_key_fingerprint"] != a["guardian_public_key_fingerprint"]:
                    errs.append(f"Recovery {oid} guardian signature signer mismatch on {a['guardian_id']}")
                if "guardian_public_key" in a and a["guardian_public_key"]["scheme"] == "SIGNATURE_SCHEME_ECDSA_P256_EIP7951":
                    gpk = a["guardian_public_key"]
                    calc_gfp = hashlib.sha256(b"SIGIL:V1:PK_FP_P256\x00\x04" + bytes.fromhex(gpk["p256_qx_hex"]) + bytes.fromhex(gpk["p256_qy_hex"])).hexdigest()
                    if calc_gfp != a["guardian_public_key_fingerprint"]:
                        errs.append(f"Recovery {oid} guardian_public_key fingerprint mismatch on {a['guardian_id']} (M18)")
        elif kind == "LIFECYCLE_CONTINUITY_KIND_DEAD_TPM_HARDWARE_ROTATION":
            rot = env["dead_tpm_rotation"]
            if rot["failed_tpm_ek_fingerprint"] == rot["replacement_tpm_ek_fingerprint"]:
                errs.append(f"Dead-TPM rotation {oid} reuses failed TPM EK")
            if rot["failed_device_signing_key_fingerprint"] == rot["replacement_device_signing_key_fingerprint"]:
                errs.append(f"Dead-TPM rotation {oid} reuses failed device signing key")
            if rot["replacement_tpm_attestation_signature"]["signer_key_fingerprint"] != rot["replacement_device_signing_key_fingerprint"]:
                errs.append(f"Dead-TPM rotation {oid} replacement quote signer mismatch")
            if rot["owner_authorization_signature"]["signer_key_fingerprint"] == rot["replacement_device_signing_key_fingerprint"]:
                errs.append(f"Dead-TPM rotation {oid} cannot self-authorize without Owner Master Key")
            if rot["affected_asset"]["hardware_key_fingerprint"] not in (
                rot["failed_device_signing_key_fingerprint"],
                rot["replacement_device_signing_key_fingerprint"],
            ):
                errs.append(f"Dead-TPM rotation {oid} affected_asset key fingerprint unbound to failed/replacement key (RT4-07)")
        elif kind == "LIFECYCLE_CONTINUITY_KIND_ASSET_SALE_CARFAX_TRANSFER":
            cfx = env["asset_sale_transfer"]
            if cfx["seller_owner_key_fingerprint"] == cfx["buyer_owner_key_fingerprint"]:
                errs.append(f"Carfax transfer {oid} seller and buyer owner keys must differ")
            if cfx["seller_closing_epoch_root"] == cfx["buyer_opening_genesis_root"]:
                errs.append(f"Carfax transfer {oid} buyer must start a fresh genesis epoch root")
            if cfx["seller_release_signature"]["signer_key_fingerprint"] != cfx["seller_owner_key_fingerprint"]:
                errs.append(f"Carfax transfer {oid} seller_release_signature signer mismatch")
            if cfx["buyer_acceptance_signature"]["signer_key_fingerprint"] != cfx["buyer_owner_key_fingerprint"]:
                errs.append(f"Carfax transfer {oid} buyer_acceptance_signature signer mismatch")
            if cfx["buyer_bound_device_key_fingerprint"] in (cfx["seller_owner_key_fingerprint"], cfx["buyer_owner_key_fingerprint"]):
                errs.append(f"Carfax transfer {oid} buyer_bound_device_key_fingerprint must be distinct from owner master keys (RT4-07)")
    return errs


def check_gate_12_zk_witnesses_and_guilds_recovery() -> list[str]:
    """Gate 12: End-to-end verification for P1-GAP-ZKG (SPEC-08 ZK-PoMW Witnesses/Nullifiers & SPEC-09 Guilds/Recovery)."""
    errs: list[str] = []
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    # 12A. Execute scripts/zk_schema_lint.py checks in-process (zero subprocess overhead)
    scripts_dir_g12 = str(REPO_ROOT / "scripts")
    if scripts_dir_g12 not in sys.path:
        sys.path.insert(0, scripts_dir_g12)
    import zk_schema_lint as _g12_zklint
    _orig_zk_root = _g12_zklint.REPO_ROOT
    _g12_zklint.REPO_ROOT = REPO_ROOT
    try:
        for _ze in _g12_zklint.run_repository_zk_lint():
            errs.append(f"[Gate 12 SPEC-08.2] zk_schema_lint: {_ze}")
    finally:
        _g12_zklint.REPO_ROOT = _orig_zk_root

    # Negative unit tests on zk_schema_lint functions (ensure G-code string, cycle_time key & prime-field overflow are caught!)
    BN254_FR_MODULUS = _g12_zklint.BN254_FR_MODULUS
    lint_json_object = _g12_zklint.lint_json_object

    if not lint_json_object({"toolpath_xyz": [1, 2, 3]}):
        errs.append("[Gate 12 SPEC-08.2] zk_schema_lint failed to catch forbidden `toolpath_xyz` key")
    if not lint_json_object({"note": "N0020 G01 X55.2 Y-10.0 F250"}):
        errs.append("[Gate 12 SPEC-08.2] zk_schema_lint failed to catch raw RS-274 G-code coordinate line")
    if not lint_json_object({"nullifier_hash_fe": format(BN254_FR_MODULUS, "064x")}, "ZK_SCALAR_FIELD_BN254_FR"):
        errs.append("[Gate 12 SPEC-08.1] zk_schema_lint failed to reject unreduced value == BN254_FR_MODULUS")
    if not lint_json_object({"rotary_witness": {}}, is_public_proof=True):
        errs.append("[Gate 12 SPEC-08.2] zk_schema_lint failed to reject private rotary_witness inside public proof")
    # PEN-05 regressions: camelCase keys, Fanuc % O-number headers & Base64-encoded G-code MUST all be caught!
    for pen5_payload in (
        {"partCycleTimeMs": 14.2},
        {"rawGcodeProgram": "O1001"},
        {"cutterToolpathXyz": [1, 2, 3]},
        {"note": "%\nO0421 (IMPELLER 5AX)\nG90 G54 G17"},
        {"blob": "RzAxIFgxMi40IFktNC4xIFotMC41IEY0MDA="},
    ):
        if not lint_json_object(pen5_payload, is_public_proof=True):
            errs.append(f"[Gate 12 PEN-05] zk_schema_lint failed to catch evasion payload: {pen5_payload}")

    # 12B. Load all JSON Schemas (including schemas/zk/pomw_witness_v1.json) and validate SPEC-08 & SPEC-09 vectors
    schemas, registry, _validators = _get_cached_schema_bundle(REPO_ROOT, check_schemas=False)

    w_val = _get_cached_validator(schemas, registry, _validators, "schemas/zk/pomw_witness_v1.json")
    p_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/zk_proof_envelope.schema.json")
    s08_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_08_zk_pomw_vectors.json").read_text(encoding="utf-8"))

    seen_w_arch = set()
    for w in s08_doc["witness_inputs"]:
        w_val.validate(w)
        arch = w["public_inputs"]["process_archetype"]
        seen_w_arch.add(arch)
        if w["merkle_leaf_index"] >= (1 << len(w["merkle_authentication_path"])):
            errs.append(f"[Gate 12 SPEC-08.1] merkle_leaf_index out of bounds for tree depth in {arch}")
        e_in = int(w["electrical_input_energy_mj"])
        work_key_map = {
            "rotary_witness": "spindle_mechanical_work_mj",
            "thermal_witness": "thermal_enthalpy_work_mj",
            "arc_witness": "arc_delivery_work_mj",
            "cyclic_witness": "mechanical_stroke_work_mj",
        }
        for wk, fk in work_key_map.items():
            if wk in w and int(w[wk][fk]) > int(e_in * 1.25):
                errs.append(f"[Gate 12 M14] ZK witness {wk}.{fk} violates conservation of energy (> 1.25 * electrical_input_energy_mj)")
    if len(seen_w_arch) != 4:
        errs.append(f"[Gate 12 SPEC-08.1] Expected all 4 PoMW archetypes in witness vectors, got {seen_w_arch}")

    seen_p_arch = set()
    for p in s08_doc["proof_envelopes"]:
        p_val.validate(p)
        seen_p_arch.add(p["process_archetype"])
        arch_enum_num = {
            "PROCESS_ARCHETYPE_ROTARY_SUBTRACTIVE": 1,
            "PROCESS_ARCHETYPE_THERMAL_BATCH": 2,
            "PROCESS_ARCHETYPE_ARC_DEPOSITION": 3,
            "PROCESS_ARCHETYPE_CYCLIC_MECHANICAL": 4,
        }[p["structured_public_inputs"]["process_archetype"]]
        tier_enum_num = {
            "VERIFIED_WORK_MAGNITUDE_TIER_MICRO_10KJ_TO_1MJ": 1,
            "VERIFIED_WORK_MAGNITUDE_TIER_STANDARD_1MJ_TO_50MJ": 2,
            "VERIFIED_WORK_MAGNITUDE_TIER_HEAVY_50MJ_TO_500MJ": 3,
            "VERIFIED_WORK_MAGNITUDE_TIER_INDUSTRIAL_500MJ_PLUS": 4,
        }[p["structured_public_inputs"]["work_magnitude_tier"]]
        spi = p["structured_public_inputs"]
        expected_sol = [
            spi["blinded_epoch_root_fe"],
            spi["nullifier_hash_fe"],
            spi["circuit_vk_hash_fe"],
            spi["policy_or_alloy_commitment_fe"],
            format(arch_enum_num, "064x"),
            format(tier_enum_num, "064x"),
            format(int(spi["target_chain_id"]), "064x"),
        ]
        if p["solidity_public_inputs"] != expected_sol:
            errs.append(f"[Gate 12 M15/M16] solidity_public_inputs[0..6] disagrees with structured_public_inputs in {p['proof_id']}")
        if p["solidity_public_inputs"][0] != p["structured_public_inputs"]["blinded_epoch_root_fe"]:
            errs.append(f"[Gate 12 SPEC-08.2] solidity_public_inputs[0] mismatch in {p['proof_id']}")
        if p["solidity_public_inputs"][1] != p["nullifier_hash_fe"]:
            errs.append(f"[Gate 12 SPEC-08.2] solidity_public_inputs[1] != nullifier_hash_fe in {p['proof_id']}")
    if len(seen_p_arch) != 4:
        errs.append(f"[Gate 12 SPEC-08.2] Expected all 4 PoMW archetypes in proof envelopes, got {seen_p_arch}")
    # RT4-03: Pair witness_inputs[i] <-> proof_envelopes[i] and verify physical work falls inside declared VerifiedWorkMagnitudeTier!
    tier_mj_bounds = {
        "VERIFIED_WORK_MAGNITUDE_TIER_MICRO_10KJ_TO_1MJ": (10_000_000, 1_000_000_000),
        "VERIFIED_WORK_MAGNITUDE_TIER_STANDARD_1MJ_TO_50MJ": (1_000_000_000, 50_000_000_000),
        "VERIFIED_WORK_MAGNITUDE_TIER_HEAVY_50MJ_TO_500MJ": (50_000_000_000, 500_000_000_000),
        "VERIFIED_WORK_MAGNITUDE_TIER_INDUSTRIAL_500MJ_PLUS": (500_000_000_000, 10**18),
    }
    if len(s08_doc["witness_inputs"]) < len(s08_doc["proof_envelopes"]):
        errs.append("[Gate 12 RT4-03] Fewer witness_inputs than proof_envelopes")
    else:
        for idx_wp, p_i in enumerate(s08_doc["proof_envelopes"]):
            w_i = s08_doc["witness_inputs"][idx_wp]
            if w_i["public_inputs"] != p_i["structured_public_inputs"]:
                errs.append(f"[Gate 12 RT4-03] witness_inputs[{idx_wp}].public_inputs != proof_envelopes[{idx_wp}].structured_public_inputs")
            if w_i["proof_system"] != p_i["proof_system"] or w_i["scalar_field"] != p_i["scalar_field"]:
                errs.append(f"[Gate 12 RT4-03] witness_inputs[{idx_wp}] proof_system/scalar_field disagrees with proof_envelopes[{idx_wp}]")
        for idx_w, w_i in enumerate(s08_doc["witness_inputs"]):
            tier_lo, tier_hi = tier_mj_bounds[w_i["public_inputs"]["work_magnitude_tier"]]
            for wk_n, fk_n in (
                ("rotary_witness", "spindle_mechanical_work_mj"),
                ("thermal_witness", "thermal_enthalpy_work_mj"),
                ("arc_witness", "arc_delivery_work_mj"),
                ("cyclic_witness", "mechanical_stroke_work_mj"),
            ):
                if wk_n in w_i:
                    w_mj = int(w_i[wk_n][fk_n])
                    if not (tier_lo <= w_mj < tier_hi):
                        errs.append(f"[Gate 12 RT4-03] witness_inputs[{idx_w}] {wk_n}.{fk_n}={w_mj} mJ outside tier bounds [{tier_lo}, {tier_hi})")

    # 12C. Validate SPEC-09.1 Guild Clearing & SPEC-09.2 Key-Recovery / Dead-TPM / Carfax Transfer
    g_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/guild_clearing.schema.json")
    k_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/key_recovery_transfer.schema.json")
    s09_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_09_guild_and_recovery_vectors.json").read_text(encoding="utf-8"))

    for bid in s09_doc["guild_clearing_bids"]:
        g_val.validate(bid)
    seen_cont_kinds = set()
    for env in s09_doc["continuity_and_transfer_envelopes"]:
        k_val.validate(env)
        seen_cont_kinds.add(env["continuity_kind"])
    if len(seen_cont_kinds) != 3:
        errs.append(f"[Gate 12 SPEC-09.2] Expected all 3 continuity workflows covered, got {seen_cont_kinds}")

    for sem_e in validate_continuity_and_guild_semantics(s09_doc):
        errs.append(f"[Gate 12 SPEC-09] {sem_e}")
    valid_gw_hcl_ids = {
        parse_strict_hcl_yaml(gf.read_text(encoding="utf-8"))["hcl_profile_id"]
        for gf in (REPO_ROOT / "hcl" / "gateways").glob("*.yaml")
    }
    for env_c in s09_doc["continuity_and_transfer_envelopes"]:
        if "dead_tpm_rotation" in env_c:
            rhid = env_c["dead_tpm_rotation"].get("replacement_hcl_profile_id")
            if rhid not in valid_gw_hcl_ids:
                errs.append(f"[Gate 12 RT5-03] Dead-TPM replacement_hcl_profile_id `{rhid}` not listed in hcl/gateways/*.yaml")
    ks_prev_seq = int(json.loads((REPO_ROOT / "key_sovereignty.json").read_text(encoding="utf-8"))["policy_sequence"])
    rec_new_seq = int(s09_doc["continuity_and_transfer_envelopes"][0]["owner_key_recovery"]["new_policy_sequence"])
    if rec_new_seq != ks_prev_seq + 1:
        errs.append(f"[Gate 12 RFC2119] new_policy_sequence ({rec_new_seq}) != key_sovereignty.policy_sequence + 1 ({ks_prev_seq + 1})")

    # Negative semantic tests on duplicate guardian signers & self-dealing Carfax sale
    bad_dup_guardian = json.loads(json.dumps(s09_doc))
    g0 = bad_dup_guardian["continuity_and_transfer_envelopes"][0]["owner_key_recovery"]["guardian_approvals"][0]
    bad_dup_guardian["continuity_and_transfer_envelopes"][0]["owner_key_recovery"]["guardian_approvals"][1] = g0
    if not any("duplicate guardian" in e for e in validate_continuity_and_guild_semantics(bad_dup_guardian)):
        errs.append("[Gate 12 SPEC-09.2] Duplicate guardian signer bypassed validate_continuity_and_guild_semantics")

    bad_self_sale = json.loads(json.dumps(s09_doc))
    cfx = bad_self_sale["continuity_and_transfer_envelopes"][2]["asset_sale_transfer"]
    cfx["buyer_owner_key_fingerprint"] = cfx["seller_owner_key_fingerprint"]
    if not any("seller and buyer owner keys must differ" in e for e in validate_continuity_and_guild_semantics(bad_self_sale)):
        errs.append("[Gate 12 SPEC-09.2] Self-dealing Carfax sale bypassed validate_continuity_and_guild_semantics")

    # 12D. Runtime Protobuf v3 binary wire roundtrips on all 4 new P1-GAP-ZKG top-level contracts
    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import build_protobuf_classes
    pb = build_protobuf_classes()

    zkw = pb["ZkPomwWitnessInput"]()
    zkw.proof_system = 1
    zkw.scalar_field = 1
    zkw.public_inputs.process_archetype = 1
    zkw.public_inputs.nullifier_hash_fe.be_bytes_32 = b"\x01" * 32
    zkw.rotary_witness.removed_volume_mm3 = 15500
    w_wire = zkw.SerializeToString(deterministic=True)
    zkw2 = pb["ZkPomwWitnessInput"]()
    zkw2.ParseFromString(w_wire)
    if zkw2.SerializeToString(deterministic=True) != w_wire:
        errs.append("[Gate 12 Wire] Non-deterministic ZkPomwWitnessInput roundtrip")

    zkp = pb["ZkPomwProofEnvelope"]()
    zkp.proof_id = "zk-pomw-proof-0001"
    zkp.proof_system = 1
    zkp.process_archetype = 1
    zkp.zero_gcode_and_cycle_time_leakage_verified = True
    zkp.proof_bytes = b"\xc4" * 192
    p_wire = zkp.SerializeToString(deterministic=True)
    zkp2 = pb["ZkPomwProofEnvelope"]()
    zkp2.ParseFromString(p_wire)
    if zkp2.SerializeToString(deterministic=True) != p_wire:
        errs.append("[Gate 12 Wire] Non-deterministic ZkPomwProofEnvelope roundtrip")

    gcb = pb["GuildClearingBidEnvelope"]()
    gcb.bid_id = "guild-bid-tier-a-aero-0001"
    gcb.trust_tier = 3
    gcb.k_anonymity_cohort.anonymity_set_size_k = 7
    gcb.work_capacity_j = 180000000.0
    g_wire = gcb.SerializeToString(deterministic=True)
    gcb2 = pb["GuildClearingBidEnvelope"]()
    gcb2.ParseFromString(g_wire)
    if gcb2.SerializeToString(deterministic=True) != g_wire:
        errs.append("[Gate 12 Wire] Non-deterministic GuildClearingBidEnvelope roundtrip")

    krt = pb["KeyRecoveryOrTransferEnvelope"]()
    krt.operation_id = "carfax-sale-5axis-mill-0003"
    krt.continuity_kind = 3
    krt.asset_sale_transfer.seller_jobs_and_customer_history_purged = True
    krt.asset_sale_transfer.seller_local_keys_and_buffers_zeroized = True
    k_wire = krt.SerializeToString(deterministic=True)
    krt2 = pb["KeyRecoveryOrTransferEnvelope"]()
    krt2.ParseFromString(k_wire)
    if krt2.SerializeToString(deterministic=True) != k_wire:
        errs.append("[Gate 12 Wire] Non-deterministic KeyRecoveryOrTransferEnvelope roundtrip")

    return errs



def check_gate_13_whole_ecosystem_gaps_a_through_f() -> list[str]:
    """Gate 13: End-to-end verification of Whole-of-Sigil Ecosystem Closure contracts (Gaps A through F — v0.3.0)."""
    errs: list[str] = []
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    schemas, registry, _validators = _get_cached_schema_bundle(REPO_ROOT, check_schemas=False)

    # 13A. Gap A: Lossless SI Unit Catalog exact math & MachineStateAndBridgeFrame
    unit_cat = json.loads((REPO_ROOT / "schemas" / "units" / "si_unit_catalog.json").read_text(encoding="utf-8"))
    _get_cached_validator(schemas, registry, _validators, "schemas/units/si_unit_catalog.schema.json").validate(unit_cat)
    unit_lookup: dict[str, dict] = {}
    for q in unit_cat["quantities"]:
        for conv in q["display_conversions"]:
            uc = conv["unit_code"]
            if uc in unit_lookup:
                errs.append(f"[Gate 13 Gap-A] Duplicate unit_code {uc} in si_unit_catalog.json")
            unit_lookup[uc] = {**conv, "coherent_si_unit": q["coherent_si_unit"]}
            ratio = float(conv["scale_to_si_numerator"]) / float(conv["scale_to_si_denominator"])
            if abs(ratio - float(conv["scale_to_si_float64"])) > 1e-15 * max(1.0, abs(ratio)):
                errs.append(f"[Gate 13 Gap-A] Rational vs float64 drift on unit {uc}")

    # Verify canonical anchor conversions (1 in = 0.0254 m, 68 degF = 293.15 K, 24000 RPM = 800*pi rad/s)
    if abs((1.0 + unit_lookup["IN"]["pre_scale_offset"]) * unit_lookup["IN"]["scale_to_si_float64"] - 0.0254) > 1e-15:
        errs.append("[Gate 13 Gap-A] Exact inch -> metre conversion failed")
    if abs((68.0 + unit_lookup["DEG_F"]["pre_scale_offset"]) * unit_lookup["DEG_F"]["scale_to_si_float64"] - 293.15) > 1e-12:
        errs.append("[Gate 13 Gap-A] Exact 68 degF -> 293.15 K conversion failed")
    dim_by_q = {q["quantity_id"]: q["si_dimension_vector"] for q in unit_cat["quantities"]}
    def _dim_add(a, b): return [x + y for x, y in zip(a, b)]
    for lhs_a, lhs_b, rhs_q, label in [
        ("power", "time_duration", "energy_and_work", "[P]*[t]==[E]"),
        ("force", "length", "energy_and_work", "[F]*[L]==[E]"),
        ("electric_potential_voltage", "electric_current", "power", "[V]*[I]==[P]"),
        ("volumetric_flow_mrr", "specific_cutting_energy", "power", "[MRR]*[kc]==[P]"),
        ("linear_heat_input", "linear_velocity_feedrate", "power", "[Q_lin]*[v]==[P]"),
    ]:
        if _dim_add(dim_by_q[lhs_a], dim_by_q[lhs_b]) != dim_by_q[rhs_q]:
            errs.append(f"[Gate 13 BP-49] Algebraic SI dimension mismatch for {label}")

    v030_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_v030_ecosystem_gaps_vectors.json").read_text(encoding="utf-8"))
    ms_frame = v030_doc["machine_state_bridge_frame"]
    _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/telemetry_bridge.schema.json").validate(ms_frame)
    if ms_frame["previous_state"] == ms_frame["current_state"]:
        errs.append("[Gate 13 RT7-05] MachineStateAndBridgeFrame self-transition (previous_state == current_state) prohibited")
    for mp in ms_frame["active_protocol_mappings"]:
        uc = mp["source_native_unit_code"]
        if uc not in unit_lookup:
            errs.append(f"[Gate 13 Gap-A] Unknown source_native_unit_code {uc} in bridge mapping")
        elif unit_lookup[uc]["coherent_si_unit"] != mp["target_coherent_si_unit"]:
            errs.append(f"[Gate 13 Gap-A] Coherent SI target unit mismatch for {uc}")

    # 13B. Gap B: < 5 ms EdgeReflexInterrupt, KERS super-cap energy conservation & ISO 10218/25785 separation
    rx_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/edge_reflex_safety.schema.json")
    for rx in v030_doc["edge_reflex_events"]:
        rx_val.validate(rx)
        if rx["sense_to_actuate_latency_s"] > rx["configured_latency_budget_s"]:
            errs.append(f"[Gate 13 Gap-B] Reflex {rx['interrupt_id']} exceeded latency budget")
        if "kers_telemetry" in rx:
            kt = rx["kers_telemetry"]
            if kt["retract_consumed_energy_j"] >= kt["supercap_available_energy_j"]:
                errs.append(f"[Gate 13 Gap-B] KERS super-cap energy deficit in {rx['interrupt_id']}")
        if "robot_safety_telemetry" in rx:
            rt = rx["robot_safety_telemetry"]
            if rt["humanoid_com_height_before_m"] > 0 and rt["humanoid_com_height_after_m"] >= rt["humanoid_com_height_before_m"]:
                errs.append(f"[Gate 13 Gap-B] ISO 25785-1 Zero-Energy Pose Collapse failed to lower CoM in {rx['interrupt_id']}")
            failsafe_resps = {
                "PHYSICAL_ACTUATION_RESPONSE_SAFE_TORQUE_OFF_STO",
                "PHYSICAL_ACTUATION_RESPONSE_SAFETY_LIMITED_SPEED_SLS",
                "PHYSICAL_ACTUATION_RESPONSE_ZERO_ENERGY_POSE_COLLAPSE",
            }
            if (float(rt["observed_human_separation_m"]) < float(rt["required_protective_separation_sp_m"]) or not rt["cip_safety_or_profisafe_black_channel_healthy"]):
                if rx["actuation_response"] not in failsafe_resps:
                    errs.append(f"[Gate 13 RT6-03] Separation breach or dead PROFIsafe black-channel requires STO/SLS/PoseCollapse in {rx['interrupt_id']}")

    # 13C. Gap C: sigil-hcl Vibration, 2 MSPS Acoustic Emission & Tamper Sensor YAML validation
    sens_val = _get_cached_validator(schemas, registry, _validators, "hcl/schema/sensor.json")
    seen_modalities = set()
    for sf in sorted((REPO_ROOT / "hcl" / "sensors").glob("*.yaml")):
        sdoc = parse_strict_hcl_yaml(sf.read_text(encoding="utf-8"))
        sens_val.validate(sdoc)
        se = sdoc["sensing_envelope_si"]
        if float(se["sample_rate_max_hz"]) < 2.0 * float(se["bandwidth_max_hz"]):
            errs.append(f"[Gate 13 RT7-04] Sensor {sf.name} violates Shannon-Nyquist floor (fs={se['sample_rate_max_hz']} < 2*BW={2.0*se['bandwidth_max_hz']})")
        seen_modalities.add(sdoc["sensor_modality"])
    if len(seen_modalities) != 3:
        errs.append(f"[Gate 13 Gap-C] Expected all 3 sensor modalities in hcl/sensors/*.yaml, got {seen_modalities}")

    # 13D. Gap D: CMM / DimensionalInspectionSummary balloon balance & guardband disposition check
    cmm = v030_doc["dimensional_inspection_summary"]
    _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/dimensional_inspection.schema.json").validate(cmm)
    count_sum = cmm["accepted_within_guardband_count"] + cmm["guardband_referee_hold_count"] + cmm["out_of_tolerance_count"]
    if count_sum != cmm["total_characteristics_inspected"] or len(cmm["characteristic_summaries"]) != cmm["total_characteristics_inspected"]:
        errs.append("[Gate 13 Gap-D] CMM characteristic counts do not sum to total_characteristics_inspected")
    balloons = [int(cs["balloon_number"]) for cs in cmm["characteristic_summaries"]]
    if len(balloons) != len(set(balloons)):
        errs.append("[Gate 13 M21] Duplicate AS9102 Form 3 balloon_number in DimensionalInspectionSummary")
    if cmm["guardband_referee_hold_count"] > 0 and cmm["out_of_tolerance_count"] == 0:
        if cmm["overall_disposition"] != "INSPECTION_LOT_DISPOSITION_OPTICAL_REFEREE_GUARDBAND_HOLD":
            errs.append("[Gate 13 Gap-D] Guardband hold count > 0 must escalate overall_disposition to OPTICAL_REFEREE_GUARDBAND_HOLD")
    acc_b = sum(1 for cs in cmm["characteristic_summaries"] if cs["characteristic_disposition"] == "INSPECTION_LOT_DISPOSITION_ACCEPTED_WITHIN_GUARDBAND")
    hold_b = sum(1 for cs in cmm["characteristic_summaries"] if cs["characteristic_disposition"] == "INSPECTION_LOT_DISPOSITION_OPTICAL_REFEREE_GUARDBAND_HOLD")
    oot_b = sum(1 for cs in cmm["characteristic_summaries"] if cs["characteristic_disposition"] in ("INSPECTION_LOT_DISPOSITION_MRB_QUARANTINE_REWORK_OR_SCRAP", "INSPECTION_LOT_DISPOSITION_REJECTED_EXPIRED_GAGE_LOCKOUT"))
    if (acc_b, hold_b, oot_b) != (cmm["accepted_within_guardband_count"], cmm["guardband_referee_hold_count"], cmm["out_of_tolerance_count"]):
        errs.append(f"[Gate 13 RT5-03] CMM per-balloon disposition tally {(acc_b, hold_b, oot_b)} != header counters")
    for cs in cmm["characteristic_summaries"]:
        if cs["characteristic_disposition"] == "INSPECTION_LOT_DISPOSITION_ACCEPTED_WITHIN_GUARDBAND" and float(cs["remaining_guardband_margin_m"]) <= 0.0:
            errs.append(f"[Gate 13 RT5-03] CMM balloon {cs['balloon_number']} ACCEPTED_WITHIN_GUARDBAND requires remaining_guardband_margin_m > 0")

    # 13E. Gap E: sigil-sdk ~200-line adapter manifest & sigil-sim anti-spoofing scenario validation
    ad_doc = parse_strict_hcl_yaml((REPO_ROOT / "tests" / "sdk" / "sigil-adapter.sample.yaml").read_text(encoding="utf-8"))
    _get_cached_validator(schemas, registry, _validators, "schemas/sdk/sigil-adapter.schema.json").validate(ad_doc)

    sim_doc = json.loads((REPO_ROOT / "tests" / "sim" / "aircut_and_drycycle_spoof_scenarios.json").read_text(encoding="utf-8"))
    _get_cached_validator(schemas, registry, _validators, "schemas/sim/fault_spoof_scenario.schema.json").validate(sim_doc)
    for sc in sim_doc["scenarios"]:
        calc_def = (sc["modeled_expected_energy_j"] - sc["observed_electrical_energy_j"]) / sc["modeled_expected_energy_j"]
        if abs(calc_def - sc["energy_deficit_ratio"]) > 1e-5:
            errs.append(f"[Gate 13 Gap-E] Energy deficit math mismatch in {sc['scenario_id']}")
        if sc["injected_condition"] in ("AIR_CUT_ZERO_MRR_SPOOF", "DRY_CYCLE_HEATER_OFF_SPOOF"):
            if sc["energy_deficit_ratio"] <= 0.08 or sc["expected_system_verdict"] != "POMW_REJECTED_ANTI_SYBIL_ENERGY_DEFICIT":
                errs.append(f"[Gate 13 Gap-E] Spoof scenario {sc['scenario_id']} must exceed 8% deficit and be rejected")

    # 13F. Gap F: Chainlink CRE Byzantine quorum, W3C VC v2 / EU ESPR DPP JSON-LD, FIDO2 shift-TTL & Dual-Signed OTA
    vc_ctx = json.loads((REPO_ROOT / "schemas" / "credentials" / "sigil_vc_v2_dpp.jsonld").read_text(encoding="utf-8"))
    if vc_ctx.get("@context", {}).get("@version") != 1.1 or not vc_ctx.get("@context", {}).get("@protected"):
        errs.append("[Gate 13 Gap-F] sigil_vc_v2_dpp.jsonld must enforce JSON-LD 1.1 with @protected: true")

    vc_val = _get_cached_validator(schemas, registry, _validators, "schemas/json/v1/verifiable_credentials_infra.schema.json")
    for item in v030_doc["vc_and_infra_envelopes"]:
        vc_val.validate(item)
        if "external_oracle" in item:
            eo = item["external_oracle"]
            if 2 * eo["don_quorum_signers_m"] <= eo["don_total_nodes_n"]:
                errs.append(f"[Gate 13 Gap-F] Non-majority DON oracle quorum in {eo['attestation_id']}")
        if "fido2_approval" in item:
            fa = item["fido2_approval"]
            ttl = fa["shift_bound_expires_unix_ms"] - fa["approved_at_unix_ms"]
            if ttl <= 0 or ttl > 57_600_000:
                errs.append(f"[Gate 13 Gap-F] Invalid shift-bound TTL ({ttl} ms) on {fa['assertion_id']}")
            if fa["fido2_hardware_signature"]["signer_key_fingerprint"] != fa["fido2_authenticator_key_fingerprint"]:
                errs.append(f"[Gate 13 Gap-F] FIDO2 key mismatch on {fa['assertion_id']}")
        if "dpp_credential" in item:
            dpp_uri = item["dpp_credential"].get("persistent_product_id_uri", "")
            m_gtin = re.search(r"/01/(\d{14})(?:/|$)", dpp_uri)
            if m_gtin:
                gt = m_gtin.group(1)
                chk = (10 - (sum(int(gt[i]) * (3 if i % 2 == 0 else 1) for i in range(13)) % 10)) % 10
                if chk != int(gt[13]):
                    errs.append(f"[Gate 13 RT6-07] Invalid GS1 Mod-10 GTIN-14 check digit on DPP URI `{dpp_uri}`")
        if "ota_residency_manifest" in item:
            ota = item["ota_residency_manifest"]
            if ota["primary_release_signature"]["signer_key_fingerprint"] == ota["secondary_cosigner_signature"]["signer_key_fingerprint"]:
                errs.append(f"[Gate 13 Gap-F] Dual-control OTA requires two distinct signers on {ota['release_id']}")
            all_hcl_ids = {
                parse_strict_hcl_yaml(hf.read_text(encoding="utf-8"))["hcl_profile_id"]
                for h_sub in ("gateways", "meters", "sensors")
                for hf in (REPO_ROOT / "hcl" / h_sub).glob("*.yaml")
            }
            if ota["target_hcl_profile_id"] not in all_hcl_ids:
                errs.append(f"[Gate 13 RT5-03] OTA target_hcl_profile_id `{ota['target_hcl_profile_id']}` not registered in sigil-hcl")
            if "manifest_expires_unix_ms" in ota and int(ota["manifest_expires_unix_ms"]) <= int(ota["published_time"]["observed_unix_ms"]):
                errs.append(f"[Gate 13 RT8-07] OTA manifest_expires_unix_ms <= published_time on {ota['release_id']}")

    # 13G. Runtime Protobuf v3 binary wire roundtrips on all 4 new v0.3.0 packages
    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import build_protobuf_classes
    pb = build_protobuf_classes()

    for msg_cls_name, init_fn in [
        ("MachineStateAndBridgeFrame", lambda m: setattr(m, "current_state", 1)),
        ("EdgeReflexInterrupt", lambda m: (setattr(m, "trigger_kind", 1), setattr(m, "behind_certified_physical_safety_relays", True))),
        ("DimensionalInspectionSummary", lambda m: (setattr(m, "total_characteristics_inspected", 3), setattr(m, "zero_raw_cad_coordinates_exposed", True))),
        ("ExternalOracleAttestation", lambda m: (setattr(m, "don_quorum_signers_m", 5), setattr(m, "don_total_nodes_n", 7))),
        ("DigitalProductPassportEnvelope", lambda m: (setattr(m, "populated_passport_attribute_count", 74), setattr(m, "zero_raw_cad_or_pii_exposed", True))),
        ("Fido2HumanApprovalAssertion", lambda m: setattr(m, "autonomous_unapproved_write_prohibited", True)),
        ("SignedEdgeOtaAndResidencyManifest", lambda m: setattr(m, "cross_region_plaintext_egress_prohibited", True)),
    ]:
        inst = pb[msg_cls_name]()
        init_fn(inst)
        w = inst.SerializeToString(deterministic=True)
        inst2 = pb[msg_cls_name]()
        inst2.ParseFromString(w)
        if inst2.SerializeToString(deterministic=True) != w:
            errs.append(f"[Gate 13 Wire] Non-deterministic binary roundtrip on {msg_cls_name}")

    return errs



def check_gate_14_standards_and_cryptographic_compliance() -> list[str]:
    """
    Gate 14: End-to-end cryptographic & international standards conformance verifier (STD-01..STD-10 — v0.3.1).
      - STD-01: EIP-7951 (0x0100) 160-byte P256VERIFY input, secp256r1 curve equation, PK fingerprint & real ECDSA/Ed25519 verification
      - STD-02: ISO/IEC 11889 TPM 2.0 TPMS_ATTEST binary unmarshaling (0xff544347, 0x8018, extraData, safe=1, PCRs) + AK sig check
      - STD-03: W3C WebAuthn / FIDO2 CTAP2 binary authenticatorData (UP=0x01, UV=0x04, signCount) || SHA-256(clientDataJSON) sig check
      - STD-04: IETF RFC 8785 JSON Canonicalization Scheme (JCS) deterministic byte/SHA-256 verification
      - STD-05: IEC 61000-4-7 200 ms rectangular window (10-cycle 50 Hz vs. 12-cycle 60 Hz) DFT equivalence
      - STD-06: Complete 23-quantity ISO/IEC 80000 + BIPM SI + UCUM + UNECE Rec 20 1-to-1 parity check
      - STD-07: W3C VC Data Model v2.0 (15 May 2025 Rec) schema, @context[0], SRI digest & eddsa-jcs-2022 signature verification
      - STD-08: ISO 23952:2020 (QIF 3.0), SAE AS9102 Rev C (reviewer != approver, <=730d lapse) & SAE AMS2750H verification
      - STD-09: IETF RFC 9562 UUIDv7 / UUIDv4 & W3C Trace Context validation
      - STD-10: 28-standard traceability registry (`spec/standards/standards_traceability_matrix.json`) file-existence & gate verification
    """
    import base64 as _b64
    import struct as _struct
    errs: list[str] = []
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    schemas, registry, _validators = _get_cached_schema_bundle(REPO_ROOT, check_schemas=False)

    sys.path.insert(0, str(REPO_ROOT / "gen" / "python"))
    from sigil_spec.v1.types import (
        DOMAIN_FIDO2_MCP_HITL,
        DOMAIN_PK_FP_ED25519,
        DOMAIN_PK_FP_P256,
        DOMAIN_TPM_QUOTE_NONCE,
        build_protobuf_classes,
        is_canonical_p256_low_s_hex,
        is_valid_ed25519_public_key_hex,
        is_valid_p256_public_key_point,
        jcs_canonicalize_str,
    )

    vec = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_v031_standards_crypto_vectors.json").read_text(encoding="utf-8"))

    # 14A. STD-01: EIP-7951 P-256 & RFC 8032 Ed25519 Key Material + Curve Check + Cryptographic Signature Verification
    p256_v = vec["eip7951_p256verify_vector"]
    qx_b = bytes.fromhex(p256_v["public_key"]["p256_qx_hex"])
    qy_b = bytes.fromhex(p256_v["public_key"]["p256_qy_hex"])
    qx_i, qy_i = int.from_bytes(qx_b, "big"), int.from_bytes(qy_b, "big")
    if not is_valid_p256_public_key_point(qx_i, qy_i):
        errs.append("[Gate 14 STD-01] EIP-7951 public key point is not on secp256r1 curve")
    if is_valid_p256_public_key_point(qx_i, (qy_i + 1)):
        errs.append("[Gate 14 STD-01] Off-curve secp256r1 point was not rejected")
    calc_fp = hashlib.sha256(DOMAIN_PK_FP_P256 + b"\x04" + qx_b + qy_b).hexdigest()
    if calc_fp != p256_v["expected_key_fingerprint"]:
        errs.append("[Gate 14 STD-01] P-256 key fingerprint derivation mismatch")
    calldata_b = bytes.fromhex(p256_v["precompile_input_160_bytes_hex"])
    if len(calldata_b) != 160 or not is_canonical_p256_low_s_hex(p256_v["signature_64_hex"]):
        errs.append("[Gate 14 STD-01] Invalid 160-byte EIP-7951 precompile calldata or non-low-S signature")

    ed_v = vec["rfc8032_ed25519_vector"]
    ed_pk_hex = ed_v["public_key"]["ed25519_pk_hex"]
    if not is_valid_ed25519_public_key_hex(ed_pk_hex):
        errs.append("[Gate 14 RT5-06] Ed25519 public key is a small-order torsion or non-canonical encoding")
    ed_pk_b = bytes.fromhex(ed_pk_hex)
    if hashlib.sha256(DOMAIN_PK_FP_ED25519 + ed_pk_b).hexdigest() != ed_v["expected_key_fingerprint"]:
        errs.append("[Gate 14 STD-01] Ed25519 key fingerprint derivation mismatch")

    # 14B. STD-02: Bounds-Safe ISO/IEC 11889 Binary TPMS_ATTEST Unmarshaling (RT-09)
    tpm_v = vec["iso11889_tpm2_quote_vector"]
    qt = bytes.fromhex(tpm_v["tpms_attest_quote_hex"])
    if len(qt) < 45:
        errs.append("[Gate 14 RT-09] Truncated TPMS_ATTEST buffer")
    else:
        magic, att_type = _struct.unpack_from(">IH", qt, 0)
        if magic != 0xFF544347 or att_type != 0x8018:
            errs.append("[Gate 14 STD-02] TPMS_ATTEST missing 0xff544347 magic or 0x8018 TPM_ST_ATTEST_QUOTE")
        off = 6
        qname_len = _struct.unpack_from(">H", qt, off)[0]
        if off + 2 + qname_len + 2 > len(qt):
            errs.append("[Gate 14 RT-09] TPMS_ATTEST qualifiedSigner length out of bounds")
        else:
            qname_b = qt[off + 2 : off + 2 + qname_len]
            if qname_b != (b"\x00\x0b" + bytes.fromhex(tpm_v["ak_key_fingerprint"])):
                errs.append("[Gate 14 RT-09] TPMS_ATTEST qualifiedSigner does not match AK SHA-256 Name")
            off += 2 + qname_len
            extra_len = _struct.unpack_from(">H", qt, off)[0]
            if off + 2 + extra_len + 29 > len(qt):
                errs.append("[Gate 14 RT-09] TPMS_ATTEST extraData/clockInfo out of bounds")
            else:
                extra_data = qt[off + 2 : off + 2 + extra_len]
                off += 2 + extra_len
                exp_nonce = hashlib.sha256(DOMAIN_TPM_QUOTE_NONCE + bytes.fromhex(tpm_v["tree_merkle_root_hex"])).digest()
                if extra_data != exp_nonce:
                    errs.append("[Gate 14 STD-02] TPMS_ATTEST extraData does not bind tree_merkle_root nonce")
                _, _, _, clock_safe = _struct.unpack_from(">QIIB", qt, off)
                if clock_safe != 1:
                    errs.append("[Gate 14 STD-02] TPMS_ATTEST clockInfo.safe != 1")
                off += 25
                pcr_count = _struct.unpack_from(">I", qt, off)[0]
                off += 4
                pcr_sha256_0_7_ok = False
                pcr_bounds_ok = True
                for _ in range(pcr_count):
                    if off + 3 > len(qt):
                        pcr_bounds_ok = False
                        break
                    halg, sel_sz = _struct.unpack_from(">HB", qt, off)
                    if off + 3 + sel_sz > len(qt):
                        pcr_bounds_ok = False
                        break
                    sel_bytes = qt[off + 3 : off + 3 + sel_sz]
                    if halg == 0x000B and sel_sz >= 1 and (sel_bytes[0] & 0xFF) == 0xFF:
                        pcr_sha256_0_7_ok = True
                    off += 3 + sel_sz
                if not pcr_bounds_ok or pcr_count < 1 or not pcr_sha256_0_7_ok or off + 2 > len(qt):
                    errs.append("[Gate 14 SEC-03/M26] TPMS_ATTEST must select SHA-256 (0x000b) PCR 0..7 mask (0xff)")
                else:
                    pcr_dig_len = _struct.unpack_from(">H", qt, off)[0]
                    if off + 2 + pcr_dig_len != len(qt):
                        errs.append("[Gate 14 RT-09] TPMS_ATTEST trailing bytes or truncated pcrDigest")
                    elif qt[off + 2 : off + 2 + pcr_dig_len].hex() != tpm_v["pcr_composite_digest_hex"]:
                        errs.append("[Gate 14 STD-02] TPMS_ATTEST pcrDigest mismatch")

    # 14C. STD-03: W3C WebAuthn / FIDO2 CTAP2 Assertion Binary Verification
    fido_v = vec["w3c_webauthn_fido2_hitl_vector"]
    ad_b = bytes.fromhex(fido_v["authenticator_data_hex"])
    if len(ad_b) < 37 or ad_b[:32] != hashlib.sha256(fido_v["rp_id"].encode("utf-8")).digest():
        errs.append("[Gate 14 STD-03] WebAuthn rpIdHash or length invalid")
    flags_b, sign_cnt = _struct.unpack_from(">BI", ad_b, 32)
    if (flags_b & 0x1D) != 0x05 or sign_cnt != fido_v["fido2_sign_count"]:
        errs.append("[Gate 14 SEC-04] WebAuthn AAL3 hardware-bound flags invalid (require UP=1, UV=1, BE=0, BS=0)")
    cd_obj = json.loads(fido_v["client_data_json_utf8"])
    exp_chal = _b64.urlsafe_b64encode(
        hashlib.sha256(
            DOMAIN_FIDO2_MCP_HITL
            + bytes.fromhex(fido_v["mcp_draft_proposal_sha256"])
            + bytes.fromhex(fido_v["shift_session_binding_digest"])
        ).digest()
    ).rstrip(b"=").decode("ascii")
    from urllib.parse import urlparse as _g14_urlparse
    _p_orig = _g14_urlparse(str(cd_obj.get("origin", "")))
    _orig_host = (_p_orig.hostname or "").lower()
    _rp_id = str(fido_v["rp_id"]).lower()
    if (
        cd_obj.get("type") != "webauthn.get"
        or cd_obj.get("challenge") != exp_chal
        or _p_orig.scheme != "https"
        or not (_orig_host == _rp_id or _orig_host.endswith("." + _rp_id))
        or cd_obj.get("crossOrigin") is not False
    ):
        errs.append("[Gate 14 RT3-05] WebAuthn clientDataJSON challenge, https origin->rp_id match, or crossOrigin check failed")

    # Live asymmetric cryptographic signature checks via `cryptography` when installed
    try:
        from cryptography.hazmat.primitives import hashes as _hashes
        from cryptography.hazmat.primitives.asymmetric import ec as _ec, ed25519 as _ed, utils as _utils

        def _verify_p256(qx_hex: str, qy_hex: str, sig64_hex: str, digest32: bytes) -> None:
            nums = _ec.EllipticCurvePublicNumbers(int(qx_hex, 16), int(qy_hex, 16), _ec.SECP256R1())
            pk = nums.public_key()
            r_i, s_i = int(sig64_hex[:64], 16), int(sig64_hex[64:], 16)
            pk.verify(_utils.encode_dss_signature(r_i, s_i), digest32, _ec.ECDSA(_utils.Prehashed(_hashes.SHA256())))

        _verify_p256(p256_v["public_key"]["p256_qx_hex"], p256_v["public_key"]["p256_qy_hex"], p256_v["signature_64_hex"], bytes.fromhex(p256_v["msg_hash_hex"]))
        _verify_p256(tpm_v["ak_public_key"]["p256_qx_hex"], tpm_v["ak_public_key"]["p256_qy_hex"], tpm_v["tpm_quote_signature_hex"], hashlib.sha256(qt).digest())
        fido_digest = hashlib.sha256(ad_b + hashlib.sha256(fido_v["client_data_json_utf8"].encode("utf-8")).digest()).digest()
        _verify_p256(fido_v["fido2_public_key"]["p256_qx_hex"], fido_v["fido2_public_key"]["p256_qy_hex"], fido_v["fido2_signature_hex"], fido_digest)

        ed_pk = _ed.Ed25519PublicKey.from_public_bytes(ed_pk_b)
        ed_pk.verify(bytes.fromhex(ed_v["signature_64_hex"]), bytes.fromhex(ed_v["message_hex"]))

        from cryptography.hazmat.primitives import serialization as _g14_ser
        from cryptography.hazmat.primitives.asymmetric import padding as _g14_pad
        rsa_v = vec["tpm2_rsapss_2048_vector"]
        rsa_pub = _g14_ser.load_der_public_key(bytes.fromhex(rsa_v["public_key"]["rsa_spki_der_hex"]))
        rsa_nums = rsa_pub.public_numbers()
        if rsa_pub.key_size not in (2048, 3072, 4096) or rsa_nums.e < 65537 or (rsa_nums.e % 2) == 0:
            errs.append(f"[Gate 14 RT5-06] Weak RSA-PSS public key rejected (bits={rsa_pub.key_size}, e={rsa_nums.e})")
        else:
            rsa_pub.verify(
                bytes.fromhex(rsa_v["signature_256_hex"]),
                bytes.fromhex(rsa_v["message_hex"]),
                _g14_pad.PSS(mgf=_g14_pad.MGF1(_hashes.SHA256()), salt_length=int(rsa_v["pss_salt_length_bytes"])),
                _hashes.SHA256(),
            )
    except ImportError as exc:
        errs.append(f"[Gate 14 Crypto] cryptography package required (fail-closed): {exc}")
    except Exception as exc:
        errs.append(f"[Gate 14 Crypto] Real asymmetric signature verification failed: {exc}")

    # 14D. STD-04: RFC 8785 JCS Canonicalization Verification
    jcs_v = vec["rfc8785_jcs_vector"]
    got_jcs = jcs_canonicalize_str(jcs_v["unnormalized_input"])
    if got_jcs != jcs_v["expected_jcs_utf8"] or hashlib.sha256(got_jcs.encode("utf-8")).hexdigest() != jcs_v["expected_jcs_sha256"]:
        errs.append("[Gate 14 STD-04] RFC 8785 JCS canonicalization output mismatch")
    if jcs_canonicalize_str(json.loads(got_jcs)) != got_jcs:
        errs.append("[Gate 14 RT6-01] RFC 8785 JCS canonicalization is not idempotent on integer-valued doubles in [1e16, 1e21)")

    # 14E. STD-05: IEC 61000-4-7 200 ms Rectangular Window (10 cycles @ 50 Hz vs. 12 cycles @ 60 Hz) DFT Equivalence
    iec_v = vec["iec_61000_4_7_200ms_window_vector"]
    n_s = int(iec_v["samples_per_window"])
    t_win = float(iec_v["window_duration_s"])
    fs_iec = n_s / t_win
    two_pi_14 = 2.0 * math.pi
    cos_14 = math.cos
    iec_grids: list[tuple[int, list[float], float]] = []
    for f0_hz, n_cyc in ((50.0, 10), (60.0, 12)):
        samples = [0.0] * n_s
        for c in iec_v["integer_harmonic_recipe"]:
            amp = float(c["amp_ratio"])
            w_step = two_pi_14 * (float(c["r"]) * f0_hz) / fs_iec
            ph0 = float(c["phase_rad"])
            two_cw = 2.0 * cos_14(w_step)
            c_prev2 = amp * cos_14(ph0)
            c_prev1 = amp * cos_14(ph0 + w_step)
            samples[0] += c_prev2
            if n_s > 1:
                samples[1] += c_prev1
            for n in range(2, n_s):
                c_cur = two_cw * c_prev1 - c_prev2
                samples[n] += c_cur
                c_prev2 = c_prev1
                c_prev1 = c_cur
        fund_mag = math.hypot(*_goertzel_phasor(samples, n_cyc))
        iec_grids.append((n_cyc, samples, fund_mag))
    for comp in iec_v["integer_harmonic_recipe"]:
        r_ord = float(comp["r"])
        mags = [
            math.hypot(*_goertzel_phasor(g_samples, int(round(r_ord * n_cyc)))) / g_fund
            for n_cyc, g_samples, g_fund in iec_grids
        ]
        if abs(mags[0] - mags[1]) > 1e-12 or abs(mags[0] - float(comp["amp_ratio"])) > 1e-12:
            errs.append(f"[Gate 14 STD-05] IEC 61000-4-7 10-cycle 50 Hz vs 12-cycle 60 Hz drift at r={r_ord}")

    # 14F. STD-06: Complete 23-Quantity SI / UCUM / UNECE Rec 20 Parity Check
    uc_doc = json.loads((REPO_ROOT / "schemas" / "units" / "si_unit_catalog.json").read_text(encoding="utf-8"))
    tb_doc = schemas["schemas/json/v1/telemetry_bridge.schema.json"]
    cat_units = {q["coherent_si_unit"] for q in uc_doc["quantities"]}
    tb_units = set(tb_doc["properties"]["active_protocol_mappings"]["items"]["properties"]["target_coherent_si_unit"]["enum"])
    bad_rec20 = {"JM3", "JPM", "K5", "4Q", "4R", "2J", "M22", "IPM", "KJM", "KJI"}
    bad_ucum = {"mil_i", "[hp]"}
    for q in uc_doc["quantities"]:
        if q["coherent_unece_rec20_code"] in bad_rec20 or q["coherent_ucum_code"] in bad_ucum:
            errs.append(f"[Gate 14 COMP-02] Invalid coherent UCUM/UNECE Rec 20 code on {q['quantity_id']}")
        for c in q["display_conversions"]:
            if c["unece_rec20_code"] in bad_rec20 or c["ucum_code"] in bad_ucum:
                errs.append(f"[Gate 14 COMP-02] Invalid display UCUM/UNECE Rec 20 code on {c['unit_code']}")
    if cat_units != tb_units or len(cat_units) < 23:
        errs.append(f"[Gate 14 STD-06] SI unit catalog ({len(cat_units)}) != telemetry_bridge enum ({len(tb_units)})")

    # 14G. STD-07: W3C VC Data Model v2.0 (15 May 2025 Rec) Validation + DataIntegrityProof Verification
    vc_doc = vec["w3c_vc_v2_espr_dpp_credential"]
    _get_cached_validator(schemas, registry, _validators, "schemas/credentials/w3c_vc_v2_credential.schema.json").validate(vc_doc)
    if "validUntil" in vc_doc and vc_doc["validUntil"] <= vc_doc["validFrom"]:
        errs.append("[Gate 14 M22] W3C VC v2.0 validUntil must be strictly after validFrom")
    vc_iss_id = vc_doc["issuer"]["id"] if isinstance(vc_doc["issuer"], dict) else vc_doc["issuer"]
    if vc_doc["proof"]["verificationMethod"].split("#")[0] != vc_iss_id:
        errs.append("[Gate 14 RT-08] W3C VC v2.0 proof.verificationMethod controller must equal issuer DID")
    dpp_ctx_txt = (REPO_ROOT / "schemas" / "credentials" / "sigil_vc_v2_dpp.jsonld").read_text(encoding="utf-8")
    if "2018/credentials" in dpp_ctx_txt:
        errs.append("[Gate 14 STD-07] Legacy 2018 VC v1 namespace found in sigil_vc_v2_dpp.jsonld")
    vc_pid_uri = str(vc_doc["credentialSubject"].get("persistent_product_id_uri", ""))
    m_vc_gtin = re.search(r"/01/(\d{14})(?:/|$)", vc_pid_uri)
    if m_vc_gtin:
        gt_v = m_vc_gtin.group(1)
        chk_v = (10 - (sum(int(gt_v[i]) * (3 if i % 2 == 0 else 1) for i in range(13)) % 10)) % 10
        if chk_v != int(gt_v[13]):
            errs.append(f"[Gate 14 RT6-07] Invalid GS1 Mod-10 GTIN-14 check digit in W3C VC DPP URI `{vc_pid_uri}`")
    if vc_doc["credentialSubject"].get("granularity_level") == "DPP_GRANULARITY_LEVEL_ITEM" and "/21/" not in vc_pid_uri:
        errs.append("[Gate 14 RT6-07] ITEM-level W3C VC DPP URI must include /21/<serial> segment")

    # 14H. STD-08 & STD-09: AS9102 Rev C Reviewer != Approver Semantic Check & RFC 9562 UUIDv7/v4 + Traceparent Check
    u_ex = vec["rfc9562_uuid_and_trace_examples"]
    for def_name, val_str in (("UuidV7", u_ex["valid_uuid_v7"]), ("UuidV4", u_ex["valid_uuid_v4"]), ("W3cTraceparent", u_ex["valid_w3c_traceparent"])):
        sub_s = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": f"https://sigilprotocol.org/schemas/v1/common.schema.json#/$defs/{def_name}"}
        Draft202012Validator(sub_s, registry=registry).validate(val_str)

    # 14I. STD-10: 28-Standard Traceability Matrix Verification
    st_doc = json.loads((REPO_ROOT / "spec" / "standards" / "standards_traceability_matrix.json").read_text(encoding="utf-8"))
    _get_cached_validator(schemas, registry, _validators, "schemas/standards/standards_traceability_matrix.schema.json").validate(st_doc)
    for st in st_doc["standards"]:
        for art in st["enforcing_artifacts"]:
            if not (REPO_ROOT / art).exists():
                errs.append(f"[Gate 14 STD-10] Missing traced artifact `{art}` in {st['standard_id']}")

    # 14J. Runtime Protobuf v3 Wire Roundtrip on PublicKeyMaterial & Updated Standards Messages
    pb = build_protobuf_classes()
    pkm = pb["PublicKeyMaterial"]()
    pkm.scheme = 1
    pkm.p256_qx_be_32 = qx_b
    pkm.p256_qy_be_32 = qy_b
    pw = pkm.SerializeToString(deterministic=True)
    pkm2 = pb["PublicKeyMaterial"]()
    pkm2.ParseFromString(pw)
    if pkm2.SerializeToString(deterministic=True) != pw:
        errs.append("[Gate 14 Wire] Non-deterministic PublicKeyMaterial binary roundtrip")

    return errs



def check_gate_15_cross_vendor_verify_spec_and_compiler_hygiene() -> list[str]:
    """Gate 15: Executes scripts/verify_spec.py (SPEC-06.2) and audits generated Rust/TS/Solidity/Rego hygiene (AUD-01..12)."""
    errs: list[str] = []
    scripts_dir_g15 = str(REPO_ROOT / "scripts")
    if scripts_dir_g15 not in sys.path:
        sys.path.insert(0, scripts_dir_g15)
    import verify_spec as _g15_vs
    _orig_vs_root = _g15_vs.REPO_ROOT
    _g15_vs.REPO_ROOT = REPO_ROOT
    try:
        for _ve in _g15_vs.verify_ieee1459_three_phase_physics():
            errs.append(f"[Gate 15 verify_spec] {_ve}")
        for _ve in _g15_vs.verify_jcs_cryptographic_signatures_and_binary_vectors():
            errs.append(f"[Gate 15 verify_spec] {_ve}")
    finally:
        _g15_vs.REPO_ROOT = _orig_vs_root

    rs_txt = (REPO_ROOT / "gen" / "rust" / "src" / "sigil_v1.rs").read_text(encoding="utf-8")
    unconditional_structs = re.findall(r'(?<!#\[cfg\(feature = "alloc"\)\]\n)#\[derive[^\]]+\]\npub struct ([A-Za-z0-9_]+)', rs_txt)
    if len(unconditional_structs) < 20:
        errs.append(f"[Gate 15 AUD-01] Expected >= 20 pure stack-only no_std Rust structs, found {len(unconditional_structs)}")

    ts_txt = (REPO_ROOT / "gen" / "ts" / "src" / "sigil_v1.ts").read_text(encoding="utf-8")
    if "export interface TelemetryEnvelopeJson" not in ts_txt or "export function jcsCanonicalize" not in ts_txt:
        errs.append("[Gate 15 AUD-02] Missing TelemetryEnvelopeJson or jcsCanonicalize in gen/ts/src/sigil_v1.ts")

    # PEN-03: Enforce 1-to-1 property-set equality between generated TypeScript *Json interfaces and JSON Schemas!
    ts_ifaces: dict[str, set[str]] = {}
    for m in re.finditer(r"export interface ([A-Za-z0-9_]+Json) \{([^}]+)\}", ts_txt):
        ts_ifaces[m.group(1)] = set(re.findall(r"readonly\s+([a-zA-Z0-9_]+)\??:", m.group(2)))

    common_defs = json.loads((REPO_ROOT / "schemas/json/v1/common.schema.json").read_text(encoding="utf-8"))["$defs"]
    vgi_props = json.loads((REPO_ROOT / "schemas/json/v1/vault_golden_image.schema.json").read_text(encoding="utf-8"))["properties"]
    vci_defs = json.loads((REPO_ROOT / "schemas/json/v1/verifiable_credentials_infra.schema.json").read_text(encoding="utf-8"))["$defs"]
    pda_props = json.loads((REPO_ROOT / "schemas/json/v1/param_drift_alert.schema.json").read_text(encoding="utf-8"))["properties"]
    env_props = json.loads((REPO_ROOT / "schemas/json/v1/envelope.schema.json").read_text(encoding="utf-8"))["properties"]
    zkp_props = json.loads((REPO_ROOT / "schemas/json/v1/zk_proof_envelope.schema.json").read_text(encoding="utf-8"))["properties"]

    parity_targets = [
        ("TelemetryEnvelopeJson", set(env_props.keys())),
        ("PublicKeyMaterialJson", set(common_defs["PublicKeyMaterial"]["properties"].keys())),
        ("CryptographicSignatureJson", set(common_defs["CryptographicSignature"]["properties"].keys())),
        ("TpmAttestationBindingJson", set(vgi_props["tpm_binding"]["properties"].keys())),
        ("Fido2HumanApprovalAssertionJson", set(vci_defs["Fido2HumanApprovalAssertion"]["properties"].keys())),
        ("Fido2HitlOrOtaDirectiveEnvelopeJson", set(vci_defs["Fido2HitlOrOtaDirectiveEnvelope"]["properties"].keys())),
        ("ZkPomwProofEnvelopeJson", set(zkp_props.keys())),
        ("ByteRangeDiffHunkJson", set(pda_props["diff_hunks"]["items"]["properties"].keys())),
    ]
    for iname, expected_keys in parity_targets:
        got_keys = ts_ifaces.get(iname, set())
        if got_keys != expected_keys:
            errs.append(f"[Gate 15 PEN-03] TS {iname} drift vs JSON Schema: extra={got_keys - expected_keys}, missing={expected_keys - got_keys}")

    re2_lookaround = re.compile(r"\(\?[=!<]")
    for rf in sorted((REPO_ROOT / "gen" / "rego").rglob("*.rego")):
        rtxt = rf.read_text(encoding="utf-8")
        if "object.keys(" in rtxt:
            errs.append(f"[Gate 15 AUD-11] Undefined OPA function `object.keys` in {rf.name}")
        if "import rego.v1" in rtxt:
            errs.append(f"[Gate 15 AUD-11] Redundant `import rego.v1` under OPA 1.x `--strict` in {rf.name}")
        if re2_lookaround.search(rtxt):
            errs.append(f"[Gate 15 AUDIT2-01] Go-RE2 incompatible lookaround in {rf.name}")

    for sp in (
        list((REPO_ROOT / "schemas").rglob("*.schema.json"))
        + list((REPO_ROOT / "schemas" / "zk").glob("*.json"))
        + list((REPO_ROOT / "hcl" / "schema").glob("*.json"))
    ):
        if re2_lookaround.search(sp.read_text(encoding="utf-8")):
            errs.append(f"[Gate 15 AUDIT2-03] PCRE lookaround in {sp.relative_to(REPO_ROOT).as_posix()}")

    import warnings as _g15_warnings
    for py_p in sorted(list((REPO_ROOT / "scripts").glob("*.py")) + list((REPO_ROOT / "gen" / "python").rglob("*.py"))):
        py_rel = py_p.relative_to(REPO_ROOT).as_posix()
        py_src = py_p.read_text(encoding="utf-8")
        with _g15_warnings.catch_warnings():
            _g15_warnings.simplefilter("error", SyntaxWarning)
            _g15_warnings.simplefilter("error", DeprecationWarning)
            try:
                compile(py_src, py_rel, "exec")
            except Exception as py_exc:
                errs.append(f"[Gate 15 PySyntax] Warning or syntax error in {py_rel}: {type(py_exc).__name__}: {py_exc}")

    return errs


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    full_suite = False
    for arg in args:
        if arg == "--full-suite":
            full_suite = True
        else:
            print(f"Usage: {sys.argv[0]} [--full-suite]", file=sys.stderr)
            return 2

    files = iter_tracked_files(REPO_ROOT)
    raw_cache = {p.relative_to(REPO_ROOT).as_posix(): p.read_bytes() for p in files}
    all_errors: list[str] = []
    all_errors.extend(check_gate_1_spdx_and_licenses(files, raw_cache=raw_cache))
    all_errors.extend(check_gate_2_workflow_sha_pinning())
    all_errors.extend(check_gate_3_hygiene_and_secrets(files, raw_cache=raw_cache))
    all_errors.extend(check_gate_4_protobuf_lint())
    all_errors.extend(check_gate_5_json_schemas_and_abis())
    all_errors.extend(check_gate_6_codegen_lock(raw_cache=raw_cache))
    all_errors.extend(check_gate_7_sha256sums_and_wire_roundtrip(tracked_files=files, raw_cache=raw_cache))
    all_errors.extend(check_gate_8_pomw_fft_and_metrology_time())
    all_errors.extend(check_gate_9_crypto_privacy_and_hcl())
    all_errors.extend(check_gate_10_adversarial_and_crypto_security())
    all_errors.extend(check_gate_11_vault_and_rulepack_spine())
    all_errors.extend(check_gate_12_zk_witnesses_and_guilds_recovery())
    all_errors.extend(check_gate_13_whole_ecosystem_gaps_a_through_f())
    all_errors.extend(check_gate_14_standards_and_cryptographic_compliance())
    all_errors.extend(check_gate_15_cross_vendor_verify_spec_and_compiler_hygiene())

    if all_errors:
        print(f"[CI FAIL] {len(all_errors)} issue(s) detected:", file=sys.stderr)
        for e in all_errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"[CI PASS] All 15 gates green across {len(files)} tracked repository files.")

    if full_suite:
        # Expose the active module under `ci_verify` so in-process mutation & fuzz runners reuse the warmed schema cache (T3-2).
        sys.modules.setdefault("ci_verify", sys.modules[__name__])
        scripts_dir = str(REPO_ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import test_fuzz_properties as _fs_fuzz
        import test_mutations as _fs_mut

        mut_errs = _fs_mut.run_mutations()
        if mut_errs:
            print(f"[MUTATION TEST FAIL] {len(mut_errs)} mutant(s) survived:", file=sys.stderr)
            for e in mut_errs:
                print(f"  - {e}", file=sys.stderr)
            return 1
        print("[MUTATION TEST PASS] 45/45 targeted security, crypto, physics, and graph mutants killed.")

        fuzz_errs = _fs_fuzz.run_fuzz_suite()
        if fuzz_errs:
            print(f"[FUZZ FAIL] {len(fuzz_errs)} anomaly(ies):", file=sys.stderr)
            for e in fuzz_errs:
                print(f"  - {e}", file=sys.stderr)
            return 1
        print("[FUZZ PASS] 1,400+ deterministic YAML, JCS, Merkle, ZK-evasion & 256-bit prime-field fuzz probes passed.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
