#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
# Unified Layer 0 CI & Governance Verification Harness for sigil-spec (SPEC-01.1 & SPEC-01.2).

from __future__ import annotations

import hashlib
import json
import math
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".venv", "node_modules", "target", "__pycache__", ".buf"}

SPDX_EXEMPT = {
    "LICENSE",
    "NOTICE",
    "SHA256SUMS",
    "spec.manifest.json",
    "abi/ISigilCommitmentAnchorV1.abi.json",
    "abi/ISigilZkPomwVerifierV1.abi.json",
    "gen/ts/package.json",
    "gen/ts/tsconfig.json",
    "tests/conformance/spec_01_1_envelope_valid.json",
}

FORBIDDEN_EXTENSIONS = {
    ".step", ".stp", ".iges", ".igs", ".stl", ".dxf", ".dwg",
    ".nc", ".gcode", ".tap", ".mpf", ".ptp", ".eia",
    ".pem", ".key", ".pfx", ".p12",
}

COPYLEFT_PATTERNS = [
    re.compile(r"SPDX-License-Identifier:\s*(?:A?GPL|SSPL|LGPL|EUPL)", re.IGNORECASE),
    re.compile(r"GNU\s+(?:AFFERO\s+|GENERAL\s+|LESSER\s+)PUBLIC\s+LICENSE", re.IGNORECASE),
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
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f",
}

# Internal enclave & ring-fenced entity identifiers prohibited from public commits
INTERNAL_REDACTION_PATTERNS = [
    re.compile(r"\bSD-0[1-9]\b"),
    re.compile(r"\b(?:PHD|SHR)-\d+\.\d+-\d+[A-Z]?\b"),
    re.compile(r"\b(?:Fortuna Holdings|Daedalus|Valkyr|Raider Munitions|pullout-king)\b", re.IGNORECASE),
]


def iter_tracked_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for p in root.rglob("*"):
        if p.is_dir():
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        files.append(p)
    return sorted(files, key=lambda x: x.relative_to(root).as_posix())


def pascal_to_upper_snake(name: str) -> str:
    s1 = re.sub("(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub("([a-z0-9])([A-Z])", r"\1_\2", s1).upper()


def check_gate_1_spdx_and_licenses(files: list[Path]) -> list[str]:
    errs: list[str] = []
    for p in files:
        rel = p.relative_to(REPO_ROOT).as_posix()
        txt = p.read_bytes().decode("utf-8", errors="replace")
        if rel not in SPDX_EXEMPT and "SPDX-License-Identifier: Apache-2.0" not in txt:
            errs.append(f"[Gate 1 SPDX] Missing SPDX-License-Identifier: Apache-2.0 in {rel}")
        if rel != "scripts/ci_verify.py":
            for pat in COPYLEFT_PATTERNS:
                if pat.search(txt):
                    errs.append(f"[Gate 1 Copyleft] Prohibited copyleft license marker in {rel}")
    return errs


def check_gate_2_workflow_sha_pinning() -> list[str]:
    errs: list[str] = []
    wf_dir = REPO_ROOT / ".github" / "workflows"
    if not wf_dir.exists():
        return ["[Gate 2 CI] Missing .github/workflows directory"]
    for wf in sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml")):
        rel = wf.relative_to(REPO_ROOT).as_posix()
        txt = wf.read_text(encoding="utf-8")
        if "permissions:" not in txt:
            errs.append(f"[Gate 2 CI] Missing explicit least-privilege `permissions:` block in {rel}")
        if "timeout-minutes:" not in txt:
            errs.append(f"[Gate 2 CI] Missing job `timeout-minutes:` DoS guard in {rel}")
        if "actions/checkout@" in txt and "persist-credentials: false" not in txt:
            errs.append(f"[Gate 2 CI] actions/checkout must set `persist-credentials: false` in {rel}")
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
            m = re.search(r"uses:\s*([^\s#]+)", stripped)
            if m:
                ref = m.group(1).strip("'\"")
                if ref.startswith("./"):
                    continue
                if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$", ref):
                    errs.append(f"[Gate 2 CI] Unpinned GitHub Action `{ref}` in {rel}:{line_no} (must use 40-char commit SHA)")
    return errs


def check_gate_3_hygiene_and_secrets(files: list[Path]) -> list[str]:
    errs: list[str] = []
    for p in files:
        rel = p.relative_to(REPO_ROOT).as_posix()
        if p.suffix.lower() in FORBIDDEN_EXTENSIONS:
            errs.append(f"[Gate 3 Hygiene] Prohibited CAD/CAM/key file extension: {rel}")
        raw = p.read_bytes()
        if b"\x00" in raw:
            errs.append(f"[Gate 3 Hygiene] Binary NUL byte detected in tracked text artifact {rel}")
        if b"\r\n" in raw:
            errs.append(f"[Gate 3 LF] CRLF line endings detected in {rel} (must be LF-normalized)")
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            errs.append(f"[Gate 3 UTF-8] Invalid UTF-8 byte sequence in {rel}")
            continue
        if any(ch in txt for ch in TROJAN_SOURCE_CODEPOINTS) or "\ufeff" in txt:
            errs.append(f"[Gate 3 TrojanSource] Prohibited bidirectional/BOM Unicode control character in {rel}")
        if rel != "scripts/ci_verify.py":
            for spat in SECRET_PATTERNS:
                if spat.search(txt):
                    errs.append(f"[Gate 3 Secret] Potential credential or private key pattern in {rel}")
            for rpat in INTERNAL_REDACTION_PATTERNS:
                if rpat.search(txt):
                    errs.append(f"[Gate 3 Redaction] Prohibited internal enclave/entity identifier in {rel}")
    return errs


def check_gate_4_protobuf_lint() -> list[str]:
    errs: list[str] = []
    proto_files = sorted((REPO_ROOT / "proto").rglob("*.proto"))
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
        for msg_name, msg_body in re.findall(r"message\s+([A-Za-z0-9_]+)\s*\{([^}]+)\}", txt):
            seen_tags: set[int] = set()
            for line in msg_body.splitlines():
                s = line.strip()
                if not s or s.startswith("//"):
                    continue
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


def check_gate_5_json_schemas_and_abis() -> list[str]:
    errs: list[str] = []
    try:
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
    except ImportError:
        return ["[Gate 5 Schema] Missing `jsonschema` / `referencing` Python package"]

    schemas = {}
    resources = []
    for sp in sorted((REPO_ROOT / "schemas").rglob("*.schema.json")):
        rel = sp.relative_to(REPO_ROOT).as_posix()
        data = json.loads(sp.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(data)
        schemas[rel] = data
        if "$id" in data:
            resources.append((data["$id"], Resource.from_contents(data)))

    registry = Registry().with_resources(resources)
    env_schema = schemas.get("schemas/json/v1/envelope.schema.json")
    if env_schema:
        validator = Draft202012Validator(env_schema, registry=registry)
        for fp in sorted((REPO_ROOT / "tests" / "conformance").glob("spec_01_*.json")):
            inst = json.loads(fp.read_text(encoding="utf-8"))
            validator.validate(inst)

    for ap in sorted((REPO_ROOT / "abi").glob("*.abi.json")):
        rel = ap.relative_to(REPO_ROOT).as_posix()
        abi = json.loads(ap.read_text(encoding="utf-8"))
        if not isinstance(abi, list) or not abi:
            errs.append(f"[Gate 5 ABI] {rel} must be a non-empty JSON ABI array")
    return errs


def check_gate_6_codegen_lock() -> list[str]:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "codegen.py"), "--check"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return [f"[Gate 6 Codegen] {proc.stderr.strip() or proc.stdout.strip()}"]
    return []


def check_gate_7_sha256sums_and_wire_roundtrip() -> list[str]:
    errs: list[str] = []
    sums_file = REPO_ROOT / "SHA256SUMS"
    if not sums_file.exists():
        return ["[Gate 7 Hash] Missing SHA256SUMS manifest at repository root"]

    recorded_paths: set[str] = set()
    for line_no, line in enumerate(sums_file.read_text(encoding="utf-8").splitlines(), start=1):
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
        target = REPO_ROOT / rel
        if not target.exists():
            errs.append(f"[Gate 7 Hash] File listed in SHA256SUMS does not exist: {rel}")
            continue
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != digest:
            errs.append(f"[Gate 7 Hash] SHA-256 mismatch for {rel}: expected {digest}, got {actual}")

    actual_tracked = {
        p.relative_to(REPO_ROOT).as_posix()
        for p in iter_tracked_files(REPO_ROOT)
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

    schemas = {}
    resources = []
    for sp in sorted((REPO_ROOT / "schemas").rglob("*.schema.json")):
        rel = sp.relative_to(REPO_ROOT).as_posix()
        data = json.loads(sp.read_text(encoding="utf-8"))
        schemas[rel] = data
        if "$id" in data:
            resources.append((data["$id"], Resource.from_contents(data)))
    registry = Registry().with_resources(resources)

    # 8A. Validate all 4 SI-unit PoMW archetype frames against pomw_archetypes.schema.json (SPEC-02.1)
    pomw_s = schemas.get("schemas/json/v1/pomw_archetypes.schema.json")
    pomw_vec_path = REPO_ROOT / "tests" / "conformance" / "spec_02_1_pomw_archetypes_valid.json"
    if not pomw_s or not pomw_vec_path.exists():
        return ["[Gate 8 SPEC-02.1] Missing pomw_archetypes.schema.json or spec_02_1_pomw_archetypes_valid.json"]

    pomw_val = Draft202012Validator(pomw_s, registry=registry)
    frames_doc = json.loads(pomw_vec_path.read_text(encoding="utf-8"))
    seen_archetypes = set()
    for idx, frame in enumerate(frames_doc["frames"]):
        pomw_val.validate(frame)
        seen_archetypes.add(frame["process_archetype"])
        el = frame["electrical"]
        if el["active_power_w"] > el["apparent_power_va"] * (1.0 + 1e-4):
            errs.append(f"[Gate 8 Physics] Frame {idx}: active_power_w exceeds apparent_power_va")
        expected_e = el["active_power_w"] * frame["integration_window_s"]
        if abs(el["window_energy_j"] - expected_e) > max(1.0, 0.05 * expected_e):
            errs.append(f"[Gate 8 Physics] Frame {idx}: window_energy_j inconsistent with active_power_w * integration_window_s")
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
            samples = [0.0] * n_samp
            for n in range(n_samp):
                t = (n / fs) + t_off
                s_val = 0.0
                for comp in vec["harmonic_recipe"]:
                    s_val += (i1 * float(comp["amp_ratio"])) * math.cos(
                        2.0 * math.pi * (float(comp["r"]) * f0) * t + float(comp["phase_rad"])
                    )
                samples[n] = s_val

            # Compute exact DFT at target harmonic indices (fundamental m=n_cyc plus active recipe bins)
            target_ms = sorted({n_cyc} | {int(round(float(c["r"]) * n_cyc)) for c in vec["harmonic_recipe"]})
            dft = {}
            for m in target_ms:
                re_sum = 0.0
                im_sum = 0.0
                ang_step = -2.0 * math.pi * m / n_samp
                for n, x_n in enumerate(samples):
                    ang = ang_step * n
                    re_sum += x_n * math.cos(ang)
                    im_sum += x_n * math.sin(ang)
                dft[m] = (re_sum / (n_samp / 2.0), im_sum / (n_samp / 2.0))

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
    time_val = Draft202012Validator(schemas["schemas/json/v1/epoch_time.schema.json"], registry=registry)

    s03_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_03_metrology_and_time_vectors.json").read_text(encoding="utf-8"))
    for mc in s03_doc["metrology_cases"]:
        ok = True
        try:
            met_val.validate(mc["tag"])
        except ValidationError:
            ok = False
        if ok != mc["expect_valid"]:
            errs.append(f"[Gate 8 SPEC-03.1] Metrology case {mc['case_id']} expected valid={mc['expect_valid']}, got {ok}")

    for tc in s03_doc["epoch_time_settlement_cases"]:
        env_d = tc["envelope"]
        time_val.validate(env_d)
        verdict = evaluate_settlement_catchup(env_d)
        if verdict != env_d["catch_up_decision"]:
            errs.append(f"[Gate 8 SPEC-03.2] Decision mismatch in {tc['case_id']}: {verdict} != {env_d['catch_up_decision']}")
        accepted = verdict in (
            "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_LIVE",
            "SETTLEMENT_CATCH_UP_DECISION_ACCEPTED_CATCHUP_WITHIN_TOLERANCE",
        )
        if accepted != tc["expect_settlement_accepted"]:
            errs.append(f"[Gate 8 SPEC-03.2] Settlement gate failed on {tc['case_id']}: accepted={accepted}")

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

    return errs



def parse_strict_hcl_yaml(text: str) -> dict:
    """
    Hardened anti-DoS YAML parser for sigil-hcl profiles:
      1. Rejects YAML anchors, aliases, and custom tags (`&`, `*`, `!!`, `%TAG`) to prevent Billion-Laughs bombs.
      2. Parses via deterministic zero-dependency grammar AND cross-checks exact AST equality against PyYAML when available.
    """
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        s = raw_line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("%"):
            raise ValueError(f"YAML directives prohibited in sigil-hcl (line {line_no})")
        # Strip quoted string literals before checking for YAML anchor/alias/tag tokens
        unquoted = re.sub(r'"(?:\\.|[^"\\])*"', '""', s)
        if re.search(r"(?:^|\s)[&*][A-Za-z0-9_-]+|!![A-Za-z0-9_-]+", unquoted):
            raise ValueError(f"YAML anchors, aliases, and custom tags are prohibited in sigil-hcl (line {line_no})")

    def _parse_scalar(val_str: str):
        val_str = val_str.strip()
        if val_str.startswith('"') and val_str.endswith('"'):
            return json.loads(val_str)
        if val_str in ("true", "false"):
            return val_str == "true"
        if re.match(r"^-?\d+$", val_str):
            return int(val_str)
        if re.match(r"^-?\d+\.\d+$", val_str):
            return float(val_str)
        return val_str

    clean_lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        clean_lines.append((indent, stripped))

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
                        sub_val, idx = _parse_block(idx, expected_indent + 4)
                        item_dict[k.strip()] = sub_val
                    # Read remaining keys of this dict item at indent = expected_indent + 2
                    while idx < len(clean_lines) and clean_lines[idx][0] == expected_indent + 2 and not clean_lines[idx][1].startswith("- "):
                        sk_line = clean_lines[idx][1]
                        sk, sv_rest = sk_line.split(":", 1)
                        sv_rest = sv_rest.strip()
                        idx += 1
                        if sv_rest:
                            item_dict[sk.strip()] = _parse_scalar(sv_rest)
                        else:
                            sub_val, idx = _parse_block(idx, expected_indent + 4)
                            item_dict[sk.strip()] = sub_val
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
                v_rest = v_rest.strip()
                idx += 1
                if v_rest:
                    mapping[k.strip()] = _parse_scalar(v_rest)
                else:
                    sub_val, idx = _parse_block(idx, expected_indent + 2)
                    mapping[k.strip()] = sub_val
            return mapping, idx

    parsed, final_idx = _parse_block(0, 0)
    if final_idx != len(clean_lines) or not isinstance(parsed, dict):
        raise ValueError(f"Incomplete or non-mapping YAML parse at line index {final_idx}")
    try:
        import yaml  # type: ignore
        pyyaml_loaded = yaml.safe_load(text)
        if pyyaml_loaded != parsed:
            raise ValueError("Parser differential detected between strict HCL parser and PyYAML safe_load")
    except ImportError:
        pass
    return parsed




def validate_sovereignty_semantics(ks_doc: dict) -> list[str]:
    """Enforces owner key-binding, unique grant/revocation IDs, and grant validity windows (SPEC-04.2)."""
    errs: list[str] = []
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

    schemas = {}
    resources = []
    for sp in list((REPO_ROOT / "schemas").rglob("*.schema.json")) + list((REPO_ROOT / "hcl" / "schema").glob("*.json")):
        rel = sp.relative_to(REPO_ROOT).as_posix()
        data = json.loads(sp.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(data)
        schemas[rel] = data
        if "$id" in data:
            resources.append((data["$id"], Resource.from_contents(data)))
    registry = Registry().with_resources(resources)

    # 9A. Validate key_sovereignty.json against key_sovereignty.schema.json (SPEC-04.2)
    ks_path = REPO_ROOT / "key_sovereignty.json"
    if not ks_path.exists():
        return ["[Gate 9 SPEC-04.2] Missing root key_sovereignty.json"]
    ks_doc = json.loads(ks_path.read_text(encoding="utf-8"))
    Draft202012Validator(schemas["schemas/json/v1/key_sovereignty.schema.json"], registry=registry).validate(ks_doc)
    for sem_e in validate_sovereignty_semantics(ks_doc):
        errs.append(f"[Gate 9 SPEC-04.2] {sem_e}")

    # 9B. Validate Genealogy DAG trace (acyclic topological depth + SI mass conservation + OSP delay check) & Fixed-Cadence Commitments
    s04_doc = json.loads((REPO_ROOT / "tests" / "conformance" / "spec_04_crypto_genealogy_and_commitment_vectors.json").read_text(encoding="utf-8"))
    dag_val = Draft202012Validator(schemas["schemas/json/v1/genealogy_dag.schema.json"], registry=registry)
    com_val = Draft202012Validator(schemas["schemas/json/v1/commitment.schema.json"], registry=registry)

    nodes_by_digest: dict[str, dict] = {}
    child_ratio_sum: dict[str, float] = {}
    for node in s04_doc["genealogy_dag_trace"]:
        dag_val.validate(node)
        nd = node["node_digest"]
        if nd in nodes_by_digest:
            errs.append(f"[Gate 9 SPEC-04.1] Duplicate GenealogyDagNode digest {nd}")
        if node["node_kind"] == "GENEALOGY_NODE_KIND_RAW_MILL_HEAT_LOT":
            if node["parent_edges"] or node["dag_depth"] != 0:
                errs.append(f"[Gate 9 SPEC-04.1] Root heat lot {nd} must have 0 parents and dag_depth=0")
        else:
            if not node["parent_edges"]:
                errs.append(f"[Gate 9 SPEC-04.1] Non-root node {nd} missing parent_edges")
            in_mass = 0.0
            loss_mass = 0.0
            max_p_depth = -1
            for pe in node["parent_edges"]:
                pd = pe["parent_node_digest"]
                if pd not in nodes_by_digest:
                    errs.append(f"[Gate 9 SPEC-04.1] Topological cycle or unknown parent {pd} in {nd}")
                else:
                    max_p_depth = max(max_p_depth, nodes_by_digest[pd]["dag_depth"])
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
    Draft202012Validator(schemas["hcl/schema/regions.json"], registry=registry).validate(reg_doc)
    reg_codes = {r["region_code"] for r in reg_doc["regions"]}
    required_regions = {"NA_US_CA", "EU_EEA_UK", "AU_NZ", "JP", "IN", "BR"}
    if reg_codes != required_regions:
        errs.append(f"[Gate 9 SPEC-05.2] Missing homologation regions in hcl/regions.yaml: {required_regions - reg_codes}")

    meter_val = Draft202012Validator(schemas["hcl/schema/meter.json"], registry=registry)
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

    gw_val = Draft202012Validator(schemas["hcl/schema/gateway.json"], registry=registry)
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

    schemas = {}
    resources = []
    for sp in list((REPO_ROOT / "schemas").rglob("*.schema.json")) + list((REPO_ROOT / "hcl" / "schema").glob("*.json")):
        rel = sp.relative_to(REPO_ROOT).as_posix()
        data = json.loads(sp.read_text(encoding="utf-8"))
        schemas[rel] = data
        if "$id" in data:
            resources.append((data["$id"], Resource.from_contents(data)))
    registry = Registry().with_resources(resources)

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
        is_canonical_p256_low_s_hex,
    )

    c_cases = adv_doc["crypto_and_semantic_rejection_cases"]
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
    except ImportError:
        pass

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


def main() -> int:
    files = iter_tracked_files(REPO_ROOT)
    all_errors: list[str] = []
    all_errors.extend(check_gate_1_spdx_and_licenses(files))
    all_errors.extend(check_gate_2_workflow_sha_pinning())
    all_errors.extend(check_gate_3_hygiene_and_secrets(files))
    all_errors.extend(check_gate_4_protobuf_lint())
    all_errors.extend(check_gate_5_json_schemas_and_abis())
    all_errors.extend(check_gate_6_codegen_lock())
    all_errors.extend(check_gate_7_sha256sums_and_wire_roundtrip())
    all_errors.extend(check_gate_8_pomw_fft_and_metrology_time())
    all_errors.extend(check_gate_9_crypto_privacy_and_hcl())
    all_errors.extend(check_gate_10_adversarial_and_crypto_security())

    if all_errors:
        print(f"[CI FAIL] {len(all_errors)} issue(s) detected:", file=sys.stderr)
        for e in all_errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"[CI PASS] All 10 gates green across {len(files)} tracked repository files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
