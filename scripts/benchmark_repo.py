#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sigil Systems, Inc. and Sigil Protocol Contributors.
r"""
Deterministic Read-Only Repository Benchmark & Before/After Delta Harness (`scripts/benchmark_repo.py`).
Profiles static artifact sizes, cold subprocess verifiers, all 15 individual CI gates (wall time + peak heap),
5-language codegen emitters, hot-path crypto/JCS/Merkle/YAML/ZK micro-benchmarks, and native toolchains
(`cargo`, `node`/`tsc`/`solc`, `opa --bench`, `buf`) while proving zero working-tree mutation.

Usage:
  1. Capture baseline scorecard (writes JSON outside repo by default so SHA256SUMS & git status stay clean):
     python -B scripts/benchmark_repo.py --repeats 5 --out C:\Users\Da1go\Downloads\baseline_v053.json

  2. Capture post-optimization scorecard and print Before-vs-After Markdown delta table:
     python -B scripts/benchmark_repo.py --repeats 5 --out C:\Users\Da1go\Downloads\after_opt.json \
       --compare C:\Users\Da1go\Downloads\baseline_v053.json
"""

from __future__ import annotations

import os
import sys

# Prevent any __pycache__ / .pyc writes inside the repository tree
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

import argparse
import hashlib
import io
import json
import platform
import shutil
import statistics
import subprocess
import tempfile
import time
import tracemalloc
import zipfile
from pathlib import Path
from typing import Any, Callable

DEFAULT_REPO_ROOT = Path(__file__).resolve().parent.parent


def _stats_ms(samples_ns: list[int]) -> dict[str, float]:
    ms = sorted(x / 1_000_000.0 for x in samples_ns)
    n = len(ms)
    p95_idx = min(n - 1, max(0, int(round(0.95 * (n - 1)))))
    return {
        "runs": n,
        "min_ms": round(ms[0], 3),
        "median_ms": round(statistics.median(ms), 3),
        "mean_ms": round(statistics.fmean(ms), 3),
        "p95_ms": round(ms[p95_idx], 3),
        "max_ms": round(ms[-1], 3),
    }


def _time_callable(fn: Callable[[], Any], repeats: int = 3, track_mem: bool = False) -> dict[str, Any]:
    samples_ns: list[int] = []
    peak_kib = 0.0
    last_res: Any = None
    for i in range(repeats):
        if track_mem and i == 0:
            tracemalloc.start()
        t0 = time.perf_counter_ns()
        last_res = fn()
        dt = time.perf_counter_ns() - t0
        if track_mem and i == 0:
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            peak_kib = round(peak / 1024.0, 2)
        samples_ns.append(dt)
    out = _stats_ms(samples_ns)
    if track_mem:
        out["peak_tracemalloc_kib"] = peak_kib
    return {"timing": out, "last_result": last_res}


def _snapshot_tree_fingerprint(repo_root: Path, iter_tracked_fn: Callable[[Path], list[Path]]) -> tuple[int, str]:
    files = iter_tracked_fn(repo_root)
    h = hashlib.sha256()
    for p in files:
        rel = p.relative_to(repo_root).as_posix().encode("utf-8")
        h.update(rel + b"\x00" + hashlib.sha256(p.read_bytes()).digest() + b"\n")
    return len(files), h.hexdigest()


def collect_static_metrics(repo_root: Path, tracked_files: list[Path]) -> dict[str, Any]:
    total_bytes = 0
    buckets: dict[str, dict[str, int]] = {
        "gen": {"files": 0, "bytes": 0},
        "tests": {"files": 0, "bytes": 0},
        "scripts": {"files": 0, "bytes": 0},
        "schemas_and_hcl_schema": {"files": 0, "bytes": 0},
        "proto": {"files": 0, "bytes": 0},
        "docs_abi_hcl_root": {"files": 0, "bytes": 0},
    }

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in tracked_files:
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_bytes()
            sz = len(raw)
            total_bytes += sz
            zf.writestr(rel, raw)

            if rel.startswith("gen/"):
                b = "gen"
            elif rel.startswith("tests/"):
                b = "tests"
            elif rel.startswith("scripts/"):
                b = "scripts"
            elif rel.startswith("schemas/") or rel.startswith("hcl/schema/"):
                b = "schemas_and_hcl_schema"
            elif rel.startswith("proto/"):
                b = "proto"
            else:
                b = "docs_abi_hcl_root"
            buckets[b]["files"] += 1
            buckets[b]["bytes"] += sz

    key_files = [
        "gen/rust/src/wire.rs",
        "gen/rust/src/sigil_v1.rs",
        "gen/python/sigil_spec/v1/types.py",
        "gen/ts/src/sigil_v1.ts",
        "gen/solidity/SigilTypesV1.sol",
        "scripts/codegen.py",
        "scripts/ci_verify.py",
        "scripts/verify_spec.py",
        "scripts/zk_schema_lint.py",
        "scripts/test_mutations.py",
        "scripts/test_fuzz_properties.py",
        "scripts/benchmark_repo.py",
        "tests/security/adversarial_vectors.json",
    ]
    artifacts: dict[str, dict[str, int]] = {}
    for kf in key_files:
        fp = repo_root / kf
        if fp.exists():
            raw = fp.read_bytes()
            artifacts[kf] = {
                "bytes": len(raw),
                "lines": raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0),
            }

    rego_bytes = sum(p.stat().st_size for p in (repo_root / "gen" / "rego").rglob("*.rego"))
    sol_bytes = sum(p.stat().st_size for p in (repo_root / "gen" / "solidity").rglob("*.sol"))
    wire_txt = (repo_root / "gen" / "rust" / "src" / "wire.rs").read_text(encoding="utf-8")
    wire_impls = sum(1 for ln in wire_txt.splitlines() if ln.startswith("impl ") and " for " not in ln)
    wire_trait_impls = sum(1 for ln in wire_txt.splitlines() if (ln.startswith("impl ") and " for " in ln) or ln.startswith("impl_wire_trait!("))

    return {
        "tracked_file_count": len(tracked_files),
        "total_uncompressed_bytes": total_bytes,
        "compressed_zip_deflate9_bytes": len(zip_buf.getvalue()),
        "buckets": buckets,
        "key_artifacts": artifacts,
        "gen_rego_total_bytes": rego_bytes,
        "gen_solidity_total_bytes": sol_bytes,
        "rust_wire_rs_impl_blocks": wire_impls,
        "rust_wire_rs_trait_impl_blocks": wire_trait_impls,
    }


def collect_subprocess_script_timings(repo_root: Path, repeats: int) -> dict[str, Any]:
    py = sys.executable
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    scripts = [
        ("codegen_check", [py, "-B", "scripts/codegen.py", "--check"]),
        ("zk_schema_lint", [py, "-B", "scripts/zk_schema_lint.py", "--check"]),
        ("verify_spec", [py, "-B", "scripts/verify_spec.py"]),
        ("ci_verify_all_15_gates", [py, "-B", "scripts/ci_verify.py"]),
        ("test_mutations", [py, "-B", "scripts/test_mutations.py"]),
        ("test_fuzz_properties", [py, "-B", "scripts/test_fuzz_properties.py"]),
        ("ci_verify_full_suite", [py, "-B", "scripts/ci_verify.py", "--full-suite"]),
    ]
    results: dict[str, Any] = {}
    for label, cmd in scripts:
        samples_ns: list[int] = []
        rc = 0
        first_line = ""
        stderr_preview = ""
        for _ in range(repeats):
            t0 = time.perf_counter_ns()
            proc = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True)
            dt = time.perf_counter_ns() - t0
            samples_ns.append(dt)
            rc = proc.returncode
            first_line = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
            stderr_preview = proc.stderr.strip()[:240]
            if rc != 0:
                break
        results[label] = {
            "returncode": rc,
            "summary": first_line,
            "stderr_preview": stderr_preview,
            **_stats_ms(samples_ns),
        }
    return results


def collect_inprocess_gates_and_codegen(repo_root: Path, ci_verify: Any, codegen: Any, repeats: int) -> dict[str, Any]:
    files = ci_verify.iter_tracked_files(repo_root)
    gate_defs: list[tuple[str, Callable[[], list[str]]]] = [
        ("gate_01_spdx_and_licenses", lambda: ci_verify.check_gate_1_spdx_and_licenses(files)),
        ("gate_02_workflow_sha_pinning", ci_verify.check_gate_2_workflow_sha_pinning),
        ("gate_03_hygiene_and_secrets", lambda: ci_verify.check_gate_3_hygiene_and_secrets(files)),
        ("gate_04_protobuf_lint", ci_verify.check_gate_4_protobuf_lint),
        ("gate_05_json_schemas_and_abis", ci_verify.check_gate_5_json_schemas_and_abis),
        ("gate_06_codegen_lock", ci_verify.check_gate_6_codegen_lock),
        ("gate_07_sha256sums_and_wire_roundtrip", ci_verify.check_gate_7_sha256sums_and_wire_roundtrip),
        ("gate_08_pomw_fft_and_metrology_time", ci_verify.check_gate_8_pomw_fft_and_metrology_time),
        ("gate_09_crypto_privacy_and_hcl", ci_verify.check_gate_9_crypto_privacy_and_hcl),
        ("gate_10_adversarial_and_crypto_security", ci_verify.check_gate_10_adversarial_and_crypto_security),
        ("gate_11_vault_and_rulepack_spine", ci_verify.check_gate_11_vault_and_rulepack_spine),
        ("gate_12_zk_witnesses_and_guilds_recovery", ci_verify.check_gate_12_zk_witnesses_and_guilds_recovery),
        ("gate_13_whole_ecosystem_gaps_a_through_f", ci_verify.check_gate_13_whole_ecosystem_gaps_a_through_f),
        ("gate_14_standards_and_cryptographic_compliance", ci_verify.check_gate_14_standards_and_cryptographic_compliance),
        ("gate_15_verify_spec_and_compiler_hygiene", ci_verify.check_gate_15_cross_vendor_verify_spec_and_compiler_hygiene),
    ]

    gate_results: dict[str, Any] = {}
    for gname, gfn in gate_defs:
        try:
            res = _time_callable(gfn, repeats=repeats, track_mem=True)
            errs = res["last_result"]
            gate_results[gname] = {
                "error_count": len(errs),
                "first_error": errs[0] if errs else "",
                **res["timing"],
            }
        except Exception as exc:
            gate_results[gname] = {"error_count": -1, "first_error": str(exc)}

    manifest = json.loads((repo_root / "spec.manifest.json").read_text(encoding="utf-8"))
    version = manifest["version"]
    proto_rel_paths = sorted(manifest["artifacts"]["proto_files"])
    abi_rel_paths = sorted(manifest["artifacts"]["solidity_abis"])
    abis = {rp: json.loads(codegen.read_lf(repo_root / rp)) for rp in abi_rel_paths}

    parse_prof = _time_callable(
        lambda: [codegen.parse_proto_file(rp, codegen.read_lf(repo_root / rp)) for rp in proto_rel_paths],
        repeats=max(3, repeats),
        track_mem=True,
    )
    protos = parse_prof["last_result"]

    emitters = {
        "parse_18_protos": parse_prof["timing"],
        "emit_rust": _time_callable(lambda: codegen.generate_rust(version, protos), repeats=max(3, repeats), track_mem=True)["timing"],
        "emit_ts": _time_callable(lambda: codegen.generate_ts(version, protos, abis), repeats=max(3, repeats), track_mem=True)["timing"],
        "emit_python": _time_callable(lambda: codegen.generate_python(version, protos, abis), repeats=max(3, repeats), track_mem=True)["timing"],
        "emit_solidity": _time_callable(lambda: codegen.generate_solidity(version, protos, abis), repeats=max(3, repeats), track_mem=True)["timing"],
        "emit_rego": _time_callable(lambda: codegen.generate_rego(version, protos), repeats=max(3, repeats), track_mem=True)["timing"],
    }

    return {"ci_gates": gate_results, "codegen_emitters": emitters}


def collect_microbenchmarks(repo_root: Path, ci_verify: Any, zk_schema_lint: Any, sigil_types: Any) -> dict[str, Any]:
    std_vecs = json.loads((repo_root / "tests" / "conformance" / "spec_v031_standards_crypto_vectors.json").read_text(encoding="utf-8"))
    jcs_input = std_vecs["rfc8785_jcs_vector"]["unnormalized_input"]
    p256_sig = std_vecs["eip7951_p256verify_vector"]["signature_64_hex"]
    ed_sig = std_vecs["rfc8032_ed25519_vector"]["signature_64_hex"]
    qx = int(std_vecs["eip7951_p256verify_vector"]["public_key"]["p256_qx_hex"], 16)
    qy = int(std_vecs["eip7951_p256verify_vector"]["public_key"]["p256_qy_hex"], 16)

    zk_vecs = json.loads((repo_root / "tests" / "conformance" / "spec_08_zk_pomw_vectors.json").read_text(encoding="utf-8"))
    hcl_texts = [p.read_text(encoding="utf-8") for p in sorted((repo_root / "hcl").rglob("*.yaml"))]
    leaves_17 = [hashlib.sha256(f"leaf-{i}".encode("utf-8")).digest() for i in range(17)]

    def _bench_ops(fn: Callable[[], Any], iterations: int) -> dict[str, float]:
        t0 = time.perf_counter_ns()
        for _ in range(iterations):
            fn()
        elapsed_s = (time.perf_counter_ns() - t0) / 1_000_000_000.0
        return {
            "iterations": iterations,
            "total_ms": round(elapsed_s * 1000.0, 3),
            "us_per_op": round((elapsed_s * 1_000_000.0) / iterations, 3),
            "ops_per_sec": round(iterations / max(elapsed_s, 1e-9), 1),
        }

    return {
        "jcs_canonicalize_v031_vector": _bench_ops(lambda: sigil_types.jcs_canonicalize_str(jcs_input), 2000),
        "rfc6962_merkle_17_odd_leaves": _bench_ops(
            lambda: sigil_types.rfc6962_merkle_root(leaves_17, b"SIGIL:V1:VAULT_LEAF\x00", b"SIGIL:V1:VAULT_NODE\x01"), 2000
        ),
        "crypto_low_s_ed25519_p256_point_guards": _bench_ops(
            lambda: (
                sigil_types.is_canonical_p256_low_s_hex(p256_sig),
                sigil_types.is_canonical_ed25519_hex(ed_sig),
                sigil_types.is_valid_p256_public_key_point(qx, qy),
            ),
            2000,
        ),
        "strict_hcl_yaml_all_8_profiles": _bench_ops(
            lambda: [ci_verify.parse_strict_hcl_yaml(t) for t in hcl_texts], 100
        ),
        "zk_lint_spec08_vectors": _bench_ops(
            lambda: zk_schema_lint.lint_json_object(zk_vecs, "spec_08", is_public_proof=False), 200
        ),
    }


def collect_native_toolchain_benchmarks(repo_root: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}

    cargo_bin = shutil.which("cargo")
    if cargo_bin:
        with tempfile.TemporaryDirectory(prefix="sigil_bench_cargo_") as cargo_tmp:
            env = dict(os.environ, CARGO_TARGET_DIR=cargo_tmp, RUSTFLAGS="-D warnings")
            manifest = str(repo_root / "gen" / "rust" / "Cargo.toml")
            stray_lock = repo_root / "gen" / "rust" / "Cargo.lock"
            had_lock = stray_lock.exists()

            try:
                t0 = time.perf_counter_ns()
                p_nostd = subprocess.run(
                    [cargo_bin, "check", "--manifest-path", manifest, "--no-default-features"],
                    cwd=str(repo_root), env=env, capture_output=True, text=True,
                )
                nostd_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 2)

                t1 = time.perf_counter_ns()
                p_build = subprocess.run(
                    [cargo_bin, "build", "--manifest-path", manifest, "--release"],
                    cwd=str(repo_root), env=env, capture_output=True, text=True,
                )
                rel_build_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 2)

                rlibs = list((Path(cargo_tmp) / "release").glob("libsigil_spec*.rlib"))
                rlib_bytes = rlibs[0].stat().st_size if rlibs else 0

                t2 = time.perf_counter_ns()
                p_test = subprocess.run(
                    [cargo_bin, "test", "--manifest-path", manifest, "--release"],
                    cwd=str(repo_root), env=env, capture_output=True, text=True,
                )
                rel_test_ms = round((time.perf_counter_ns() - t2) / 1_000_000.0, 2)
            finally:
                if not had_lock and stray_lock.exists():
                    stray_lock.unlink()

            out["rust_cargo"] = {
                "available": True,
                "clean_check_no_std_ms": nostd_ms,
                "clean_build_release_ms": rel_build_ms,
                "release_rlib_bytes": rlib_bytes,
                "test_release_ms": rel_test_ms,
                "all_passed": (p_nostd.returncode == 0 and p_build.returncode == 0 and p_test.returncode == 0),
            }
    else:
        out["rust_cargo"] = {"available": False}

    node_bin = shutil.which("node")
    if node_bin:
        t0 = time.perf_counter_ns()
        p_node = subprocess.run(
            [node_bin, "scripts/compile_ts_and_sol.mjs"],
            cwd=str(repo_root), capture_output=True, text=True,
        )
        out["node_ts_v8_solc"] = {
            "available": True,
            "returncode": p_node.returncode,
            "wall_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 2),
        }
    else:
        out["node_ts_v8_solc"] = {"available": False}

    opa_bin = shutil.which("opa")
    if opa_bin:
        t0 = time.perf_counter_ns()
        p_chk = subprocess.run([opa_bin, "check", "--strict", "gen/rego/"], cwd=str(repo_root), capture_output=True, text=True)
        chk_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 2)

        p_bench = subprocess.run(
            [opa_bin, "test", "--bench", "--benchmem", "--count", "3", "--format=json", "gen/rego/"],
            cwd=str(repo_root), capture_output=True, text=True,
        )
        ns_per_op_list: list[float] = []
        if p_bench.returncode == 0 and p_bench.stdout.strip():
            try:
                bench_items = json.loads(p_bench.stdout)
                for item in bench_items:
                    br = item.get("benchmark_result") or {}
                    if "N" in br and "T" in br and br["N"] > 0:
                        ns_per_op_list.append(br["T"] / br["N"])
            except Exception:
                pass
        out["opa_rego"] = {
            "available": True,
            "check_strict_ms": chk_ms,
            "bench_test_count": len(ns_per_op_list),
            "median_ns_per_op": round(statistics.median(ns_per_op_list), 1) if ns_per_op_list else None,
            "mean_ns_per_op": round(statistics.fmean(ns_per_op_list), 1) if ns_per_op_list else None,
            "all_passed": (p_chk.returncode == 0 and p_bench.returncode == 0),
        }
    else:
        out["opa_rego"] = {"available": False}

    buf_bin = shutil.which("buf")
    if buf_bin:
        t0 = time.perf_counter_ns()
        p_buf = subprocess.run([buf_bin, "lint"], cwd=str(repo_root), capture_output=True, text=True)
        out["buf_cli"] = {
            "available": True,
            "returncode": p_buf.returncode,
            "lint_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 2),
        }
    else:
        out["buf_cli"] = {"available": False}

    return out


def print_single_run_summary(report: dict[str, Any]) -> None:
    st = report["static"]
    inv = report["security_invariants"]
    print(f"\n=== sigil-spec v{report['meta']['spec_version']} Benchmark Scorecard ===")
    print(
        f"Tracked files: {st['tracked_file_count']} | Uncompressed: {st['total_uncompressed_bytes']:,} B | "
        f"Deflate-9 ZIP: {st['compressed_zip_deflate9_bytes']:,} B"
    )
    print(
        f"Adversarial cases: {inv['adversarial_schema_cases']} schema + {inv['adversarial_crypto_semantic_cases']} crypto/semantic | "
        f"All suites green: {inv['all_subprocess_suites_green']} | Zero-touch verified: {inv['repo_untouched_verified']}"
    )
    if report["subprocess_scripts"]:
        print("\nSubprocess Suite Median Timings:")
        for k, v in report["subprocess_scripts"].items():
            print(f"  - {k:24s}: {v['median_ms']:9.2f} ms (rc={v['returncode']})")
    gates = report["inprocess_profile"]["ci_gates"]
    total_gate_ms = sum(g.get("median_ms", 0.0) for g in gates.values())
    top_gates = sorted(gates.items(), key=lambda kv: kv[1].get("median_ms", 0.0), reverse=True)[:6]
    print(f"\nTop 6 In-Process CI Gates (out of {total_gate_ms:,.2f} ms sum):")
    for gk, gv in top_gates:
        share = (gv.get("median_ms", 0.0) / max(total_gate_ms, 1e-6)) * 100.0
        print(f"  - {gk:48s}: {gv.get('median_ms', 0.0):8.2f} ms ({share:4.1f}%) | peak={gv.get('peak_tracemalloc_kib', 0.0):8.1f} KiB")


def print_comparison_markdown(before: dict[str, Any], after: dict[str, Any]) -> None:
    def _pct(b: float, a: float) -> str:
        if b == 0:
            return "n/a"
        delta = ((a - b) / b) * 100.0
        speedup = (b / a) if a > 0 else 0.0
        return f"{delta:+.1f}% ({speedup:.2f}x)"

    print("\n## Sigil-Spec Before vs. After Optimization Scorecard\n")
    print(f"- **Before Version / Merkle Root:** `{before['meta']['spec_version']}` (`{before['security_invariants']['bundle_merkle_root_sha256'][:16]}...`)")
    print(f"- **After Version / Merkle Root:** `{after['meta']['spec_version']}` (`{after['security_invariants']['bundle_merkle_root_sha256'][:16]}...`)")
    print(
        f"- **Security Suites Green & Zero-Touch Verified:** "
        f"Before=(`{before['security_invariants']['all_subprocess_suites_green']}`, `{before['security_invariants']['repo_untouched_verified']}`), "
        f"After=(`{after['security_invariants']['all_subprocess_suites_green']}`, `{after['security_invariants']['repo_untouched_verified']}`)\n"
    )

    print("| Metric | Before | After | Delta / Speedup |")
    print("| :--- | ---: | ---: | ---: |")

    bs, as_ = before["static"], after["static"]
    print(f"| Total Tracked Uncompressed Bytes | {bs['total_uncompressed_bytes']:,} B | {as_['total_uncompressed_bytes']:,} B | {_pct(bs['total_uncompressed_bytes'], as_['total_uncompressed_bytes'])} |")
    print(f"| Compressed Deflate-9 Archive Bytes | {bs['compressed_zip_deflate9_bytes']:,} B | {as_['compressed_zip_deflate9_bytes']:,} B | {_pct(bs['compressed_zip_deflate9_bytes'], as_['compressed_zip_deflate9_bytes'])} |")

    for kf in ["gen/rust/src/wire.rs", "gen/python/sigil_spec/v1/types.py", "gen/ts/src/sigil_v1.ts", "scripts/ci_verify.py"]:
        if kf in bs["key_artifacts"] and kf in as_["key_artifacts"]:
            b_sz = bs["key_artifacts"][kf]["bytes"]
            a_sz = as_["key_artifacts"][kf]["bytes"]
            print(f"| `{kf}` Size | {b_sz:,} B | {a_sz:,} B | {_pct(b_sz, a_sz)} |")

    for sk, label in [
        ("codegen_check", "`codegen.py --check` (median)"),
        ("zk_schema_lint", "`zk_schema_lint.py --check` (median)"),
        ("verify_spec", "`verify_spec.py` (median)"),
        ("ci_verify_all_15_gates", "`ci_verify.py` 15 Gates (median)"),
        ("test_mutations", "`test_mutations.py` (median)"),
        ("test_fuzz_properties", "`test_fuzz_properties.py` (median)"),
    ]:
        if sk in before.get("subprocess_scripts", {}) and sk in after.get("subprocess_scripts", {}):
            bm = before["subprocess_scripts"][sk]["median_ms"]
            am = after["subprocess_scripts"][sk]["median_ms"]
            print(f"| {label} | {bm:,.2f} ms | {am:,.2f} ms | {_pct(bm, am)} |")


def main() -> int:
    default_out = Path(tempfile.gettempdir()) / "sigil_spec_benchmark.json"
    parser = argparse.ArgumentParser(description="Deterministic read-only benchmark & delta harness for sigil-spec.")
    parser.add_argument("--repo", default=str(DEFAULT_REPO_ROOT), help="Path to sigil-spec repository root (defaults to parent of scripts/).")
    parser.add_argument("--out", default=str(default_out), help="Output JSON scorecard path (must live OUTSIDE --repo).")
    parser.add_argument("--repeats", type=int, default=3, help="Measured repeats per script/gate (default: 3).")
    parser.add_argument("--skip-subprocess", action="store_true", help="Skip cold subprocess suite timings for fast iterative profiling.")
    parser.add_argument("--compare", default=None, help="Optional baseline JSON path to print Before-vs-After Markdown delta table.")
    args = parser.parse_args()

    repo_root = Path(args.repo).resolve()
    out_path = Path(args.out).resolve()
    if out_path.is_relative_to(repo_root):
        print("[ERROR] --out path must live OUTSIDE --repo so SHA256SUMS and git status remain clean.", file=sys.stderr)
        return 2

    sys.path.insert(0, str(repo_root / "scripts"))
    sys.path.insert(0, str(repo_root / "gen" / "python"))

    import ci_verify  # type: ignore
    import codegen  # type: ignore
    import zk_schema_lint  # type: ignore
    import sigil_spec.v1.types as sigil_types  # type: ignore

    pyyaml_ver: str | None = None
    has_csafe = False
    try:
        import yaml  # type: ignore
        pyyaml_ver = getattr(yaml, "__version__", "installed")
        has_csafe = hasattr(yaml, "CSafeLoader")
    except ImportError:
        pass

    pre_count, pre_tree_sha = _snapshot_tree_fingerprint(repo_root, ci_verify.iter_tracked_files)
    manifest = json.loads((repo_root / "spec.manifest.json").read_text(encoding="utf-8"))
    lockfile = json.loads((repo_root / "codegen.lock.json").read_text(encoding="utf-8"))
    adv_doc = json.loads((repo_root / "tests" / "security" / "adversarial_vectors.json").read_text(encoding="utf-8"))

    tracked_files = ci_verify.iter_tracked_files(repo_root)
    print(f"[1/5] Measuring static footprint across {len(tracked_files)} tracked files (sigil-spec v{manifest['version']})...")
    static_metrics = collect_static_metrics(repo_root, tracked_files)

    if args.skip_subprocess:
        print("[2/5] Skipping cold subprocess scripts (--skip-subprocess enabled)...")
        subproc_metrics: dict[str, Any] = {}
    else:
        print(f"[2/5] Benchmarking cold subprocess verification scripts (repeats={args.repeats})...")
        subproc_metrics = collect_subprocess_script_timings(repo_root, repeats=args.repeats)

    print(f"[3/5] Profiling all 15 individual CI gates & 5-language codegen emitters in-process (repeats={args.repeats})...")
    inproc_metrics = collect_inprocess_gates_and_codegen(repo_root, ci_verify, codegen, repeats=args.repeats)

    print("[4/5] Running hot-path JCS, RFC 6962 Merkle, crypto, YAML & ZK-linter micro-benchmarks...")
    micro_metrics = collect_microbenchmarks(repo_root, ci_verify, zk_schema_lint, sigil_types)

    print("[5/5] Probing optional native compilers (cargo, node/tsc/solc, opa --bench, buf)...")
    native_metrics = collect_native_toolchain_benchmarks(repo_root)

    post_count, post_tree_sha = _snapshot_tree_fingerprint(repo_root, ci_verify.iter_tracked_files)
    untouched = (pre_count == post_count and pre_tree_sha == post_tree_sha)
    if not untouched:
        print("[ERROR] Tree fingerprint changed during benchmark! Check for stray temp files.", file=sys.stderr)
        return 1

    report = {
        "meta": {
            "spec_version": manifest["version"],
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "python_version": sys.version.split()[0],
            "pyyaml_version": pyyaml_ver,
            "pyyaml_csafeloader": has_csafe,
            "platform": platform.platform(),
            "machine": platform.machine(),
            "repeats": args.repeats,
        },
        "security_invariants": {
            "tracked_file_count": post_count,
            "tree_aggregate_sha256": post_tree_sha,
            "bundle_merkle_root_sha256": lockfile.get("bundle_merkle_root_sha256", ""),
            "sha256sums_digest": hashlib.sha256((repo_root / "SHA256SUMS").read_bytes()).hexdigest(),
            "adversarial_schema_cases": len(adv_doc.get("schema_rejection_cases", [])),
            "adversarial_crypto_semantic_cases": len(adv_doc.get("crypto_and_semantic_rejection_cases", {})),
            "all_subprocess_suites_green": all(v["returncode"] == 0 for v in subproc_metrics.values()),
            "all_15_gates_zero_errors": all(g.get("error_count") == 0 for g in inproc_metrics["ci_gates"].values()),
            "repo_untouched_verified": untouched,
        },
        "static": static_metrics,
        "subprocess_scripts": subproc_metrics,
        "inprocess_profile": inproc_metrics,
        "microbenchmarks": micro_metrics,
        "native_toolchains": native_metrics,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print_single_run_summary(report)
    print(f"\n[BENCHMARK OK] Saved JSON scorecard to {out_path} (repo verified untouched: {post_count} files).")

    if args.compare:
        before_doc = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        print_comparison_markdown(before_doc, report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
