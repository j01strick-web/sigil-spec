// SPDX-License-Identifier: Apache-2.0
// Compiles gen/ts under TypeScript strict mode, executes a live Node.js V8 vs. Python RFC 8785 JCS
// differential SHA-256 parity test (PEN-02), and compiles gen/solidity/*.sol under solc 0.8.28 (AUD-06).

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(
  process.env.NODE_PATH ? path.join(process.env.NODE_PATH, "_noop.js") : import.meta.url
);
const ts = require("typescript");
let compileSolidityStandardJson;
try {
  const solc = require("solc");
  compileSolidityStandardJson = (jsonStr) => solc.compile(jsonStr);
} catch {
  const soljson = require("solc/soljson.js");
  const arity = typeof soljson._solidity_compile === "function" ? soljson._solidity_compile.length : 3;
  if (arity === 2) {
    const rawCompile2 = soljson.cwrap("solidity_compile", "string", ["string", "number"]);
    compileSolidityStandardJson = (jsonStr) => rawCompile2(jsonStr, 0);
  } else {
    const rawCompile3 = soljson.cwrap("solidity_compile", "string", ["string", "number", "number"]);
    compileSolidityStandardJson = (jsonStr) => rawCompile3(jsonStr, 0, 0);
  }
}

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// 1. TypeScript strict typecheck (tsc --noEmit)
const tsconfigPath = path.join(repoRoot, "gen", "ts", "tsconfig.json");
const configFile = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
if (configFile.error) {
  throw new Error(ts.flattenDiagnosticMessageText(configFile.error.messageText, "\n"));
}
const parsed = ts.parseJsonConfigFileContent(configFile.config, ts.sys, path.dirname(tsconfigPath));
const program = ts.createProgram(parsed.fileNames, { ...parsed.options, noEmit: true });
const diagnostics = ts.getPreEmitDiagnostics(program);
if (diagnostics.length > 0) {
  for (const d of diagnostics) {
    const msg = ts.flattenDiagnosticMessageText(d.messageText, "\n");
    const loc =
      d.file && d.start !== undefined
        ? `${d.file.fileName}:${d.file.getLineAndCharacterOfPosition(d.start).line + 1}`
        : "tsc";
    console.error(`[TSC ERROR] ${loc} -> ${msg}`);
  }
  process.exit(1);
}
console.log(`[TSC OK] Type-checked ${parsed.fileNames.length} TypeScript file(s) under strict ES2022 mode.`);

// 2. Live Node.js V8 vs. Python RFC 8785 (JCS) Differential SHA-256 Parity Gate (PEN-02)
const tsSrc = fs.readFileSync(path.join(repoRoot, "gen", "ts", "src", "sigil_v1.ts"), "utf8");
const transpiled = ts.transpileModule(tsSrc, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
});
const cjsExports = {};
const cjsModule = { exports: cjsExports };
vm.runInNewContext(transpiled.outputText, { exports: cjsExports, module: cjsModule, BigInt, JSON, Object, Array, Number, Math, Date, Map, Set, RegExp, Uint8Array, RangeError, TypeError });
const { jcsCanonicalize } = cjsModule.exports;

const stdVecs = JSON.parse(
  fs.readFileSync(path.join(repoRoot, "tests", "conformance", "spec_v031_standards_crypto_vectors.json"), "utf8")
);
const jcsVec = stdVecs.rfc8785_jcs_vector;
const nodeJcsOut = jcsCanonicalize(jcsVec.unnormalized_input);
const nodeJcsSha = crypto.createHash("sha256").update(Buffer.from(nodeJcsOut, "utf8")).digest("hex");
if (nodeJcsOut !== jcsVec.expected_jcs_utf8 || nodeJcsSha !== jcsVec.expected_jcs_sha256) {
  console.error("[JCS DIFFERENTIAL FAIL] Node.js V8 vs Python JCS mismatch:", {
    nodeJcsOut,
    expected: jcsVec.expected_jcs_utf8,
  });
  process.exit(1);
}
// Verify lone UTF-16 surrogate throws RangeError in TypeScript/Node.js
let loneRejected = false;
try {
  jcsCanonicalize({ bad: "lone\uD800surrogate" });
} catch {
  loneRejected = true;
}
if (!loneRejected) {
  console.error("[JCS SURROGATE FAIL] Lone UTF-16 surrogate was not rejected by TS jcsCanonicalize");
  process.exit(1);
}
const { isCanonicalP256LowSHex, isCanonicalEd25519Hex, isValidEd25519PublicKeyHex, isValidP256PublicKeyPoint, canonicalizeF64, assertSafeUint64, rfc6962MerkleRoot } = cjsModule.exports;
const p256V = stdVecs.eip7951_p256verify_vector;
const edV = stdVecs.rfc8032_ed25519_vector;
if (!isCanonicalP256LowSHex(p256V.signature_64_hex) || isCanonicalP256LowSHex(p256V.signature_64_hex + "\n")) {
  console.error("[TS CRYPTO FAIL] isCanonicalP256LowSHex parity failed");
  process.exit(1);
}
if (!isCanonicalEd25519Hex(edV.signature_64_hex) || isCanonicalEd25519Hex("33".repeat(32) + "ff".repeat(32))) {
  console.error("[TS CRYPTO FAIL] isCanonicalEd25519Hex parity failed");
  process.exit(1);
}
if (
  !isValidEd25519PublicKeyHex(edV.public_key.ed25519_pk_hex) ||
  isValidEd25519PublicKeyHex("01" + "00".repeat(31)) ||
  isValidEd25519PublicKeyHex("ed" + "ff".repeat(30) + "7f")
) {
  console.error("[TS CRYPTO FAIL] isValidEd25519PublicKeyHex small-order torsion or non-canonical y check failed (RT5-06)");
  process.exit(1);
}
if (!isValidP256PublicKeyPoint(p256V.public_key.p256_qx_hex, p256V.public_key.p256_qy_hex) || isValidP256PublicKeyPoint("00".repeat(32), "00".repeat(32))) {
  console.error("[TS CRYPTO FAIL] isValidP256PublicKeyPoint parity failed");
  process.exit(1);
}
if (!Object.is(canonicalizeF64(-0), 0)) {
  console.error("[TS CRYPTO FAIL] canonicalizeF64(-0) did not normalize to +0");
  process.exit(1);
}
let deepObj = 1;
for (let i = 0; i < 80; i++) deepObj = [deepObj];
let depthRejected = false;
try { jcsCanonicalize(deepObj); } catch { depthRejected = true; }
if (!depthRejected) {
  console.error("[TS DEPTH FAIL] jcsCanonicalize did not reject depth > 64");
  process.exit(1);
}
if (jcsCanonicalize({ seq: 42n }) !== '{"seq":42}' || assertSafeUint64(9007199254740991) !== 9007199254740991) {
  console.error("[TS SAFE-INT FAIL] Valid 53-bit BigInt / SafeUint64 check failed");
  process.exit(1);
}
let unsafeBigIntRejected = false;
try { jcsCanonicalize({ seq: 9007199254740992n }); } catch { unsafeBigIntRejected = true; }
let unsafeUint64Rejected = false;
try { assertSafeUint64(9007199254740992); } catch { unsafeUint64Rejected = true; }
if (!unsafeBigIntRejected || !unsafeUint64Rejected) {
  console.error("[TS SAFE-INT FAIL] BigInt > 2^53-1 or unsafe SafeUint64 was not rejected (RT-09)");
  process.exit(1);
}
const sparseArr = [1]; sparseArr[2] = 3;
for (const badVal of [new Date(), new Map([["a", 1]]), new Set([1]), new RegExp("x"), new Uint8Array([1, 2]), { a: undefined }, sparseArr, [1, undefined]]) {
  let protoRejected = false;
  try { jcsCanonicalize(badVal); } catch (err) { protoRejected = err instanceof TypeError; }
  if (!protoRejected) {
    console.error("[TS JCS PROTO FAIL] Non-plain object or undefined property was not rejected with TypeError (RT2-08):", badVal);
    process.exit(1);
  }
}
const sha256U8 = (u8) => new Uint8Array(crypto.createHash("sha256").update(u8).digest());
const enc = (s) => new Uint8Array(Buffer.from(s, "binary"));
const m3RootHex = Buffer.from(
  rfc6962MerkleRoot([enc("A"), enc("B"), enc("C")], enc("SIGIL:V1:VAULT_LEAF\x00"), enc("SIGIL:V1:VAULT_NODE\x01"), sha256U8)
).toString("hex");
const m4RootHex = Buffer.from(
  rfc6962MerkleRoot([enc("A"), enc("B"), enc("C"), enc("C")], enc("SIGIL:V1:VAULT_LEAF\x00"), enc("SIGIL:V1:VAULT_NODE\x01"), sha256U8)
).toString("hex");
if (m3RootHex !== "02d6b718a6b54896cd42db2dfe14c671bd61b6a2ad36be40948f26d6195238ac" || m3RootHex === m4RootHex) {
  console.error("[TS MERKLE FAIL] rfc6962MerkleRoot V8 vs Python parity failed:", { m3RootHex, m4RootHex });
  process.exit(1);
}
console.log(`[JCS + CRYPTO + MERKLE PARITY OK] Node.js V8 and Python JCS (${nodeJcsSha.slice(0, 16)}...), P-256/Ed25519 & RFC 6962 Merkle matched.`);

// 2B. BP-68: Cross-Engine Node.js V8 Regex Compilation & Offline Schema Catalog Verification
const schemaCat = JSON.parse(fs.readFileSync(path.join(repoRoot, "schemas", "schema_catalog.json"), "utf8"));
let compiledPatterns = 0;
for (const [sid, meta] of Object.entries(schemaCat.schemas_by_id)) {
  const rawBuf = fs.readFileSync(path.join(repoRoot, meta.relative_path));
  const actualSha = crypto.createHash("sha256").update(rawBuf).digest("hex");
  if (actualSha !== meta.sha256) {
    console.error(`[SCHEMA CATALOG FAIL] SHA-256 drift on ${sid} (${meta.relative_path})`);
    process.exit(1);
  }
  const sObj = JSON.parse(rawBuf.toString("utf8"));
  const walkPat = (node) => {
    if (Array.isArray(node)) { node.forEach(walkPat); return; }
    if (node && typeof node === "object") {
      if (typeof node.pattern === "string") {
        new RegExp(node.pattern, "u");
        compiledPatterns++;
      }
      for (const v of Object.values(node)) walkPat(v);
    }
  };
  walkPat(sObj);
}
console.log(`[SCHEMA CATALOG + V8 REGEX PARITY OK] Verified ${schemaCat.schema_count} schemas & ${compiledPatterns} Unicode-safe regexes.`);

// 3. Solidity ^0.8.24 compilation check across all gen/solidity/*.sol files
const solDir = path.join(repoRoot, "gen", "solidity");
const solFiles = fs.readdirSync(solDir).filter((f) => f.endsWith(".sol")).sort();
const sources = {};
for (const fn of solFiles) {
  sources[fn] = { content: fs.readFileSync(path.join(solDir, fn), "utf8") };
}

const input = {
  language: "Solidity",
  sources,
  settings: {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: { "*": { "*": ["abi"] } },
  },
};

const output = JSON.parse(compileSolidityStandardJson(JSON.stringify(input)));
const issues = output.errors || [];
if (issues.length > 0) {
  for (const err of issues) {
    console.error(`[SOLC ${err.severity.toUpperCase()}] ${err.formattedMessage}`);
  }
  process.exit(1);
}
console.log(`[SOLC OK] Compiled ${solFiles.length} Solidity file(s) cleanly with zero warnings.`);
