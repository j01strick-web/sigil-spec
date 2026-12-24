// SPDX-License-Identifier: Apache-2.0
// Compiles gen/ts under TypeScript strict mode and gen/solidity/*.sol under solc 0.8.28 with zero warnings (AUD-06).

import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(
  process.env.NODE_PATH ? path.join(process.env.NODE_PATH, "_noop.js") : import.meta.url
);
const ts = require("typescript");
const solc = require("solc");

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

// 2. Solidity ^0.8.24 compilation check across all gen/solidity/*.sol files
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

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const issues = output.errors || [];
if (issues.length > 0) {
  for (const err of issues) {
    console.error(`[SOLC ${err.severity.toUpperCase()}] ${err.formattedMessage}`);
  }
  process.exit(1);
}
console.log(`[SOLC OK] Compiled ${solFiles.length} Solidity file(s) cleanly with zero warnings.`);
