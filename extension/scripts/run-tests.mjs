// Bundles tests/**/*.test.ts with esbuild (already a dependency) and runs them with node:test.
// No extra test framework: the logic under test is pure TypeScript with no Chrome globals.
import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, ".test-build");
const tests = readdirSync(join(root, "tests")).filter((f) => f.endsWith(".test.ts"));
if (tests.length === 0) {
  console.error("no tests found in extension/tests");
  process.exit(1);
}

rmSync(out, { recursive: true, force: true });
await build({
  entryPoints: tests.map((f) => join(root, "tests", f)),
  outdir: out,
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node20",
  outExtension: { ".js": ".mjs" },
  sourcemap: "inline",
  logLevel: "warning",
});

const result = spawnSync(
  process.execPath,
  ["--test", "--enable-source-maps", ...tests.map((f) => join(out, f.replace(/\.ts$/, ".mjs")))],
  { stdio: "inherit", cwd: root },
);
rmSync(out, { recursive: true, force: true });
process.exit(result.status ?? 1);
