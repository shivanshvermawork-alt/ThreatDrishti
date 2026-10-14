// Build script: bundles TypeScript with esbuild and assembles the unpacked extension in dist/.
//
//   npm run build        typecheck + bundle
//   npm run build:fast   bundle only
//   npm run watch        rebuild on change
//
// Load extension/dist via chrome://extensions -> "Load unpacked".

import { build, context } from "esbuild";
import { cp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const dist = join(root, "dist");
const watch = process.argv.includes("--watch");

const esbuildOptions = {
  entryPoints: {
    background: join(root, "src/background.ts"),
    sidepanel: join(root, "src/sidepanel/index.ts"),
  },
  outdir: dist,
  bundle: true,
  format: "iife", // plain scripts: works for both the service worker and the side-panel page
  target: "chrome116",
  platform: "browser",
  sourcemap: true,
  minify: false,
  legalComments: "none",
  logLevel: "info",
};

/** Copy public/ and manifest.json into dist/, stripping "_comment*" keys from the manifest. */
async function copyStatic() {
  await mkdir(dist, { recursive: true });
  for (const entry of await readdir(join(root, "public"))) {
    await cp(join(root, "public", entry), join(dist, entry), { recursive: true });
  }
  const manifest = JSON.parse(await readFile(join(root, "manifest.json"), "utf8"));
  for (const key of Object.keys(manifest)) {
    if (key.startsWith("_comment")) delete manifest[key];
  }
  await writeFile(join(dist, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
}

if (!watch) await rm(dist, { recursive: true, force: true });
await copyStatic();

if (watch) {
  const ctx = await context(esbuildOptions);
  await ctx.watch();
  console.log("watching src/ ... (re-run `npm run build:fast` after editing public/ or manifest.json)");
} else {
  await build(esbuildOptions);
  console.log("built extension/dist");
}
