// Builds a self-contained, static demo into docs/ for GitHub Pages (project site at /<repo>/).
// Asset URLs are RELATIVE (assets/...) so they resolve under the project sub-path. The sample
// snapshots are copied next to the JS and fetched when a company is opened, so docs/ needs no backend.
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync, rmSync, readFileSync, copyFileSync, readdirSync } from "node:fs";
import { basename, resolve } from "node:path";

// docs/ for GitHub Pages; the browser tests build into e2e/.demo instead (DEMO_OUT) so the tracked docs/ stays untouched
const OUT = resolve(process.env.DEMO_OUT ?? "../docs");

rmSync(OUT, { recursive: true, force: true });
mkdirSync(`${OUT}/assets`, { recursive: true });

const result = await build({
  entryPoints: ["src/main-demo.tsx"],
  bundle: true,
  minify: true,
  sourcemap: false,
  format: "esm",
  target: ["es2020"],
  outdir: `${OUT}/assets`,
  entryNames: "app-[hash]",
  metafile: true,
  define: { "process.env.NODE_ENV": '"production"' },
  jsx: "automatic",
  loader: { ".svg": "text", ".json": "json" },
});

const jsName = basename(Object.keys(result.metafile.outputs).find((f) => f.endsWith(".js")));
const css = Buffer.concat([readFileSync("src/styles.css"), readFileSync("src/designs.css"), readFileSync("src/layouts.css")]);   // the base theme + the colour skins (#177) + the layouts (#181)
const cssName = `app-${createHash("sha256").update(css).digest("hex").slice(0, 8).toUpperCase()}.css`;
writeFileSync(`${OUT}/assets/${cssName}`, css);
writeFileSync(
  `${OUT}/assets/favicon.svg`,
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="5" fill="#2f5bea"/><g transform="translate(1.2 1.2) scale(0.9)" color="#fff"><circle cx="10.5" cy="13.5" r="7" fill="none" stroke="currentColor" stroke-width="2.6" stroke-dasharray="33 11" stroke-dashoffset="-2.5" stroke-linecap="round"/><circle cx="19.6" cy="4.6" r="2.7" fill="currentColor"/></g></svg>`
);
// the sample data is fetched, not bundled: the acme.com snapshot and one file per invented company (#185)
mkdirSync(`${OUT}/assets/companies`, { recursive: true });
copyFileSync("src/demo_snapshot.json", `${OUT}/assets/demo_snapshot.json`);
for (const f of readdirSync("src/demo_companies")) copyFileSync(`src/demo_companies/${f}`, `${OUT}/assets/companies/${f}`);
// .nojekyll so GitHub Pages serves the assets/ folder verbatim
writeFileSync(`${OUT}/.nojekyll`, "");
writeFileSync(
  `${OUT}/index.html`,
  `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Outsider ASM — Demo (sample data)</title>
<meta name="description" content="Sample snapshot of an Outsider ASM external attack-surface scan.">
<link rel="icon" type="image/svg+xml" href="assets/favicon.svg">
<link rel="stylesheet" href="assets/${cssName}">
<script type="module" src="assets/${jsName}"></script>
</head>
<body><div id="root"></div></body>
</html>
`
);
console.log(`built docs/ (${jsName}, ${cssName})`);
