// Builds the static public demo into e2e/.demo and serves it with no backend (GitHub Pages' situation), for the demo-site tests.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, ".demo");
const port = Number(process.env.ASM_E2E_DEMO_PORT || "8491");
execFileSync("node", ["build-demo.mjs"], { cwd: join(here, ".."), env: { ...process.env, DEMO_OUT: out }, stdio: "inherit" });

const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml" };
createServer((req, res) => {
  let p = normalize(decodeURIComponent(new URL(req.url, "http://x").pathname)).replace(/^([/\\]\.\.)+/, "");
  if (p.endsWith("/")) p += "index.html";
  try {
    res.writeHead(200, { "content-type": TYPES[extname(p)] || "application/octet-stream" });
    res.end(readFileSync(join(out, p)));
  } catch {
    res.writeHead(404).end("not found");
  }
}).listen(port, "127.0.0.1", () => console.log(`demo on http://127.0.0.1:${port}`));
