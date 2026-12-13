// Starts the real app for the Playwright suite against a throwaway, synthetic database:
// seed acme.com (tools/seed_demo_db.py) -> mint an access token -> serve the built frontend with uvicorn.
// Everything lives in frontend/e2e/.tmp (git-ignored) and binds to 127.0.0.1 only; no scan traffic is ever sent.
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, "..", "..");
const tmp = join(here, ".tmp");
const python = process.env.ASM_E2E_PYTHON || "python3";
const port = process.env.ASM_E2E_PORT || "8490";

rmSync(tmp, { recursive: true, force: true });
mkdirSync(join(tmp, "secrets"), { recursive: true });
const env = {
  ...process.env,
  PYTHONPATH: join(repo, "backend"),
  ASM_DATA_DIR: join(tmp, "data"),
  ASM_SECRETS_DIR: join(tmp, "secrets"),
  ASM_STATIC_DIR: join(repo, "frontend", "dist"),
};
const py = (args) => execFileSync(python, args, { cwd: repo, env, encoding: "utf8" });

py(["tools/seed_demo_db.py", "--out", env.ASM_DATA_DIR, "--only", "acme"]);   // the app tests need just acme.com; the static demo has its own server (demo-server.mjs)
// fixture for the Run page "authorisation blocked" test (#62): the oldest scan's approval has expired
py(["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); "
  + "c.execute(\"UPDATE authorisations SET valid_until='2020-01-01' WHERE scan_id='acme000000000001'\"); c.commit()",
  join(env.ASM_DATA_DIR, "asm.db")]);
const token = /^\s+(\S+)\s*$/m.exec(py(["-m", "asm", "reset-token"]))?.[1];
if (!token) throw new Error("couldn't read the access token from `python -m asm reset-token`");
writeFileSync(join(tmp, "token"), token);

const uvicorn = ["asm.app:create_app", "--factory", "--host", "127.0.0.1", "--port", port, "--log-level", "warning"];
// ASM_E2E_FROZEN_NOW (set by e2e/visual.sh): the server's clock starts at that instant, so ages and scores never drift
const frozen = process.env.ASM_E2E_FROZEN_NOW;
const serve = frozen
  ? ["-c", "import runpy, sys, time_machine; time_machine.travel(sys.argv[1]).start(); sys.argv = ['uvicorn', *sys.argv[2:]]; "
    + "runpy.run_module('uvicorn', run_name='__main__')", frozen, ...uvicorn]
  : ["-m", "uvicorn", ...uvicorn];
const server = spawn(python, serve, { cwd: repo, env, stdio: "inherit" });
const stop = () => server.kill("SIGTERM");
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
server.on("exit", (code) => process.exit(code ?? 0));
