import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const DEPLOY_SH = path.join(REPO_ROOT, "deploy.sh");
const SERVER_MJS = path.join(REPO_ROOT, "server.mjs");

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function httpRequest(port, { method = "GET", reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? (typeof body === "string" ? body : JSON.stringify(body)) : null;
    const reqHeaders = { ...headers };
    if (payload !== null && !reqHeaders["Content-Type"]) {
      reqHeaders["Content-Type"] = "application/json";
      reqHeaders["Content-Length"] = Buffer.byteLength(payload);
    }
    const req = http.request(
      { host: "127.0.0.1", port, method, path: reqPath, headers: reqHeaders, agent: false },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function waitForHealth(port, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await httpRequest(port, { reqPath: "/api/health" });
      if (res.status === 200 && res.json?.ok === true) return res.json;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Relay server did not report healthy on port ${port} within ${timeoutMs}ms`);
}

describe("deploy.sh safe drain-then-restart script", () => {
  it("exists, is executable, and passes bash syntax check", () => {
    assert.ok(fs.existsSync(DEPLOY_SH), "deploy.sh must exist");
    const stat = fs.statSync(DEPLOY_SH);
    assert.ok((stat.mode & 0o111) !== 0, "deploy.sh must be executable");
    execFileSync("bash", ["-n", DEPLOY_SH], { stdio: "pipe" });
  });

  it("enforces flock, pre-drain tests, drain/resume trap, docker container check, and targeted pm2 restart", () => {
    const script = fs.readFileSync(DEPLOY_SH, "utf8");
    assert.match(script, /flock\s+-n\s+9/);
    assert.match(script, /node\s+--test/);
    assert.match(script, /\/api\/drain/);
    assert.match(script, /trap\s+resume_drain_on_abort\s+EXIT\s+INT\s+TERM/);
    assert.match(script, /name=gigbotic-job-/);
    assert.match(script, /C_ACTIVE"\s*==\s*"0"\s*&&\s*"\$C_QUEUED"\s*==\s*"0"\s*&&\s*"\$DOCKER_ACTIVE"\s*==\s*"0"/);
    assert.match(script, /pm2\s+restart\s+"\$APP_NAME"\s+--update-env/);
    assert.doesNotMatch(script, /pm2\s+(restart|reload|delete)\s+all\b/);
    // Ensure parse_health_fields emits newline-terminated non-whitespace delimiters so
    // bash `read -r` under `set -e` never fails on EOF or collapses empty pid fields.
    assert.match(script, /join\("\|"\)\s*\+\s*"\\n"/);
    assert.match(script, /IFS='\|'\s+read\s+-r\s+H_OK\s+OLD_PID/);
  });
});

describe("server.mjs drain mode & operator health API", () => {
  let child = null;
  let tmpRoot = null;
  let port = 0;

  after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) {
      try { child.kill("SIGTERM"); } catch {}
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try { child.kill("SIGKILL"); } catch {}
          resolve();
        }, 3000);
        timer.unref?.();
        child.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    try { child?.stdout?.destroy(); } catch {}
    try { child?.stderr?.destroy(); } catch {}
    if (tmpRoot) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("exposes draining state on loopback /api/health, gates proxied /api/drain, toggles cleanly, and honors SIGUSR2", async () => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-relay-drain-test-"));
    const dataDir = path.join(tmpRoot, "data");
    const logsDir = path.join(tmpRoot, "logs");
    port = await getFreePort();

    child = spawn(process.execPath, [SERVER_MJS], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        UI_HOST: "127.0.0.1",
        UI_PORT: String(port),
        GIGBOTIC_DATA_DIR: dataDir,
        GIGBOTIC_JOB_LOGS_DIR: logsDir,
        GIGBOTIC_SANDBOX_DRIVER: "native",
        GIGBOTIC_CONSOLE_USER: "testadmin",
        GIGBOTIC_CONSOLE_PASSWORD: "TestPassword123!",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout?.resume();
    child.stderr?.resume();

    const initial = await waitForHealth(port);
    assert.equal(initial.ok, true);
    assert.equal(initial.pid, child.pid);
    assert.equal(initial.draining, false);
    assert.equal(initial.drainingSince, null);
    assert.equal(initial.activeRuns, 0);
    assert.equal(initial.queuedRuns, 0);
    assert.deepEqual(initial.activeJobIds, []);

    // Unauthenticated proxied traffic MUST be rejected on both /api/health and /api/drain
    const proxiedHealth = await httpRequest(port, {
      reqPath: "/api/health",
      headers: { "x-via-public-proxy": "1" },
    });
    assert.equal(proxiedHealth.status, 401);

    const proxiedDrain = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      headers: { "x-via-public-proxy": "1" },
      body: { draining: true },
    });
    assert.equal(proxiedDrain.status, 401);

    const forwardedDrain = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      headers: { "x-forwarded-for": "203.0.113.42" },
      body: { draining: true },
    });
    assert.equal(forwardedDrain.status, 401);

    // Ensure failed proxied requests did not flip draining state
    const afterRejected = await httpRequest(port, { reqPath: "/api/health" });
    assert.equal(afterRejected.status, 200);
    assert.equal(afterRejected.json.draining, false);

    // Direct loopback POST /api/drain enters drain mode cleanly
    const enterRes = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      body: { draining: true, reason: "unit-test" },
    });
    assert.equal(enterRes.status, 200);
    assert.equal(enterRes.json.ok, true);
    assert.equal(enterRes.json.draining, true);
    assert.equal(typeof enterRes.json.drainingSince, "string");
    assert.equal(enterRes.json.activeRuns, 0);
    assert.equal(enterRes.json.queuedRuns, 0);

    // Idempotent second drain call keeps original drainingSince
    const enterAgain = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      body: { draining: true },
    });
    assert.equal(enterAgain.status, 200);
    assert.equal(enterAgain.json.draining, true);
    assert.equal(enterAgain.json.drainingSince, enterRes.json.drainingSince);

    // Direct loopback POST /api/drain with draining: false resumes intake
    const resumeRes = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      body: { draining: false, reason: "unit-test-resume" },
    });
    assert.equal(resumeRes.status, 200);
    assert.equal(resumeRes.json.draining, false);
    assert.equal(resumeRes.json.drainingSince, null);

    // SIGUSR2 enters drain mode without killing the relay process
    child.kill("SIGUSR2");
    let sigHealth = null;
    for (let i = 0; i < 30; i += 1) {
      const r = await httpRequest(port, { reqPath: "/api/health" });
      if (r.status === 200 && r.json?.draining === true) {
        sigHealth = r.json;
        break;
      }
      await new Promise((res) => setTimeout(res, 100));
    }
    assert.ok(sigHealth, "SIGUSR2 should transition server into draining=true");
    assert.equal(sigHealth.pid, child.pid);
  });
});
