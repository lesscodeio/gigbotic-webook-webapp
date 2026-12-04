import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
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

function attemptWsUpgrade(port, { reqPath = "/ws", headers = {} }) {
  return new Promise((resolve, reject) => {
    const wsKey = crypto.randomBytes(16).toString("base64");
    const req = http.request({
      host: "127.0.0.1",
      port,
      path: reqPath,
      method: "GET",
      agent: false,
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": wsKey,
        ...headers,
      },
    });
    req.on("upgrade", (res, socket, head) => {
      let buf = head ? Buffer.from(head) : Buffer.alloc(0);
      const timer = setTimeout(() => {
        try { socket.destroy(); } catch {}
        resolve({ upgraded: true, status: 101, firstFrame: buf.toString("utf8") });
      }, 250);
      timer.unref?.();
      socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        clearTimeout(timer);
        try { socket.destroy(); } catch {}
        resolve({ upgraded: true, status: 101, firstFrame: buf.toString("utf8") });
      });
    });
    req.on("response", (res) => {
      res.resume();
      res.on("end", () => {
        resolve({ upgraded: false, status: res.statusCode, headers: res.headers });
      });
    });
    req.on("error", reject);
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
  throw new Error(`Relay server did not become healthy on port ${port}`);
}

describe("Managed Relay WebApp security hardening (/ws CSWSH Origin + 0600 log scrubbing)", () => {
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

  it("enforces strict same-origin Origin validation on /ws and scrubs runner output + writes 0600 logs", async () => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-relay-sec-test-"));
    const fakeHome = path.join(tmpRoot, "home");
    const fakeBinDir = path.join(fakeHome, ".local", "bin");
    const dataDir = path.join(tmpRoot, "data");
    const logsDir = path.join(tmpRoot, "logs");
    fs.mkdirSync(fakeBinDir, { recursive: true });
    fs.mkdirSync(path.join(fakeHome, ".codex"), { recursive: true });
    fs.writeFileSync(path.join(fakeHome, ".codex", "auth.json"), "{}", "utf8");

    const leakedMcp = "bw_job_secret_leaked_1234567890";
    const leakedProxy = "http://job:proxysecret9876543210@172.30.0.1:3455";
    const leakedBearer = "Bearer supersecrettoken9876543210";
    const leakedMeta = "EAA1234567890abcdefghijklmnopqrstuvwxyz";

    // Fake codex executable that prints secrets to stdout and stderr
    const fakeCodexPath = path.join(fakeBinDir, "codex");
    fs.writeFileSync(
      fakeCodexPath,
      `#!/bin/sh
echo "STDOUT_MCP=${leakedMcp}"
echo "STDOUT_PROXY=${leakedProxy}"
echo "STDOUT_AUTH=${leakedBearer}"
echo "STDERR_META=${leakedMeta}" >&2
exit 0
`,
      { encoding: "utf8", mode: 0o755 }
    );

    port = await getFreePort();
    child = spawn(process.execPath, [SERVER_MJS], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        HOME: fakeHome,
        UI_HOST: "127.0.0.1",
        UI_PORT: String(port),
        GIGBOTIC_DATA_DIR: dataDir,
        GIGBOTIC_JOB_LOGS_DIR: logsDir,
        GIGBOTIC_SANDBOX_DRIVER: "native",
        GIGBOTIC_CONSOLE_USER: "secadmin",
        GIGBOTIC_CONSOLE_PASSWORD: "SecPassword123!",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout?.resume();
    child.stderr?.resume();

    await waitForHealth(port);

    // Authenticate to obtain session cookie
    const loginRes = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/auth/login",
      body: { username: "secadmin", password: "SecPassword123!" },
    });
    assert.equal(loginRes.status, 200);
    const setCookies = loginRes.headers["set-cookie"] || [];
    const sessionCookie = setCookies.map((c) => c.split(";")[0]).join("; ");
    assert.ok(sessionCookie.includes("="), "Expected session cookie on login");

    // 1. /ws MUST reject missing Origin, evil Origin, Origin: null, and Sec-Fetch-Site: cross-site even when authenticated
    const noOrigin = await attemptWsUpgrade(port, {
      headers: { Cookie: sessionCookie },
    });
    assert.equal(noOrigin.upgraded, false);
    assert.equal(noOrigin.status, 403);

    const evilOrigin = await attemptWsUpgrade(port, {
      headers: { Cookie: sessionCookie, Origin: "https://evil.example" },
    });
    assert.equal(evilOrigin.upgraded, false);
    assert.equal(evilOrigin.status, 403);

    const nullOrigin = await attemptWsUpgrade(port, {
      headers: { Cookie: sessionCookie, Origin: "null" },
    });
    assert.equal(nullOrigin.upgraded, false);
    assert.equal(nullOrigin.status, 403);

    const crossSite = await attemptWsUpgrade(port, {
      headers: {
        Cookie: sessionCookie,
        Origin: `http://127.0.0.1:${port}`,
        "Sec-Fetch-Site": "cross-site",
      },
    });
    assert.equal(crossSite.upgraded, false);
    assert.equal(crossSite.status, 403);

    // Unauthenticated same-origin must still get 401
    const unauthSameOrigin = await attemptWsUpgrade(port, {
      headers: { Origin: `http://127.0.0.1:${port}` },
    });
    assert.equal(unauthSameOrigin.upgraded, false);
    assert.equal(unauthSameOrigin.status, 401);

    // Authenticated same-origin MUST succeed with 101
    const okWs = await attemptWsUpgrade(port, {
      headers: { Cookie: sessionCookie, Origin: `http://127.0.0.1:${port}` },
    });
    assert.equal(okWs.upgraded, true);
    assert.equal(okWs.status, 101);

    // 1b. POST /api/drain MUST reject cross-origin simple POSTs (CSRF DoS protection) while allowing curl (no Origin)
    const csrfDrainEvil = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      headers: {
        Origin: "https://evil.example",
        "Content-Type": "text/plain",
      },
      body: JSON.stringify({ draining: true, reason: "csrf" }),
    });
    assert.equal(csrfDrainEvil.status, 403);

    const csrfDrainNull = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      headers: {
        Origin: "null",
        "Content-Type": "text/plain",
      },
      body: JSON.stringify({ draining: true }),
    });
    assert.equal(csrfDrainNull.status, 403);

    const csrfDrainCrossSite = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      headers: {
        "Sec-Fetch-Site": "cross-site",
        "Content-Type": "text/plain",
      },
      body: JSON.stringify({ draining: true }),
    });
    assert.equal(csrfDrainCrossSite.status, 403);

    const healthAfterCsrfDrain = await httpRequest(port, { reqPath: "/api/health" });
    assert.equal(healthAfterCsrfDrain.status, 200);
    assert.equal(healthAfterCsrfDrain.json.draining, false, "Cross-origin /api/drain must not flip draining state");

    // Direct loopback curl (no Origin) still works
    const curlDrainEnter = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      body: { draining: true, reason: "curl-operator" },
    });
    assert.equal(curlDrainEnter.status, 200);
    assert.equal(curlDrainEnter.json.draining, true);

    const curlDrainExit = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/drain",
      body: { draining: false, reason: "curl-resume" },
    });
    assert.equal(curlDrainExit.status, 200);
    assert.equal(curlDrainExit.json.draining, false);

    // 2. Create a disabled webhook and trigger test-cli to verify log scrubbing & 0600 file permissions
    const createRes = await httpRequest(port, {
      method: "POST",
      reqPath: "/api/webhooks",
      headers: { Cookie: sessionCookie, Origin: `http://127.0.0.1:${port}` },
      body: {
        name: "Scrub Test Agent",
        enabled: false,
        engine: "codex",
        relayUrl: "wss://webhook.gigbotic.com/ws/ch_test123",
        relayToken: "rly_test_token_1234567890",
        webhookId: "wh_test_123",
        webhookSecret: "whsec_test_secret_1234567890",
      },
    });
    assert.equal(createRes.status, 201);
    const whId = createRes.json.webhook.id;

    const testRunRes = await httpRequest(port, {
      method: "POST",
      reqPath: `/api/webhooks/${whId}/test-cli`,
      headers: { Cookie: sessionCookie, Origin: `http://127.0.0.1:${port}` },
      body: {},
    });
    assert.equal(testRunRes.status, 202);
    const deliveryId = testRunRes.json.deliveryId;

    // Wait for fake codex run to finish
    let logText = "";
    for (let i = 0; i < 40; i += 1) {
      const outRes = await httpRequest(port, {
        reqPath: `/api/runs/${deliveryId}/output`,
        headers: { Cookie: sessionCookie },
      });
      if (outRes.status === 200 && outRes.json?.text?.includes("Exited code=0")) {
        logText = outRes.json.text;
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(logText.includes("Exited code=0"), `Expected fake codex run to complete, got: ${logText}`);

    // Assert zero secret values in API output
    for (const secret of [leakedMcp, "proxysecret9876543210", "supersecrettoken9876543210", leakedMeta]) {
      assert.equal(logText.includes(secret), false, `API run output must not contain secret: ${secret}`);
    }
    assert.ok(logText.includes("[REDACTED_MCP_TOKEN]"));
    assert.ok(logText.includes("http://job:[REDACTED]@172.30.0.1:3455"));
    assert.ok(logText.includes("Bearer [REDACTED]"));
    assert.ok(logText.includes("[REDACTED_OAUTH_TOKEN]"));

    // Assert log file on disk has 0600 mode and zero secret values
    const logFiles = fs.readdirSync(logsDir).filter((f) => f.endsWith(".log"));
    assert.equal(logFiles.length, 1);
    const fullLogPath = path.join(logsDir, logFiles[0]);
    const diskLog = fs.readFileSync(fullLogPath, "utf8");
    for (const secret of [leakedMcp, "proxysecret9876543210", "supersecrettoken9876543210", leakedMeta]) {
      assert.equal(diskLog.includes(secret), false, `Disk log must not contain secret: ${secret}`);
    }
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(fullLogPath).mode & 0o777, 0o600, "Job log file must be 0600");
    }
  });
});
