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
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function buildEncryptedWebhookV2({
  secret,
  webhookId,
  deliveryId,
  timestamp = Math.floor(Date.now() / 1000),
  payload = {},
}) {
  const notification = {
    id: deliveryId,
    webhookId,
    event: "job.queued",
    mcpEndpoint: "https://gigbotic.com/mcp",
    agent: { id: "agt_slots_001", name: "Atlas Operator" },
    job: { id: "job_slots_001", title: "Ship quarterly growth report" },
    wakeupPrompt: "Execute test job",
    ...payload,
  };

  const iv = crypto.randomBytes(12);
  const key = Buffer.from(
    crypto.hkdfSync("sha256", secret, "", "gigbotic:webhook:v2:encryption", 32)
  );
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(`gigbotic:webhook:v2:${webhookId}:${deliveryId}`, "utf8"));
  const encrypted = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(notification), "utf8")),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  const envelope = {
    version: 2,
    algorithm: "aes-256-gcm",
    id: deliveryId,
    webhookId,
    iv: iv.toString("base64url"),
    ciphertext: encrypted.toString("base64url"),
    tag: tag.toString("base64url"),
  };
  const rawBody = JSON.stringify(envelope);
  const sig = crypto
    .createHmac("sha256", secret)
    .update(`${timestamp}.${rawBody}`, "utf8")
    .digest("hex");

  return {
    deliveryId,
    rawBody,
    headers: {
      "content-type": "application/json",
      "x-gigbotic-signature": `t=${timestamp},v1=${sig}`,
      "x-gigbotic-delivery-id": deliveryId,
    },
  };
}

function encodeServerWsTextFrame(obj) {
  const payload = Buffer.from(typeof obj === "string" ? obj : JSON.stringify(obj), "utf8");
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x81, len]);
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function createMockRelayServer({ expectedToken }) {
  const receivedFrames = [];
  const sockets = new Set();

  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
  });

  server.on("upgrade", (req, socket) => {
    if (req.headers.authorization !== `Bearer ${expectedToken}`) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      socket.destroy();
      return;
    }
    const key = req.headers["sec-websocket-key"];
    const accept = crypto.createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "\r\n",
      ].join("\r\n")
    );
    sockets.add(socket);

    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
      while (buf.length >= 2) {
        const b0 = buf[0];
        const b1 = buf[1];
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          off = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < off + maskLen + len) return;
        const mask = masked ? buf.subarray(off, off + 4) : null;
        off += maskLen;
        const payload = Buffer.from(buf.subarray(off, off + len));
        buf = buf.subarray(off + len);
        if (mask) {
          for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i & 3];
        }
        if (opcode === 0x08) {
          sockets.delete(socket);
          socket.end();
          return;
        }
        if (opcode === 0x01) {
          try {
            receivedFrames.push(JSON.parse(payload.toString("utf8")));
          } catch {}
        }
      }
    });

    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => sockets.delete(socket));
    socket.on("end", () => sockets.delete(socket));

    socket.write(
      encodeServerWsTextFrame({
        type: "connected",
        ok: true,
        serverTimeMs: Date.now(),
        protocolVersion: 2,
      })
    );
  });

  return {
    receivedFrames,
    sendToRunner(obj) {
      const frame = encodeServerWsTextFrame(obj);
      for (const s of sockets) {
        if (!s.destroyed && s.writable) s.write(frame);
      }
    },
    async listen() {
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      return server.address().port;
    },
    async close() {
      for (const s of sockets) {
        try { s.destroy(); } catch {}
      }
      sockets.clear();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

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

function httpJson(port, reqPath, { method = "GET", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? JSON.stringify(body) : null;
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path: reqPath,
        method,
        agent: false,
        headers: {
          ...(payload
            ? {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(payload),
              }
            : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, headers: res.headers, json, text });
        });
      }
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function connectUiWs(port, cookie) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString("base64");
    const messages = [];
    const req = http.request({
      host: "127.0.0.1",
      port,
      path: "/ws",
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": key,
        Origin: `http://127.0.0.1:${port}`,
        Cookie: cookie,
      },
    });

    req.on("upgrade", (_res, socket, head) => {
      let buf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);

      const parseFrames = () => {
        while (buf.length >= 2) {
          const b0 = buf[0];
          const b1 = buf[1];
          const opcode = b0 & 0x0f;
          const masked = (b1 & 0x80) !== 0;
          let len = b1 & 0x7f;
          let off = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            off = 4;
          } else if (len === 127) {
            if (buf.length < 10) return;
            len = Number(buf.readBigUInt64BE(2));
            off = 10;
          }
          const maskLen = masked ? 4 : 0;
          if (buf.length < off + maskLen + len) return;
          const payload = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
          buf = buf.subarray(off + maskLen + len);
          if (opcode === 0x01) {
            try {
              messages.push(JSON.parse(payload.toString("utf8")));
            } catch {}
          }
        }
      };

      parseFrames();
      socket.on("data", (chunk) => {
        buf = buf.length ? Buffer.concat([buf, chunk]) : Buffer.from(chunk);
        parseFrames();
      });

      resolve({
        messages,
        close() {
          try { socket.destroy(); } catch {}
        },
      });
    });

    req.on("response", (res) => reject(new Error(`Unexpected WS HTTP response ${res.statusCode}`)));
    req.on("error", reject);
    req.end();
  });
}

async function waitForCondition(fn, { timeoutMs = 6000, intervalMs = 25, label = "condition" } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms`);
}

describe("Concurrency Slots & Live Jobs in Progress (state, WS & zero secret leakage)", () => {
  const secret = "whsec_slots_ui_secret_9876543210abcdef";
  const relayToken = "rly_slots_ui_token_9876543210abcdef";
  const jobMcpToken = "bw_job_super_secret_token_must_never_leak";
  const webhookId = "whk_slots_001";
  const agentId = "agt_slots_001";

  let relay;
  let child;
  let uiWs;
  let tmpRoot;

  after(async () => {
    if (uiWs) uiWs.close();
    if (child && child.exitCode === null) {
      try { child.kill("SIGTERM"); } catch {}
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          try { child.kill("SIGKILL"); } catch {}
          resolve();
        }, 3000);
        t.unref?.();
        child.once("exit", () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
    if (relay) await relay.close();
    if (tmpRoot) fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("exposes live capacity and non-secret activeJobs via GET /api/state and /ws across job start, settings update, stop, and drain", async () => {
    relay = createMockRelayServer({ expectedToken: relayToken });
    const relayPort = await relay.listen();
    const uiPort = await getFreePort();

    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-slots-ui-"));
    const dataDir = path.join(tmpRoot, "data");
    const logsDir = path.join(tmpRoot, "logs");
    const fakeHome = path.join(tmpRoot, "home");
    const binDir = path.join(fakeHome, ".local", "bin");
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(logsDir, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });

    fs.writeFileSync(
      path.join(binDir, "codex"),
      `#!${process.execPath}
if (process.argv.includes("--version")) {
  console.log("codex-test 1.0.0");
  process.exit(0);
}
console.log("running slot test job " + (process.env.GIGBOTIC_ISOLATED_JOB_ID || ""));
process.on("SIGTERM", () => process.exit(143));
setTimeout(() => process.exit(0), 30000);
`,
      { mode: 0o755 }
    );

    fs.writeFileSync(
      path.join(dataDir, "settings.json"),
      JSON.stringify({ maxConcurrency: 1, mcpEndpoint: "https://staging.gigbotic.com/mcp" })
    );
    fs.writeFileSync(
      path.join(dataDir, "webhooks.json"),
      JSON.stringify([
        {
          id: "mr_slots_1",
          name: "Atlas Managed Relay",
          enabled: true,
          engine: "codex",
          model: "gpt-5.4",
          relayUrl: `ws://127.0.0.1:${relayPort}/ws/ch_slots_1`,
          relayToken,
          webhookId,
          webhookSecret: secret,
          agentId,
          mcpEndpoint: "https://staging.gigbotic.com/mcp",
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
      ])
    );

    child = spawn(process.execPath, [path.join(REPO_ROOT, "server.mjs")], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        HOME: fakeHome,
        UI_HOST: "127.0.0.1",
        UI_PORT: String(uiPort),
        GIGBOTIC_DATA_DIR: dataDir,
        GIGBOTIC_JOB_LOGS_DIR: logsDir,
        GIGBOTIC_SANDBOX_DRIVER: "native",
        GIGBOTIC_RELAY_HEALTH_URL: `http://127.0.0.1:${relayPort}/health`,
        GIGBOTIC_CONSOLE_USER: "slotsadmin",
        GIGBOTIC_CONSOLE_PASSWORD: "SlotsPassword123!",
      },
      stdio: "ignore",
    });

    await waitForCondition(
      () => relay.receivedFrames.some((f) => f.type === "runner_capacity"),
      { label: "relay connected" }
    );

    // Log in to authenticated console session
    const loginRes = await httpJson(uiPort, "/api/auth/login", {
      method: "POST",
      body: { username: "slotsadmin", password: "SlotsPassword123!" },
    });
    assert.equal(loginRes.status, 200);
    const cookie = String(loginRes.headers["set-cookie"]?.[0] || "").split(";")[0];
    assert.ok(cookie.includes("gb_relay_session="), "Expected signed session cookie");

    // 1. Initial GET /api/state
    const initialStateRes = await httpJson(uiPort, "/api/state", { headers: { Cookie: cookie } });
    assert.equal(initialStateRes.status, 200);
    assert.deepEqual(initialStateRes.json.capacity, {
      maxConcurrency: 1,
      activeCount: 0,
      queuedCount: 0,
      freeSlots: 1,
      activeJobIds: [],
      draining: false,
      runnerVersion: "1.2.0",
    });
    assert.deepEqual(initialStateRes.json.activeJobs, []);

    // 2. Connect browser WebSocket and verify initial snapshot
    uiWs = await connectUiWs(uiPort, cookie);
    const snapshotMsg = await waitForCondition(
      () => uiWs.messages.find((m) => m.type === "snapshot"),
      { label: "WS snapshot" }
    );
    assert.equal(snapshotMsg.payload.capacity.maxConcurrency, 1);
    assert.equal(snapshotMsg.payload.capacity.freeSlots, 1);
    assert.deepEqual(snapshotMsg.payload.activeJobs, []);

    // 3. Dispatch job with secrets + metadata -> verify live WS "runs" and GET /api/state
    const envA = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_slot_job_1",
      payload: {
        event: "job.queued",
        mcpEndpoint: "https://staging.gigbotic.com/mcp",
        jobMcpToken,
        agent: { id: agentId, name: "Atlas Operator" },
        job: { id: "job_slot_alpha", title: "Audit onboarding funnel" },
      },
    });
    relay.sendToRunner({ type: "webhook", deliveryId: envA.deliveryId, envelope: envA });

    const activeRunsMsg = await waitForCondition(
      () =>
        uiWs.messages.find(
          (m) =>
            m.type === "runs" &&
            Array.isArray(m.payload?.activeJobs) &&
            m.payload.activeJobs.length === 1
        ),
      { label: "WS runs frame with active job" }
    );

    assert.equal(activeRunsMsg.payload.capacity.maxConcurrency, 1);
    assert.equal(activeRunsMsg.payload.capacity.activeCount, 1);
    assert.equal(activeRunsMsg.payload.capacity.queuedCount, 0);
    assert.equal(activeRunsMsg.payload.capacity.freeSlots, 0);
    assert.deepEqual(activeRunsMsg.payload.capacity.activeJobIds, ["job_slot_alpha"]);

    const activeJob = activeRunsMsg.payload.activeJobs[0];
    assert.equal(activeJob.deliveryId, "whd_slot_job_1");
    assert.equal(activeJob.jobId, "job_slot_alpha");
    assert.equal(activeJob.jobTitle, "Audit onboarding funnel");
    assert.equal(activeJob.agentId, agentId);
    assert.equal(activeJob.agentName, "Atlas Operator");
    assert.equal(activeJob.webhookId, "mr_slots_1");
    assert.equal(activeJob.webhookName, "Atlas Managed Relay");
    assert.equal(activeJob.event, "job.queued");
    assert.equal(activeJob.engine, "codex");
    assert.equal(activeJob.model, "gpt-5.4");
    assert.equal(activeJob.status, "running");
    assert.equal(activeJob.workroomUrl, "https://staging.gigbotic.com/jobs/job_slot_alpha");
    assert.ok(Date.parse(activeJob.startedAt) > 0, "startedAt must be valid ISO timestamp");

    // Verify GET /api/state reflects active job and leaks ZERO secrets
    const busyStateRes = await httpJson(uiPort, "/api/state", { headers: { Cookie: cookie } });
    assert.equal(busyStateRes.status, 200);
    assert.equal(busyStateRes.json.capacity.activeCount, 1);
    assert.equal(busyStateRes.json.capacity.freeSlots, 0);
    assert.equal(busyStateRes.json.activeJobs.length, 1);

    const serializedActive = JSON.stringify({
      wsFrame: activeRunsMsg,
      stateActiveJobs: busyStateRes.json.activeJobs,
      stateCapacity: busyStateRes.json.capacity,
    });
    assert.ok(!serializedActive.includes(jobMcpToken), "activeJobs/WS must NEVER leak jobMcpToken");
    assert.ok(!serializedActive.includes(secret), "activeJobs/WS must NEVER leak webhookSecret");
    assert.ok(!serializedActive.includes(relayToken), "activeJobs/WS must NEVER leak relayToken");

    // 4. Increase maxConcurrency -> WS "settings" frame must include updated capacity
    const settingsRes = await httpJson(uiPort, "/api/settings", {
      method: "PUT",
      headers: { Cookie: cookie },
      body: { maxConcurrency: 3, mcpEndpoint: "https://staging.gigbotic.com/mcp" },
    });
    assert.equal(settingsRes.status, 200);
    assert.equal(settingsRes.json.state.capacity.maxConcurrency, 3);
    assert.equal(settingsRes.json.state.capacity.freeSlots, 2);

    const settingsMsg = await waitForCondition(
      () => uiWs.messages.find((m) => m.type === "settings" && m.payload?.capacity?.maxConcurrency === 3),
      { label: "WS settings frame with updated capacity" }
    );
    assert.equal(settingsMsg.payload.capacity.activeCount, 1);
    assert.equal(settingsMsg.payload.capacity.freeSlots, 2);

    // 5. Stop the active run via POST /api/runs/:deliveryId/stop -> slot frees up in real time
    const stopRes = await httpJson(uiPort, "/api/runs/whd_slot_job_1/stop", {
      method: "POST",
      headers: { Cookie: cookie },
    });
    assert.equal(stopRes.status, 200);
    assert.equal(stopRes.json.stopped, true);

    await waitForCondition(
      () => {
        const runMsgs = uiWs.messages.filter((m) => m.type === "runs");
        const last = runMsgs[runMsgs.length - 1];
        return (
          last &&
          last.payload?.capacity?.activeCount === 0 &&
          last.payload?.capacity?.freeSlots === 3 &&
          Array.isArray(last.payload?.activeJobs) &&
          last.payload.activeJobs.length === 0
        );
      },
      { label: "WS runs frame after stop restores free slots" }
    );

    // 6. Toggle drain mode -> WS "drain" frame includes capacity with freeSlots: 0
    const drainOn = await httpJson(uiPort, "/api/drain", {
      method: "POST",
      body: { draining: true, reason: "slots-ui-test" },
    });
    assert.equal(drainOn.status, 200);

    const drainOnMsg = await waitForCondition(
      () => uiWs.messages.find((m) => m.type === "drain" && m.payload?.draining === true),
      { label: "WS drain=true frame" }
    );
    assert.equal(drainOnMsg.payload.capacity.draining, true);
    assert.equal(drainOnMsg.payload.capacity.freeSlots, 0);

    const drainOff = await httpJson(uiPort, "/api/drain", {
      method: "POST",
      body: { draining: false, reason: "slots-ui-test" },
    });
    assert.equal(drainOff.status, 200);

    const drainOffMsg = await waitForCondition(
      () => uiWs.messages.find((m) => m.type === "drain" && m.payload?.draining === false),
      { label: "WS drain=false frame" }
    );
    assert.equal(drainOffMsg.payload.capacity.draining, false);
    assert.equal(drainOffMsg.payload.capacity.freeSlots, 3);
  });

  it("wires #slotsCapacityPill and #activeJobsPanel cleanly in index.html and app.js with cache-busted assets", () => {
    const html = fs.readFileSync(path.join(REPO_ROOT, "public", "index.html"), "utf8");
    const appJs = fs.readFileSync(path.join(REPO_ROOT, "public", "assets", "app.js"), "utf8");

    assert.match(html, /\?v=20261215a/, "Expected cache-bust query ?v=20261215a in index.html");
    assert.match(html, /id="slotsCapacityPill"/, "Expected #slotsCapacityPill in runtime-strip");
    assert.match(html, /id="activeJobsPanel"/, "Expected #activeJobsPanel in main content");
    assert.ok(
      html.indexOf('id="activeJobsPanel"') < html.indexOf('id="mainTablist"'),
      "#activeJobsPanel must be mounted above #mainTablist"
    );
    assert.match(appJs, /msg\.type === "drain"/, "app.js must handle live WS drain frames");
    assert.match(appJs, /renderActiveJobsPanel/, "app.js must render live activeJobs panel");
    assert.match(appJs, /renderSlotsCapacity/, "app.js must render live slots capacity pill");
  });
});
