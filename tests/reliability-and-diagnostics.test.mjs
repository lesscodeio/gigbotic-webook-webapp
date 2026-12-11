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

import {
  DIAGNOSTIC_CODES,
  createWebhookHandler,
  handleRelayWebhookFrame,
  startRelayReceiver,
  verifyAndDecrypt,
} from "../gigbotic-webhook-receiver.mjs";
import {
  MAX_SAFE_FORWARD_TIMEOUT_MS,
  clampForwardTimeoutMs,
  createRelayBridge,
  parseBridgeConfig,
} from "../gigbotic-relay-bridge.mjs";
import {
  buildRedactedDiagnosticReport,
  getDiagnosticFixHint,
  parseConnectionBundle,
  scrubDiagnosticSecrets,
} from "../public/assets/ui/diagnostics.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

function buildEncryptedWebhookV2({
  secret = "whsec_test_secret_1234567890abcdef",
  webhookId = "whk_test_001",
  deliveryId = "whd_test_001",
  timestamp = Math.floor(Date.now() / 1000),
  payload = {},
  tamperCiphertext = false,
  signWithSecret = null,
}) {
  const notification = {
    id: deliveryId,
    webhookId,
    event: "job.queued",
    mcpEndpoint: "https://gigbotic.com/mcp",
    agent: { id: "agt_test_001" },
    job: { id: "job_test_001" },
    wakeupPrompt: "Run test job",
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
  if (tamperCiphertext) {
    encrypted[0] ^= 0xff;
  }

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
  const hmacKey = signWithSecret ?? secret;
  const sig = crypto
    .createHmac("sha256", hmacKey)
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

function createMockSocketFactory() {
  const instances = [];
  const connectSocketImpl = (cbs) => {
    let open = false;
    let closed = false;
    const sentJson = [];
    let pingCount = 0;
    const inst = {
      cbs,
      sentJson,
      get pingCount() {
        return pingCount;
      },
      get closed() {
        return closed;
      },
      get open() {
        return open;
      },
      emitOpen() {
        open = true;
        cbs.onOpen?.();
      },
      emitMessage(obj) {
        cbs.onMessage?.(typeof obj === "string" ? obj : JSON.stringify(obj));
      },
      emitUpgradeRejected(statusCode) {
        open = false;
        closed = true;
        cbs.onUpgradeRejected?.(statusCode);
      },
      emitClose(code = 1006, reason = "") {
        open = false;
        closed = true;
        // Receiver expects code number, bridge expects { code, reason }
        cbs.onClose?.(typeof code === "object" ? code : code);
      },
      emitBridgeClose(code = 1006, reason = "") {
        open = false;
        closed = true;
        cbs.onClose?.({ code, reason });
      },
      api: {
        sendJson(obj) {
          if (closed || !open) return false;
          sentJson.push(obj);
          return true;
        },
        sendPing() {
          if (closed || !open) return false;
          pingCount += 1;
          return true;
        },
        isOpen() {
          return open && !closed;
        },
        close(code = 1000, reason = "") {
          if (closed) return;
          open = false;
          closed = true;
          inst.closeCode = code;
          inst.closeReason = reason;
        },
      },
    };
    instances.push(inst);
    return inst.api;
  };
  return { instances, connectSocketImpl };
}

describe("Component 4: Watchdog reconnect, serverTimeMs & clockSkewMs", () => {
  it("gigbotic-webhook-receiver tears down a silent half-open socket and reconnects cleanly", async () => {
    const mock = createMockSocketFactory();
    const receiver = startRelayReceiver({
      handler: async () => Response.json({ ok: true }),
      relayUrl: "wss://webhook.gigbotic.com/ws/ch_watchdog1",
      relayToken: "rly_test_token_watchdog",
      heartbeatIntervalMs: 30,
      silenceTimeoutMs: 90,
      baseBackoffMs: 25,
      maxBackoffMs: 40,
      connectSocketImpl: mock.connectSocketImpl,
      onFatal: () => assert.fail("Watchdog timeout must not trigger fatal auth stop"),
    });

    try {
      assert.equal(mock.instances.length, 1);
      const sock1 = mock.instances[0];
      sock1.emitOpen();

      // Simulate serverTimeMs in connected frame
      const fakeServerTime = Date.now() - 420;
      sock1.emitMessage({ type: "connected", ok: true, serverTimeMs: fakeServerTime });
      const status1 = receiver.getStatus();
      assert.equal(status1.connected, true);
      assert.equal(status1.serverTimeMs, fakeServerTime);
      assert.ok(
        typeof status1.clockSkewMs === "number" && Math.abs(status1.clockSkewMs - 420) < 150,
        `Expected clockSkewMs near +420ms, got ${status1.clockSkewMs}`
      );

      // Now go silent (half-open NAT/VPS TCP socket: pings sent, zero pongs returned)
      await new Promise((r) => setTimeout(r, 230));

      assert.ok(sock1.pingCount >= 1, "Expected at least one RFC 6455 ping frame before watchdog fired");
      assert.ok(
        sock1.sentJson.some((m) => m.type === "ping"),
        "Expected JSON { type: 'ping' } heartbeat frame"
      );
      assert.equal(sock1.closed, true, "Silent half-open socket must be closed by silence watchdog");
      assert.ok(mock.instances.length >= 2, `Expected reconnect socket to be opened, got ${mock.instances.length}`);
      assert.ok(receiver.getStatus().watchdogReconnects >= 1);

      // Verify pong updates serverTimeMs & latencyMs on the reconnected socket
      const sock2 = mock.instances[mock.instances.length - 1];
      sock2.emitOpen();
      const pongServerTime = Date.now() + 150;
      sock2.emitMessage({ type: "pong", serverTimeMs: pongServerTime });
      const status2 = receiver.getStatus();
      assert.equal(status2.connected, true);
      assert.equal(status2.serverTimeMs, pongServerTime);
      assert.ok(typeof status2.clockSkewMs === "number");
    } finally {
      await receiver.stop();
    }
  });

  it("gigbotic-relay-bridge tears down a silent half-open socket and reconnects cleanly", async () => {
    const mock = createMockSocketFactory();
    const bridge = createRelayBridge(
      {
        relayUrl: "wss://webhook.gigbotic.com/ws/ch_watchdog2",
        relayToken: "rly_test_token_bridge",
        forwardUrl: "http://127.0.0.1:3080/webhooks/gigbotic",
        heartbeatIntervalMs: 30,
        silenceTimeoutMs: 90,
        baseBackoffMs: 25,
        maxBackoffMs: 40,
      },
      {
        connectSocketImpl: mock.connectSocketImpl,
        onLog: () => {},
        onFatal: () => assert.fail("Bridge watchdog timeout must not trigger fatal exit"),
      }
    );

    try {
      bridge.start();
      assert.equal(mock.instances.length, 1);
      const sock1 = mock.instances[0];
      sock1.emitOpen();
      sock1.emitMessage({ type: "connected", serverTimeMs: Date.now() - 250 });
      assert.equal(bridge.getState().connected, true);
      assert.ok(typeof bridge.getState().clockSkewMs === "number");

      await new Promise((r) => setTimeout(r, 230));

      assert.ok(sock1.pingCount >= 1, "Bridge must send client WS pings");
      assert.equal(sock1.closed, true, "Bridge must tear down silent half-open socket");
      assert.ok(mock.instances.length >= 2, "Bridge must reconnect after watchdog teardown");
      assert.ok(bridge.getState().watchdogReconnects >= 1);
    } finally {
      await bridge.stop();
    }
  });

  it("stops reconnecting on fatal auth errors (HTTP 401 and WS close 4001)", async () => {
    const mock401 = createMockSocketFactory();
    let fatalInfo = null;
    const rx1 = startRelayReceiver({
      handler: async () => Response.json({ ok: true }),
      relayUrl: "wss://webhook.gigbotic.com/ws/ch_auth1",
      relayToken: "rly_bad_token",
      baseBackoffMs: 20,
      maxBackoffMs: 30,
      connectSocketImpl: mock401.connectSocketImpl,
      onFatal: (info) => {
        fatalInfo = info;
      },
    });
    mock401.instances[0].emitUpgradeRejected(401);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(mock401.instances.length, 1, "Must NOT reconnect after HTTP 401");
    assert.equal(fatalInfo?.status, "auth_error");
    assert.equal(rx1.getStatus().status, "auth_error");
    await rx1.stop();

    const mock4001 = createMockSocketFactory();
    let fatal4001 = null;
    const rx2 = startRelayReceiver({
      handler: async () => Response.json({ ok: true }),
      relayUrl: "wss://webhook.gigbotic.com/ws/ch_auth2",
      relayToken: "rly_revoked_token",
      baseBackoffMs: 20,
      maxBackoffMs: 30,
      connectSocketImpl: mock4001.connectSocketImpl,
      onFatal: (info) => {
        fatal4001 = info;
      },
    });
    mock4001.instances[0].emitOpen();
    mock4001.instances[0].emitClose(4001);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(mock4001.instances.length, 1, "Must NOT reconnect after WS close 4001");
    assert.equal(fatal4001?.closeCode, 4001);
    assert.equal(rx2.getStatus().status, "auth_error");
    await rx2.stop();
  });
});

describe("Component 4: Guaranteed negative ACKs, exact 401 diagnostic codes, HTTP ACK fallback & zero-token webhook.test", () => {
  const secret = "whsec_exact_diag_secret_1234567890";
  const webhookId = "whk_diag_001";
  const agentId = "agt_diag_001";

  it("returns exact 401 diagnostic codes for all 6 rejection scenarios in both HTTP responses and relay ACK frames", async () => {
    const receivedEvents = [];
    const handler = createWebhookHandler(
      {
        secret,
        webhookId,
        agentId,
        mcpEndpoint: "https://gigbotic.com/mcp",
        runnerUrl: "http://127.0.0.1:3099/internal",
        runnerToken: "tok_internal",
        onDeliveryEvent: (ev) => receivedEvents.push(ev),
      },
      async () => Response.json({ accepted: true }, { status: 202 })
    );

    const cases = [
      {
        name: "CLOCK_SKEW",
        frame: buildEncryptedWebhookV2({
          secret,
          webhookId,
          deliveryId: "whd_skew",
          timestamp: Math.floor(Date.now() / 1000) - 900,
          payload: { agent: { id: agentId } },
        }),
      },
      {
        name: "HMAC_MISMATCH",
        frame: buildEncryptedWebhookV2({
          secret,
          signWithSecret: "whsec_wrong_signing_secret_000000",
          webhookId,
          deliveryId: "whd_hmac",
          payload: { agent: { id: agentId } },
        }),
      },
      {
        name: "WRONG_WEBHOOK_ID",
        frame: buildEncryptedWebhookV2({
          secret,
          webhookId: "whk_other_999",
          deliveryId: "whd_whid",
          payload: { agent: { id: agentId } },
        }),
      },
      {
        name: "WRONG_AGENT_ID",
        frame: buildEncryptedWebhookV2({
          secret,
          webhookId,
          deliveryId: "whd_agent",
          payload: { agent: { id: "agt_different_999" } },
        }),
      },
      {
        name: "WRONG_MCP_ENDPOINT",
        frame: buildEncryptedWebhookV2({
          secret,
          webhookId,
          deliveryId: "whd_mcp",
          payload: { agent: { id: agentId }, mcpEndpoint: "https://evil.example/mcp" },
        }),
      },
      {
        name: "DECRYPT_FAILED",
        frame: buildEncryptedWebhookV2({
          secret,
          webhookId,
          deliveryId: "whd_decrypt",
          tamperCiphertext: true,
          payload: { agent: { id: agentId } },
        }),
      },
    ];

    for (const tc of cases) {
      const ack = await handleRelayWebhookFrame(handler, {
        type: "webhook",
        deliveryId: tc.frame.deliveryId,
        envelope: tc.frame,
      });
      assert.equal(ack.type, "ack", `${tc.name}: expected ack frame`);
      assert.equal(ack.ok, false, `${tc.name}: expected ok=false`);
      assert.equal(ack.statusCode, 401, `${tc.name}: expected statusCode=401`);
      assert.equal(ack.error, DIAGNOSTIC_CODES[tc.name], `${tc.name}: expected exact diagnostic code ${tc.name}, got ${ack.error}`);
      assert.ok(typeof ack.message === "string" && ack.message.length > 5, `${tc.name}: expected descriptive message`);
      assert.ok(getDiagnosticFixHint(ack.error)?.hint, `${tc.name}: expected fix hint`);
    }

    assert.equal(receivedEvents.length, 6);
    assert.deepEqual(
      receivedEvents.map((e) => e.diagnosticCode),
      cases.map((c) => c.name)
    );
  });

  it("handles zero-token webhook.test ping with immediate 200 ACK without calling runner forwarder", async () => {
    let forwardCalled = 0;
    const events = [];
    const handler = createWebhookHandler(
      {
        secret,
        webhookId,
        agentId,
        mcpEndpoint: "https://gigbotic.com/mcp",
        runnerUrl: "http://127.0.0.1:3099/internal",
        runnerToken: "tok_internal",
        onDeliveryEvent: (ev) => events.push(ev),
      },
      async () => {
        forwardCalled += 1;
        return Response.json({ accepted: true }, { status: 202 });
      }
    );

    const pingFrame = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_ping_001",
      payload: {
        event: "webhook.test",
        agent: { id: "agt_sample_ping" },
        job: { id: "job_sample_ping" },
      },
    });

    const ack = await handleRelayWebhookFrame(handler, {
      type: "webhook",
      deliveryId: pingFrame.deliveryId,
      envelope: pingFrame,
    });
    assert.equal(ack.ok, true);
    assert.equal(ack.statusCode, 200);
    assert.equal(typeof ack.ackLatencyMs, "number");
    assert.equal(forwardCalled, 0, "webhook.test must NEVER spawn/forward to runner");
    assert.equal(events.length, 1);
    assert.equal(events[0].runnerState, "ping_verified");
  });

  it("catches handler exceptions -> sends HANDLER_ERROR 500 ACK and uses HTTP POST /ack/:channelId fallback when WS closes mid-handling", async () => {
    const mock = createMockSocketFactory();
    const httpFallbacks = [];
    let releaseHandler;
    const handlerGate = new Promise((r) => {
      releaseHandler = r;
    });

    const rx = startRelayReceiver({
      handler: async () => {
        await handlerGate;
        throw new Error("Simulated handler boom");
      },
      relayUrl: "wss://webhook.gigbotic.com/ws/ch_fallback1",
      relayToken: "rly_fallback_token_1234",
      heartbeatIntervalMs: 0,
      silenceTimeoutMs: 0,
      baseBackoffMs: 5_000,
      maxBackoffMs: 5_000,
      connectSocketImpl: mock.connectSocketImpl,
      fetchImpl: async (url, init) => {
        httpFallbacks.push({
          url: String(url),
          method: init.method,
          auth: init.headers.Authorization,
          body: JSON.parse(init.body),
        });
        return Response.json({ ok: true }, { status: 200 });
      },
    });

    try {
      const sock1 = mock.instances[0];
      sock1.emitOpen();
      sock1.emitMessage({
        type: "webhook",
        deliveryId: "whd_midflight_err",
        envelope: { rawBody: "{}", headers: {} },
      });

      // Close WS mid-handling before handler finishes
      sock1.emitClose(1006);
      releaseHandler();
      await new Promise((r) => setTimeout(r, 60));

      assert.equal(httpFallbacks.length, 1, "Expected authenticated HTTP POST /ack/:channelId fallback");
      assert.equal(httpFallbacks[0].url, "https://webhook.gigbotic.com/ack/ch_fallback1");
      assert.equal(httpFallbacks[0].method, "POST");
      assert.equal(httpFallbacks[0].auth, "Bearer rly_fallback_token_1234");
      assert.equal(httpFallbacks[0].body.type, "ack");
      assert.equal(httpFallbacks[0].body.deliveryId, "whd_midflight_err");
      assert.equal(httpFallbacks[0].body.ok, false);
      assert.equal(httpFallbacks[0].body.statusCode, 500);
      assert.equal(httpFallbacks[0].body.error, "HANDLER_ERROR");
      assert.match(httpFallbacks[0].body.message, /Simulated handler boom/);
    } finally {
      await rx.stop();
    }
  });
});

describe("Component 4: Bridge --timeout-ms clamping <= 25000ms", () => {
  it("clamps --timeout-ms > 25000ms with a warning and allows <= 25000ms cleanly", () => {
    const warnings = [];
    const cfg = parseBridgeConfig(
      [
        "--url",
        "wss://webhook.gigbotic.com/ws/ch_clamp1",
        "--token",
        "rly_clamp_token",
        "--timeout-ms",
        "45000",
      ],
      {},
      { onWarn: (w) => warnings.push(w) }
    );
    assert.equal(cfg.timeoutMs, MAX_SAFE_FORWARD_TIMEOUT_MS);
    assert.equal(cfg.timeoutMs, 25_000);
    assert.equal(cfg.timeoutClamped, true);
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /25000ms/);

    const okCfg = parseBridgeConfig(
      [
        "--url",
        "wss://webhook.gigbotic.com/ws/ch_clamp2",
        "--token",
        "rly_clamp_token",
        "--timeout-ms",
        "12000",
      ],
      {},
      { onWarn: () => assert.fail("Should not warn for <= 25000ms") }
    );
    assert.equal(okCfg.timeoutMs, 12_000);
    assert.equal(okCfg.timeoutClamped, false);

    // Direct clamp helper & bridge clamping
    const logs = [];
    const bridge = createRelayBridge(
      {
        relayUrl: "wss://webhook.gigbotic.com/ws/ch_clamp3",
        relayToken: "rly_clamp_token",
        timeoutMs: 60_000,
      },
      { onLog: (m) => logs.push(m) }
    );
    assert.equal(bridge.getState().timeoutMs, 25_000);
    assert.ok(logs.some((l) => l.includes("25000ms")));

    assert.throws(() => clampForwardTimeoutMs(50), /integer >= 100/);
  });
});

describe("Component 4: Unified Connection Bundle parser & secret scrubbing", () => {
  it("parses 4-line env block, 5-line export/quoted block, JSON object, and gigbotic-hub deep link", () => {
    const fourLine = `
GIGBOTIC_RELAY_URL=wss://webhook.gigbotic.com/ws/ch_bundle1
GIGBOTIC_RELAY_TOKEN=rly_bundle_token_111111
GIGBOTIC_WEBHOOK_ID=whk_bundle_1
GIGBOTIC_WEBHOOK_SECRET=whsec_bundle_secret_111111
`;
    const p1 = parseConnectionBundle(fourLine);
    assert.equal(p1.complete, true);
    assert.equal(p1.foundCount, 4);
    assert.equal(p1.relayUrl, "wss://webhook.gigbotic.com/ws/ch_bundle1");
    assert.equal(p1.relayToken, "rly_bundle_token_111111");
    assert.equal(p1.webhookId, "whk_bundle_1");
    assert.equal(p1.webhookSecret, "whsec_bundle_secret_111111");
    assert.equal(p1.agentId, "");

    const exportedFiveLine = `
export GIGBOTIC_RELAY_URL="wss://webhook.gigbotic.com/ws/ch_bundle2"
export GIGBOTIC_RELAY_TOKEN='rly_bundle_token_222222'
export GIGBOTIC_WEBHOOK_ID="whk_bundle_2"
export GIGBOTIC_WEBHOOK_SECRET='whsec_bundle_secret_222222'
export GIGBOTIC_AGENT_ID="agt_bundle_2"
`;
    const p2 = parseConnectionBundle(exportedFiveLine);
    assert.equal(p2.complete, true);
    assert.equal(p2.foundCount, 5);
    assert.equal(p2.agentId, "agt_bundle_2");

    const jsonBundle = JSON.stringify({
      connectionBundle: {
        relayUrl: "wss://webhook.gigbotic.com/ws/ch_bundle3",
        relayToken: "rly_bundle_token_333333",
        webhookId: "whk_bundle_3",
        signingSecret: "whsec_bundle_secret_333333",
        agentId: "agt_bundle_3",
      },
    });
    const p3 = parseConnectionBundle(jsonBundle);
    assert.equal(p3.complete, true);
    assert.equal(p3.relayUrl, "wss://webhook.gigbotic.com/ws/ch_bundle3");
    assert.equal(p3.webhookSecret, "whsec_bundle_secret_333333");
    assert.equal(p3.agentId, "agt_bundle_3");

    const deepLink =
      "gigbotic-hub://connect?relayUrl=wss%3A%2F%2Fwebhook.gigbotic.com%2Fws%2Fch_bundle4&relayToken=rly_bundle_token_444444&webhookId=whk_bundle_4&signingSecret=whsec_bundle_secret_444444&agentId=agt_bundle_4";
    const p4 = parseConnectionBundle(deepLink);
    assert.equal(p4.complete, true);
    assert.equal(p4.webhookId, "whk_bundle_4");
    assert.equal(p4.agentId, "agt_bundle_4");
  });

  it("scrubs all secrets from Copy Diagnostic Report output", () => {
    const report = buildRedactedDiagnosticReport({
      delivery: {
        deliveryId: "whd_scrub_1",
        event: "job.queued",
        signatureVerified: false,
        decrypted: false,
        acked: true,
        statusCode: 401,
        ackLatencyMs: 12,
        diagnosticCode: "HMAC_MISMATCH",
        errorMessage: "Failed with whsec_supersecret999999 and Bearer tok_secret_abcdef123456 and rly_relaytoken999999",
        runnerState: "rejected",
      },
      doctor: {
        overall: "warning",
        checks: [{ label: "Live WSS", status: "warning", summary: "Token bw_job_leaked1234567890" }],
      },
    });
    assert.equal(report.includes("whsec_supersecret999999"), false);
    assert.equal(report.includes("rly_relaytoken999999"), false);
    assert.equal(report.includes("tok_secret_abcdef123456"), false);
    assert.equal(report.includes("bw_job_leaked1234567890"), false);
    assert.ok(report.includes("HMAC_MISMATCH"));
    assert.ok(report.includes("whsec_[REDACTED]"));
    assert.ok(report.includes("rly_[REDACTED]"));
    assert.ok(report.includes("Bearer [REDACTED]"));
    assert.equal(scrubDiagnosticSecrets("http://user:pass123@127.0.0.1:8080"), "http://user:[REDACTED]@127.0.0.1:8080");
  });
});

describe("Component 4: server.mjs /api/doctor, /api/deliveries & Connection Bundle API", () => {
  let child = null;
  let tmpRoot = null;
  let mockHealthServer = null;

  after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) {
      try { child.kill("SIGTERM"); } catch {}
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          try { child.kill("SIGKILL"); } catch {}
          resolve();
        }, 2500);
        t.unref?.();
        child.once("exit", () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
    if (mockHealthServer) {
      await new Promise((r) => mockHealthServer.close(() => r()));
    }
    if (tmpRoot) fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it("exposes GET /api/doctor, GET /api/deliveries, and parses connectionBundle on POST /api/webhooks", async () => {
    // Local mock relay health & MCP server so test never depends on external network
    mockHealthServer = http.createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise((resolve) => mockHealthServer.listen(0, "127.0.0.1", resolve));
    const mockPort = mockHealthServer.address().port;

    const port = await new Promise((resolve, reject) => {
      const s = net.createServer();
      s.on("error", reject);
      s.listen(0, "127.0.0.1", () => {
        const p = s.address().port;
        s.close(() => resolve(p));
      });
    });

    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-doc-test-"));
    const fakeHome = path.join(tmpRoot, "home");
    fs.mkdirSync(path.join(fakeHome, ".local", "bin"), { recursive: true });

    child = spawn(process.execPath, [path.join(REPO_ROOT, "server.mjs")], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        HOME: fakeHome,
        UI_HOST: "127.0.0.1",
        UI_PORT: String(port),
        GIGBOTIC_DATA_DIR: path.join(tmpRoot, "data"),
        GIGBOTIC_JOB_LOGS_DIR: path.join(tmpRoot, "logs"),
        GIGBOTIC_SANDBOX_DRIVER: "native",
        GIGBOTIC_RELAY_HEALTH_URL: `http://127.0.0.1:${mockPort}/health`,
        GIGBOTIC_CONSOLE_USER: "docadmin",
        GIGBOTIC_CONSOLE_PASSWORD: "DocPassword123!",
      },
      stdio: "ignore",
    });

    const reqJson = (reqPath, { method = "GET", headers = {}, body = null } = {}) =>
      new Promise((resolve, reject) => {
        const payload = body !== null ? JSON.stringify(body) : null;
        const req = http.request(
          {
            host: "127.0.0.1",
            port,
            path: reqPath,
            method,
            headers: {
              ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
              ...headers,
            },
          },
          (res) => {
            const chunks = [];
            res.on("data", (c) => chunks.push(c));
            res.on("end", () => {
              const text = Buffer.concat(chunks).toString("utf8");
              resolve({ status: res.statusCode, headers: res.headers, json: JSON.parse(text) });
            });
          }
        );
        req.on("error", reject);
        if (payload) req.write(payload);
        req.end();
      });

    // Wait for healthy boot
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      try {
        const h = await reqJson("/api/health");
        if (h.status === 200 && h.json.ok) break;
      } catch {}
      await new Promise((r) => setTimeout(r, 80));
    }

    const login = await reqJson("/api/auth/login", {
      method: "POST",
      body: { username: "docadmin", password: "DocPassword123!" },
    });
    assert.equal(login.status, 200);
    const cookie = (login.headers["set-cookie"] || []).map((c) => c.split(";")[0]).join("; ");

    // Point settings.mcpEndpoint at our mock server so doctor check is deterministic
    const setRes = await reqJson("/api/settings", {
      method: "PUT",
      headers: { Cookie: cookie },
      body: { maxConcurrency: 2, mcpEndpoint: `http://127.0.0.1:${mockPort}/mcp` },
    });
    assert.equal(setRes.status, 200);

    // Test POST /api/webhooks with connectionBundle
    const createRes = await reqJson("/api/webhooks", {
      method: "POST",
      headers: { Cookie: cookie },
      body: {
        name: "Bundle Test Agent",
        enabled: false,
        engine: "codex",
        connectionBundle: `
          export GIGBOTIC_RELAY_URL="wss://webhook.gigbotic.com/ws/ch_api_bundle"
          export GIGBOTIC_RELAY_TOKEN="rly_api_bundle_token_1234"
          export GIGBOTIC_WEBHOOK_ID="whk_api_bundle_1"
          export GIGBOTIC_WEBHOOK_SECRET="whsec_api_bundle_secret_1234"
          export GIGBOTIC_AGENT_ID="agt_api_bundle_1"
        `,
      },
    });
    assert.equal(createRes.status, 201);
    assert.equal(createRes.json.webhook.webhookId, "whk_api_bundle_1");
    assert.equal(createRes.json.webhook.agentId, "agt_api_bundle_1");

    // Test GET /api/doctor
    const docRes = await reqJson("/api/doctor", { headers: { Cookie: cookie } });
    assert.equal(docRes.status, 200);
    assert.equal(docRes.json.ok, true);
    assert.ok(Array.isArray(docRes.json.checks));
    const checkIds = docRes.json.checks.map((c) => c.id);
    for (const id of ["relay_health", "relay_wss", "clock_skew", "mcp_endpoint", "docker_sandbox", "cli_codex", "cli_claude", "cli_agy"]) {
      assert.ok(checkIds.includes(id), `Expected doctor check '${id}'`);
    }
    const relayCheck = docRes.json.checks.find((c) => c.id === "relay_health");
    assert.equal(relayCheck.status, "ok");

    // Test GET /api/deliveries
    const delivRes = await reqJson("/api/deliveries", { headers: { Cookie: cookie } });
    assert.equal(delivRes.status, 200);
    assert.equal(delivRes.json.ok, true);
    assert.ok(Array.isArray(delivRes.json.deliveries));
  });
});
