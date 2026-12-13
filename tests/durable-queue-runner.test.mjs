import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

import {
  DIAGNOSTIC_CODES,
  createWebhookHandler,
  deriveHttpReportUrl,
  handleRelayWebhookFrame,
  startRelayReceiver,
  verifyAndDecrypt,
} from "../gigbotic-webhook-receiver.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function buildEncryptedWebhookV2({
  secret = "whsec_durable_test_secret_1234567890",
  webhookId = "whk_durable_001",
  deliveryId = "whd_durable_001",
  timestamp = Math.floor(Date.now() / 1000),
  payload = {},
  receivedAt = undefined,
}) {
  const notification = {
    id: deliveryId,
    webhookId,
    event: "job.queued",
    mcpEndpoint: "https://gigbotic.com/mcp",
    agent: { id: "agt_durable_001" },
    job: { id: "job_durable_001" },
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
    ...(receivedAt !== undefined ? { receivedAt } : {}),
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
    const inst = {
      cbs,
      sentJson,
      get open() {
        return open;
      },
      get closed() {
        return closed;
      },
      emitOpen() {
        open = true;
        cbs.onOpen?.();
      },
      emitMessage(obj) {
        cbs.onMessage?.(typeof obj === "string" ? obj : JSON.stringify(obj));
      },
      emitClose(code = 1006) {
        open = false;
        closed = true;
        cbs.onClose?.(code);
      },
      api: {
        sendJson(obj) {
          if (closed || !open) return false;
          sentJson.push(obj);
          return true;
        },
        sendPing() {
          return open && !closed;
        },
        isOpen() {
          return open && !closed;
        },
        close(code = 1000) {
          if (closed) return;
          open = false;
          closed = true;
          inst.closeCode = code;
        },
      },
    };
    instances.push(inst);
    return inst.api;
  };
  return { instances, connectSocketImpl };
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

function createMockManagedRelayServer({ expectedToken }) {
  const receivedFrames = [];
  const httpReports = [];
  const httpAcks = [];
  const sockets = new Set();

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const text = Buffer.concat(chunks).toString("utf8");
    let body = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {}

    if (req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.method === "POST" && req.url?.startsWith("/report/")) {
      if (req.headers.authorization !== `Bearer ${expectedToken}`) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "UNAUTHORIZED" }));
        return;
      }
      httpReports.push({ url: req.url, auth: req.headers.authorization, body });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.method === "POST" && req.url?.startsWith("/ack/")) {
      httpAcks.push({ url: req.url, auth: req.headers.authorization, body });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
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
        if (opcode === 0x09) {
          // Pong
          socket.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload]));
          continue;
        }
        if (opcode === 0x01) {
          try {
            const parsed = JSON.parse(payload.toString("utf8"));
            receivedFrames.push(parsed);
            if (parsed.type === "ping") {
              socket.write(
                encodeServerWsTextFrame({
                  type: "pong",
                  serverTimeMs: Date.now(),
                  timestamp: new Date().toISOString(),
                })
              );
            }
          } catch {}
        }
      }
    });

    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => sockets.delete(socket));
    socket.on("end", () => sockets.delete(socket));

    // Send connected greeting immediately after upgrade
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
    server,
    receivedFrames,
    httpReports,
    httpAcks,
    sockets,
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

async function waitForCondition(fn, { timeoutMs = 6000, intervalMs = 25, label = "condition" } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms`);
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

describe("Wave 1C: Receiver capacity telemetry, backpressure, execution_result & turn_stopped", () => {
  const secret = "whsec_wave1c_secret_1234567890abcdef";
  const webhookId = "whk_wave1c_001";
  const agentId = "agt_wave1c_001";

  it("emits runner_capacity on WS connected and on capacity changes", async () => {
    const mock = createMockSocketFactory();
    let capacity = {
      maxConcurrency: 2,
      activeCount: 0,
      freeSlots: 2,
      activeJobIds: [],
      draining: false,
      runnerVersion: "1.2.0",
    };

    const receiver = startRelayReceiver({
      handler: async () => Response.json({ accepted: true }, { status: 202 }),
      relayUrl: "wss://webhook.gigbotic.com/ws/ch_cap_1",
      relayToken: "rly_cap_token_1234",
      getCapacitySnapshot: () => capacity,
      heartbeatIntervalMs: 0,
      silenceTimeoutMs: 0,
      connectSocketImpl: mock.connectSocketImpl,
    });

    try {
      const sock = mock.instances[0];
      sock.emitOpen();
      sock.emitMessage({ type: "connected", ok: true, serverTimeMs: Date.now() });

      const capFrames = sock.sentJson.filter((m) => m.type === "runner_capacity");
      assert.equal(capFrames.length, 1, "Expected runner_capacity immediately on WS connected");
      assert.equal(capFrames[0].maxConcurrency, 2);
      assert.equal(capFrames[0].activeCount, 0);
      assert.equal(capFrames[0].freeSlots, 2);
      assert.deepEqual(capFrames[0].activeJobIds, []);
      assert.equal(capFrames[0].draining, false);
      assert.equal(capFrames[0].runnerVersion, "1.2.0");

      // Simulate job starting -> capacity changes
      capacity = {
        maxConcurrency: 2,
        activeCount: 1,
        freeSlots: 1,
        activeJobIds: ["job_active_1"],
        draining: false,
        runnerVersion: "1.2.0",
      };
      assert.equal(receiver.sendCapacitySnapshot(), true);
      const updatedFrames = sock.sentJson.filter((m) => m.type === "runner_capacity");
      assert.equal(updatedFrames.length, 2);
      assert.equal(updatedFrames[1].activeCount, 1);
      assert.equal(updatedFrames[1].freeSlots, 1);
      assert.deepEqual(updatedFrames[1].activeJobIds, ["job_active_1"]);
    } finally {
      await receiver.stop();
    }
  });

  it("returns 503 RUNNER_DRAINING and 429 RUNNER_BUSY without forwarding while control events bypass capacity and job.turn_stopped forwards", async () => {
    const forwardedEvents = [];
    let capacity = {
      maxConcurrency: 1,
      activeCount: 1,
      freeSlots: 0,
      activeJobIds: ["job_busy_1"],
      draining: false,
      runnerVersion: "1.2.0",
    };

    const handler = createWebhookHandler(
      {
        secret,
        webhookId,
        agentId,
        mcpEndpoint: "https://gigbotic.com/mcp",
        runnerUrl: "http://127.0.0.1:3099/internal",
        runnerToken: "tok_internal",
        getCapacitySnapshot: () => capacity,
      },
      async (_dest, init) => {
        const body = JSON.parse(init.body);
        forwardedEvents.push({ event: body.event, deliveryId: body.id, jobId: body.job?.id });
        const status = body.event === "job.turn_stopped" || body.event === "job.paused" ? 200 : 202;
        return Response.json({ ok: true, accepted: true }, { status });
      }
    );

    // 1. freeSlots === 0 -> regular job.queued rejected with 429 RUNNER_BUSY (retryable: true) and NOT forwarded
    const busyFrame = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_busy_1",
      payload: { event: "job.queued", agent: { id: agentId }, job: { id: "job_queued_2" } },
    });
    const busyAck = await handleRelayWebhookFrame(handler, {
      type: "webhook",
      deliveryId: busyFrame.deliveryId,
      envelope: busyFrame,
    });
    assert.equal(busyAck.ok, false);
    assert.equal(busyAck.statusCode, 429);
    assert.equal(busyAck.error, DIAGNOSTIC_CODES.RUNNER_BUSY);
    assert.equal(busyAck.retryable, true);
    assert.equal(forwardedEvents.length, 0, "429 RUNNER_BUSY must NOT forward into runner/dedup");

    // 2. freeSlots === 0 -> webhook.test bypasses capacity with 200 OK without forwarding
    const pingFrame = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_ping_busy",
      payload: { event: "webhook.test", agent: { id: agentId }, job: { id: "job_ping" } },
    });
    const pingAck = await handleRelayWebhookFrame(handler, {
      type: "webhook",
      deliveryId: pingFrame.deliveryId,
      envelope: pingFrame,
    });
    assert.equal(pingAck.ok, true);
    assert.equal(pingAck.statusCode, 200);
    assert.equal(forwardedEvents.length, 0);

    // 3. freeSlots === 0 -> job.turn_stopped, job.cancel_requested, and job.paused ALL bypass capacity AND forward to internalForward!
    for (const ctrlEvent of ["job.turn_stopped", "job.paused", "job.cancel_requested"]) {
      const ctrlFrame = buildEncryptedWebhookV2({
        secret,
        webhookId,
        deliveryId: `whd_ctrl_${ctrlEvent}`,
        payload: {
          event: ctrlEvent,
          agent: { id: agentId },
          job: { id: "job_busy_1" },
          wakeupPrompt: `Control ${ctrlEvent}`,
        },
      });
      const ctrlAck = await handleRelayWebhookFrame(handler, {
        type: "webhook",
        deliveryId: ctrlFrame.deliveryId,
        envelope: ctrlFrame,
      });
      assert.equal(ctrlAck.ok, true, `${ctrlEvent} must bypass freeSlots===0`);
    }
    assert.deepEqual(
      forwardedEvents.map((e) => e.event),
      ["job.turn_stopped", "job.paused", "job.cancel_requested"],
      "job.turn_stopped, job.paused, and job.cancel_requested must forward to internalForward"
    );

    // 4. draining === true -> 503 RUNNER_DRAINING (retryable: true) and NOT forwarded
    capacity = { ...capacity, draining: true, freeSlots: 0 };
    const drainFrame = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_drain_1",
      payload: { event: "job.queued", agent: { id: agentId }, job: { id: "job_drain_2" } },
    });
    const drainAck = await handleRelayWebhookFrame(handler, {
      type: "webhook",
      deliveryId: drainFrame.deliveryId,
      envelope: drainFrame,
    });
    assert.equal(drainAck.ok, false);
    assert.equal(drainAck.statusCode, 503);
    assert.equal(drainAck.error, DIAGNOSTIC_CODES.RUNNER_DRAINING);
    assert.equal(drainAck.retryable, true);
    assert.equal(forwardedEvents.length, 3, "503 RUNNER_DRAINING must NOT forward into runner/dedup");
  });

  it("sends ONLY ack (202) at intake without fake delivery_result:delivered and sends real execution_result via WS or HTTP /report fallback", async () => {
    const mock = createMockSocketFactory();
    const httpReports = [];

    const handler = createWebhookHandler(
      {
        secret,
        webhookId,
        agentId,
        mcpEndpoint: "https://gigbotic.com/mcp",
        runnerUrl: "http://127.0.0.1:3099/internal",
        runnerToken: "tok_internal",
      },
      async () => Response.json({ accepted: true }, { status: 202 })
    );

    const receiver = startRelayReceiver({
      handler,
      relayUrl: "wss://webhook.gigbotic.com/ws/ch_exec_rep1",
      relayToken: "rly_exec_report_tok",
      heartbeatIntervalMs: 0,
      silenceTimeoutMs: 0,
      connectSocketImpl: mock.connectSocketImpl,
      fetchImpl: async (url, init) => {
        httpReports.push({
          url: String(url),
          method: init.method,
          auth: init.headers.Authorization,
          body: JSON.parse(init.body),
        });
        return Response.json({ ok: true }, { status: 200 });
      },
    });

    try {
      assert.equal(
        deriveHttpReportUrl("wss://webhook.gigbotic.com/ws/ch_exec_rep1"),
        "https://webhook.gigbotic.com/report/ch_exec_rep1"
      );

      const sock = mock.instances[0];
      sock.emitOpen();

      const env = buildEncryptedWebhookV2({
        secret,
        webhookId,
        deliveryId: "whd_intake_only_1",
        payload: { event: "job.queued", agent: { id: agentId }, job: { id: "job_intake_1" } },
      });
      sock.emitMessage({
        type: "webhook",
        deliveryId: env.deliveryId,
        envelope: env,
      });

      await waitForCondition(
        () => sock.sentJson.some((m) => m.type === "ack" && m.deliveryId === "whd_intake_only_1"),
        { label: "intake ack frame" }
      );

      const ackFrame = sock.sentJson.find((m) => m.type === "ack" && m.deliveryId === "whd_intake_only_1");
      assert.equal(ackFrame.ok, true);
      assert.equal(ackFrame.statusCode, 202);
      assert.equal(
        sock.sentJson.some((m) => m.type === "delivery_result"),
        false,
        "Intake MUST NOT emit fake delivery_result: 'delivered'"
      );

      // Now report real terminal execution failure over active WS
      const wsRep = await receiver.reportExecutionOutcome({
        deliveryId: "whd_intake_only_1",
        jobId: "job_intake_1",
        eventType: "job.queued",
        status: "failed",
        exitCode: 1,
        durationMs: 1420,
        errorCode: "SANDBOX_DOCKER_UNAVAILABLE",
        errorMessage: "Docker daemon unreachable",
      });
      assert.equal(wsRep.delivered, true);
      assert.equal(wsRep.viaHttpFallback, false);
      const execFrame = sock.sentJson.find((m) => m.type === "execution_result");
      assert.ok(execFrame, "Expected execution_result frame over WS");
      assert.equal(execFrame.deliveryId, "whd_intake_only_1");
      assert.equal(execFrame.jobId, "job_intake_1");
      assert.equal(execFrame.status, "failed");
      assert.equal(execFrame.exitCode, 1);
      assert.equal(execFrame.durationMs, 1420);
      assert.equal(execFrame.errorCode, "SANDBOX_DOCKER_UNAVAILABLE");

      // Now close WS and verify authenticated HTTP POST /report/:channelId fallback
      sock.emitClose(1006);
      const httpRep = await receiver.reportExecutionOutcome({
        deliveryId: "whd_offline_report_2",
        jobId: "job_intake_2",
        eventType: "job.queued",
        status: "completed",
        exitCode: 0,
        durationMs: 3200,
      });
      assert.equal(httpRep.delivered, true);
      assert.equal(httpRep.viaHttpFallback, true);
      assert.equal(httpReports.length, 1);
      assert.equal(httpReports[0].url, "https://webhook.gigbotic.com/report/ch_exec_rep1");
      assert.equal(httpReports[0].auth, "Bearer rly_exec_report_tok");
      assert.equal(httpReports[0].body.type, "execution_result");
      assert.equal(httpReports[0].body.status, "completed");
      assert.equal(httpReports[0].body.exitCode, 0);
    } finally {
      await receiver.stop();
    }
  });

  it("accepts offline-buffered envelope.receivedAt up to 24h in verifyAndDecrypt while still rejecting >24h or unbuffered skew", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const sixHoursAgoSec = nowSec - 6 * 3600;
    const bufferedFrame = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_buffered_6h",
      timestamp: sixHoursAgoSec,
      receivedAt: new Date((sixHoursAgoSec + 2) * 1000).toISOString(),
      payload: { event: "job.queued", agent: { id: agentId }, job: { id: "job_buf_1" } },
    });

    // Direct verifyAndDecrypt with relayedReceivedAt succeeds
    const decrypted = verifyAndDecrypt({
      rawBody: bufferedFrame.rawBody,
      signature: bufferedFrame.headers["x-gigbotic-signature"],
      secret,
      webhookId,
      nowSec,
      relayedReceivedAt: bufferedFrame.receivedAt,
    });
    assert.equal(decrypted.id, "whd_buffered_6h");

    // Via handleRelayWebhookFrame with envelope.receivedAt succeeds
    const handler = createWebhookHandler(
      {
        secret,
        webhookId,
        agentId,
        mcpEndpoint: "https://gigbotic.com/mcp",
        runnerUrl: "http://127.0.0.1:3099/internal",
        runnerToken: "tok_internal",
      },
      async () => Response.json({ accepted: true }, { status: 202 })
    );
    const ackOk = await handleRelayWebhookFrame(handler, {
      type: "webhook",
      deliveryId: bufferedFrame.deliveryId,
      envelope: bufferedFrame,
    });
    assert.equal(ackOk.ok, true);
    assert.equal(ackOk.statusCode, 202);

    // >24h old envelope MUST still fail with 401 CLOCK_SKEW even with receivedAt
    const twentySixHoursAgoSec = nowSec - 26 * 3600;
    const tooOldFrame = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_buffered_26h",
      timestamp: twentySixHoursAgoSec,
      receivedAt: new Date((twentySixHoursAgoSec + 1) * 1000).toISOString(),
      payload: { event: "job.queued", agent: { id: agentId }, job: { id: "job_buf_old" } },
    });
    const ackOld = await handleRelayWebhookFrame(handler, {
      type: "webhook",
      deliveryId: tooOldFrame.deliveryId,
      envelope: tooOldFrame,
    });
    assert.equal(ackOld.ok, false);
    assert.equal(ackOld.statusCode, 401);
    assert.equal(ackOld.error, DIAGNOSTIC_CODES.CLOCK_SKEW);
  });
});

describe("Wave 1C End-to-End: server.mjs capacity, backpressure, turn_stopped, crash recovery & execution_result", () => {
  const secret = "whsec_e2e_server_secret_1234567890";
  const webhookId = "whk_e2e_001";
  const agentId = "agt_e2e_001";
  const relayToken = "rly_e2e_channel_token_123456";

  let child = null;
  let dockerChild = null;
  let relay = null;
  let dockerRelay = null;
  let tmpRoot = null;
  let dockerTmpRoot = null;

  const stopProcess = async (proc) => {
    if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
    try { proc.kill("SIGTERM"); } catch {}
    await new Promise((resolve) => {
      const t = setTimeout(() => {
        try { proc.kill("SIGKILL"); } catch {}
        resolve();
      }, 3000);
      t.unref?.();
      proc.once("exit", () => {
        clearTimeout(t);
        resolve();
      });
    });
  };

  after(async () => {
    await stopProcess(child);
    await stopProcess(dockerChild);
    if (relay) await relay.close();
    if (dockerRelay) await dockerRelay.close();
    if (tmpRoot) fs.rmSync(tmpRoot, { recursive: true, force: true });
    if (dockerTmpRoot) fs.rmSync(dockerTmpRoot, { recursive: true, force: true });
  });

  it("enforces live capacity, 429 RUNNER_BUSY without dedup poisoning, job.turn_stopped kill, execution_result, startup crash recovery, and drain telemetry", async () => {
    relay = createMockManagedRelayServer({ expectedToken: relayToken });
    const relayPort = await relay.listen();
    const uiPort = await getFreePort();

    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-wave1c-e2e-"));
    const dataDir = path.join(tmpRoot, "data");
    const logsDir = path.join(tmpRoot, "logs");
    const fakeHome = path.join(tmpRoot, "home");
    const binDir = path.join(fakeHome, ".local", "bin");
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(logsDir, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });

    // Create a fake codex binary (direct Node script so it works even with empty PATH in mcp_only)
    // that stays alive for "job_long_a" until SIGTERM, and exits 0 quickly for "job_quick_b".
    const fakeCodexPath = path.join(binDir, "codex");
    fs.writeFileSync(
      fakeCodexPath,
      `#!${process.execPath}
if (process.argv.includes("--version")) {
  console.log("codex-test 1.0.0");
  process.exit(0);
}
if (process.env.GIGBOTIC_ISOLATED_JOB_ID === "job_long_a") {
  console.log("started long job");
  process.on("SIGTERM", () => process.exit(143));
  setTimeout(() => process.exit(0), 30000);
} else {
  console.log("completed quick job " + (process.env.GIGBOTIC_ISOLATED_JOB_ID || ""));
  process.exit(0);
}
`,
      { mode: 0o755 }
    );

    // Pre-seed SQLite DB with:
    // 1) A leftover 'running' row from a simulated crash -> must become 'interrupted' on boot
    // 2) An 8-day-old processed_deliveries row -> must be pruned on boot
    const dbPath = path.join(dataDir, "relay-state.sqlite");
    const seedDb = new DatabaseSync(dbPath);
    seedDb.exec(`
      CREATE TABLE IF NOT EXISTS processed_deliveries (
        idempotency_key TEXT PRIMARY KEY,
        webhook_entry_id TEXT,
        job_id TEXT,
        agent_id TEXT,
        event TEXT,
        received_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS job_runs (
        delivery_id TEXT PRIMARY KEY,
        webhook_entry_id TEXT NOT NULL,
        webhook_name TEXT NOT NULL,
        job_id TEXT NOT NULL,
        agent_id TEXT,
        event TEXT,
        engine TEXT NOT NULL,
        status TEXT NOT NULL,
        exit_code INTEGER,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        log_file TEXT
      );
    `);
    const eightDaysAgo = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString();
    const oneHourAgo = new Date(Date.now() - 3600 * 1000).toISOString();
    seedDb
      .prepare(
        "INSERT INTO processed_deliveries (idempotency_key, webhook_entry_id, job_id, agent_id, event, received_at) VALUES (?, ?, ?, ?, ?, ?)"
      )
      .run("whd_old_expired_8d", "mr_seed", "job_old", agentId, "job.queued", eightDaysAgo);
    seedDb
      .prepare(
        "INSERT INTO processed_deliveries (idempotency_key, webhook_entry_id, job_id, agent_id, event, received_at) VALUES (?, ?, ?, ?, ?, ?)"
      )
      .run("whd_crashed_run", "mr_seed", "job_crashed", agentId, "job.queued", oneHourAgo);
    seedDb
      .prepare(
        "INSERT INTO job_runs (delivery_id, webhook_entry_id, webhook_name, job_id, agent_id, event, engine, status, exit_code, started_at, finished_at, log_file) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
      )
      .run("whd_crashed_run", "mr_seed", "Seed Agent", "job_crashed", agentId, "job.queued", "codex", "running", null, oneHourAgo, null, null);
    seedDb.close();

    // Pre-configure settings (maxConcurrency = 1) and enabled webhook pointing to local mock relay
    fs.writeFileSync(
      path.join(dataDir, "settings.json"),
      JSON.stringify({ maxConcurrency: 1, mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp` })
    );
    fs.writeFileSync(
      path.join(dataDir, "webhooks.json"),
      JSON.stringify([
        {
          id: "mr_e2e_1",
          name: "E2E Atlas Runner",
          enabled: true,
          engine: "codex",
          model: "",
          relayUrl: `ws://127.0.0.1:${relayPort}/ws/ch_e2e_1`,
          relayToken,
          webhookId,
          webhookSecret: secret,
          agentId,
          mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp`,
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
        GIGBOTIC_CONSOLE_USER: "e2eadmin",
        GIGBOTIC_CONSOLE_PASSWORD: "E2ePassword123!",
      },
      stdio: "ignore",
    });

    // Wait for healthy boot and verify version 1.2.0
    const health = await waitForCondition(async () => {
      try {
        const res = await httpJson(uiPort, "/api/health");
        return res.status === 200 && res.json?.ok ? res.json : null;
      } catch {
        return null;
      }
    }, { label: "server.mjs health" });
    assert.equal(health.version, "1.2.0");

    // Verify startup crash recovery & TTL pruning in SQLite
    const checkDb = new DatabaseSync(dbPath);
    try {
      const crashedRun = checkDb.prepare("SELECT status, finished_at FROM job_runs WHERE delivery_id = ?").get("whd_crashed_run");
      assert.equal(crashedRun.status, "interrupted", "Leftover running job_run must be marked interrupted on boot");
      assert.ok(crashedRun.finished_at, "Interrupted job_run must get finished_at timestamp");

      const oldRow = checkDb.prepare("SELECT * FROM processed_deliveries WHERE idempotency_key = ?").get("whd_old_expired_8d");
      assert.equal(oldRow, undefined, "8-day-old processed_deliveries row must be pruned by 7-day TTL");

      const crashedDedup = checkDb.prepare("SELECT * FROM processed_deliveries WHERE idempotency_key = ?").get("whd_crashed_run");
      assert.equal(crashedDedup, undefined, "Interrupted job's dedup key must be released on boot");
    } finally {
      checkDb.close();
    }

    // 1. Verify runner_capacity frame emitted on WS connected
    const initialCap = await waitForCondition(
      () => relay.receivedFrames.find((f) => f.type === "runner_capacity"),
      { label: "initial runner_capacity frame" }
    );
    assert.equal(initialCap.maxConcurrency, 1);
    assert.equal(initialCap.activeCount, 0);
    assert.equal(initialCap.freeSlots, 1);
    assert.deepEqual(initialCap.activeJobIds, []);
    assert.equal(initialCap.draining, false);
    assert.equal(initialCap.runnerVersion, "1.2.0");

    // 2. Dispatch Job A (long-running) -> expect 202 ACK ONLY (NO delivery_result) + runner_capacity freeSlots=0
    const jobAEnv = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_job_a",
      payload: {
        event: "job.queued",
        mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp`,
        agent: { id: agentId },
        job: { id: "job_long_a" },
      },
    });
    relay.sendToRunner({ type: "webhook", deliveryId: jobAEnv.deliveryId, envelope: jobAEnv });

    const jobAAck = await waitForCondition(
      () => relay.receivedFrames.find((f) => f.type === "ack" && f.deliveryId === "whd_job_a"),
      { label: "job A ack" }
    );
    assert.equal(jobAAck.ok, true);
    assert.equal(jobAAck.statusCode, 202);
    assert.equal(
      relay.receivedFrames.some((f) => f.type === "delivery_result"),
      false,
      "Intake must NEVER emit fake delivery_result: 'delivered'"
    );

    await waitForCondition(
      () =>
        relay.receivedFrames.some(
          (f) =>
            f.type === "runner_capacity" &&
            f.activeCount === 1 &&
            f.freeSlots === 0 &&
            f.activeJobIds.includes("job_long_a")
        ),
      { label: "job A busy runner_capacity" }
    );

    // 3. While Job A holds the only slot, dispatch Job B -> expect 429 RUNNER_BUSY WITHOUT inserting into processed_deliveries
    const jobBEnv = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_job_b",
      payload: {
        event: "job.queued",
        mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp`,
        agent: { id: agentId },
        job: { id: "job_quick_b" },
      },
    });
    relay.sendToRunner({ type: "webhook", deliveryId: jobBEnv.deliveryId, envelope: jobBEnv });

    const jobBBusyAck = await waitForCondition(
      () => relay.receivedFrames.find((f) => f.type === "ack" && f.deliveryId === "whd_job_b"),
      { label: "job B 429 RUNNER_BUSY ack" }
    );
    assert.equal(jobBBusyAck.ok, false);
    assert.equal(jobBBusyAck.statusCode, 429);
    assert.equal(jobBBusyAck.error, "RUNNER_BUSY");
    assert.equal(jobBBusyAck.retryable, true);

    const verifyNotPoisonedDb = new DatabaseSync(dbPath);
    try {
      const row = verifyNotPoisonedDb
        .prepare("SELECT * FROM processed_deliveries WHERE idempotency_key = ?")
        .get("whd_job_b");
      assert.equal(row, undefined, "429 RUNNER_BUSY must NOT poison SQLite processed_deliveries");
    } finally {
      verifyNotPoisonedDb.close();
    }

    // 4. While at capacity, webhook.test bypasses capacity with 200 OK
    const testPingEnv = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_ping_at_cap",
      payload: {
        event: "webhook.test",
        mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp`,
        agent: { id: agentId },
        job: { id: "job_ping" },
      },
    });
    relay.sendToRunner({ type: "webhook", deliveryId: testPingEnv.deliveryId, envelope: testPingEnv });
    const pingAck = await waitForCondition(
      () => relay.receivedFrames.find((f) => f.type === "ack" && f.deliveryId === "whd_ping_at_cap"),
      { label: "webhook.test ack while busy" }
    );
    assert.equal(pingAck.ok, true);
    assert.equal(pingAck.statusCode, 200);

    // 5. While at capacity, job.turn_stopped bypasses capacity, forwards to server.mjs, and stops active job A!
    const stopAEnv = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_stop_a",
      payload: {
        event: "job.turn_stopped",
        mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp`,
        agent: { id: agentId },
        job: { id: "job_long_a" },
        wakeupPrompt: "Stop active turn immediately",
      },
    });
    relay.sendToRunner({ type: "webhook", deliveryId: stopAEnv.deliveryId, envelope: stopAEnv });

    const stopAAck = await waitForCondition(
      () => relay.receivedFrames.find((f) => f.type === "ack" && f.deliveryId === "whd_stop_a"),
      { label: "job.turn_stopped ack" }
    );
    assert.equal(stopAAck.ok, true);
    assert.equal(stopAAck.statusCode, 200);

    // Expect real execution_result for stopped job A + free slot restored
    const jobAExecResult = await waitForCondition(
      () => relay.receivedFrames.find((f) => f.type === "execution_result" && f.deliveryId === "whd_job_a"),
      { label: "job A stopped execution_result" }
    );
    assert.equal(jobAExecResult.status, "failed");
    assert.equal(jobAExecResult.errorCode, "RUNNER_STOPPED");
    assert.equal(jobAExecResult.jobId, "job_long_a");

    await waitForCondition(
      () => {
        const capFrames = relay.receivedFrames.filter((f) => f.type === "runner_capacity");
        const last = capFrames[capFrames.length - 1];
        return last && last.activeCount === 0 && last.freeSlots === 1;
      },
      { label: "capacity restored after stop" }
    );

    // 6. Re-send Job B with the EXACT SAME deliveryId ("whd_job_b") — proves dedup was NOT poisoned!
    const jobBRetryEnv = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_job_b",
      payload: {
        event: "job.queued",
        mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp`,
        agent: { id: agentId },
        job: { id: "job_quick_b" },
      },
    });
    relay.sendToRunner({ type: "webhook", deliveryId: jobBRetryEnv.deliveryId, envelope: jobBRetryEnv });

    const jobBRetryAck = await waitForCondition(
      () =>
        relay.receivedFrames.find(
          (f) => f.type === "ack" && f.deliveryId === "whd_job_b" && f.ok === true
        ),
      { label: "job B retry 202 ack" }
    );
    assert.equal(jobBRetryAck.statusCode, 202);

    const jobBExecResult = await waitForCondition(
      () => relay.receivedFrames.find((f) => f.type === "execution_result" && f.deliveryId === "whd_job_b"),
      { label: "job B completed execution_result" }
    );
    assert.equal(jobBExecResult.status, "completed");
    assert.equal(jobBExecResult.exitCode, 0);
    assert.equal(jobBExecResult.jobId, "job_quick_b");

    // 7. Toggle drain mode -> verify runner_capacity { draining: true, freeSlots: 0 } emitted before WS closes
    const drainRes = await httpJson(uiPort, "/api/drain", {
      method: "POST",
      body: { draining: true, reason: "wave1c-test" },
    });
    assert.equal(drainRes.status, 200);
    assert.equal(drainRes.json.draining, true);

    const drainCap = await waitForCondition(
      () =>
        relay.receivedFrames.find(
          (f) => f.type === "runner_capacity" && f.draining === true && f.freeSlots === 0
        ),
      { label: "draining runner_capacity frame" }
    );
    assert.equal(drainCap.draining, true);
    assert.equal(drainCap.freeSlots, 0);
  });

  it("emits real execution_result (failed) and clears processed_deliveries on Docker fail-closed pre-CLI abort", async () => {
    dockerRelay = createMockManagedRelayServer({ expectedToken: relayToken });
    const relayPort = await dockerRelay.listen();
    const uiPort = await getFreePort();

    dockerTmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-wave1c-docker-"));
    const dataDir = path.join(dockerTmpRoot, "data");
    const logsDir = path.join(dockerTmpRoot, "logs");
    const fakeHome = path.join(dockerTmpRoot, "home");
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(logsDir, { recursive: true });
    fs.mkdirSync(path.join(fakeHome, ".local", "bin"), { recursive: true });

    fs.writeFileSync(
      path.join(dataDir, "settings.json"),
      JSON.stringify({ maxConcurrency: 1, mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp` })
    );
    fs.writeFileSync(
      path.join(dataDir, "webhooks.json"),
      JSON.stringify([
        {
          id: "mr_docker_1",
          name: "Docker Fail-Closed Runner",
          enabled: true,
          engine: "codex",
          model: "",
          relayUrl: `ws://127.0.0.1:${relayPort}/ws/ch_docker_1`,
          relayToken,
          webhookId,
          webhookSecret: secret,
          agentId,
          mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp`,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
      ])
    );

    dockerChild = spawn(process.execPath, [path.join(REPO_ROOT, "server.mjs")], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        HOME: fakeHome,
        UI_HOST: "127.0.0.1",
        UI_PORT: String(uiPort),
        GIGBOTIC_DATA_DIR: dataDir,
        GIGBOTIC_JOB_LOGS_DIR: logsDir,
        GIGBOTIC_SANDBOX_DRIVER: "docker",
        GIGBOTIC_RUNNER_IMAGE: "nonexistent-gigbotic-test-image:0.0.0",
        DOCKER_HOST: `unix://${path.join(dockerTmpRoot, "nonexistent-docker.sock")}`,
        GIGBOTIC_RELAY_HEALTH_URL: `http://127.0.0.1:${relayPort}/health`,
        GIGBOTIC_CONSOLE_USER: "dockeradmin",
        GIGBOTIC_CONSOLE_PASSWORD: "DockerPassword123!",
      },
      stdio: "ignore",
    });

    await waitForCondition(
      () => dockerRelay.receivedFrames.some((f) => f.type === "runner_capacity"),
      { label: "docker runner connected capacity" }
    );

    const env = buildEncryptedWebhookV2({
      secret,
      webhookId,
      deliveryId: "whd_docker_fail_1",
      payload: {
        event: "job.queued",
        mcpEndpoint: `http://127.0.0.1:${relayPort}/mcp`,
        agent: { id: agentId },
        job: { id: "job_docker_fail_1" },
      },
    });
    dockerRelay.sendToRunner({ type: "webhook", deliveryId: env.deliveryId, envelope: env });

    const ack = await waitForCondition(
      () => dockerRelay.receivedFrames.find((f) => f.type === "ack" && f.deliveryId === "whd_docker_fail_1"),
      { label: "docker fail-closed intake ack" }
    );
    assert.equal(ack.ok, true);
    assert.equal(ack.statusCode, 202);
    assert.equal(
      dockerRelay.receivedFrames.some((f) => f.type === "delivery_result"),
      false,
      "Must NOT send fake delivery_result: 'delivered' on intake"
    );

    const execResult = await waitForCondition(
      () =>
        dockerRelay.receivedFrames.find(
          (f) => f.type === "execution_result" && f.deliveryId === "whd_docker_fail_1"
        ),
      { label: "docker fail-closed execution_result" }
    );
    assert.equal(execResult.status, "failed");
    assert.equal(execResult.errorCode, "SANDBOX_DOCKER_UNAVAILABLE");
    assert.equal(execResult.jobId, "job_docker_fail_1");

    // Because failure happened BEFORE launching CLI, processed_deliveries must be cleared!
    const dbCheck = new DatabaseSync(path.join(dataDir, "relay-state.sqlite"));
    try {
      const dedupRow = dbCheck
        .prepare("SELECT * FROM processed_deliveries WHERE idempotency_key = ?")
        .get("whd_docker_fail_1");
      assert.equal(
        dedupRow,
        undefined,
        "Pre-CLI Docker failure must delete deliveryId from processed_deliveries so retries never silently drop"
      );
    } finally {
      dbCheck.close();
    }
  });
});
