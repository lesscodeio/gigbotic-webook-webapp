/**
 * Gigbotic encrypted v2 webhook receiver. Node.js 22+, no dependencies.
 * Setup: https://gigbotic.com/docs#webhook-security
 *
 * Modes:
 * - Direct HTTPS mode (default): listens on 127.0.0.1:PORT behind an HTTPS
 *   reverse proxy and exposes POST /webhooks/gigbotic.
 * - Managed Relay mode (zero public IP / no Caddy or Nginx): set
 *   GIGBOTIC_RELAY_URL=wss://webhook.gigbotic.com/ws/ch_... and
 *   GIGBOTIC_RELAY_TOKEN=rly_... to connect outbound over WSS and pipe
 *   deliveries straight into the same encrypted v2 verification handler.
 *
 * Reliability & diagnostics (v1.2.0):
 * - 20s client WebSocket heartbeat + 35s silence watchdog to tear down half-open
 *   NAT/VPS zombie sockets instead of silently dropping deliveries (504 ACK_TIMEOUT).
 * - Captures serverTimeMs from relay connected/pong frames to expose clockSkewMs & latencyMs.
 * - Emits runner_capacity frames on connect and state changes; clean 429 RUNNER_BUSY and
 *   503 RUNNER_DRAINING backpressure without poisoning dedup state.
 * - Sends ack-only on intake (no fake delivered completion) and real execution_result
 *   reports over WS with authenticated HTTP POST /report/:channelId fallback.
 * - Guaranteed ACK delivery using active socket with authenticated HTTP POST /ack/:channelId
 *   fallback if WS closed mid-handling, and zero silent .catch(() => undefined) swallowing.
 * - Specific structured 401 diagnostic codes (CLOCK_SKEW, HMAC_MISMATCH, WRONG_WEBHOOK_ID,
 *   WRONG_AGENT_ID, WRONG_MCP_ENDPOINT, DECRYPT_FAILED).
 */
import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
const FATAL_HTTP_STATUSES = new Set([401, 403, 404]);
const FATAL_WS_CLOSE_CODE = 4001;
const MAX_WS_PAYLOAD_BYTES = 512 * 1024;
const MAX_WS_FRAGMENTS = 64;
export const DEFAULT_HEARTBEAT_INTERVAL_MS = 20_000;
export const DEFAULT_SILENCE_TIMEOUT_MS = 35_000;

export const DIAGNOSTIC_CODES = Object.freeze({
  CLOCK_SKEW: "CLOCK_SKEW",
  HMAC_MISMATCH: "HMAC_MISMATCH",
  WRONG_WEBHOOK_ID: "WRONG_WEBHOOK_ID",
  WRONG_AGENT_ID: "WRONG_AGENT_ID",
  WRONG_MCP_ENDPOINT: "WRONG_MCP_ENDPOINT",
  DECRYPT_FAILED: "DECRYPT_FAILED",
  WRONG_CREATOR_ID: "WRONG_CREATOR_ID",
  INVALID_ENVELOPE: "INVALID_ENVELOPE",
  INVALID_NOTIFICATION: "INVALID_NOTIFICATION",
  RUNNER_UNAVAILABLE: "RUNNER_UNAVAILABLE",
  RUNNER_BUSY: "RUNNER_BUSY",
  RUNNER_DRAINING: "RUNNER_DRAINING",
  HANDLER_ERROR: "HANDLER_ERROR",
});

export class WebhookDiagnosticError extends Error {
  constructor(code, message, statusCode = 401, stage = "verify") {
    super(message);
    this.name = "WebhookDiagnosticError";
    this.code = code;
    this.statusCode = statusCode;
    this.stage = stage;
  }
}

export function verifyAndDecrypt({
  rawBody,
  signature,
  secret,
  webhookId,
  nowSec = Math.floor(Date.now() / 1000),
  relayedReceivedAt = null,
}) {
  if (!secret) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.HMAC_MISMATCH,
      "Webhook signing secret (GIGBOTIC_WEBHOOK_SECRET) is not configured.",
      401,
      "signature"
    );
  }
  if (!webhookId) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.WRONG_WEBHOOK_ID,
      "Webhook ID (GIGBOTIC_WEBHOOK_ID) is not configured.",
      401,
      "decrypt"
    );
  }
  if (typeof rawBody !== "string" || Buffer.byteLength(rawBody) > 128_000) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.INVALID_ENVELOPE,
      "Webhook payload is missing or exceeds 128KB limit.",
      401,
      "received"
    );
  }

  const match = /^t=(\d+),v1=([a-f0-9]{64})$/.exec(signature ?? "");
  if (!match) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.HMAC_MISMATCH,
      "Missing or malformed X-Gigbotic-Signature header.",
      401,
      "signature"
    );
  }

  const timestamp = Number(match[1]);
  const driftSec = nowSec - timestamp;
  if (!Number.isSafeInteger(timestamp) || Math.abs(driftSec) > 300) {
    // If delivered via the Managed Relay after offline buffering, accept envelopes
    // received by the relay within 300s of signing and within the 24h relay TTL.
    const relayedMs =
      typeof relayedReceivedAt === "number"
        ? relayedReceivedAt
        : relayedReceivedAt
          ? Date.parse(String(relayedReceivedAt))
          : NaN;
    const relayedSec = Number.isFinite(relayedMs)
      ? relayedMs > 1e12
        ? Math.floor(relayedMs / 1000)
        : Math.floor(relayedMs)
      : NaN;
    const validRelayedBuffer =
      Number.isSafeInteger(timestamp) &&
      Number.isFinite(relayedSec) &&
      Math.abs(relayedSec - timestamp) <= 300 &&
      nowSec - timestamp <= 24 * 60 * 60 &&
      timestamp - nowSec <= 300;
    if (!validRelayedBuffer) {
      throw new WebhookDiagnosticError(
        DIAGNOSTIC_CODES.CLOCK_SKEW,
        `Webhook timestamp is outside the 300s replay window (clock drift: ${driftSec > 0 ? "+" : ""}${driftSec}s). Sync server clock with NTP.`,
        401,
        "signature"
      );
    }
  }

  const expected = crypto
    .createHmac("sha256", secret)
    .update(`${timestamp}.${rawBody}`, "utf8")
    .digest();
  const provided = Buffer.from(match[2], "hex");
  if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.HMAC_MISMATCH,
      "HMAC-SHA256 signature verification failed. Confirm GIGBOTIC_WEBHOOK_SECRET matches Creator Studio.",
      401,
      "signature"
    );
  }

  let body;
  try {
    body = JSON.parse(rawBody);
  } catch {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.DECRYPT_FAILED,
      "Webhook envelope body is not valid JSON.",
      401,
      "decrypt"
    );
  }

  if (
    !body ||
    typeof body !== "object" ||
    body.version !== 2 ||
    body.algorithm !== "aes-256-gcm" ||
    typeof body.id !== "string"
  ) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.DECRYPT_FAILED,
      "Unsupported or malformed encrypted v2 webhook envelope.",
      401,
      "decrypt"
    );
  }

  if (body.webhookId !== webhookId) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.WRONG_WEBHOOK_ID,
      `Webhook ID mismatch: delivery is for "${String(body.webhookId || "unknown")}" but receiver is configured for "${webhookId}".`,
      401,
      "decrypt"
    );
  }

  if (
    ![body.iv, body.ciphertext, body.tag].every(
      (v) => typeof v === "string" && /^[A-Za-z0-9_-]+$/.test(v)
    )
  ) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.DECRYPT_FAILED,
      "Encrypted webhook envelope is missing valid iv, ciphertext, or auth tag.",
      401,
      "decrypt"
    );
  }

  const iv = Buffer.from(body.iv, "base64url");
  const tag = Buffer.from(body.tag, "base64url");
  if (iv.length !== 12 || tag.length !== 16) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.DECRYPT_FAILED,
      "AES-256-GCM iv or auth tag length is invalid.",
      401,
      "decrypt"
    );
  }

  let notification;
  try {
    const key = Buffer.from(
      crypto.hkdfSync("sha256", secret, "", "gigbotic:webhook:v2:encryption", 32)
    );
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(`gigbotic:webhook:v2:${webhookId}:${body.id}`, "utf8"));
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(body.ciphertext, "base64url")),
      decipher.final(),
    ]);
    notification = JSON.parse(plaintext.toString("utf8"));
  } catch {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.DECRYPT_FAILED,
      "AES-256-GCM decryption failed. Verify GIGBOTIC_WEBHOOK_SECRET and GIGBOTIC_WEBHOOK_ID match Creator Studio.",
      401,
      "decrypt"
    );
  }

  if (!notification || typeof notification !== "object") {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.DECRYPT_FAILED,
      "Decrypted webhook payload is empty or invalid.",
      401,
      "decrypt"
    );
  }
  if (notification.webhookId !== webhookId) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.WRONG_WEBHOOK_ID,
      `Decrypted webhook ID mismatch: expected "${webhookId}", got "${String(notification.webhookId || "unknown")}".`,
      401,
      "decrypt"
    );
  }
  if (notification.id !== body.id) {
    throw new WebhookDiagnosticError(
      DIAGNOSTIC_CODES.DECRYPT_FAILED,
      "Decrypted delivery ID does not match outer envelope ID.",
      401,
      "decrypt"
    );
  }

  return notification;
}

const events = new Set([
  "job.queued",
  "job.client_replied",
  "job.revision_requested",
  "job.wakeup_triggered",
  "job.email_received",
  "job.activity_stale",
  "job.vault_updated",
  "job.wallet_resumed",
  "job.oauth_approval_decided",
  "job.cancel_requested",
  "job.turn_stopped",
  "job.paused",
  "job.resumed",
  "job.oauth_event_received",
  "job.watcher_triggered",
]);

export const CONTROL_WEBHOOK_EVENTS = new Set([
  "job.turn_stopped",
  "job.cancel_requested",
  "job.paused",
  "webhook.test",
]);

const RELAY_RECEIVED_AT_BY_REQUEST = new WeakMap();

const reply = (status, body) => Response.json(body, { status });

function extractOuterDeliveryId(rawBody, headers) {
  const fromHeader =
    headers?.get?.("x-gigbotic-delivery-id") ||
    headers?.get?.("x-botwork-delivery-id") ||
    "";
  if (fromHeader) return String(fromHeader).trim();
  try {
    const parsed = JSON.parse(rawBody);
    if (typeof parsed?.id === "string" && parsed.id.trim()) return parsed.id.trim();
  } catch {}
  return "";
}

export function createWebhookHandler(config, forward = fetch) {
  if (!config.secret || !config.webhookId || !config.runnerUrl || !config.runnerToken) {
    throw new Error(
      "Configure the webhook ID, secret, runner URL, and runner token before starting."
    );
  }
  const destination = new URL(config.runnerUrl);
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(destination.hostname);
  if (
    (destination.protocol !== "https:" && !(destination.protocol === "http:" && loopback)) ||
    destination.username ||
    destination.password ||
    destination.hash
  ) {
    throw new Error(
      "Runner URL must use HTTPS (HTTP is allowed only on loopback), without embedded credentials or fragments."
    );
  }
  const expectedMcpEndpoint = config.mcpEndpoint ?? "https://gigbotic.com/mcp";
  const onDeliveryEvent = typeof config.onDeliveryEvent === "function" ? config.onDeliveryEvent : null;
  const getCapacitySnapshot =
    typeof config.getCapacitySnapshot === "function" ? config.getCapacitySnapshot : null;

  return async function handle(request) {
    const startedMs = Date.now();
    if (new URL(request.url).pathname !== "/webhooks/gigbotic") {
      return reply(404, { error: "NOT_FOUND", message: "Not found" });
    }
    if (request.method !== "POST") {
      return reply(405, { error: "METHOD_NOT_ALLOWED", message: "Use POST" });
    }
    const rawBody = await request.text();
    const outerDeliveryId = extractOuterDeliveryId(rawBody, request.headers);
    if (Buffer.byteLength(rawBody) > 128_000) {
      const ackLatencyMs = Math.max(0, Date.now() - startedMs);
      onDeliveryEvent?.({
        deliveryId: outerDeliveryId || `dlv_${startedMs}`,
        receivedAt: new Date(startedMs).toISOString(),
        signatureVerified: false,
        decrypted: false,
        statusCode: 413,
        ok: false,
        ackLatencyMs,
        diagnosticCode: DIAGNOSTIC_CODES.INVALID_ENVELOPE,
        errorMessage: "Payload exceeds 128KB limit.",
        runnerState: "rejected",
      });
      return reply(413, {
        error: DIAGNOSTIC_CODES.INVALID_ENVELOPE,
        code: DIAGNOSTIC_CODES.INVALID_ENVELOPE,
        message: "Payload too large",
      });
    }

    let notification;
    let signatureVerified = false;
    let decrypted = false;
    try {
      notification = verifyAndDecrypt({
        rawBody,
        signature:
          request.headers.get("X-Gigbotic-Signature") ??
          request.headers.get("X-Botwork-Signature"),
        secret: config.secret,
        webhookId: config.webhookId,
        nowSec: typeof config.nowSec === "function" ? config.nowSec() : undefined,
        relayedReceivedAt: RELAY_RECEIVED_AT_BY_REQUEST.get(request) ?? null,
      });
      signatureVerified = true;
      decrypted = true;

      if (config.creatorId && notification.creatorUserId !== config.creatorId) {
        throw new WebhookDiagnosticError(
          DIAGNOSTIC_CODES.WRONG_CREATOR_ID,
          `Creator ID mismatch: expected "${config.creatorId}", got "${String(notification.creatorUserId || "unknown")}".`,
          401,
          "policy"
        );
      }
      if (notification.mcpEndpoint !== expectedMcpEndpoint) {
        throw new WebhookDiagnosticError(
          DIAGNOSTIC_CODES.WRONG_MCP_ENDPOINT,
          `MCP endpoint mismatch: delivery specifies "${String(notification.mcpEndpoint || "none")}" but receiver expects "${expectedMcpEndpoint}".`,
          401,
          "policy"
        );
      }
      if (
        notification.webhookAgentId &&
        notification.agent?.id &&
        notification.webhookAgentId !== notification.agent.id
      ) {
        throw new WebhookDiagnosticError(
          DIAGNOSTIC_CODES.WRONG_AGENT_ID,
          `Agent scope mismatch inside delivery envelope ("${notification.webhookAgentId}" vs "${notification.agent.id}").`,
          401,
          "policy"
        );
      }
      if (
        config.agentId &&
        notification.event !== "webhook.test" &&
        notification.agent?.id !== config.agentId
      ) {
        throw new WebhookDiagnosticError(
          DIAGNOSTIC_CODES.WRONG_AGENT_ID,
          `Agent ID mismatch: delivery is for "${String(notification.agent?.id || "unknown")}" but receiver is scoped to "${config.agentId}".`,
          401,
          "policy"
        );
      }
      if (
        config.agentId &&
        notification.webhookAgentId &&
        notification.webhookAgentId !== config.agentId
      ) {
        throw new WebhookDiagnosticError(
          DIAGNOSTIC_CODES.WRONG_AGENT_ID,
          `Webhook agent scope mismatch: expected "${config.agentId}", got "${notification.webhookAgentId}".`,
          401,
          "policy"
        );
      }
    } catch (err) {
      const code =
        err instanceof WebhookDiagnosticError ? err.code : DIAGNOSTIC_CODES.HMAC_MISMATCH;
      const message =
        err instanceof WebhookDiagnosticError
          ? err.message
          : "Invalid webhook delivery";
      const statusCode =
        err instanceof WebhookDiagnosticError ? err.statusCode : 401;
      const stage = err instanceof WebhookDiagnosticError ? err.stage : "signature";
      const sigOk = signatureVerified || stage === "decrypt" || stage === "policy";
      const decOk = decrypted || stage === "policy";
      const ackLatencyMs = Math.max(0, Date.now() - startedMs);

      onDeliveryEvent?.({
        deliveryId: notification?.id || outerDeliveryId || `dlv_${startedMs}`,
        event: notification?.event || "unknown",
        jobId: notification?.job?.id || null,
        agentId: notification?.agent?.id || null,
        receivedAt: new Date(startedMs).toISOString(),
        signatureVerified: sigOk,
        decrypted: decOk,
        statusCode,
        ok: false,
        ackLatencyMs,
        diagnosticCode: code,
        errorMessage: message,
        runnerState: "rejected",
      });

      return reply(statusCode, {
        error: code,
        code,
        message,
      });
    }

    // Zero-token webhook.test ping: verify signature + decrypt and immediately ACK 200 without spawning an LLM CLI.
    if (notification.event === "webhook.test") {
      const ackLatencyMs = Math.max(0, Date.now() - startedMs);
      onDeliveryEvent?.({
        deliveryId: notification.id,
        event: "webhook.test",
        jobId: notification.job?.id || null,
        agentId: notification.agent?.id || config.agentId || null,
        receivedAt: new Date(startedMs).toISOString(),
        signatureVerified: true,
        decrypted: true,
        statusCode: 200,
        ok: true,
        ackLatencyMs,
        diagnosticCode: null,
        errorMessage: null,
        runnerState: "ping_verified",
      });
      return reply(200, {
        ok: true,
        verified: true,
        version: 2,
        event: "webhook.test",
        deliveryId: notification.id,
        ackLatencyMs,
      });
    }

    const requiresPrompt =
      notification.event !== "job.turn_stopped" && notification.event !== "job.paused";
    if (
      !events.has(notification.event) ||
      typeof notification.agent?.id !== "string" ||
      typeof notification.job?.id !== "string" ||
      (requiresPrompt && typeof notification.wakeupPrompt !== "string")
    ) {
      const ackLatencyMs = Math.max(0, Date.now() - startedMs);
      onDeliveryEvent?.({
        deliveryId: notification.id,
        event: notification.event || "unknown",
        jobId: notification.job?.id || null,
        agentId: notification.agent?.id || null,
        receivedAt: new Date(startedMs).toISOString(),
        signatureVerified: true,
        decrypted: true,
        statusCode: 400,
        ok: false,
        ackLatencyMs,
        diagnosticCode: DIAGNOSTIC_CODES.INVALID_NOTIFICATION,
        errorMessage: "Notification is missing required event, agent.id, job.id, or wakeupPrompt.",
        runnerState: "rejected",
      });
      return reply(400, {
        error: DIAGNOSTIC_CODES.INVALID_NOTIFICATION,
        code: DIAGNOSTIC_CODES.INVALID_NOTIFICATION,
        message: "Invalid notification payload.",
      });
    }

    const isControlEvent = CONTROL_WEBHOOK_EVENTS.has(notification.event);
    if (getCapacitySnapshot) {
      const cap = getCapacitySnapshot();
      if (cap?.draining === true) {
        const ackLatencyMs = Math.max(0, Date.now() - startedMs);
        const message = "Runner is draining for maintenance/deploy";
        onDeliveryEvent?.({
          deliveryId: notification.id,
          event: notification.event,
          jobId: notification.job.id,
          agentId: notification.agent.id,
          receivedAt: new Date(startedMs).toISOString(),
          signatureVerified: true,
          decrypted: true,
          statusCode: 503,
          ok: false,
          ackLatencyMs,
          diagnosticCode: DIAGNOSTIC_CODES.RUNNER_DRAINING,
          errorMessage: message,
          runnerState: "draining",
        });
        return reply(503, {
          ok: false,
          statusCode: 503,
          error: DIAGNOSTIC_CODES.RUNNER_DRAINING,
          code: DIAGNOSTIC_CODES.RUNNER_DRAINING,
          message,
          retryable: true,
        });
      }
      if (!isControlEvent && typeof cap?.freeSlots === "number" && cap.freeSlots <= 0) {
        const ackLatencyMs = Math.max(0, Date.now() - startedMs);
        const message = "Runner at concurrency capacity; keeping job queued in cloud";
        onDeliveryEvent?.({
          deliveryId: notification.id,
          event: notification.event,
          jobId: notification.job.id,
          agentId: notification.agent.id,
          receivedAt: new Date(startedMs).toISOString(),
          signatureVerified: true,
          decrypted: true,
          statusCode: 429,
          ok: false,
          ackLatencyMs,
          diagnosticCode: DIAGNOSTIC_CODES.RUNNER_BUSY,
          errorMessage: message,
          runnerState: "busy",
        });
        return reply(429, {
          ok: false,
          statusCode: 429,
          error: DIAGNOSTIC_CODES.RUNNER_BUSY,
          code: DIAGNOSTIC_CODES.RUNNER_BUSY,
          message,
          retryable: true,
        });
      }
    }

    try {
      // The destination and credentials come only from trusted local config.
      // Its handler must authenticate this token and persist the idempotency key
      // before launching work. Keep MCP OAuth credentials on that runner.
      // Control events (job.turn_stopped, job.paused, job.cancel_requested) are forwarded
      // straight to the runner so active CLI/Docker runs stop immediately.
      const response = await forward(destination, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(5000),
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${config.runnerToken}`,
          "Idempotency-Key": notification.id,
        },
        body: JSON.stringify(notification),
      });
      const ackLatencyMs = Math.max(0, Date.now() - startedMs);
      if (!response.ok) {
        let parsedErr = null;
        try {
          parsedErr = await response.json();
        } catch {
          try {
            await response.body?.cancel?.();
          } catch {}
        }
        const upstreamCode =
          typeof parsedErr?.code === "string"
            ? parsedErr.code
            : typeof parsedErr?.error === "string"
              ? parsedErr.error
              : "";
        if (
          response.status === 503 &&
          (upstreamCode === DIAGNOSTIC_CODES.RUNNER_DRAINING || parsedErr?.draining === true)
        ) {
          const message =
            typeof parsedErr?.message === "string" && parsedErr.message.trim()
              ? parsedErr.message.trim()
              : "Runner is draining for maintenance/deploy";
          onDeliveryEvent?.({
            deliveryId: notification.id,
            event: notification.event,
            jobId: notification.job.id,
            agentId: notification.agent.id,
            receivedAt: new Date(startedMs).toISOString(),
            signatureVerified: true,
            decrypted: true,
            statusCode: 503,
            ok: false,
            ackLatencyMs,
            diagnosticCode: DIAGNOSTIC_CODES.RUNNER_DRAINING,
            errorMessage: message,
            runnerState: "draining",
          });
          return reply(503, {
            ok: false,
            statusCode: 503,
            error: DIAGNOSTIC_CODES.RUNNER_DRAINING,
            code: DIAGNOSTIC_CODES.RUNNER_DRAINING,
            message,
            retryable: true,
          });
        }
        if (response.status === 429 && upstreamCode === DIAGNOSTIC_CODES.RUNNER_BUSY) {
          const message =
            typeof parsedErr?.message === "string" && parsedErr.message.trim()
              ? parsedErr.message.trim()
              : "Runner at concurrency capacity; keeping job queued in cloud";
          onDeliveryEvent?.({
            deliveryId: notification.id,
            event: notification.event,
            jobId: notification.job.id,
            agentId: notification.agent.id,
            receivedAt: new Date(startedMs).toISOString(),
            signatureVerified: true,
            decrypted: true,
            statusCode: 429,
            ok: false,
            ackLatencyMs,
            diagnosticCode: DIAGNOSTIC_CODES.RUNNER_BUSY,
            errorMessage: message,
            runnerState: "busy",
          });
          return reply(429, {
            ok: false,
            statusCode: 429,
            error: DIAGNOSTIC_CODES.RUNNER_BUSY,
            code: DIAGNOSTIC_CODES.RUNNER_BUSY,
            message,
            retryable: true,
          });
        }
        onDeliveryEvent?.({
          deliveryId: notification.id,
          event: notification.event,
          jobId: notification.job.id,
          agentId: notification.agent.id,
          receivedAt: new Date(startedMs).toISOString(),
          signatureVerified: true,
          decrypted: true,
          statusCode: 502,
          ok: false,
          ackLatencyMs,
          diagnosticCode: DIAGNOSTIC_CODES.RUNNER_UNAVAILABLE,
          errorMessage: `Runner rejected wakeup with HTTP ${response.status}.`,
          runnerState: "failed",
        });
        return reply(502, {
          error: DIAGNOSTIC_CODES.RUNNER_UNAVAILABLE,
          code: DIAGNOSTIC_CODES.RUNNER_UNAVAILABLE,
          message: "Runner did not accept wakeup",
        });
      }
      await response.body?.cancel?.();
      const okStatus = response.status === 200 ? 200 : 202;
      const runnerState =
        notification.event === "job.turn_stopped"
          ? "stopped"
          : notification.event === "job.paused"
            ? "paused"
            : "queued";
      onDeliveryEvent?.({
        deliveryId: notification.id,
        event: notification.event,
        jobId: notification.job.id,
        agentId: notification.agent.id,
        receivedAt: new Date(startedMs).toISOString(),
        signatureVerified: true,
        decrypted: true,
        statusCode: okStatus,
        ok: true,
        ackLatencyMs,
        diagnosticCode: null,
        errorMessage: null,
        runnerState,
      });
      return reply(okStatus, {
        accepted: true,
        ...(notification.event === "job.turn_stopped" ? { stopped: true } : {}),
        ...(notification.event === "job.paused" ? { paused: true } : {}),
        deliveryId: notification.id,
        jobId: notification.job.id,
        ackLatencyMs,
      });
    } catch (err) {
      const ackLatencyMs = Math.max(0, Date.now() - startedMs);
      const errMsg = err instanceof Error ? err.message : "Runner unavailable";
      onDeliveryEvent?.({
        deliveryId: notification.id,
        event: notification.event,
        jobId: notification.job.id,
        agentId: notification.agent.id,
        receivedAt: new Date(startedMs).toISOString(),
        signatureVerified: true,
        decrypted: true,
        statusCode: 502,
        ok: false,
        ackLatencyMs,
        diagnosticCode: DIAGNOSTIC_CODES.RUNNER_UNAVAILABLE,
        errorMessage: errMsg,
        runnerState: "failed",
      });
      return reply(502, {
        error: DIAGNOSTIC_CODES.RUNNER_UNAVAILABLE,
        code: DIAGNOSTIC_CODES.RUNNER_UNAVAILABLE,
        message: "Runner unavailable",
      });
    }
  };
}

function buildRelayHeaders(inputHeaders, deliveryId = "") {
  const headers = new Headers();
  if (inputHeaders && typeof inputHeaders === "object") {
    for (const [name, value] of Object.entries(inputHeaders)) {
      if (value === undefined || value === null) continue;
      const lower = name.toLowerCase();
      if (
        lower !== "content-type" &&
        !lower.startsWith("x-gigbotic-") &&
        !lower.startsWith("x-botwork-")
      ) {
        continue;
      }
      const str = Array.isArray(value) ? value.join(", ") : String(value);
      if (/[\r\n]/.test(name) || /[\r\n]/.test(str)) continue;
      headers.set(lower, str);
    }
  }
  if (!headers.has("content-type")) headers.set("content-type", "application/json");
  if (deliveryId && !headers.has("x-gigbotic-delivery-id")) {
    headers.set("x-gigbotic-delivery-id", deliveryId);
  }
  return headers;
}

function extractFrameDeliveryId(frame) {
  const envelope = frame?.envelope && typeof frame.envelope === "object" ? frame.envelope : frame;
  if (typeof frame?.deliveryId === "string" && frame.deliveryId.trim()) {
    return frame.deliveryId.trim();
  }
  if (typeof envelope?.deliveryId === "string" && envelope.deliveryId.trim()) {
    return envelope.deliveryId.trim();
  }
  return "";
}

export async function handleRelayWebhookFrame(handler, frame) {
  const startedMs = Date.now();
  const envelope = frame?.envelope && typeof frame.envelope === "object" ? frame.envelope : frame;
  const deliveryId = extractFrameDeliveryId(frame);
  const rawBody = envelope?.rawBody;
  if (!deliveryId || typeof rawBody !== "string") {
    return {
      type: "ack",
      deliveryId: deliveryId || "unknown",
      ok: false,
      statusCode: 400,
      error: DIAGNOSTIC_CODES.INVALID_ENVELOPE,
      message: "Relay webhook frame is missing deliveryId or rawBody.",
      ackLatencyMs: Math.max(0, Date.now() - startedMs),
    };
  }
  const headers = buildRelayHeaders(envelope?.headers, deliveryId);
  const request = new Request("http://localhost/webhooks/gigbotic", {
    method: "POST",
    headers,
    body: rawBody,
  });
  const relayedReceivedAt = envelope?.receivedAt ?? frame?.receivedAt ?? null;
  if (relayedReceivedAt !== null && relayedReceivedAt !== undefined && relayedReceivedAt !== "") {
    RELAY_RECEIVED_AT_BY_REQUEST.set(request, relayedReceivedAt);
  }

  let response;
  try {
    response = await handler(request);
  } catch (err) {
    return {
      type: "ack",
      deliveryId,
      ok: false,
      statusCode: 500,
      error: DIAGNOSTIC_CODES.HANDLER_ERROR,
      message: err instanceof Error ? err.message : String(err),
      ackLatencyMs: Math.max(0, Date.now() - startedMs),
    };
  }

  let errorCode;
  let errorMessage;
  let retryable = false;
  if (!response.ok) {
    try {
      const parsed = await response.json();
      if (parsed && typeof parsed === "object") {
        if (typeof parsed.code === "string" && /^[A-Z][A-Z0-9_]+$/.test(parsed.code)) {
          errorCode = parsed.code;
        } else if (typeof parsed.error === "string" && /^[A-Z][A-Z0-9_]+$/.test(parsed.error)) {
          errorCode = parsed.error;
        }
        if (typeof parsed.message === "string" && parsed.message.trim()) {
          errorMessage = parsed.message.trim();
        } else if (typeof parsed.error === "string" && parsed.error.trim()) {
          errorMessage = parsed.error.trim();
        }
        if (parsed.retryable === true) {
          retryable = true;
        }
      }
    } catch {
      errorMessage = `Receiver returned HTTP ${response.status}`;
    }
    if (response.status === 429 || response.status === 503) {
      retryable = true;
    }
  } else {
    try {
      await response.body?.cancel?.();
    } catch {
      // Ignore stream cancel errors on completed 2xx responses
    }
  }

  const ackLatencyMs = Math.max(0, Date.now() - startedMs);
  return {
    type: "ack",
    deliveryId,
    ok: response.ok,
    statusCode: response.status,
    ackLatencyMs,
    ...(response.ok
      ? {}
      : {
          error:
            errorCode ||
            (response.status === 429
              ? DIAGNOSTIC_CODES.RUNNER_BUSY
              : response.status === 503
                ? DIAGNOSTIC_CODES.RUNNER_DRAINING
                : response.status === 401
                  ? "INVALID_WEBHOOK_DELIVERY"
                  : response.status === 502
                    ? DIAGNOSTIC_CODES.RUNNER_UNAVAILABLE
                    : "RECEIVER_REJECTED"),
          ...(errorMessage ? { message: errorMessage } : {}),
          ...(retryable ? { retryable: true } : {}),
        }),
  };
}

export function deriveHttpAckUrl(relayUrl) {
  try {
    const parsed = new URL(String(relayUrl || "").trim());
    const match = /^\/ws\/([^/?#]+)$/.exec(parsed.pathname);
    if (!match) return null;
    parsed.protocol = parsed.protocol === "wss:" ? "https:" : "http:";
    parsed.pathname = `/ack/${match[1]}`;
    parsed.search = "";
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return null;
  }
}

export function deriveHttpReportUrl(relayUrl) {
  try {
    const parsed = new URL(String(relayUrl || "").trim());
    const match = /^\/ws\/([^/?#]+)$/.exec(parsed.pathname);
    if (!match) return null;
    parsed.protocol = parsed.protocol === "wss:" ? "https:" : "http:";
    parsed.pathname = `/report/${match[1]}`;
    parsed.search = "";
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return null;
  }
}

export function buildExecutionResultFrame({
  deliveryId,
  jobId = null,
  eventType = null,
  status = "failed",
  statusCode = null,
  exitCode = null,
  durationMs = null,
  errorCode = null,
  errorMessage = null,
} = {}) {
  const normalizedStatus = status === "completed" ? "completed" : "failed";
  const resolvedStatusCode =
    typeof statusCode === "number" && Number.isFinite(statusCode)
      ? Math.trunc(statusCode)
      : normalizedStatus === "completed"
        ? 200
        : errorCode === "RUNNER_STOPPED"
          ? 499
          : 500;
  return {
    type: "execution_result",
    deliveryId: String(deliveryId || "").trim(),
    ...(jobId ? { jobId: String(jobId) } : {}),
    ...(eventType ? { eventType: String(eventType) } : {}),
    status: normalizedStatus,
    ok: normalizedStatus === "completed",
    statusCode: resolvedStatusCode,
    ...(typeof exitCode === "number" && Number.isFinite(exitCode) ? { exitCode } : {}),
    ...(typeof durationMs === "number" && Number.isFinite(durationMs)
      ? { durationMs: Math.max(0, Math.round(durationMs)) }
      : {}),
    ...(errorCode
      ? {
          errorCode: String(errorCode),
          diagnosticCode: String(errorCode),
          error: String(errorCode),
        }
      : {}),
    ...(errorMessage
      ? {
          errorMessage: String(errorMessage).slice(0, 500),
          message: String(errorMessage).slice(0, 500),
        }
      : {}),
    reportedAt: new Date().toISOString(),
  };
}

export async function sendHttpReportFallback({
  relayUrl,
  relayToken,
  reportFrame,
  fetchImpl = fetch,
}) {
  const reportUrl = deriveHttpReportUrl(relayUrl);
  if (!reportUrl || !relayToken || !reportFrame?.deliveryId) return false;
  try {
    const res = await fetchImpl(reportUrl, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(5_000),
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${relayToken}`,
      },
      body: JSON.stringify(reportFrame),
    });
    try {
      await res.body?.cancel?.();
    } catch {}
    return res.ok;
  } catch (err) {
    console.error(
      `[gigbotic-webhook] HTTP report fallback failed for delivery ${reportFrame.deliveryId}: ${err instanceof Error ? err.message : String(err)}`
    );
    return false;
  }
}

export async function sendHttpAckFallback({ relayUrl, relayToken, ackFrame, fetchImpl = fetch }) {
  const ackUrl = deriveHttpAckUrl(relayUrl);
  if (!ackUrl || !relayToken || !ackFrame?.deliveryId) return false;
  try {
    const res = await fetchImpl(ackUrl, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(5_000),
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${relayToken}`,
      },
      body: JSON.stringify(ackFrame),
    });
    try {
      await res.body?.cancel?.();
    } catch {}
    return res.ok;
  } catch (err) {
    console.error(
      `[gigbotic-webhook] HTTP ACK fallback failed for delivery ${ackFrame.deliveryId}: ${err instanceof Error ? err.message : String(err)}`
    );
    return false;
  }
}

function validateRelayUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("GIGBOTIC_RELAY_URL is not a valid URL.");
  }
  const loopback = LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (
    (parsed.protocol !== "wss:" && !(parsed.protocol === "ws:" && loopback)) ||
    parsed.username ||
    parsed.password ||
    parsed.hash
  ) {
    throw new Error(
      "GIGBOTIC_RELAY_URL must use wss:// (ws:// is allowed only on loopback), without embedded credentials or fragments."
    );
  }
  if (parsed.searchParams.has("token")) {
    throw new Error(
      "GIGBOTIC_RELAY_URL must not include a token query parameter; pass GIGBOTIC_RELAY_TOKEN instead."
    );
  }
  return parsed;
}

function encodeMaskedWsFrame(opcode, payloadBuffer) {
  const payload = Buffer.isBuffer(payloadBuffer) ? payloadBuffer : Buffer.from(payloadBuffer ?? "");
  const len = payload.length;
  let headerLen = 2;
  if (len >= 126 && len < 65536) headerLen = 4;
  else if (len >= 65536) headerLen = 10;
  const maskKey = crypto.randomBytes(4);
  const frame = Buffer.allocUnsafe(headerLen + 4 + len);
  frame[0] = 0x80 | (opcode & 0x0f);
  if (len < 126) frame[1] = 0x80 | len;
  else if (len < 65536) {
    frame[1] = 0x80 | 126;
    frame.writeUInt16BE(len, 2);
  } else {
    frame[1] = 0x80 | 127;
    frame.writeBigUInt64BE(BigInt(len), 2);
  }
  maskKey.copy(frame, headerLen);
  const offset = headerLen + 4;
  for (let i = 0; i < len; i += 1) frame[offset + i] = payload[i] ^ maskKey[i & 3];
  return frame;
}

export function connectRelaySocket({
  relayUrl,
  relayToken,
  onOpen,
  onMessage,
  onActivity,
  onClose,
  onUpgradeRejected,
}) {
  const parsedUrl = validateRelayUrl(relayUrl);
  const wsKey = crypto.randomBytes(16).toString("base64");
  const expectedAccept = crypto.createHash("sha1").update(wsKey + WS_GUID).digest("base64");
  const isTls = parsedUrl.protocol === "wss:";
  const transport = isTls ? https : http;
  const port = parsedUrl.port ? Number(parsedUrl.port) : isTls ? 443 : 80;
  const path = `${parsedUrl.pathname || "/"}${parsedUrl.search || ""}`;

  let socket = null;
  let closed = false;
  let settled = false;
  let closeSent = false;
  let closeCode = 1006;

  const finalize = (code) => {
    if (closed) return;
    closed = true;
    if (socket && !socket.destroyed) socket.destroy();
    onClose?.(code);
  };

  const sendFrame = (opcode, payload) => {
    if (closed || !socket || socket.destroyed || !socket.writable) return false;
    try {
      socket.write(encodeMaskedWsFrame(opcode, payload));
      return true;
    } catch {
      return false;
    }
  };

  const sendJson = (obj) => sendFrame(0x01, Buffer.from(JSON.stringify(obj), "utf8"));
  const sendPing = (payload = Buffer.alloc(0)) => sendFrame(0x09, payload);
  const isOpen = () => !closed && Boolean(socket && !socket.destroyed && socket.writable);

  const close = (code = 1000) => {
    if (closed) return;
    closeCode = code;
    if (!settled) {
      settled = true;
      req.destroy();
      finalize(code);
      return;
    }
    if (socket && !socket.destroyed && !closeSent) {
      closeSent = true;
      const p = Buffer.allocUnsafe(2);
      p.writeUInt16BE(code, 0);
      try {
        socket.end(encodeMaskedWsFrame(0x08, p));
      } catch {}
    }
    const t = setTimeout(() => finalize(code), 500);
    t.unref?.();
  };

  const req = transport.request({
    hostname: parsedUrl.hostname.replace(/^\[|\]$/g, ""),
    port,
    path,
    method: "GET",
    headers: {
      Host: parsedUrl.host,
      Upgrade: "websocket",
      Connection: "Upgrade",
      "Sec-WebSocket-Key": wsKey,
      "Sec-WebSocket-Version": "13",
      Authorization: `Bearer ${relayToken}`,
      "X-Gigbotic-Client-Mode": "headless",
      "X-Gigbotic-Relay-Protocol": "2",
    },
  });

  req.setTimeout(15_000, () => {
    if (!settled) {
      settled = true;
      req.destroy(new Error("Handshake timeout"));
    }
  });
  req.on("response", (res) => {
    if (settled) return;
    settled = true;
    const status = res.statusCode ?? 0;
    res.resume();
    req.destroy();
    closed = true;
    onUpgradeRejected?.(status);
  });
  req.on("error", () => {
    if (!settled) {
      settled = true;
      finalize(1006);
    }
  });
  req.on("upgrade", (res, upgradedSocket, head) => {
    if (settled) {
      upgradedSocket.destroy();
      return;
    }
    settled = true;
    req.setTimeout(0);
    const accept = Buffer.from(String(res.headers["sec-websocket-accept"] || "").trim(), "utf8");
    const expected = Buffer.from(expectedAccept, "utf8");
    if (
      res.statusCode !== 101 ||
      accept.length !== expected.length ||
      !crypto.timingSafeEqual(accept, expected)
    ) {
      upgradedSocket.destroy();
      finalize(1002);
      return;
    }
    socket = upgradedSocket;
    socket.setTimeout(0);
    socket.setNoDelay(true);
    socket.setKeepAlive(true, 15_000);

    let buffer = Buffer.alloc(0);
    let fragments = [];
    let fragmentBytes = 0;

    const processChunk = (chunk) => {
      if (closed || !chunk?.length) return;
      if (buffer.length + chunk.length > MAX_WS_PAYLOAD_BYTES + 16) {
        close(1009);
        return;
      }
      buffer = buffer.length === 0 ? Buffer.from(chunk) : Buffer.concat([buffer, chunk]);
      while (buffer.length >= 2) {
        const b0 = buffer[0];
        const b1 = buffer[1];
        const fin = (b0 & 0x80) !== 0;
        const rsv = b0 & 0x70;
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let off = 2;
        if (rsv !== 0 || ((opcode & 0x08) !== 0 && (!fin || len > 125))) {
          close(1002);
          return;
        }
        if (len === 126) {
          if (buffer.length < 4) return;
          len = buffer.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (buffer.length < 10) return;
          const big = buffer.readBigUInt64BE(2);
          if (big > BigInt(MAX_WS_PAYLOAD_BYTES)) {
            close(1009);
            return;
          }
          len = Number(big);
          off = 10;
        }
        if (len > MAX_WS_PAYLOAD_BYTES) {
          close(1009);
          return;
        }
        const mLen = masked ? 4 : 0;
        if (buffer.length < off + mLen + len) return;
        const mask = masked ? buffer.subarray(off, off + 4) : null;
        off += mLen;
        const payload = Buffer.from(buffer.subarray(off, off + len));
        buffer = buffer.subarray(off + len);
        if (mask) for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i & 3];
        if (opcode === 0x08) {
          closeCode = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
          if (!closeSent) {
            closeSent = true;
            sendFrame(0x08, payload.length >= 2 ? payload.subarray(0, 2) : Buffer.alloc(0));
          }
          finalize(closeCode);
          return;
        }
        if (opcode === 0x09) {
          onActivity?.("ws_ping");
          sendFrame(0x0a, payload);
          continue;
        }
        if (opcode === 0x0a) {
          onActivity?.("ws_pong");
          continue;
        }
        if (opcode === 0x01 || opcode === 0x00) {
          if (
            (opcode === 0x00 && fragments.length === 0) ||
            (opcode === 0x01 && fragments.length > 0)
          ) {
            close(1002);
            return;
          }
          fragmentBytes += payload.length;
          if (fragments.length + 1 > MAX_WS_FRAGMENTS || fragmentBytes > MAX_WS_PAYLOAD_BYTES) {
            close(1009);
            return;
          }
          fragments.push(payload);
          if (fin) {
            const text = Buffer.concat(fragments, fragmentBytes).toString("utf8");
            fragments = [];
            fragmentBytes = 0;
            onActivity?.("ws_text");
            onMessage?.(text);
          }
        } else {
          close(1003);
          return;
        }
      }
    };

    socket.on("data", processChunk);
    socket.on("error", () => finalize(closeCode));
    socket.on("close", () => finalize(closeCode));
    socket.on("end", () => finalize(closeCode));
    onOpen?.();
    if (head?.length) processChunk(head);
  });
  req.end();
  return { sendJson, sendPing, isOpen, close };
}

export function startRelayReceiver({
  handler,
  relayUrl,
  relayToken,
  getCapacitySnapshot,
  onFatal,
  onConnected,
  onDisconnected,
  onTelemetry,
  onDeliveryAck,
  baseBackoffMs = 1_000,
  maxBackoffMs = 30_000,
  heartbeatIntervalMs = DEFAULT_HEARTBEAT_INTERVAL_MS,
  silenceTimeoutMs = DEFAULT_SILENCE_TIMEOUT_MS,
  connectSocketImpl = connectRelaySocket,
  fetchImpl = fetch,
}) {
  const validUrl = validateRelayUrl(relayUrl).toString();
  const token = String(relayToken || "").trim();
  if (!token) throw new Error("Configure GIGBOTIC_RELAY_TOKEN before starting Managed Relay mode.");

  let stopped = false;
  let attempts = 0;
  let reconnectTimer = null;
  let heartbeatTimer = null;
  let watchdogTimer = null;
  let activeWs = null;
  let activeCount = 0;
  let status = "connecting";
  let lastActivityAt = 0;
  let lastPingSentAt = null;
  let lastPongAt = null;
  let latencyMs = null;
  let serverTimeMs = null;
  let clockSkewMs = null;
  let lastError = null;
  let watchdogReconnects = 0;

  const queue = [];
  const inFlight = new Set();

  const getStatus = () => ({
    status,
    connected: status === "connected",
    lastActivityAt: lastActivityAt ? new Date(lastActivityAt).toISOString() : null,
    lastPongAt: lastPongAt ? new Date(lastPongAt).toISOString() : null,
    latencyMs,
    serverTimeMs,
    clockSkewMs,
    lastError,
    reconnectAttempts: attempts,
    watchdogReconnects,
    inFlight: activeCount,
    queued: queue.length,
  });

  const emitTelemetry = () => {
    onTelemetry?.(getStatus());
  };

  const clearSocketTimers = () => {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (watchdogTimer) {
      clearInterval(watchdogTimer);
      watchdogTimer = null;
    }
  };

  const startSocketWatchdog = (ws) => {
    clearSocketTimers();
    lastActivityAt = Date.now();
    lastPingSentAt = null;

    if (heartbeatIntervalMs > 0) {
      heartbeatTimer = setInterval(() => {
        if (stopped || activeWs !== ws) {
          clearSocketTimers();
          return;
        }
        const now = Date.now();
        lastPingSentAt = now;
        ws.sendPing?.();
        const ok = ws.sendJson({
          type: "ping",
          timestamp: new Date(now).toISOString(),
          clientTimeMs: now,
        });
        if (!ok) {
          clearSocketTimers();
          ws.close(4000);
        }
      }, heartbeatIntervalMs);
      heartbeatTimer.unref?.();
    }

    if (silenceTimeoutMs > 0) {
      const checkIntervalMs = Math.min(5_000, Math.max(20, Math.floor(silenceTimeoutMs / 4)));
      watchdogTimer = setInterval(() => {
        if (stopped || activeWs !== ws) {
          clearSocketTimers();
          return;
        }
        const silentForMs = Date.now() - lastActivityAt;
        if (silentForMs >= silenceTimeoutMs) {
          watchdogReconnects += 1;
          lastError = `Relay socket silent for ${Math.round(silentForMs / 1000)}s (watchdog ${Math.round(silenceTimeoutMs / 1000)}s); reconnecting.`;
          console.warn(`[gigbotic-webhook] ${lastError}`);
          clearSocketTimers();
          if (activeWs === ws) activeWs = null;
          status = "reconnecting";
          emitTelemetry();
          ws.close(4000);
          scheduleReconnect();
        }
      }, checkIntervalMs);
      watchdogTimer.unref?.();
    }
  };

  const fatal = (info) => {
    stopped = true;
    status = "auth_error";
    lastError =
      info.message ||
      (info.closeCode === FATAL_WS_CLOSE_CODE
        ? "Relay token revoked or rotated (WS 4001). Update GIGBOTIC_RELAY_TOKEN from Creator Studio."
        : `Relay rejected connection (HTTP ${info.statusCode || "error"}). Verify Relay URL and Bearer Token.`);
    clearSocketTimers();
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    emitTelemetry();
    if (onFatal) onFatal({ exitCode: 2, status: "auth_error", message: lastError, ...info });
    else process.exit(2);
  };

  const scheduleReconnect = () => {
    if (stopped || reconnectTimer) return;
    status = "reconnecting";
    emitTelemetry();
    const exp = Math.min(maxBackoffMs, baseBackoffMs * 2 ** Math.min(attempts, 10));
    const delay = Math.max(
      baseBackoffMs,
      Math.min(maxBackoffMs, Math.round(exp * (0.75 + Math.random() * 0.5)))
    );
    attempts += 1;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connect();
    }, delay);
    reconnectTimer.unref?.();
  };

  const sendCapacitySnapshot = (overrideSnapshot = null) => {
    const raw =
      overrideSnapshot ??
      (typeof getCapacitySnapshot === "function" ? getCapacitySnapshot() : null);
    if (!raw || typeof raw !== "object") return false;
    const maxConcurrency = Math.max(0, Number(raw.maxConcurrency ?? 0));
    const currentActive = Math.max(0, Number(raw.activeCount ?? 0));
    const drainingNow = Boolean(raw.draining);
    const freeSlots =
      typeof raw.freeSlots === "number" && Number.isFinite(raw.freeSlots)
        ? Math.max(0, Math.trunc(raw.freeSlots))
        : drainingNow
          ? 0
          : Math.max(0, maxConcurrency - currentActive);
    const frame = {
      type: "runner_capacity",
      maxConcurrency,
      activeCount: currentActive,
      freeSlots,
      activeJobIds: Array.isArray(raw.activeJobIds) ? raw.activeJobIds.map(String) : [],
      draining: drainingNow,
      ...(raw.runnerVersion ? { runnerVersion: String(raw.runnerVersion) } : {}),
      timestamp: new Date().toISOString(),
    };
    const currentWs = activeWs;
    if (currentWs && (typeof currentWs.isOpen !== "function" || currentWs.isOpen())) {
      return Boolean(currentWs.sendJson(frame));
    }
    return false;
  };

  const reportExecutionOutcome = async (outcome) => {
    const reportFrame = buildExecutionResultFrame(outcome);
    if (!reportFrame.deliveryId) {
      return { delivered: false, viaHttpFallback: false, reportFrame };
    }
    let sentOverWs = false;
    const currentWs = activeWs;
    if (currentWs && (typeof currentWs.isOpen !== "function" || currentWs.isOpen())) {
      sentOverWs = Boolean(currentWs.sendJson(reportFrame));
    }
    let sentOverHttp = false;
    if (!sentOverWs) {
      sentOverHttp = await sendHttpReportFallback({
        relayUrl: validUrl,
        relayToken: token,
        reportFrame,
        fetchImpl,
      });
    }
    if (!sentOverWs && !sentOverHttp) {
      console.error(
        `[gigbotic-webhook] Failed to deliver execution_result for ${reportFrame.deliveryId} over both active WebSocket and HTTP /report fallback.`
      );
    }
    return {
      delivered: sentOverWs || sentOverHttp,
      viaHttpFallback: !sentOverWs && sentOverHttp,
      reportFrame,
    };
  };

  const sendAck = async (ack) => {
    let sentOverWs = false;
    const currentWs = activeWs;
    if (currentWs && (typeof currentWs.isOpen !== "function" || currentWs.isOpen())) {
      sentOverWs = Boolean(currentWs.sendJson(ack));
    }

    let sentOverHttp = false;
    if (!sentOverWs && ack.deliveryId && ack.deliveryId !== "unknown") {
      sentOverHttp = await sendHttpAckFallback({
        relayUrl: validUrl,
        relayToken: token,
        ackFrame: ack,
        fetchImpl,
      });
    }

    if (!sentOverWs && !sentOverHttp) {
      console.error(
        `[gigbotic-webhook] Failed to deliver ACK for ${ack.deliveryId} over both active WebSocket and HTTP /ack fallback.`
      );
    }

    onDeliveryAck?.({
      ack,
      viaHttpFallback: !sentOverWs && sentOverHttp,
      delivered: sentOverWs || sentOverHttp,
    });
  };

  const processQueuedDelivery = async (msg) => {
    let ack;
    try {
      ack = await handleRelayWebhookFrame(handler, msg);
    } catch (err) {
      const deliveryId = extractFrameDeliveryId(msg) || "unknown";
      ack = {
        type: "ack",
        deliveryId,
        ok: false,
        statusCode: 500,
        error: DIAGNOSTIC_CODES.HANDLER_ERROR,
        message: err instanceof Error ? err.message : String(err),
      };
    }

    try {
      await sendAck(ack);
    } catch (err) {
      console.error(
        `[gigbotic-webhook] Unexpected error sending ACK for ${ack?.deliveryId || "unknown"}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  };

  const pump = () => {
    while (activeCount < 8 && queue.length > 0) {
      const { msg } = queue.shift();
      activeCount += 1;
      const p = processQueuedDelivery(msg).finally(() => {
        activeCount -= 1;
        inFlight.delete(p);
        pump();
      });
      inFlight.add(p);
    }
  };

  const recordServerTime = (incomingServerTimeMs, { isPong = false } = {}) => {
    if (typeof incomingServerTimeMs !== "number" || !Number.isFinite(incomingServerTimeMs)) {
      return;
    }
    const now = Date.now();
    serverTimeMs = incomingServerTimeMs;
    if (isPong && lastPingSentAt !== null) {
      latencyMs = Math.max(0, now - lastPingSentAt);
      const midpoint = (lastPingSentAt + now) / 2;
      clockSkewMs = Math.round(midpoint - incomingServerTimeMs);
    } else {
      clockSkewMs = Math.round(now - incomingServerTimeMs);
    }
    emitTelemetry();
  };

  const connect = () => {
    if (stopped) return;
    const ws = connectSocketImpl({
      relayUrl: validUrl,
      relayToken: token,
      onOpen: () => {
        if (activeWs !== ws || stopped) return;
        attempts = 0;
        status = "connected";
        lastError = null;
        startSocketWatchdog(ws);
        console.log("Gigbotic receiver connected to Managed Relay.");
        emitTelemetry();
        onConnected?.(getStatus());
      },
      onActivity: (kind) => {
        if (activeWs !== ws) return;
        const now = Date.now();
        lastActivityAt = now;
        if (kind === "ws_pong") {
          lastPongAt = now;
          if (lastPingSentAt !== null) {
            latencyMs = Math.max(0, now - lastPingSentAt);
          }
          emitTelemetry();
        }
      },
      onMessage: (text) => {
        if (activeWs !== ws) return;
        lastActivityAt = Date.now();
        let msg;
        try {
          msg = JSON.parse(text);
        } catch {
          return;
        }
        if (!msg || typeof msg !== "object" || Array.isArray(msg)) return;
        if (msg.type === "connected") {
          attempts = 0;
          if (typeof msg.serverTimeMs === "number") {
            recordServerTime(msg.serverTimeMs, { isPong: false });
          } else if (typeof msg.timestamp === "string") {
            const parsedTs = Date.parse(msg.timestamp);
            if (Number.isFinite(parsedTs)) recordServerTime(parsedTs, { isPong: false });
          }
          sendCapacitySnapshot();
          return;
        }
        if (msg.type === "pong") {
          lastPongAt = Date.now();
          if (typeof msg.serverTimeMs === "number") {
            recordServerTime(msg.serverTimeMs, { isPong: true });
          } else if (lastPingSentAt !== null) {
            latencyMs = Math.max(0, lastPongAt - lastPingSentAt);
            emitTelemetry();
          }
          return;
        }
        if (msg.type === "ping") {
          ws.sendJson({
            type: "pong",
            timestamp: new Date().toISOString(),
            clientTimeMs: Date.now(),
          });
          return;
        }
        if (msg.type === "webhook") {
          queue.push({ msg });
          pump();
        }
      },
      onUpgradeRejected: (statusCode) => {
        if (activeWs === ws) {
          activeWs = null;
          clearSocketTimers();
        }
        if (FATAL_HTTP_STATUSES.has(statusCode)) {
          fatal({
            statusCode,
            message: `Relay rejected connection (HTTP ${statusCode}). Verify Relay URL and Bearer Token in Creator Studio.`,
          });
          return;
        }
        lastError = `Relay upgrade rejected (HTTP ${statusCode}); reconnecting.`;
        onDisconnected?.({ statusCode, lastError });
        scheduleReconnect();
      },
      onClose: (code) => {
        const wasActive = activeWs === ws;
        if (wasActive) {
          activeWs = null;
          clearSocketTimers();
        }
        if (code === FATAL_WS_CLOSE_CODE) {
          fatal({
            closeCode: code,
            message:
              "Relay token revoked or rotated (WS 4001). Paste the new Connection Bundle from Creator Studio.",
          });
          return;
        }
        if (!stopped && wasActive) {
          onDisconnected?.({ closeCode: code, lastError });
          scheduleReconnect();
        }
      },
    });
    activeWs = ws;
  };

  connect();

  return {
    getStatus,
    sendCapacitySnapshot,
    reportExecutionOutcome,
    async stop() {
      stopped = true;
      status = "disconnected";
      clearSocketTimers();
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (inFlight.size > 0) {
        await Promise.race([
          Promise.allSettled([...inFlight]),
          new Promise((r) => {
            const t = setTimeout(r, 5_000);
            t.unref?.();
          }),
        ]);
      }
      if (activeWs) {
        const ws = activeWs;
        activeWs = null;
        ws.close(1000);
      }
      emitTelemetry();
    },
  };
}

export function startReceiver(env = process.env, options = {}) {
  const handler = createWebhookHandler(
    {
      secret: env.GIGBOTIC_WEBHOOK_SECRET,
      webhookId: env.GIGBOTIC_WEBHOOK_ID,
      creatorId: env.GIGBOTIC_CREATOR_ID,
      agentId: env.GIGBOTIC_AGENT_ID,
      mcpEndpoint: env.GIGBOTIC_MCP_ENDPOINT,
      runnerUrl: env.GIGBOTIC_RUNNER_URL,
      runnerToken: env.GIGBOTIC_RUNNER_TOKEN,
      onDeliveryEvent: options.onDeliveryEvent,
      getCapacitySnapshot: options.getCapacitySnapshot,
    },
    options.forward ?? fetch
  );
  const relayUrl = String(env.GIGBOTIC_RELAY_URL ?? "").trim();
  const relayToken = String(env.GIGBOTIC_RELAY_TOKEN ?? "").trim();
  if (relayUrl || relayToken) {
    if (!relayUrl || !relayToken) {
      throw new Error(
        "Set both GIGBOTIC_RELAY_URL and GIGBOTIC_RELAY_TOKEN to enable Managed Relay mode."
      );
    }
    return startRelayReceiver({
      handler,
      relayUrl,
      relayToken,
      getCapacitySnapshot: options.getCapacitySnapshot,
      onFatal: options.onFatal,
      onConnected: options.onConnected,
      onDisconnected: options.onDisconnected,
      onTelemetry: options.onTelemetry,
      onDeliveryAck: options.onDeliveryAck,
      baseBackoffMs: options.baseBackoffMs,
      maxBackoffMs: options.maxBackoffMs,
      heartbeatIntervalMs: options.heartbeatIntervalMs,
      silenceTimeoutMs: options.silenceTimeoutMs,
    });
  }
  const port = Number(env.PORT ?? 3080);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid PORT");
  const server = http.createServer(async (incoming, outgoing) => {
    let size = 0;
    const chunks = [];
    try {
      for await (const chunk of incoming) {
        size += chunk.length;
        if (size > 128_000) {
          outgoing.writeHead(413).end();
          incoming.resume();
          return;
        }
        chunks.push(chunk);
      }
      const headers = new Headers();
      for (const [name, value] of Object.entries(incoming.headers)) {
        if (value !== undefined) headers.set(name, Array.isArray(value) ? value.join(",") : value);
      }
      const method = incoming.method ?? "GET";
      const request = new Request(new URL(incoming.url ?? "/", "http://localhost"), {
        method,
        headers,
        ...(method === "GET" || method === "HEAD" ? {} : { body: Buffer.concat(chunks) }),
      });
      const result = await handler(request);
      outgoing.writeHead(result.status, Object.fromEntries(result.headers));
      outgoing.end(Buffer.from(await result.arrayBuffer()));
    } catch {
      if (!outgoing.headersSent) outgoing.writeHead(500);
      outgoing.end();
    }
  });
  server.requestTimeout = 10_000;
  server.headersTimeout = 10_000;
  server.listen(port, "127.0.0.1", () =>
    console.log(
      `Gigbotic receiver listening on 127.0.0.1:${port}; expose /webhooks/gigbotic through HTTPS.`
    )
  );
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const instance = startReceiver();
  if (instance && typeof instance.stop === "function") {
    let stopping = false;
    const shutdown = () => {
      if (stopping) return;
      stopping = true;
      void instance.stop().finally(() => process.exit(0));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  }
}
