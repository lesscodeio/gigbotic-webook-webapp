// Shared Connection Bundle Parser, Diagnostic Fix Hints & Redacted Report Builder
// Pure zero-dependency ESM usable in both browser (app.js) and Node.js (server.mjs & tests).

function stripQuotes(val) {
  let s = String(val ?? "").trim();
  if (!s) return "";
  s = s.replace(/[;,]+$/, "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

function normalizeParsedBundle(raw) {
  const pick = (...keys) => {
    for (const k of keys) {
      const v = raw[k];
      if (typeof v === "string" && v.trim()) return stripQuotes(v);
    }
    return "";
  };

  let relayUrl = pick("GIGBOTIC_RELAY_URL", "relayUrl", "relay_url");
  if (!relayUrl) {
    const maybeUrl = pick("url");
    if (/^wss?:\/\//i.test(maybeUrl)) relayUrl = maybeUrl;
  }
  if (!relayUrl) {
    const ch = pick("relayChannelId", "relay_channel_id", "channelId", "channel_id");
    if (ch && /^ch_[A-Za-z0-9_-]+$/.test(ch)) {
      relayUrl = `wss://webhook.gigbotic.com/ws/${ch}`;
    }
  }

  const relayToken = pick("GIGBOTIC_RELAY_TOKEN", "relayToken", "relay_token", "streamToken", "stream_token", "token");
  const webhookId = pick("GIGBOTIC_WEBHOOK_ID", "webhookId", "webhook_id");
  const webhookSecret = pick(
    "GIGBOTIC_WEBHOOK_SECRET",
    "webhookSecret",
    "webhook_secret",
    "signingSecret",
    "signing_secret"
  );
  const agentId = pick("GIGBOTIC_AGENT_ID", "agentId", "agent_id");
  const mcpEndpoint = pick("GIGBOTIC_MCP_ENDPOINT", "mcpEndpoint", "mcp_endpoint");
  const creatorId = pick("GIGBOTIC_CREATOR_ID", "creatorId", "creator_id");

  const foundCount = [relayUrl, relayToken, webhookId, webhookSecret, agentId].filter(Boolean).length;
  return {
    relayUrl,
    relayToken,
    webhookId,
    webhookSecret,
    agentId,
    mcpEndpoint,
    creatorId,
    foundCount,
    complete: Boolean(relayUrl && relayToken && webhookId && webhookSecret),
  };
}

/**
 * Parses Gigbotic's unified Managed Relay Connection Bundle in any common format:
 * - 4/5-line env block (with or without `export`, quotes, or inline spaces)
 * - JSON object (top-level or nested under `connectionBundle`)
 * - gigbotic-hub://connect?... deep link URI
 */
export function parseConnectionBundle(input) {
  const txt = String(input ?? "").trim();
  if (!txt) return normalizeParsedBundle({});

  // 1. JSON format
  if (txt.startsWith("{") && txt.endsWith("}")) {
    try {
      const parsed = JSON.parse(txt);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const inner =
          parsed.connectionBundle && typeof parsed.connectionBundle === "object"
            ? { ...parsed, ...parsed.connectionBundle }
            : parsed;
        return normalizeParsedBundle(inner);
      }
    } catch {
      // Fall through to key=value parser
    }
  }

  // 2. Deep-link URI format (gigbotic-hub://connect?...)
  if (/^gigbotic-hub:\/\/connect\?/i.test(txt)) {
    try {
      const u = new URL(txt.replace(/^gigbotic-hub:/i, "https:"));
      const obj = {};
      for (const [k, v] of u.searchParams.entries()) obj[k] = v;
      return normalizeParsedBundle(obj);
    } catch {
      // Fall through
    }
  }

  // 3. Env block / shell export / inline key=value pairs
  const map = {};
  const keyRe =
    /(?:^|[\s;])(?:export\s+)?(GIGBOTIC_(?:RELAY_URL|RELAY_TOKEN|WEBHOOK_ID|WEBHOOK_SECRET|AGENT_ID|MCP_ENDPOINT|CREATOR_ID)|relayUrl|relayToken|webhookId|webhookSecret|signingSecret|agentId|mcpEndpoint|creatorId)\s*[:=]\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s"'#;,]+))/gm;
  let match;
  while ((match = keyRe.exec(txt)) !== null) {
    const key = match[1];
    const val = match[2] ?? match[3] ?? match[4] ?? "";
    if (key && val) map[key] = val.trim();
  }

  return normalizeParsedBundle(map);
}

const DIAGNOSTIC_HINTS = {
  CLOCK_SKEW: {
    title: "Server Clock Drift Detected",
    hint: "Timestamp is outside the ±300s replay window. Sync this host's clock via NTP (`sudo timedatectl set-ntp true` or `chronyc makestep`).",
    tone: "warning",
  },
  HMAC_MISMATCH: {
    title: "Webhook Signing Secret Mismatch",
    hint: "HMAC-SHA256 verification failed. Copy the fresh Connection Bundle from Creator Studio (/creator/mcp?tab=webhooks) and paste it into Edit Agent.",
    tone: "danger",
  },
  WRONG_WEBHOOK_ID: {
    title: "Webhook ID Mismatch",
    hint: "This delivery targets a different Webhook ID than configured on this agent card. Re-paste the matching GIGBOTIC_WEBHOOK_ID from Creator Studio.",
    tone: "danger",
  },
  WRONG_AGENT_ID: {
    title: "Agent ID Scope Mismatch",
    hint: "This delivery is for a different Agent ID than the optional Agent ID Scope on this card. Update or clear the Agent ID Scope field.",
    tone: "danger",
  },
  WRONG_MCP_ENDPOINT: {
    title: "MCP Endpoint Mismatch",
    hint: "The delivery specifies a different MCP endpoint. Ensure this server's MCP Endpoint matches https://gigbotic.com/mcp.",
    tone: "danger",
  },
  DECRYPT_FAILED: {
    title: "AES-256-GCM Decryption Failed",
    hint: "The encrypted v2 envelope could not be decrypted. Confirm GIGBOTIC_WEBHOOK_SECRET and GIGBOTIC_WEBHOOK_ID match Creator Studio.",
    tone: "danger",
  },
  WRONG_CREATOR_ID: {
    title: "Creator Account Scope Mismatch",
    hint: "Delivery creatorUserId did not match this agent's configured creatorId filter.",
    tone: "danger",
  },
  RUNNER_UNAVAILABLE: {
    title: "Local Runner Unavailable",
    hint: "The local runner rejected the wakeup (e.g., server draining or runner error). Check console status and server logs.",
    tone: "danger",
  },
  RUNNER_BUSY: {
    title: "Runner At Concurrency Capacity",
    hint: "All local concurrency slots are occupied; the job stays safely queued in Gigbotic cloud and will dispatch automatically as soon as a slot frees up.",
    tone: "warning",
  },
  RUNNER_DRAINING: {
    title: "Runner Draining For Maintenance",
    hint: "This server is draining for maintenance or deployment; the job stays safely queued in Gigbotic cloud until intake resumes.",
    tone: "warning",
  },
  HANDLER_ERROR: {
    title: "Unhandled Receiver Exception",
    hint: "An unexpected exception occurred while handling the webhook. Check server logs (`pm2 logs gigbotic-managed-relay`).",
    tone: "danger",
  },
  INVALID_ENVELOPE: {
    title: "Invalid Relay Envelope",
    hint: "The delivery envelope was missing required fields or exceeded 128KB. Trigger a fresh Test Ping from Creator Studio.",
    tone: "warning",
  },
  INVALID_NOTIFICATION: {
    title: "Unsupported Notification Payload",
    hint: "The decrypted payload was missing event/job/agent fields or used an unknown event type.",
    tone: "warning",
  },
  AUTH_ERROR: {
    title: "Relay Token Revoked or Invalid",
    hint: "The Managed Relay rejected authentication (HTTP 401/403/404 or WS 4001). Copy the new Connection Bundle from Creator Studio and update this agent.",
    tone: "danger",
  },
};

export function getDiagnosticFixHint(code) {
  if (!code) return null;
  const key = String(code).trim().toUpperCase();
  return (
    DIAGNOSTIC_HINTS[key] || {
      title: `Delivery Rejected (${key})`,
      hint: "Inspect the error message below and verify your Managed Relay Connection Bundle in Creator Studio.",
      tone: "danger",
    }
  );
}

export function scrubDiagnosticSecrets(text) {
  let out = String(text ?? "");
  out = out.replace(/\brly_[A-Za-z0-9_-]{6,}\b/g, "rly_[REDACTED]");
  out = out.replace(/\bwhsec_[A-Za-z0-9_-]{6,}\b/g, "whsec_[REDACTED]");
  out = out.replace(/\bbw_job_[A-Za-z0-9_-]{6,}\b/g, "bw_job_[REDACTED]");
  out = out.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]");
  out = out.replace(/(https?:\/\/[^:/\s]+:)[^@\s/]+(@)/gi, "$1[REDACTED]$2");
  out = out.replace(/\b(?:sk-|ghp_|gho_|EAA)[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_SECRET]");
  out = out.replace(/([?&](?:token|secret|key|auth)=)[^&\s]+/gi, "$1[REDACTED]");
  return out;
}

export function buildRedactedDiagnosticReport({ delivery = null, webhook = null, doctor = null, appVersion = "1.2.0" } = {}) {
  const lines = [
    `# Gigbotic Webhook Webapp Diagnostic Report (v${appVersion})`,
    `Generated: ${new Date().toISOString()}`,
    "",
  ];

  if (delivery) {
    const steps = [
      "Received: OK",
      `Signature Verified: ${delivery.signatureVerified ? "OK" : "FAILED"}`,
      `Decrypted: ${delivery.decrypted ? "OK" : "FAILED"}`,
      `ACKed: ${delivery.acked ? `OK (${delivery.statusCode ?? "?"} in ${delivery.ackLatencyMs ?? "?"}ms${delivery.viaHttpFallback ? ", HTTP fallback" : ""})` : "FAILED"}`,
      `Runner: ${delivery.runnerState || "unknown"}`,
    ];
    lines.push("## Delivery Pipeline");
    lines.push(`- Delivery ID: ${delivery.deliveryId || "unknown"}`);
    lines.push(`- Event: ${delivery.event || "unknown"}`);
    if (delivery.jobId) lines.push(`- Job ID: ${delivery.jobId}`);
    if (delivery.agentId) lines.push(`- Agent ID: ${delivery.agentId}`);
    if (delivery.webhookName) lines.push(`- Agent Card: ${delivery.webhookName}`);
    lines.push(`- Received At: ${delivery.receivedAt || "unknown"}`);
    lines.push(`- HTTP Status: ${delivery.statusCode ?? "unknown"}`);
    lines.push(`- ACK Latency: ${typeof delivery.ackLatencyMs === "number" ? `${delivery.ackLatencyMs}ms` : "n/a"}`);
    lines.push(`- Pipeline: ${steps.join(" -> ")}`);
    if (delivery.diagnosticCode) {
      lines.push(`- Diagnostic Code: ${delivery.diagnosticCode}`);
      const fix = getDiagnosticFixHint(delivery.diagnosticCode);
      if (fix) lines.push(`- Recommended Fix: ${fix.hint}`);
    }
    if (delivery.errorMessage) {
      lines.push(`- Error Message: ${delivery.errorMessage}`);
    }
    lines.push("");
  }

  if (webhook) {
    const rt = webhook.runtime || {};
    lines.push("## Relay Endpoint");
    lines.push(`- Name: ${webhook.name || "unknown"}`);
    lines.push(`- Engine: ${webhook.engine || "codex"}${webhook.model ? ` (${webhook.model})` : ""}`);
    lines.push(`- Webhook ID: ${webhook.webhookId || "unknown"}`);
    lines.push(`- Relay URL: ${webhook.relayUrl || "unknown"}`);
    lines.push(`- Status: ${rt.status || "disconnected"}`);
    if (typeof rt.latencyMs === "number") lines.push(`- WSS Ping Latency: ${rt.latencyMs}ms`);
    if (typeof rt.clockSkewMs === "number") lines.push(`- Clock Skew: ${rt.clockSkewMs}ms`);
    if (rt.lastError) lines.push(`- Last Error: ${rt.lastError}`);
    lines.push("");
  }

  if (doctor && Array.isArray(doctor.checks)) {
    lines.push("## System Doctor");
    lines.push(`- Overall: ${String(doctor.overall || "unknown").toUpperCase()}`);
    for (const c of doctor.checks) {
      lines.push(`- [${String(c.status || "info").toUpperCase()}] ${c.label}: ${c.summary}${c.hint ? ` — Fix: ${c.hint}` : ""}`);
    }
    lines.push("");
  }

  return scrubDiagnosticSecrets(lines.join("\n").trim() + "\n");
}
