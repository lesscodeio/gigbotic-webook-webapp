// Gigbotic Managed Relay — Main Console Application (Zero-Dep Vanilla ESM, Zero Polling)
import {
  copyToClipboard,
  createNoticeBar,
  esc,
  icons,
  initSegmentedTabs,
  renderAlert,
  renderBadge,
  renderEmptyState,
  renderMetricStrip,
  renderStatusPill,
  setButtonPending,
  wirePasswordToggle,
} from "./ui/components.js";
import {
  buildRedactedDiagnosticReport,
  getDiagnosticFixHint,
  parseConnectionBundle,
} from "./ui/diagnostics.js";
import { confirmDangerDialog, createModalController } from "./ui/modal.js";
import { createSelect } from "./ui/select.js";
import { getXtermTheme, mountThemeToggle, subscribeTheme } from "./ui/theme.js";
import { toast } from "./ui/toast.js";

const $ = (id) => document.getElementById(id);

const SNIPPET_OPTIONS = [
  { value: "agy", label: "agy (Login / TUI)" },
  { value: "agy mcp list", label: "agy mcp list" },
  { value: "agy mcp add gigbotic https://gigbotic.com/mcp", label: "agy mcp add gigbotic" },
  { value: "agy mcp remove gigbotic", label: "agy mcp remove gigbotic" },
  { value: "codex login --device-auth", label: "codex login --device-auth" },
  { value: "codex login status", label: "codex login status" },
  { value: "codex logout", label: "codex logout" },
  { value: "codex mcp list", label: "codex mcp list" },
  { value: "codex mcp add gigbotic --url https://gigbotic.com/mcp", label: "codex mcp add gigbotic" },
  { value: "codex mcp login gigbotic", label: "codex mcp login gigbotic" },
  { value: "codex mcp remove gigbotic", label: "codex mcp remove gigbotic" },
  { value: "claude auth login", label: "claude auth login" },
  { value: "claude auth status", label: "claude auth status" },
  { value: "claude auth logout", label: "claude auth logout" },
  { value: "claude mcp list", label: "claude mcp list" },
  { value: "claude mcp add --transport http gigbotic https://gigbotic.com/mcp", label: "claude mcp add gigbotic" },
  { value: "claude mcp remove gigbotic", label: "claude mcp remove gigbotic" },
  { value: "pm2 status", label: "pm2 status" },
  { value: "nvidia-smi", label: "nvidia-smi" },
];

const ENGINE_OPTIONS = [
  { value: "codex", label: "Codex CLI (codex exec)" },
  { value: "claude", label: "Claude Code CLI (claude -p)" },
  { value: "agy", label: "Antigravity CLI (agy -p)" },
];

const CONCURRENCY_OPTIONS = [
  { value: "1", label: "1 job" },
  { value: "2", label: "2 jobs" },
  { value: "3", label: "3 jobs" },
  { value: "4", label: "4 jobs" },
  { value: "5", label: "5 jobs" },
  { value: "6", label: "6 jobs" },
  { value: "7", label: "7 jobs" },
  { value: "8", label: "8 jobs" },
];

const state = {
  version: "1.2.0",
  webhooks: [],
  deliveries: [],
  selectedDeliveryRowId: null,
  deliveryQuery: "",
  doctor: null,
  doctorLoading: false,
  clockSkewMs: null,
  relayLatencyMs: null,
  runs: [],
  clis: {},
  settings: { maxConcurrency: 2 },
  sandbox: null,
  draining: false,
  drainingSince: null,
  capacity: null,
  activeJobs: [],
  activeJobsTickTimer: null,
  stoppingDeliveryIds: new Set(),
  activeCount: 0,
  queuedCount: 0,
  selectedRunId: null,
  selectedRunOffset: 0,
  cliSessions: [],
  selectedCliId: null,
  lastRawOffset: 0,
  activeTab: "webhooks",
  agentQuery: "",
  runQuery: "",
  viaProxy: false,
  wsConnected: false,
  ws: null,
  wsReconnectTimer: null,
  wsRetryCount: 0,
  authenticated: false,
  xterm: null,
  fitAddon: null,
  detectedUrls: [],
  shellOpening: false,
};

// --- Mount Theme Toggles & Password Visibility Toggles ---
mountThemeToggle($("themeToggleLoginMount"));
mountThemeToggle($("themeToggleHeaderMount"));
wirePasswordToggle($("lPass"), $("lPassToggle"));
wirePasswordToggle($("fRelayToken"), $("fRelayTokenToggle"));
wirePasswordToggle($("fWebhookSecret"), $("fWebhookSecretToggle"));

// --- Custom Accessible Selects (Zero raw <select> elements) ---
const concurrencySelect = createSelect({
  container: $("concurrencySelectMount"),
  id: "concurrencySelect",
  ariaLabelledBy: "concurrencyLabel",
  options: CONCURRENCY_OPTIONS,
  value: "2",
  size: "sm",
  variant: "compact",
  onChange: async (nextVal) => {
    concurrencySelect.setDisabled(true);
    try {
      const res = await fetch("/api/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ maxConcurrency: Number(nextVal) }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        toast.error(data.error || "Failed to update parallel job limit.");
        concurrencySelect.setValue(String(state.settings.maxConcurrency || 2));
        return;
      }
      if (data.state) applyState(data.state);
      toast.success(`Max parallel jobs set to ${nextVal}.`);
    } catch {
      toast.error("Network error while updating settings.");
      concurrencySelect.setValue(String(state.settings.maxConcurrency || 2));
    } finally {
      concurrencySelect.setDisabled(false);
    }
  },
});

const engineSelect = createSelect({
  container: $("fEngineMount"),
  id: "fEngine",
  ariaLabelledBy: "fEngineLabel",
  options: ENGINE_OPTIONS,
  value: "codex",
  size: "md",
  variant: "compact",
});

const snippetSelect = createSelect({
  container: $("snippetSelectMount"),
  id: "snippetSelect",
  ariaLabel: "Insert quick command snippet into shell",
  options: SNIPPET_OPTIONS,
  value: "",
  placeholder: "Insert snippet…",
  size: "sm",
  variant: "showcase",
  resetAfterSelect: true,
  onChange: (cmd) => {
    if (!cmd || !state.selectedCliId) return;
    sendTerminalInput(cmd);
    if (state.xterm) state.xterm.focus();
  },
});

// --- Accessible Agent Modal ---
const agentModal = createModalController($("modalBackdrop"), {
  errorEl: $("webhookFormErr"),
});

// --- Accessible SegmentedTabs ---
const tabsCtrl = initSegmentedTabs($("mainTablist"), {
  onChange: (tabName) => {
    state.activeTab = tabName;
    $("agentSearchWrap").classList.toggle("hidden", tabName !== "webhooks");
    if (tabName === "doctor" && !state.doctor && !state.doctorLoading) {
      void runDoctorChecks();
    }
    if (tabName === "cli") {
      ensureXterm();
      requestAnimationFrame(() => {
        fitXtermAndNotify();
        void openInteractiveShell(false);
      });
    }
  },
});

// --- Theme Subscription for Live xterm Harmonization ---
subscribeTheme((effective) => {
  if (state.xterm) {
    state.xterm.options.theme = getXtermTheme(effective);
  }
});

// --- Search / Filter Inputs (Agents & Runs) ---
function wireSearchInput(inputEl, clearBtn, onUpdate) {
  const syncClear = () => clearBtn.classList.toggle("hidden", !inputEl.value);
  inputEl.addEventListener("input", () => {
    syncClear();
    onUpdate(inputEl.value.trim().toLowerCase());
  });
  clearBtn.addEventListener("click", () => {
    inputEl.value = "";
    syncClear();
    onUpdate("");
    inputEl.focus();
  });
  syncClear();
}

wireSearchInput($("agentSearchInput"), $("agentSearchClear"), (q) => {
  state.agentQuery = q;
  renderWebhooks();
});

wireSearchInput($("runSearchInput"), $("runSearchClear"), (q) => {
  state.runQuery = q;
  renderRuns();
});

wireSearchInput($("deliverySearchInput"), $("deliverySearchClear"), (q) => {
  state.deliveryQuery = q;
  renderDeliveries();
});

// --- View Transitions (Boot Shimmer -> Login / App) ---
function hideBootShimmer() {
  $("bootShimmer").classList.add("hidden");
}

function showLogin() {
  hideBootShimmer();
  state.authenticated = false;
  stopActiveJobsTicker();
  closeWebSocket();
  $("appView").classList.add("hidden");
  $("loginView").classList.remove("hidden");
  $("lPass").focus();
}

function showApp() {
  hideBootShimmer();
  state.authenticated = true;
  $("loginView").classList.add("hidden");
  $("appView").classList.remove("hidden");
}

// --- Notice Region (Proxy Warning & Runtime Alerts) ---
function renderNoticeRegion() {
  const region = $("noticeRegion");
  if (!region) return;
  region.innerHTML = "";

  if (state.viaProxy) {
    const proxyNotice = createNoticeBar({
      id: "proxyWsNotice",
      tone: "warning",
      title: "HTTP Proxy Mode — WebSocket Upgrades Unavailable",
      status: "warning",
      statusLabel: "Manual Refresh",
      description:
        "This console is being served through an HTTP/PHP proxy that cannot upgrade WebSocket connections. For real-time log streaming and interactive PTY updates, serve via Nginx/Caddy or connect over an SSH tunnel (ssh -L 3450:127.0.0.1:3450).",
      actionsHtml: `<button type="button" class="btn btn-secondary btn-sm" data-notice-action="refresh">${icons.refresh()}<span>Refresh Now</span></button>`,
    });
    region.appendChild(proxyNotice);
  }

  if (state.draining) {
    const drainNotice = createNoticeBar({
      id: "drainingNotice",
      tone: "warning",
      title: "Runner Draining — Maintenance Mode",
      status: "warning",
      statusLabel: "Draining",
      description:
        "New webhook jobs are paused in Gigbotic cloud while any active runs finish cleanly.",
      compact: true,
    });
    region.appendChild(drainNotice);
  }

  const failingAgents = state.webhooks.filter((w) => {
    const s = w.runtime?.status;
    return w.enabled !== false && (s === "auth_error" || s === "error") && w.runtime?.lastError;
  });
  if (failingAgents.length > 0) {
    const names = failingAgents.map((w) => w.name).slice(0, 3).join(", ");
    const extra = failingAgents.length > 3 ? ` +${failingAgents.length - 3} more` : "";
    const errNotice = createNoticeBar({
      id: "agentErrorNotice",
      tone: "danger",
      title: `${failingAgents.length} Managed Relay ${failingAgents.length === 1 ? "agent needs" : "agents need"} attention`,
      status: "error",
      statusLabel: "Action Required",
      description: `Check credentials or relay status for: ${names}${extra}.`,
      compact: true,
    });
    region.appendChild(errNotice);
  }

  region.classList.toggle("hidden", region.children.length === 0);
}

$("noticeRegion").addEventListener("click", async (e) => {
  const btn = e.target.closest('[data-notice-action="refresh"]');
  if (!btn) return;
  setButtonPending(btn, true, "Refreshing…");
  try {
    await loadState();
    if (state.selectedRunId) await selectRun(state.selectedRunId, { silentFocus: true });
    toast.success("Console state refreshed.");
  } finally {
    setButtonPending(btn, false);
  }
});

// --- WS Badge Helper ---
function updateWsBadge(status, label) {
  const el = $("wsBadge");
  if (!el) return;
  el.innerHTML = renderStatusPill(status, label);
}

// --- Capacity & Live Active Jobs Helpers ---
function getEffectiveCapacity() {
  const cap = state.capacity && typeof state.capacity === "object" ? state.capacity : null;
  const maxConcurrency = Math.max(
    1,
    Number(cap?.maxConcurrency ?? state.settings?.maxConcurrency ?? 2) || 2
  );
  const activeCount = Math.max(
    0,
    Number(
      cap?.activeCount ??
      (Array.isArray(state.activeJobs) && state.activeJobs.length > 0
        ? state.activeJobs.length
        : state.activeCount) ??
      0
    ) || 0
  );
  const queuedCount = Math.max(0, Number(cap?.queuedCount ?? state.queuedCount ?? 0) || 0);
  const draining = Boolean(cap?.draining ?? state.draining);
  const used = activeCount + queuedCount;
  const freeSlots =
    typeof cap?.freeSlots === "number" && Number.isFinite(cap.freeSlots)
      ? Math.max(0, cap.freeSlots)
      : draining
        ? 0
        : Math.max(0, maxConcurrency - used);
  return { maxConcurrency, activeCount, queuedCount, used, freeSlots, draining };
}

function formatElapsedDuration(startedAt) {
  const startMs = Date.parse(startedAt);
  if (!Number.isFinite(startMs)) return "0s";
  const totalSec = Math.max(0, Math.floor((Date.now() - startMs) / 1000));
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hrs > 0) return `${hrs}h ${String(mins).padStart(2, "0")}m ${String(secs).padStart(2, "0")}s`;
  if (mins > 0) return `${mins}m ${String(secs).padStart(2, "0")}s`;
  return `${secs}s`;
}

function stopActiveJobsTicker() {
  if (state.activeJobsTickTimer) {
    clearTimeout(state.activeJobsTickTimer);
    state.activeJobsTickTimer = null;
  }
}

function updateActiveJobsElapsedDom() {
  const panel = $("activeJobsPanel");
  if (!panel) return;
  const nodes = panel.querySelectorAll("[data-started-at]");
  for (const el of nodes) {
    const next = formatElapsedDuration(el.dataset.startedAt);
    if (el.textContent !== next) el.textContent = next;
  }
}

function syncActiveJobsTicker() {
  if (!state.authenticated || !Array.isArray(state.activeJobs) || state.activeJobs.length === 0) {
    stopActiveJobsTicker();
    return;
  }
  if (state.activeJobsTickTimer) return;
  const tick = () => {
    state.activeJobsTickTimer = null;
    if (!state.authenticated || !Array.isArray(state.activeJobs) || state.activeJobs.length === 0) {
      return;
    }
    updateActiveJobsElapsedDom();
    state.activeJobsTickTimer = setTimeout(tick, 1000);
  };
  state.activeJobsTickTimer = setTimeout(tick, 1000);
}

function safeHttpsUrl(raw) {
  try {
    const parsed = new URL(String(raw || ""));
    if (parsed.protocol === "https:") return parsed.toString();
  } catch {}
  return "";
}

function renderSlotsCapacity() {
  const el = $("slotsCapacityPill");
  if (!el) return;
  const { maxConcurrency, activeCount, used, freeSlots, draining } = getEffectiveCapacity();
  const displayUsed = draining ? activeCount : used;
  const tone = draining || freeSlots === 0
    ? "warning"
    : activeCount > 0
      ? "running"
      : "ready";
  const label = draining
    ? `${displayUsed} / ${maxConcurrency} slots used · Draining`
    : `${displayUsed} / ${maxConcurrency} slots used · ${freeSlots} free`;
  const html = renderStatusPill(tone, label, { variant: "pill" });
  if (el.dataset.lastHtml !== html) {
    el.innerHTML = html;
    el.dataset.lastHtml = html;
  }
}

function createActiveJobRow(job) {
  const row = document.createElement("div");
  row.className = "active-job-row";
  row.dataset.deliveryId = job.deliveryId;
  row.innerHTML = `
    <div class="active-job-main">
      <div class="active-job-title-row">
        <span class="status-dot status-dot-accent active-job-dot" aria-hidden="true"></span>
        <span class="active-job-title" data-role="title"></span>
        <a class="active-job-link hidden" data-role="workroom" target="_blank" rel="noopener noreferrer">Open Workroom ↗</a>
      </div>
      <div class="active-job-meta">
        <span class="active-job-agent" data-role="agent"></span>
        <span data-role="engine"></span>
        <span data-role="event"></span>
        <span class="active-job-id hidden" data-role="jobId"></span>
      </div>
    </div>
    <div class="active-job-actions">
      <span class="active-job-elapsed tabular-nums" data-role="elapsed" data-started-at=""></span>
      <button type="button" class="btn btn-secondary btn-sm" data-active-action="view-logs">View Logs</button>
      <button type="button" class="btn btn-danger btn-sm" data-active-action="stop-run">Stop Run</button>
    </div>
  `;
  patchActiveJobRow(row, job);
  return row;
}

function patchActiveJobRow(row, job) {
  const titleText = job.jobTitle || job.jobId || job.deliveryId;
  const titleEl = row.querySelector('[data-role="title"]');
  if (titleEl.textContent !== titleText) titleEl.textContent = titleText;

  const workroomEl = row.querySelector('[data-role="workroom"]');
  const safeUrl = safeHttpsUrl(job.workroomUrl);
  if (safeUrl) {
    if (workroomEl.getAttribute("href") !== safeUrl) workroomEl.setAttribute("href", safeUrl);
    workroomEl.classList.remove("hidden");
  } else {
    workroomEl.classList.add("hidden");
  }

  const agentParts = [];
  if (job.agentName) agentParts.push(job.agentName);
  if (job.webhookName && job.webhookName !== job.agentName) agentParts.push(job.webhookName);
  if (!agentParts.length && job.agentId) agentParts.push(job.agentId);
  const agentText = agentParts.join(" · ") || "Managed Relay Agent";
  const agentEl = row.querySelector('[data-role="agent"]');
  if (agentEl.textContent !== agentText) agentEl.textContent = agentText;

  const engineLabel = job.model ? `${job.engine || "codex"} · ${job.model}` : (job.engine || "codex");
  const engineSlot = row.querySelector('[data-role="engine"]');
  const engineHtml = renderBadge(engineLabel, "chip");
  if (engineSlot.dataset.lastHtml !== engineHtml) {
    engineSlot.innerHTML = engineHtml;
    engineSlot.dataset.lastHtml = engineHtml;
  }

  const eventSlot = row.querySelector('[data-role="event"]');
  const eventHtml = renderBadge(job.event || "job.wakeup", "neutral");
  if (eventSlot.dataset.lastHtml !== eventHtml) {
    eventSlot.innerHTML = eventHtml;
    eventSlot.dataset.lastHtml = eventHtml;
  }

  const jobIdEl = row.querySelector('[data-role="jobId"]');
  if (job.jobTitle && job.jobId) {
    if (jobIdEl.textContent !== job.jobId) jobIdEl.textContent = job.jobId;
    jobIdEl.classList.remove("hidden");
  } else {
    jobIdEl.classList.add("hidden");
  }

  const elapsedEl = row.querySelector('[data-role="elapsed"]');
  if (elapsedEl.dataset.startedAt !== (job.startedAt || "")) {
    elapsedEl.dataset.startedAt = job.startedAt || "";
  }
  const elapsedText = formatElapsedDuration(job.startedAt);
  if (elapsedEl.textContent !== elapsedText) elapsedEl.textContent = elapsedText;

  const viewBtn = row.querySelector('[data-active-action="view-logs"]');
  if (viewBtn.dataset.deliveryId !== job.deliveryId) viewBtn.dataset.deliveryId = job.deliveryId;

  const stopBtn = row.querySelector('[data-active-action="stop-run"]');
  if (stopBtn.dataset.deliveryId !== job.deliveryId) stopBtn.dataset.deliveryId = job.deliveryId;
  const isStopping = state.stoppingDeliveryIds.has(job.deliveryId);
  if (isStopping && !stopBtn.disabled) {
    setButtonPending(stopBtn, true, "Stopping…");
  } else if (!isStopping && stopBtn.disabled) {
    setButtonPending(stopBtn, false);
  }
}

function renderActiveJobsPanel() {
  const panel = $("activeJobsPanel");
  if (!panel) return;

  const { maxConcurrency, activeCount, freeSlots, draining } = getEffectiveCapacity();
  const jobs = Array.isArray(state.activeJobs) ? state.activeJobs : [];
  const activeIds = new Set(jobs.map((j) => j.deliveryId));
  for (const id of [...state.stoppingDeliveryIds]) {
    if (!activeIds.has(id)) state.stoppingDeliveryIds.delete(id);
  }

  panel.classList.toggle("active-jobs-panel-has-jobs", jobs.length > 0);
  panel.classList.toggle("active-jobs-panel-full", draining || freeSlots === 0);

  let head = panel.querySelector('[data-role="head"]');
  let list = panel.querySelector('[data-role="list"]');
  if (!head || !list) {
    panel.innerHTML = `
      <div class="active-jobs-head" data-role="head">
        <div class="active-jobs-head-left">
          <h2 class="active-jobs-title">Jobs in Progress</h2>
          <p class="active-jobs-empty-text hidden" data-role="emptyText"></p>
        </div>
        <div class="active-jobs-head-right" data-role="slotPill"></div>
      </div>
      <div class="active-jobs-list hidden" data-role="list"></div>
    `;
    head = panel.querySelector('[data-role="head"]');
    list = panel.querySelector('[data-role="list"]');
  }

  const slotTone = draining || freeSlots === 0
    ? "warning"
    : activeCount > 0
      ? "running"
      : "ready";
  const slotLabel = draining
    ? `${activeCount} / ${maxConcurrency} slots used · 0 free (draining)`
    : `${activeCount} / ${maxConcurrency} slots used · ${freeSlots} free`;
  const slotPillEl = head.querySelector('[data-role="slotPill"]');
  const slotHtml = renderStatusPill(slotTone, slotLabel, { variant: "pill" });
  if (slotPillEl.dataset.lastHtml !== slotHtml) {
    slotPillEl.innerHTML = slotHtml;
    slotPillEl.dataset.lastHtml = slotHtml;
  }

  const emptyTextEl = head.querySelector('[data-role="emptyText"]');
  if (jobs.length === 0) {
    const idleText = draining
      ? `No jobs running · Runner draining (0 of ${maxConcurrency} slots free)`
      : `No jobs running · All ${freeSlots} of ${maxConcurrency} slots free`;
    if (emptyTextEl.textContent !== idleText) emptyTextEl.textContent = idleText;
    emptyTextEl.classList.remove("hidden");
    list.classList.add("hidden");
    if (list.children.length > 0) list.innerHTML = "";
    syncActiveJobsTicker();
    return;
  }

  emptyTextEl.classList.add("hidden");
  list.classList.remove("hidden");

  const existing = new Map();
  for (const child of [...list.children]) {
    const id = child.dataset.deliveryId;
    if (id) existing.set(id, child);
  }
  for (const [id, node] of existing.entries()) {
    if (!activeIds.has(id)) node.remove();
  }

  jobs.forEach((job, idx) => {
    let row = existing.get(job.deliveryId);
    if (!row) {
      row = createActiveJobRow(job);
    } else {
      patchActiveJobRow(row, job);
    }
    const currentAtIdx = list.children[idx];
    if (currentAtIdx !== row) {
      list.insertBefore(row, currentAtIdx || null);
    }
  });

  syncActiveJobsTicker();
}

$("activeJobsPanel").addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-active-action]");
  if (!btn) return;
  const action = btn.dataset.activeAction;
  const deliveryId = btn.dataset.deliveryId;
  if (!deliveryId) return;

  if (action === "view-logs") {
    tabsCtrl.activate("runs");
    void selectRun(deliveryId);
    return;
  }

  if (action === "stop-run") {
    if (state.stoppingDeliveryIds.has(deliveryId)) return;
    state.stoppingDeliveryIds.add(deliveryId);
    setButtonPending(btn, true, "Stopping…");
    try {
      const res = await fetch(`/api/runs/${encodeURIComponent(deliveryId)}/stop`, { method: "POST" });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        state.stoppingDeliveryIds.delete(deliveryId);
        setButtonPending(btn, false);
        toast.error(data.error || "Failed to stop run.");
        return;
      }
      if (data.state) applyState(data.state);
      toast.warning("Stop signal sent to running CLI process.");
    } catch {
      state.stoppingDeliveryIds.delete(deliveryId);
      setButtonPending(btn, false);
      toast.error("Failed to stop run.");
    }
  }
});

// --- State Application & Keyed In-Place Rendering ---
function applyState(d) {
  if (!d) return;
  if (d.version) state.version = d.version;
  if (d.hostname) {
    $("hostLabel").textContent = `${d.hostname} • Node ${d.nodeVersion || ""}`;
  }
  if (d.clis) state.clis = d.clis;
  if (d.sandbox) state.sandbox = d.sandbox;
  if (typeof d.draining === "boolean") state.draining = d.draining;
  if (d.drainingSince !== undefined) state.drainingSince = d.drainingSince;
  if (typeof d.activeCount === "number") state.activeCount = d.activeCount;
  if (typeof d.queuedCount === "number") state.queuedCount = d.queuedCount;
  if (d.capacity && typeof d.capacity === "object") {
    state.capacity = d.capacity;
    if (typeof d.capacity.draining === "boolean") state.draining = d.capacity.draining;
  }
  if (Array.isArray(d.activeJobs)) state.activeJobs = d.activeJobs;
  if (d.clockSkewMs !== undefined) state.clockSkewMs = d.clockSkewMs;
  if (d.relayLatencyMs !== undefined) state.relayLatencyMs = d.relayLatencyMs;
  if (d.settings) {
    state.settings = d.settings;
    if (!concurrencySelect.isOpen()) {
      concurrencySelect.setValue(String(state.settings.maxConcurrency || 2));
    }
  }
  if (Array.isArray(d.webhooks)) state.webhooks = d.webhooks;
  if (Array.isArray(d.deliveries)) state.deliveries = d.deliveries;
  if (d.doctor) state.doctor = d.doctor;
  if (Array.isArray(d.runs)) state.runs = d.runs;
  if (Array.isArray(d.cliSessions)) state.cliSessions = d.cliSessions;

  renderMetrics();
  renderNoticeRegion();
  renderSlotsCapacity();
  renderActiveJobsPanel();
  renderClis();
  renderWebhooks();
  renderDeliveries();
  renderRuns();
  renderDoctor();
  renderCliSessions();
}

function renderMetrics() {
  const totalAgents = state.webhooks.length;
  const connectedAgents = state.webhooks.filter((w) => w.runtime?.status === "connected").length;
  const { maxConcurrency, activeCount, queuedCount, used, freeSlots, draining } = getEffectiveCapacity();
  const slotsUsed = draining ? activeCount : used;
  const slotsDetail = draining
    ? "Draining · 0 free"
    : freeSlots === 0
      ? "At capacity · 0 free (queued in cloud)"
      : `${freeSlots} free${queuedCount > 0 ? ` · ${queuedCount} queued` : ""}`;
  const slotsDetailTone = draining || freeSlots === 0 ? "warning" : null;
  const cliKeys = ["codex", "claude", "agy"];
  const readyClis = cliKeys.filter((k) => state.clis[k]?.exists);
  const sandboxMode = state.sandbox?.mode || "auto";
  const transportLabel = state.viaProxy
    ? "HTTP Proxy"
    : state.wsConnected
      ? "Live WS"
      : "Reconnecting";

  renderMetricStrip($("metricStrip"), [
    {
      key: "relays",
      label: "Connected Relays",
      value: `${connectedAgents} / ${totalAgents}`,
      detail: totalAgents === 0 ? "No agents configured" : `${totalAgents - connectedAgents} offline or paused`,
    },
    {
      key: "runs",
      label: "Runner Slots",
      value: `${slotsUsed} / ${maxConcurrency}`,
      detail: slotsDetail,
      detailTone: slotsDetailTone,
    },
    {
      key: "clis",
      label: "CLIs Ready",
      value: `${readyClis.length} / ${cliKeys.length}`,
      detail: readyClis.length ? readyClis.join(", ") : "None detected in ~/.local/bin",
    },
    {
      key: "transport",
      label: "Realtime & Sandbox",
      value: transportLabel,
      detail: `Sandbox driver: ${sandboxMode}`,
    },
  ]);
}

function renderClis() {
  const container = $("cliBadges");
  if (!container) return;

  for (const k of ["codex", "claude", "agy"]) {
    const info = state.clis[k] || {};
    let slot = container.querySelector(`[data-cli-key="${k}"]`);
    if (!slot) {
      slot = document.createElement("span");
      slot.dataset.cliKey = k;
      container.appendChild(slot);
    }
    const label = `${k}${info.version ? ` (${info.version})` : info.exists ? "" : " missing"}`;
    const html = renderStatusPill(info.exists ? "ready" : "error", label);
    if (slot.dataset.lastHtml !== html) {
      slot.innerHTML = html;
      slot.dataset.lastHtml = html;
    }
  }
}

function createWebhookCard(w) {
  const card = document.createElement("article");
  card.className = "agent-card";
  card.dataset.webhookId = w.id;
  card.innerHTML = `
    <div class="agent-card-top">
      <div class="agent-card-identity">
        <h3 class="agent-card-title" data-role="title"></h3>
        <div class="agent-card-sub" data-role="sub"></div>
      </div>
      <div data-role="status"></div>
    </div>
    <div data-role="error" class="hidden"></div>
    <dl class="meta-list">
      <dt>Relay</dt>
      <dd>
        <span class="meta-val" data-role="relayUrl"></span>
        <button type="button" class="meta-copy-btn" data-action="copy-relay" aria-label="Copy Relay URL" title="Copy Relay URL">${icons.copy()}</button>
      </dd>
      <dt>Webhook ID</dt>
      <dd>
        <span class="meta-val" data-role="webhookId"></span>
        <button type="button" class="meta-copy-btn" data-action="copy-whid" aria-label="Copy Webhook ID" title="Copy Webhook ID">${icons.copy()}</button>
      </dd>
      <dt>Token</dt>
      <dd><span class="meta-val" data-role="token"></span></dd>
      <dt>Secret</dt>
      <dd><span class="meta-val" data-role="secret"></span></dd>
      <dt>Deliveries</dt>
      <dd><span class="meta-val-wrap tabular-nums" data-role="deliveries"></span></dd>
    </dl>
    <div class="agent-card-actions">
      <button type="button" class="btn btn-secondary btn-sm" data-action="edit">Edit</button>
      <button type="button" class="btn btn-secondary btn-sm" data-action="toggle"></button>
      <button type="button" class="btn btn-secondary btn-sm" data-action="reconnect">Reconnect</button>
      <button type="button" class="btn btn-quiet btn-sm" data-action="test-cli">Test CLI</button>
      <button type="button" class="btn btn-danger btn-sm" data-action="delete">Delete</button>
    </div>
  `;
  patchWebhookCard(card, w);
  return card;
}

function patchWebhookCard(card, w) {
  const rt = w.runtime || {};
  const titleEl = card.querySelector('[data-role="title"]');
  if (titleEl.textContent !== w.name) titleEl.textContent = w.name;

  const subText = `${String(w.engine || "codex").toUpperCase()}${w.model ? ` • ${w.model}` : ""}${w.agentId ? ` • ${w.agentId}` : ""}`;
  const subEl = card.querySelector('[data-role="sub"]');
  if (subEl.textContent !== subText) subEl.textContent = subText;

  const statusSlot = card.querySelector('[data-role="status"]');
  const statusHtml = renderStatusPill(rt.status || "disconnected");
  if (statusSlot.dataset.lastHtml !== statusHtml) {
    statusSlot.innerHTML = statusHtml;
    statusSlot.dataset.lastHtml = statusHtml;
  }

  const errSlot = card.querySelector('[data-role="error"]');
  if (rt.lastError) {
    const errHtml = renderAlert(rt.lastError, "danger");
    if (errSlot.dataset.lastHtml !== errHtml) {
      errSlot.innerHTML = errHtml;
      errSlot.dataset.lastHtml = errHtml;
    }
    errSlot.classList.remove("hidden");
  } else if (!errSlot.classList.contains("hidden")) {
    errSlot.classList.add("hidden");
    errSlot.innerHTML = "";
    delete errSlot.dataset.lastHtml;
  }

  const setField = (role, val) => {
    const el = card.querySelector(`[data-role="${role}"]`);
    if (el && el.textContent !== val) {
      el.textContent = val;
      el.title = val;
    }
  };
  setField("relayUrl", w.relayUrl || "");
  setField("webhookId", w.webhookId || "");
  setField("token", w.relayTokenMasked || "—");
  setField("secret", w.webhookSecretMasked || "—");

  const delivParts = [`${rt.deliveryCount || 0} wakeups`, `${rt.testCount || 0} pings`];
  if (typeof rt.latencyMs === "number") delivParts.push(`${rt.latencyMs}ms ping`);
  if (typeof rt.clockSkewMs === "number") {
    delivParts.push(`skew ${rt.clockSkewMs >= 0 ? "+" : ""}${rt.clockSkewMs}ms`);
  }
  if (rt.lastEvent) delivParts.push(`last: ${rt.lastEvent}`);
  setField("deliveries", delivParts.join(" • "));

  const toggleBtn = card.querySelector('[data-action="toggle"]');
  if (toggleBtn && !toggleBtn.disabled) {
    const nextLabel = w.enabled ? "Pause" : "Resume";
    if (toggleBtn.textContent !== nextLabel) toggleBtn.textContent = nextLabel;
  }
}

/**
 * Keyed DOM reconciliation for agent cards — preserves focus, hover & scroll.
 */
function renderWebhooks() {
  $("whCount").textContent = String(state.webhooks.length);
  const container = $("tab-webhooks");
  if (!container) return;

  if (!state.webhooks.length) {
    container.innerHTML = renderEmptyState({
      iconHtml: icons.server(),
      title: "No Managed Relay agents configured yet",
      description:
        "Provision a Managed Relay in Gigbotic Creator Studio (<strong>/creator/mcp</strong>), then add your 4 credentials to connect Codex, Claude Code, or Antigravity.",
      actionHtml: `<button type="button" class="btn btn-primary" data-action="add-first">${icons.plus()}<span>Add First Agent</span></button>`,
    });
    return;
  }

  const q = state.agentQuery;
  const filtered = q
    ? state.webhooks.filter((w) =>
        `${w.name} ${w.engine} ${w.model} ${w.webhookId} ${w.agentId} ${w.relayUrl} ${w.runtime?.status || ""}`
          .toLowerCase()
          .includes(q)
      )
    : state.webhooks;

  if (!filtered.length) {
    container.innerHTML = renderEmptyState({
      iconHtml: icons.search(""),
      title: "No matching agents",
      description: `No Managed Relay agents match “${esc(state.agentQuery)}”.`,
      actionHtml: `<button type="button" class="btn btn-secondary btn-sm" data-action="clear-agent-search">Clear Search</button>`,
      compact: true,
    });
    return;
  }

  let grid = container.querySelector(".agents-grid");
  if (!grid) {
    grid = document.createElement("div");
    grid.className = "agents-grid";
    container.innerHTML = "";
    container.appendChild(grid);
  }

  const existing = new Map();
  for (const child of [...grid.children]) {
    const id = child.dataset.webhookId;
    if (id) existing.set(id, child);
  }

  const keepIds = new Set(filtered.map((w) => w.id));
  for (const [id, node] of existing.entries()) {
    if (!keepIds.has(id)) node.remove();
  }

  filtered.forEach((w, idx) => {
    let card = existing.get(w.id);
    if (!card) {
      card = createWebhookCard(w);
    } else {
      patchWebhookCard(card, w);
    }
    const currentAtIdx = grid.children[idx];
    if (currentAtIdx !== card) {
      grid.insertBefore(card, currentAtIdx || null);
    }
  });
}

// Delegated event listener on #tab-webhooks (zero inline onclick / zero XSS)
$("tab-webhooks").addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-action]");
  if (!btn) return;
  const action = btn.dataset.action;

  if (action === "add-first") {
    openAgentModal();
    return;
  }
  if (action === "clear-agent-search") {
    $("agentSearchInput").value = "";
    $("agentSearchClear").classList.add("hidden");
    state.agentQuery = "";
    renderWebhooks();
    return;
  }

  const card = btn.closest("[data-webhook-id]");
  const id = card?.dataset.webhookId;
  if (!id) return;
  const wh = state.webhooks.find((w) => w.id === id);
  if (!wh) return;

  if (action === "copy-relay") {
    await copyToClipboard(wh.relayUrl, toast, "Relay URL copied.");
    return;
  }
  if (action === "copy-whid") {
    await copyToClipboard(wh.webhookId, toast, "Webhook ID copied.");
    return;
  }
  if (action === "edit") {
    openAgentModal(wh);
    return;
  }
  if (action === "delete") {
    confirmDangerDialog({
      title: "Remove Managed Relay Agent",
      description: "Remove {name} from this Linux server? Its active relay connection will be stopped immediately.",
      targetName: wh.name,
      confirmLabel: "Remove Agent",
      pendingLabel: "Removing…",
      onConfirm: async () => {
        const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}`, { method: "DELETE" });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          throw new Error(data.error || "Failed to remove agent.");
        }
        if (data.state) applyState(data.state);
        toast.success(`Removed ${wh.name}.`);
      },
    });
    return;
  }
  if (action === "toggle") {
    const nextEnabled = !wh.enabled;
    setButtonPending(btn, true, nextEnabled ? "Resuming…" : "Pausing…");
    try {
      const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: nextEnabled }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        toast.error(data.error || "Failed to toggle relay.");
        return;
      }
      if (data.state) applyState(data.state);
      toast.success(nextEnabled ? `Resumed ${wh.name}.` : `Paused ${wh.name}.`);
    } catch {
      toast.error("Network error while toggling relay.");
    } finally {
      setButtonPending(btn, false);
    }
    return;
  }
  if (action === "reconnect") {
    setButtonPending(btn, true, "Reconnecting…");
    try {
      const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}/reconnect`, { method: "POST" });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        toast.error(data.error || "Failed to reconnect relay.");
        return;
      }
      if (data.state) applyState(data.state);
      toast.info(`Reconnecting ${wh.name}…`);
    } catch {
      toast.error("Network error while reconnecting.");
    } finally {
      setButtonPending(btn, false);
    }
    return;
  }
  if (action === "test-cli") {
    setButtonPending(btn, true, "Starting…");
    try {
      const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}/test-cli`, { method: "POST" });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        toast.error(data.error || "Failed to start CLI smoke test.");
        return;
      }
      if (data.state) applyState(data.state);
      if (data.deliveryId) {
        tabsCtrl.activate("runs");
        await selectRun(data.deliveryId);
        toast.success("Started local CLI smoke test.");
      }
    } catch {
      toast.error("Network error while starting smoke test.");
    } finally {
      setButtonPending(btn, false);
    }
  }
});

// --- Keyed In-Place Rendering for Runs List ---
function createRunButton(r) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "run-item";
  btn.dataset.runId = r.deliveryId;
  btn.innerHTML = `
    <div class="run-row">
      <span class="run-name" data-role="name"></span>
      <span data-role="status"></span>
    </div>
    <div class="run-sub" data-role="meta"></div>
    <div class="run-sub tabular-nums" data-role="time"></div>
  `;
  patchRunButton(btn, r);
  return btn;
}

function patchRunButton(btn, r) {
  const selected = state.selectedRunId === r.deliveryId;
  btn.setAttribute("aria-current", selected ? "true" : "false");

  const nameEl = btn.querySelector('[data-role="name"]');
  if (nameEl.textContent !== r.webhookName) nameEl.textContent = r.webhookName;

  const statusSlot = btn.querySelector('[data-role="status"]');
  const statusHtml = renderStatusPill(r.status);
  if (statusSlot.dataset.lastHtml !== statusHtml) {
    statusSlot.innerHTML = statusHtml;
    statusSlot.dataset.lastHtml = statusHtml;
  }

  const metaEl = btn.querySelector('[data-role="meta"]');
  const metaText = `${r.engine} • ${r.jobId} • ${r.event}`;
  if (metaEl.textContent !== metaText) metaEl.textContent = metaText;

  const timeEl = btn.querySelector('[data-role="time"]');
  const timeText = new Date(r.startedAt).toLocaleString();
  if (timeEl.textContent !== timeText) timeEl.textContent = timeText;
}

function renderRuns() {
  $("runsCount").textContent = String(state.runs.length);
  const list = $("runList");
  if (!list) return;

  const q = state.runQuery;
  const filtered = q
    ? state.runs.filter((r) =>
        `${r.webhookName} ${r.engine} ${r.jobId} ${r.event} ${r.status} ${r.deliveryId}`
          .toLowerCase()
          .includes(q)
      )
    : state.runs;

  if (!filtered.length) {
    list.innerHTML = renderEmptyState({
      iconHtml: icons.activity(),
      title: state.runs.length ? "No matching runs" : "No job runs yet",
      description: state.runs.length
        ? `No runs match “${esc(state.runQuery)}”.`
        : "Trigger a Gigbotic job or click <strong>Test CLI</strong> on an agent card.",
      compact: true,
    });
  } else {
    const emptyEl = list.querySelector(".empty-state");
    if (emptyEl) emptyEl.remove();

    const existing = new Map();
    for (const child of [...list.children]) {
      const id = child.dataset.runId;
      if (id) existing.set(id, child);
    }

    const keepIds = new Set(filtered.map((r) => r.deliveryId));
    for (const [id, node] of existing.entries()) {
      if (!keepIds.has(id)) node.remove();
    }

    filtered.forEach((r, idx) => {
      let item = existing.get(r.deliveryId);
      if (!item) {
        item = createRunButton(r);
      } else {
        patchRunButton(item, r);
      }
      const currentAtIdx = list.children[idx];
      if (currentAtIdx !== item) {
        list.insertBefore(item, currentAtIdx || null);
      }
    });
  }

  const activeRun = state.runs.find((r) => r.deliveryId === state.selectedRunId);
  if (activeRun) {
    $("termTitle").textContent = `${activeRun.webhookName} (${activeRun.engine}) — ${activeRun.jobId} [${activeRun.status}]`;
  }
  const stopBtn = $("stopRunBtn");
  stopBtn.classList.toggle("hidden", !(activeRun && activeRun.status === "running"));
}

$("runList").addEventListener("click", (e) => {
  const item = e.target.closest("[data-run-id]");
  if (!item) return;
  void selectRun(item.dataset.runId);
});

async function selectRun(deliveryId) {
  state.selectedRunId = deliveryId;
  state.selectedRunOffset = 0;
  renderRuns();

  const run = state.runs.find((r) => r.deliveryId === deliveryId);
  $("termTitle").textContent = run
    ? `${run.webhookName} (${run.engine}) — ${run.jobId} [${run.status}]`
    : deliveryId;
  $("termNewOutputBtn").classList.add("hidden");

  try {
    const res = await fetch(`/api/runs/${encodeURIComponent(deliveryId)}/output`, { cache: "no-store" });
    if (res.ok) {
      const data = await res.json();
      if (state.selectedRunId !== deliveryId) return;
      const body = $("termBody");
      const text = data.text || "";
      state.selectedRunOffset = typeof data.offset === "number" ? data.offset : text.length;
      body.textContent = text || "(waiting for output…)";
      body.scrollTop = body.scrollHeight;
    }
  } catch {
    toast.error("Failed to load run output.");
  }
}

function appendRunLogChunk(chunk, { offset = null, reset = false } = {}) {
  const body = $("termBody");
  if (!body) return;
  const nearBottom = body.scrollHeight - body.scrollTop - body.clientHeight <= 80;
  if (reset) {
    body.textContent = chunk || "(waiting for output…)";
  } else {
    if (body.textContent === "(waiting for output…)" || body.textContent === "No run selected.") {
      body.textContent = chunk;
    } else {
      body.textContent += chunk;
    }
  }
  if (typeof offset === "number") state.selectedRunOffset = offset;
  else state.selectedRunOffset += chunk.length;

  if (nearBottom) {
    body.scrollTop = body.scrollHeight;
    $("termNewOutputBtn").classList.add("hidden");
  } else {
    $("termNewOutputBtn").classList.remove("hidden");
  }
}

$("termBody").addEventListener("scroll", () => {
  const body = $("termBody");
  if (body.scrollHeight - body.scrollTop - body.clientHeight <= 80) {
    $("termNewOutputBtn").classList.add("hidden");
  }
});

$("termNewOutputBtn").addEventListener("click", () => {
  const body = $("termBody");
  body.scrollTop = body.scrollHeight;
  $("termNewOutputBtn").classList.add("hidden");
});

$("stopRunBtn").addEventListener("click", async () => {
  if (!state.selectedRunId) return;
  const btn = $("stopRunBtn");
  setButtonPending(btn, true, "Stopping…");
  try {
    const res = await fetch(`/api/runs/${encodeURIComponent(state.selectedRunId)}/stop`, { method: "POST" });
    const data = await res.json();
    if (data.state) applyState(data.state);
    toast.warning("Stop signal sent to running CLI process.");
  } catch {
    toast.error("Failed to stop run.");
  } finally {
    setButtonPending(btn, false);
  }
});

$("reloadLogBtn").addEventListener("click", async () => {
  if (!state.selectedRunId) return;
  const btn = $("reloadLogBtn");
  setButtonPending(btn, true, "Reloading…");
  try {
    await selectRun(state.selectedRunId);
  } finally {
    setButtonPending(btn, false);
  }
});

// --- Delivery Pipeline Inspector (Received -> Verified -> Decrypted -> ACKed -> Runner) ---
function createDeliveryButton(d) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "run-item";
  btn.dataset.deliveryRowId = String(d.id);
  btn.innerHTML = `
    <div class="run-row">
      <span class="run-name" data-role="name"></span>
      <span data-role="status"></span>
    </div>
    <div class="run-sub" data-role="meta"></div>
    <div class="run-sub tabular-nums" data-role="time"></div>
  `;
  patchDeliveryButton(btn, d);
  return btn;
}

function patchDeliveryButton(btn, d) {
  const selected = state.selectedDeliveryRowId === d.id;
  btn.setAttribute("aria-current", selected ? "true" : "false");

  const nameEl = btn.querySelector('[data-role="name"]');
  const titleText = `${d.webhookName || "Agent"} · ${d.event || "webhook"}`;
  if (nameEl.textContent !== titleText) nameEl.textContent = titleText;

  const statusSlot = btn.querySelector('[data-role="status"]');
  const isOk = d.statusCode >= 200 && d.statusCode < 300 && !d.diagnosticCode;
  const pillStatus = isOk ? "ok" : "error";
  const pillLabel = d.diagnosticCode
    ? `${d.statusCode || 401} ${d.diagnosticCode}`
    : d.statusCode
      ? `${d.statusCode} OK`
      : "Pending";
  const statusHtml = renderStatusPill(pillStatus, pillLabel);
  if (statusSlot.dataset.lastHtml !== statusHtml) {
    statusSlot.innerHTML = statusHtml;
    statusSlot.dataset.lastHtml = statusHtml;
  }

  const metaEl = btn.querySelector('[data-role="meta"]');
  const latencyStr = typeof d.ackLatencyMs === "number" ? `${d.ackLatencyMs}ms` : "—";
  const metaText = `${d.deliveryId}${d.jobId ? ` • ${d.jobId}` : ""} • ACK ${latencyStr}`;
  if (metaEl.textContent !== metaText) metaEl.textContent = metaText;

  const timeEl = btn.querySelector('[data-role="time"]');
  const timeText = d.receivedAt ? new Date(d.receivedAt).toLocaleString() : "";
  if (timeEl.textContent !== timeText) timeEl.textContent = timeText;
}

function renderDeliveries() {
  const countEl = $("deliveriesCount");
  if (countEl) countEl.textContent = String(state.deliveries.length);
  const list = $("deliveryList");
  if (!list) return;

  const q = state.deliveryQuery;
  const filtered = q
    ? state.deliveries.filter((d) =>
        `${d.webhookName} ${d.deliveryId} ${d.event} ${d.jobId || ""} ${d.agentId || ""} ${d.diagnosticCode || ""} ${d.statusCode || ""} ${d.errorMessage || ""}`
          .toLowerCase()
          .includes(q)
      )
    : state.deliveries;

  if (!filtered.length) {
    list.innerHTML = renderEmptyState({
      iconHtml: icons.activity(),
      title: state.deliveries.length ? "No matching deliveries" : "No deliveries recorded yet",
      description: state.deliveries.length
        ? `No deliveries match “${esc(state.deliveryQuery)}”.`
        : "Send a <strong>Test Ping</strong> from Creator Studio or trigger a live job to inspect the full verification &amp; ACK pipeline.",
      compact: true,
    });
  } else {
    const emptyEl = list.querySelector(".empty-state");
    if (emptyEl) emptyEl.remove();

    const existing = new Map();
    for (const child of [...list.children]) {
      const id = Number(child.dataset.deliveryRowId);
      if (Number.isFinite(id)) existing.set(id, child);
    }

    const keepIds = new Set(filtered.map((d) => d.id));
    for (const [id, node] of existing.entries()) {
      if (!keepIds.has(id)) node.remove();
    }

    filtered.forEach((d, idx) => {
      let item = existing.get(d.id);
      if (!item) item = createDeliveryButton(d);
      else patchDeliveryButton(item, d);
      const currentAtIdx = list.children[idx];
      if (currentAtIdx !== item) list.insertBefore(item, currentAtIdx || null);
    });
  }

  if (state.selectedDeliveryRowId === null && filtered.length > 0) {
    state.selectedDeliveryRowId = filtered[0].id;
    const firstBtn = list.querySelector(`[data-delivery-row-id="${filtered[0].id}"]`);
    if (firstBtn) firstBtn.setAttribute("aria-current", "true");
  }
  renderDeliveryInspector();
}

function renderDeliveryInspector() {
  const panel = $("deliveryInspector");
  if (!panel) return;

  const d = state.deliveries.find((item) => item.id === state.selectedDeliveryRowId) || state.deliveries[0] || null;
  if (!d) {
    panel.innerHTML = renderEmptyState({
      iconHtml: icons.shield(),
      title: "Delivery Pipeline Inspector",
      description:
        "Select any delivery on the left to inspect <strong>Received → Signature Verified → Decrypted → ACKed → Runner</strong> steps, exact diagnostic codes, and tailored fix hints.",
      compact: true,
    });
    return;
  }

  const isOk = d.statusCode >= 200 && d.statusCode < 300 && !d.diagnosticCode;
  const sigTone = d.signatureVerified ? "ok" : "error";
  const decTone = d.decrypted ? "ok" : d.signatureVerified ? "error" : "muted";
  const ackTone = d.acked ? (isOk ? "ok" : "warning") : "error";
  const runnerTone =
    d.runnerState === "completed" || d.runnerState === "ping_verified" || d.runnerState === "queued"
      ? "ok"
      : d.runnerState === "running"
        ? "warning"
        : d.runnerState === "rejected" || d.runnerState === "failed"
          ? "error"
          : "muted";

  const runnerLabel =
    d.runnerState === "ping_verified"
      ? "Zero-token ping"
      : d.runnerState === "queued"
        ? "Enqueued"
        : d.runnerState === "running"
          ? "Running CLI"
          : d.runnerState === "completed"
            ? "Completed"
            : d.runnerState === "stopped"
              ? "Stopped"
              : d.runnerState === "failed"
                ? "Failed"
                : d.runnerState === "rejected"
                  ? "Skipped (Rejected)"
                  : "—";

  const ackLabel = d.acked
    ? `HTTP ${d.statusCode ?? "?"} in ${typeof d.ackLatencyMs === "number" ? `${d.ackLatencyMs}ms` : "?"}${d.viaHttpFallback ? " (HTTP)" : ""}`
    : "Not ACKed";

  const fixHint = d.diagnosticCode ? getDiagnosticFixHint(d.diagnosticCode) : null;
  const matchingRun = state.runs.find((r) => r.deliveryId === d.deliveryId);

  panel.innerHTML = `
    <div class="inspector-head">
      <div class="inspector-title-col">
        <h2 class="inspector-title">${esc(d.webhookName || "Agent")} · ${esc(d.event || "webhook")}</h2>
        <div class="inspector-sub">${esc(d.deliveryId)}</div>
      </div>
      <div class="inspector-actions">
        ${matchingRun ? `<button type="button" class="btn btn-secondary btn-sm" data-inspector-action="view-run" data-delivery-id="${esc(d.deliveryId)}">View Runner Log</button>` : ""}
        <button type="button" class="btn btn-primary btn-sm" data-inspector-action="copy-report" data-row-id="${d.id}">${icons.copy()}<span>Copy Diagnostic Report</span></button>
      </div>
    </div>

    <div class="pipeline-steps" aria-label="Delivery pipeline stages">
      <div class="pipeline-step pipeline-step-ok">
        <span class="pipeline-step-label">1. Received</span>
        <span class="pipeline-step-state">WSS Frame OK</span>
      </div>
      <div class="pipeline-step pipeline-step-${sigTone}">
        <span class="pipeline-step-label">2. Signature</span>
        <span class="pipeline-step-state">${d.signatureVerified ? "HMAC Verified" : "Failed"}</span>
      </div>
      <div class="pipeline-step pipeline-step-${decTone}">
        <span class="pipeline-step-label">3. Decrypt</span>
        <span class="pipeline-step-state">${d.decrypted ? "AES-256-GCM OK" : d.signatureVerified ? "Decrypt Failed" : "Skipped"}</span>
      </div>
      <div class="pipeline-step pipeline-step-${ackTone}">
        <span class="pipeline-step-label">4. ACKed</span>
        <span class="pipeline-step-state">${esc(ackLabel)}</span>
      </div>
      <div class="pipeline-step pipeline-step-${runnerTone}">
        <span class="pipeline-step-label">5. Runner</span>
        <span class="pipeline-step-state">${esc(runnerLabel)}</span>
      </div>
    </div>

    ${
      fixHint || d.errorMessage
        ? `
      <div class="fix-hint-box${fixHint?.tone === "danger" || !isOk ? " fix-hint-box-danger" : ""}" role="status">
        <div class="fix-hint-head">
          ${d.diagnosticCode ? renderBadge(d.diagnosticCode, fixHint?.tone === "warning" ? "warning" : "danger") : ""}
          <span class="fix-hint-title">${esc(fixHint?.title || "Delivery Rejected")}</span>
        </div>
        ${fixHint?.hint ? `<p class="fix-hint-body">${esc(fixHint.hint)}</p>` : ""}
        ${d.errorMessage ? `<p class="fix-hint-error">${esc(d.errorMessage)}</p>` : ""}
      </div>
    `
        : ""
    }

    <dl class="meta-list">
      <dt>Delivery ID</dt>
      <dd>
        <span class="meta-val">${esc(d.deliveryId)}</span>
        <button type="button" class="meta-copy-btn" data-inspector-action="copy-id" data-copy-val="${esc(d.deliveryId)}" aria-label="Copy Delivery ID" title="Copy Delivery ID">${icons.copy()}</button>
      </dd>
      <dt>Event</dt>
      <dd><span class="meta-val-wrap">${esc(d.event || "unknown")}</span></dd>
      <dt>HTTP Status</dt>
      <dd><span class="meta-val-wrap tabular-nums">${esc(String(d.statusCode ?? "—"))}${d.diagnosticCode ? ` (${esc(d.diagnosticCode)})` : ""}</span></dd>
      <dt>ACK Latency</dt>
      <dd><span class="meta-val-wrap tabular-nums">${typeof d.ackLatencyMs === "number" ? `${d.ackLatencyMs}ms` : "—"}${d.viaHttpFallback ? " via HTTP /ack fallback" : " via WSS"}</span></dd>
      <dt>Job ID</dt>
      <dd><span class="meta-val-wrap">${esc(d.jobId || "—")}</span></dd>
      <dt>Agent ID</dt>
      <dd><span class="meta-val-wrap">${esc(d.agentId || "—")}</span></dd>
      <dt>Received At</dt>
      <dd><span class="meta-val-wrap tabular-nums">${esc(d.receivedAt ? new Date(d.receivedAt).toLocaleString() : "—")}</span></dd>
    </dl>
  `;
}

$("deliveryList").addEventListener("click", (e) => {
  const item = e.target.closest("[data-delivery-row-id]");
  if (!item) return;
  state.selectedDeliveryRowId = Number(item.dataset.deliveryRowId);
  renderDeliveries();
});

$("deliveryInspector").addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-inspector-action]");
  if (!btn) return;
  const action = btn.dataset.inspectorAction;
  if (action === "copy-id") {
    await copyToClipboard(btn.dataset.copyVal || "", toast, "Delivery ID copied.");
    return;
  }
  if (action === "view-run") {
    const deliveryId = btn.dataset.deliveryId;
    if (deliveryId) {
      tabsCtrl.activate("runs");
      await selectRun(deliveryId);
    }
    return;
  }
  if (action === "copy-report") {
    const rowId = Number(btn.dataset.rowId);
    const delivery = state.deliveries.find((d) => d.id === rowId);
    const webhook = delivery
      ? state.webhooks.find((w) => w.id === delivery.webhookEntryId) || null
      : null;
    const report = buildRedactedDiagnosticReport({
      delivery,
      webhook,
      doctor: state.doctor,
      appVersion: state.version,
    });
    await copyToClipboard(report, toast, "Redacted diagnostic report copied (secrets scrubbed).");
  }
});

// --- System Doctor Panel ---
function renderDoctor() {
  const grid = $("doctorChecksGrid");
  const overallEl = $("doctorOverallPill");
  const checkedEl = $("doctorCheckedLabel");
  const tabCountEl = $("doctorTabCount");
  if (!grid || !overallEl || !checkedEl) return;

  const doc = state.doctor;
  if (!doc) {
    overallEl.innerHTML = renderStatusPill("disconnected", state.doctorLoading ? "Running…" : "Not Run", { variant: "pill" });
    if (tabCountEl) tabCountEl.textContent = "—";
    grid.innerHTML = renderEmptyState({
      iconHtml: icons.shield(),
      title: "Run System Doctor",
      description:
        "Click <strong>Run Preflight Checks</strong> to verify Managed Relay reachability, WSS latency &amp; clock skew, Gigbotic <code>/mcp</code>, Docker sandbox, and CLI login state.",
      compact: true,
    });
    return;
  }

  const okCount = (doc.checks || []).filter((c) => c.status === "ok").length;
  const totalCount = (doc.checks || []).length;
  if (tabCountEl) tabCountEl.textContent = `${okCount}/${totalCount}`;

  const overallLabel =
    doc.overall === "ok"
      ? "All Checks Passed"
      : doc.overall === "warning"
        ? "Warnings"
        : "Action Required";
  overallEl.innerHTML = renderStatusPill(doc.overall, overallLabel, { variant: "pill" });

  const skewPart =
    typeof doc.clockSkewMs === "number"
      ? ` • Clock skew: ${doc.clockSkewMs >= 0 ? "+" : ""}${doc.clockSkewMs}ms`
      : "";
  const pingPart =
    typeof doc.relayLatencyMs === "number" ? ` • Relay latency: ${doc.relayLatencyMs}ms` : "";
  checkedEl.textContent = `Last checked ${new Date(doc.checkedAt).toLocaleString()}${pingPart}${skewPart}`;

  grid.innerHTML = (doc.checks || [])
    .map((c) => {
      const statusLabel = c.status === "ok" ? "Pass" : c.status === "warning" ? "Warning" : "Fail";
      return `
        <article class="doctor-check-card doctor-check-card-${esc(c.status)}">
          <div class="doctor-check-top">
            <span class="doctor-check-label">${esc(c.label)}</span>
            ${renderStatusPill(c.status, statusLabel, { variant: "pill" })}
          </div>
          <div class="doctor-check-summary">${esc(c.summary)}</div>
          ${c.detail ? `<div class="doctor-check-detail">${esc(c.detail)}</div>` : ""}
          ${c.hint ? `<div class="doctor-check-hint"><strong>Fix:</strong> ${esc(c.hint)}</div>` : ""}
        </article>
      `;
    })
    .join("");
}

async function runDoctorChecks({ silent = false } = {}) {
  const btn = $("runDoctorBtn");
  state.doctorLoading = true;
  if (btn) setButtonPending(btn, true, "Checking…");
  renderDoctor();
  try {
    const res = await fetch("/api/doctor", { cache: "no-store" });
    if (res.status === 401) {
      showLogin();
      return;
    }
    const data = await res.json();
    if (!res.ok || !data.ok) {
      if (!silent) toast.error(data.error || "System Doctor check failed.");
      return;
    }
    state.doctor = data;
    if (data.clis) {
      state.clis = data.clis;
      renderClis();
      renderMetrics();
    }
    renderDoctor();
    if (!silent) {
      toast.success(
        data.overall === "ok"
          ? "System Doctor passed all checks."
          : "System Doctor completed with findings."
      );
    }
  } catch {
    if (!silent) toast.error("Network error while running System Doctor.");
  } finally {
    state.doctorLoading = false;
    if (btn) setButtonPending(btn, false);
  }
}

$("runDoctorBtn").addEventListener("click", () => void runDoctorChecks());
$("copyDoctorReportBtn").addEventListener("click", async () => {
  const report = buildRedactedDiagnosticReport({
    delivery: state.deliveries[0] || null,
    webhook: state.webhooks[0] || null,
    doctor: state.doctor,
    appVersion: state.version,
  });
  await copyToClipboard(report, toast, "Redacted System Doctor report copied (secrets scrubbed).");
});

// --- Add / Edit Agent Modal Form ---
function openAgentModal(wh = null) {
  $("fId").value = wh ? wh.id : "";
  $("modalTitle").textContent = wh ? `Edit ${wh.name}` : "Add Managed Relay Agent";
  $("fPaste").value = "";
  const pasteStatus = $("fPasteStatus");
  if (pasteStatus) {
    pasteStatus.textContent = "";
    pasteStatus.classList.add("hidden");
  }
  $("fName").value = wh ? wh.name : "";
  engineSelect.setValue(wh ? wh.engine : "codex");
  $("fRelayUrl").value = wh ? wh.relayUrl : "";
  $("fRelayToken").value = "";
  $("fRelayToken").type = "password";
  $("fRelayToken").placeholder = wh ? `${wh.relayTokenMasked} (leave blank to keep current)` : "rly_...";
  $("fRelayToken").required = !wh;
  $("fWebhookId").value = wh ? wh.webhookId : "";
  $("fWebhookSecret").value = "";
  $("fWebhookSecret").type = "password";
  $("fWebhookSecret").placeholder = wh ? `${wh.webhookSecretMasked} (leave blank to keep current)` : "whsec_...";
  $("fWebhookSecret").required = !wh;
  $("fAgentId").value = wh ? (wh.agentId || "") : "";
  $("fModel").value = wh ? (wh.model || "") : "";
  agentModal.open({ focusTarget: wh ? $("fName") : $("fPaste") });
}

$("addAgentBtn").addEventListener("click", () => openAgentModal());
$("closeModalBtn").addEventListener("click", () => agentModal.close());
$("cancelModalBtn").addEventListener("click", () => agentModal.close());

$("fPaste").addEventListener("input", (e) => {
  const parsed = parseConnectionBundle(e.target.value);
  if (parsed.relayUrl) $("fRelayUrl").value = parsed.relayUrl;
  if (parsed.relayToken) $("fRelayToken").value = parsed.relayToken;
  if (parsed.webhookId) $("fWebhookId").value = parsed.webhookId;
  if (parsed.webhookSecret) $("fWebhookSecret").value = parsed.webhookSecret;
  if (parsed.agentId) $("fAgentId").value = parsed.agentId;

  const pasteStatus = $("fPasteStatus");
  if (pasteStatus) {
    if (parsed.foundCount > 0) {
      pasteStatus.textContent = parsed.complete
        ? `Parsed ${parsed.foundCount} fields from Connection Bundle — ready to connect.`
        : `Parsed ${parsed.foundCount} field(s) from Connection Bundle.`;
      pasteStatus.classList.remove("hidden");
    } else {
      pasteStatus.textContent = "";
      pasteStatus.classList.add("hidden");
    }
  }
});

$("webhookForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  agentModal.clearError();
  const saveBtn = $("saveAgentBtn");
  const id = $("fId").value.trim();
  const payload = {
    name: $("fName").value.trim(),
    engine: engineSelect.getValue() || "codex",
    relayUrl: $("fRelayUrl").value.trim(),
    relayToken: $("fRelayToken").value.trim(),
    webhookId: $("fWebhookId").value.trim(),
    webhookSecret: $("fWebhookSecret").value.trim(),
    agentId: $("fAgentId").value.trim(),
    model: $("fModel").value.trim(),
  };

  setButtonPending(saveBtn, true, id ? "Saving…" : "Connecting…");
  try {
    const res = await fetch(id ? `/api/webhooks/${encodeURIComponent(id)}` : "/api/webhooks", {
      method: id ? "PUT" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      agentModal.setError(data.error || "Failed to save agent configuration.");
      return;
    }
    if (data.state) applyState(data.state);
    agentModal.close();
    toast.success(id ? "Updated agent & reconnected relay." : "Added agent & connecting relay…");
  } catch {
    agentModal.setError("Network error while saving agent configuration.");
  } finally {
    setButtonPending(saveBtn, false);
  }
});

// --- Header Controls (Refresh & Logout) ---
$("refreshBtn").addEventListener("click", async () => {
  const btn = $("refreshBtn");
  setButtonPending(btn, true, "Refreshing…");
  try {
    await loadState();
    if (state.selectedRunId) await selectRun(state.selectedRunId);
    toast.success("State refreshed.");
  } catch {
    toast.error("Failed to refresh console state.");
  } finally {
    setButtonPending(btn, false);
  }
});

$("logoutBtn").addEventListener("click", async () => {
  const btn = $("logoutBtn");
  setButtonPending(btn, true, "Signing out…");
  try {
    await fetch("/api/auth/logout", { method: "POST" });
    showLogin();
    toast.info("Signed out.");
  } finally {
    setButtonPending(btn, false);
  }
});

// --- Login Form (Accessible Validation + Pending State) ---
function setLoginInvalid(invalid) {
  for (const id of ["lUser", "lPass"]) {
    const el = $(id);
    el.setAttribute("aria-invalid", invalid ? "true" : "false");
    if (invalid) el.setAttribute("aria-describedby", "loginErr");
    else el.removeAttribute("aria-describedby");
  }
}

for (const id of ["lUser", "lPass"]) {
  $(id).addEventListener("input", () => {
    if (!$("loginErr").classList.contains("hidden")) {
      $("loginErr").classList.add("hidden");
      setLoginInvalid(false);
    }
  });
}

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("loginErr").classList.add("hidden");
  setLoginInvalid(false);
  const submitBtn = $("loginSubmitBtn");
  setButtonPending(submitBtn, true, "Signing in…");

  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("lUser").value.trim(), password: $("lPass").value }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      $("loginErr").innerHTML = `${icons.xCircle()}<span></span>`;
      $("loginErr").querySelector("span").textContent = data.error || "Sign in failed.";
      $("loginErr").classList.remove("hidden");
      setLoginInvalid(true);
      $("lPass").focus();
      return;
    }
    $("lPass").value = "";
    await bootAuthenticated();
  } catch {
    $("loginErr").innerHTML = `${icons.xCircle()}<span>Network error. Please try again.</span>`;
    $("loginErr").classList.remove("hidden");
    setLoginInvalid(true);
  } finally {
    setButtonPending(submitBtn, false);
  }
});

// --- Interactive Terminal (xterm.js + WS-first Zero-Polling Streaming) ---
function renderCliSessions() {
  const cur = state.cliSessions.find((s) => s.id === state.selectedCliId);
  if (cur) updateShellStatus(cur.status);
}

function updateShellStatus(status) {
  const slot = $("shellStatusPill");
  if (!slot) return;
  const label = status === "running" ? "Shell Ready"
    : status === "connecting" ? "Starting…"
    : (status || "Exited");
  const tone = status === "running" ? "ready"
    : status === "connecting" ? "connecting"
    : status === "error" ? "error"
    : "warning";
  slot.innerHTML = renderStatusPill(tone, label, { showcase: true });
}

function renderDetectedUrls(urls) {
  const box = $("cliDetectedUrls");
  if (!box) return;
  const list = Array.isArray(urls) ? urls.filter(Boolean) : [];
  state.detectedUrls = list;
  if (!list.length) {
    box.classList.add("hidden");
    box.innerHTML = "";
    return;
  }
  box.classList.remove("hidden");
  box.innerHTML = `
    <div class="detected-urls-heading">Detected Sign-In / Action Links (Full Unwrapped URL)</div>
    ${list.map((u, idx) => {
      let label = u;
      try {
        const parsed = new URL(u);
        label = parsed.hostname + parsed.pathname + (parsed.search ? "…" : "");
      } catch {}
      return `
        <div class="detected-url-row">
          <span class="detected-url-label" title="${esc(u)}">${esc(label)}</span>
          <div class="detected-url-actions">
            <a class="btn btn-primary btn-sm" href="${esc(u)}" target="_blank" rel="noopener noreferrer"><span>Open Sign-In Link</span>${icons.externalLink()}</a>
            <button type="button" class="btn btn-showcase btn-sm" data-copy-url-idx="${idx}">${icons.copy()}<span>Copy Full URL</span></button>
          </div>
        </div>
      `;
    }).join("")}
  `;
}

$("cliDetectedUrls").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-copy-url-idx]");
  if (!btn) return;
  const url = state.detectedUrls[Number(btn.dataset.copyUrlIdx)];
  if (url) void copyToClipboard(url, toast, "Copied full unwrapped URL.");
});

function checkOAuthHelperHighlight(text) {
  const box = $("oauthHelperBox");
  if (!box) return;
  const needsCb = /127\.0\.0\.1:\d+|localhost:\d+|redirect_uri=http%3A%2F%2F127\.0\.0\.1/i.test(String(text || ""));
  if (needsCb) {
    box.classList.remove("hidden");
    box.classList.add("highlight");
  }
}

function sendTerminalInput(data) {
  if (!state.selectedCliId) return;
  if (state.ws && state.ws.readyState === WebSocket.OPEN) {
    state.ws.send(JSON.stringify({ type: "cli-input", id: state.selectedCliId, data }));
    return;
  }
  // When behind non-WS proxy, post direct keystroke over HTTP (no background polling loop)
  void fetch(`/api/cli/sessions/${encodeURIComponent(state.selectedCliId)}/input`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ data, appendNewline: false }),
  });
}

function ensureXterm() {
  if (state.xterm) return state.xterm;
  const mount = $("cliXterm");
  if (!mount || typeof window.Terminal !== "function") return null;

  const term = new window.Terminal({
    cursorBlink: true,
    convertEol: false,
    scrollback: 5000,
    fontSize: 13,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace',
    theme: getXtermTheme(),
  });
  const fit = window.FitAddon ? new window.FitAddon.FitAddon() : null;
  if (fit) term.loadAddon(fit);
  term.open(mount);
  if (fit) fit.fit();

  term.onData((data) => sendTerminalInput(data));
  mount.addEventListener("click", () => term.focus());
  window.addEventListener("resize", () => {
    if (state.activeTab === "cli") fitXtermAndNotify();
  });

  state.xterm = term;
  state.fitAddon = fit;
  return term;
}

function fitXtermAndNotify() {
  if (!state.xterm || !state.fitAddon) return;
  try {
    state.fitAddon.fit();
    if (state.selectedCliId) {
      const cols = state.xterm.cols || 120;
      const rows = state.xterm.rows || 34;
      if (state.ws && state.ws.readyState === WebSocket.OPEN) {
        state.ws.send(JSON.stringify({ type: "cli-resize", id: state.selectedCliId, cols, rows }));
      }
    }
  } catch {}
}

function writeXtermFull(rawText, offset = null) {
  const term = ensureXterm();
  if (!term) return;
  term.reset();
  if (rawText) term.write(rawText);
  state.lastRawOffset = typeof offset === "number" ? offset : (rawText || "").length;
  term.focus();
}

async function openInteractiveShell(restart = false) {
  if (state.shellOpening) return;
  if (!restart && state.selectedCliId) {
    const existing = state.cliSessions.find((s) => s.id === state.selectedCliId);
    if (existing && existing.status === "running") {
      fitXtermAndNotify();
      state.xterm?.focus();
      return;
    }
  }

  state.shellOpening = true;
  const restartBtn = $("restartShellBtn");
  if (restart) setButtonPending(restartBtn, true, "Restarting…");

  try {
    const term = ensureXterm();
    if (state.fitAddon) { try { state.fitAddon.fit(); } catch {} }
    const cols = term?.cols || 120;
    const rows = term?.rows || 34;
    updateShellStatus("connecting");

    const res = await fetch("/api/cli/shell", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ restart, cols, rows }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      updateShellStatus("error");
      toast.error(data.error || "Failed to start interactive shell.");
      return;
    }
    state.selectedCliId = data.session.id;
    updateShellStatus(data.session.status);
    writeXtermFull(data.rawOutput || "", data.rawOffset);
    renderDetectedUrls(data.detectedUrls || []);
    checkOAuthHelperHighlight((data.output || "") + "\n" + (data.detectedUrls || []).join("\n"));
    if (term) term.focus();
  } catch {
    updateShellStatus("error");
    toast.error("Network error while starting interactive shell.");
  } finally {
    state.shellOpening = false;
    if (restart) setButtonPending(restartBtn, false);
  }
}

$("toggleOauthHelperBtn").addEventListener("click", () => {
  $("oauthHelperBox").classList.toggle("hidden");
});
$("hideOauthHelperBtn").addEventListener("click", () => {
  $("oauthHelperBox").classList.add("hidden");
});
$("clearTermBtn").addEventListener("click", () => {
  if (state.xterm) {
    state.xterm.clear();
    state.xterm.focus();
  }
});
$("restartShellBtn").addEventListener("click", () => void openInteractiveShell(true));

$("oauthCbForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const cbUrl = $("oauthCbInput").value.trim();
  if (!cbUrl) return;
  const submitBtn = $("oauthCbSubmitBtn");
  setButtonPending(submitBtn, true, "Delivering…");
  try {
    const res = await fetch("/api/cli/oauth-callback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: cbUrl }),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      toast.error(data.error || `Callback failed (HTTP ${data.status || res.status}).`);
      return;
    }
    $("oauthCbInput").value = "";
    $("oauthHelperBox").classList.remove("highlight");
    toast.success(`OAuth callback delivered (HTTP ${data.status}).`);
    if (state.xterm) state.xterm.focus();
  } catch {
    toast.error("Network error while delivering OAuth callback.");
  } finally {
    setButtonPending(submitBtn, false);
  }
});

// --- Persistent WebSocket (Zero Polling, Exponential Backoff + Cursor Catchup) ---
function closeWebSocket() {
  if (state.wsReconnectTimer) {
    clearTimeout(state.wsReconnectTimer);
    state.wsReconnectTimer = null;
  }
  if (state.ws) {
    const sock = state.ws;
    state.ws = null;
    try { sock.close(); } catch {}
  }
  state.wsConnected = false;
}

function sendWsSyncHandshake(ws) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  if (!state.selectedRunId && !state.selectedCliId) return;
  ws.send(JSON.stringify({
    type: "sync",
    runId: state.selectedRunId,
    runOffset: state.selectedRunOffset,
    cliId: state.selectedCliId,
    cliOffset: state.lastRawOffset,
  }));
}

function connectWebSocket() {
  closeWebSocket();
  if (state.viaProxy) {
    updateWsBadge("warning", "HTTP Proxy (No WS)");
    renderMetrics();
    renderNoticeRegion();
    return;
  }

  state.wsRetryCount = 0;
  const open = () => {
    if (!state.authenticated) return;
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws`);
    state.ws = ws;

    ws.onopen = () => {
      const wasReconnect = state.wsRetryCount > 0;
      state.wsRetryCount = 0;
      state.wsConnected = true;
      updateWsBadge("connected", "Live WS Connected");
      renderMetrics();
      sendWsSyncHandshake(ws);
      if (wasReconnect && state.selectedCliId) {
        fitXtermAndNotify();
      }
    };

    ws.onmessage = (ev) => {
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }

      if (msg.type === "snapshot") {
        applyState(msg.payload);
      } else if (msg.type === "webhooks") {
        state.webhooks = msg.payload || [];
        renderMetrics();
        renderNoticeRegion();
        renderWebhooks();
      } else if (msg.type === "deliveries") {
        state.deliveries = msg.payload || [];
        renderDeliveries();
      } else if (msg.type === "doctor") {
        state.doctor = msg.payload || null;
        renderDoctor();
      } else if (msg.type === "runs") {
        if (typeof msg.payload?.activeCount === "number") state.activeCount = msg.payload.activeCount;
        if (typeof msg.payload?.queuedCount === "number") state.queuedCount = msg.payload.queuedCount;
        if (msg.payload?.capacity && typeof msg.payload.capacity === "object") {
          state.capacity = msg.payload.capacity;
          if (typeof msg.payload.capacity.draining === "boolean") {
            state.draining = msg.payload.capacity.draining;
          }
        }
        if (Array.isArray(msg.payload?.activeJobs)) {
          state.activeJobs = msg.payload.activeJobs;
        }
        state.runs = msg.payload?.runs || [];
        renderMetrics();
        renderSlotsCapacity();
        renderActiveJobsPanel();
        renderRuns();
      } else if (msg.type === "drain") {
        state.draining = Boolean(msg.payload?.draining);
        state.drainingSince = msg.payload?.drainingSince || null;
        if (msg.payload?.capacity && typeof msg.payload.capacity === "object") {
          state.capacity = msg.payload.capacity;
        } else if (state.capacity) {
          const maxC = Number(state.capacity.maxConcurrency || state.settings.maxConcurrency || 2);
          const activeC = Number(state.capacity.activeCount || state.activeCount || 0);
          const queuedC = Number(state.capacity.queuedCount || state.queuedCount || 0);
          state.capacity = {
            ...state.capacity,
            draining: state.draining,
            freeSlots: state.draining ? 0 : Math.max(0, maxC - activeC - queuedC),
          };
        }
        renderMetrics();
        renderNoticeRegion();
        renderSlotsCapacity();
        renderActiveJobsPanel();
      } else if (msg.type === "cli-sessions") {
        state.cliSessions = msg.payload || [];
        renderCliSessions();
      } else if (msg.type === "cli-chunk" && msg.payload?.id === state.selectedCliId) {
        const term = ensureXterm();
        if (term && typeof msg.payload.raw === "string") {
          if (msg.payload.reset) {
            writeXtermFull(msg.payload.raw, msg.payload.offset);
          } else {
            term.write(msg.payload.raw);
            if (typeof msg.payload.offset === "number") state.lastRawOffset = msg.payload.offset;
            else state.lastRawOffset += msg.payload.raw.length;
          }
        }
        if (Array.isArray(msg.payload.detectedUrls)) {
          renderDetectedUrls(msg.payload.detectedUrls);
          checkOAuthHelperHighlight(msg.payload.detectedUrls.join("\n"));
        }
      } else if (msg.type === "settings") {
        const payload = msg.payload || {};
        const nextSettings = payload.settings && typeof payload.settings === "object" ? payload.settings : payload;
        state.settings = {
          ...state.settings,
          ...(typeof nextSettings.maxConcurrency === "number" ? { maxConcurrency: nextSettings.maxConcurrency } : {}),
          ...(typeof nextSettings.mcpEndpoint === "string" ? { mcpEndpoint: nextSettings.mcpEndpoint } : {}),
        };
        if (payload.capacity && typeof payload.capacity === "object") {
          state.capacity = payload.capacity;
        }
        if (!concurrencySelect.isOpen()) {
          concurrencySelect.setValue(String(state.settings.maxConcurrency || 2));
        }
        renderMetrics();
        renderSlotsCapacity();
        renderActiveJobsPanel();
      } else if (msg.type === "run-output" && msg.payload?.deliveryId === state.selectedRunId) {
        appendRunLogChunk(msg.payload.text || "", {
          offset: msg.payload.offset,
          reset: Boolean(msg.payload.reset),
        });
      }
    };

    ws.onclose = () => {
      if (state.ws === ws) state.ws = null;
      state.wsConnected = false;
      if (!state.authenticated) return;
      updateWsBadge("reconnecting", "Reconnecting…");
      renderMetrics();
      const baseDelay = Math.min(15000, 1000 * (2 ** Math.min(state.wsRetryCount++, 5)));
      const jitter = Math.floor(Math.random() * 350);
      state.wsReconnectTimer = setTimeout(open, baseDelay + jitter);
    };
  };

  open();
}

async function loadState() {
  const res = await fetch("/api/state", { cache: "no-store" });
  if (res.status === 401) {
    showLogin();
    return;
  }
  const data = await res.json();
  if (data.ok) applyState(data);
}

async function bootAuthenticated() {
  showApp();
  await loadState();
  connectWebSocket();
}

(async () => {
  try {
    const res = await fetch("/api/auth/me", { cache: "no-store" });
    const me = await res.json();
    state.viaProxy = Boolean(me.viaProxy);
    if (me.authenticated) {
      await bootAuthenticated();
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
})();
