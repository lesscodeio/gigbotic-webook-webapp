// Shared Gigbotic UI Primitives & Crisp Lucide-Style Inline Icons (Vanilla ESM)

export function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

function iconSvg(body, cls = "") {
  const c = cls ? ` class="${cls}"` : "";
  return `<svg${c} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

export const icons = {
  sun: () => iconSvg('<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>'),
  moon: () => iconSvg('<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>'),
  monitor: () => iconSvg('<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8m-4-4v4"/>'),
  plus: () => iconSvg('<path d="M12 5v14m-7-7h14"/>'),
  refresh: () => iconSvg('<path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/>'),
  logout: () => iconSvg('<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>'),
  search: (cls = "search-icon") => iconSvg('<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>', cls),
  x: () => iconSvg('<path d="M18 6 6 18M6 6l12 12"/>'),
  copy: () => iconSvg('<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>'),
  check: (cls = "") => iconSvg('<path d="M20 6 9 17l-5-5"/>', cls),
  chevronDown: (cls = "") => iconSvg('<path d="m6 9 6 6 6-6"/>', cls),
  eye: () => iconSvg('<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>'),
  eyeOff: () => iconSvg('<path d="M10.58 10.58a2 2 0 1 0 2.83 2.83"/><path d="M9.88 4.24A10.94 10.94 0 0 1 12 4c6.5 0 10 8 10 8a17.9 17.9 0 0 1-3.16 4.28"/><path d="M6.61 6.61A17.7 17.7 0 0 0 2 12s3.5 8 10 8a9.7 9.7 0 0 0 4.39-1.03"/><line x1="2" y1="2" x2="22" y2="22"/>'),
  server: () => iconSvg('<rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>'),
  activity: () => iconSvg('<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>'),
  terminal: () => iconSvg('<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>'),
  alertTriangle: () => iconSvg('<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>'),
  checkCircle: () => iconSvg('<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>'),
  xCircle: () => iconSvg('<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6m0-6 6 6"/>'),
  info: () => iconSvg('<circle cx="12" cy="12" r="10"/><path d="M12 16v-4m0-4h.01"/>'),
  trash: () => iconSvg('<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>'),
  externalLink: () => iconSvg('<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>'),
  arrowDown: () => iconSvg('<path d="M12 5v14"/><path d="m19 12-7 7-7-7"/>'),
  shield: () => iconSvg('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>'),
};

export function resolveStatusTone(status) {
  const s = String(status || "").toLowerCase();
  if (s === "connected" || s === "completed" || s === "ready" || s === "ok" || s === "success") return "success";
  if (s === "running" || s === "connecting" || s === "queued" || s === "starting") return "accent";
  if (s === "auth_error" || s === "error" || s === "failed" || s === "danger") return "danger";
  if (s === "reconnecting" || s === "warning" || s === "stopped" || s === "paused") return "warning";
  return "muted";
}

export function renderStatusPill(status, customLabel = null, { showcase = false, variant = "dot" } = {}) {
  const tone = resolveStatusTone(status);
  const label = customLabel ?? (status || "disconnected");
  const dotClass = tone === "muted" ? "status-dot" : `status-dot status-dot-${tone}`;
  const pillClasses = ["status-pill", `status-pill-${tone}`];
  if (showcase) pillClasses.push("status-pill-showcase");
  else if (variant === "pill") pillClasses.push("status-pill-pill");
  return `<span class="${pillClasses.join(" ")}"><span class="${dotClass}" aria-hidden="true"></span><span class="status-pill-label">${esc(label)}</span></span>`;
}

export function renderBadge(label, tone = "neutral") {
  return `<span class="badge badge-${esc(tone)}">${esc(label)}</span>`;
}

export function renderAlert(message, tone = "danger") {
  const icon = tone === "danger" ? icons.xCircle()
    : tone === "warning" ? icons.alertTriangle()
    : tone === "success" ? icons.checkCircle()
    : icons.info();
  const role = tone === "danger" ? "alert" : "status";
  return `<div class="alert alert-${esc(tone)}" role="${role}">${icon}<span>${esc(message)}</span></div>`;
}

export function createNoticeBar({
  id = "",
  tone = "sky",
  icon = null,
  title = "",
  status = null,
  statusLabel = null,
  description = "",
  actionsHtml = "",
  compact = false,
} = {}) {
  const el = document.createElement("div");
  el.className = compact ? "notice-bar notice-bar-compact" : "notice-bar";
  if (id) el.id = id;
  el.setAttribute("role", tone === "danger" ? "alert" : "status");

  const resolvedIcon = icon || (
    tone === "danger" ? icons.xCircle()
    : tone === "warning" ? icons.alertTriangle()
    : tone === "mint" ? icons.checkCircle()
    : icons.info()
  );

  el.innerHTML = `
    <div class="notice-main">
      <div class="notice-icon notice-icon-${esc(tone)}" aria-hidden="true">${resolvedIcon}</div>
      <div class="notice-copy">
        <div class="notice-title-row">
          <span class="notice-title">${esc(title)}</span>
          ${status ? renderStatusPill(status, statusLabel, { variant: "pill" }) : ""}
        </div>
        ${description ? `<p class="notice-desc">${esc(description)}</p>` : ""}
      </div>
    </div>
    ${actionsHtml ? `<div class="notice-actions">${actionsHtml}</div>` : ""}
  `;
  return el;
}

/**
 * Keyed in-place MetricStrip renderer — updates values without replacing DOM nodes.
 */
export function renderMetricStrip(container, metrics) {
  if (!container) return;
  let grid = container.querySelector(".metric-grid");
  if (!grid) {
    container.className = "metric-strip";
    grid = document.createElement("div");
    grid.className = "metric-grid";
    container.innerHTML = "";
    container.appendChild(grid);
  }

  const existingByKey = new Map();
  for (const child of grid.children) {
    if (child.dataset.metricKey) existingByKey.set(child.dataset.metricKey, child);
  }

  for (const m of metrics) {
    let cell = existingByKey.get(m.key);
    if (!cell) {
      cell = document.createElement("div");
      cell.className = "metric-cell";
      cell.dataset.metricKey = m.key;
      cell.innerHTML = `
        <div class="metric-label-row">
          <span class="metric-label"></span>
        </div>
        <div class="metric-value tabular-nums"></div>
        <div class="metric-detail"></div>
      `;
      grid.appendChild(cell);
    }
    const label = cell.querySelector(".metric-label");
    const value = cell.querySelector(".metric-value");
    const detail = cell.querySelector(".metric-detail");

    if (label.textContent !== m.label) label.textContent = m.label;
    const valStr = String(m.value ?? "—");
    if (value.textContent !== valStr) value.textContent = valStr;
    const detStr = String(m.detail ?? "");
    if (detail.textContent !== detStr) detail.textContent = detStr;
    detail.title = detStr;
    const nextDetailClass = m.detailTone ? `metric-detail metric-detail-${m.detailTone}` : "metric-detail";
    if (detail.className !== nextDetailClass) detail.className = nextDetailClass;
  }
}

/**
 * Accessible SegmentedTabs with full ARIA tablist/tab/tabpanel & roving tabindex.
 */
export function initSegmentedTabs(tablistEl, { onChange } = {}) {
  const tabs = [...tablistEl.querySelectorAll('[role="tab"]')];

  function activate(tabName, { focus = false } = {}) {
    for (const tab of tabs) {
      const selected = tab.dataset.tab === tabName;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      tab.tabIndex = selected ? 0 : -1;
      const panelId = tab.getAttribute("aria-controls");
      if (panelId) {
        const panel = document.getElementById(panelId);
        if (panel) panel.classList.toggle("hidden", !selected);
      }
      if (selected && focus) tab.focus();
    }
    onChange?.(tabName);
  }

  tablistEl.addEventListener("click", (e) => {
    const tab = e.target.closest('[role="tab"]');
    if (!tab || !tablistEl.contains(tab)) return;
    activate(tab.dataset.tab);
  });

  tablistEl.addEventListener("keydown", (e) => {
    const current = e.target.closest('[role="tab"]');
    if (!current) return;
    const idx = tabs.indexOf(current);
    if (idx === -1) return;
    let nextIdx = -1;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = tabs.length - 1;
    else return;

    e.preventDefault();
    activate(tabs[nextIdx].dataset.tab, { focus: true });
  });

  return { activate };
}

/**
 * Wires an accessible password visibility toggle button onto an input wrapped in `.password-wrap`.
 */
export function wirePasswordToggle(inputEl, toggleBtn) {
  if (!inputEl || !toggleBtn) return;
  const sync = () => {
    const visible = inputEl.type === "text";
    toggleBtn.setAttribute("aria-pressed", visible ? "true" : "false");
    toggleBtn.setAttribute("aria-label", visible ? "Hide value" : "Show value");
    toggleBtn.innerHTML = visible ? icons.eyeOff() : icons.eye();
  };
  sync();
  toggleBtn.addEventListener("click", () => {
    inputEl.type = inputEl.type === "password" ? "text" : "password";
    sync();
    inputEl.focus();
  });
}

/**
 * Clipboard helper with silent hidden-textarea fallback (NEVER uses blocking `prompt()`).
 */
export async function copyToClipboard(text, toastApi, label = "Copied to clipboard") {
  const value = String(text ?? "");
  if (!value) return false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(value);
      toastApi?.success(label);
      return true;
    }
  } catch {
    // Fall through to execCommand copy fallback
  }

  try {
    const ta = document.createElement("textarea");
    ta.value = value;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, value.length);
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    if (ok) {
      toastApi?.success(label);
      return true;
    }
  } catch {
    // Handled below
  }
  toastApi?.warning("Clipboard access blocked by browser. Select and copy the text manually.");
  return false;
}

export function renderEmptyState({ iconHtml, title, description, actionHtml = "", compact = false }) {
  return `
    <div class="empty-state${compact ? " empty-state-compact" : ""}">
      ${iconHtml ? `<div class="empty-state-icon" aria-hidden="true">${iconHtml}</div>` : ""}
      <h2>${esc(title)}</h2>
      <p>${description}</p>
      ${actionHtml}
    </div>
  `;
}

/**
 * Sets button pending/disabled state safely to prevent double-submits.
 */
export function setButtonPending(btn, pending, pendingLabel = null) {
  if (!btn) return;
  if (pending) {
    if (!btn.dataset.origHtml) btn.dataset.origHtml = btn.innerHTML;
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    const label = pendingLabel || btn.textContent.trim();
    btn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span><span>${esc(label)}</span>`;
  } else {
    btn.disabled = false;
    btn.removeAttribute("aria-busy");
    if (btn.dataset.origHtml) {
      btn.innerHTML = btn.dataset.origHtml;
      delete btn.dataset.origHtml;
    }
  }
}
