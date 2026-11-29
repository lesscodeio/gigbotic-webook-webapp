// Accessible Stacked Toast Viewport (Top-Right Safe-Area, gigbotic.com Parity)
import { icons } from "./components.js";

const MAX_TOASTS = 4;
let viewportEl = null;
let seq = 0;

function ensureViewport() {
  if (viewportEl && document.body.contains(viewportEl)) return viewportEl;
  viewportEl = document.createElement("div");
  viewportEl.className = "gb-toast-viewport";
  viewportEl.setAttribute("aria-label", "Notifications");
  document.body.appendChild(viewportEl);
  return viewportEl;
}

function dismissToast(el) {
  if (!el || !el.parentNode) return;
  if (el._timer) {
    clearTimeout(el._timer);
    el._timer = null;
  }
  el.remove();
}

function show(message, { tone = "info", duration = 3800 } = {}) {
  const vp = ensureViewport();
  while (vp.children.length >= MAX_TOASTS) {
    dismissToast(vp.firstElementChild);
  }

  const el = document.createElement("div");
  el.className = `gb-toast gb-toast-${tone}`;
  el.dataset.toastId = String(++seq);
  el.setAttribute("role", tone === "error" ? "alert" : "status");
  el.setAttribute("aria-live", tone === "error" ? "assertive" : "polite");

  const iconHtml = tone === "success" ? icons.checkCircle()
    : tone === "error" ? icons.xCircle()
    : tone === "warning" ? icons.alertTriangle()
    : icons.info();

  const iconWrap = document.createElement("div");
  iconWrap.className = "gb-toast-icon";
  iconWrap.setAttribute("aria-hidden", "true");
  iconWrap.innerHTML = iconHtml;

  const body = document.createElement("div");
  body.className = "gb-toast-body";
  body.textContent = String(message ?? "");

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "gb-toast-dismiss";
  closeBtn.setAttribute("aria-label", "Dismiss notification");
  closeBtn.innerHTML = icons.x();
  closeBtn.addEventListener("click", () => dismissToast(el));

  el.append(iconWrap, body, closeBtn);
  vp.appendChild(el);

  const scheduleClose = () => {
    if (duration > 0) {
      el._timer = setTimeout(() => dismissToast(el), duration);
    }
  };
  el.addEventListener("mouseenter", () => {
    if (el._timer) { clearTimeout(el._timer); el._timer = null; }
  });
  el.addEventListener("mouseleave", scheduleClose);
  el.addEventListener("focusin", () => {
    if (el._timer) { clearTimeout(el._timer); el._timer = null; }
  });
  el.addEventListener("focusout", scheduleClose);
  scheduleClose();

  return () => dismissToast(el);
}

export const toast = {
  show,
  success: (msg, opts = {}) => show(msg, { ...opts, tone: "success" }),
  error: (msg, opts = {}) => show(msg, { duration: 5400, ...opts, tone: "error" }),
  warning: (msg, opts = {}) => show(msg, { duration: 4800, ...opts, tone: "warning" }),
  info: (msg, opts = {}) => show(msg, { ...opts, tone: "info" }),
};
