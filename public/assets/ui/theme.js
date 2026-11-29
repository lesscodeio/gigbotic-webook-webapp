// Theme Manager (1:1 Parity with gigbotic.com ThemeToggle.tsx & layout.tsx)
import { icons } from "./components.js";

export const THEME_STORAGE_KEY = "color-scheme";
export const THEME_CHANGE_EVENT = "gigbotic:theme-change";

const VALID_PREFS = new Set(["light", "dark", "system"]);
const listeners = new Set();
const toggleSyncers = new Set();
const mediaQuery = typeof window !== "undefined" && window.matchMedia
  ? window.matchMedia("(prefers-color-scheme: dark)")
  : null;

export function getThemePreference() {
  try {
    const raw = localStorage.getItem(THEME_STORAGE_KEY);
    if (raw && VALID_PREFS.has(raw)) return raw;
  } catch {
    // Storage unavailable
  }
  const attr = document.documentElement.getAttribute("data-theme");
  if (attr && VALID_PREFS.has(attr)) return attr;
  return "system";
}

export function resolveEffectiveTheme(pref = getThemePreference()) {
  if (pref === "dark") return "dark";
  if (pref === "light") return "light";
  return mediaQuery?.matches ? "dark" : "light";
}

export function applyTheme(pref, { persist = true } = {}) {
  const normalized = VALID_PREFS.has(pref) ? pref : "system";
  const root = document.documentElement;
  root.setAttribute("data-theme", normalized);
  root.style.colorScheme = normalized === "system" ? "light dark" : normalized;

  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", normalized === "system" ? "light dark" : normalized);
  }

  if (persist) {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, normalized);
    } catch {
      // Ignore private mode storage errors
    }
  }

  const effective = resolveEffectiveTheme(normalized);
  for (const sync of toggleSyncers) sync(normalized);
  for (const cb of listeners) {
    try { cb(effective, normalized); } catch {}
  }
  window.dispatchEvent(new CustomEvent(THEME_CHANGE_EVENT, {
    detail: { preference: normalized, effective },
  }));
}

export function subscribeTheme(cb) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

function rgbTokenToHex(style, varName, fallbackTriplet) {
  const raw = (style.getPropertyValue(varName) || "").trim() || fallbackTriplet;
  const nums = raw.split(/\s+/).map((n) => Math.max(0, Math.min(255, Number.parseInt(n, 10) || 0)));
  if (nums.length < 3) return rgbTokenToHex(style, "", fallbackTriplet);
  return `#${nums.slice(0, 3).map((n) => n.toString(16).padStart(2, "0")).join("")}`;
}

function rgbTokenToRgba(style, varName, alpha, fallbackTriplet) {
  const raw = (style.getPropertyValue(varName) || "").trim() || fallbackTriplet;
  const nums = raw.split(/\s+/).map((n) => Math.max(0, Math.min(255, Number.parseInt(n, 10) || 0)));
  const [r, g, b] = nums.length >= 3 ? nums : fallbackTriplet.split(/\s+/).map(Number);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

/**
 * Harmonized xterm.js theme derived live from gigbotic.com CSS channel tokens.
 */
export function getXtermTheme(effective = resolveEffectiveTheme()) {
  const isDark = effective === "dark";
  const cs = getComputedStyle(document.documentElement);
  return {
    background: rgbTokenToHex(cs, "--rgb-showcase", isDark ? "23 26 35" : "20 24 36"),
    foreground: rgbTokenToHex(cs, "--rgb-showcase-ink", isDark ? "212 216 226" : "230 235 245"),
    cursor: rgbTokenToHex(cs, isDark ? "--rgb-accent" : "--rgb-identity-mint", isDark ? "149 138 255" : "191 238 221"),
    cursorAccent: rgbTokenToHex(cs, "--rgb-showcase", isDark ? "23 26 35" : "20 24 36"),
    selectionBackground: rgbTokenToRgba(
      cs,
      isDark ? "--rgb-accent" : "--rgb-identity-sky",
      isDark ? 0.3 : 0.28,
      isDark ? "149 138 255" : "195 219 250"
    ),
    black: rgbTokenToHex(cs, "--rgb-showcase-surface", "28 32 43"),
    red: rgbTokenToHex(cs, "--rgb-danger", "248 113 113"),
    green: rgbTokenToHex(cs, "--rgb-success", "52 211 153"),
    yellow: rgbTokenToHex(cs, "--rgb-warning", "251 191 36"),
    blue: rgbTokenToHex(cs, "--rgb-showcase-link", "149 184 255"),
    magenta: rgbTokenToHex(cs, "--rgb-accent-deep", "174 165 255"),
    cyan: rgbTokenToHex(cs, "--rgb-identity-sky", "195 219 250"),
    white: rgbTokenToHex(cs, "--rgb-showcase-ink", "230 235 245"),
    brightBlack: rgbTokenToHex(cs, "--rgb-showcase-muted", "165 171 184"),
    brightRed: rgbTokenToHex(cs, "--rgb-danger", "248 113 113"),
    brightGreen: rgbTokenToHex(cs, "--rgb-identity-mint", "191 238 221"),
    brightYellow: rgbTokenToHex(cs, "--rgb-identity-peach", "255 217 189"),
    brightBlue: rgbTokenToHex(cs, "--rgb-identity-sky", "195 219 250"),
    brightMagenta: rgbTokenToHex(cs, "--rgb-identity-lavender", "220 210 251"),
    brightCyan: rgbTokenToHex(cs, "--rgb-identity-mint", "191 238 221"),
    brightWhite: rgbTokenToHex(cs, "--rgb-on-ink", "255 255 255"),
  };
}

export function mountThemeToggle(container) {
  if (!container) return null;
  const wrap = document.createElement("div");
  wrap.className = "theme-toggle";
  wrap.setAttribute("role", "group");
  wrap.setAttribute("aria-label", "Color theme");

  const choices = [
    { value: "light", label: "Light", icon: icons.sun() },
    { value: "dark", label: "Dark", icon: icons.moon() },
    { value: "system", label: "System", icon: icons.monitor() },
  ];

  const btns = choices.map((c) => {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "theme-toggle-btn";
    b.dataset.themeValue = c.value;
    b.setAttribute("aria-label", `${c.label} theme`);
    b.title = `${c.label} theme`;
    b.innerHTML = `${c.icon}<span class="theme-toggle-label">${c.label}</span>`;
    b.addEventListener("click", () => applyTheme(c.value));
    wrap.appendChild(b);
    return b;
  });

  const sync = (pref) => {
    for (const b of btns) {
      b.setAttribute("aria-pressed", b.dataset.themeValue === pref ? "true" : "false");
    }
  };
  toggleSyncers.add(sync);
  sync(getThemePreference());

  container.innerHTML = "";
  container.appendChild(wrap);
  return () => toggleSyncers.delete(sync);
}

// Listen for OS color-scheme changes & cross-tab storage updates
if (mediaQuery) {
  const onMediaChange = () => {
    if (getThemePreference() === "system") {
      const effective = resolveEffectiveTheme("system");
      for (const cb of listeners) {
        try { cb(effective, "system"); } catch {}
      }
    }
  };
  if (mediaQuery.addEventListener) mediaQuery.addEventListener("change", onMediaChange);
  else if (mediaQuery.addListener) mediaQuery.addListener(onMediaChange);
}

window.addEventListener("storage", (e) => {
  if (e.key === THEME_STORAGE_KEY) {
    applyTheme(getThemePreference(), { persist: false });
  }
});
