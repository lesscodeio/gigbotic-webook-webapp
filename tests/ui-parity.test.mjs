import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(REPO_ROOT, "public");
const ASSETS_DIR = path.join(PUBLIC_DIR, "assets");
const TOKENS_CSS_PATH = path.join(ASSETS_DIR, "tokens.css");
const COMPONENTS_CSS_PATH = path.join(ASSETS_DIR, "components.css");
const APP_CSS_PATH = path.join(ASSETS_DIR, "app.css");
const INDEX_HTML_PATH = path.join(PUBLIC_DIR, "index.html");
const FONTS_DIR = path.join(PUBLIC_DIR, "fonts");

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, out);
    else out.push(full);
  }
  return out;
}

function stripCssComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function stripJsComments(code) {
  return code
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/[^\n]*/g, "$1");
}

function extractCssBlock(css, selectorRegex) {
  const match = selectorRegex.exec(css);
  assert.ok(match, `Expected CSS block matching ${selectorRegex}`);
  const startBrace = css.indexOf("{", match.index);
  assert.notEqual(startBrace, -1, `Opening brace not found for ${selectorRegex}`);
  let depth = 0;
  for (let i = startBrace; i < css.length; i++) {
    if (css[i] === "{") depth++;
    else if (css[i] === "}") {
      depth--;
      if (depth === 0) return css.slice(startBrace + 1, i);
    }
  }
  assert.fail(`Unclosed CSS block for ${selectorRegex}`);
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

function rawHttpGet(port, rawPath) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method: "GET", path: rawPath },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks),
          })
        );
      }
    );
    req.on("error", reject);
    req.end();
  });
}

async function waitForServerReady(port, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await rawHttpGet(port, "/");
      if (res.status === 200) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Webapp server did not become ready on port ${port} within ${timeoutMs}ms`);
}

describe("gigbotic-webook-webapp UI parity with gigbotic.com", () => {
  const tokensCss = fs.readFileSync(TOKENS_CSS_PATH, "utf8");
  const componentsCss = fs.readFileSync(COMPONENTS_CSS_PATH, "utf8");
  const appCss = fs.readFileSync(APP_CSS_PATH, "utf8");
  const indexHtml = fs.readFileSync(INDEX_HTML_PATH, "utf8");
  const jsFiles = walkFiles(ASSETS_DIR)
    .filter((f) => f.endsWith(".js") || f.endsWith(".mjs"))
    .sort();

  it("matches exact Light (:root), Dark ([data-theme=\"dark\"]), and System (@media prefers-color-scheme: dark) tokens", () => {
    const lightBlock = extractCssBlock(tokensCss, /:root\s*\{/);
    const darkBlock = extractCssBlock(tokensCss, /:root\[data-theme="dark"\]\s*\{/);
    const systemMediaBlock = extractCssBlock(
      tokensCss,
      /@media\s*\(prefers-color-scheme:\s*dark\)\s*\{/
    );
    const systemDarkBlock = extractCssBlock(
      systemMediaBlock,
      /:root\[data-theme="system"\]\s*\{/
    );

    const expectedLight = [
      ["--rgb-canvas", "246 245 242"], // #f6f5f2
      ["--rgb-rail", "239 237 232"], // #efede8
      ["--rgb-surface", "255 255 255"], // #ffffff
      ["--rgb-tab-active", "255 255 255"], // #ffffff
      ["--rgb-inset", "234 231 225"], // #eae7e1
      ["--rgb-chip", "250 236 200"], // #faecc8
      ["--rgb-line", "227 225 219"], // #e3e1db
      ["--rgb-ink", "20 24 36"], // #141824
      ["--rgb-muted", "88 91 93"], // #585b5d
      ["--rgb-accent", "154 88 8"], // #9a5808
      ["--rgb-accent-deep", "124 68 5"], // #7c4405
      ["--rgb-success", "22 120 85"], // #167855
      ["--rgb-warning", "158 76 9"], // #9e4c09
      ["--rgb-danger", "181 36 44"], // #b5242c
      ["--rgb-identity-sky", "196 220 245"], // #c4dcf5
      ["--rgb-identity-mint", "200 236 217"], // #c8ecd9
      ["--rgb-identity-lavender", "223 212 245"], // #dfd4f5
      ["--rgb-identity-peach", "252 230 184"], // #fce6b8
      ["--rgb-identity-pink", "250 210 223"], // #fad2df
      ["--rgb-showcase", "20 24 36"], // #141824
      ["--rgb-showcase-link", "252 211 119"], // #fcd377
      ["--rgb-backdrop", "20 24 36"],
      ["--shadow-card", "0 1px 2px rgb(0 0 0 / 0.04)"],
      ["--rail", "rgb(var(--rgb-rail))"],
      ["--bg-rail", "rgb(var(--rgb-rail))"],
      ["--tab-active", "rgb(var(--rgb-tab-active))"],
      ["--bg-showcase", "rgb(var(--rgb-showcase))"],
    ];
    for (const [token, val] of expectedLight) {
      assert.match(
        lightBlock,
        new RegExp(`${token}:\\s*${val.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*;`),
        `Light token ${token} must be ${val}`
      );
    }

    const expectedDark = [
      ["--rgb-canvas", "19 21 28"], // #13151c
      ["--rgb-rail", "23 26 35"], // #171a23
      ["--rgb-surface", "28 32 43"], // #1c202b
      ["--rgb-tab-active", "40 45 59"], // #282d3b
      ["--rgb-chip", "69 49 20"], // #453114
      ["--rgb-ink", "228 231 239"], // #e4e7ef
      ["--rgb-showcase", "23 26 35"], // #171a23
      ["--rgb-showcase-link", "252 211 119"], // #fcd377
      ["--rgb-backdrop", "0 0 0"],
      ["--rgb-accent", "245 176 65"], // #f5b041
      ["--rgb-accent-deep", "252 211 119"], // #fcd377
      ["--rgb-success", "74 222 128"], // #4ade80
      ["--rgb-warning", "251 146 60"], // #fb923c
      ["--rgb-danger", "248 113 113"], // #f87171
      ["--rgb-identity-sky", "27 54 84"], // #1b3654
      ["--rgb-identity-mint", "24 65 50"], // #184132
      ["--rgb-identity-lavender", "53 41 87"], // #352957
      ["--rgb-identity-peach", "76 56 23"], // #4c3817
      ["--rgb-identity-pink", "80 35 54"], // #502336
      ["--shadow-card", "0 2px 8px rgb(0 0 0 / 0.25)"],
      ["--rail", "rgb(var(--rgb-rail))"],
      ["--bg-rail", "rgb(var(--rgb-rail))"],
      ["--tab-active", "rgb(var(--rgb-tab-active))"],
      ["--bg-showcase", "rgb(var(--rgb-showcase))"],
    ];
    for (const [label, block] of [
      [':root[data-theme="dark"]', darkBlock],
      ['@media (prefers-color-scheme: dark) :root[data-theme="system"]', systemDarkBlock],
    ]) {
      for (const [token, val] of expectedDark) {
        assert.match(
          block,
          new RegExp(`${token}:\\s*${val.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*;`),
          `${label} token ${token} must be ${val}`
        );
      }
    }

    assert.doesNotMatch(tokensCss, /--shadow-tab-rail\s*:/, "Legacy --shadow-tab-rail must be removed");

    // Verify canonical radii & 1360px shell
    assert.match(lightBlock, /--radius-control:\s*12px\s*;/);
    assert.match(lightBlock, /--radius-card:\s*16px\s*;/);
    assert.match(lightBlock, /--radius-panel:\s*20px\s*;/);
    assert.match(lightBlock, /--radius-dialog:\s*20px\s*;/);
    assert.match(lightBlock, /--radius-pill:\s*9999px\s*;/);
    assert.match(appCss, /1360px/);
  });

  it("contains zero legacy purple hex codes anywhere in public/", () => {
    const legacyPurpleRe = /#(?:5b4df7|4436d6|958aff|aea5ff|ded9ff|2b2454)\b/i;
    const textExts = new Set([".html", ".css", ".js", ".mjs", ".svg", ".json"]);
    for (const file of walkFiles(PUBLIC_DIR)) {
      if (!textExts.has(path.extname(file).toLowerCase())) continue;
      const rel = path.relative(REPO_ROOT, file);
      const content = fs.readFileSync(file, "utf8");
      assert.doesNotMatch(content, legacyPurpleRe, `${rel} must not contain legacy purple hex codes`);
    }
  });

  it("bundles offline Poppins .woff2 font files on disk and declares @font-face rules", () => {
    const requiredFonts = [
      ["Poppins-Light.woff2", 300],
      ["Poppins-Regular.woff2", 400],
      ["Poppins-Medium.woff2", 500],
      ["Poppins-SemiBold.woff2", 600],
      ["Poppins-Bold.woff2", 700],
    ];
    for (const [file, weight] of requiredFonts) {
      const fullPath = path.join(FONTS_DIR, file);
      assert.ok(fs.existsSync(fullPath), `Missing bundled font: ${file}`);
      const buf = fs.readFileSync(fullPath);
      assert.ok(buf.length > 1000, `Font file ${file} looks empty/truncated`);
      assert.equal(buf.subarray(0, 4).toString("ascii"), "wOF2", `${file} must be a valid WOFF2 binary`);
      assert.match(
        tokensCss,
        new RegExp(`@font-face\\s*\\{[^}]*url\\("/fonts/${file}"\\)\\s*format\\("woff2"\\)[^}]*font-weight:\\s*${weight}`, "s"),
        `Missing @font-face declaration for ${file} (weight ${weight})`
      );
    }
    assert.doesNotMatch(indexHtml, /fonts\.googleapis\.com/i, "Must not load external CDN fonts");
  });

  it("enforces zero raw <select>, zero confirm()/prompt(), zero inline onclick=, zero vh leaks, zero hex in component/layout CSS, and zero HTTP polling loops", () => {
    assert.doesNotMatch(indexHtml, /<select\b/i, "index.html must not contain raw <select>");
    assert.doesNotMatch(indexHtml, /\bonclick\s*=/i, "index.html must not contain inline onclick= handlers");
    assert.doesNotMatch(indexHtml, /\bstyle\s*=/i, "index.html must not contain inline style= attributes");
    assert.doesNotMatch(indexHtml, /(?<![dls])\d+(?:\.\d+)?vh\b/i, "index.html must not use non-dvh vh units");

    for (const [name, css] of [
      ["components.css", componentsCss],
      ["app.css", appCss],
    ]) {
      const clean = stripCssComments(css);
      assert.doesNotMatch(clean, /#(?:fff(?:fff)?|[0-9a-f]{3,8})\b/i, `${name} must not contain hardcoded hex colors`);
      assert.doesNotMatch(clean, /(?<![dls])\d+(?:\.\d+)?vh\b/i, `${name} must not use non-dvh vh units`);
    }
    assert.doesNotMatch(stripCssComments(tokensCss), /(?<![dls])\d+(?:\.\d+)?vh\b/i, "tokens.css must not use non-dvh vh units");

    for (const file of jsFiles) {
      const clean = stripJsComments(fs.readFileSync(file, "utf8"));
      const rel = path.relative(REPO_ROOT, file);
      assert.doesNotMatch(clean, /<select\b/i, `${rel} must not emit raw <select>`);
      assert.doesNotMatch(clean, /\b(?:window\.)?(?:confirm|prompt)\s*\(/, `${rel} must not call native confirm()/prompt()`);
      assert.doesNotMatch(clean, /onclick\s*=\s*["'`]?deleteWebhook\(/i, `${rel} must not emit inline onclick="deleteWebhook("`);
      assert.doesNotMatch(clean, /\bonclick\s*=/i, `${rel} must not emit inline onclick= handlers`);
      assert.doesNotMatch(clean, /\bsetInterval\s*\(/, `${rel} must not use setInterval polling loops`);
      assert.doesNotMatch(clean, /scheduleCliWatch|setTimeout\s*\(\s*\(\s*\)\s*=>\s*loadState/, `${rel} must not contain HTTP polling loops`);
    }
  });

  it("includes accessibility, motion, mobile responsiveness, theme persistence, Gigbotic Open Table SVG mark, and decorative aria-hidden guardrails", () => {
    const allCss = `${tokensCss}\n${componentsCss}\n${appCss}`;
    const allJs = jsFiles.map((f) => fs.readFileSync(f, "utf8")).join("\n");

    assert.match(allCss, /:focus-visible\s*\{/, "Missing global :focus-visible rule");
    assert.match(allCss, /@media\s*\(prefers-reduced-motion:\s*reduce\)/, "Missing prefers-reduced-motion media query");
    assert.match(indexHtml, /data-theme=/, "index.html must bootstrap data-theme");
    assert.match(indexHtml, /localStorage\.getItem\(["']color-scheme["']\)/, "index.html must read color-scheme from localStorage");
    assert.match(allJs, /localStorage/, "Theme module must persist preference to localStorage");
    assert.match(indexHtml, /viewport-fit=cover/, "Missing viewport-fit=cover for mobile safe-area insets");
    assert.match(allCss, /minmax\(min\(100%,\s*340px\),\s*1fr\)/, "Missing mobile-safe responsive grid");
    assert.match(allCss, /clamp\(300px,\s*56dvh,\s*640px\)/, "Missing dvh-clamped xterm container");

    // Gigbotic Open Table SVG mark (both paths present in HTML & favicon.svg)
    const faviconSvg = fs.readFileSync(path.join(ASSETS_DIR, "favicon.svg"), "utf8");
    assert.match(indexHtml, /M32 9\.28/, "Missing Gigbotic Open Table outer SVG path in index.html");
    assert.match(indexHtml, /M32 18\.92/, "Missing Gigbotic Open Table arch SVG path in index.html");
    assert.match(faviconSvg, /M32 9\.28/, "Missing Gigbotic Open Table outer SVG path in favicon.svg");
    assert.match(faviconSvg, /M32 18\.92/, "Missing Gigbotic Open Table arch SVG path in favicon.svg");

    // Decorative status dots must always carry aria-hidden="true"
    const combinedMarkup = `${indexHtml}\n${allJs}`;
    assert.match(combinedMarkup, /aria-hidden="true"/, "Missing aria-hidden=\"true\" on decorative icons/dots");
    const dotSpans = [...combinedMarkup.matchAll(/<span[^>]*class="[^"]*\b(?:status-dot|dot)\b[^"]*"[^>]*>/g)].map((m) => m[0]);
    for (const span of dotSpans) {
      assert.match(span, /aria-hidden="true"/, `Decorative dot missing aria-hidden="true": ${span}`);
    }
  });

  it("passes node --check syntax verification on server.mjs and all frontend JS modules", () => {
    const targets = [path.join(REPO_ROOT, "server.mjs"), ...jsFiles];
    for (const file of targets) {
      execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
    }
  });

  it("serves /, modular CSS/JS, favicon, and .woff2 fonts with correct Content-Type headers and rejects path traversal on an ephemeral port", async () => {
    const port = await getFreePort();
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "gb-webapp-qa-"));
    const dataDir = path.join(REPO_ROOT, "data");
    const logsDir = path.join(REPO_ROOT, "logs");
    const dataExisted = fs.existsSync(dataDir);
    const logsExisted = fs.existsSync(logsDir);

    const child = spawn(process.execPath, [path.join(REPO_ROOT, "server.mjs")], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        UI_HOST: "127.0.0.1",
        UI_PORT: String(port),
        HOME: tmpHome,
        GIGBOTIC_SANDBOX_DRIVER: "native",
        GIGBOTIC_CONSOLE_USER: "qa-test",
        GIGBOTIC_CONSOLE_PASSWORD: "qa-test-password-only",
      },
      stdio: "ignore",
    });

    try {
      await waitForServerReady(port);

      const expectedAssets = [
        ["/", "text/html"],
        ["/assets/tokens.css", "text/css"],
        ["/assets/components.css", "text/css"],
        ["/assets/app.css", "text/css"],
        ["/assets/app.js", "application/javascript"],
        ["/assets/ui/theme.js", "application/javascript"],
        ["/assets/ui/select.js", "application/javascript"],
        ["/assets/ui/modal.js", "application/javascript"],
        ["/assets/ui/toast.js", "application/javascript"],
        ["/assets/ui/components.js", "application/javascript"],
        ["/assets/favicon.svg", "image/svg+xml"],
        ["/favicon.svg", "image/svg+xml"],
        ["/fonts/Poppins-Light.woff2", "font/woff2"],
        ["/fonts/Poppins-Regular.woff2", "font/woff2"],
        ["/fonts/Poppins-Medium.woff2", "font/woff2"],
        ["/fonts/Poppins-SemiBold.woff2", "font/woff2"],
        ["/fonts/Poppins-Bold.woff2", "font/woff2"],
        ["/vendor/xterm.css", "text/css"],
        ["/vendor/xterm.js", "application/javascript"],
        ["/vendor/addon-fit.js", "application/javascript"],
      ];

      for (const [route, expectedMime] of expectedAssets) {
        const res = await rawHttpGet(port, route);
        assert.equal(res.status, 200, `Expected HTTP 200 for ${route}, got ${res.status}`);
        assert.ok(
          String(res.headers["content-type"] || "").startsWith(expectedMime),
          `Expected Content-Type ${expectedMime} for ${route}, got ${res.headers["content-type"]}`
        );
        assert.equal(res.headers["x-content-type-options"], "nosniff", `Expected nosniff header for ${route}`);
        assert.ok(res.body.length > 0, `Expected non-empty body for ${route}`);
      }

      const traversalPaths = [
        "/../package.json",
        "/../../package.json",
        "/assets/%2e%2e/%2e%2e/package.json",
        "/fonts/%2e%2e/%2e%2e/server.mjs",
        "/vendor/%2e%2e/%2e%2e/package.json",
      ];
      for (const badPath of traversalPaths) {
        const res = await rawHttpGet(port, badPath);
        assert.ok(
          res.status === 401 || res.status === 403 || res.status === 404,
          `Path traversal ${badPath} must be rejected (401/403/404), got ${res.status}`
        );
        assert.doesNotMatch(res.body.toString("utf8"), /gigbotic-webook-webapp/, `Path traversal ${badPath} must not leak package.json`);
      }
    } finally {
      child.kill("SIGTERM");
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {}
          resolve();
        }, 2000);
        child.once("exit", () => {
          clearTimeout(timer);
          resolve();
        });
      });
      fs.rmSync(tmpHome, { recursive: true, force: true });
      if (!dataExisted) fs.rmSync(dataDir, { recursive: true, force: true });
      if (!logsExisted) fs.rmSync(logsDir, { recursive: true, force: true });
    }
  });
});
