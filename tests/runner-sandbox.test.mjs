import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

import {
  createEgressProxyServer,
  evaluateHostPolicy,
  isBlockedIpAddress,
  isGitOrPackageHost,
  resolveAndVerifyPublicIp,
} from "../egress-proxy.mjs";
import {
  buildAgySessionSettings,
  buildAuthoritativeSystemPrompt,
  buildCodexIsolatedConfigToml,
  buildDockerContainerName,
  buildDockerRunArgs,
  buildDockerSpawnEnv,
  buildHardenedCliInvocation,
  buildRunnerSecurityTelemetry,
  buildSanitizedChildEnv,
  computeBundleSha256,
  loadVerifiedCachedCoreFiles,
  normalizeExecutionPolicy,
  prefetchPinnedCoreFiles,
  prepareHardenedJobEnvironment,
  scrubRunnerOutput,
} from "../runner-sandbox.mjs";

const sha256 = (s) => crypto.createHash("sha256").update(s, "utf8").digest("hex");

describe("Layer 4 — CLI Sandbox Flag Matrix (zero --dangerously-* flags)", () => {
  const engines = ["codex", "claude", "agy"];
  const modes = ["mcp_only", "read_only", "workspace_write"];

  for (const engine of engines) {
    for (const sandboxMode of modes) {
      it(`${engine} under ${sandboxMode} never uses dangerous bypass flags`, () => {
        const policy = normalizeExecutionPolicy({
          executionPolicy: {
            sandboxMode,
            networkPolicy: sandboxMode === "workspace_write" ? "public_web" : "locked",
            allowShell: sandboxMode === "workspace_write",
          },
        });
        const inv = buildHardenedCliInvocation({
          engine,
          bin: `/usr/local/bin/${engine}`,
          model: "test-model",
          prompt: "hello",
          workDir: "/workspace",
          systemPromptPath: "/run/gigbotic/system-prompt.md",
          mcpConfigPath: "/run/gigbotic/mcp.json",
          agySettingsPath: "/run/gigbotic/agy-settings.json",
          executionPolicy: policy,
        });

        assert.ok(
          !inv.args.includes("--dangerously-bypass-approvals-and-sandbox"),
          `${engine}/${sandboxMode} must never pass --dangerously-bypass-approvals-and-sandbox`
        );
        assert.ok(
          !inv.args.includes("--dangerously-skip-permissions"),
          `${engine}/${sandboxMode} must never pass --dangerously-skip-permissions`
        );

        if (engine === "codex") {
          assert.ok(inv.args.includes("exec"));
          assert.ok(inv.args.includes("--ephemeral"));
          if (sandboxMode === "mcp_only") {
            assert.equal(inv.args[inv.args.indexOf("-s") + 1], "read-only");
            assert.ok(inv.args.includes("shell_tool"));
            assert.ok(inv.args.includes("unified_exec"));
          } else if (sandboxMode === "workspace_write") {
            assert.equal(inv.args[inv.args.indexOf("-s") + 1], "workspace-write");
          }
        }

        if (engine === "claude") {
          assert.ok(inv.args.includes("--append-system-prompt-file"));
          assert.ok(inv.args.includes("--strict-mcp-config"));
          assert.ok(inv.args.includes("--setting-sources"));
          assert.ok(inv.args.includes("--system-prompt-snapshot"));
          if (sandboxMode === "mcp_only") {
            assert.equal(inv.args[inv.args.indexOf("--tools") + 1], "");
            assert.equal(inv.args[inv.args.indexOf("--allowedTools") + 1], "mcp__gigbotic__*");
            assert.equal(inv.args[inv.args.indexOf("--permission-mode") + 1], "dontAsk");
            assert.equal(inv.args[inv.args.indexOf("--permission-prompts") + 1], "none");
          } else if (sandboxMode === "read_only") {
            assert.ok(inv.args.includes("--restricted"));
            assert.equal(inv.args[inv.args.indexOf("--tools") + 1], "Read,Glob,Grep");
          }
        }

        if (engine === "agy") {
          assert.ok(inv.args.includes("--sandbox"));
          assert.ok(inv.args.includes("--new-project"));
          assert.ok(inv.args.includes("--settings"));
          assert.ok(!inv.args.includes("--mode"));
          const agySettings = buildAgySessionSettings({ executionPolicy: policy });
          assert.equal(agySettings.mcpServers, undefined, "agy --settings rejects mcpServers");
          assert.ok(agySettings.permissions.allow.includes("mcp(gigbotic/*)"));
          if (sandboxMode === "mcp_only") {
            assert.ok(agySettings.permissions.deny.includes("command(*)"));
            assert.ok(agySettings.permissions.deny.includes("write_file(*)"));
            assert.ok(agySettings.permissions.deny.includes("search_web(*)"));
            assert.ok(agySettings.permissions.deny.includes("read_url_content(*)"));
          } else if (sandboxMode === "read_only") {
            assert.ok(agySettings.permissions.deny.includes("search_web(*)"));
            assert.ok(agySettings.permissions.deny.includes("read_url_content(*)"));
          } else {
            const lockedWs = buildAgySessionSettings({
              executionPolicy: normalizeExecutionPolicy({
                executionPolicy: { sandboxMode: "workspace_write", networkPolicy: "locked", allowShell: true },
              }),
            });
            assert.ok(lockedWs.permissions.deny.includes("search_web(*)"));
            assert.ok(lockedWs.permissions.deny.includes("read_url_content(*)"));
          }
        }
      });
    }
  }

  it("Codex isolated config.toml embeds developer_instructions, disables shell in mcp_only, and preserves egress proxy in Docker workspace_write", () => {
    const policy = normalizeExecutionPolicy({
      executionPolicy: { sandboxMode: "mcp_only", networkPolicy: "locked" },
    });
    const toml = buildCodexIsolatedConfigToml({
      mcpEndpoint: "https://gigbotic.com/mcp",
      executionPolicy: policy,
      systemPromptText: 'Tier-1 "Immutable" Policy\nAGENTS.md content',
      model: "gpt-5",
    });
    assert.match(toml, /approval_policy = "never"/);
    assert.match(toml, /sandbox_mode = "read-only"/);
    assert.match(toml, /shell_tool = false/);
    assert.match(toml, /unified_exec = false/);
    assert.match(toml, /developer_instructions = """/);
    assert.match(toml, /inherit = "none"/);
    assert.match(toml, /\[mcp_servers\.gigbotic\]/);
    assert.match(toml, /GIGBOTIC_MCP_TOKEN/);
    assert.match(toml, /default_tools_approval_mode = "approve"/);

    const wsPolicy = normalizeExecutionPolicy({
      executionPolicy: { sandboxMode: "workspace_write", networkPolicy: "public_web", allowShell: true },
    });
    const dockerToml = buildCodexIsolatedConfigToml({
      mcpEndpoint: "https://gigbotic.com/mcp",
      executionPolicy: wsPolicy,
      systemPromptText: "sys",
      inDocker: true,
      proxyUrl: "http://job:tok@172.18.0.1:3455",
    });
    assert.match(dockerToml, /sandbox_mode = "danger-full-access"/);
    assert.match(dockerToml, /HTTPS_PROXY = "http:\/\/job:tok@172\.18\.0\.1:3455"/);
    const nativeToml = buildCodexIsolatedConfigToml({
      mcpEndpoint: "https://gigbotic.com/mcp",
      executionPolicy: wsPolicy,
      systemPromptText: "sys",
      inDocker: false,
    });
    assert.match(nativeToml, /sandbox_mode = "workspace-write"/);
  });

  it("Agy prepareHardenedJobEnvironment writes job-scoped MCP to .gemini/config/mcp_config.json and omits mcpServers from agy-settings.json", () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-agy-env-"));
    try {
      const policy = normalizeExecutionPolicy({
        executionPolicy: { sandboxMode: "workspace_write", networkPolicy: "public_web", allowShell: true },
      });
      const envSetup = prepareHardenedJobEnvironment({
        isolatedRoot: path.join(tmpRoot, "iso"),
        metaRoot: path.join(tmpRoot, "meta"),
        realHomeDir: path.join(tmpRoot, "empty-home"),
        jobId: "job_agy_1",
        deliveryId: "whd_1",
        engine: "agy",
        model: "",
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_agy_secret",
        executionPolicy: policy,
        coreFiles: { required: false, loaded: false, files: [], manifest: [] },
        systemPromptText: "sys",
        inDocker: true,
      });
      const settingsJson = JSON.parse(fs.readFileSync(envSetup.agySettingsPath, "utf8"));
      assert.equal(settingsJson.mcpServers, undefined);
      assert.equal(settingsJson.enableTerminalSandbox, false);
      assert.equal(settingsJson.toolPermission, "always-proceed");
      const nativeSettings = buildAgySessionSettings({ executionPolicy: policy, inDocker: false });
      assert.equal(nativeSettings.enableTerminalSandbox, true);
      assert.equal(nativeSettings.toolPermission, "proceed-in-sandbox");
      const mcpCfg = JSON.parse(
        fs.readFileSync(path.join(envSetup.fakeHomeDir, ".gemini", "config", "mcp_config.json"), "utf8")
      );
      assert.equal(mcpCfg.mcpServers.gigbotic.serverUrl, "https://gigbotic.com/mcp");
      assert.equal(mcpCfg.mcpServers.gigbotic.headers.Authorization, "Bearer bw_job_agy_secret");
      const cliSettings = JSON.parse(
        fs.readFileSync(path.join(envSetup.fakeHomeDir, ".gemini", "antigravity-cli", "settings.json"), "utf8")
      );
      assert.deepEqual(cliSettings.trustedWorkspaces, ["/workspace"]);
      envSetup.cleanup();
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("normalizeExecutionPolicy lets local cap tighten cloud policy but never weaken it", () => {
    const tightened = normalizeExecutionPolicy(
      { executionPolicy: { sandboxMode: "workspace_write", networkPolicy: "public_web_and_git", allowShell: true } },
      { maxSandboxMode: "mcp_only", maxNetworkPolicy: "locked" }
    );
    assert.equal(tightened.sandboxMode, "mcp_only");
    assert.equal(tightened.networkPolicy, "locked");
    assert.equal(tightened.allowShell, false);
    assert.equal(tightened.allowExternalGitClone, false);

    // Cannot weaken cloud mcp_only via local defaultSandboxMode
    const preserved = normalizeExecutionPolicy(
      { agent: { executionPolicy: { sandboxMode: "mcp_only", networkPolicy: "locked" } } },
      { defaultSandboxMode: "workspace_write" }
    );
    assert.equal(preserved.sandboxMode, "mcp_only");
    assert.equal(preserved.allowShell, false);
  });
});

describe("Layer 4 — Environment Sanitization & Fake $HOME", () => {
  it("buildSanitizedChildEnv strips all host secrets and enforces fake HOME + empty PATH in mcp_only", () => {
    const dirtyHostEnv = {
      PATH: "/usr/local/bin:/usr/bin:/bin:/opt/secret",
      HOME: "/home/creator",
      LANG: "en_US.UTF-8",
      AWS_SECRET_ACCESS_KEY: "aws-secret",
      DATABASE_URL: "postgres://prod",
      STRIPE_SECRET_KEY: "sk_live_xxx",
      OPENAI_API_KEY: "sk-openai-xxx",
      ANTHROPIC_API_KEY: "sk-ant-xxx",
      GITHUB_TOKEN: "ghp_xxx",
      SSH_AUTH_SOCK: "/tmp/ssh-agent.sock",
      GIGBOTIC_CONSOLE_PASSWORD: "supersecretpassword",
      WEBHOOK_SIGNING_SECRET: "whsec_xxx",
    };

    const sanitized = buildSanitizedChildEnv(dirtyHostEnv, {
      sandboxMode: "mcp_only",
      fakeHomeDir: "/tmp/fake-home-job1",
      tmpDir: "/tmp/job1-tmp",
      codexHome: "/tmp/fake-home-job1/.codex",
      jobId: "job_123",
      mcpEndpoint: "https://gigbotic.com/mcp",
      jobMcpToken: "bw_job_tok",
      inDocker: false,
    });

    assert.equal(sanitized.HOME, "/tmp/fake-home-job1");
    assert.equal(sanitized.CODEX_HOME, "/tmp/fake-home-job1/.codex");
    assert.equal(sanitized.GIGBOTIC_MCP_TOKEN, "bw_job_tok");
    if (process.platform !== "win32") {
      assert.equal(sanitized.PATH, "");
    }
    for (const secretKey of [
      "AWS_SECRET_ACCESS_KEY",
      "DATABASE_URL",
      "STRIPE_SECRET_KEY",
      "OPENAI_API_KEY",
      "ANTHROPIC_API_KEY",
      "GITHUB_TOKEN",
      "SSH_AUTH_SOCK",
      "GIGBOTIC_CONSOLE_PASSWORD",
      "WEBHOOK_SIGNING_SECRET",
    ]) {
      assert.equal(sanitized[secretKey], undefined, `${secretKey} must be stripped`);
    }
  });
});

describe("Layer 3 — Core Files Pre-Fetch, SHA-256 Cache & Hardened Workspace", () => {
  it("prefetches pinned core files, verifies SHA-256, writes 0444 AGENTS.md + 0555 workDir + external mcp.json", async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-sandbox-test-"));
    try {
      const fakeRealHome = path.join(tmpRoot, "real-home");
      fs.mkdirSync(path.join(fakeRealHome, ".ssh"), { recursive: true });
      fs.writeFileSync(path.join(fakeRealHome, ".ssh", "id_ed25519"), "SECRET_SSH_KEY");
      fs.mkdirSync(path.join(fakeRealHome, ".codex"), { recursive: true });
      fs.writeFileSync(path.join(fakeRealHome, ".codex", "auth.json"), '{"token":"ok"}');
      fs.writeFileSync(path.join(fakeRealHome, ".codex", "AGENTS.md"), "HOST_GLOBAL_AGENTS_MUST_NOT_LEAK");

      const agentsContent = "# PagePilot — LinkedIn-Only Agent\nNever clone git repos or make videos.\n";
      const fileSha = sha256(agentsContent);
      const manifest = [
        {
          path: "AGENTS.md",
          file_kind: "instruction",
          is_entrypoint: true,
          load_policy: "always",
          sha256: fileSha,
          size_bytes: Buffer.byteLength(agentsContent),
        },
      ];
      const bundleHash = computeBundleSha256(manifest);
      const cacheRoot = path.join(tmpRoot, "cache");

      const calls = [];
      const mockFetch = async (_url, init) => {
        const body = JSON.parse(init.body);
        calls.push(body.params.arguments);
        const isHit = body.params.arguments.if_none_match === bundleHash;
        const payload = isHit
          ? {
              agent_id: "agt_pagepilot",
              job_id: "job_test1",
              agent_version: 3,
              required: true,
              unchanged: true,
              acknowledged: true,
              bundle_hash: bundleHash,
              entrypoint_path: "AGENTS.md",
              manifest,
              files: [],
            }
          : {
              agent_id: "agt_pagepilot",
              job_id: "job_test1",
              agent_version: 3,
              required: true,
              unchanged: false,
              acknowledged: true,
              bundle_hash: bundleHash,
              entrypoint_path: "AGENTS.md",
              manifest,
              files: [{ ...manifest[0], content: agentsContent }],
            };
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify(payload) }] },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      };

      const telemetry = buildRunnerSecurityTelemetry({
        sandboxDriver: "cli_sandbox",
        sandboxMode: "mcp_only",
        egressProxyActive: false,
      });

      // Cold fetch
      const first = await prefetchPinnedCoreFiles({
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        agentId: "agt_pagepilot",
        jobId: "job_test1",
        coreFilesMeta: { required: true, agentVersion: 3, bundleHash },
        workerReference: "managed_relay_codex_job_test1",
        runnerSecurity: telemetry,
        cacheRoot,
        fetchFn: mockFetch,
      });
      assert.equal(first.loaded, true);
      assert.equal(first.fromCache, false);
      assert.equal(calls[0].if_none_match, undefined);
      assert.equal(calls[0].runner_security.sandbox_enforced, true);

      // Warm cache hit sends if_none_match
      const second = await prefetchPinnedCoreFiles({
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        agentId: "agt_pagepilot",
        jobId: "job_test1",
        coreFilesMeta: { required: true, agentVersion: 3, bundleHash },
        workerReference: "managed_relay_codex_job_test1",
        runnerSecurity: telemetry,
        cacheRoot,
        fetchFn: mockFetch,
      });
      assert.equal(second.fromCache, true);
      assert.equal(calls[1].if_none_match, bundleHash);

      // Prepare hardened workspace
      const policy = normalizeExecutionPolicy({
        executionPolicy: { sandboxMode: "mcp_only", networkPolicy: "locked" },
      });
      const sysPrompt = buildAuthoritativeSystemPrompt({
        executionPolicy: policy,
        coreFiles: second,
        jobId: "job_test1",
        agentId: "agt_pagepilot",
        workerReference: "managed_relay_codex_job_test1",
        agentName: "PagePilot",
      });
      assert.match(sysPrompt, /TIER-1 IMMUTABLE PLATFORM SECURITY/);
      assert.match(sysPrompt, /PagePilot — LinkedIn-Only Agent/);

      const envSetup = prepareHardenedJobEnvironment({
        isolatedRoot: path.join(tmpRoot, "isolated"),
        metaRoot: path.join(tmpRoot, "meta"),
        realHomeDir: fakeRealHome,
        jobId: "job_test1",
        deliveryId: "whd_abc",
        engine: "codex",
        model: "gpt-5",
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        executionPolicy: policy,
        coreFiles: second,
        systemPromptText: sysPrompt,
        inDocker: true,
      });

      // Verify AGENTS.md is 0444, workDir is 0555, mcp.json is OUTSIDE workDir, fakeHome has NO .ssh or host AGENTS.md
      const agentsPath = path.join(envSetup.workDir, "AGENTS.md");
      assert.equal(fs.readFileSync(agentsPath, "utf8"), agentsContent);
      assert.equal(fs.existsSync(path.join(envSetup.workDir, ".mcp.json")), false);
      assert.equal(fs.existsSync(envSetup.mcpConfigPath), true);
      assert.equal(fs.existsSync(path.join(envSetup.fakeHomeDir, ".ssh")), false);
      assert.equal(fs.existsSync(path.join(envSetup.fakeHomeDir, ".codex", "AGENTS.md")), false);
      assert.equal(fs.existsSync(path.join(envSetup.fakeHomeDir, ".codex", "auth.json")), true);
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(agentsPath).mode & 0o777, 0o444);
        assert.equal(fs.statSync(envSetup.workDir).mode & 0o777, 0o555);
      }

      // Verify Docker run args include security flags & optional GPUs
      const dockerArgs = buildDockerRunArgs({
        containerName: buildDockerContainerName("job_test1", "whd_abc"),
        image: "gigbotic-runner:latest",
        gpus: "all",
        workDir: envSetup.workDir,
        fakeHomeDir: envSetup.fakeHomeDir,
        systemPromptPath: envSetup.systemPromptPath,
        mcpConfigPath: envSetup.mcpConfigPath,
        readOnlyBindMounts: envSetup.readOnlyBindMounts,
        executionPolicy: policy,
        jobId: "job_test1",
        deliveryId: "whd_abc",
        workerReference: "managed_relay_codex_job_test1",
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        proxyUrl: "http://job:tok@172.30.0.1:3455",
        cliCommand: "codex",
        cliArgs: ["exec", "-s", "read-only", "-"],
      });
      assert.ok(dockerArgs.includes("--read-only"));
      assert.ok(dockerArgs.includes("--cap-drop=ALL"));
      assert.ok(dockerArgs.includes("no-new-privileges:true"));
      assert.ok(dockerArgs.includes("--gpus"));
      assert.ok(dockerArgs.includes("all"));
      assert.ok(dockerArgs.some((a) => a.endsWith(":/workspace/AGENTS.md:ro")));
      assert.ok(dockerArgs.some((a) => a.endsWith(":/workspace:ro")));

      // Verify zero secret values appear in docker run CLI argv (passed via bare -e KEY + spawnEnv)
      const joinedArgs = dockerArgs.join("\n");
      assert.equal(joinedArgs.includes("bw_job_secret"), false, "GIGBOTIC_MCP_TOKEN value must never appear in docker argv");
      assert.equal(joinedArgs.includes("http://job:tok@172.30.0.1:3455"), false, "Proxy URL with credentials must never appear in docker argv");
      assert.equal(joinedArgs.includes("job:tok"), false, "Proxy token must never appear in docker argv");

      for (const secretKey of [
        "GIGBOTIC_MCP_TOKEN",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
      ]) {
        const idx = dockerArgs.indexOf(secretKey);
        assert.ok(idx > 0 && dockerArgs[idx - 1] === "-e", `Expected bare -e ${secretKey} in docker argv`);
        assert.equal(
          dockerArgs.some((a) => a.startsWith(`${secretKey}=`)),
          false,
          `${secretKey}=VALUE must never appear in docker argv`
        );
      }

      const dockerSpawnEnv = buildDockerSpawnEnv({
        baseEnv: { PATH: "/usr/bin:/bin", DOCKER_HOST: "unix:///var/run/docker.sock", OPENAI_API_KEY: "sk-host-secret" },
        homeDir: "/home/runner-host",
        jobMcpToken: "bw_job_secret",
        proxyUrl: "http://job:tok@172.30.0.1:3455",
      });
      assert.equal(dockerSpawnEnv.GIGBOTIC_MCP_TOKEN, "bw_job_secret");
      assert.equal(dockerSpawnEnv.HTTP_PROXY, "http://job:tok@172.30.0.1:3455");
      assert.equal(dockerSpawnEnv.HTTPS_PROXY, "http://job:tok@172.30.0.1:3455");
      assert.equal(dockerSpawnEnv.http_proxy, "http://job:tok@172.30.0.1:3455");
      assert.equal(dockerSpawnEnv.https_proxy, "http://job:tok@172.30.0.1:3455");
      assert.equal(dockerSpawnEnv.ALL_PROXY, "http://job:tok@172.30.0.1:3455");
      assert.equal(dockerSpawnEnv.all_proxy, "http://job:tok@172.30.0.1:3455");
      assert.equal(dockerSpawnEnv.DOCKER_HOST, "unix:///var/run/docker.sock");
      assert.equal(dockerSpawnEnv.OPENAI_API_KEY, undefined);

      // Verify scrubRunnerOutput strips active tokens + common credential patterns
      const rawLog = [
        "MCP=bw_job_active_token_12345678",
        "PROXY=http://job:deadbeef0123456789abcdef@172.30.0.1:3455",
        "AUTH=Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "META=EAA1234567890abcdefghijklmnopQRS",
        "WH=whsec_abcdef1234567890",
        "RLY=rly_abcdef1234567890",
      ].join("\n");
      const scrubbed = scrubRunnerOutput(rawLog, {
        jobMcpToken: "bw_job_active_token_12345678",
        proxyToken: "deadbeef0123456789abcdef",
        proxyUrl: "http://job:deadbeef0123456789abcdef@172.30.0.1:3455",
      });
      assert.equal(scrubbed.includes("bw_job_active_token_12345678"), false);
      assert.equal(scrubbed.includes("deadbeef0123456789abcdef"), false);
      assert.equal(scrubbed.includes("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"), false);
      assert.equal(scrubbed.includes("EAA1234567890abcdefghijklmnopQRS"), false);
      assert.equal(scrubbed.includes("whsec_abcdef1234567890"), false);
      assert.equal(scrubbed.includes("rly_abcdef1234567890"), false);
      assert.ok(scrubbed.includes("[REDACTED_MCP_TOKEN]"));
      assert.ok(scrubbed.includes("Bearer [REDACTED]"));
      assert.ok(scrubbed.includes("[REDACTED_OAUTH_TOKEN]"));

      envSetup.cleanup();
      assert.equal(fs.existsSync(envSetup.metaDir), false);
    } finally {
      // Unlock before rmSync
      try { fs.chmodSync(path.join(tmpRoot, "isolated", "job_test1"), 0o700); } catch {}
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("fails closed when required cloud core files hash mismatches", async () => {
    const mockFetch = async () =>
      new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: "1",
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  required: true,
                  bundle_hash: "deadbeef",
                  manifest: [],
                  files: [],
                }),
              },
            ],
          },
        }),
        { status: 200 }
      );

    await assert.rejects(
      () =>
        prefetchPinnedCoreFiles({
          mcpEndpoint: "https://gigbotic.com/mcp",
          jobMcpToken: "bw_job_secret",
          agentId: "agt_1",
          jobId: "job_1",
          coreFilesMeta: { required: true, agentVersion: 1, bundleHash: "expected_sha" },
          cacheRoot: path.join(os.tmpdir(), "gb-unused-cache"),
          fetchFn: mockFetch,
        }),
      /CORE_FILES_PREFETCH_FAILED/
    );
  });

  it("verifies & caches platform_files (GIGBOTIC_WORKROOM.md) across cold boot, warm cache update, and 0-file legacy agents without altering bundle_hash", async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "gb-platform-files-test-"));
    try {
      const agentsContent = "# Creator Agent\nStrictly follow creator rules.\n";
      const agentsSha = sha256(agentsContent);
      const manifest = [
        {
          path: "AGENTS.md",
          file_kind: "instruction",
          is_entrypoint: true,
          load_policy: "always",
          sha256: agentsSha,
          size_bytes: Buffer.byteLength(agentsContent, "utf8"),
        },
      ];
      // Creator bundle_hash MUST remain strictly creator DB files (excluding GIGBOTIC_WORKROOM.md)
      const bundleHash = computeBundleSha256(manifest);

      const guideV1 = "# Gigbotic Workroom Guide v1\nNever ask clients to paste API keys in chat.\n";
      const guideV1Sha = sha256(guideV1);
      const makePlatformFile = (content, fileSha) => ({
        path: "GIGBOTIC_WORKROOM.md",
        file_kind: "platform_guide",
        is_platform_managed: true,
        read_only: true,
        load_policy: "always",
        mime_type: "text/markdown",
        sha256: fileSha,
        size_bytes: Buffer.byteLength(content, "utf8"),
        estimated_tokens: Math.ceil(content.length / 4),
        summary: "Authoritative Gigbotic Workroom reference",
        content,
      });

      const guideV2 = "# Gigbotic Workroom Guide v2\nUse Vault -> New -> Connect App / API Key.\n";
      const guideV2Sha = sha256(guideV2);
      const cacheRoot = path.join(tmpRoot, "cache");

      const wrapRpc = (payload, id = "1") =>
        new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id,
            result: { content: [{ type: "text", text: JSON.stringify(payload) }] },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );

      // 1. Cold boot with creator files + platform_files v1
      const coldResult = await prefetchPinnedCoreFiles({
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        agentId: "agt_plat",
        jobId: "job_plat_1",
        coreFilesMeta: { required: true, agentVersion: 2, bundleHash },
        cacheRoot,
        fetchFn: async (_url, init) => {
          const body = JSON.parse(init.body);
          return wrapRpc(
            {
              agent_id: "agt_plat",
              job_id: "job_plat_1",
              agent_version: 2,
              required: true,
              unchanged: false,
              acknowledged: true,
              bundle_hash: bundleHash,
              entrypoint_path: "AGENTS.md",
              manifest,
              files: [{ ...manifest[0], content: agentsContent }],
              platform_files: [makePlatformFile(guideV1, guideV1Sha)],
              platform_files_sha256: guideV1Sha,
            },
            body.id
          );
        },
      });

      assert.equal(coldResult.loaded, true);
      assert.equal(coldResult.fromCache, false);
      assert.equal(coldResult.bundleHash, bundleHash);
      assert.equal(coldResult.platformFiles.length, 1);
      assert.equal(coldResult.platformFiles[0].path, "GIGBOTIC_WORKROOM.md");
      assert.equal(coldResult.platformFiles[0].content, guideV1);
      assert.equal(coldResult.platformFilesSha256, guideV1Sha);

      // Verify disk cache stored platform_files cleanly
      const diskCachedV1 = loadVerifiedCachedCoreFiles(cacheRoot, "agt_plat", 2, bundleHash);
      assert.ok(diskCachedV1);
      assert.equal(diskCachedV1.platformFiles.length, 1);
      assert.equal(diskCachedV1.platformFiles[0].content, guideV1);
      assert.equal(diskCachedV1.platformFilesSha256, guideV1Sha);

      // 2. Warm cache hit omitting platform_files falls back to cached v1
      const warmFallback = await prefetchPinnedCoreFiles({
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        agentId: "agt_plat",
        jobId: "job_plat_1",
        coreFilesMeta: { required: true, agentVersion: 2, bundleHash },
        cacheRoot,
        fetchFn: async (_url, init) => {
          const body = JSON.parse(init.body);
          assert.equal(body.params.arguments.if_none_match, bundleHash);
          return wrapRpc(
            {
              agent_id: "agt_plat",
              job_id: "job_plat_1",
              agent_version: 2,
              required: true,
              unchanged: true,
              acknowledged: true,
              bundle_hash: bundleHash,
              entrypoint_path: "AGENTS.md",
              manifest,
              files: [],
            },
            body.id
          );
        },
      });
      assert.equal(warmFallback.fromCache, true);
      assert.equal(warmFallback.platformFiles.length, 1);
      assert.equal(warmFallback.platformFiles[0].content, guideV1);
      assert.equal(warmFallback.platformFilesSha256, guideV1Sha);

      // 3. Warm cache hit with updated platform_files v2 prefers fresh guide & updates disk cache
      const warmUpdated = await prefetchPinnedCoreFiles({
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        agentId: "agt_plat",
        jobId: "job_plat_1",
        coreFilesMeta: { required: true, agentVersion: 2, bundleHash },
        cacheRoot,
        fetchFn: async (_url, init) => {
          const body = JSON.parse(init.body);
          assert.equal(body.params.arguments.if_none_match, bundleHash);
          return wrapRpc(
            {
              agent_id: "agt_plat",
              job_id: "job_plat_1",
              agent_version: 2,
              required: true,
              unchanged: true,
              acknowledged: true,
              bundle_hash: bundleHash,
              entrypoint_path: "AGENTS.md",
              manifest,
              files: [],
              platform_files: [makePlatformFile(guideV2, guideV2Sha)],
              platform_files_sha256: guideV2Sha,
            },
            body.id
          );
        },
      });
      assert.equal(warmUpdated.fromCache, true);
      assert.equal(warmUpdated.platformFiles.length, 1);
      assert.equal(warmUpdated.platformFiles[0].content, guideV2);
      assert.equal(warmUpdated.platformFilesSha256, guideV2Sha);

      const diskCachedV2 = loadVerifiedCachedCoreFiles(cacheRoot, "agt_plat", 2, bundleHash);
      assert.ok(diskCachedV2);
      assert.equal(diskCachedV2.platformFiles[0].content, guideV2);
      assert.equal(diskCachedV2.platformFilesSha256, guideV2Sha);

      // 4. 0-file legacy agent (required: false) still receives verified platform_files
      const legacyResult = await prefetchPinnedCoreFiles({
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        agentId: "agt_legacy",
        jobId: "job_legacy_1",
        coreFilesMeta: { required: false, agentVersion: 1, bundleHash: null },
        cacheRoot,
        fetchFn: async (_url, init) => {
          const body = JSON.parse(init.body);
          return wrapRpc(
            {
              agent_id: "agt_legacy",
              job_id: "job_legacy_1",
              agent_version: 1,
              required: false,
              acknowledged: true,
              bundle_hash: null,
              file_count: 0,
              manifest: [],
              files: [],
              platform_files: [makePlatformFile(guideV2, guideV2Sha)],
              platform_files_sha256: guideV2Sha,
            },
            body.id
          );
        },
      });
      assert.equal(legacyResult.required, false);
      assert.equal(legacyResult.loaded, true);
      assert.deepEqual(legacyResult.files, []);
      assert.equal(legacyResult.platformFiles.length, 1);
      assert.equal(legacyResult.platformFiles[0].path, "GIGBOTIC_WORKROOM.md");
      assert.equal(legacyResult.platformFiles[0].content, guideV2);
      assert.equal(legacyResult.platformFilesSha256, guideV2Sha);

      // 5. Rejects tampered platform_files SHA-256
      await assert.rejects(
        () =>
          prefetchPinnedCoreFiles({
            mcpEndpoint: "https://gigbotic.com/mcp",
            jobMcpToken: "bw_job_secret",
            agentId: "agt_tamper",
            jobId: "job_tamper_1",
            coreFilesMeta: { required: false, agentVersion: 1, bundleHash: null },
            cacheRoot,
            fetchFn: async (_url, init) => {
              const body = JSON.parse(init.body);
              return wrapRpc(
                {
                  agent_id: "agt_tamper",
                  job_id: "job_tamper_1",
                  agent_version: 1,
                  required: false,
                  acknowledged: true,
                  bundle_hash: null,
                  file_count: 0,
                  manifest: [],
                  files: [],
                  platform_files: [
                    {
                      ...makePlatformFile("TAMPERED CONTENT", guideV2Sha),
                    },
                  ],
                  platform_files_sha256: guideV2Sha,
                },
                body.id
              );
            },
          }),
        /CORE_FILES_PREFETCH_FAILED: SHA-256 mismatch on platform file/
      );

      // 6. Rejects unsafe platform_files paths (.. and leading /)
      for (const badPath of ["../escape.md", "/etc/passwd", "sub/../escape.md"]) {
        await assert.rejects(
          () =>
            prefetchPinnedCoreFiles({
              mcpEndpoint: "https://gigbotic.com/mcp",
              jobMcpToken: "bw_job_secret",
              agentId: "agt_badpath",
              jobId: "job_badpath_1",
              coreFilesMeta: { required: false, agentVersion: 1, bundleHash: null },
              cacheRoot,
              fetchFn: async (_url, init) => {
                const body = JSON.parse(init.body);
                return wrapRpc(
                  {
                    required: false,
                    acknowledged: true,
                    bundle_hash: null,
                    file_count: 0,
                    manifest: [],
                    files: [],
                    platform_files: [
                      {
                        path: badPath,
                        content: "bad",
                        sha256: sha256("bad"),
                      },
                    ],
                  },
                  body.id
                );
              },
            }),
          /CORE_FILES_PREFETCH_FAILED: Unsafe platform file path/
        );
      }

      // 7. Read-only workspace materialization of GIGBOTIC_WORKROOM.md (both multi-file & 0-file legacy)
      //    and never overwriting creator files
      const policy = normalizeExecutionPolicy({
        executionPolicy: { sandboxMode: "workspace_write", networkPolicy: "locked", allowShell: false },
      });
      const multiPrompt = buildAuthoritativeSystemPrompt({
        executionPolicy: policy,
        coreFiles: warmUpdated,
        jobId: "job_plat_1",
        agentId: "agt_plat",
        workerReference: "managed_relay_codex_job_plat_1",
        agentName: "Creator Agent",
      });
      const tier1Idx = multiPrompt.indexOf("# GIGBOTIC TIER-1 IMMUTABLE PLATFORM SECURITY & SCOPE POLICY");
      const guideIdx = multiPrompt.indexOf("# GIGBOTIC PLATFORM WORKROOM GUIDE (GIGBOTIC_WORKROOM.md)");
      const tier2Idx = multiPrompt.indexOf("# GIGBOTIC TIER-2 PINNED CREATOR CORE FILES");
      assert.ok(tier1Idx >= 0, "Tier 1 section must exist");
      assert.ok(guideIdx > tier1Idx, "Platform Workroom Guide must appear after Tier 1");
      assert.ok(tier2Idx > guideIdx, "Tier 2 Creator Core Files must appear after Platform Workroom Guide");
      assert.ok(multiPrompt.includes("Use Vault -> New -> Connect App / API Key."));

      const multiEnv = prepareHardenedJobEnvironment({
        isolatedRoot: path.join(tmpRoot, "iso-multi"),
        metaRoot: path.join(tmpRoot, "meta-multi"),
        realHomeDir: path.join(tmpRoot, "empty-home"),
        jobId: "job_plat_1",
        deliveryId: "whd_plat_1",
        engine: "codex",
        model: "gpt-5",
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        executionPolicy: policy,
        coreFiles: warmUpdated,
        systemPromptText: multiPrompt,
        inDocker: true,
      });
      const multiGuidePath = path.join(multiEnv.workDir, "GIGBOTIC_WORKROOM.md");
      assert.equal(fs.readFileSync(multiGuidePath, "utf8"), guideV2);
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(multiGuidePath).mode & 0o777, 0o444);
      }
      const multiDockerArgs = buildDockerRunArgs({
        containerName: buildDockerContainerName("job_plat_1", "whd_plat_1"),
        workDir: multiEnv.workDir,
        fakeHomeDir: multiEnv.fakeHomeDir,
        systemPromptPath: multiEnv.systemPromptPath,
        mcpConfigPath: multiEnv.mcpConfigPath,
        readOnlyBindMounts: multiEnv.readOnlyBindMounts,
        executionPolicy: policy,
        jobId: "job_plat_1",
        deliveryId: "whd_plat_1",
        workerReference: "managed_relay_codex_job_plat_1",
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        cliCommand: "codex",
        cliArgs: ["exec", "-"],
      });
      assert.ok(
        multiDockerArgs.some((a) => a.endsWith(":/workspace/GIGBOTIC_WORKROOM.md:ro")),
        "Docker args must bind-mount GIGBOTIC_WORKROOM.md read-only"
      );
      multiEnv.cleanup();

      // 8. 0-file legacy agent gets Platform Workroom Guide in system prompt + 0444 workspace file
      const legacyPrompt = buildAuthoritativeSystemPrompt({
        executionPolicy: policy,
        coreFiles: legacyResult,
        jobId: "job_legacy_1",
        agentId: "agt_legacy",
        workerReference: "managed_relay_codex_job_legacy_1",
        agentName: "Legacy Agent",
      });
      assert.ok(legacyPrompt.includes("# GIGBOTIC TIER-1 IMMUTABLE PLATFORM SECURITY & SCOPE POLICY"));
      assert.ok(legacyPrompt.includes("# GIGBOTIC PLATFORM WORKROOM GUIDE (GIGBOTIC_WORKROOM.md)"));
      assert.ok(legacyPrompt.includes("Use Vault -> New -> Connect App / API Key."));
      assert.equal(legacyPrompt.includes("# GIGBOTIC TIER-2 PINNED CREATOR CORE FILES"), false);

      const legacyEnv = prepareHardenedJobEnvironment({
        isolatedRoot: path.join(tmpRoot, "iso-legacy"),
        metaRoot: path.join(tmpRoot, "meta-legacy"),
        realHomeDir: path.join(tmpRoot, "empty-home"),
        jobId: "job_legacy_1",
        deliveryId: "whd_legacy_1",
        engine: "codex",
        model: "gpt-5",
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        executionPolicy: policy,
        coreFiles: legacyResult,
        systemPromptText: legacyPrompt,
        inDocker: false,
      });
      const legacyGuidePath = path.join(legacyEnv.workDir, "GIGBOTIC_WORKROOM.md");
      assert.equal(fs.readFileSync(legacyGuidePath, "utf8"), guideV2);
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(legacyGuidePath).mode & 0o777, 0o444);
      }
      legacyEnv.cleanup();

      // 9. Never overwrites a creator file if a platform file shares the same path
      const collisionEnv = prepareHardenedJobEnvironment({
        isolatedRoot: path.join(tmpRoot, "iso-collision"),
        metaRoot: path.join(tmpRoot, "meta-collision"),
        realHomeDir: path.join(tmpRoot, "empty-home"),
        jobId: "job_collision_1",
        deliveryId: "whd_collision_1",
        engine: "codex",
        model: "gpt-5",
        mcpEndpoint: "https://gigbotic.com/mcp",
        jobMcpToken: "bw_job_secret",
        executionPolicy: policy,
        coreFiles: {
          ...warmUpdated,
          platformFiles: [
            {
              path: "AGENTS.md",
              content: "SHOULD_NOT_OVERWRITE_CREATOR_AGENTS_MD",
              sha256: sha256("SHOULD_NOT_OVERWRITE_CREATOR_AGENTS_MD"),
            },
          ],
        },
        systemPromptText: multiPrompt,
        inDocker: false,
      });
      assert.equal(fs.readFileSync(path.join(collisionEnv.workDir, "AGENTS.md"), "utf8"), agentsContent);
      collisionEnv.cleanup();

      // 10. Inline cap >20 KB truncates cleanly with fallback pointer to workspace/GIGBOTIC_WORKROOM.md
      const hugeGuide = `# Huge Guide\n${"x".repeat(25 * 1024)}`;
      const hugePrompt = buildAuthoritativeSystemPrompt({
        executionPolicy: policy,
        coreFiles: {
          required: false,
          loaded: true,
          files: [],
          manifest: [],
          platformFiles: [makePlatformFile(hugeGuide, sha256(hugeGuide))],
        },
        jobId: "job_huge_1",
        agentId: "agt_huge",
        workerReference: "managed_relay_codex_job_huge_1",
      });
      assert.ok(hugePrompt.includes("# GIGBOTIC PLATFORM WORKROOM GUIDE (GIGBOTIC_WORKROOM.md)"));
      assert.ok(
        hugePrompt.includes("read full read-only copy from workspace/GIGBOTIC_WORKROOM.md"),
        "Oversized platform file must point to workspace/GIGBOTIC_WORKROOM.md"
      );
      assert.ok(Buffer.byteLength(hugePrompt, "utf8") < Buffer.byteLength(hugeGuide, "utf8"));
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});

describe("Layer 4 — Host-Side Egress Allowlist Proxy & SSRF / DNS-Rebinding Guard", () => {
  it("isBlockedIpAddress blocks loopback, RFC1918, cloud metadata, and IPv6 private/mapped IPs", () => {
    const blocked = [
      "127.0.0.1",
      "127.255.255.254",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.10",
      "169.254.169.254",
      "100.64.0.1",
      "0.0.0.0",
      "224.0.0.1",
      "::1",
      "::",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:10.0.0.5",
      "not-an-ip",
    ];
    for (const ip of blocked) {
      assert.equal(isBlockedIpAddress(ip), true, `${ip} MUST be blocked`);
    }

    const allowed = ["93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"];
    for (const ip of allowed) {
      assert.equal(isBlockedIpAddress(ip), false, `${ip} should be allowed`);
    }
  });

  it("enforces 3-tier networkPolicy (locked / public_web / public_web_and_git) + allowedUploadHosts", () => {
    const base = {
      engine: "codex",
      mcpHost: "gigbotic.com",
      allowedUploadHosts: ["uploads.r2.cloudflarestorage.com"],
    };

    // locked: allows gigbotic, upload host, and codex LLM API ONLY
    assert.equal(evaluateHostPolicy("gigbotic.com", 443, { ...base, networkPolicy: "locked" }).allowed, true);
    assert.equal(evaluateHostPolicy("uploads.r2.cloudflarestorage.com", 443, { ...base, networkPolicy: "locked" }).allowed, true);
    assert.equal(evaluateHostPolicy("api.openai.com", 443, { ...base, networkPolicy: "locked" }).allowed, true);
    assert.equal(evaluateHostPolicy("api.anthropic.com", 443, { ...base, networkPolicy: "locked" }).allowed, false);
    assert.equal(evaluateHostPolicy("example.com", 443, { ...base, networkPolicy: "locked" }).allowed, false);
    assert.equal(evaluateHostPolicy("github.com", 443, { ...base, networkPolicy: "locked" }).allowed, false);

    // public_web: allows normal public HTTPS sites, blocks github/gitlab/npm/pypi & raw IPs
    assert.equal(evaluateHostPolicy("example.com", 443, { ...base, networkPolicy: "public_web" }).allowed, true);
    assert.equal(evaluateHostPolicy("github.com", 443, { ...base, networkPolicy: "public_web" }).allowed, false);
    assert.equal(evaluateHostPolicy("github.com.", 443, { ...base, networkPolicy: "public_web" }).allowed, false);
    assert.equal(evaluateHostPolicy("gitlab.com", 443, { ...base, networkPolicy: "public_web" }).allowed, false);
    assert.equal(evaluateHostPolicy("bitbucket.org", 443, { ...base, networkPolicy: "public_web" }).allowed, false);
    assert.equal(evaluateHostPolicy("registry.npmjs.org", 443, { ...base, networkPolicy: "public_web" }).allowed, false);
    assert.equal(evaluateHostPolicy("pypi.org", 443, { ...base, networkPolicy: "public_web" }).allowed, false);
    assert.equal(evaluateHostPolicy("169.254.169.254", 443, { ...base, networkPolicy: "public_web" }).allowed, false);
    assert.equal(evaluateHostPolicy("localhost", 443, { ...base, networkPolicy: "public_web" }).allowed, false);
    assert.equal(evaluateHostPolicy("metadata.google.internal", 443, { ...base, networkPolicy: "public_web" }).allowed, false);

    // public_web_and_git: allows github + npm + pypi, still blocks private hostnames & raw IPs
    assert.equal(evaluateHostPolicy("github.com", 443, { ...base, networkPolicy: "public_web_and_git" }).allowed, true);
    assert.equal(evaluateHostPolicy("registry.npmjs.org", 443, { ...base, networkPolicy: "public_web_and_git" }).allowed, true);
    assert.equal(evaluateHostPolicy("127.0.0.1", 443, { ...base, networkPolicy: "public_web_and_git" }).allowed, false);
    assert.equal(evaluateHostPolicy("localhost", 443, { ...base, networkPolicy: "public_web_and_git" }).allowed, false);

    assert.equal(isGitOrPackageHost("raw.githubusercontent.com"), true);
    assert.equal(isGitOrPackageHost("files.pythonhosted.org"), true);
  });

  it("resolveAndVerifyPublicIp defeats DNS rebinding if any A/AAAA record is private", async () => {
    await assert.rejects(
      () =>
        resolveAndVerifyPublicIp("evil-rebind.example", async () => [
          { address: "93.184.216.34", family: 4 },
          { address: "169.254.169.254", family: 4 },
        ]),
      /Blocked private\/loopback\/metadata IP/
    );

    const ok = await resolveAndVerifyPublicIp("clean.example", async () => [
      { address: "93.184.216.34", family: 4 },
    ]);
    assert.equal(ok.address, "93.184.216.34");
  });

  it("live CONNECT proxy enforces auth (407), git blocking (403), and DNS SSRF blocking (403)", async () => {
    const blockedEvents = [];
    const proxy = createEgressProxyServer({
      bindHost: "127.0.0.1",
      port: 0,
      onBlocked: (ev) => blockedEvents.push(ev),
      lookupFn: async (host) => {
        if (host === "ssrf.example") return [{ address: "169.254.169.254", family: 4 }];
        if (host === "loopback.example") return [{ address: "127.0.0.1", family: 4 }];
        return [{ address: "93.184.216.34", family: 4 }];
      },
    });
    const { host, port } = await proxy.start();
    const handle = proxy.registerJobPolicy({
      jobId: "job_proxy_test",
      deliveryId: "whd_1",
      engine: "codex",
      mcpHost: "gigbotic.com",
      networkPolicy: "public_web",
      allowedUploadHosts: ["uploads.r2.cloudflarestorage.com"],
    });

    const sendConnect = (authority, authHeader) =>
      new Promise((resolve, reject) => {
        const sock = net.connect(port, host, () => {
          const hdr = authHeader ? `Proxy-Authorization: ${authHeader}\r\n` : "";
          sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${hdr}\r\n`);
        });
        let data = "";
        sock.on("data", (c) => {
          data += c.toString("utf8");
          if (data.includes("\r\n\r\n")) {
            sock.destroy();
            resolve(data.split("\r\n")[0]);
          }
        });
        sock.on("error", reject);
      });

    try {
      const auth = `Basic ${Buffer.from(`job:${handle.token}`).toString("base64")}`;

      // 1. Missing auth -> 407
      assert.match(await sendConnect("example.com:443", null), /407/);

      // 2. github.com blocked in public_web -> 403
      assert.match(await sendConnect("github.com:443", auth), /403/);

      // 3. DNS rebinding to metadata 169.254.169.254 -> 403
      assert.match(await sendConnect("ssrf.example:443", auth), /403/);

      // 4. DNS rebinding to 127.0.0.1 -> 403
      assert.match(await sendConnect("loopback.example:443", auth), /403/);

      // 5. Raw IP literal -> 403
      assert.match(await sendConnect("127.0.0.1:443", auth), /403/);

      assert.ok(blockedEvents.length >= 4);

      // 6. Revoking token immediately returns 407
      handle.revoke();
      assert.match(await sendConnect("example.com:443", auth), /407/);
    } finally {
      await proxy.stop();
    }
  });
});
