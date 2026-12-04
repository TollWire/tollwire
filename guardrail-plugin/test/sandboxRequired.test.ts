import { chmodSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { parseEnterprisePolicy, parseLowerLayer } from "../src/enterprise.js";
import { enterpriseLayout } from "../src/events/layout.js";
import { BLOCK_EXIT_CODE, runHook, UNCHECKED_DENY_EXIT_CODE, type HookDeps } from "../src/hook.js";
import { ATTEST_PATH, checkSandbox, CONTAINER_MARK, MOUNTINFO, mountOptions, type SandboxCheck, type SandboxProbe } from "../src/sandbox.js";
import { envFor, Fixture, readEvents, runtimeFor, tempDir } from "./events/helpers.js";

// Sandbox duty: the enterprise policy switch, the attest check and the hook flow with decision events.

const ATTEST = JSON.stringify({ schema: "tollgate.sandbox.v1", provider: "podman", profile: "standard", session: "0123456789ab", agent_image: "sha256:x", egress_image: "sha256:y", issued: "2026-11-26T00:00:00.000Z" });

const MOUNT_RO = "130 119 254:0 /tmp/x/sandbox.json /run/tollgate/sandbox.json ro,relatime - ext4 /dev/vda rw\n";
const MOUNT_RW = "130 119 254:0 /tmp/x/sandbox.json /run/tollgate/sandbox.json rw,relatime - ext4 /dev/vda rw\n";

function probe(over: { attest?: string | null; rofs?: "rofs" | "writable" | "denied"; mark?: boolean; symlink?: boolean; size?: number; mountinfo?: string } = {}): SandboxProbe {
  const attest = over.attest === undefined ? ATTEST : over.attest;
  const mountinfo = over.mountinfo ?? (over.rofs === undefined || over.rofs === "rofs" ? MOUNT_RO : MOUNT_RW);
  return {
    lstat: (p) => {
      if (p === ATTEST_PATH) return attest === null ? null : { isFile: !over.symlink, isSymlink: over.symlink === true, size: over.size ?? attest.length };
      if (p === CONTAINER_MARK) return over.mark === false ? null : { isFile: true, isSymlink: false, size: 0 };
      return null;
    },
    read: (p) => (p === MOUNTINFO ? mountinfo : (attest ?? "")),
  };
}

describe("attest check", () => {
  it("accepts a valid attest on a read-only mount inside a podman container", () => {
    expect(checkSandbox(probe())).toEqual({ ok: true, info: { provider: "podman", profile: "standard", session: "0123456789ab" } });
  });

  it("refuses every weaker situation", () => {
    const cases: [string, SandboxProbe][] = [
      ["missing", probe({ attest: null })],
      ["writable (not a read-only mount)", probe({ rofs: "writable" })],
      ["other refusal", probe({ rofs: "denied" })],
      ["symlink", probe({ symlink: true })],
      ["too large", probe({ size: 10_000 })],
      ["no container", probe({ mark: false })],
      ["not JSON", probe({ attest: "{" })],
      ["wrong schema", probe({ attest: JSON.stringify({ schema: "x", provider: "podman", profile: "standard", session: "0123456789ab" }) })],
      ["wrong profile", probe({ attest: JSON.stringify({ schema: "tollgate.sandbox.v1", provider: "podman", profile: "loose", session: "0123456789ab" }) })],
      ["bad session", probe({ attest: JSON.stringify({ schema: "tollgate.sandbox.v1", provider: "podman", profile: "strict", session: "../x" }) })],
    ];
    for (const [name, p] of cases) expect(checkSandbox(p).ok, name).toBe(false);
  });

  it("reads the per-mount options of exactly the attest mount point (later mounts win, escapes decoded)", () => {
    expect(mountOptions(MOUNT_RO, ATTEST_PATH)).toEqual(["ro", "relatime"]);
    expect(mountOptions(MOUNT_RO + MOUNT_RW, ATTEST_PATH)).toEqual(["rw", "relatime"]);
    expect(mountOptions("1 2 0:1 / /run/tollgate ro - tmpfs x ro\n", ATTEST_PATH)).toBeNull();
    expect(mountOptions("1 2 0:1 / /a\\040b ro - tmpfs x ro\n", "/a b")).toEqual(["ro"]);
    // the super-block options after "-" do not count: a rw bind mount on a ro file system is still refused here
    expect(checkSandbox(probe({ mountinfo: "130 119 254:0 /x /run/tollgate/sandbox.json rw - ext4 /dev/vda ro\n" })).ok).toBe(false);
    expect(checkSandbox(probe({ mountinfo: "" })).ok).toBe(false);
  });

  it("outside any sandbox (this test process) the real check refuses", () => {
    expect(checkSandbox().ok).toBe(false);
  });
});

describe("enterprise policy", () => {
  const base = { version: 2, revision: "r", protectedPaths: [], blockedCommands: [], allowedDependencies: { npm: [], pypi: [] } };
  it("sandbox.required defaults to false and can only be set by the enterprise policy", () => {
    expect(parseEnterprisePolicy(JSON.stringify(base)).sandbox).toEqual({ required: false });
    expect(parseEnterprisePolicy(JSON.stringify({ ...base, sandbox: { required: true } })).sandbox).toEqual({ required: true });
    expect(() => parseEnterprisePolicy(JSON.stringify({ ...base, sandbox: { required: "yes" } }))).toThrow();
    const lower = parseLowerLayer(JSON.stringify({ version: 2, sandbox: { required: false } }), "project");
    expect(lower.findings).toContainEqual(expect.objectContaining({ type: "policy_override_ignored", detail: expect.stringContaining("'sandbox'") }));
  });
});

const made: string[] = [];
afterAll(() => {
  for (const d of made.splice(0)) rmSync(d, { recursive: true, force: true });
});

function setup(required: boolean, sandbox: () => SandboxCheck) {
  const owner = process.getuid?.() ?? 0;
  const root = tempDir("tg-sandbox-");
  made.push(root);
  const project = join(root, "project");
  mkdirSync(project);
  const rt = runtimeFor(root, new Fixture());
  const env: NodeJS.ProcessEnv = { ...envFor(root), CLAUDE_PROJECT_DIR: project, TOLLGATE_ENTERPRISE: "1" };
  const admin = join(root, "etc", "tollgate");
  mkdirSync(admin, { recursive: true });
  chmodSync(join(root, "etc"), 0o755);
  chmodSync(admin, 0o755);
  const policyFile = join(admin, "policy.json");
  const policy = { version: 2, revision: "sb", protectedPaths: [], blockedCommands: [], allowedDependencies: { npm: [], pypi: [] }, ...(required ? { sandbox: { required: true } } : {}) };
  writeFileSync(policyFile, JSON.stringify(policy), { mode: 0o644 });
  chmodSync(policyFile, 0o644);
  const events = join(root, "events", String(owner));
  mkdirSync(events, { recursive: true, mode: 0o750 });
  const deps: HookDeps = {
    runtime: rt,
    resolve: { ownerUid: owner, stopAt: root, paths: { adminDir: admin, policyFile } },
    enterpriseLayout: () => ({ ...enterpriseLayout("per_user", owner, rt.home), eventsDir: events, lockDir: events }),
    sandbox,
    agent: "claude-code",
  };
  const hook = (tool: string, input: Record<string, unknown>) =>
    runHook(JSON.stringify({ session_id: "s-1", tool_use_id: "toolu_1", hook_event_name: "PreToolUse", tool_name: tool, tool_input: input }), env, project, { ...deps, event: "PreToolUse" });
  const decisions = () => readEvents(events).flatMap((f) => f.events).filter((e) => e.type === "decision");
  return { hook, decisions, project };
}

const OK: () => SandboxCheck = () => ({ ok: true, info: { provider: "podman", profile: "strict", session: "0123456789ab" } });
const NO: () => SandboxCheck = () => ({ ok: false, reason: "no sandbox attest (the agent was not started with tollgate-sandbox)" });

describe("hook with sandbox.required", () => {
  it("outside the sandbox: checked tools exit 2, unchecked tools exit 42, both logged as sandbox_required", () => {
    const e = setup(true, NO);
    const bash = e.hook("Bash", { command: "echo hallo" });
    expect(bash.code).toBe(BLOCK_EXIT_CODE);
    expect(bash.message).toContain("rule_kind: sandbox_required");
    expect(bash.message).toContain("tollgate-sandbox run");
    expect(e.hook("WebFetch", { url: "https://example.com" }).code).toBe(UNCHECKED_DENY_EXIT_CODE);
    const d = e.decisions();
    expect(d.map((x) => x.decision?.rule_kind)).toEqual(["sandbox_required", "sandbox_required"]);
    expect(d[0]?.decision?.outcome).toBe("deny");
    expect(d[0]).not.toHaveProperty("sandbox");
  });

  it("a throwing check denies as well (fail closed)", () => {
    const e = setup(true, () => {
      throw new Error("boom");
    });
    expect(e.hook("Bash", { command: "echo hallo" }).code).toBe(BLOCK_EXIT_CODE);
  });

  it("inside the sandbox: allowed, and the decision names the sandbox", () => {
    const e = setup(true, OK);
    expect(e.hook("Bash", { command: "echo hallo" }).code).toBe(0);
    const [d] = e.decisions();
    expect(d?.decision?.outcome).toBe("allow");
    expect(d?.sandbox).toEqual({ provider: "podman", profile: "strict", session: "0123456789ab" });
    expect(d?.agent).toEqual({ name: "claude-code" });
  });

  it("without the switch nothing changes outside the sandbox", () => {
    const e = setup(false, NO);
    expect(e.hook("Bash", { command: "echo hallo" }).code).toBe(0);
    expect(e.decisions()[0]).not.toHaveProperty("sandbox");
  });

  it("other rules still apply inside the sandbox", () => {
    const e = setup(true, OK);
    expect(e.hook("Bash", { command: "cat ~/.ssh/id_rsa" }).code).toBe(BLOCK_EXIT_CODE);
  });
});
