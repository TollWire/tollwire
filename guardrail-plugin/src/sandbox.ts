// Sandbox attest: tells the hook whether it runs inside a TollWire sandbox. tollgate-sandbox writes
// /run/tollgate/sandbox.json per session and mounts it read-only into the agent container.
//
// Why no signature for option B (local podman): the launcher runs as the same user as the agent, so a key would be readable by
// that user and a MAC would add nothing. What an agent outside the sandbox cannot do instead: create anything below /run (root
// on the host) and, with sandbox.required, start podman itself (every checked tool is denied). The check therefore relies on
// facts of the mount: the attest is a small regular file on a read-only mount (per-mount option "ro" in /proc/self/mountinfo),
// inside a podman container (/run/.containerenv). access(W_OK) is not used: the kernel reports EROFS only if the caller could
// otherwise write, so a root-owned attest would look writable-or-denied instead of read-only (live finding 2026-11-26).
// Option A (remote gateway) will sign its attest with a key of the gateway; that is a later step.
import { lstatSync, readFileSync } from "node:fs";

export const ATTEST_PATH = "/run/tollgate/sandbox.json";
export const CONTAINER_MARK = "/run/.containerenv";
export const MOUNTINFO = "/proc/self/mountinfo";
const MAX_ATTEST_BYTES = 4096;

export interface SandboxInfo {
  provider: "podman";
  profile: "standard" | "strict";
  session: string;
}

export type SandboxCheck = { ok: true; info: SandboxInfo } | { ok: false; reason: string };

export interface SandboxProbe {
  lstat(path: string): { isFile: boolean; isSymlink: boolean; size: number } | null;
  read(path: string): string;
}

/** Mount options of the mount whose mount point is exactly `path` (last match wins, as later mounts cover earlier ones). */
export function mountOptions(mountinfo: string, path: string): string[] | null {
  let found: string[] | null = null;
  for (const line of mountinfo.split("\n")) {
    const f = line.split(" ");
    // fields: id parent major:minor root mount-point options ...; octal escapes (\040) for spaces in paths
    const point = (f[4] ?? "").replace(/\\([0-7]{3})/g, (_m, o: string) => String.fromCharCode(parseInt(o, 8)));
    if (point === path && f[5] !== undefined) found = f[5].split(",");
  }
  return found;
}

export const fsProbe: SandboxProbe = {
  lstat: (path) => {
    try {
      const s = lstatSync(path);
      return { isFile: s.isFile(), isSymlink: s.isSymbolicLink(), size: s.size };
    } catch {
      return null;
    }
  },
  read: (path) => readFileSync(path, "utf8"),
};

/** Checks the attest of the current process. Never throws; the reason holds no path from the attest. */
export function checkSandbox(probe: SandboxProbe = fsProbe): SandboxCheck {
  const st = probe.lstat(ATTEST_PATH);
  if (st === null) return { ok: false, reason: "no sandbox attest (the agent was not started with tollgate-sandbox)" };
  if (st.isSymlink || !st.isFile || st.size > MAX_ATTEST_BYTES) return { ok: false, reason: "the sandbox attest is not a small regular file" };
  let opts: string[] | null = null;
  try {
    opts = mountOptions(probe.read(MOUNTINFO), ATTEST_PATH);
  } catch {
    opts = null;
  }
  if (opts === null || !opts.includes("ro")) return { ok: false, reason: "the sandbox attest is not on a read-only mount" };
  if (probe.lstat(CONTAINER_MARK) === null) return { ok: false, reason: "not running inside a podman container" };
  let raw: unknown;
  try {
    raw = JSON.parse(probe.read(ATTEST_PATH));
  } catch {
    return { ok: false, reason: "the sandbox attest is not valid JSON" };
  }
  const a = raw as Record<string, unknown>;
  if (a === null || typeof a !== "object" || a.schema !== "tollgate.sandbox.v1" || a.provider !== "podman") {
    return { ok: false, reason: "the sandbox attest has an unknown schema or provider" };
  }
  if (a.profile !== "standard" && a.profile !== "strict") return { ok: false, reason: "the sandbox attest names an unknown profile" };
  if (typeof a.session !== "string" || !/^[a-f0-9]{12}$/.test(a.session)) return { ok: false, reason: "the sandbox attest has an invalid session id" };
  return { ok: true, info: { provider: "podman", profile: a.profile, session: a.session } };
}
