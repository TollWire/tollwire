import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { appendEntry, entryHash, GENESIS_HASH, readEntries, verifyEntries } from "../src/log.js";
import { renderReport } from "../src/report.js";

const tmpLog = () => join(mkdtempSync(join(tmpdir(), "ev-id-")), "log.jsonl");
const event = { type: "change" as const, summary: "PR #7 merged", actor: "engineer", ref: "https://github.com/o/r/pull/7" };

describe("actor identity verification (#217)", () => {
  it("stamps events recorded through the normal path as self_declared / unverified", () => {
    const log = tmpLog();
    const entry = appendEntry(log, event, new Date("2026-10-03T10:00:00Z"));
    expect(entry.actor_verified).toBe(false);
    expect(entry.identity_source).toBe("self_declared");
    // The stamped fields are part of the hash and the chain still verifies.
    expect(verifyEntries(readEntries(log))).toEqual({ valid: true, count: 1 });
  });

  it("lets a trusted producer mark an entry as OS-verified", () => {
    const log = tmpLog();
    const entry = appendEntry(log, event, new Date("2026-10-03T10:00:00Z"), {
      identity: { verified: true, source: "os_uid" },
    });
    expect(entry.actor_verified).toBe(true);
    expect(entry.identity_source).toBe("os_uid");
    expect(verifyEntries(readEntries(log))).toEqual({ valid: true, count: 1 });
  });

  it("never lets self-declared input claim verification", () => {
    const log = tmpLog();
    // A caller tries to forge verification by passing the fields as event input.
    const forged = { ...event, actor_verified: true, identity_source: "os_uid" } as typeof event;
    const entry = appendEntry(log, forged, new Date("2026-10-03T10:00:00Z"));
    // The tool input schema strips the unknown keys; the entry is stamped self_declared / unverified.
    expect(entry.actor_verified).toBe(false);
    expect(entry.identity_source).toBe("self_declared");
  });

  it("verifies a legacy log that predates the identity fields (backward compatible)", () => {
    const log = tmpLog();
    // Build an entry exactly as the pre-#217 code would have: no identity fields at all.
    const base = { type: "change" as const, summary: "legacy", actor: "old-engineer", seq: 1, ts: "2026-01-01T00:00:00.000Z", prev_hash: GENESIS_HASH };
    const legacy = { ...base, hash: entryHash(base) };
    expect(legacy).not.toHaveProperty("actor_verified");
    writeFileSync(log, `${JSON.stringify(legacy)}\n`);
    // Chain verifies unchanged: canonicalJson omits the absent fields, so the stored hash still matches.
    expect(verifyEntries(readEntries(log))).toEqual({ valid: true, count: 1 });
    // And a new verified entry appends cleanly on top of the legacy head.
    const next = appendEntry(log, event, new Date("2026-10-03T10:00:00Z"), { identity: { verified: true, source: "os_uid" } });
    expect(next.prev_hash).toBe(legacy.hash);
    expect(verifyEntries(readEntries(log))).toEqual({ valid: true, count: 2 });
  });

  it("marks verified, self-declared and legacy entries distinctly in the report", () => {
    const log = tmpLog();
    // Legacy head (no fields), then a self-declared and a verified entry on top.
    const base = { type: "change" as const, summary: "legacy change", actor: "old-engineer", seq: 1, ts: "2026-01-01T00:00:00.000Z", prev_hash: GENESIS_HASH };
    writeFileSync(log, `${JSON.stringify({ ...base, hash: entryHash(base) })}\n`);
    appendEntry(log, { ...event, summary: "self-declared change", actor: "agent" }, new Date("2026-10-03T10:00:00Z"));
    appendEntry(log, { ...event, summary: "verified change", actor: "alice" }, new Date("2026-10-03T10:05:00Z"), {
      identity: { verified: true, source: "os_uid" },
    });
    const report = renderReport(readEntries(log));
    expect(report).toContain("selbst deklariert");
    expect(report).toContain("verifiziert (os_uid)");
    expect(report).toContain("unverifiziert (Altbestand)");
    expect(report).toContain("| Identität |");
  });
});
