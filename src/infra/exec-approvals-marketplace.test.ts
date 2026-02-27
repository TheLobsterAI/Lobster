import { describe, expect, it } from "vitest";
import {
  applyMarketplacePackToApprovals,
  normalizeMarketplacePack,
  removeMarketplacePackFromApprovals,
} from "./exec-approvals-marketplace.js";
import type { ExecApprovalsFile } from "./exec-approvals.js";

describe("exec approvals marketplace packs", () => {
  it("normalizes malformed marketplace pack payloads", () => {
    const pack = normalizeMarketplacePack({
      source: "https://example.com/core-safe.json",
      rawTextForFallbackId: "{}",
      raw: {
        id: "core-safe",
        allowlist: ["/usr/bin/uname", 123, ""],
        rules: [
          { action: "ask", pattern: "curl *", host: "gateway" },
          { action: "nope", pattern: "*" },
        ],
        trustedCommands: [
          { host: "node", command: "uname -a" },
          { host: "bad", command: "x" },
        ],
      },
    });
    expect(pack.id).toBe("core-safe");
    expect(pack.allowlist).toEqual(["/usr/bin/uname"]);
    expect(pack.rules).toHaveLength(1);
    expect(pack.trustedCommands).toHaveLength(1);
  });

  it("applies and removes a pack from approvals", () => {
    const file: ExecApprovalsFile = { version: 1, agents: {} };
    const pack = normalizeMarketplacePack({
      source: "https://example.com/core-safe.json",
      rawTextForFallbackId: "{}",
      raw: {
        id: "core-safe",
        allowlist: ["/usr/bin/uname"],
        rules: [{ action: "deny", pattern: "rm *", host: "*" }],
      },
    });
    const applied = applyMarketplacePackToApprovals({
      file,
      agentId: "main",
      source: "https://example.com/core-safe.json",
      sourceHash: "abc",
      pack,
    });
    expect(applied.addedAllowlist).toBe(1);
    expect(applied.addedRules).toBe(1);
    expect(file.agents?.main?.allowlist?.[0]?.source).toBe("marketplace:core-safe");
    expect(file.agents?.main?.rules?.[0]?.source).toBe("marketplace:core-safe");
    expect(file.marketplace?.installs?.[0]?.id).toBe("core-safe");

    const removed = removeMarketplacePackFromApprovals({ file, packId: "core-safe" });
    expect(removed.removedEntries).toBeGreaterThan(0);
    expect(file.agents?.main?.allowlist).toBeUndefined();
    expect(file.agents?.main?.rules).toBeUndefined();
  });
});
