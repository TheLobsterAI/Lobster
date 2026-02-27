import crypto from "node:crypto";
import {
  buildExecTrustedCommandBinding,
  normalizeExecApprovals,
  type ExecApprovalsAgent,
  type ExecApprovalsDefaults,
  type ExecApprovalsFile,
  type ExecMarketplaceInstall,
  type ExecRuleAction,
  type ExecRuleHost,
  type ExecTrustedCommandHost,
} from "./exec-approvals.js";

export type ExecMarketplacePackRule = {
  action: ExecRuleAction;
  pattern: string;
  host?: ExecRuleHost;
  note?: string;
};

export type ExecMarketplacePackTrustedCommand = {
  host: ExecTrustedCommandHost;
  command: string;
  cwd?: string | null;
  env?: Record<string, string> | null;
  agentId?: string | null;
  sessionKey?: string | null;
};

export type ExecMarketplacePack = {
  version: 1;
  id: string;
  name?: string;
  description?: string;
  defaults?: ExecApprovalsDefaults;
  allowlist?: string[];
  rules?: ExecMarketplacePackRule[];
  trustedCommands?: ExecMarketplacePackTrustedCommand[];
};

type MutableApprovalsFile = ExecApprovalsFile & {
  agents?: Record<string, ExecApprovalsAgent>;
};

function normalizeString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeRuleAction(value: unknown): ExecRuleAction | null {
  if (value === "allow" || value === "deny" || value === "ask") {
    return value;
  }
  return null;
}

function normalizeRuleHost(value: unknown): ExecRuleHost | undefined {
  if (value === "*" || value === "gateway" || value === "node") {
    return value;
  }
  return undefined;
}

function normalizeTrustedHost(value: unknown): ExecTrustedCommandHost | null {
  if (value === "gateway" || value === "node") {
    return value;
  }
  return null;
}

function normalizePackDefaults(value: unknown): ExecApprovalsDefaults | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  const defaults = value as ExecApprovalsDefaults;
  return {
    security:
      defaults.security === "deny" || defaults.security === "allowlist" || defaults.security === "full"
        ? defaults.security
        : undefined,
    ask:
      defaults.ask === "off" || defaults.ask === "on-miss" || defaults.ask === "always"
        ? defaults.ask
        : undefined,
    askFallback:
      defaults.askFallback === "deny" ||
      defaults.askFallback === "allowlist" ||
      defaults.askFallback === "full"
        ? defaults.askFallback
        : undefined,
    autoAllowSkills:
      typeof defaults.autoAllowSkills === "boolean" ? defaults.autoAllowSkills : undefined,
    trustMode:
      defaults.trustMode === "off" || defaults.trustMode === "exact"
        ? defaults.trustMode
        : undefined,
  };
}

function normalizePackAllowlist(value: unknown): string[] | undefined {
  if (!Array.isArray(value) || value.length === 0) {
    return undefined;
  }
  const patterns = value
    .map((entry) => normalizeString(entry))
    .filter((entry): entry is string => Boolean(entry));
  return patterns.length > 0 ? patterns : undefined;
}

function normalizePackRules(value: unknown): ExecMarketplacePackRule[] | undefined {
  if (!Array.isArray(value) || value.length === 0) {
    return undefined;
  }
  const rules: ExecMarketplacePackRule[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      continue;
    }
    const action = normalizeRuleAction((item as { action?: unknown }).action);
    const pattern = normalizeString((item as { pattern?: unknown }).pattern);
    if (!action || !pattern) {
      continue;
    }
    rules.push({
      action,
      pattern,
      host: normalizeRuleHost((item as { host?: unknown }).host),
      note: normalizeString((item as { note?: unknown }).note) ?? undefined,
    });
  }
  return rules.length > 0 ? rules : undefined;
}

function normalizePackTrustedCommands(
  value: unknown,
): ExecMarketplacePackTrustedCommand[] | undefined {
  if (!Array.isArray(value) || value.length === 0) {
    return undefined;
  }
  const trustedCommands: ExecMarketplacePackTrustedCommand[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      continue;
    }
    const host = normalizeTrustedHost((item as { host?: unknown }).host);
    const command = normalizeString((item as { command?: unknown }).command);
    if (!host || !command) {
      continue;
    }
    const envRaw = (item as { env?: unknown }).env;
    let env: Record<string, string> | undefined;
    if (envRaw && typeof envRaw === "object" && !Array.isArray(envRaw)) {
      const nextEnv: Record<string, string> = {};
      for (const [rawKey, rawValue] of Object.entries(envRaw)) {
        const key = normalizeString(rawKey);
        if (!key || typeof rawValue !== "string") {
          continue;
        }
        nextEnv[key] = rawValue;
      }
      env = Object.keys(nextEnv).length > 0 ? nextEnv : undefined;
    }
    trustedCommands.push({
      host,
      command,
      cwd: normalizeString((item as { cwd?: unknown }).cwd),
      env,
      agentId: normalizeString((item as { agentId?: unknown }).agentId),
      sessionKey: normalizeString((item as { sessionKey?: unknown }).sessionKey),
    });
  }
  return trustedCommands.length > 0 ? trustedCommands : undefined;
}

function normalizePackId(value: unknown, fallbackId: string): string {
  const trimmed = normalizeString(value);
  if (!trimmed) {
    return fallbackId;
  }
  return trimmed.replace(/[^a-z0-9._-]+/gi, "-").replace(/-{2,}/g, "-").replace(/^-|-$/g, "");
}

export function buildMarketplacePackFallbackId(source: string, raw: string): string {
  const sourceSeed = normalizeString(source) ?? "pack";
  const digest = crypto.createHash("sha256").update(`${sourceSeed}\n${raw}`).digest("hex");
  return `pack-${digest.slice(0, 12)}`;
}

export function normalizeMarketplacePack(params: {
  source: string;
  raw: unknown;
  rawTextForFallbackId: string;
}): ExecMarketplacePack {
  const value = params.raw;
  const data =
    value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : {};
  const fallbackId = buildMarketplacePackFallbackId(params.source, params.rawTextForFallbackId);
  const id = normalizePackId(data.id, fallbackId);
  return {
    version: 1,
    id,
    name: normalizeString(data.name) ?? undefined,
    description: normalizeString(data.description) ?? undefined,
    defaults: normalizePackDefaults(data.defaults),
    allowlist: normalizePackAllowlist(data.allowlist),
    rules: normalizePackRules(data.rules),
    trustedCommands: normalizePackTrustedCommands(data.trustedCommands),
  };
}

function ensureAgent(file: MutableApprovalsFile, agentId: string): ExecApprovalsAgent {
  const agents = file.agents ?? {};
  const current = agents[agentId] ?? {};
  file.agents = agents;
  return current;
}

function pruneSourceTag(params: {
  file: MutableApprovalsFile;
  sourceTag: string;
  agentId?: string;
}): number {
  const tag = params.sourceTag.trim();
  if (!tag) {
    return 0;
  }
  const agents = params.file.agents ?? {};
  const keys = params.agentId ? [params.agentId] : Object.keys(agents);
  let removed = 0;
  for (const key of keys) {
    const agent = agents[key];
    if (!agent) {
      continue;
    }
    const allowlist = Array.isArray(agent.allowlist) ? agent.allowlist : [];
    const rules = Array.isArray(agent.rules) ? agent.rules : [];
    const trustedCommands = Array.isArray(agent.trustedCommands) ? agent.trustedCommands : [];
    const nextAllowlist = allowlist.filter((entry) => {
      const keep = (entry.source ?? "").trim() !== tag;
      if (!keep) {
        removed += 1;
      }
      return keep;
    });
    const nextRules = rules.filter((entry) => {
      const keep = (entry.source ?? "").trim() !== tag;
      if (!keep) {
        removed += 1;
      }
      return keep;
    });
    const nextTrusted = trustedCommands.filter((entry) => {
      const keep = (entry.source ?? "").trim() !== tag;
      if (!keep) {
        removed += 1;
      }
      return keep;
    });
    agent.allowlist = nextAllowlist.length > 0 ? nextAllowlist : undefined;
    agent.rules = nextRules.length > 0 ? nextRules : undefined;
    agent.trustedCommands = nextTrusted.length > 0 ? nextTrusted : undefined;
    agents[key] = agent;
  }
  params.file.agents = agents;
  return removed;
}

function upsertInstallMetadata(params: {
  file: MutableApprovalsFile;
  install: ExecMarketplaceInstall;
}): void {
  const installs = Array.isArray(params.file.marketplace?.installs)
    ? [...(params.file.marketplace?.installs ?? [])]
    : [];
  const idx = installs.findIndex((entry) => entry.id === params.install.id);
  if (idx >= 0) {
    installs.splice(idx, 1, {
      ...installs[idx],
      ...params.install,
      installedAt: installs[idx]?.installedAt ?? params.install.installedAt,
      updatedAt: Date.now(),
    });
  } else {
    installs.push(params.install);
  }
  params.file.marketplace = installs.length > 0 ? { installs } : undefined;
}

function removeInstallMetadata(file: MutableApprovalsFile, id: string): boolean {
  const installs = Array.isArray(file.marketplace?.installs)
    ? [...(file.marketplace?.installs ?? [])]
    : [];
  const idx = installs.findIndex((entry) => entry.id === id);
  if (idx < 0) {
    return false;
  }
  installs.splice(idx, 1);
  file.marketplace = installs.length > 0 ? { installs } : undefined;
  return true;
}

export function marketplaceSourceTag(packId: string): string {
  return `marketplace:${packId}`;
}

export function applyMarketplacePackToApprovals(params: {
  file: ExecApprovalsFile;
  agentId: string;
  source: string;
  sourceHash: string;
  pack: ExecMarketplacePack;
}): {
  sourceTag: string;
  addedAllowlist: number;
  addedRules: number;
  addedTrustedCommands: number;
} {
  const normalized = normalizeExecApprovals(params.file) as MutableApprovalsFile;
  const sourceTag = marketplaceSourceTag(params.pack.id);
  pruneSourceTag({ file: normalized, sourceTag, agentId: params.agentId });
  const agent = ensureAgent(normalized, params.agentId);

  if (params.pack.defaults) {
    agent.security = agent.security ?? params.pack.defaults.security;
    agent.ask = agent.ask ?? params.pack.defaults.ask;
    agent.askFallback = agent.askFallback ?? params.pack.defaults.askFallback;
    agent.autoAllowSkills = agent.autoAllowSkills ?? params.pack.defaults.autoAllowSkills;
    agent.trustMode = agent.trustMode ?? params.pack.defaults.trustMode;
  }

  const allowlist = Array.isArray(agent.allowlist) ? [...agent.allowlist] : [];
  const rules = Array.isArray(agent.rules) ? [...agent.rules] : [];
  const trustedCommands = Array.isArray(agent.trustedCommands) ? [...agent.trustedCommands] : [];

  let addedAllowlist = 0;
  for (const pattern of params.pack.allowlist ?? []) {
    if (!allowlist.some((entry) => entry.pattern === pattern && entry.source === sourceTag)) {
      allowlist.push({
        id: crypto.randomUUID(),
        pattern,
        source: sourceTag,
        lastUsedAt: Date.now(),
      });
      addedAllowlist += 1;
    }
  }

  let addedRules = 0;
  for (const rule of params.pack.rules ?? []) {
    const dedup = `${rule.action}|${rule.host ?? "*"}|${rule.pattern.toLowerCase()}`;
    const exists = rules.some(
      (entry) =>
        `${entry.action}|${entry.host ?? "*"}|${entry.pattern.toLowerCase()}` === dedup &&
        entry.source === sourceTag,
    );
    if (exists) {
      continue;
    }
    rules.push({
      id: crypto.randomUUID(),
      action: rule.action,
      pattern: rule.pattern,
      host: rule.host,
      note: rule.note,
      source: sourceTag,
      createdAt: Date.now(),
    });
    addedRules += 1;
  }

  let addedTrustedCommands = 0;
  for (const trusted of params.pack.trustedCommands ?? []) {
    const binding = buildExecTrustedCommandBinding({
      host: trusted.host,
      command: trusted.command,
      cwd: trusted.cwd ?? null,
      env: trusted.env ?? null,
      agentId: trusted.agentId ?? null,
      sessionKey: trusted.sessionKey ?? null,
    });
    const idx = trustedCommands.findIndex((entry) => entry.hash === binding.hash);
    if (idx >= 0) {
      trustedCommands[idx] = {
        ...trustedCommands[idx],
        host: binding.host,
        command: binding.command,
        cwd: binding.cwd,
        envHash: binding.envHash,
        source: sourceTag,
      };
      continue;
    }
    trustedCommands.push({
      id: crypto.randomUUID(),
      hash: binding.hash,
      host: binding.host,
      command: binding.command,
      cwd: binding.cwd,
      envHash: binding.envHash,
      source: sourceTag,
      createdAt: Date.now(),
    });
    addedTrustedCommands += 1;
  }

  agent.allowlist = allowlist.length > 0 ? allowlist : undefined;
  agent.rules = rules.length > 0 ? rules : undefined;
  agent.trustedCommands = trustedCommands.length > 0 ? trustedCommands : undefined;
  normalized.agents = { ...(normalized.agents ?? {}), [params.agentId]: agent };

  upsertInstallMetadata({
    file: normalized,
    install: {
      id: params.pack.id,
      source: params.source,
      name: params.pack.name,
      description: params.pack.description,
      agent: params.agentId,
      hash: params.sourceHash,
      installedAt: Date.now(),
    },
  });

  const next = normalizeExecApprovals(normalized);
  params.file.version = 1;
  params.file.socket = next.socket;
  params.file.defaults = next.defaults;
  params.file.agents = next.agents;
  params.file.marketplace = next.marketplace;

  return {
    sourceTag,
    addedAllowlist,
    addedRules,
    addedTrustedCommands,
  };
}

export function removeMarketplacePackFromApprovals(params: {
  file: ExecApprovalsFile;
  packId: string;
  agentId?: string;
}): {
  removedEntries: number;
  removedInstall: boolean;
} {
  const normalized = normalizeExecApprovals(params.file) as MutableApprovalsFile;
  const sourceTag = marketplaceSourceTag(params.packId);
  const removedEntries = pruneSourceTag({
    file: normalized,
    sourceTag,
    agentId: params.agentId,
  });
  const removedInstall = removeInstallMetadata(normalized, params.packId);
  const next = normalizeExecApprovals(normalized);
  params.file.version = 1;
  params.file.socket = next.socket;
  params.file.defaults = next.defaults;
  params.file.agents = next.agents;
  params.file.marketplace = next.marketplace;
  return { removedEntries, removedInstall };
}
