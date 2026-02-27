import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DEFAULT_AGENT_ID } from "../routing/session-key.js";
import { expandHomePrefix } from "./home-dir.js";
import { normalizeEnvVarKey } from "./host-env-security.js";
import { requestJsonlSocket } from "./jsonl-socket.js";
export * from "./exec-approvals-analysis.js";
export * from "./exec-approvals-allowlist.js";

export type ExecHost = "sandbox" | "gateway" | "node";
export type ExecSecurity = "deny" | "allowlist" | "full";
export type ExecAsk = "off" | "on-miss" | "always";
export type ExecTrustMode = "off" | "exact";
export type ExecTrustedCommandHost = "gateway" | "node";
export type ExecRuleAction = "allow" | "deny" | "ask";
export type ExecRuleHost = ExecTrustedCommandHost | "*";

export type SystemRunApprovalBindingV1 = {
  version: 1;
  argv: string[];
  cwd: string | null;
  agentId: string | null;
  sessionKey: string | null;
  envHash: string | null;
};

export type SystemRunApprovalPlanV2 = {
  version: 2;
  argv: string[];
  cwd: string | null;
  rawCommand: string | null;
  agentId: string | null;
  sessionKey: string | null;
};

export type ExecApprovalRequestPayload = {
  command: string;
  commandArgv?: string[];
  // Optional UI-safe env key preview for approval prompts.
  envKeys?: string[];
  systemRunBindingV1?: SystemRunApprovalBindingV1 | null;
  systemRunPlanV2?: SystemRunApprovalPlanV2 | null;
  cwd?: string | null;
  nodeId?: string | null;
  host?: string | null;
  security?: string | null;
  ask?: string | null;
  agentId?: string | null;
  resolvedPath?: string | null;
  sessionKey?: string | null;
  turnSourceChannel?: string | null;
  turnSourceTo?: string | null;
  turnSourceAccountId?: string | null;
  turnSourceThreadId?: string | number | null;
};

export type ExecApprovalRequest = {
  id: string;
  request: ExecApprovalRequestPayload;
  createdAtMs: number;
  expiresAtMs: number;
};

export type ExecApprovalResolved = {
  id: string;
  decision: ExecApprovalDecision;
  resolvedBy?: string | null;
  ts: number;
  request?: ExecApprovalRequest["request"];
};

export type ExecApprovalsDefaults = {
  security?: ExecSecurity;
  ask?: ExecAsk;
  askFallback?: ExecSecurity;
  autoAllowSkills?: boolean;
  trustMode?: ExecTrustMode;
};

export type ExecAllowlistEntry = {
  id?: string;
  pattern: string;
  source?: string;
  lastUsedAt?: number;
  lastUsedCommand?: string;
  lastResolvedPath?: string;
};

export type ExecTrustedCommandEntry = {
  id?: string;
  hash: string;
  host?: ExecTrustedCommandHost;
  command?: string;
  cwd?: string | null;
  envHash?: string | null;
  source?: string;
  createdAt?: number;
  lastUsedAt?: number;
  lastUsedCommand?: string;
};

export type ExecRuleEntry = {
  id?: string;
  action: ExecRuleAction;
  pattern: string;
  host?: ExecRuleHost;
  source?: string;
  note?: string;
  createdAt?: number;
  lastMatchedAt?: number;
  lastMatchedCommand?: string;
};

export type ExecMarketplaceInstall = {
  id: string;
  source: string;
  name?: string;
  description?: string;
  agent?: string;
  installedAt: number;
  updatedAt?: number;
  hash?: string;
};

export type ExecApprovalsAgent = ExecApprovalsDefaults & {
  allowlist?: ExecAllowlistEntry[];
  rules?: ExecRuleEntry[];
  trustedCommands?: ExecTrustedCommandEntry[];
};

export type ExecApprovalsFile = {
  version: 1;
  socket?: {
    path?: string;
    token?: string;
  };
  defaults?: ExecApprovalsDefaults;
  agents?: Record<string, ExecApprovalsAgent>;
  marketplace?: {
    installs?: ExecMarketplaceInstall[];
  };
};

export type ExecApprovalsSnapshot = {
  path: string;
  exists: boolean;
  raw: string | null;
  file: ExecApprovalsFile;
  hash: string;
};

export type ExecApprovalsResolved = {
  path: string;
  socketPath: string;
  token: string;
  defaults: Required<ExecApprovalsDefaults>;
  agent: Required<ExecApprovalsDefaults>;
  allowlist: ExecAllowlistEntry[];
  rules: ExecRuleEntry[];
  trustedCommands: ExecTrustedCommandEntry[];
  file: ExecApprovalsFile;
};

// Keep CLI + gateway defaults in sync.
export const DEFAULT_EXEC_APPROVAL_TIMEOUT_MS = 120_000;

const DEFAULT_SECURITY: ExecSecurity = "deny";
const DEFAULT_ASK: ExecAsk = "on-miss";
const DEFAULT_ASK_FALLBACK: ExecSecurity = "deny";
const DEFAULT_AUTO_ALLOW_SKILLS = false;
const DEFAULT_TRUST_MODE: ExecTrustMode = "off";
const DEFAULT_SOCKET = "~/.openclaw/exec-approvals.sock";
const DEFAULT_FILE = "~/.openclaw/exec-approvals.json";

function hashExecApprovalsRaw(raw: string | null): string {
  return crypto
    .createHash("sha256")
    .update(raw ?? "")
    .digest("hex");
}

export function resolveExecApprovalsPath(): string {
  return expandHomePrefix(DEFAULT_FILE);
}

export function resolveExecApprovalsSocketPath(): string {
  return expandHomePrefix(DEFAULT_SOCKET);
}

function normalizeAllowlistPattern(value: string | undefined): string | null {
  const trimmed = value?.trim() ?? "";
  return trimmed ? trimmed.toLowerCase() : null;
}

function normalizeTrustedCommandHash(value: string | undefined): string | null {
  const trimmed = value?.trim().toLowerCase() ?? "";
  if (!trimmed) {
    return null;
  }
  return /^[a-f0-9]{64}$/u.test(trimmed) ? trimmed : null;
}

function normalizeTrustedCommandHost(value: unknown): ExecTrustedCommandHost | null {
  if (value === "gateway" || value === "node") {
    return value;
  }
  return null;
}

function normalizeExecRuleAction(value: unknown): ExecRuleAction | null {
  if (value === "allow" || value === "deny" || value === "ask") {
    return value;
  }
  return null;
}

function normalizeExecRuleHost(value: unknown): ExecRuleHost | null {
  if (value === "*" || value === "gateway" || value === "node") {
    return value;
  }
  return null;
}

function normalizeExecRulePattern(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function buildExecRuleDedupKey(entry: ExecRuleEntry): string | null {
  const action = normalizeExecRuleAction(entry.action);
  const pattern = normalizeExecRulePattern(entry.pattern)?.toLowerCase();
  if (!action || !pattern) {
    return null;
  }
  const host = normalizeExecRuleHost(entry.host) ?? "*";
  return `${action}|${host}|${pattern}`;
}

function normalizeMarketplaceInstallId(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeMarketplaceInstallSource(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function mergeTrustedCommands(
  current: ExecTrustedCommandEntry[] | undefined,
  legacy: ExecTrustedCommandEntry[] | undefined,
): ExecTrustedCommandEntry[] | undefined {
  const merged: ExecTrustedCommandEntry[] = [];
  const seen = new Set<string>();
  const pushEntry = (entry: ExecTrustedCommandEntry) => {
    const hash = normalizeTrustedCommandHash(entry.hash);
    if (!hash || seen.has(hash)) {
      return;
    }
    seen.add(hash);
    merged.push({
      ...entry,
      hash,
      host: normalizeTrustedCommandHost(entry.host) ?? undefined,
    });
  };
  for (const entry of current ?? []) {
    pushEntry(entry);
  }
  for (const entry of legacy ?? []) {
    pushEntry(entry);
  }
  return merged.length > 0 ? merged : undefined;
}

function mergeExecRules(
  current: ExecRuleEntry[] | undefined,
  legacy: ExecRuleEntry[] | undefined,
): ExecRuleEntry[] | undefined {
  const merged: ExecRuleEntry[] = [];
  const seen = new Set<string>();
  const pushEntry = (entry: ExecRuleEntry) => {
    const action = normalizeExecRuleAction(entry.action);
    const pattern = normalizeExecRulePattern(entry.pattern);
    if (!action || !pattern) {
      return;
    }
    const host = normalizeExecRuleHost(entry.host) ?? undefined;
    const normalized: ExecRuleEntry = {
      ...entry,
      action,
      pattern,
      host,
    };
    const key = buildExecRuleDedupKey(normalized);
    if (!key || seen.has(key)) {
      return;
    }
    seen.add(key);
    merged.push(normalized);
  };
  for (const entry of current ?? []) {
    pushEntry(entry);
  }
  for (const entry of legacy ?? []) {
    pushEntry(entry);
  }
  return merged.length > 0 ? merged : undefined;
}

function mergeLegacyAgent(
  current: ExecApprovalsAgent,
  legacy: ExecApprovalsAgent,
): ExecApprovalsAgent {
  const allowlist: ExecAllowlistEntry[] = [];
  const seen = new Set<string>();
  const pushEntry = (entry: ExecAllowlistEntry) => {
    const key = normalizeAllowlistPattern(entry.pattern);
    if (!key || seen.has(key)) {
      return;
    }
    seen.add(key);
    allowlist.push(entry);
  };
  for (const entry of current.allowlist ?? []) {
    pushEntry(entry);
  }
  for (const entry of legacy.allowlist ?? []) {
    pushEntry(entry);
  }

  return {
    security: current.security ?? legacy.security,
    ask: current.ask ?? legacy.ask,
    askFallback: current.askFallback ?? legacy.askFallback,
    autoAllowSkills: current.autoAllowSkills ?? legacy.autoAllowSkills,
    trustMode: current.trustMode ?? legacy.trustMode,
    allowlist: allowlist.length > 0 ? allowlist : undefined,
    rules: mergeExecRules(current.rules, legacy.rules),
    trustedCommands: mergeTrustedCommands(current.trustedCommands, legacy.trustedCommands),
  };
}

function ensureDir(filePath: string) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
}

// Coerce legacy/corrupted allowlists into `ExecAllowlistEntry[]` before we spread
// entries to add ids (spreading strings creates {"0":"l","1":"s",...}).
function coerceAllowlistEntries(allowlist: unknown): ExecAllowlistEntry[] | undefined {
  if (!Array.isArray(allowlist) || allowlist.length === 0) {
    return Array.isArray(allowlist) ? (allowlist as ExecAllowlistEntry[]) : undefined;
  }
  let changed = false;
  const result: ExecAllowlistEntry[] = [];
  for (const item of allowlist) {
    if (typeof item === "string") {
      const trimmed = item.trim();
      if (trimmed) {
        result.push({ pattern: trimmed });
        changed = true;
      } else {
        changed = true; // dropped empty string
      }
    } else if (item && typeof item === "object" && !Array.isArray(item)) {
      const pattern = (item as { pattern?: unknown }).pattern;
      if (typeof pattern === "string" && pattern.trim().length > 0) {
        result.push(item as ExecAllowlistEntry);
      } else {
        changed = true; // dropped invalid entry
      }
    } else {
      changed = true; // dropped invalid entry
    }
  }
  return changed ? (result.length > 0 ? result : undefined) : (allowlist as ExecAllowlistEntry[]);
}

function ensureAllowlistIds(
  allowlist: ExecAllowlistEntry[] | undefined,
): ExecAllowlistEntry[] | undefined {
  if (!Array.isArray(allowlist) || allowlist.length === 0) {
    return allowlist;
  }
  let changed = false;
  const next = allowlist.map((entry) => {
    if (entry.id) {
      return entry;
    }
    changed = true;
    return { ...entry, id: crypto.randomUUID() };
  });
  return changed ? next : allowlist;
}

function coerceExecRuleEntries(rules: unknown): ExecRuleEntry[] | undefined {
  if (!Array.isArray(rules) || rules.length === 0) {
    return Array.isArray(rules) ? (rules as ExecRuleEntry[]) : undefined;
  }
  let changed = false;
  const result: ExecRuleEntry[] = [];
  for (const item of rules) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      changed = true;
      continue;
    }
    const entry = item as ExecRuleEntry;
    const action = normalizeExecRuleAction(entry.action);
    const pattern = normalizeExecRulePattern(entry.pattern);
    if (!action || !pattern) {
      changed = true;
      continue;
    }
    const host = normalizeExecRuleHost(entry.host);
    const next: ExecRuleEntry = {
      ...entry,
      action,
      pattern,
      host: host ?? undefined,
    };
    if (
      next.action !== entry.action ||
      next.pattern !== entry.pattern ||
      next.host !== entry.host
    ) {
      changed = true;
    }
    result.push(next);
  }
  return changed ? (result.length > 0 ? result : undefined) : (rules as ExecRuleEntry[]);
}

function ensureExecRuleIds(rules: ExecRuleEntry[] | undefined): ExecRuleEntry[] | undefined {
  if (!Array.isArray(rules) || rules.length === 0) {
    return rules;
  }
  let changed = false;
  const seen = new Set<string>();
  const next: ExecRuleEntry[] = [];
  for (const entry of rules) {
    const key = buildExecRuleDedupKey(entry);
    if (!key || seen.has(key)) {
      changed = true;
      continue;
    }
    seen.add(key);
    if (entry.id) {
      next.push(entry);
      continue;
    }
    changed = true;
    next.push({ ...entry, id: crypto.randomUUID() });
  }
  return changed ? next : rules;
}

function coerceTrustedCommandEntries(
  trustedCommands: unknown,
): ExecTrustedCommandEntry[] | undefined {
  if (!Array.isArray(trustedCommands) || trustedCommands.length === 0) {
    return Array.isArray(trustedCommands)
      ? (trustedCommands as ExecTrustedCommandEntry[])
      : undefined;
  }
  let changed = false;
  const result: ExecTrustedCommandEntry[] = [];
  for (const item of trustedCommands) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      changed = true;
      continue;
    }
    const entry = item as ExecTrustedCommandEntry;
    const hash = normalizeTrustedCommandHash(entry.hash);
    if (!hash) {
      changed = true;
      continue;
    }
    const host = normalizeTrustedCommandHost(entry.host);
    const next: ExecTrustedCommandEntry = {
      ...entry,
      hash,
      host: host ?? undefined,
    };
    if (next.hash !== entry.hash || next.host !== entry.host) {
      changed = true;
    }
    result.push(next);
  }
  return changed
    ? result.length > 0
      ? result
      : undefined
    : (trustedCommands as ExecTrustedCommandEntry[]);
}

function ensureTrustedCommandIds(
  trustedCommands: ExecTrustedCommandEntry[] | undefined,
): ExecTrustedCommandEntry[] | undefined {
  if (!Array.isArray(trustedCommands) || trustedCommands.length === 0) {
    return trustedCommands;
  }
  let changed = false;
  const seen = new Set<string>();
  const next: ExecTrustedCommandEntry[] = [];
  for (const entry of trustedCommands) {
    const hash = normalizeTrustedCommandHash(entry.hash);
    if (!hash || seen.has(hash)) {
      changed = true;
      continue;
    }
    seen.add(hash);
    if (entry.id) {
      next.push({ ...entry, hash });
      continue;
    }
    changed = true;
    next.push({ ...entry, hash, id: crypto.randomUUID() });
  }
  return changed ? next : trustedCommands;
}

function coerceMarketplaceInstalls(
  installs: unknown,
): ExecMarketplaceInstall[] | undefined {
  if (!Array.isArray(installs) || installs.length === 0) {
    return Array.isArray(installs) ? (installs as ExecMarketplaceInstall[]) : undefined;
  }
  let changed = false;
  const result: ExecMarketplaceInstall[] = [];
  for (const item of installs) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      changed = true;
      continue;
    }
    const entry = item as ExecMarketplaceInstall;
    const id = normalizeMarketplaceInstallId(entry.id);
    const source = normalizeMarketplaceInstallSource(entry.source);
    if (!id || !source) {
      changed = true;
      continue;
    }
    const installedAt =
      typeof entry.installedAt === "number" && Number.isFinite(entry.installedAt)
        ? Math.max(0, Math.floor(entry.installedAt))
        : Date.now();
    if (installedAt !== entry.installedAt) {
      changed = true;
    }
    const next: ExecMarketplaceInstall = {
      ...entry,
      id,
      source,
      installedAt,
    };
    if (next.id !== entry.id || next.source !== entry.source) {
      changed = true;
    }
    result.push(next);
  }
  return changed ? (result.length > 0 ? result : undefined) : (installs as ExecMarketplaceInstall[]);
}

export function normalizeExecApprovals(file: ExecApprovalsFile): ExecApprovalsFile {
  const socketPath = file.socket?.path?.trim();
  const token = file.socket?.token?.trim();
  const agents = { ...file.agents };
  const legacyDefault = agents.default;
  if (legacyDefault) {
    const main = agents[DEFAULT_AGENT_ID];
    agents[DEFAULT_AGENT_ID] = main ? mergeLegacyAgent(main, legacyDefault) : legacyDefault;
    delete agents.default;
  }
  for (const [key, agent] of Object.entries(agents)) {
    const coerced = coerceAllowlistEntries(agent.allowlist);
    const allowlist = ensureAllowlistIds(coerced);
    const coercedRules = coerceExecRuleEntries(agent.rules);
    const rules = ensureExecRuleIds(coercedRules);
    const coercedTrustedCommands = coerceTrustedCommandEntries(agent.trustedCommands);
    const trustedCommands = ensureTrustedCommandIds(coercedTrustedCommands);
    const trustMode =
      agent.trustMode === "exact"
        ? "exact"
        : agent.trustMode === "off"
          ? "off"
          : undefined;
    if (
      allowlist !== agent.allowlist ||
      rules !== agent.rules ||
      trustedCommands !== agent.trustedCommands ||
      trustMode !== agent.trustMode
    ) {
      agents[key] = { ...agent, allowlist, rules, trustedCommands, trustMode };
    }
  }
  const marketplaceInstalls = coerceMarketplaceInstalls(file.marketplace?.installs);
  const normalized: ExecApprovalsFile = {
    version: 1,
    socket: {
      path: socketPath && socketPath.length > 0 ? socketPath : undefined,
      token: token && token.length > 0 ? token : undefined,
    },
    defaults: {
      security: file.defaults?.security,
      ask: file.defaults?.ask,
      askFallback: file.defaults?.askFallback,
      autoAllowSkills: file.defaults?.autoAllowSkills,
      trustMode:
        file.defaults?.trustMode === "exact"
          ? "exact"
          : file.defaults?.trustMode === "off"
            ? "off"
            : undefined,
    },
    agents,
    marketplace:
      marketplaceInstalls && marketplaceInstalls.length > 0
        ? { installs: marketplaceInstalls }
        : undefined,
  };
  return normalized;
}

export function mergeExecApprovalsSocketDefaults(params: {
  normalized: ExecApprovalsFile;
  current?: ExecApprovalsFile;
}): ExecApprovalsFile {
  const currentSocketPath = params.current?.socket?.path?.trim();
  const currentToken = params.current?.socket?.token?.trim();
  const socketPath =
    params.normalized.socket?.path?.trim() ?? currentSocketPath ?? resolveExecApprovalsSocketPath();
  const token = params.normalized.socket?.token?.trim() ?? currentToken ?? "";
  return {
    ...params.normalized,
    socket: {
      path: socketPath,
      token,
    },
  };
}

function generateToken(): string {
  return crypto.randomBytes(24).toString("base64url");
}

export function readExecApprovalsSnapshot(): ExecApprovalsSnapshot {
  const filePath = resolveExecApprovalsPath();
  if (!fs.existsSync(filePath)) {
    const file = normalizeExecApprovals({ version: 1, agents: {} });
    return {
      path: filePath,
      exists: false,
      raw: null,
      file,
      hash: hashExecApprovalsRaw(null),
    };
  }
  const raw = fs.readFileSync(filePath, "utf8");
  let parsed: ExecApprovalsFile | null = null;
  try {
    parsed = JSON.parse(raw) as ExecApprovalsFile;
  } catch {
    parsed = null;
  }
  const file =
    parsed?.version === 1
      ? normalizeExecApprovals(parsed)
      : normalizeExecApprovals({ version: 1, agents: {} });
  return {
    path: filePath,
    exists: true,
    raw,
    file,
    hash: hashExecApprovalsRaw(raw),
  };
}

export function loadExecApprovals(): ExecApprovalsFile {
  const filePath = resolveExecApprovalsPath();
  try {
    if (!fs.existsSync(filePath)) {
      return normalizeExecApprovals({ version: 1, agents: {} });
    }
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw) as ExecApprovalsFile;
    if (parsed?.version !== 1) {
      return normalizeExecApprovals({ version: 1, agents: {} });
    }
    return normalizeExecApprovals(parsed);
  } catch {
    return normalizeExecApprovals({ version: 1, agents: {} });
  }
}

export function saveExecApprovals(file: ExecApprovalsFile) {
  const filePath = resolveExecApprovalsPath();
  ensureDir(filePath);
  fs.writeFileSync(filePath, `${JSON.stringify(file, null, 2)}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // best-effort on platforms without chmod
  }
}

export function ensureExecApprovals(): ExecApprovalsFile {
  const loaded = loadExecApprovals();
  const next = normalizeExecApprovals(loaded);
  const socketPath = next.socket?.path?.trim();
  const token = next.socket?.token?.trim();
  const updated: ExecApprovalsFile = {
    ...next,
    socket: {
      path: socketPath && socketPath.length > 0 ? socketPath : resolveExecApprovalsSocketPath(),
      token: token && token.length > 0 ? token : generateToken(),
    },
  };
  saveExecApprovals(updated);
  return updated;
}

function normalizeSecurity(value: ExecSecurity | undefined, fallback: ExecSecurity): ExecSecurity {
  if (value === "allowlist" || value === "full" || value === "deny") {
    return value;
  }
  return fallback;
}

function normalizeAsk(value: ExecAsk | undefined, fallback: ExecAsk): ExecAsk {
  if (value === "always" || value === "off" || value === "on-miss") {
    return value;
  }
  return fallback;
}

function normalizeTrustMode(
  value: ExecTrustMode | undefined,
  fallback: ExecTrustMode,
): ExecTrustMode {
  if (value === "off" || value === "exact") {
    return value;
  }
  return fallback;
}

export type ExecApprovalsDefaultOverrides = {
  security?: ExecSecurity;
  ask?: ExecAsk;
  askFallback?: ExecSecurity;
  autoAllowSkills?: boolean;
  trustMode?: ExecTrustMode;
};

export function resolveExecApprovals(
  agentId?: string,
  overrides?: ExecApprovalsDefaultOverrides,
): ExecApprovalsResolved {
  const file = ensureExecApprovals();
  return resolveExecApprovalsFromFile({
    file,
    agentId,
    overrides,
    path: resolveExecApprovalsPath(),
    socketPath: expandHomePrefix(file.socket?.path ?? resolveExecApprovalsSocketPath()),
    token: file.socket?.token ?? "",
  });
}

export function resolveExecApprovalsFromFile(params: {
  file: ExecApprovalsFile;
  agentId?: string;
  overrides?: ExecApprovalsDefaultOverrides;
  path?: string;
  socketPath?: string;
  token?: string;
}): ExecApprovalsResolved {
  const file = normalizeExecApprovals(params.file);
  const defaults = file.defaults ?? {};
  const agentKey = params.agentId ?? DEFAULT_AGENT_ID;
  const agent = file.agents?.[agentKey] ?? {};
  const wildcard = file.agents?.["*"] ?? {};
  const fallbackSecurity = params.overrides?.security ?? DEFAULT_SECURITY;
  const fallbackAsk = params.overrides?.ask ?? DEFAULT_ASK;
  const fallbackAskFallback = params.overrides?.askFallback ?? DEFAULT_ASK_FALLBACK;
  const fallbackAutoAllowSkills = params.overrides?.autoAllowSkills ?? DEFAULT_AUTO_ALLOW_SKILLS;
  const fallbackTrustMode = params.overrides?.trustMode ?? DEFAULT_TRUST_MODE;
  const resolvedDefaults: Required<ExecApprovalsDefaults> = {
    security: normalizeSecurity(defaults.security, fallbackSecurity),
    ask: normalizeAsk(defaults.ask, fallbackAsk),
    askFallback: normalizeSecurity(
      defaults.askFallback ?? fallbackAskFallback,
      fallbackAskFallback,
    ),
    autoAllowSkills: Boolean(defaults.autoAllowSkills ?? fallbackAutoAllowSkills),
    trustMode: normalizeTrustMode(defaults.trustMode ?? fallbackTrustMode, fallbackTrustMode),
  };
  const resolvedAgent: Required<ExecApprovalsDefaults> = {
    security: normalizeSecurity(
      agent.security ?? wildcard.security ?? resolvedDefaults.security,
      resolvedDefaults.security,
    ),
    ask: normalizeAsk(agent.ask ?? wildcard.ask ?? resolvedDefaults.ask, resolvedDefaults.ask),
    askFallback: normalizeSecurity(
      agent.askFallback ?? wildcard.askFallback ?? resolvedDefaults.askFallback,
      resolvedDefaults.askFallback,
    ),
    autoAllowSkills: Boolean(
      agent.autoAllowSkills ?? wildcard.autoAllowSkills ?? resolvedDefaults.autoAllowSkills,
    ),
    trustMode: normalizeTrustMode(
      agent.trustMode ?? wildcard.trustMode ?? resolvedDefaults.trustMode,
      resolvedDefaults.trustMode,
    ),
  };
  const allowlist = [
    ...(Array.isArray(wildcard.allowlist) ? wildcard.allowlist : []),
    ...(Array.isArray(agent.allowlist) ? agent.allowlist : []),
  ];
  const rules = [
    ...(Array.isArray(wildcard.rules) ? wildcard.rules : []),
    ...(Array.isArray(agent.rules) ? agent.rules : []),
  ];
  const trustedCommands = mergeTrustedCommands(
    Array.isArray(wildcard.trustedCommands) ? wildcard.trustedCommands : undefined,
    Array.isArray(agent.trustedCommands) ? agent.trustedCommands : undefined,
  ) ?? [];
  return {
    path: params.path ?? resolveExecApprovalsPath(),
    socketPath: expandHomePrefix(
      params.socketPath ?? file.socket?.path ?? resolveExecApprovalsSocketPath(),
    ),
    token: params.token ?? file.socket?.token ?? "",
    defaults: resolvedDefaults,
    agent: resolvedAgent,
    allowlist,
    rules,
    trustedCommands,
    file,
  };
}

export function requiresExecApproval(params: {
  ask: ExecAsk;
  security: ExecSecurity;
  analysisOk: boolean;
  allowlistSatisfied: boolean;
}): boolean {
  return (
    params.ask === "always" ||
    (params.ask === "on-miss" &&
      params.security === "allowlist" &&
      (!params.analysisOk || !params.allowlistSatisfied))
  );
}

function escapeRegexToken(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function globPatternToRegex(pattern: string): RegExp {
  const normalized = pattern.replace(/\\/g, "/");
  let out = "^";
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === "*") {
      out += ".*";
      continue;
    }
    if (ch === "?") {
      out += ".";
      continue;
    }
    out += escapeRegexToken(ch);
  }
  out += "$";
  return new RegExp(out, "i");
}

function matchesExecRulePattern(pattern: string, command: string): boolean {
  const trimmedPattern = normalizeExecRulePattern(pattern);
  const trimmedCommand = command.trim();
  if (!trimmedPattern || !trimmedCommand) {
    return false;
  }
  if (trimmedPattern === "*") {
    return true;
  }
  const regex = globPatternToRegex(trimmedPattern);
  return regex.test(trimmedCommand);
}

function normalizeExecRuleHostForMatch(host: unknown): ExecRuleHost {
  return normalizeExecRuleHost(host) ?? "*";
}

export type ExecRuleMatch = {
  rule: ExecRuleEntry;
  action: ExecRuleAction;
};

export function matchExecRule(params: {
  rules: ExecRuleEntry[];
  host: ExecRuleHost;
  command: string;
}): ExecRuleMatch | null {
  if (!Array.isArray(params.rules) || params.rules.length === 0) {
    return null;
  }
  const command = params.command.trim();
  if (!command) {
    return null;
  }
  for (let idx = params.rules.length - 1; idx >= 0; idx -= 1) {
    const rule = params.rules[idx];
    if (!rule) {
      continue;
    }
    const action = normalizeExecRuleAction(rule.action);
    const pattern = normalizeExecRulePattern(rule.pattern);
    if (!action || !pattern) {
      continue;
    }
    const host = normalizeExecRuleHostForMatch(rule.host);
    if (host !== "*" && host !== params.host) {
      continue;
    }
    if (!matchesExecRulePattern(pattern, command)) {
      continue;
    }
    return { rule, action };
  }
  return null;
}

type NormalizedTrustedEnvEntry = [key: string, value: string];

function normalizeTrustedEnvEntries(
  env?: Record<string, string> | null,
): NormalizedTrustedEnvEntry[] {
  if (!env) {
    return [];
  }
  const entries: NormalizedTrustedEnvEntry[] = [];
  for (const [rawKey, rawValue] of Object.entries(env)) {
    if (typeof rawValue !== "string") {
      continue;
    }
    const key = normalizeEnvVarKey(rawKey, { portable: true });
    if (!key) {
      continue;
    }
    entries.push([key, rawValue]);
  }
  entries.sort((a, b) => a[0].localeCompare(b[0]));
  return entries;
}

function hashTrustedEnvEntries(entries: NormalizedTrustedEnvEntry[]): string | null {
  if (entries.length === 0) {
    return null;
  }
  return crypto.createHash("sha256").update(JSON.stringify(entries)).digest("hex");
}

function normalizeTrustedString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export type ExecTrustedCommandBinding = {
  version: 1;
  host: ExecTrustedCommandHost;
  command: string;
  cwd: string | null;
  agentId: string | null;
  sessionKey: string | null;
  envHash: string | null;
  hash: string;
};

export type ExecTrustedCommandBindingInput = {
  host: ExecTrustedCommandHost;
  command: string;
  cwd?: string | null;
  env?: Record<string, string> | null;
  agentId?: string | null;
  sessionKey?: string | null;
};

export function buildExecTrustedCommandBinding(
  params: ExecTrustedCommandBindingInput,
): ExecTrustedCommandBinding {
  const envEntries = normalizeTrustedEnvEntries(params.env);
  const binding = {
    version: 1 as const,
    host: normalizeTrustedCommandHost(params.host) ?? "gateway",
    command: normalizeTrustedString(params.command) ?? "",
    cwd: normalizeTrustedString(params.cwd) ?? null,
    agentId: normalizeTrustedString(params.agentId) ?? null,
    sessionKey: normalizeTrustedString(params.sessionKey) ?? null,
    envHash: hashTrustedEnvEntries(envEntries),
  };
  const hash = crypto.createHash("sha256").update(JSON.stringify(binding)).digest("hex");
  return { ...binding, hash };
}

function iterTrustedCommandLists(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
): Array<{ key: string; list: ExecTrustedCommandEntry[] }> {
  const agents = approvals.agents ?? {};
  const target = agentId ?? DEFAULT_AGENT_ID;
  const out: Array<{ key: string; list: ExecTrustedCommandEntry[] }> = [];
  const wildcardList = agents["*"]?.trustedCommands;
  if (Array.isArray(wildcardList) && wildcardList.length > 0) {
    out.push({ key: "*", list: wildcardList });
  }
  const targetList = agents[target]?.trustedCommands;
  if (Array.isArray(targetList) && targetList.length > 0) {
    out.push({ key: target, list: targetList });
  }
  return out;
}

export function matchTrustedCommandEntry(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
  params: ExecTrustedCommandBindingInput,
): ExecTrustedCommandEntry | null {
  const binding = buildExecTrustedCommandBinding(params);
  for (const { list } of iterTrustedCommandLists(approvals, agentId)) {
    for (const entry of list) {
      if (normalizeTrustedCommandHash(entry.hash) === binding.hash) {
        return entry;
      }
    }
  }
  return null;
}

export function recordTrustedCommandUse(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
  params: ExecTrustedCommandBindingInput,
): void {
  const binding = buildExecTrustedCommandBinding(params);
  const agents = approvals.agents ?? {};
  let changed = false;
  for (const { key, list } of iterTrustedCommandLists(approvals, agentId)) {
    let localChanged = false;
    const updated = list.map((entry) => {
      if (normalizeTrustedCommandHash(entry.hash) !== binding.hash) {
        return entry;
      }
      localChanged = true;
      return {
        ...entry,
        id: entry.id ?? crypto.randomUUID(),
        lastUsedAt: Date.now(),
        lastUsedCommand: binding.command,
      };
    });
    if (localChanged) {
      changed = true;
      agents[key] = { ...(agents[key] ?? {}), trustedCommands: updated };
    }
  }
  if (!changed) {
    return;
  }
  approvals.agents = agents;
  saveExecApprovals(approvals);
}

export function addTrustedCommandEntry(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
  params: ExecTrustedCommandBindingInput & { source?: string | null },
): ExecTrustedCommandEntry {
  const binding = buildExecTrustedCommandBinding(params);
  const target = agentId ?? DEFAULT_AGENT_ID;
  const agents = approvals.agents ?? {};
  const existing = agents[target] ?? {};
  const trustedCommands = Array.isArray(existing.trustedCommands) ? existing.trustedCommands : [];
  const now = Date.now();
  const existingIdx = trustedCommands.findIndex(
    (entry) => normalizeTrustedCommandHash(entry.hash) === binding.hash,
  );
  let entry: ExecTrustedCommandEntry;
  if (existingIdx >= 0) {
    const current = trustedCommands[existingIdx] as ExecTrustedCommandEntry;
    entry = {
      ...current,
      hash: binding.hash,
      host: binding.host,
      command: binding.command,
      cwd: binding.cwd,
      envHash: binding.envHash,
      source: normalizeTrustedString(params.source) ?? current.source,
      lastUsedAt: now,
      lastUsedCommand: binding.command,
      id: current.id ?? crypto.randomUUID(),
    };
    trustedCommands.splice(existingIdx, 1, entry);
  } else {
    entry = {
      id: crypto.randomUUID(),
      hash: binding.hash,
      host: binding.host,
      command: binding.command,
      cwd: binding.cwd,
      envHash: binding.envHash,
      source: normalizeTrustedString(params.source) ?? undefined,
      createdAt: now,
      lastUsedAt: now,
      lastUsedCommand: binding.command,
    };
    trustedCommands.push(entry);
  }
  agents[target] = { ...existing, trustedCommands };
  approvals.agents = agents;
  saveExecApprovals(approvals);
  return entry;
}

function iterExecRuleLists(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
): Array<{ key: string; list: ExecRuleEntry[] }> {
  const agents = approvals.agents ?? {};
  const target = agentId ?? DEFAULT_AGENT_ID;
  const out: Array<{ key: string; list: ExecRuleEntry[] }> = [];
  const wildcard = agents["*"]?.rules;
  if (Array.isArray(wildcard) && wildcard.length > 0) {
    out.push({ key: "*", list: wildcard });
  }
  const targetRules = agents[target]?.rules;
  if (Array.isArray(targetRules) && targetRules.length > 0) {
    out.push({ key: target, list: targetRules });
  }
  return out;
}

export function recordExecRuleMatch(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
  host: ExecRuleHost,
  command: string,
): void {
  const resolved = resolveExecApprovalsFromFile({ file: approvals, agentId });
  const matched = matchExecRule({
    rules: resolved.rules,
    host,
    command,
  });
  if (!matched) {
    return;
  }
  const targetRule = matched.rule;
  const targetId = targetRule.id;
  const targetKey = buildExecRuleDedupKey(targetRule);
  const agents = approvals.agents ?? {};
  let changed = false;
  for (const { key, list } of iterExecRuleLists(approvals, agentId)) {
    let localChanged = false;
    const updated = list.map((entry) => {
      const sameById = Boolean(targetId && entry.id === targetId);
      const sameByKey =
        !sameById &&
        targetKey !== null &&
        buildExecRuleDedupKey(entry) !== null &&
        buildExecRuleDedupKey(entry) === targetKey;
      if (!sameById && !sameByKey) {
        return entry;
      }
      localChanged = true;
      return {
        ...entry,
        id: entry.id ?? crypto.randomUUID(),
        lastMatchedAt: Date.now(),
        lastMatchedCommand: command,
      };
    });
    if (localChanged) {
      changed = true;
      agents[key] = { ...(agents[key] ?? {}), rules: updated };
    }
  }
  if (!changed) {
    return;
  }
  approvals.agents = agents;
  saveExecApprovals(approvals);
}

export function addExecRuleEntry(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
  params: {
    action: ExecRuleAction;
    pattern: string;
    host?: ExecRuleHost;
    source?: string | null;
    note?: string | null;
  },
): ExecRuleEntry | null {
  const action = normalizeExecRuleAction(params.action);
  const pattern = normalizeExecRulePattern(params.pattern);
  if (!action || !pattern) {
    return null;
  }
  const host = normalizeExecRuleHost(params.host) ?? undefined;
  const target = agentId ?? DEFAULT_AGENT_ID;
  const agents = approvals.agents ?? {};
  const existing = agents[target] ?? {};
  const currentRules = Array.isArray(existing.rules) ? existing.rules : [];
  const now = Date.now();
  const dedupKey = `${action}|${host ?? "*"}|${pattern.toLowerCase()}`;
  const idx = currentRules.findIndex((entry) => buildExecRuleDedupKey(entry) === dedupKey);
  let entry: ExecRuleEntry;
  if (idx >= 0) {
    const current = currentRules[idx] as ExecRuleEntry;
    entry = {
      ...current,
      action,
      pattern,
      host,
      source: normalizeTrustedString(params.source) ?? current.source,
      note: normalizeTrustedString(params.note) ?? current.note,
      id: current.id ?? crypto.randomUUID(),
      lastMatchedAt: current.lastMatchedAt ?? now,
    };
    currentRules.splice(idx, 1, entry);
  } else {
    entry = {
      id: crypto.randomUUID(),
      action,
      pattern,
      host,
      source: normalizeTrustedString(params.source) ?? undefined,
      note: normalizeTrustedString(params.note) ?? undefined,
      createdAt: now,
    };
    currentRules.push(entry);
  }
  agents[target] = { ...existing, rules: currentRules };
  approvals.agents = agents;
  saveExecApprovals(approvals);
  return entry;
}

export function upsertMarketplaceInstall(
  approvals: ExecApprovalsFile,
  install: ExecMarketplaceInstall,
): ExecMarketplaceInstall {
  const id = normalizeMarketplaceInstallId(install.id);
  const source = normalizeMarketplaceInstallSource(install.source);
  if (!id || !source) {
    throw new Error("invalid marketplace install metadata");
  }
  const normalizedInstall: ExecMarketplaceInstall = {
    ...install,
    id,
    source,
    installedAt:
      typeof install.installedAt === "number" && Number.isFinite(install.installedAt)
        ? Math.max(0, Math.floor(install.installedAt))
        : Date.now(),
  };
  const installs = Array.isArray(approvals.marketplace?.installs)
    ? [...(approvals.marketplace?.installs ?? [])]
    : [];
  const idx = installs.findIndex((entry) => entry.id === normalizedInstall.id);
  if (idx >= 0) {
    installs.splice(idx, 1, {
      ...installs[idx],
      ...normalizedInstall,
      installedAt: installs[idx]?.installedAt ?? normalizedInstall.installedAt,
      updatedAt: Date.now(),
    });
  } else {
    installs.push(normalizedInstall);
  }
  approvals.marketplace = installs.length > 0 ? { installs } : undefined;
  saveExecApprovals(approvals);
  return normalizedInstall;
}

export function removeMarketplaceInstall(
  approvals: ExecApprovalsFile,
  installId: string,
): boolean {
  const installs = Array.isArray(approvals.marketplace?.installs)
    ? [...(approvals.marketplace?.installs ?? [])]
    : [];
  const idx = installs.findIndex((entry) => entry.id === installId);
  if (idx < 0) {
    return false;
  }
  installs.splice(idx, 1);
  approvals.marketplace = installs.length > 0 ? { installs } : undefined;
  saveExecApprovals(approvals);
  return true;
}

export function removeEntriesBySourceTag(
  approvals: ExecApprovalsFile,
  sourceTag: string,
  agentId?: string,
): number {
  const tag = sourceTag.trim();
  if (!tag) {
    return 0;
  }
  const agents = approvals.agents ?? {};
  const keys = agentId?.trim() ? [agentId.trim()] : Object.keys(agents);
  let removed = 0;
  let changed = false;
  for (const key of keys) {
    const agent = agents[key];
    if (!agent) {
      continue;
    }
    const allowlist = Array.isArray(agent.allowlist) ? agent.allowlist : [];
    const rules = Array.isArray(agent.rules) ? agent.rules : [];
    const trusted = Array.isArray(agent.trustedCommands) ? agent.trustedCommands : [];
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
    const nextTrusted = trusted.filter((entry) => {
      const keep = (entry.source ?? "").trim() !== tag;
      if (!keep) {
        removed += 1;
      }
      return keep;
    });
    if (
      nextAllowlist.length === allowlist.length &&
      nextRules.length === rules.length &&
      nextTrusted.length === trusted.length
    ) {
      continue;
    }
    changed = true;
    const nextAgent: ExecApprovalsAgent = { ...agent };
    nextAgent.allowlist = nextAllowlist.length > 0 ? nextAllowlist : undefined;
    nextAgent.rules = nextRules.length > 0 ? nextRules : undefined;
    nextAgent.trustedCommands = nextTrusted.length > 0 ? nextTrusted : undefined;
    agents[key] = nextAgent;
  }
  if (changed) {
    approvals.agents = agents;
    saveExecApprovals(approvals);
  }
  return removed;
}

export function recordAllowlistUse(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
  entry: ExecAllowlistEntry,
  command: string,
  resolvedPath?: string,
) {
  const target = agentId ?? DEFAULT_AGENT_ID;
  const agents = approvals.agents ?? {};
  const existing = agents[target] ?? {};
  const allowlist = Array.isArray(existing.allowlist) ? existing.allowlist : [];
  const nextAllowlist = allowlist.map((item) =>
    item.pattern === entry.pattern
      ? {
          ...item,
          id: item.id ?? crypto.randomUUID(),
          lastUsedAt: Date.now(),
          lastUsedCommand: command,
          lastResolvedPath: resolvedPath,
        }
      : item,
  );
  agents[target] = { ...existing, allowlist: nextAllowlist };
  approvals.agents = agents;
  saveExecApprovals(approvals);
}

export function addAllowlistEntry(
  approvals: ExecApprovalsFile,
  agentId: string | undefined,
  pattern: string,
  options?: {
    source?: string | null;
  },
) {
  const target = agentId ?? DEFAULT_AGENT_ID;
  const agents = approvals.agents ?? {};
  const existing = agents[target] ?? {};
  const allowlist = Array.isArray(existing.allowlist) ? existing.allowlist : [];
  const trimmed = pattern.trim();
  if (!trimmed) {
    return;
  }
  const source = normalizeTrustedString(options?.source) ?? undefined;
  if (allowlist.some((entry) => entry.pattern === trimmed && (entry.source ?? undefined) === source)) {
    return;
  }
  allowlist.push({
    id: crypto.randomUUID(),
    pattern: trimmed,
    source,
    lastUsedAt: Date.now(),
  });
  agents[target] = { ...existing, allowlist };
  approvals.agents = agents;
  saveExecApprovals(approvals);
}

export function minSecurity(a: ExecSecurity, b: ExecSecurity): ExecSecurity {
  const order: Record<ExecSecurity, number> = { deny: 0, allowlist: 1, full: 2 };
  return order[a] <= order[b] ? a : b;
}

export function maxAsk(a: ExecAsk, b: ExecAsk): ExecAsk {
  const order: Record<ExecAsk, number> = { off: 0, "on-miss": 1, always: 2 };
  return order[a] >= order[b] ? a : b;
}

export type ExecApprovalDecision = "allow-once" | "allow-always" | "deny";

export async function requestExecApprovalViaSocket(params: {
  socketPath: string;
  token: string;
  request: Record<string, unknown>;
  timeoutMs?: number;
}): Promise<ExecApprovalDecision | null> {
  const { socketPath, token, request } = params;
  if (!socketPath || !token) {
    return null;
  }
  const timeoutMs = params.timeoutMs ?? 15_000;
  const payload = JSON.stringify({
    type: "request",
    token,
    id: crypto.randomUUID(),
    request,
  });

  return await requestJsonlSocket({
    socketPath,
    payload,
    timeoutMs,
    accept: (value) => {
      const msg = value as { type?: string; decision?: ExecApprovalDecision };
      if (msg?.type === "decision" && msg.decision) {
        return msg.decision;
      }
      return undefined;
    },
  });
}
