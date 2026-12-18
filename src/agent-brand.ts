import { AsyncLocalStorage } from "node:async_hooks";

/** Fallback cursor label when no calling-agent identity is known. */
export const DEFAULT_AGENT_LABEL = "Agent";
/** Maximum length (in Unicode code points) of a sanitised unknown agent label. */
export const MAX_AGENT_LABEL_CHARS = 16;

/** Known harness names -> crisp brand labels. Checked in order against the lower-cased, trimmed name. */
const BRAND_RULES: ReadonlyArray<{ brand: string; test: (n: string) => boolean }> = [
  { brand: "Grok", test: (n) => n.startsWith("grok") || n.includes("grok-bot") || n.includes("grokbot") || n.includes("grok bot") },
  { brand: "Codex", test: (n) => n.includes("codex") },
  { brand: "Cursor", test: (n) => n.startsWith("cursor") },
  { brand: "Claude", test: (n) => n.startsWith("claude") },
  { brand: "Windsurf", test: (n) => n.startsWith("windsurf") || n.startsWith("codeium") },
  { brand: "Copilot", test: (n) => n.startsWith("copilot") || n.startsWith("vscode") || n.startsWith("visual studio code") || n.includes("copilot") },
  { brand: "ChatGPT", test: (n) => n.startsWith("chatgpt") || n.startsWith("openai") },
  { brand: "Gemini", test: (n) => n.startsWith("gemini") || n.startsWith("antigravity") },
  { brand: "Cline", test: (n) => n.startsWith("cline") },
  { brand: "Roo", test: (n) => n.startsWith("roo") },
  { brand: "OpenCode", test: (n) => n.startsWith("opencode") },
  { brand: "Aider", test: (n) => n.startsWith("aider") },
  { brand: "Continue", test: (n) => n.startsWith("continue") },
  { brand: "Zed", test: (n) => n.startsWith("zed") },
  { brand: "Goose", test: (n) => n.startsWith("goose") },
  { brand: "Kiro", test: (n) => n.startsWith("kiro") },
];

/** Strip HTML tags / angle brackets, control & non-printable characters; collapse whitespace; trim. */
export function sanitizeAgentName(raw: string): string {
  return raw
    .replace(/<[^>]*>/g, " ")
    .replace(/[<>]/g, "")
    .replace(/[\p{C}\p{Zl}\p{Zp}]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/** Truncate to at most max Unicode code points (never splits a surrogate pair), trimming trailing space. */
function truncateCodePoints(s: string, max: number): string {
  const cps = Array.from(s);
  return cps.length > max ? cps.slice(0, max).join("").trimEnd() : s;
}

/**
 * Resolve a raw calling-agent name (MCP clientInfo.name, X-Agent-Name header, flag, or param) to a
 * display label: a known brand, a sanitised plain-text name (max 16 chars), or undefined if empty.
 */
export function resolveAgentBrand(raw?: string | null): string | undefined {
  if (typeof raw !== "string") return undefined;
  const clean = sanitizeAgentName(raw);
  if (!clean) return undefined;
  const n = clean.toLowerCase();
  for (const rule of BRAND_RULES) {
    if (rule.test(n)) return rule.brand;
  }
  return truncateCodePoints(clean, MAX_AGENT_LABEL_CHARS) || undefined;
}

export interface AgentLabelSources {
  /** Per-call `agentName` tool parameter. */
  paramName?: string | null;
  /** `X-Agent-Name` request header (HTTP / relay). */
  headerName?: string | null;
  /** MCP `initialize` `clientInfo.name`. */
  clientInfoName?: string | null;
  /** CLI `--agent-name` / env `BCM_AGENT_NAME`. */
  configName?: string | null;
  /** Final fallback (default "Agent"; the configured `--label` when customised). */
  fallback?: string | null;
}

/**
 * Precedence: agentName param > X-Agent-Name header > MCP clientInfo.name > --agent-name / BCM_AGENT_NAME > fallback ("Agent").
 * Each source is resolved independently; empty / fully-stripped sources are skipped.
 */
export function pickAgentLabel(src: AgentLabelSources): string {
  for (const candidate of [src.paramName, src.headerName, src.clientInfoName, src.configName]) {
    const resolved = resolveAgentBrand(candidate);
    if (resolved) return resolved;
  }
  const fb = typeof src.fallback === "string" ? src.fallback.trim() : "";
  return fb || DEFAULT_AGENT_LABEL;
}

/** Per-request agent identity, propagated from the MCP tool handler to cursor rendering. */
export interface AgentCallContext {
  paramName?: string;
  headerName?: string;
  clientInfoName?: string;
  /** Session default set by a previous `launch_browser` `agentName` in the same MCP session. */
  sessionParamName?: string;
}

export const agentCallStore = new AsyncLocalStorage<AgentCallContext>();

/** Read a header value case-insensitively from Node / isomorphic header records. */
export function headerValue(headers: Record<string, unknown> | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  const want = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== want) continue;
    const val = Array.isArray(v) ? v[0] : v;
    return typeof val === "string" ? val : undefined;
  }
  return undefined;
}
