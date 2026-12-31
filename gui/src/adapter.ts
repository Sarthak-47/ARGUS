// Maps the engine's JSON (ScanResult.to_dict, `argus status`, `argus compare`)
// into what the screens show. Nothing is made up here: a field the engine
// didn't send stays empty.

import type { Severity } from "./theme";
import { LAYER_NAME, LAYER_ORDER } from "./data";

export type LayerId = string;

export interface Layer {
  id: LayerId;
  name: string;
  /** How much of it there was to look at, and in what unit ("package"). */
  count: number;
  unit: string;
  reached: boolean;
}

/** Where an attack came in through the source code. */
export interface SourceRef {
  file: string;
  line: number;
  /** flagged: a rule had already marked this line. handler: the function that serves the
   *  address. only-match: the one line in the project that fits. */
  how: "flagged" | "handler" | "only-match" | string;
  route?: string;
  /** The finding that marks the same line, if reading the code found it too. */
  finding?: string;
}

export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  layer: LayerId;
  /** How deep a proven attack got. null: nothing was proven. */
  reach: "app" | "source" | null;
  /** A suspicion for a person to look at: nothing proved it. */
  check: boolean;
  /** An agent found it by attacking, rather than Argus reading it. */
  attack: boolean;
  /** The agent or check that found it. */
  by: string;
  cvss: number | null;
  description: string;
  impact: string;
  evidence: string;
  request: string;
  response: string;
  curl: string;
  fix: string;
  endpoint: string;
  file: string;
  line: number | null;
  source: SourceRef | null;
  /** The attack that proved something reading the code had already found. */
  provenBy: string | null;
  cwe: string;
  standards: string[];
  /** For an attack chain: how many findings it combines. */
  chainOf: number;
  aiDismissed: { reason: string; from: string } | null;
  aiRefused: string;
  /** Set by the user: "ignored" or "reviewing". */
  state: "open" | "ignored" | "reviewing";
}

export interface AgentRun {
  agent: string;
  status: "complete" | "error" | "skipped";
  requests: number;
  findings: number;
  seconds: number;
  note: string;
}

export interface Report {
  target: string;
  /** Last part of the target: the folder, repository or host. */
  name: string;
  phase: "scan" | "attack" | "audit";
  risk: number;
  band: string;
  layers: Layer[];
  findings: Finding[];
  agents: AgentRun[];
  provider: string | null;
  /** About what a paid model cost, in dollars. */
  aiCost: number | null;
  finishedAt: number | null;
  seconds: number;
  /** Steps that failed or were skipped. A report with any is partial. */
  errors: string[];
}

/* ---- the engine's own shapes, as far as the app reads them ---- */
export interface EngineFinding {
  id?: string; title: string; severity: string; detector?: string; description?: string;
  file?: string | null; line?: number | null; endpoint?: string | null;
  evidence?: string; exploit?: string; fix?: string; cvss?: number | null; cwe?: string | null;
  confirmed?: boolean; confidence?: string; worth_checking?: boolean; layer?: string; reach?: string | null;
  poc?: { curl?: string; request?: string; response?: string } | null;
  compliance?: { asvs?: string; pci_dss?: string } | null;
  metadata?: {
    source?: SourceRef; proven_by?: string; lifecycle_status?: string;
    chain_of?: unknown[]; llm_dismissed?: boolean; llm_dismiss_reason?: string; original_severity?: string;
    llm_dismissal_refused?: boolean; llm_dismissal_refused_reason?: string;
  } | null;
}
export interface EngineReport {
  target: string; phase: string; risk_score: number; risk_band: string; findings: EngineFinding[];
  layers?: { id: string; name: string; count: number; unit: string; reached?: boolean }[];
  agents?: { agent: string; status: string; requests: number; findings: number; seconds: number; notes?: string[] }[];
  llm_provider?: string | null; ai_cost?: { usd: number } | null; started_at?: number | null; finished_at?: number | null; errors?: string[];
}

const AGENT_OF: Record<string, string> = {
  injector: "Injector", sstiprober: "SSTIProber", authbreaker: "AuthBreaker", reconbot: "ReconBot",
  crawlerbot: "CrawlerBot", xsshunter: "XSSHunter", ssrfprober: "SSRFProber", headerpoker: "HeaderPoker",
  csrfhunter: "CSRFHunter", fileattacker: "FileAttacker", fuzzer: "Fuzzer", racecondition: "RaceCondition",
  graphqlagent: "GraphQLAgent", websocketagent: "WebSocketAgent", idorhunter: "IDORHunter",
  mcpsecurity: "MCPSecurityAgent", mcpsecurityagent: "MCPSecurityAgent",
  promptinjection: "PromptInjectionAgent", promptinjectionagent: "PromptInjectionAgent",
  businesslogic: "BusinessLogicAgent", businesslogicagent: "BusinessLogicAgent",
  domxss: "DomXSSHunter", domxsshunter: "DomXSSHunter", authztester: "AuthzTester",
  dataexposure: "DataExposure", dataexposureagent: "DataExposure",
};
const CHECK_OF: [RegExp, string][] = [
  [/^chain/, "Attack chain"], [/^data-rules/, "Access rule check"], [/^api-routes/, "Route check"], [/^iac/, "Container check"], [/^cicd/, "Pipeline check"], [/^supplychain/, "Supply chain check"],
  [/^secrets?|^history/, "Secret check"], [/^ai-directives|^directives/, "Hidden instruction check"], [/^semgrep/, "Semgrep"],
  [/^rule/, "Code rule"], [/^npm|^pip|^osv|^deps|^cargo|^go/, "Dependency check"], [/^license/, "Licence check"],
  [/^model/, "Model file check"], [/^llm|^deep/, "Model review"], [/^image/, "Image check"], [/^malware|^registry|^package/, "Package check"],
];
function foundBy(detector: string): { name: string; agent: boolean } {
  const d = detector.toLowerCase(), agent = AGENT_OF[d.split(":")[0]];
  if (agent) return { name: agent, agent: true };
  return { name: CHECK_OF.find(([re]) => re.test(d))?.[1] ?? "Code check", agent: false };
}

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const severity = (s: string): Severity => { const up = (s || "").toUpperCase(); return (SEVERITIES.includes(up) ? up : "INFO") as Severity; };
export const severityRank = (s: Severity): number => SEVERITIES.indexOf(s);
const WORDS: Record<Severity, string> = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", INFO: "Note" };
export const severityWord = (s: Severity): string => WORDS[s];

/** The last meaningful part of a path, repository address or URL. */
export function shortTarget(target: string): string {
  const t = target.trim().replace(/[\\/]+$/, "");
  try { if (/^https?:\/\//i.test(t)) { const u = new URL(t); return u.pathname.length > 1 ? u.pathname.split("/").pop()!.replace(/\.git$/, "") : u.host; } } catch { /* not a URL after all */ }
  return t.split(/[\\/]/).pop()?.replace(/\.git$/, "") || t;
}

/** Path of an address, without the host every row would repeat. */
export function shortAddress(endpoint: string): string {
  const m = endpoint.match(/^(?:([A-Z]+)\s+)?https?:\/\/[^/\s]+(\/?.*)$/);
  return m ? `${m[1] ? m[1] + " " : ""}${m[2] || "/"}` : endpoint;
}

/** Drop the headers any client sends, so a pasted command shows only what matters. */
export function shortCurl(curl: string): string {
  return curl
    .replace(/ -H '(?:host|accept|accept-encoding|connection|user-agent|content-length): [^']*'/gi, "")
    .replace(/ -X GET(?= )/, "");
}
function shortRequest(req: string): string {
  return req.split("\n").filter((l) => !/^(?:host|accept|accept-encoding|connection|user-agent|content-length):/i.test(l)).join("\n").trim();
}

export function mapFinding(f: EngineFinding, i: number): Finding {
  const m = f.metadata ?? {}, by = foundBy(f.detector ?? ""), reach = f.reach === "app" || f.reach === "source" ? f.reach : f.reach === undefined && f.confirmed && f.endpoint ? "app" : null;
  const state = m.lifecycle_status === "ignored" || m.lifecycle_status === "reviewing" ? m.lifecycle_status : "open";
  return {
    id: f.id || `f${i}`, severity: severity(f.severity), title: f.title.trim(),
    layer: f.layer ?? (f.endpoint && !f.file ? "app" : "source"), reach, attack: by.agent || (!!f.endpoint && !f.file), by: by.name,
    // Reports saved before 1.7 don't say, so work it out the same way the engine does.
    check: f.worth_checking ?? (!f.confirmed && !m.proven_by && (f.confidence === "low" || f.layer === "app" || (!!f.endpoint && !f.file))),
    cvss: f.cvss ?? null, description: (f.description ?? "").trim(), impact: (f.exploit ?? "").trim(), evidence: (f.evidence ?? "").trim(),
    request: shortRequest(f.poc?.request ?? ""), response: (f.poc?.response ?? "").trim(), curl: f.poc?.curl ?? "", fix: (f.fix ?? "").trim(),
    endpoint: f.endpoint ?? "", file: f.file ?? "", line: f.line ?? null, source: m.source ?? null, provenBy: m.proven_by ?? null,
    cwe: f.cwe ?? "", standards: [f.compliance?.asvs, f.compliance?.pci_dss].filter((x): x is string => !!x),
    chainOf: (f.detector ?? "").startsWith("chain:") ? m.chain_of?.length ?? 0 : 0,
    aiDismissed: m.llm_dismissed ? { reason: m.llm_dismiss_reason ?? "", from: m.original_severity ?? "" } : null,
    aiRefused: m.llm_dismissal_refused ? m.llm_dismissal_refused_reason || "The code nearby contains text aimed at AI reviewers, so Argus kept this finding." : "",
    state,
  };
}

/** Attacks that got in first, then the most serious. What needs a look comes after what is known. */
export function byWeight(a: Finding, b: Finding): number {
  const closed = (f: Finding) => (f.state === "ignored" || f.aiDismissed ? 1 : 0), depth = (f: Finding) => (f.reach === "source" ? 0 : f.reach === "app" ? 1 : 2);
  return closed(a) - closed(b) || Number(a.check) - Number(b.check) || Number(!a.reach) - Number(!b.reach) || severityRank(a.severity) - severityRank(b.severity) || depth(a) - depth(b) || (b.cvss ?? 0) - (a.cvss ?? 0);
}

export function mapReport(j: EngineReport): Report {
  const findings = (j.findings ?? []).map(mapFinding).sort(byWeight);
  let layers: Layer[] = (j.layers ?? []).map((l) => ({ id: l.id, name: LAYER_NAME[l.id] ?? l.name, count: l.count, unit: l.unit, reached: !!l.reached }));
  if (!layers.length) {
    // An older engine doesn't list its layers: use the ones it found something in.
    layers = LAYER_ORDER.filter((id) => findings.some((f) => f.layer === id)).map((id) => ({ id, name: LAYER_NAME[id], count: 0, unit: "", reached: false }));
  }
  return {
    target: j.target, name: shortTarget(j.target), phase: j.phase === "attack" || j.phase === "audit" ? j.phase : "scan",
    risk: j.risk_score ?? 0, band: (j.risk_band ?? "").toLowerCase(), layers, findings,
    agents: (j.agents ?? []).map((a) => mapAgent(a.agent, a)),
    provider: j.llm_provider ?? null, aiCost: j.ai_cost?.usd ?? null, finishedAt: j.finished_at ?? null,
    seconds: j.started_at && j.finished_at ? Math.max(0, j.finished_at - j.started_at) : 0,
    errors: (j.errors ?? []).filter((e) => typeof e === "string" && e.trim() !== ""),
  };
}

export function mapAgent(agent: string, a: { status: string; requests: number; findings: number; seconds: number; notes?: string[] }): AgentRun {
  const note = (a.notes?.[0] ?? "").trim(), skipped = a.status === "skipped" || (a.requests === 0 && a.findings === 0);
  return {
    agent, status: a.status === "error" ? "error" : skipped ? "skipped" : "complete",
    requests: a.requests ?? 0, findings: a.findings ?? 0, seconds: a.seconds ?? 0,
    note: plainNote(note),
  };
}

/** Why an agent sent nothing, in plain words. Unknown notes are shown as they are. */
function plainNote(note: string): string {
  if (/second identity|--auth-b/i.test(note)) return "Needs two test accounts to compare";
  if (/no llm provider/i.test(note)) return "Needs a model to reason with";
  const missing = note.match(/^no (.+?) endpoints?(?:\(s\))?(?: found| detected| discovered)?$/i);
  if (missing) return `No ${missing[1]} address in this app`;
  const s = note.replace(/^skipped\s*[—:-]*\s*/i, "").replace(/\s+—\s+/g, ", ");
  return s ? s[0].toUpperCase() + s.slice(1) : "";
}

/** "$2", "$0.50" or, for amounts under a cent, "under $0.01". */
export const dollars = (n: number): string => (n > 0 && n < 0.01 ? "under $0.01" : `$${Number.isInteger(n) ? n : n.toFixed(2)}`);

export interface HistoryEntry { target: string; phase: string; finishedAt: number | null; risk: number; band: string }
export const mapHistory = (j: { target: string; phase: string; finished_at: number | null; risk_score: number; risk_band: string }[]): HistoryEntry[] =>
  j.map((e) => ({ target: e.target, phase: e.phase, finishedAt: e.finished_at, risk: e.risk_score, band: e.risk_band }));

export interface ComparedFinding { title: string; severity: string; file: string | null; line: number | null; endpoint: string | null }
export interface Comparison { old_target: string | null; new_target: string; new_findings: ComparedFinding[]; fixed_findings: ComparedFinding[]; unchanged_count: number }
/** Whether a finding is one the last scan of the same target didn't have. */
export const isNew = (f: Finding, c: Comparison | null): boolean =>
  !!c && c.old_target === c.new_target && c.new_findings.some((n) => n.title === f.title && (n.file ?? "") === f.file && (n.line ?? null) === f.line && (n.endpoint ?? "") === f.endpoint);

export interface Status {
  resolved_provider: string | null; preferred_provider: string; model: string | null; available: boolean;
  /** The most a paid model may cost per run, in dollars. null is no limit; missing on an older engine. */
  ai_limit?: number | null;
  gpu: { vendor: string; name: string; vram_gb: number; detected: boolean };
  recommended_model: string | null; local_models: string[];
  scan_defaults: { depth: string }; report_defaults: { output_dir: string; format: string };
  agent_count: number; unavailable_agents?: string[];
}
