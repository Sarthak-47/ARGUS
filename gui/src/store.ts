// The app's state. Everything shown comes from the Argus engine: over Tauri in
// the desktop app, or from a report.json in public/ when the interface is run
// in a browser for development. Nothing here is scripted or simulated.

import { create } from "zustand";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { AGENTS, LAYER_NAME, OPTIONAL_AGENT, RUN_ORDER, shortAgent, type Depth } from "./data";
import {
  mapAgent, mapHistory, mapReport, severityRank, shortTarget,
  type AgentRun, type Comparison, type Finding, type HistoryEntry, type Layer, type Report, type SourceRef, type Status,
} from "./adapter";
import type { Severity } from "./theme";

export type Screen = "overview" | "scan" | "live" | "findings" | "code" | "settings";
export const SCREENS: Screen[] = ["overview", "scan", "live", "findings", "code", "settings"];

export interface LiveHit { id: string; title: string; severity: Severity; proven: boolean; reach: "app" | "source" | null; endpoint: string; source: SourceRef | null }
export interface LiveAgent { name: string; state: "waiting" | "running" | "done" | "skipped" | "failed"; requests: number; hits: LiveHit[]; note: string }
export interface FeedLine { at: number; text: string; strong: boolean }
export interface Live {
  startedAt: number;
  target: string;
  /** reading: only the code. attacking: only a running app. both: one after the other. */
  mode: "reading" | "attacking" | "both";
  stage: "starting" | "reading" | "weighing" | "attacking" | "finishing";
  layers: Layer[];
  /** The layer being read now. */
  now: string | null;
  doing: string;
  found: Record<string, number>;
  weighed: { done: number; total: number } | null;
  /** The code behind the app is at hand, so a proven attack can be followed into it. */
  traceable: boolean;
  url: string;
  agents: LiveAgent[];
  feed: FeedLine[];
}

export interface Snippet { file: string; start: number; lines: string[] }
export interface Patch { finding: string; file: string; diff: string; before: string[]; after: string[]; line: number; explanation: string;
  /** What the engine saw when it tried the change on a private copy. */
  check?: { state: "closes" | "open" | "unproven"; label: string; text: string; more_to_do?: boolean } | null }
export type PatchState =
  | { state: "none" } | { state: "writing" } | { state: "ready"; patch: Patch } | { state: "closing"; patch: Patch }
  | { state: "closed"; patch: Patch } | { state: "failed"; message: string };
/** A test for the project's own suite that fails if a closed hole comes back. */
export interface ProofTest { finding: string; test: string; text: string; proof: string; run: string; needs: string }
export type ProofState =
  | { state: "none" } | { state: "writing" } | { state: "ready" | "saving" | "saved"; test: ProofTest } | { state: "failed"; message: string };

interface State {
  screen: Screen;
  desktop: boolean;
  /** Set once the saved report has been looked for, so the first screen doesn't flash "empty". */
  loaded: boolean;

  report: Report | null;
  history: HistoryEntry[];
  comparison: Comparison | null;
  selected: string | null;

  /* new scan */
  kind: "repo" | "app";
  attack: boolean;
  target: string;
  url: string;
  depth: Depth;
  agents: Record<string, boolean>;

  /* a run in progress */
  running: boolean;
  stopping: boolean;
  live: Live | null;
  runError: string | null;

  /* findings */
  changeError: string | null;
  exported: { path?: string; error?: string; busy?: boolean } | null;

  /* code */
  snippet: Snippet | null;
  snippetError: string | null;
  patch: PatchState;
  proof: ProofState;

  /* settings */
  status: Status | null;
  statusBusy: boolean;
  settingsError: string | null;
  engine: "unknown" | "ok" | "missing";
  cliPath: string | null;

  go: (s: Screen) => void;
  select: (id: string | null) => void;
  setKind: (k: "repo" | "app") => void;
  set: (p: Partial<Pick<State, "attack" | "target" | "url" | "depth">>) => void;
  toggleAgent: (name: string) => void;

  boot: () => Promise<void>;
  run: (authorized: string | null) => Promise<void>;
  stop: () => Promise<void>;
  setFindingState: (id: string, state: "open" | "ignored" | "reviewing", reason?: string) => Promise<boolean>;
  exportReport: (format: string) => Promise<void>;
  loadSnippet: (f: Finding) => Promise<void>;
  writePatch: (f: Finding) => Promise<void>;
  applyPatch: () => Promise<void>;
  undoPatch: () => Promise<void>;
  writeTest: () => Promise<void>;
  saveTest: () => Promise<void>;
  loadStatus: () => Promise<void>;
  setProvider: (id: string) => Promise<void>;
  setModel: (name: string) => Promise<void>;
  saveKey: (provider: string, key: string) => Promise<boolean>;
  setAiLimit: (dollars: number | null) => Promise<void>;
  setDefaultDepth: (d: Depth) => void;
  setCliPath: (path: string) => Promise<boolean>;
  clearCliPath: () => Promise<void>;
}

const lines = (e: unknown): string => String(e).replace(/^Error:\s*/, "").split("\n").map((l) => l.trim()).filter(Boolean).slice(-2).join(" ");
const DEPTH_KEY = "argus.depth";
const savedDepth = (): Depth => { try { const d = localStorage.getItem(DEPTH_KEY); return d === "quick" || d === "deep" ? d : "standard"; } catch { return "standard"; } };

/** What the operator has to confirm before an attack: the host, or the repository
 *  Argus will start itself. The desktop shell checks it against the real target. */
export function attackSubject(s: Pick<State, "kind" | "attack" | "target" | "url">): string {
  if (s.kind === "repo" && !s.attack) return "";
  const url = s.url.trim();
  if (!url) return s.kind === "repo" ? s.target.trim() : "";
  try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : `http://${url}`).host || url; } catch { return url; }
}

/** Everything the core draws comes from here: the finding the user is on, or the heaviest one. */
export const currentFinding = (s: Pick<State, "report" | "selected">): Finding | null =>
  s.report?.findings.find((f) => f.id === s.selected) ?? s.report?.findings[0] ?? null;

export const useStore = create<State>((set, get) => ({
  screen: "overview", desktop: isTauri(), loaded: false,
  report: null, history: [], comparison: null, selected: null,
  kind: "repo", attack: false, target: "", url: "", depth: savedDepth(),
  agents: Object.fromEntries(AGENTS.map((n) => [n, n !== OPTIONAL_AGENT])),
  running: false, stopping: false, live: null, runError: null,
  changeError: null, exported: null,
  snippet: null, snippetError: null, patch: { state: "none" }, proof: { state: "none" },
  status: null, statusBusy: false, settingsError: null, engine: "unknown", cliPath: null,

  go: (screen) => {
    set({ screen, exported: null, changeError: null });
    if (location.hash !== `#/${screen}`) location.hash = `/${screen}`;
  },
  select: (selected) => set({ selected, changeError: null }),
  setKind: (kind) => set({ kind, attack: kind === "app", runError: null }),
  set: (p) => set({ ...p, runError: null }),
  toggleAgent: (name) => { if (name !== "ReconBot") set((s) => ({ agents: { ...s.agents, [name]: !s.agents[name] } })); },

  boot: async () => {
    if (!isTauri()) {
      try {
        const r = await fetch("report.json", { cache: "no-store" });
        if (r.ok) set({ report: mapReport(await r.json()) });
      } catch { /* no report to show */ }
      set({ loaded: true });
      return;
    }
    const quiet = async (f: () => Promise<void>) => { try { await f(); } catch { /* the screen says what is missing */ } };
    await Promise.all([
      quiet(async () => { const j = await invoke<string>("read_last_report"); if (j && !get().report) set({ report: mapReport(JSON.parse(j)) }); }).then(() => set({ loaded: true })),
      quiet(async () => { const j = JSON.parse(await invoke<string>("read_scan_history", { limit: 50 })); if (Array.isArray(j)) set({ history: mapHistory(j) }); }),
      quiet(async () => { const c = JSON.parse(await invoke<string>("read_scan_comparison")); if (Array.isArray(c?.new_findings)) set({ comparison: c }); }),
      quiet(async () => set({ engine: (await invoke<boolean>("check_argus_available")) ? "ok" : "missing" })),
      quiet(async () => set({ cliPath: (await invoke<string | null>("get_argus_path")) ?? null })),
      get().loadStatus(),
    ]);
  },

  run: async (authorized) => {
    const s = get(), target = s.target.trim(), url = s.url.trim();
    if (s.running || !isTauri()) return;
    const mode = s.kind === "app" ? "attack" : s.attack ? "audit" : "scan";
    const started = Date.now();
    set({
      running: true, stopping: false, runError: null, exported: null,
      live: {
        startedAt: started, target: mode === "attack" ? url : target, mode: mode === "scan" ? "reading" : mode === "attack" ? "attacking" : "both",
        stage: "starting", layers: [], now: null, doing: "Starting the engine", found: {}, weighed: null, traceable: false, url, agents: [], feed: [],
      },
    });
    get().go("live");
    try {
      const chosen = RUN_ORDER.filter((n) => s.agents[n]), usual = RUN_ORDER.every((n) => s.agents[n] === (n !== OPTIONAL_AGENT));
      const json = await invoke<string>("run_audit", {
        target: mode === "attack" ? url : target, mode,
        agents: mode === "scan" || usual ? undefined : chosen.join(","),
        url: mode === "scan" ? undefined : url || undefined,
        depth: mode === "attack" ? undefined : s.depth,
        authorizedHost: mode === "scan" ? undefined : authorized ?? undefined,
      });
      const report = mapReport(JSON.parse(json));
      set({ report, selected: null, running: false, stopping: false, patch: { state: "none" }, proof: { state: "none" }, snippet: null });
      // Stay where the user is unless they were watching: then show what came of it.
      if (get().screen === "live") get().go(report.findings.length ? "findings" : "overview");
      invoke<string>("read_scan_history", { limit: 50 }).then((j) => { const h = JSON.parse(j); if (Array.isArray(h)) set({ history: mapHistory(h) }); }).catch(() => {});
      invoke<string>("read_scan_comparison").then((j) => { const c = JSON.parse(j); if (Array.isArray(c?.new_findings)) set({ comparison: c }); }).catch(() => {});
    } catch (e) {
      const stopped = String(e).includes("Scan canceled");
      set({ running: false, stopping: false, live: null, runError: stopped ? null : lines(e) });
      if (get().screen === "live") get().go("scan");
    }
  },

  stop: async () => {
    if (!get().running) return;
    set({ stopping: true });
    try { await invoke("cancel_audit"); } catch { set({ stopping: false }); }
  },

  setFindingState: async (id, state, reason = "") => {
    if (!isTauri()) return false;
    set({ changeError: null });
    try {
      await invoke("suppress_finding", { search: id, status: state, reason });
      set((s) => ({ report: s.report && { ...s.report, findings: s.report.findings.map((f) => (f.id === id ? { ...f, state } : f)) } }));
      return true;
    } catch (e) {
      set({ changeError: lines(e) || "Argus couldn’t save that." });
      return false;
    }
  },

  exportReport: async (format) => {
    if (!isTauri()) return set({ exported: { error: "Exporting works in the desktop app." } });
    set({ exported: { busy: true } });
    try {
      set({ exported: { path: await invoke<string>("export_report", { fmt: format }) } });
    } catch (e) { set({ exported: { error: lines(e) } }); }
  },

  loadSnippet: async (f) => {
    const at = codePlace(f), root = get().report?.target;
    set({ snippet: null, snippetError: null });
    if (get().patch.state !== "none" && patchOf(get().patch)?.finding !== f.id) set({ patch: { state: "none" }, proof: { state: "none" } });
    if (!at || !root) return;
    if (!isTauri()) return set({ snippetError: "Reading files works in the desktop app." });
    if (/^(https?:|git@)/i.test(root)) return set({ snippetError: "This was read from a remote repository, so there is no local file to open." });
    try {
      const [start, text] = await invoke<[number, string[]]>("read_source_snippet", { root, file: at.file, line: at.line, context: 20 });
      if (currentFinding(get())?.id === f.id) set({ snippet: { file: at.file, start, lines: text } });
    } catch (e) { set({ snippetError: lines(e) }); }
  },

  writePatch: async (f) => {
    set({ patch: { state: "writing" } });
    try {
      const p = JSON.parse(await invoke<string>("write_patch", { finding: f.id })) as Patch;
      if (currentFinding(get())?.id === f.id) set({ patch: { state: "ready", patch: p } });
    } catch (e) { if (currentFinding(get())?.id === f.id) set({ patch: { state: "failed", message: lines(e) } }); }
  },
  applyPatch: async () => {
    const p = get().patch;
    if (p.state !== "ready") return;
    set({ patch: { state: "closing", patch: p.patch } });
    try { await invoke("apply_patch", { finding: p.patch.finding }); set({ patch: { state: "closed", patch: p.patch }, proof: { state: "none" } }); }
    catch (e) { set({ patch: { state: "failed", message: lines(e) } }); }
  },
  undoPatch: async () => {
    const p = get().patch;
    if (p.state !== "closed") return;
    try { await invoke("undo_patch"); set({ patch: { state: "ready", patch: p.patch }, proof: { state: "none" } }); }
    catch (e) { set({ patch: { state: "failed", message: lines(e) } }); }
  },

  writeTest: async () => {
    const p = get().patch;
    if (p.state !== "closed") return;
    const still = () => { const q = get().patch; return q.state === "closed" && q.patch === p.patch; };
    set({ proof: { state: "writing" } });
    try {
      const test = JSON.parse(await invoke<string>("write_test", { finding: p.patch.finding })) as ProofTest;
      if (still()) set({ proof: { state: "ready", test } });
    } catch (e) { if (still()) set({ proof: { state: "failed", message: lines(e) } }); }
  },
  saveTest: async () => {
    const t = get().proof;
    if (t.state !== "ready") return;
    set({ proof: { state: "saving", test: t.test } });
    try { await invoke("save_test", { finding: t.test.finding }); set({ proof: { state: "saved", test: t.test } }); }
    catch (e) { set({ proof: { state: "failed", message: lines(e) } }); }
  },

  loadStatus: async () => {
    if (!isTauri()) return;
    set({ statusBusy: true });
    try { set({ status: JSON.parse(await invoke<string>("read_status")) as Status, statusBusy: false }); }
    catch (e) { set({ statusBusy: false, settingsError: lines(e) }); }
  },
  setProvider: async (id) => {
    set((s) => ({ settingsError: null, status: s.status && { ...s.status, preferred_provider: id, resolved_provider: null } }));
    if (!isTauri()) return;
    try { await invoke("set_provider", { name: id }); await get().loadStatus(); } catch (e) { set({ settingsError: lines(e) }); }
  },
  setModel: async (name) => {
    if (!isTauri()) return;
    set({ settingsError: null, statusBusy: true });
    try { await invoke("set_local_model", { name }); await get().loadStatus(); } catch (e) { set({ settingsError: lines(e), statusBusy: false }); }
  },
  setAiLimit: async (dollars) => {
    if (!isTauri()) return;
    set({ settingsError: null, statusBusy: true });
    try { await invoke("set_ai_limit", { amount: dollars === null ? "none" : String(dollars) }); await get().loadStatus(); }
    catch (e) { set({ settingsError: lines(e), statusBusy: false }); }
  },
  saveKey: async (provider, key) => {
    if (!isTauri() || !key.trim()) return false;
    set({ settingsError: null, statusBusy: true });
    try { await invoke("save_provider_key", { name: provider, key: key.trim() }); await get().loadStatus(); return true; }
    catch (e) { set({ settingsError: lines(e), statusBusy: false }); return false; }
  },
  setDefaultDepth: (depth) => { try { localStorage.setItem(DEPTH_KEY, depth); } catch { /* not remembered */ } set({ depth }); },
  setCliPath: async (path) => {
    if (!isTauri()) return false;
    set({ settingsError: null });
    try {
      await invoke("set_argus_path", { path });
      set({ cliPath: path, engine: "ok" });
      await get().boot();
      return true;
    } catch (e) { set({ settingsError: lines(e) }); return false; }
  },
  clearCliPath: async () => {
    if (!isTauri()) return;
    try { await invoke("clear_argus_path"); set({ cliPath: null }); await get().boot(); } catch (e) { set({ settingsError: lines(e) }); }
  },
}));

export const patchOf = (p: PatchState): Patch | null => ("patch" in p ? p.patch : null);

/** The place in the code a finding points at: its own line, or where the attack came in. */
export function codePlace(f: Finding): { file: string; line: number } | null {
  if (f.file && f.line) return { file: f.file, line: f.line };
  return f.source ? { file: f.source.file, line: f.source.line } : null;
}

/* ---- the engine's event stream ---- */

interface EngineEvent {
  agent: string; text: string; kind?: string;
  layers?: { id: string; name: string; count: number; unit: string; reached?: boolean }[]; layer?: string; found?: Record<string, number>;
  done?: number; total?: number; url?: string; traceable?: boolean; agents?: string[]; requests?: number;
  id?: string; title?: string; severity?: Severity; confirmed?: boolean; endpoint?: string; reach?: "app" | "source" | null; source?: SourceRef | null;
  status?: string; findings?: number; seconds?: number; notes?: string[]; addresses?: number;
}

const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

/** What one event changes. Pure, so a recorded run can be replayed through it. */
export function step(l: Live, e: EngineEvent, at: number): Live {
  const say = (text: string, strong = false): FeedLine[] => [...l.feed.slice(-59), { at, text, strong }];
  const agent = (f: (a: LiveAgent) => LiveAgent) => l.agents.map((a) => (a.name === e.agent ? f(a) : a));
  const toLayers = () => (e.layers ?? []).map((x): Layer => ({ id: x.id, name: LAYER_NAME[x.id] ?? x.name, count: x.count, unit: x.unit, reached: !!x.reached }));
  switch (e.kind) {
    case "layers": {
      const layers = toLayers();
      return { ...l, layers, stage: l.stage === "starting" ? "reading" : l.stage, feed: say(layers.map((x) => (x.count ? count(x.count, x.unit) : x.name)).join(", ")) };
    }
    case "stage": {
      const doing = e.text.replace(/[….]+$/, ""), found = { ...l.found, ...e.found };
      if (e.layer === "ai") return { ...l, stage: "weighing", now: null, doing, found, feed: say(doing) };
      const known = l.layers.some((x) => x.id === e.layer);
      // A check for something this project doesn't have finishes at once: not worth a line.
      return { ...l, stage: "reading", now: known ? e.layer! : null, doing: known ? doing : l.doing, found, feed: known ? say(doing) : l.feed };
    }
    case "progress": return { ...l, stage: "weighing", weighed: { done: e.done ?? 0, total: e.total ?? 0 } };
    case "attack": return { ...l, stage: "attacking", now: null, url: e.url ?? l.url, traceable: !!e.traceable, layers: toLayers(), feed: say(`Attacking ${e.url ?? "the app"}`) };
    case "plan": return { ...l, stage: "attacking", agents: (e.agents ?? []).map((name) => ({ name, state: "waiting", requests: 0, hits: [], note: "" })) };
    case "agent-start": return { ...l, agents: agent((a) => ({ ...a, state: "running" })) };
    case "requests": return { ...l, agents: agent((a) => ({ ...a, requests: e.requests ?? a.requests })) };
    case "finding": {
      const reach = e.reach ?? null, hit: LiveHit = { id: e.id ?? "", title: e.title ?? e.text, severity: e.severity ?? "INFO", proven: !!reach, reach, endpoint: e.endpoint ?? "", source: e.source ?? null };
      const who = shortAgent(e.agent);
      return { ...l, agents: agent((a) => ({ ...a, hits: [...a.hits, hit] })), feed: say(reach ? `${who} got in: ${hit.title}` : `${who} suspects ${hit.title}`, !!reach) };
    }
    case "agent-finish": {
      const r: AgentRun = mapAgent(e.agent, { status: e.status ?? "complete", requests: e.requests ?? 0, findings: e.findings ?? 0, seconds: e.seconds ?? 0, notes: e.notes });
      const who = shortAgent(e.agent), hits = l.agents.find((a) => a.name === e.agent)?.hits.length ?? 0;
      const text = r.status === "error" ? `${who} failed: ${r.note}` : e.agent === "ReconBot" ? `Recon mapped ${count(e.addresses ?? 0, "address", "addresses")}` : r.status === "skipped" ? `${who} sat out` : hits ? "" : `${who} found nothing`;
      return { ...l, agents: agent((a) => ({ ...a, state: r.status === "error" ? "failed" : r.status === "skipped" ? "skipped" : "done", requests: r.requests, note: r.note })), feed: text ? say(text) : l.feed };
    }
    case "done": return { ...l, stage: "finishing", layers: toLayers(), feed: say("Writing the report") };
    default: return l;
  }
}

/** The best an agent did: proven before suspected, then the most serious. */
export const bestHit = (a: LiveAgent): LiveHit | null =>
  [...a.hits].sort((x, y) => Number(!x.reach) - Number(!y.reach) || Number(x.reach !== "source") - Number(y.reach !== "source") || severityRank(x.severity) - severityRank(y.severity))[0] ?? null;

/** The last attack, rebuilt from its saved report, so the screen has it after a restart too. */
export function pastAttack(r: Report): Live | null {
  if (!r.agents.length) return null;
  const agents = r.agents.map((a): LiveAgent => ({
    name: a.agent, requests: a.requests, note: a.note, state: a.status === "error" ? "failed" : a.status === "skipped" ? "skipped" : "done",
    hits: r.findings.filter((f) => f.attack && f.by === a.agent).map((f) => ({ id: f.id, title: f.title, severity: f.severity, proven: !!f.reach, reach: f.reach, endpoint: f.endpoint, source: f.source })),
  }));
  const found: Record<string, number> = {};
  r.findings.forEach((f) => { found[f.layer] = (found[f.layer] ?? 0) + 1; });
  // Newest first is how a feed reads, so what got in goes last here.
  const weight = (a: LiveAgent) => { const b = bestHit(a); return b?.reach ? 2 : b ? 1 : 0; };
  const feed = agents.filter((a) => a.state !== "skipped").sort((a, b) => weight(a) - weight(b)).map((a): FeedLine => {
    const b = bestHit(a), who = shortAgent(a.name);
    return { at: -1, strong: !!b?.reach, text: b ? (b.reach ? `${who} got in: ${b.title}` : `${who} suspects ${b.title}`) : `${who} found nothing` };
  });
  return {
    startedAt: 0, target: r.target, mode: r.phase === "attack" ? "attacking" : "both", stage: "finishing", layers: r.layers, now: null, doing: "", found, weighed: null,
    traceable: r.phase === "audit" && r.layers.some((l) => l.id === "source"), url: shortTarget(r.target), agents, feed,
  };
}

if (isTauri()) {
  void listen<string>("argus://event", (m) => {
    let e: EngineEvent;
    try { e = JSON.parse(m.payload); } catch { return; }
    useStore.setState((s) => (s.live ? { live: step(s.live, e, (Date.now() - s.live.startedAt) / 1000) } : s));
  });
}
