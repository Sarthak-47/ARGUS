// Findings: the list, and one finding laid across the layers it touches. Each
// slab runs into its own slice of the core. Layers it has nothing to do with
// fold to a strip, so any number of them fits.

import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { coreModel, CopyButton, Glyph, plural, Seg, useWidth, word } from "../parts";
import { codePlace, currentFinding, useStore } from "../store";
import { isNew, severityWord, shortAddress, shortCurl, type Finding, type Report } from "../adapter";
import { invoke } from "@tauri-apps/api/core";
import { getStage } from "../scene/stage";
import { tintCss } from "../scene/gl";

type Filter = "all" | "in" | "read" | "check" | "new";
const PER_PAGE = 11;
const HOW: Record<string, string> = {
  flagged: "Reading the code had already marked this line. The attack proved it.",
  handler: "This is the function that answers that address.",
  "only-match": "This is the only line in the project that fits what the attack did.",
};
/** The group a finding is listed under. Known problems come first and need no heading. */
const group = (f: Finding) => (f.state === "ignored" ? "Dismissed" : f.check ? "Worth checking" : "");
const closed = (f: Finding) => f.state === "ignored" || !!f.aiDismissed;

export function Findings() {
  const report = useStore((s) => s.report), go = useStore((s) => s.go);
  const w = useWidth(), none = !report || !report.findings.length;
  useLayoutEffect(() => {
    if (!none) return;
    const s = getStage(), ex = w - 1440;
    s.onFrame = null;
    s.core.setModel({ layers: report?.layers.length ? report.layers.map((l) => l.id) : ["app", "source", "deps", "container", "tools"], marks: [] });
    s.show("core"); s.core.gaps(0.1); s.core.dims(() => 0);
    s.fade({ left: 520 + 0.15 * ex, right: 0 });
    s.pose({ x: 960 + 0.6 * ex, y: 470, z: 1.12, el: 24, yaw: 0, sw: 1, st: 0 });
  }, [none, w, report]);
  if (none) return (
    <div className="empty">
      <h1>{report ? "Nothing found." : "No findings yet."}</h1>
      <p>{report ? `Argus went through ${report.name} and has nothing to show for it. ${report.errors.length ? `Not everything ran, though: ${report.errors[0]}` : ""}` : "Everything a scan turns up is listed here, with the proof, the line of code and the fix."}</p>
      <button className="go" onClick={() => go("scan")}>{report ? "New scan" : "Start your first scan"}</button>
    </div>
  );
  return <List r={report} />;
}

function List({ r }: { r: Report }) {
  const w = useWidth(), ex = w - 1440, n = r.layers.length, select = useStore((s) => s.select), comparison = useStore((s) => s.comparison);
  const [filter, setFilter] = useState<Filter>("all");
  const groups = useMemo(() => {
    const all = r.findings, got = all.filter((f) => f.reach);
    return { all, in: got, read: all.filter((f) => !f.reach && !f.check), check: all.filter((f) => f.check), new: all.filter((f) => isNew(f, comparison)) } as Record<Filter, Finding[]>;
  }, [r, comparison]);
  const options = ([["all", "All"], ["in", "Got in"], ["read", "In files"], ["check", "To check"], ["new", "New"]] as [Filter, string][])
    .filter(([id]) => id === "all" || (groups[id].length > 0 && groups[id].length < groups.all.length)).map(([id, name]) => ({ id, name: `${name} ${groups[id].length}` }));
  const active = options.some((o) => o.id === filter) ? filter : "all", list = groups[active];
  const chosen = useStore(currentFinding), f = chosen && list.includes(chosen) ? chosen : list[0], at = list.indexOf(f);
  const page = Math.floor(at / PER_PAGE), pages = Math.ceil(list.length / PER_PAGE), shown = list.slice(page * PER_PAGE, (page + 1) * PER_PAGE);

  /* arrow keys walk the list */
  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if ((e.target as HTMLElement).matches("input,textarea") || document.querySelector("dialog[open]")) return;
      const d = e.key === "ArrowDown" || e.key === "j" ? 1 : e.key === "ArrowUp" || e.key === "k" ? -1 : 0;
      if (!d) return;
      e.preventDefault();
      select(list[(at + d + list.length) % list.length].id);
    };
    addEventListener("keydown", k);
    return () => removeEventListener("keydown", k);
  }, [list, at, select]);

  const layer = r.layers.findIndex((l) => l.id === f.layer), source = r.layers.findIndex((l) => l.id === "source"), deep = f.reach === "source" && source >= 0 ? source : layer;
  const involved = useCallback((k: number) => k === layer || (f.attack && k <= deep), [layer, deep, f.attack]);
  const model = useMemo(() => coreModel({ ...r, findings: [f, ...r.findings.filter((q) => q !== f)].map((q) => (q === f ? { ...q, state: "open", aiDismissed: null } : q)) }), [r, f]);

  useLayoutEffect(() => {
    const s = getStage();
    s.onFrame = null;
    s.core.setModel(model); s.core.prog.clear(); s.core.fallback = 0; s.core.prog.set(f.id, 1); s.core.select(f.id);
    s.core.gaps(n > 1 ? Math.min(1.12, 3.05 / (n - 1)) : 0); s.core.dims((k) => (involved(k) ? 0 : 0.8));
    s.show("core");
    s.fade({ left: 925 + 0.6 * ex, right: -90, top: 134 });
    s.pose({ x: 1216 + 0.8 * ex, y: 548, z: 0.88 + ex * 0.0001, el: 15, yaw: 0, sw: 0, st: f.attack ? 1 : 0 });
    return () => { s.core.fallback = 1; s.core.prog.clear(); };
  }, [model, f, n, ex, involved]);

  /* each slab pours into its own slice, so the panels and the core read as one object */
  const slabs = useRef<HTMLDivElement>(null), [joins, setJoins] = useState<{ d: string; k: number; on: boolean }[]>([]);
  useLayoutEffect(() => {
    const box = slabs.current!, draw = () => {
      const core = getStage().core;
      core.settled(() => {
        const x0 = box.offsetLeft + box.offsetWidth - 2, u = core.unit(), cx = core.T.x;
        setJoins([...box.children].map((el, k) => {
          const e = el as HTMLElement, on = !e.classList.contains("no"), inset = on ? 0 : 1, y0 = box.offsetTop + e.offsetTop + inset, y1 = box.offsetTop + e.offsetTop + e.offsetHeight - inset;
          const end = k === 0 || k === n - 1, half = core.thick(k) * (end ? 0.257 : 0.38) * u, lean = n > 1 && end ? core.thick(k) * 0.08 * u * (k === 0 ? 1 : -1) : 0, m = core.mid(k) + lean, x1 = cx - Math.min(1.9, core.width(k)) * u, q = (x1 - x0) * 0.55;
          const a = m - half, b = m + half, top = `M${x0} ${y0}C${x0 + q} ${y0} ${x1 - q} ${a} ${x1} ${a}`, back = `${x1} ${b}C${x1 - q} ${b} ${x0 + q} ${y1} ${x0} ${y1}`;
          return { k, on, d: on ? `${top}H${cx}V${b}L${back}Z` : `${top}M${back}` };
        }));
      });
    };
    draw();
    const o = new ResizeObserver(draw);
    [...box.children].forEach((c) => o.observe(c));
    return () => o.disconnect();
  }, [f, n, ex, model]);

  return (
    <>
      <div className="L">
        <h1>{`${word(r.findings.length)} ${r.findings.length === 1 ? "finding" : "findings"} in ${r.name}`}</h1>
        {options.length > 1 && <Seg label="Filter" value={active} options={options} onPick={(v) => { setFilter(v); if (!groups[v].includes(f)) select(groups[v][0].id); }} />}
        <div className="fl-list">
          {shown.map((q, i) => {
            const k = r.layers.findIndex((l) => l.id === q.layer), g = group(q), head = g && active !== "check" && (i === 0 || group(shown[i - 1]) !== g);
            return (
              <Fragment key={q.id}>
              {head && <h2 className="gh">{g} <span>{list.filter((o) => group(o) === g).length}</span></h2>}
              <button className={`fr${closed(q) ? " gone" : ""}`} aria-pressed={q === f} onClick={() => select(q.id)} title={q.title}>
                <Glyph n={n} from={q.attack ? 0 : k} to={q.reach === "source" ? source : k} proven={!!q.reach} />
                <span><b>{q.title}</b><i><code>{where(q)}</code><em>{severityWord(q.severity)}{q.cvss != null && ` ${q.cvss}`}</em></i></span>
              </button>
              </Fragment>
            );
          })}
        </div>
        <div className="under">
          {pages > 1 && <div className="pages"><button aria-label="Earlier findings" disabled={page === 0} onClick={() => select(list[(page - 1) * PER_PAGE].id)}><Arrow back /></button><span>{page * PER_PAGE + 1} to {Math.min(list.length, (page + 1) * PER_PAGE)} of {list.length}</span><button aria-label="Later findings" disabled={page === pages - 1} onClick={() => select(list[(page + 1) * PER_PAGE].id)}><Arrow /></button></div>}
          <Export />
        </div>
      </div>
      <Head f={f} r={r} />
      <svg className="joins" aria-hidden="true">{joins.map((j) => <path key={j.k} d={j.d} style={j.on ? { fill: tintCss(j.k, n).background } : { fill: "none", stroke: "var(--line)", strokeWidth: 2 }} />)}</svg>
      <Slabs key={`${f.id}${w}`} f={f} r={r} on={involved} refer={slabs} />
    </>
  );
}

const Arrow = ({ back }: { back?: boolean }) => <svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" style={back ? { transform: "scaleX(-1)" } : undefined}><path d="M6 3l5 5-5 5" /></svg>;

function where(f: Finding): string {
  const c = codePlace(f);
  if (f.attack && f.endpoint) return shortAddress(f.endpoint);
  return c ? `${c.file.split("/").pop()}:${c.line}` : f.file || shortAddress(f.endpoint) || f.by;
}

function Export() {
  const state = useStore((s) => s.exported), save = useStore((s) => s.exportReport), [open, setOpen] = useState(false);
  if (state?.path) return <p className="small" role="status">Saved to <code title={state.path}>{state.path.split(/[\\/]/).slice(-2).join("/")}</code></p>;
  if (state?.error) return <p className="warn" role="alert">{state.error}</p>;
  if (!open) return <button className="alt" disabled={state?.busy} onClick={() => setOpen(true)}>Export report</button>;
  return <div className="kinds" role="group" aria-label="Export as">{[["html", "Web page"], ["markdown", "Markdown"], ["sarif", "SARIF"], ["json", "JSON"]].map(([id, name], i) => <button key={id} autoFocus={i === 0} disabled={state?.busy} onClick={() => void save(id).then(() => setOpen(false))}>{name}</button>)}</div>;
}

function Head({ f, r }: { f: Finding; r: Report }) {
  const s = useStore(), [asking, setAsking] = useState(false), [why, setWhy] = useState("");
  useEffect(() => { setAsking(false); setWhy(""); }, [f.id]);
  const how = f.chainOf ? `Combines ${f.chainOf} findings` : f.reach ? `Proven by ${f.by}` : f.check ? `Worth checking: ${f.by} couldn’t prove it` : `Found by reading`;
  const again = () => {
    const url = r.phase === "attack" ? r.target : f.endpoint.match(/https?:\/\/[^/\s]+/)?.[0] ?? "";
    s.setKind(r.phase === "attack" ? "app" : "repo");
    s.set(r.phase === "attack" ? { url } : { target: r.target, url, attack: f.attack });
    s.go("scan");
  };
  const mark = async (state: "ignored" | "reviewing") => { if (await s.setFindingState(f.id, state, why.trim())) setAsking(false); };
  return (
    <div className="hd">
      <Title text={f.title} />
      <p>{[`${severityWord(f.severity)}${f.cvss != null ? ` ${f.cvss}` : ""}`, how, [f.cwe, ...f.standards].filter(Boolean).join(", ")].filter(Boolean).join(". ")}{f.state === "reviewing" && ". Being looked into"}</p>
      <div className="ha">
        {s.desktop && (f.state === "ignored" ? <button className="alt" onClick={() => void s.setFindingState(f.id, "open")}>Bring back</button> : <button className="alt" aria-expanded={asking} onClick={() => setAsking(!asking)}>Dismiss</button>)}
        <button className="go" disabled={s.running} onClick={again}>{f.attack ? "Attack again" : "Scan again"}</button>
        {asking && (
          <form className="ask" onSubmit={(e) => { e.preventDefault(); void mark("ignored"); }}>
            <label htmlFor="why">Why? It’s kept with the finding.</label>
            <input id="why" className="inp" value={why} autoFocus placeholder="Optional" onChange={(e) => setWhy(e.target.value)} onKeyDown={(e) => { if (e.key === "Escape") setAsking(false); }} />
            <div><button className="go" type="submit">Dismiss it</button>{f.state !== "reviewing" && <button className="lk" type="button" onClick={() => void mark("reviewing")}>I’m looking into it</button>}</div>
          </form>
        )}
      </div>
      {s.changeError && <p className="warn" role="alert">{s.changeError}</p>}
    </div>
  );
}

/** One line, whatever its length: the letters narrow first, then shrink a little. */
function Title({ text }: { text: string }) {
  const ref = useRef<HTMLHeadingElement>(null), w = useWidth();
  useLayoutEffect(() => {
    const e = ref.current!;
    e.style.fontStretch = ""; e.style.fontSize = "";
    for (let s = 120; e.scrollWidth > e.clientWidth && s >= 70; s -= 6) e.style.fontStretch = `${s}%`;
    if (e.scrollWidth > e.clientWidth) e.style.fontSize = "21px";
  }, [text, w]);
  return <h2 ref={ref} title={text}>{text}</h2>;
}

/** The lines around a problem, read from the project itself. */
function useAround(f: Finding, r: Report, wanted: boolean): { start: number; lines: string[] } | null {
  const desktop = useStore((s) => s.desktop), [got, setGot] = useState<{ start: number; lines: string[] } | null>(null);
  useEffect(() => {
    if (!wanted || !desktop || !f.file || !f.line) return;
    let live = true;
    invoke<[number, string[]]>("read_source_snippet", { root: r.target, file: f.file, line: f.line, context: 5 }).then(([start, lines]) => { if (live) setGot({ start, lines }); }, () => { /* the evidence the scan kept is shown instead */ });
    return () => { live = false; };
  }, [f, r, wanted, desktop]);
  return got;
}

/** Text cut to a number of lines. The slab offers the rest once anything is cut. */
function Clip({ text, lines, mono }: { text: string; lines: number; mono?: boolean }) {
  const style = { WebkitLineClamp: lines } as const;
  return mono ? <code className="clip" style={style}>{text}</code> : <span className="clip" style={style}>{text}</span>;
}

/** Lines each kind of text may take. Every step down makes the slabs shorter. */
const ROOM = [{ p: 6, code: 5, fix: 7, near: 5 }, { p: 5, code: 4, fix: 5, near: 3 }, { p: 4, code: 3, fix: 4, near: 2 }, { p: 3, code: 2, fix: 3, near: 1 }, { p: 2, code: 2, fix: 3, near: 1 }, { p: 2, code: 2, fix: 2, near: 1 }, { p: 2, code: 1, fix: 2, near: 0 }, { p: 1, code: 1, fix: 1, near: 0 }];

/** All slabs of one finding, trimmed until they fit the stage. */
function Slabs({ f, r, on, refer }: { f: Finding; r: Report; on: (k: number) => boolean; refer: React.RefObject<HTMLDivElement | null> }) {
  const n = r.layers.length, [step, setStep] = useState(0);
  useLayoutEffect(() => { const e = refer.current!; if (e.scrollHeight > e.clientHeight + 1 && step < ROOM.length - 1) setStep(step + 1); });
  useEffect(() => { let live = true; if (document.fonts.status !== "loaded") void document.fonts.ready.then(() => { if (live) setStep(0); }); return () => { live = false; }; }, []);
  return <div className={`drs${n > 5 ? " tight" : ""}`} ref={refer}>{r.layers.map((l, k) => <Slab key={l.id} f={f} r={r} k={k} n={n} on={on(k)} room={ROOM[step]} />)}</div>;
}

type Part = { name: string; text: string; mono?: boolean };

function Slab({ f, r, k, n, on, room }: { f: Finding; r: Report; k: number; n: number; on: boolean; room: (typeof ROOM)[number] }) {
  const l = r.layers[k], select = useStore((s) => s.select), go = useStore((s) => s.go), [all, setAll] = useState(false), [cut, setCut] = useState(false), ref = useRef<HTMLElement>(null), around = useAround(f, r, on && !f.attack);
  useLayoutEffect(() => { const c = ref.current; if (c) setCut([...c.querySelectorAll(".clip")].some((e) => e.scrollHeight > e.clientHeight + 2)); }, [f, room]);
  if (!on) {
    let note = f.attack && !f.reach && l.id === "source" ? "Not reached" : "Not involved";
    if (f.attack && f.reach === "app" && l.id === "source") note = "Couldn’t be followed to a line";
    if (l.id === "app" && !f.attack) note = f.provenBy ? "" : "Not attacked";
    return <section className="dr no"><header><h3>{l.name}</h3>{note ? <span>{note}</span> : <button className="lk" onClick={() => select(f.provenBy!)}>An attack got in through this</button>}</header></section>;
  }
  const near = around && f.line ? around.lines.map((text, i) => ({ n: around.start + i, text })).filter((x) => Math.abs(x.n - f.line!) <= room.near) : [];
  const app = f.attack && l.id === "app", place = codePlace(f), requests = r.agents.find((a) => a.agent === f.by)?.requests;
  const same = f.description.replace(/\.$/, "") === f.title, twin = f.source?.finding ? r.findings.find((q) => q.id === f.source!.finding) : null;
  const aside = f.aiDismissed ? `The model set this aside${f.aiDismissed.from ? ` (it was ${f.aiDismissed.from.toLowerCase()})` : ""}. ${f.aiDismissed.reason}` : f.aiRefused ? `The model wanted to set this aside, and Argus refused. ${f.aiRefused}` : "";
  const about = app ? [f.description, f.source ? "" : f.impact].filter(Boolean).join(" ")
    : f.attack ? `${HOW[f.source?.how ?? ""] ?? "This is where it came in."} ${f.impact}` : [same ? "" : f.description, f.impact].filter(Boolean).join(" ");
  const parts: Part[] = (app ? [
    { name: "Sent", text: f.request || f.endpoint, mono: true }, { name: f.reach ? "Proof" : "Seen", text: f.evidence, mono: true },
    { name: "Came back", text: f.source ? "" : f.response, mono: true }, { name: "To fix it", text: f.source ? "" : f.fix },
  ] : [{ name: "Now", text: f.attack ? twin?.evidence ?? "" : near.length ? "" : f.evidence, mono: true }, { name: "To fix it", text: f.fix }]).filter((p) => p.text);
  const curl = app ? f.curl : "";
  return (
    <section className="dr" style={tintCss(k, n)} ref={ref}>
      <header>
        <h3>{l.name}</h3>{cut && <button className="lk" onClick={() => setAll(true)}>Show all of it</button>}
        <span title={place?.file}>{app ? `${f.by}${requests ? `, ${plural(requests, "request")}` : ""}` : place ? `${short(place.file)}:${place.line}` : f.file || f.by}</span>
      </header>
      {aside && <p><Clip text={aside} lines={Math.min(3, room.p)} /></p>}
      {about && <p><Clip text={about} lines={room.p} /></p>}
      {near.length > 0 && <div className="near">{near.map((x) => <div key={x.n} className={x.n === f.line ? "it" : undefined}><u>{x.n}</u>{x.text}</div>)}</div>}
      <div className="io">
        {parts.map((p) => <Pair key={p.name} name={p.name}><Clip text={p.text} lines={p.mono ? room.code : room.fix} mono={p.mono} /></Pair>)}
        {curl && <Pair name="Try it"><span className="try"><Clip text={shortCurl(curl)} lines={Math.min(2, room.code)} mono /><CopyButton className="cp" text={curl}>Copy</CopyButton></span></Pair>}
        {!f.attack && <Pair name="Found by"><span>{f.by}</span></Pair>}
      </div>
      {(!app || !f.source) && (place || f.fix) && <div className="act">{place && <button onClick={() => go("code")}>Open the code</button>}{f.fix && <CopyButton text={f.fix}>Copy the fix</CopyButton>}</div>}
      {all && <Sheet title={f.title} parts={[{ name: "What it is", text: [f.description, f.impact].filter(Boolean).join("\n\n") }, ...(aside ? [{ name: "What the model said", text: aside }] : []), ...parts, ...(curl ? [{ name: "Try it", text: curl, mono: true }] : [])]} onClose={() => setAll(false)} />}
    </section>
  );
}
const Pair = ({ name, children }: { name: string; children: ReactNode }) => <><b>{name}</b>{children}</>;
const short = (p: string) => (p.length > 44 ? `…/${p.split("/").slice(-2).join("/")}` : p);

function Sheet({ title, parts, onClose }: { title: string; parts: Part[]; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { const d = ref.current!; d.showModal(); return () => d.close(); }, []);
  return (
    <dialog ref={ref} className="sheet" onClose={onClose} onClick={(e) => { if (e.target === ref.current) onClose(); }}>
      <div>
        <h2>{title}</h2>
        <dl tabIndex={0}>{parts.map((p) => <div key={p.name}><dt>{p.name}</dt><dd>{p.mono ? <code>{p.text}</code> : p.text}</dd></div>)}</dl>
        <p><CopyButton className="alt" text={parts.map((p) => `${p.name}\n${p.text}`).join("\n\n")}>Copy</CopyButton><button className="go" autoFocus onClick={onClose}>Close</button></p>
      </div>
    </dialog>
  );
}
