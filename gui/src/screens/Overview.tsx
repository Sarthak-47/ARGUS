// Overview: how many attacks got in, cut across the same way the core is, with
// every finding listed beside the slice it sits in.

import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { coreModel, Glyph, plural, useWidth, when, word } from "../parts";
import { currentFinding, useStore } from "../store";
import { shortAgent } from "../data";
import { getStage } from "../scene/stage";
import { dollars, type Comparison, type Finding, type Report } from "../adapter";

/** Heights of the four bands the number is cut into. They match a four-layer core. */
const BANDS = [204, 379, 539, 697], BAND = 110;
const TOP = 104, BOTTOM = 872, HEAD = 34, ROW = 29, GAP = 18, OPEN = 112;

const open = (f: Finding) => f.state !== "ignored" && !f.aiDismissed;

function headline(r: Report): { n: number; lines: [string, string, string]; rest: string } {
  const all = r.findings.filter(open), deep = all.filter((f) => f.reach === "source").length, got = all.filter((f) => f.reach).length, sus = all.filter((f) => f.check).length, read = all.length - got - sus;
  const ran = r.agents.filter((a) => a.requests > 0).length;
  if (r.phase === "scan") {
    return { n: read, lines: [read === 1 ? "problem found" : "problems found", "by reading the code.", sus ? `${word(sus)} more ${sus === 1 ? "is" : "are"} worth checking.` : "Nothing was attacked."], rest: sus ? "Nothing was attacked." : "" };
  }
  const suspects = sus ? `${word(sus)} more ${sus === 1 ? "is" : "are"} worth checking.` : "None are left in doubt.", files = read ? `Reading the files turned up ${plural(read, "problem")}.` : "";
  if (deep) return { n: deep, lines: [deep === 1 ? "attack reached" : "attacks reached", "your source code.", got > deep ? `${word(got - deep)} more got into the app.` : suspects], rest: [got > deep ? suspects : "", files].filter(Boolean).join(" ") };
  if (got) return { n: got, lines: [got === 1 ? "attack got into" : "attacks got into", "your running app.", suspects], rest: files };
  return { n: 0, lines: ["attacks got in.", ran ? `${plural(ran, "agent")} tried.` : r.agents.length ? "No agent could try." : "The agents tried.", sus ? `${word(sus)} ${sus === 1 ? "thing is" : "things are"} worth checking.` : "Nothing is left in doubt."], rest: files };
}

function change(c: Comparison | null, r: Report): string {
  if (!c || c.old_target !== c.new_target || c.new_target !== r.target) return "";
  const a = c.new_findings.length, b = c.fixed_findings.length;
  if (!a && !b) return "Nothing has changed since the scan before.";
  return `Since the scan before: ${[a ? `${a} new` : "", b ? `${b} fixed` : ""].filter(Boolean).join(", ")}.`;
}

export function Overview() {
  const report = useStore((s) => s.report), loaded = useStore((s) => s.loaded);
  if (!loaded && !report) return null;
  return report ? <Scanned r={report} /> : <Empty />;
}

function Empty() {
  const w = useWidth(), go = useStore((s) => s.go), desktop = useStore((s) => s.desktop);
  useLayoutEffect(() => {
    const s = getStage(), ex = w - 1440;
    s.onFrame = null;
    s.core.setModel({ layers: ["app", "source", "deps", "container", "tools"], marks: [] });
    s.show("core");
    s.core.gaps(0); s.core.dims(() => 0);
    s.fade({ left: 520 + 0.15 * ex, right: 0 });
    s.pose({ x: 960 + 0.6 * ex, y: 470, z: 1.22, el: 24, yaw: 0, sw: 1, st: 0 });
  }, [w]);
  return (
    <div className="empty">
      <h1>Nothing has cut in yet.</h1>
      <p>Point Argus at a repository or a running app. It reads the code, sends its agents, and shows you how deep each one got.</p>
      <button className="go" onClick={() => go("scan")}>Start your first scan</button>
      {!desktop && <p className="small">You are looking at the interface on its own. Scans run in the desktop app.</p>}
    </div>
  );
}

function Scanned({ r }: { r: Report }) {
  const w = useWidth(), ex = w - 1440, n = r.layers.length, go = useStore((s) => s.go), select = useStore((s) => s.select);
  const comparison = useStore((s) => s.comparison), sel = useStore(currentFinding);
  const h = useMemo(() => headline(r), [r]), model = useMemo(() => coreModel(r), [r]);
  const lists = useRef<(HTMLElement | null)[]>([]), who = useRef(new Map<string, HTMLElement>());
  const [lead, setLead] = useState<string[]>([]);

  /* how many rows each layer gets: everything if it fits, else the heaviest first */
  const rows = useMemo(() => {
    const per = r.layers.map((l) => r.findings.filter((f) => f.layer === l.id && open(f)));
    let left = Math.floor((BOTTOM - TOP - n * HEAD - (n - 1) * GAP - OPEN) / ROW);
    const give = per.map(() => 0);
    for (let more = true; more && left > 0;) {
      more = false;
      for (let k = 0; k < n && left > 0; k++) if (give[k] < per[k].length) { give[k]++; left--; more = true; }
    }
    return per.map((fs, k) => (give[k] < fs.length ? { shown: fs.slice(0, Math.max(0, give[k] - 1)), more: fs.length - Math.max(0, give[k] - 1) } : { shown: fs, more: 0 }));
  }, [r, n]);
  const visible = sel && rows.some((x) => x.shown.includes(sel)) ? sel : rows.flatMap((x) => x.shown)[0] ?? null;

  /* agents named above the streams: every proven attack, and the one that is open */
  const named = useMemo(() => {
    const got: Finding[] = [];
    for (const f of r.findings) if (f.attack && f.reach && open(f) && got.length < 5 && !got.some((g) => g.by === f.by)) got.push(f);
    if (visible?.attack && !got.includes(visible)) got.push(visible);
    return got;
  }, [r, visible]);

  useLayoutEffect(() => {
    const s = getStage();
    s.core.setModel(model); s.core.prog.clear(); s.core.fallback = 1;
    s.core.gaps(n > 1 ? Math.min(1.12, 3.08 / (n - 1)) : 0); s.core.dims(() => 0);
    s.show("core");
    s.fade({ left: 330 + 0.2 * ex, right: 420 + 0.2 * ex });
    s.pose({ x: 676 + 0.53 * ex, y: 470, z: 0.9, el: 26, yaw: 0, sw: 1, st: 1 });
  }, [model, n, ex]);

  useLayoutEffect(() => { getStage().core.select(visible?.id ?? null); getStage().wake(); }, [visible]);

  /* put each list beside its slice, pushing neighbours apart when one opens */
  useLayoutEffect(() => {
    const els = lists.current.slice(0, n).filter((e): e is HTMLElement => !!e), core = getStage().core;
    core.settled(() => {
      const size = els.map((e) => e.offsetHeight), y: number[] = [];
      els.forEach((_, k) => { y[k] = Math.max(core.mid(k) - 14, k ? y[k - 1] + size[k - 1] + GAP : TOP); });
      let end = BOTTOM;
      for (let k = els.length - 1; k >= 0; k--) { if (y[k] + size[k] > end) y[k] = end - size[k]; end = y[k] - GAP; }
      els.forEach((e, k) => { e.style.transform = `translateY(${y[k].toFixed(1)}px)`; });
      const right = 1004 + 0.8 * ex;
      setLead(els.map((_, k) => { const [a, b] = core.edge(k), d = y[k] + 13, x = right - 24 - k * 6; return `M${(a + 8).toFixed(1)} ${b.toFixed(1)}H${x - 6}L${x + 8} ${d.toFixed(1)}H${right}`; }));
    });
  }, [model, n, ex, visible, rows]);

  /* names follow their streams, and make room for each other */
  useLayoutEffect(() => {
    const s = getStage();
    s.onFrame = () => {
      const at = named.map((f) => ({ e: who.current.get(f.id), p: s.core.top(f.id) })).filter((q): q is { e: HTMLElement; p: [number, number] } => !!q.e && !!q.p)
        .map((q) => ({ e: q.e, x: q.p[0], w: q.e.offsetWidth + 10 })).sort((a, b) => a.x - b.x);
      for (let i = 0; i < 12; i++) for (let j = 1; j < at.length; j++) { const a = at[j - 1], b = at[j], o = (a.w + b.w) / 2 - (b.x - a.x); if (o > 0) { a.x -= o / 2; b.x += o / 2; } }
      at.forEach((q) => { q.e.style.transform = `translate(${q.x.toFixed(1)}px,100px) translate(-50%,-50%)`; q.e.style.visibility = "visible"; });
    };
    return () => { s.onFrame = null; };
  }, [named]);

  const drawn = getStage().ok;
  return (
    <>
      <h1 className="sr">{`${h.n} ${h.lines.join(" ")}`}</h1>
      <Numeral text={h.n.toLocaleString("en")} room={400 + ex * 0.34} />
      {h.lines.map((t, i) => <p key={i} className="say" aria-hidden="true" style={{ top: (BANDS[i] + BANDS[i + 1]) / 2 - 22 }}>{t}</p>)}
      <div className="foot">
        {r.errors.length > 0 && <p className="warn" title={r.errors.join("\n")}>Not everything ran. {r.errors[0]}</p>}
        <p>{[h.rest, `${r.name}, scanned ${when(r.finishedAt)}.`, `Risk ${r.risk} of 100.`, change(comparison, r), /* the notice above already names the limit */ !r.errors.length && r.aiCost !== null && `The model cost about ${dollars(r.aiCost)}.`].filter(Boolean).join(" ")}</p>
      </div>
      <svg className="leads" aria-hidden="true">{lead.map((d, k) => <path key={k} d={d} />)}</svg>
      {r.layers.map((l, k) => {
        const all = r.findings.filter((f) => f.layer === l.id && open(f)), got = all.filter((f) => f.reach).length, sus = all.filter((f) => f.check).length, known = all.length - got - sus, x = rows[k];
        return (
          <section key={l.id} className="ly" ref={(e) => { lists.current[k] = e; }}>
            <header><h2>{l.name}</h2><span>{[got ? `${got} got in` : "", known ? plural(known, "problem") : "", sus ? `${sus} worth checking` : ""].filter(Boolean).join(", ") || "Nothing found"}</span></header>
            {x.shown.map((f) => (
              <div key={f.id}>
                <button className={`is${f.reach ? " p" : ""}`} aria-pressed={f === visible} onClick={() => select(f.id)} onDoubleClick={() => go("findings")} title={f.title}>
                  <Glyph n={n} from={f.attack ? 0 : k} to={f.reach === "source" ? r.layers.findIndex((q) => q.id === "source") : k} proven={!!f.reach} /><b>{f.title}</b><em>{f.cvss ?? ""}</em>
                </button>
                {f === visible && (
                  <div className="ex">
                    <p>{f.description || f.fix}</p>
                    <div><button className="lk" onClick={() => { select(f.id); go("findings"); }}>See the evidence</button>
                      {(f.file || f.source) && <button className="lk" onClick={() => { select(f.id); go("code"); }}>Open the code</button>}</div>
                  </div>
                )}
              </div>
            ))}
            {x.more > 0 && <button className="lk more" onClick={() => { select(all[x.shown.length]?.id ?? null); go("findings"); }}>{x.shown.length ? `${x.more} more` : `See all ${x.more}`}</button>}
          </section>
        );
      })}
      {drawn && named.map((f) => (
        <button key={f.id} ref={(e) => { if (e) who.current.set(f.id, e); else who.current.delete(f.id); }} className={`who${f.reach ? " p" : ""}`} aria-pressed={f === visible} onClick={() => select(f.id)}>{shortAgent(f.by)}</button>
      ))}
    </>
  );
}

/** Longer numbers get lighter strokes, so their digits stay apart when squeezed. */
const STROKE = [900, 900, 600, 480, 380];

/** One very large number, cut into four bands. */
function Numeral({ text, room }: { text: string; room: number }) {
  const weight = STROKE[Math.min(4, text.replace(/\D/g, "").length)], gap = weight === 900 ? "-.03em" : ".015em";
  const [fit, setFit] = useState<{ size: number; top: number; stretch: number; squash: number } | null>(null);
  useLayoutEffect(() => {
    let live = true;
    const go = () => {
      if (!live) return;
      const c = document.createElement("canvas").getContext("2d")!;
      c.font = `${weight} 1000px "Anybody Variable"`;
      const m = c.measureText("0123456789"), up = m.actualBoundingBoxAscent, tall = up + m.actualBoundingBoxDescent, size = (440 / tall) * 1000;
      const top = ((1000 - (m.fontBoundingBoxAscent + m.fontBoundingBoxDescent)) / 2 + m.fontBoundingBoxAscent - up) * (size / 1000);
      const probe = document.createElement("span");
      probe.className = "probe"; probe.textContent = text; Object.assign(probe.style, { fontSize: `${size}px`, fontWeight: String(weight), letterSpacing: gap });
      document.body.append(probe);
      const wide = (s: number) => { probe.style.fontStretch = `${s}%`; return probe.offsetWidth; };
      let lo = 50, hi = 118;
      for (let i = 0; i < 7; i++) { const mid = (lo + hi) / 2; if (wide(mid) > room) hi = mid; else lo = mid; }
      const got = wide(lo);
      probe.remove();
      setFit({ size, top, stretch: lo, squash: Math.min(1, room / got) });
    };
    document.fonts.load(`${weight} 100px "Anybody Variable"`, "0123456789").then(go, go);
    return () => { live = false; };
  }, [text, room, weight, gap]);
  return (
    <div className="num" aria-hidden="true">
      {fit && BANDS.map((y, k) => (
        <div key={k} style={{ top: y - BAND / 2 }}>
          <span style={{ fontSize: fit.size, fontWeight: weight, letterSpacing: gap, fontStretch: `${fit.stretch}%`, top: -BAND * k - fit.top, transform: fit.squash < 1 ? `scaleX(${fit.squash})` : undefined }}>{text}</span>
        </div>
      ))}
    </div>
  );
}
