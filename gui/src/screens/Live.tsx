// A run in progress. While Argus reads, the core stands upright and the layer
// being read opens. While it attacks, the core lies cut open on its side and
// each agent bores its own tunnel, one after another, in the order they run.
// After the run (and after a restart) the last attack stays here.

import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { clock, plural, useWidth, when, word } from "../parts";
import { bestHit, pastAttack, useStore, type Live as Run, type LiveAgent } from "../store";
import { ROLE, shortAgent } from "../data";
import { getStage } from "../scene/stage";
import { Drill, type BoreLayer } from "../scene/bore";
import { calm } from "../scene/gl";

export function Live() {
  const live = useStore((s) => s.live), running = useStore((s) => s.running), report = useStore((s) => s.report);
  const past = useMemo(() => (report ? pastAttack(report) : null), [report]);
  const run = running && live ? live : past;
  if (!run) return <Idle />;
  return run.agents.length || (running && run.stage === "attacking") ? <Attack run={run} running={running} /> : <Reading run={run} />;
}

function Idle() {
  const w = useWidth(), go = useStore((s) => s.go), set = useStore((s) => s.set), setKind = useStore((s) => s.setKind), report = useStore((s) => s.report);
  useLayoutEffect(() => {
    const s = getStage(), ex = w - 1440;
    s.onFrame = null;
    s.core.setModel({ layers: report ? report.layers.map((l) => l.id) : ["app", "source", "deps", "container", "tools"], marks: [] });
    s.show("core"); s.core.gaps(0.12); s.core.dims(() => 0);
    s.fade({ left: 520 + 0.15 * ex, right: 0 });
    s.pose({ x: 960 + 0.6 * ex, y: 470, z: 1.12, el: 24, yaw: 0, sw: 1, st: 0 });
  }, [w, report]);
  return (
    <div className="empty">
      <h1>No attack yet.</h1>
      <p>{report ? `The last scan of ${report.name} only read the code. Send the agents to find out which of its problems can really be used.` : "When the agents go to work, you watch each one cut its way in here."}</p>
      <button className="go" onClick={() => { if (report && !/^https?:/i.test(report.target)) { setKind("repo"); set({ target: report.target, attack: true }); } go("scan"); }}>{report ? "Set up an attack" : "Start your first scan"}</button>
    </div>
  );
}

function useClock(run: Run, running: boolean): number {
  const report = useStore((s) => s.report), [now, setNow] = useState(Date.now());
  useEffect(() => { if (!running) return; setNow(Date.now()); const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, [running]);
  return running ? Math.max(0, (now - run.startedAt) / 1000) : report?.seconds ?? 0;
}

function Side({ run, running, children }: { run: Run; running: boolean; children: React.ReactNode }) {
  const seconds = useClock(run, running), stop = useStore((s) => s.stop), stopping = useStore((s) => s.stopping), go = useStore((s) => s.go), report = useStore((s) => s.report);
  return (
    <div className="L">
      <span className="time" aria-label="Time taken">{clock(seconds)}</span>
      <p className="now" aria-live="polite">{children}</p>
      {running ? <button className="go" disabled={stopping} onClick={() => void stop()}>{stopping ? "Stopping" : run.stage === "attacking" ? "Stop the attack" : "Stop"}</button>
        : <button className="go" onClick={() => go("findings")}>See the findings</button>}
      <ul className="fd">
        {[...run.feed].reverse().slice(0, 18).map((f, i) => <li key={run.feed.length - i} className={`${f.strong ? "in" : ""}${f.at < 0 ? " plain" : ""}`}>{f.at >= 0 && <span>{clock(f.at)}</span>}{f.text}</li>)}
      </ul>
      {!running && report && <p className="small">The last attack, {when(report.finishedAt)}.</p>}
    </div>
  );
}

/* ---- reading ---- */
function Reading({ run }: { run: Run }) {
  const w = useWidth(), ex = w - 1440, layers = run.layers, n = layers.length, at = layers.findIndex((l) => l.id === run.now);
  const lists = useRef<(HTMLElement | null)[]>([]), [lead, setLead] = useState<string[]>([]);
  const ids = layers.map((l) => l.id).join(), counts = layers.map((l) => run.found[l.id] ?? 0).join();
  useLayoutEffect(() => {
    const s = getStage(), found = counts ? counts.split(",").map(Number) : [];
    s.onFrame = null;
    /* one mark per problem counted so far; which one it is only comes with the report */
    s.core.setModel({ layers: ids ? ids.split(",") : ["source"], marks: found.flatMap((c, k) => Array.from({ length: c }, (_, i) => ({ id: `${k}-${i}`, layer: k, depth: k, proven: false, attack: false }))) });
    s.core.prog.clear(); s.core.fallback = 1; s.core.select(null);
    const size = Math.max(1, n), base = size > 1 ? Math.min(0.5, 1.8 / (size - 1)) : 0;
    s.core.gaps(Array.from({ length: size }, (_, k) => (k === at - 1 ? base + 0.75 : base)));
    s.core.dims((k) => (at >= 0 && k !== at ? 0.45 : 0));
    s.show("core");
    s.fade({ left: 370 + 0.2 * ex, right: 380 + 0.2 * ex });
    s.pose({ x: 720 + 0.5 * ex, y: 486, z: 1, el: 27, yaw: 0, sw: 0.25, st: 0 });
  }, [ids, counts, at, n, ex]);
  useLayoutEffect(() => {
    const els = lists.current.slice(0, n).filter((e): e is HTMLElement => !!e), core = getStage().core;
    core.settled(() => {
      const y = els.map((_, k) => core.mid(k) - 14);
      for (let k = 1; k < els.length; k++) y[k] = Math.max(y[k], y[k - 1] + els[k - 1].offsetHeight + 14);
      els.forEach((e, k) => { e.style.transform = `translateY(${y[k].toFixed(1)}px)`; });
      const right = 1004 + 0.8 * ex;
      setLead(els.map((_, k) => { const [a, b] = core.edge(k), x = right - 26 - k * 6; return `M${(a + 8).toFixed(1)} ${b.toFixed(1)}H${x - 6}L${x + 8} ${(y[k] + 13).toFixed(1)}H${right}`; }));
    });
  }, [ids, at, n, ex]);
  const total = Object.values(run.found).reduce((a, b) => a + b, 0);
  const said = run.stage === "weighing" ? (run.weighed?.total ? `The model is weighing finding ${run.weighed.done} of ${run.weighed.total}.` : `${run.doing}.`)
    : run.stage === "starting" ? (run.mode === "attacking" ? "Starting the engine and finding the app." : "Starting the engine.") : `${run.doing}.`;
  return (
    <>
      <Side run={run} running>{said}{total > 0 && ` ${plural(total, "problem")} so far.`}</Side>
      <svg className="leads" aria-hidden="true">{lead.slice(0, n).map((d, k) => <path key={k} d={d} style={{ opacity: at < 0 || at === k ? 0.7 : 0.3 }} />)}</svg>
      {layers.map((l, k) => (
        <section key={l.id} className={`ly rd${k === at ? " now" : ""}`} ref={(e) => { lists.current[k] = e; }}>
          <header><h2>{l.name}</h2><span>{run.found[l.id] ? `${run.found[l.id]} found` : ""}</span></header>
          <p>{l.count ? plural(l.count, l.unit, /ss$/.test(l.unit) ? `${l.unit}es` : `${l.unit}s`) : ""}</p>
        </section>
      ))}
    </>
  );
}

/* ---- attacking ---- */
const TOP = 146, BOTTOM = 788, LIST = 790;

function Attack({ run, running }: { run: Run; running: boolean }) {
  const w = useWidth(), agents = run.agents, n = agents.length, rh = n ? Math.min(46, (BOTTOM - TOP) / n) : 0;
  const report = useStore((s) => s.report), select = useStore((s) => s.select), go = useStore((s) => s.go);
  const [picked, setPicked] = useState<string | null>(null), [heads, setHeads] = useState<{ x: number; y: number; name: string }[]>([]), [ready, setReady] = useState(false);
  const labels = useRef<HTMLDivElement>(null), tips = useRef<number[]>([]);

  /* the app, then the code behind it, then everything that was only read */
  const layers = useMemo(() => {
    const src = run.traceable ? run.layers.filter((l) => l.id === "source") : [];
    const wide = [...run.layers.filter((l) => l.id === "app"), ...src];
    return { wide, thin: run.layers.filter((l) => !wide.includes(l)) };
  }, [run.layers, run.traceable]);
  const shape = [...layers.wide.map((l): BoreLayer => ({ id: l.id, wide: true })), ...layers.thin.map((l): BoreLayer => ({ id: l.id, wide: false }))];
  const key = shape.map((l) => l.id + Number(l.wide)).join();

  const busy = agents.findIndex((a) => a.state === "running");
  const auto = busy >= 0 ? busy : agents.reduce((best, a, i) => (rank(a) < rank(agents[best]) ? i : best), 0);
  const sel = Math.max(0, picked ? agents.findIndex((a) => a.name === picked) : auto), a = agents[sel];

  useLayoutEffect(() => {
    if (!n || !shape.length) return;
    const s = getStage(), b = s.boreFor(n);
    b.build(shape, agents.map((_, i) => TOP + rh * (i + 0.5)), [LIST + 44, w - (layers.wide.length > 1 ? 34 : 84), 132, BOTTOM, LIST], w, 900);
    tips.current = [];
    const at = layers.wide.map((l, k) => { const h = b.head(k); return { x: h[0], y: h[1], name: l.name }; }), y = Math.min(...at.map((h) => h.y));
    if (layers.thin.length) {
      const k0 = layers.wide.length, a0 = b.head(k0), a1 = b.head(k0 + layers.thin.length - 1);
      at.push({ x: Math.min(w - 90, (a0[0] + a1[0]) / 2), y, name: "Only read" });
    }
    setHeads(at.map((h) => ({ ...h, y: y - 8 })));
    s.show("bore");
    s.fade({ left: 742, right: -90, top: 20 });
    setReady(true);
    // The shape depends on the layers and the number of agents, not on their progress.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, n, w, rh]);

  /* every frame: ease each tip toward where its agent has really got */
  const latest = useRef({ agents, sel });
  latest.current = { agents, sel };
  useLayoutEffect(() => {
    if (!ready || !n) return;
    const s = getStage(), b = s.boreFor(n), u = b.u;
    let last = 0;
    s.onFrame = (t) => {
      const h = last ? Math.min(0.05, t - last) : 0, { agents: list, sel: on } = latest.current;
      last = t;
      list.forEach((g, i) => {
        const x0 = u.X0.value[i], best = bestHit(g), drill = g.state === "waiting" ? Drill.Waiting : g.state === "skipped" ? Drill.Skipped : g.state === "running" ? Drill.Running : Drill.Done;
        /* it never comes out the far side of the app unless something was proven */
        let to = x0 + (b.B[0] - x0) * 0.88 * (1 - Math.exp(-g.requests / 45));
        if (best?.reach === "source" && b.B.length > 1 && shape[1]?.wide) to = b.A[1] + (b.B[1] - b.A[1]) * depth(best.source?.line ?? 0);
        else if (best?.reach) to = b.B[0] + 0.17;
        const from = tips.current[i] ?? (running ? x0 - 0.05 : to), tip = calm() ? to : from + (to - from) * (1 - Math.exp(-h * 2.6));
        tips.current[i] = tip;
        u.TX.value[i] = tip; u.ON.value[i] = drill; u.PR.value[i] = best?.reach && tip > b.B[0] - 0.02 ? 1 : 0; u.RA.value[i] = b.radius * (i === on ? 1.3 : 1);
        b.mark(i, tip, Math.abs(to - tip) < 0.06 && best ? (best.reach ? 1 : 2) : 0, t + i * 0.37);
      });
      u.SEL.value = on;
      if (labels.current) labels.current.style.opacity = b.off.toFixed(2);
    };
    s.wake();
    return () => { s.onFrame = null; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, n, key, w, rh, running]);
  useEffect(() => { getStage().wake(); }, [agents, sel]);

  const got = agents.filter((q) => bestHit(q)?.reach).length, waiting = agents.filter((q) => q.state === "waiting").length, tried = agents.filter((q) => q.state === "done").length;
  const said = !running ? `${got ? word(got) : "None"} of ${tried} agents got in.`
    : run.stage === "finishing" ? "Done. Writing the report."
    : busy < 0 ? "Getting ready to attack."
    : agents[busy].name === "ReconBot" ? "ReconBot is mapping the app. The others wait for it."
    : `${got ? `${word(got)} got in. ` : ""}${shortAgent(agents[busy].name)} is cutting, ${waiting ? `${waiting} still to go` : "the last one"}.`;

  const best = a && bestHit(a), known = !!best && !running && !!report?.findings.some((f) => f.id === best.id);
  return (
    <>
      <Side run={run} running={running}>{said}</Side>
      <div className="lgd"><span><i />Got in</span><span><i className="s" />Suspected</span><span><i className="n" />Stopped</span></div>
      <div className="heads" ref={labels} aria-hidden="true">{heads.map((h) => <span key={h.name} style={{ left: h.x, top: h.y }}>{h.name}</span>)}</div>
      <div className="ags">
        {agents.map((g, i) => (
          <button key={g.name} className={`ag ${g.state}`} style={{ top: TOP + rh * i, height: rh }} aria-pressed={i === sel} onClick={() => setPicked(g.name === picked ? null : g.name)}>
            <span><b>{shortAgent(g.name)}</b><em>{g.state === "skipped" ? "Sat out" : ROLE[g.name]}</em><i>{g.requests || ""}</i></span>
          </button>
        ))}
      </div>
      {a && (
        <section className="ad">
          <div><h2>{shortAgent(a.name)}</h2><p>{outcome(a)}</p></div>
          <code>{best ? `${best.title}\n${best.endpoint}` : ""}</code>
          {known && <button className="alt" onClick={() => { select(best.id); go("findings"); }}>See what it found</button>}
        </section>
      )}
      {layers.thin.length > 0 && <p className="sr">Only read, not attacked: {layers.thin.map((l) => `${l.name}, ${run.found[l.id] ?? 0} found`).join("; ")}</p>}
    </>
  );
}

/** How far into the source slab a hole ends. Different lines end in different places. */
const depth = (line: number): number => 0.42 + ((line * 7919) % 100) / 100 * 0.4;

const rank = (a: LiveAgent | undefined): number => { const b = a && bestHit(a); return !b ? 9 : b.reach === "source" ? 0 : b.reach ? 1 : 2; };

function outcome(a: LiveAgent): string {
  const b = bestHit(a), sent = plural(a.requests, "request");
  if (a.state === "waiting") return "Waiting for its turn.";
  if (a.state === "skipped") return a.note ? `${a.note}.` : "It had nothing to attack.";
  if (a.state === "failed") return `Stopped by an error. ${a.note}`;
  if (b?.reach === "source") return `Got through to ${b.source ? `${b.source.file.split("/").pop()}:${b.source.line}` : "the source code"} in ${sent}.`;
  if (b?.reach) return `Got into the running app in ${sent}.`;
  if (a.state === "running") return `${sent} sent, still cutting.`;
  return b ? `${sent}. Something looks wrong, but it couldn’t prove it.` : a.name === "ReconBot" || a.name === "CrawlerBot" ? `${sent} to map the app.` : `${sent}. It didn’t get in.`;
}
