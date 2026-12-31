// New scan: what to look at, how closely, and whether to attack it. The core
// on the right shows what each choice switches on.

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Seg, useWidth, word } from "../parts";
import { attackSubject, useStore } from "../store";
import { AGENTS, DEPTHS, LAYER_WORK, PROVIDERS, ROLE, shortAgent } from "../data";
import { dollars } from "../adapter";
import { getStage } from "../scene/stage";

const LAYERS = ["app", ...LAYER_WORK.map((l) => l[0])];

export function NewScan() {
  const s = useStore(), w = useWidth(), ex = w - 1440;
  const reads = s.kind === "repo", subject = attackSubject(s), attacks = s.kind === "app" || s.attack;
  const missing = new Set(s.status?.unavailable_agents ?? []);
  const chosen = AGENTS.filter((n) => s.agents[n] && !missing.has(n)).length;
  const lists = useRef<(HTMLElement | null)[]>([]);
  const [lead, setLead] = useState<string[]>([]), [peek, setPeek] = useState<string | null>(null);

  /* permission is for one target: changing the target takes it back */
  const [allowed, setAllowed] = useState<string | null>(null);
  const ok = allowed !== null && allowed === subject;
  const ready = !!(reads ? s.target.trim() : s.url.trim()) && (!attacks || ok) && !s.running && s.desktop;

  useLayoutEffect(() => {
    const st = getStage();
    st.onFrame = null;
    st.core.setModel({ layers: LAYERS, marks: [] });
    st.show("core");
    st.core.gaps(LAYERS.slice(1).map((_, k) => (k === 0 && !(attacks && reads) ? 0.5 : 0.1)));
    st.core.dims((k) => ((k === 0 ? attacks : reads) ? 0 : 1));
    st.fade({ left: 420 + 0.2 * ex, right: 470 + 0.2 * ex });
    st.pose({ x: 712 + 0.5 * ex, y: 486, z: 1.02, el: 24, yaw: 0, sw: attacks ? 1 : 0.35, st: 0 });
    return () => { st.core.AG.value = -1; };
  }, [ex, attacks, reads]);

  useLayoutEffect(() => {
    const els = lists.current.filter((e): e is HTMLElement => !!e), core = getStage().core;
    core.settled(() => {
      const size = els.map((e) => e.offsetHeight), y: number[] = [];
      els.forEach((_, k) => { y[k] = Math.max(k ? core.mid(k) - 10 : 104, k ? y[k - 1] + size[k - 1] + 22 : 104); });
      let end = 872;
      for (let k = els.length - 1; k >= 0; k--) { if (y[k] + size[k] > end) y[k] = end - size[k]; end = y[k] - 22; }
      els.forEach((e, k) => { e.style.transform = `translateY(${y[k].toFixed(1)}px)`; });
      const right = 1004 + 0.8 * ex;
      setLead(els.map((_, k) => { const [a, b] = core.edge(k), x = right - 26 - k * 8; return `M${(a + 8).toFixed(1)} ${b.toFixed(1)}H${x - 6}L${x + 8} ${(y[k] + 13).toFixed(1)}H${right}`; }));
    });
  }, [ex, attacks, reads, chosen, s.status]);

  useEffect(() => { getStage().core.AG.value = peek ? AGENTS.indexOf(peek) : -1; getStage().wake(); }, [peek]);

  /* what a paid model may cost is said before the scan starts */
  const who = s.status?.resolved_provider, cap = s.status?.ai_limit;
  const paid = !who || who === "local" || cap === undefined ? "" : ` ${PROVIDERS.find((p) => p.id === who)?.name ?? who} may cost ${cap === null ? "any amount: no limit is set" : `up to ${dollars(cap)}`}.`;
  const trouble = !s.desktop ? "Scans run in the desktop app. This is the interface on its own."
    : s.engine === "missing" ? "Argus can’t find its engine. Set its path under Settings, This computer." : s.runError;
  return (
    <>
      <div className="L">
        <h1>What should Argus try to cut through?</h1>
        <Seg label="What to look at" value={s.kind} options={[{ id: "repo", name: "Repository" }, { id: "app", name: "Running app" }]} onPick={s.setKind} />
        {reads && <>
          <label className="fl" htmlFor="target">Git address or folder</label>
          <input id="target" className="inp" value={s.target} placeholder="C:\code\my-app" spellCheck={false} autoComplete="off" onChange={(e) => s.set({ target: e.target.value })} />
        </>}
        {attacks && <>
          <label className="fl" htmlFor="url">{reads ? "Where it’s running" : "Address of the app"}</label>
          <input id="url" className="inp" value={s.url} placeholder={reads ? "Leave empty to start it in Docker" : "http://localhost:3000"} spellCheck={false} autoComplete="off" onChange={(e) => s.set({ url: e.target.value })} />
        </>}
        {reads && <>
          <span className="fl">How closely to read</span>
          <Seg label="How closely to read" value={s.depth} options={DEPTHS.map((d) => ({ id: d.id, name: d.name }))} onPick={(depth) => s.set({ depth })} />
          <p className="nt">{DEPTHS.find((d) => d.id === s.depth)!.note}{s.depth !== "quick" && paid}</p>
        </>}
        {attacks && (
          <button className="ck" role="checkbox" aria-checked={ok} disabled={!subject} onClick={() => setAllowed(ok ? null : subject)}>
            <i><svg viewBox="0 0 14 14" fill="none" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round"><path d="M2 7.5 5.5 11 12 3.5" /></svg></i>
            <span>I own {subject ? <b>{subject}</b> : "this app"} or have permission to attack it. Argus keeps a record of this.</span>
          </button>
        )}
        <button className="go start" disabled={!ready} onClick={() => { const a = attacks ? subject : null; setAllowed(null); void s.run(a); }}>
          {s.running ? "A scan is running" : !attacks ? "Start reading" : reads ? "Read, then attack" : "Start the attack"}
        </button>
        {trouble && <p className="warn" role="alert">{trouble}</p>}
      </div>
      <svg className="leads" aria-hidden="true">{lead.map((d, k) => <path key={k} d={d} />)}</svg>

      <section className="ly" ref={(e) => { lists.current[0] = e; }} style={{ opacity: attacks ? 1 : 0.8 }}>
        <button className="lt" role="switch" aria-checked={attacks} aria-disabled={!reads} onClick={() => reads && s.set({ attack: !s.attack })}><h2>Running app</h2><i className="tg" /></button>
        {attacks ? <>
          <p>{chosen} of {AGENTS.length} agents will attack it, one after another. Click one to leave it out.</p>
          <div className="ros" onPointerLeave={() => setPeek(null)}>
            {AGENTS.map((n) => (
              <button key={n} aria-pressed={s.agents[n] && !missing.has(n)} aria-disabled={n === "ReconBot" || missing.has(n)} onPointerEnter={() => setPeek(n)} onFocus={() => setPeek(n)} onBlur={() => setPeek(null)}
                onClick={() => !missing.has(n) && s.toggleAgent(n)}>{shortAgent(n)}</button>
            ))}
          </div>
          <p className="rol">{!peek ? "Point at an agent to see what it tries." : missing.has(peek) ? `${peek} needs the browser add-on` : `${peek}: ${ROLE[peek]}${peek === "ReconBot" ? ", always on" : ""}`}</p>
        </> : <p>No attack. Argus only reads the code, so nothing gets proven. Switch this on to send the agents.</p>}
      </section>
      {LAYER_WORK.map(([id, name, text], k) => (
        <section key={id} className="ly" ref={(e) => { lists.current[k + 1] = e; }} style={{ opacity: reads ? 1 : 0.8 }}>
          <header><h2>{name}</h2><span>{reads ? "" : "Skipped"}</span></header>
          <p>{text}</p>
        </section>
      ))}
      <p className="sr">{word(chosen)} agents chosen</p>
    </>
  );
}
