// Settings: four slabs, one per decision, each lined up with a slice of the core.

import { useEffect, useLayoutEffect, useState } from "react";
import { useWidth } from "../parts";
import { useStore } from "../store";
import { AGENTS, DEPTHS, PROVIDERS } from "../data";
import { getStage } from "../scene/stage";
import { tintCss } from "../scene/gl";
import { dollars } from "../adapter";

/** What a paid model may cost per run. null is no limit. */
const LIMITS = [0.5, 2, 5, 20, null];
/** An amount set on the command line takes the place of the nearest one, so the row stays one line. */
function limitsWith(now: number | null): (number | null)[] {
  if (LIMITS.includes(now) || now === null) return LIMITS;
  const far = LIMITS.map((n) => (n === null ? Infinity : Math.abs(n - now))), near = far.indexOf(Math.min(...far));
  return LIMITS.map((n, i) => (i === near ? now : n));
}

export function Settings() {
  const s = useStore(), w = useWidth(), ex = w - 1440, st = s.status;
  const [key, setKey] = useState(""), [saved, setSaved] = useState(false), [path, setPath] = useState<string | null>(null);
  useEffect(() => { void useStore.getState().loadStatus(); }, []);
  useLayoutEffect(() => {
    const g = getStage();
    g.onFrame = null;
    g.core.setModel({ layers: ["app", "source", "deps", "tools"], marks: [] });
    g.show("core"); g.core.gaps([0.72, 1, 1]); g.core.dims(() => 0);
    g.fade({ left: 900 + 0.58 * ex, right: 0 });
    g.pose({ x: 1186 + 0.79 * ex, y: 490, z: 1, el: 18, yaw: 0, sw: 0.9, st: 0 });
  }, [ex]);

  const id = st?.preferred_provider ?? "local", p = PROVIDERS.find((x) => x.id === id) ?? PROVIDERS[0], local = p.id === "local", active = st?.resolved_provider === p.id;
  useEffect(() => { setKey(""); setSaved(false); }, [id]);
  const reach = !st ? "" : s.statusBusy ? "Checking." : active && st.available ? "Connected." : active ? "It’s set up, but not answering."
    : local ? "Ollama isn’t answering on this computer." : "It needs a key.";
  const away = new Set(st?.unavailable_agents ?? []), ready = st ? st.agent_count - away.size : 0;
  const off = !s.desktop || s.statusBusy;
  return (
    <>
      <h1 className="sr">Settings</h1>
      <section className="st2" style={tintCss(0, 4)}>
        <h2>Who does the thinking</h2>
        <div>
          <div className="op" role="group" aria-label="Model provider">{PROVIDERS.map((x) => <button key={x.id} aria-pressed={x.id === id} disabled={!s.desktop} onClick={() => void s.setProvider(x.id)}>{x.name}</button>)}</div>
          <p>{p.note} <span role="status">{reach}</span> {st && <button className="lk" disabled={off} onClick={() => void s.loadStatus()}>Check again</button>}</p>
        </div>
      </section>
      <section className="st2" style={tintCss(1, 4)}>
        <h2>{local ? "Which model" : `${p.name} key`}</h2>
        {local ? (
          <div>
            {st?.local_models.length ? <div className="op models" role="group" aria-label="Local model">{st.local_models.slice(0, 7).map((m) => <button key={m} aria-pressed={m === st.model} disabled={off} onClick={() => void s.setModel(m)}>{m}</button>)}</div> : null}
            <p>{!st ? "" : !st.local_models.length ? <>No local models found. {st.recommended_model ? <>With Ollama running, <code>ollama pull {st.recommended_model}</code> gets one that suits this graphics card.</> : "Install Ollama and pull one, or pick another provider."}</>
              : st.recommended_model && !st.local_models.includes(st.recommended_model) ? <>This graphics card has room for <code>{st.recommended_model}</code>.</> : `${st.local_models.length} installed.`}</p>
          </div>
        ) : (
          <form onSubmit={(e) => { e.preventDefault(); void s.saveKey(p.id, key).then((ok) => { if (ok) { setKey(""); setSaved(true); } }); }}>
            <div className="keyrow"><input className="inp" type="password" autoComplete="off" aria-label={`${p.name} key`} value={key} placeholder={active ? "Saved. Type a new one to replace it" : "Paste it here"} disabled={!s.desktop} onChange={(e) => { setKey(e.target.value); setSaved(false); }} /><button className="alt" disabled={off || !key.trim()}>Save</button></div>
            <p>{saved ? "Saved. " : ""}It stays in a file on this computer and is only sent to {p.name}.</p>
            {st?.ai_limit !== undefined && (
              <div className="cap">
                <span id="cap">Spend per run, at most</span>
                <div className="op" role="group" aria-labelledby="cap">{limitsWith(st.ai_limit).map((n) => <button key={String(n)} type="button" aria-pressed={n === st.ai_limit} disabled={off} onClick={() => void s.setAiLimit(n)}>{n === null ? "No limit" : dollars(n)}</button>)}</div>
              </div>
            )}
          </form>
        )}
      </section>
      <section className="st2" style={tintCss(2, 4)}>
        <h2>How closely to read</h2>
        <div>
          <div className="op" role="group" aria-label="How closely to read">{DEPTHS.map((d) => <button key={d.id} aria-pressed={d.id === s.depth} onClick={() => s.setDefaultDepth(d.id)}>{d.name}</button>)}</div>
          <p>{DEPTHS.find((d) => d.id === s.depth)!.note} New scans start with this.</p>
        </div>
      </section>
      <section className="st2" style={tintCss(3, 4)}>
        <h2>This computer</h2>
        {!s.desktop ? <p>These settings belong to the desktop app. This is the interface on its own.</p> : (
          <div className="kv">
            <b>Graphics card</b><span>{!st ? "" : st.gpu.detected ? `${st.gpu.name}, ${st.gpu.vram_gb} GB` : "None that can run a model"}</span>
            <b>Agents ready</b><span>{st ? `${ready} of ${st.agent_count}${away.size ? `. ${AGENTS.filter((a) => away.has(a)).join(", ")} needs the browser add-on` : ""}` : ""}</span>
            <b>Reports go to</b><span title={st?.report_defaults.output_dir}>The scanned folder, or <code>{st?.report_defaults.output_dir}</code></span>
            <b>Engine</b>{path === null ? <span className="eng">{s.cliPath ? <code title={s.cliPath}>{s.cliPath}</code> : s.engine === "missing" ? "Not found" : "Built in"}<button className="lk" onClick={() => setPath(s.cliPath ?? "")}>Change</button>{s.cliPath && <button className="lk" onClick={() => void s.clearCliPath()}>Use the built-in one</button>}</span>
              : <form className="eng" onSubmit={(e) => { e.preventDefault(); void s.setCliPath(path.trim()).then((ok) => ok && setPath(null)); }}><input className="inp" aria-label="Path to argus" autoFocus value={path} placeholder="Full path to argus" spellCheck={false} onChange={(e) => setPath(e.target.value)} onKeyDown={(e) => { if (e.key === "Escape") setPath(null); }} /><button className="lk" disabled={!path.trim()}>Save</button><button className="lk" type="button" onClick={() => setPath(null)}>Cancel</button></form>}
          </div>
        )}
      </section>
      {s.settingsError && <p className="warn seterr" role="alert">{s.settingsError}</p>}
    </>
  );
}
