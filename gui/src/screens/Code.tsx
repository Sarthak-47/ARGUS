// Code: the file is cut open at the line that lets the attack in. The two
// halves close again once the line is changed. The change is written by the
// model you chose, checked by the engine, and only saved when you say so. Once
// it is saved, Argus offers a test that fails if the hole ever comes back.

import { useEffect, useLayoutEffect, useMemo, useRef, type ReactNode } from "react";
import { coreModel, CopyButton, useWidth } from "../parts";
import { codePlace, currentFinding, patchOf, useStore, type Patch, type ProofTest } from "../store";
import { severityWord, type Finding, type Report } from "../adapter";
import { getStage } from "../scene/stage";
import { calm } from "../scene/gl";

export function Code() {
  const report = useStore((s) => s.report), selected = useStore(currentFinding), go = useStore((s) => s.go), w = useWidth();
  const withCode = useMemo(() => report?.findings.filter(codePlace) ?? [], [report]);
  const f = selected && codePlace(selected) ? selected : withCode[0];
  useLayoutEffect(() => {
    if (f) return;
    const s = getStage(), ex = w - 1440;
    s.onFrame = null;
    s.core.setModel({ layers: report?.layers.length ? report.layers.map((l) => l.id) : ["app", "source", "deps", "container", "tools"], marks: [] });
    s.show("core"); s.core.gaps(0.1); s.core.dims(() => 0);
    s.fade({ left: 520 + 0.15 * ex, right: 0 });
    s.pose({ x: 960 + 0.6 * ex, y: 470, z: 1.12, el: 24, yaw: 0, sw: 1, st: 0 });
  }, [f, w, report]);
  if (!report || !f) return (
    <div className="empty">
      <h1>No line to open.</h1>
      <p>{report ? `Nothing found in ${report.name} points at a line of code. Scan the repository behind it, with the app running, and Argus follows each attack to the line that let it in.` : "Once Argus has read a repository, the lines that need changing open up here."}</p>
      <button className="go" onClick={() => go("scan")}>{report ? "New scan" : "Start your first scan"}</button>
    </div>
  );
  return <File f={f} r={report} all={withCode} />;
}

const base = (p: string) => p.split(/[\\/]/).pop() ?? p;

function File({ f, r, all }: { f: Finding; r: Report; all: Finding[] }) {
  const s = useStore(), w = useWidth(), ex = w - 1440, place = codePlace(f)!, { snippet, patch, proof } = s, change = patchOf(patch);
  const closed = patch.state === "closed", ready = !!s.status?.resolved_provider && s.status.available;
  useEffect(() => { if (s.selected !== f.id) s.select(f.id); void s.loadSnippet(f); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [f.id, r]);

  const home = Math.max(0, r.layers.findIndex((l) => l.id === (f.attack && f.source ? "source" : f.layer)));
  const model = useMemo(() => coreModel({ ...r, findings: [f, ...r.findings.filter((q) => q !== f)].map((q) => (q === f ? { ...q, state: "open", aiDismissed: null } : q)) }), [r, f]);
  useLayoutEffect(() => {
    const st = getStage();
    st.onFrame = null;
    st.core.setModel(model); st.core.alone(home); st.core.select(f.id);
    st.core.gaps(0); st.core.dims(() => 0);
    st.show("core");
    st.fade({ left: -90, right: 960 + 0.72 * ex, top: 280 });
    st.pose({ x: 226 + 0.14 * ex, y: 470, z: 0.86 + ex * 0.0005, el: 38, yaw: 0, away: 1, sw: 0, st: f.attack ? 1 : 0 });
    return () => { st.core.fallback = 1; st.core.prog.clear(); };
  }, [model, home, f, ex]);
  useLayoutEffect(() => { const c = getStage().core; c.fallback = 0; c.prog.set(f.id, closed ? 0 : 1); getStage().wake(); }, [f, closed, model]);

  /* the two halves travel to where they land, instead of jumping there */
  const top = useRef<HTMLDivElement>(null), low = useRef<HTMLDivElement>(null), was = useRef<{ a: number; b: number; id: string } | null>(null);
  useLayoutEffect(() => {
    const a = top.current, b = low.current;
    if (!a || !b) { was.current = null; return; }
    const now = { a: a.offsetTop + a.offsetHeight, b: b.offsetTop, id: f.id }, old = was.current;
    was.current = now;
    if (!old || old.id !== f.id || calm()) return;
    ([[a, old.a - now.a], [b, old.b - now.b]] as const).forEach(([e, d]) => { if (Math.abs(d) > 1) e.animate([{ transform: `translateY(${d}px)` }, { transform: "none" }], { duration: 480, easing: "cubic-bezier(.77,0,.175,1)" }); });
  });

  const near = all.filter((q) => q !== f && base(codePlace(q)!.file) === base(place.file)).length;
  const at = all.indexOf(f), step = (d: number) => s.select(all[(at + d + all.length) % all.length].id);
  const cut = change ? change.line : place.line, removed = change ? change.before.length : 1;
  const lines = snippet?.lines ?? [], from = snippet?.start ?? 1;
  const above = lines.slice(0, Math.max(0, cut - from)), below = lines.slice(Math.max(0, cut - from + removed)), here = lines[place.line - from] ?? "";
  return (
    <>
      <div className="L">
        <h1 title={place.file}>{base(place.file)}</h1>
        <p>Line {place.line}. {f.title}, {severityWord(f.severity).toLowerCase()}{f.cvss != null && ` ${f.cvss}`}.{near > 0 && ` ${near} more in this file.`}</p>
      </div>
      <div className="steps">
        <div>
          <button className="alt" onClick={() => s.go("findings")}>Back to the finding</button>
          {all.length > 1 && <span><button className="lk" onClick={() => step(-1)}>Previous</button>{at + 1} of {all.length}<button className="lk" onClick={() => step(1)}>Next</button></span>}
        </div>
      </div>
      {closed && (proof.state === "ready" || proof.state === "saving") ? <Test t={proof.test} busy={proof.state === "saving"} /> : <div className={`cw${closed ? " fixed" : ""}`}>
        {snippet && !s.snippetError ? <Rows end refer={top} from={from} lines={above} /> : <div className="cd a blank"><p>{s.snippetError ?? "Opening the file."}</p></div>}
        {closed && change ? <div className="cd mended">{change.after.map((x, i) => <Row key={i} n={change.line + i} text={x} />)}</div> : (
          <div className="gap">
            <pre className="ln x"><u>{change ? change.line : place.line}</u><code>{change ? change.before.join("\n") || " " : here.trim() || f.evidence || " "}</code></pre>
            {change ? <pre className="ln y"><u>{change.line}</u><code>{change.after.join("\n") || "(removed)"}</code></pre> : <p className="ln y"><u /><span>{f.fix || "Argus has no ready advice for this one."}</span></p>}
            <Actions f={f} ready={ready} open={!!snippet} />
          </div>
        )}
        {snippet && !s.snippetError ? <Rows refer={low} from={change && closed ? change.line + change.after.length : cut + removed} lines={below} /> : <div className="cd b blank" />}
        {closed && change && (
          <div className="kept" role="status">
            <span>{proof.state === "saved" ? <>Test saved to {proof.test.test}. Run it with <code>{proof.test.run}</code></>
              : proof.state === "failed" ? `No test this time. ${proof.message}`
              : `Saved to ${base(change.file)}. The finding stays open until a new scan agrees.`}</span>
            <button className="alt" disabled={proof.state === "writing"} onClick={() => void s.undoPatch()}>{proof.state === "saved" ? "Undo both" : "Undo"}</button>
            {change.check?.state !== "open" && (proof.state === "none" || proof.state === "writing") && <button className="alt" disabled={proof.state === "writing"} onClick={() => void s.writeTest()}>{proof.state === "writing" ? "Writing it" : "Add a test"}</button>}
            <button className="go" disabled={s.running} onClick={() => { s.setKind("repo"); s.set({ target: r.target, attack: f.attack, url: f.endpoint.match(/https?:\/\/[^/\s]+/)?.[0] ?? "" }); s.go("scan"); }}>{f.attack ? "Attack again to confirm" : "Scan again to confirm"}</button>
          </div>
        )}
      </div>}
    </>
  );
}

/** The whole test, before anything is saved. The type shrinks a little so a long one still fits, and past that lines wrap. */
function Test({ t, busy }: { t: ProofTest; busy: boolean }) {
  const s = useStore(), rows = t.text.trimEnd().split("\n");
  // 1250 is the pane's width in characters times the type size.
  const wide = Math.max(11, Math.min(14, 1250 / Math.max(...rows.map((x) => x.length)))), fit = Math.floor(1250 / wide);
  const high = Math.min(22, 590 / rows.reduce((n, x) => n + Math.max(1, Math.ceil(x.length / fit)), 0));
  return (
    <div className="cw tst">
      <p><b>{t.test}</b><span>{t.proof}</span></p>
      <div className="cd" style={{ lineHeight: `${high}px`, fontSize: Math.min(wide, high * 0.78) }}>{rows.map((x, i) => <div key={i}><u>{i + 1}</u><span>{x || " "}</span></div>)}</div>
      <div className="kept">
        <span>Needs {t.needs}</span>
        <button className="alt" disabled={busy} onClick={() => useStore.setState({ proof: { state: "none" } })}>Leave it</button>
        <button className="go" disabled={busy} onClick={() => void s.saveTest()}>Save the test</button>
      </div>
    </div>
  );
}

function Actions({ f, ready, open }: { f: Finding; ready: boolean; open: boolean }) {
  const s = useStore(), p = s.patch, model = s.status?.model ?? "The model";
  const row = (note: ReactNode, ...buttons: ReactNode[]) => <div className="rw">{buttons}<span role="status">{note}</span></div>;
  const copy = f.fix ? <CopyButton key="c" className="alt" text={f.fix}>Copy the fix</CopyButton> : null;
  if (p.state === "writing") return row(`${model} is writing the change, and Argus will try it on a private copy. Nothing is saved yet.`, <button key="w" className="go" disabled>Writing it</button>);
  if (p.state === "ready" || p.state === "closing") return row(<Verdict p={p.patch} />, <button key="a" className="go" disabled={p.state === "closing"} onClick={() => void s.applyPatch()}>{{ closes: "Close the hole", open: "Save it anyway", unproven: "Save the change" }[p.patch.check?.state ?? "closes"]}</button>, <button key="n" className="alt" onClick={() => useStore.setState({ patch: { state: "none" } })}>Leave it</button>);
  if (p.state === "failed") return row(p.message || "The model couldn’t write a change that fits this file.", <button key="r" className="go" onClick={() => void s.writePatch(f)}>Try again</button>, copy);
  if (!s.desktop || !open) return row("", copy);
  if (!ready) return row(<>Argus can write the change itself once it has a model. <button className="lk" onClick={() => s.go("settings")}>Choose one</button></>, copy);
  return row("You see the change before anything is saved.", <button key="w" className="go" onClick={() => void s.writePatch(f)}>Write the change</button>, copy);
}

/** What happened on the private copy first, then what the change does. */
function Verdict({ p }: { p: Patch }) {
  const c = p.check, why = p.explanation || "Swaps the filled lines for the outlined ones.";
  return c ? <><b className={`vd ${c.state}`}>{c.label}</b> {c.state === "closes" && !c.more_to_do ? why : c.text}</> : <>{why}</>;
}

function Rows({ from, lines, end, refer }: { from: number; lines: string[]; end?: boolean; refer: React.RefObject<HTMLDivElement | null> }) {
  return <div className={`cd ${end ? "a" : "b"}`} ref={refer}><div>{lines.map((t, i) => <Row key={i} n={from + i} text={t} />)}</div></div>;
}
const Row = ({ n, text }: { n: number; text: string }) => <div className="row"><u>{n}</u>{text}</div>;
