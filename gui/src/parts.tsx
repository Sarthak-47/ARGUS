// Small shared pieces: the sliced sphere, the bar, and the stage that scales
// one fixed-height layout to any window.

import { createContext, useContext, useEffect, useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { getStage, stageWidth, STAGE_H } from "./scene/stage";
import type { CoreModel } from "./scene/core";
import type { Report } from "./adapter";
import { useStore, type Screen } from "./store";
import { chooseTheme, currentTheme, followSystem, type Theme } from "./theme";

const Width = createContext(1440);
/** Width of the stage in its own units: 1440 on a 16:10 window, up to 2100. */
export const useWidth = (): number => useContext(Width);

export function StageFrame({ children }: { children: ReactNode }) {
  const [fit, setFit] = useState(() => measure());
  const host = useRef<HTMLDivElement>(null), stage = getStage();
  useLayoutEffect(() => {
    const el = host.current!;
    el.append(stage.canvas);
    return () => stage.canvas.remove();
  }, [stage]);
  useLayoutEffect(() => {
    document.documentElement.style.setProperty("--W", `${fit.w}px`);
    stage.size(fit.w, fit.k);
  }, [fit, stage]);
  useEffect(() => {
    const f = () => setFit(measure());
    addEventListener("resize", f);
    return () => removeEventListener("resize", f);
  }, []);
  return (
    <Width.Provider value={fit.w}>
      <div className="stage" style={{ transform: `translate(${fit.x}px,${fit.y}px) scale(${fit.k})` }}>
        <Grab />
        <div ref={host} className="art" />
        {children}
      </div>
    </Width.Provider>
  );
}
function measure() {
  const w = stageWidth(), k = Math.min(innerWidth / w, innerHeight / STAGE_H);
  return { w, k, x: (innerWidth - w * k) / 2, y: (innerHeight - STAGE_H * k) / 2 };
}

/** Drag anywhere on the background to turn the core. */
function Grab() {
  const at = useRef<[number, number] | null>(null), stage = getStage();
  return (
    <div className="grab"
      onPointerDown={(e) => { at.current = [e.clientX, e.clientY]; e.currentTarget.setPointerCapture(e.pointerId); }}
      onPointerMove={(e) => { if (!at.current) return; stage.spin(e.clientX - at.current[0], e.clientY - at.current[1]); at.current = [e.clientX, e.clientY]; }}
      onPointerUp={() => { at.current = null; }} onPointerCancel={() => { at.current = null; }} />
  );
}

/** The sphere cut into the project's layers, filled down to where the finding got. */
export function Glyph({ n = 4, to = n - 1, from = 0, proven = false }: { n?: number; to?: number; from?: number; proven?: boolean }) {
  const r = 10, gap = n > 1 ? Math.min(2.6, 9 / (n - 1)) : 0, h = 20 / n, top = (34 - 20 - gap * (n - 1)) / 2 + r;
  return (
    <svg className="gl" viewBox="0 0 24 34" aria-hidden="true">
      {Array.from({ length: n }, (_, k) => {
        const a = -r + k * h, b = a + h, x1 = Math.sqrt(Math.max(0, r * r - a * a)), x2 = Math.sqrt(Math.max(0, r * r - b * b)), y = top + k * gap, f = (v: number) => v.toFixed(2);
        return <path key={k} className={k >= from && k <= to ? (proven ? "h" : "f") : undefined}
          d={`M${f(12 - x1)} ${f(a + y)}A10 10 0 0 0 ${f(12 - x2)} ${f(b + y)}H${f(12 + x2)}A10 10 0 0 0 ${f(12 + x1)} ${f(a + y)}Z`} />;
      })}
    </svg>
  );
}

const NAV: [Screen, string][] = [["overview", "Overview"], ["live", "Live attack"], ["findings", "Findings"], ["code", "Code"], ["settings", "Settings"]];

export function Bar() {
  const screen = useStore((s) => s.screen), go = useStore((s) => s.go), running = useStore((s) => s.running);
  const [theme, setTheme] = useState<Theme>(currentTheme);
  useEffect(() => followSystem(() => setTheme(currentTheme())), []);
  const pick = (t: Theme) => { chooseTheme(t); setTheme(t); };
  return (
    <header className="bar">
      <button className="lg" onClick={() => go("overview")}><Glyph />Argus</button>
      <nav>
        {NAV.map(([id, name]) => (
          <button key={id} className={screen === id ? "on" : ""} aria-current={screen === id ? "page" : undefined} onClick={() => go(id)}>
            {id === "live" && running ? "Running now" : name}
          </button>
        ))}
      </nav>
      <div className="r">
        <div className="themes" role="group" aria-label="Theme">
          <button aria-label="Vermilion" aria-pressed={theme === "vermilion"} onClick={() => pick("vermilion")}><i style={{ background: "#ff4a1c" }} /></button>
          <button aria-label="Night" aria-pressed={theme === "night"} onClick={() => pick("night")}><i style={{ background: "#4a57e0" }} /></button>
        </div>
        <button className="go" style={{ visibility: screen === "scan" ? "hidden" : undefined }} disabled={running} onClick={() => go("scan")}>New scan</button>
      </div>
    </header>
  );
}

/** A row of choices where one is picked. */
export function Seg<T extends string>({ label, value, options, onPick }: { label: string; value: T; options: { id: T; name: string }[]; onPick: (v: T) => void }) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((o) => <button key={o.id} aria-pressed={o.id === value} onClick={() => onPick(o.id)}>{o.name}</button>)}
    </div>
  );
}

export function CopyButton({ text, children, className }: { text: string; children: ReactNode; className?: string }) {
  const [done, setDone] = useState(false);
  useEffect(() => { if (!done) return; const t = setTimeout(() => setDone(false), 1500); return () => clearTimeout(t); }, [done]);
  return <button className={className} onClick={() => { navigator.clipboard?.writeText(text).then(() => setDone(true), () => {}); }}>{done ? "Copied" : children}</button>;
}

/** The drawing for a finished report. */
export function coreModel(r: Report): CoreModel {
  const at = (id: string) => r.layers.findIndex((l) => l.id === id), source = at("source");
  return {
    layers: r.layers.map((l) => l.id),
    marks: r.findings.filter((f) => f.state !== "ignored" && !f.aiDismissed && at(f.layer) >= 0).map((f) => ({
      id: f.id, layer: at(f.layer), depth: f.reach === "source" && source >= 0 ? source : at(f.layer), proven: !!f.reach, attack: f.attack && f.layer === "app", via: f.provenBy ?? undefined,
    })),
  };
}

export const vars = (v: Record<string, string | number>): CSSProperties => v as CSSProperties;

export const plural = (n: number, one: string, many = `${one}s`): string => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
const NUMBERS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"];
export const word = (n: number): string => NUMBERS[n] ?? n.toLocaleString("en");

export function when(ts: number | null): string {
  if (!ts) return "";
  const d = new Date(ts * 1000), today = new Date(), days = Math.round((new Date(today.toDateString()).getTime() - new Date(d.toDateString()).getTime()) / 864e5);
  const time = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  return days === 0 ? `today at ${time}` : days === 1 ? `yesterday at ${time}` : `on ${d.toLocaleDateString("en-GB", { day: "numeric", month: "long" })}`;
}
export const clock = (s: number): string => {
  const m = Math.floor(s / 60), h = Math.floor(m / 60);
  return h ? `${h}:${String(m % 60).padStart(2, "0")}:${String(Math.floor(s % 60)).padStart(2, "0")}` : `${m}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
};
