// The one canvas behind every screen, and the loop that draws it. Screens don't
// own the scene; they set targets on it and read positions back from it.

import { PIXEL, calm, makeRenderer, onTheme, syncTheme } from "./gl";
import { makeCore, type Core, type Pose } from "./core";
import { makeBore, type Bore } from "./bore";

/** The stage is always 900 units tall. Its width follows the window's shape. */
export const STAGE_H = 900;
export const stageWidth = (): number => Math.round(Math.max(1440, Math.min(2100, (STAGE_H * innerWidth) / innerHeight)));

/** Soft edges of the canvas on each side, so it fades out behind the text. */
export interface Fade { left: number; right: number; top?: number }

type View = "core" | "bore";

function make() {
  const canvas = document.createElement("canvas");
  canvas.id = "scene";
  canvas.setAttribute("aria-hidden", "true");
  const renderer = makeRenderer(canvas);
  const core: Core = makeCore(renderer);
  let bore: Bore | null = null, boreAgents = 0;
  let view: View = "core", width = 1440, scale = 1, swap = 0, onFrame: ((t: number) => void) | null = null, awake = 0;

  const size = (w: number, k: number) => {
    width = w; scale = k;
    const ratio = Math.max(1, Math.min(2, (devicePixelRatio || 1) * k));
    PIXEL.value = ratio;
    renderer?.setPixelRatio(ratio);
    renderer?.setSize(w, STAGE_H, false);
    core.size(w, STAGE_H);
    wake();
  };
  const wake = (ms = 1500) => { awake = Math.max(awake, performance.now() + ms); if (calm()) still(); };

  /* reduced motion: draw a settled frame when something changes, and no loop */
  let queued = 0;
  const still = () => { if (!queued) queued = requestAnimationFrame(() => { queued = 0; frame(performance.now()); }); };
  let odd = false;
  const frame = (now: number) => {
    const t = now / 1000;
    onFrame?.(t);
    core.tick(t);
    if (view === "bore" && bore) bore.draw(t); else core.draw();
  };
  const loop = (now: number) => {
    requestAnimationFrame(loop);
    if (document.hidden || calm()) return;
    /* once everything has come to rest, half the frame rate is plenty */
    odd = !odd;
    if (odd && now > awake && core.resting && view === "core") return;
    frame(now);
  };

  const api = {
    canvas, core,
    get ok() { return renderer !== null; },
    get width() { return width; },
    get scale() { return scale; },
    get bore() { return bore; },
    /** The bored core for a given number of agents (its shaders are sized to it). */
    boreFor(agents: number): Bore {
      if (!bore || boreAgents !== agents) { bore?.free(); bore = makeBore(renderer, agents); boreAgents = agents; }
      return bore;
    },
    size, wake,
    fade(f: Fade) {
      canvas.style.setProperty("--ml", `${f.left}px`);
      canvas.style.setProperty("--mr", `${f.right}px`);
      canvas.style.setProperty("--mt", `${f.top ?? 30}px`);
    },
    /** Move the core. `snap` skips the springs. */
    pose(p: Pose, snap = false) { core.pose({ roll: 0, fan: 1, away: 0, ...p }); if (snap || calm()) core.snap(); wake(); },
    show(v: View) {
      clearTimeout(swap);
      if (v === view) { canvas.style.opacity = "1"; return; }
      const go = () => { view = v; if (v === "bore") bore?.enter(); canvas.style.opacity = "1"; wake(); };
      if (calm()) return go();
      canvas.style.opacity = "0";
      swap = window.setTimeout(go, 170);
    },
    get view() { return view; },
    /** Called before every frame by the screen that is open. */
    set onFrame(f: ((t: number) => void) | null) { onFrame = f; wake(); },
    spin(x: number, y: number) { if (view === "bore") bore?.spin(x, y); else core.spin(x, y); wake(); },
  };
  onTheme(() => wake());
  syncTheme();
  requestAnimationFrame(loop);
  return api;
}

export type Stage = ReturnType<typeof make>;
let stage: Stage | null = null;
export const getStage = (): Stage => (stage ??= make());
