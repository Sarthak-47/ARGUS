// The home page's core. It is the app's own 3D core (../src/scene), fixed behind
// the page: every section is one pose, and scrolling moves between them.
// `npm run build:site` bundles this into website/assets/core.js.

import { PIXEL, calm, makeRenderer, onTheme, syncTheme } from "../src/scene/gl";
import { makeCore, type CoreModel, type Mark } from "../src/scene/core";

/* What `argus audit` found in a small test app: its layers, and how deep each
   finding went. Two attacks stopped in the app, three reached the code. */
const attack = (id: string, depth: number, proven = true): Mark => ({ id, layer: 0, depth, proven, attack: true });
const read = (id: string, layer: number): Mark => ({ id, layer, depth: layer, proven: false, attack: false });
const MODEL: CoreModel = {
  layers: ["app", "source", "deps", "pipeline"],
  marks: [
    attack("ssti", 1), attack("ssrf", 1), attack("cors", 0), attack("clickjacking", 0), attack("xss", 1), attack("idor", 0, false),
    read("secret", 1), read("hash", 1), read("debug", 1), read("flask", 2), read("yaml", 2), read("jinja", 2), read("workflow", 3), read("script", 3), read("docker", 3),
  ],
};
const ATTACKS = MODEL.marks.filter((m) => m.attack).map((m) => m.id);

/** One section's pose: x and y are fractions of the window, `clear` is how much of the left is kept for text (vw). */
interface Look { x: number; y: number; z: number; el: number; yaw: number; gap: number; swarm: number; streams: number; clear: number; focus: number }
const base: Look = { x: 0.72, y: 0.54, z: 1, el: 24, yaw: 0, gap: 0, swarm: 1, streams: 1, clear: 44, focus: -1 };
const LOOKS: Record<string, Partial<Look>> = {
  hero: { x: 0.745, y: 0.6, z: 1.24, clear: 44 },
  duo: { x: 0.5, y: 0.57, gap: 0.95, swarm: 0.55, clear: -20 },
  layer: { x: 0.75, z: 1.3, el: 30, gap: 1.05 },
  agents: { x: 0.84, y: 0.54, z: 1.02, streams: 0, clear: 60 },
  proof: { x: 0.8, y: 0.57, z: 1.02, yaw: 0.5, gap: 0.8, clear: 54 },
  misses: { x: 0.83, y: 0.57, z: 0.94, el: 18, gap: 0.3, clear: 58 },
  aside: { x: 0.9, y: 0.56, z: 0.8, el: 20, gap: 0.12, swarm: 0.7, clear: 68 },
  install: { x: 0.87, y: 0.57, z: 0.98, streams: 0, clear: 64 },
};

function start(canvas: HTMLCanvasElement): void {
  const small = matchMedia("(max-width: 860px)");
  const renderer = makeRenderer(canvas);
  if (!renderer) { document.documentElement.classList.add("flat"); return; }
  const core = makeCore(renderer, small.matches ? 24000 : 60000);
  core.setModel(MODEL);
  syncTheme();
  /* site.js changes the theme on <html>; the scene reads its colours from there */
  new MutationObserver(syncTheme).observe(document.documentElement, { attributeFilter: ["data-theme"] });

  const parts = [...document.querySelectorAll<HTMLElement>("main [data-look]")];
  let layer = 0;
  const looks = parts.map((p): Look => {
    const l = { ...base, ...LOOKS[p.dataset.look ?? ""] };
    if (p.dataset.look === "layer") l.focus = layer++;
    return l;
  });

  let W = 0, H = 0, edges: [number, number][] = [];
  const measure = () => {
    edges = parts.map((p) => { const r = p.getBoundingClientRect(); return [r.top + scrollY, r.height]; });
    wake();
  };
  const resize = () => {
    W = canvas.clientWidth; H = canvas.clientHeight;
    const ratio = Math.min(small.matches ? 1.75 : 2, devicePixelRatio || 1);
    PIXEL.value = ratio;
    renderer.setPixelRatio(ratio);
    renderer.setSize(W, H, false);
    core.size(W, H);
    measure();
  };

  /* agents: the one being shown is picked out of the swarm */
  const wall = document.querySelector<HTMLElement>("#wall"), line = document.querySelector<HTMLElement>("#role");
  const names = wall ? [...wall.querySelectorAll<HTMLButtonElement>("button")] : [];
  let auto = names.findIndex((b) => b.getAttribute("aria-pressed") === "true"), held = -1;
  const say = (i: number) => {
    names.forEach((b, k) => b.setAttribute("aria-pressed", String(k === i)));
    if (line && names[i]) line.innerHTML = `<b>${names[i].textContent}</b> ${names[i].dataset.role ?? ""}`;
    wake();
  };
  const hold = (e: Event) => {
    const i = names.indexOf((e.target as Element).closest("button") as HTMLButtonElement);
    if (i >= 0 && i !== held) { held = i; say(i); }
  };
  const drop = () => { if (held >= 0) { auto = held; held = -1; } };
  if (wall) {
    for (const t of ["pointerover", "focusin", "click"]) wall.addEventListener(t, hold);
    wall.addEventListener("pointerleave", drop);
    wall.addEventListener("focusout", drop);
  }

  const born = performance.now();
  let here = 0, lean = 0;
  const smooth = (v: number) => v * v * (3 - 2 * v);
  const pose = () => {
    const mid = scrollY + H / 2, still = calm(), narrow = small.matches;
    let i = 0, f = 0;
    edges.forEach(([top, h], k) => { if (top <= mid) { i = k; f = Math.min(1, (mid - top) / h); } });
    here = i;
    const a = looks[i], b = looks[Math.min(looks.length - 1, i + 1)], p = looks[Math.max(0, i - 1)];
    /* hold the section's own pose through its middle, and meet the next one halfway at the edge */
    const on = still ? 0 : smooth(Math.max(0, (f - 0.62) / 0.38)) / 2, back = still ? 0 : smooth(Math.max(0, (0.38 - f) / 0.38)) / 2;
    const mix = (k: keyof Look) => a[k] + (b[k] - a[k]) * on + (p[k] - a[k]) * back;

    const el = narrow ? 24 : mix("el"), gap = narrow ? Math.min(0.62, mix("gap")) : mix("gap");
    const z = narrow ? Math.min(0.5, (W / H) * 1.02) : mix("z") * Math.min(1, W / H / 1.55);
    let y = narrow ? 0.29 : mix("y");
    if (a.focus >= 0 && !narrow) {
      /* bring the slice being described level with its text */
      const k = a.focus, g = core.T.g0 * 1.02, h = (core.cut(k) + core.cut(k + 1)) / 2 + g * (1.5 - k);
      y = 0.52 + (h * Math.cos((el * Math.PI) / 180) * (z / core.T.z) * unitAt(z)) / H;
    }
    core.pose({ x: (narrow ? 0.5 : mix("x")) * W, y: y * H, z, el, yaw: mix("yaw") + lean, sw: mix("swarm"), st: mix("streams"), away: 0, roll: 0, fan: 1 });
    core.gaps(gap);
    core.dims((k) => (a.focus < 0 || a.focus === k ? 0 : 0.8));
    core.AG.value = parts[i].dataset.look === "agents" ? (held >= 0 ? held : auto) : -1;

    /* the attacks start as the page opens, and everything they reach is cut by the time the core opens up */
    const since = (performance.now() - born) / 1000;
    ATTACKS.forEach((id, k) => core.prog.set(id, still || i > 0 ? 1 : smooth(Math.max(0, Math.min(1, (since - 0.5 - k * 0.35) / 2.2)))));

    const clear = `${narrow ? -30 : a.clear}vw`;
    if (canvas.style.getPropertyValue("--clear") !== clear) canvas.style.setProperty("--clear", clear);
    canvas.style.opacity = narrow && a.clear > 52 && parts[i].dataset.look !== "agents" ? "0" : "1";
  };
  const unitAt = (z: number) => (H / 2 / Math.tan(Math.PI / 12) / 18.4) * z;

  let awake = 0, queued = 0, odd = false;
  const frame = (now: number) => { pose(); core.tick(now / 1000, 4.5); core.draw(); };
  function wake(ms = 1600) {
    awake = Math.max(awake, performance.now() + ms);
    if (calm() && !queued) queued = requestAnimationFrame((t) => { queued = 0; frame(t); });
  }
  const loop = (now: number) => {
    requestAnimationFrame(loop);
    if (document.hidden || calm()) return;
    odd = !odd;
    if (odd && now > awake && core.resting) return; // nothing but the swarm is moving: half the rate is plenty
    frame(now);
  };

  addEventListener("resize", resize);
  addEventListener("scroll", () => wake(), { passive: true });
  addEventListener("pointermove", (e) => { if (!calm() && e.pointerType === "mouse") { lean = (e.clientX / innerWidth - 0.5) * 0.5; wake(400); } }, { passive: true });
  new ResizeObserver(measure).observe(document.querySelector("main")!);
  onTheme(() => wake());
  let from: [number, number] | null = null;
  canvas.addEventListener("pointerdown", (e) => { if (e.pointerType === "mouse") { from = [e.clientX, e.clientY]; canvas.setPointerCapture(e.pointerId); } });
  canvas.addEventListener("pointermove", (e) => { if (from) { core.spin(e.clientX - from[0], e.clientY - from[1]); from = [e.clientX, e.clientY]; wake(); } });
  for (const t of ["pointerup", "pointercancel"]) canvas.addEventListener(t, () => { from = null; });
  setInterval(() => { if (names.length && held < 0 && !calm() && !document.hidden && parts[here]?.dataset.look === "agents") { auto = (auto + 1) % names.length; say(auto); } }, 2400);

  resize();
  pose();
  core.snap();
  requestAnimationFrame(loop);
  wake();
  canvas.classList.add("on");
}

const canvas = document.querySelector<HTMLCanvasElement>("#core");
if (canvas) start(canvas);
