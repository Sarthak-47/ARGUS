// The core: one solid cut into as many slices as the project has layers, with
// the agents' swarm around it and one stream per attack. Every screen shares
// it; a change of screen is only a new set of spring targets.

import {
  BoxGeometry, CircleGeometry, Color, CylinderGeometry, Group, InstancedMesh, LatheGeometry, Matrix4, PerspectiveCamera, Quaternion,
  RingGeometry, Scene, SphereGeometry, Vector2, Vector3, Vector4, type Mesh, type Points, type ShaderMaterial, type WebGLRenderer,
} from "three";
import { TIME, calm, dispose, dust, flat, matte, mesh, onTheme, rng, tintInto, COL } from "./gl";

/** One finding, as the core draws it. */
export interface Mark {
  id: string;
  /** Slice the finding sits in. */
  layer: number;
  /** Deepest slice an attack reached. Equal to `layer` for anything only read. */
  depth: number;
  proven: boolean;
  /** Came from an agent, so a stream leads to it from outside. */
  attack: boolean;
  /** For something read in the code that an attack later came in through: that attack's id. */
  via?: string;
}
export interface CoreModel { layers: string[]; marks: Mark[] }

export const RADIUS = 2.45;
const GAP = 1.02, DIST = 18.4, FOV = 30, MAX_LAYERS = 8, MAX_STREAMS = 14, PER_SLICE = 12;
const rad = (y: number) => Math.sqrt(Math.max(0, RADIUS * RADIUS - y * y));

/** Heights of the cuts, top to bottom. The two rounded ends are a third thicker. */
export function cuts(n: number): number[] {
  if (n <= 1) return [RADIUS, -RADIUS];
  const w = Array.from({ length: n }, (_, i) => (i === 0 || i === n - 1 ? 4 / 3 : 1));
  const total = w.reduce((a, b) => a + b, 0);
  const out = [RADIUS];
  for (let i = 0; i < n; i++) out.push(i === n - 1 ? -RADIUS : out[i] - (w[i] / total) * 2 * RADIUS);
  return out;
}

/** Texture of small blocks on each kind of layer, so they can be told apart. */
const BLOCKS: Record<string, { s: number; h: number; skip: number; w: number; d: number }> = {
  source: { s: 0.17, h: 0.09, skip: 0.24, w: 0.68, d: 0.68 },
  deps: { s: 0.27, h: 0.16, skip: 0.34, w: 0.68, d: 0.68 },
  models: { s: 0.36, h: 0.2, skip: 0.5, w: 0.62, d: 0.62 },
  container: { s: 0.4, h: 0.13, skip: 0.3, w: 0.88, d: 0.6 },
  pipeline: { s: 0.3, h: 0.05, skip: 0.5, w: 0.86, d: 0.3 },
  tools: { s: 0.23, h: 0.07, skip: 0.55, w: 0.3, d: 0.86 },
};

/** Places on the top where attacks go in: a hand-placed first eight, then a spiral. */
const ENTRY: [number, number][] = [[-1.05, 0.8], [1.1, 0.85], [0.02, 1.52], [-1.5, -0.35], [1.55, 0.2], [0.45, -1.0], [-0.66, 1.5], [1.3, -0.6]];
for (let i = 0; ENTRY.length < MAX_STREAMS && i < 200; i++) {
  const r = 1.62 * Math.sqrt((i + 0.5) / 60), t = i * 2.39996, p: [number, number] = [r * Math.cos(t), r * Math.sin(t)];
  if (ENTRY.every((q) => Math.hypot(q[0] - p[0], q[1] - p[1]) > 0.46)) ENTRY.push(p);
}

const SCALARS = ["x", "y", "z", "el", "yaw", "away", "roll", "fan", "sw", "st"] as const;
export type Pose = Partial<Record<(typeof SCALARS)[number], number>>;

interface Dec { h: Group; b: Mesh; pin?: Group; id: string; k: number; attack: boolean; stream: number }

export type Core = ReturnType<typeof makeCore>;

export function makeCore(r: WebGLRenderer | null, swarm = 66000) {
  const sc = new Scene(), root = new Group(), cam = new PerspectiveCamera(FOV, 1.6, 0.1, 200);
  sc.add(root);
  /* spring targets, positions and speeds */
  const T: Record<string, number> = { x: 690, y: 440, z: 0.92, el: 26, yaw: 0, away: 0, roll: 0, fan: 1, sw: 1, st: 1 };
  for (let k = 0; k < MAX_LAYERS; k++) { T[`g${k}`] = 0; T[`d${k}`] = 0; }
  const X = { ...T }, V: Record<string, number> = Object.fromEntries(Object.keys(T).map((k) => [k, 0]));

  const dim = Array.from({ length: MAX_LAYERS }, () => ({ value: 0 }));
  const cols = Array.from({ length: MAX_LAYERS }, () => ({ value: new Color() }));
  const SW = { value: 1 }, ST = { value: 1 }, AG = { value: -1 }, FN = { value: 1 }, OFF = { value: 0 }, SEL = { value: -1 };
  const Q = Array.from({ length: MAX_STREAMS }, () => new Vector4(0, 0, 4.6, 0));
  const off = new Array(MAX_LAYERS).fill(0) as number[];

  root.add(dust(swarm, (i, q) => [[i % 21, q() * 6.2832, (q() + q() + q() - 1.5) / 1.5, q()], [0, 0, 0, 0]],
    `p=ribbon(a,3.75,.55);p.y*=.95;al=.85*SW;if(abs(a.x-AG)<.5){vec3 q=normalize(p);p=q*(3.55+.22*(length(p)-3.75));h=1.;s=1.35;al=SW;}`,
    { SW, AG }, 12, 24, "uniform float SW,AG;"));

  let n = 1, cut = cuts(1), slices: Group[] = [], decs: Dec[] = [], streamIds: string[] = [], streams: Points | null = null;
  let body: Group | null = null, W = 1440, H = 900, last: number | null = null, dy = 0, dp = 0, selected: string | null = null, key = "";
  /** How far each finding's hole has got, 0 to 1. Missing means `fallback`. */
  const prog = new Map<string, number>();
  let fallback = 1;
  const progress = (id: string) => prog.get(id) ?? fallback;

  const paint = () => { for (let k = 0; k < n; k++) tintInto(cols[k].value, k, n); };
  onTheme(paint);

  function setModel(m: CoreModel): void {
    const next = JSON.stringify(m);
    if (next === key) return;
    key = next;
    n = Math.max(1, Math.min(MAX_LAYERS, m.layers.length));
    cut = cuts(n);
    if (body) dispose(body);
    if (streams) dispose(streams);
    body = new Group(); root.add(body);
    slices = []; decs = []; streamIds = [];
    const rn = rng(4), DM = "uniform float DM;", dimmed = "c=mix(c,B,DM*.86);";

    /* which findings get drawn, and where */
    const attacks = m.marks.filter((q) => q.attack).slice(0, MAX_STREAMS);
    const place = new Map<string, [number, number]>();
    attacks.forEach((q, i) => { place.set(q.id, ENTRY[i]); streamIds.push(q.id); });
    const reads: Mark[] = [];
    for (let k = 0; k < n; k++) {
      const R = (k ? rad(cut[k]) : 1.95) - 0.34, taken = attacks.filter((q) => q.depth >= k).map((q) => place.get(q.id)!);
      let i = 0, used = 0;
      for (const q of m.marks) {
        if (q.attack || q.layer !== k || used >= PER_SLICE) continue;
        if (q.via && place.has(q.via)) { place.set(q.id, place.get(q.via)!); continue; } // drawn as the hole itself
        for (; i < 90; i++) {
          const a = R * Math.sqrt((i + 0.6) / 26), t = i * 2.39996 + k * 1.3 + 0.7, p: [number, number] = [a * Math.cos(t), a * Math.sin(t)];
          if (a > R) { i = 90; break; }
          if (taken.every((z) => Math.hypot(z[0] - p[0], z[1] - p[1]) > 0.44)) { place.set(q.id, p); taken.push(p); reads.push(q); used++; i++; break; }
        }
      }
    }

    for (let k = 0; k < n; k++) {
      const g = new Group(), u = { DM: dim[k] }, pts: Vector2[] = [];
      body.add(g); slices.push(g);
      const f0 = Math.asin(cut[k + 1] / RADIUS), f1 = Math.asin(cut[k] / RADIUS);
      for (let i = 0; i <= 26; i++) { const y = RADIUS * Math.sin(f0 + ((f1 - f0) * i) / 26); pts.push(new Vector2(Math.max(0.001, rad(y)), y)); }
      mesh(new LatheGeometry(pts, 120), matte(cols[k], "float f=pow(1.-abs(N.z),3.);c=mix(c,L,f*.35);" + dimmed, u, { double: true, head: DM }), g);
      const cap = (y: number, up: boolean) => {
        const c = mesh(new CircleGeometry(rad(y), 120), matte(cols[k], "float q=length(o.xy);c=mix(c,L,.10+.10*smoothstep(.04,.0,abs(fract(q*2.4)-.5)));" + dimmed, u, { head: DM }), g);
        c.rotation.x = up ? -Math.PI / 2 : Math.PI / 2;
        c.position.y = y;
      };
      if (k) cap(cut[k], true);
      if (k < n - 1) cap(cut[k + 1], false);

      const here = [...attacks.filter((q) => q.depth >= k), ...reads.filter((q) => q.layer === k)];
      const b = BLOCKS[m.layers[k]];
      if (k && b) {
        const list: number[][] = [], c = Math.ceil(RADIUS / b.s);
        for (let i = -c; i <= c; i++) for (let j = -c; j <= c; j++) {
          const x = i * b.s, z = j * b.s;
          if (Math.hypot(x, z) > rad(cut[k]) - 0.2 || rn() < b.skip) continue;
          if (here.some((q) => { const p = place.get(q.id)!; return Math.hypot(p[0] - x, p[1] - z) < 0.1 + b.s * 0.8; })) continue;
          const h = b.h * (0.4 + rn() * 1.2);
          list.push([x, cut[k] + h / 2, z, b.s * b.w, h, b.s * b.d]);
        }
        const im = new InstancedMesh(new BoxGeometry(1, 1, 1), matte(cols[k], "c=mix(c,L,.16+.34*step(.5,N.y));" + dimmed, u, { head: DM }), list.length);
        const M = new Matrix4(), q = new Quaternion();
        list.forEach((v, i) => im.setMatrixAt(i, M.compose(new Vector3(v[0], v[1], v[2]), q, new Vector3(v[3], v[4], v[5]))));
        im.frustumCulled = false;
        g.add(im);
      }

      for (const f of here) {
        const p = place.get(f.id)!, h = new Group(), c = f.proven ? COL.hit : COL.sus;
        g.add(h);
        if (k) h.position.set(p[0], cut[k] + 0.012, p[1]);
        else { h.position.set(p[0], rad(Math.hypot(p[0], p[1])), p[1]).multiplyScalar(1.004); h.lookAt(h.position.clone().multiplyScalar(3)); }
        mesh(f.proven ? new CircleGeometry(k ? 0.13 : 0.17, 40) : new RingGeometry(0.09, 0.13, 40), flat(c), h);
        const ring = mesh(new RingGeometry(k ? 0.19 : 0.25, k ? 0.215 : 0.28, 48), flat(c), h);
        if (k) h.rotation.x = -Math.PI / 2;
        /* something found by reading is easy to lose between the blocks, so the open one gets a pin */
        let pin: Group | undefined;
        if (!f.attack) {
          pin = new Group(); h.add(pin);
          const post = mesh(new CylinderGeometry(0.017, 0.017, 0.62, 10), flat(c), pin);
          post.rotation.x = Math.PI / 2; post.position.z = 0.31;
          mesh(new SphereGeometry(0.085, 24, 16), matte(c), pin).position.z = 0.66;
        }
        decs.push({ h, b: ring, pin, id: f.id, k, attack: f.attack, stream: f.attack ? streamIds.indexOf(f.id) : -1 });
      }
    }

    attacks.forEach((q, i) => { const p = ENTRY[i]; Q[i].set(p[0], p[1], 4.6, q.proven ? 1 : 0); depths[i] = q.depth; });
    const S = attacks.length;
    streams = S ? dust(3400 * S, (i, q) => [[i % S, q(), q(), q()], [q(), q(), 0, 0]],
      `int I=int(a.x+.5);vec4 q=vec4(0.);for(int i=0;i<${MAX_STREAMS};i++)if(i==I)q=Q[i];float dome=sqrt(6.0025-dot(q.xy,q.xy))+OFF;float u=fract(a.y+T*(.10+.07*a.z));float y=mix(4.6+OFF*.35,q.z,u);
float fan=FN*smoothstep(dome-.05,4.6+OFF*.35,y);float R=mix(.028,.62*sqrt(b.x),fan);if(y<dome)R=.07*sqrt(b.x);float land=smoothstep(.965,1.,u);R+=land*.2*b.x;float t=a.w*6.2832+(y-dome)*1.1+T*.4;vec2 c=q.xy*(1.+.55*fan*fan);p=vec3(c.x+cos(t)*R,y+.03,c.y+sin(t)*R);h=y<dome+.22?(q.w>.5?1.:2.):0.;bool on=abs(SEL-a.x)<.5;s=h>.5?(on?1.8:1.25):1.;if(on&&q.w>.5)h=1.;al=(h>.5?1.:.9)*ST*step(q.z,4.3);`,
      { Q: { value: Q }, OFF, ST, FN, SEL }, 12, 24, `uniform vec4 Q[${MAX_STREAMS}];uniform float OFF,ST,FN,SEL;`) : null;
    if (streams) root.add(streams);
    paint();
    api.select(selected);
  }
  let kept = 0;
  const depths = new Array(MAX_STREAMS).fill(0) as number[];

  const v = new Vector3();
  const project = (x: number, y: number, z: number, local = false): [number, number] => {
    v.set(x, y, z);
    if (local) root.localToWorld(v);
    v.project(cam);
    return [(v.x * 0.5 + 0.5) * W, (-v.y * 0.5 + 0.5) * H];
  };
  const placeAll = () => {
    let total = 0;
    for (let k = 0; k < n - 1; k++) total += X[`g${k}`] * GAP;
    off[0] = total / 2;
    for (let k = 1; k < n; k++) off[k] = off[k - 1] - X[`g${k - 1}`] * GAP;
    /* the slice left alone settles at one height, whichever one it is */
    const alone = Math.min(kept, n - 1);
    if (X.away) off[alone] += X.away * (-1.55 - off[alone] - (cut[alone] + cut[alone + 1]) / 2);
    const e = (X.el * Math.PI) / 180;
    cam.position.set(0, DIST * Math.sin(e), DIST * Math.cos(e));
    cam.lookAt(0, 0, 0);
    cam.zoom = X.z;
    cam.setViewOffset(W, H, W / 2 - X.x, H / 2 - X.y, W, H);
    cam.updateProjectionMatrix();
    cam.updateMatrixWorld();
  };

  const api = {
    T, AG, prog, setModel,
    get n() { return n; },
    set fallback(x: number) { fallback = x; },
    select(id: string | null) { selected = id; SEL.value = id ? streamIds.indexOf(id) : -1; },
    /** Gap below each slice: one number for all, or one per gap. */
    gaps(g: number | number[]) { for (let k = 0; k < MAX_LAYERS; k++) T[`g${k}`] = k < n - 1 ? (typeof g === "number" ? g : g[k] ?? 0) : 0; },
    /** Which slice stays when the others are sent away (pose `away: 1`). */
    alone(k: number) { kept = Math.max(0, k); },
    dims(fn: (k: number) => number) { for (let k = 0; k < MAX_LAYERS; k++) T[`d${k}`] = k < n ? fn(k) : 0; },
    pose(p: Pose) { Object.assign(T, p); },
    snap() { for (const k in T) { X[k] = T[k]; V[k] = 0; } },
    from(p: Record<string, number>) { Object.assign(X, p); },
    spin(x: number, y: number) { dy += x * 0.006; dp = Math.max(-0.25, Math.min(0.35, dp + y * 0.003)); },
    size(w: number, h: number) { W = w; H = h; cam.aspect = w / h; },
    /** Read positions as they will be once the springs settle. */
    settled<R>(fn: () => R): R {
      const keep = { ...X };
      Object.assign(X, T); placeAll();
      const out = fn();
      Object.assign(X, keep); placeAll();
      return out;
    },
    cut: (k: number) => cut[k],
    /** Screen height of the middle of slice k. */
    mid: (k: number) => project(0, (cut[k] + cut[k + 1]) / 2 + off[k], 0)[1],
    /** Right-hand edge of slice k on screen. */
    edge(k: number): [number, number] {
      const c = (cut[k] + cut[k + 1]) / 2, y = n === 1 ? 0.6 : k === 0 ? cut[1] + (cut[0] - cut[1]) * 0.18 : k === n - 1 ? cut[k] - (cut[k] - cut[k + 1]) * 0.32 : c;
      const p = project(0, y + off[k], 0);
      return [p[0] + rad(y) * api.unit(), p[1]];
    },
    width: (k: number) => rad((cut[k] + cut[k + 1]) / 2),
    thick: (k: number) => cut[k] - cut[k + 1],
    /** Where the stream of a finding starts, above the core. */
    top(id: string): [number, number] | null {
      const i = streamIds.indexOf(id);
      return i < 0 ? null : project(ENTRY[i][0] * 1.55, 4.75 + off[0] * 0.35, ENTRY[i][1] * 1.55, true);
    },
    unit: () => (H / 2 / Math.tan((FOV * Math.PI) / 360) / DIST) * X.z,
    get resting() { for (const k in T) if (Math.abs(T[k] - X[k]) > 0.002 * Math.max(1, Math.abs(T[k])) || Math.abs(V[k]) > 0.02) return false; return true; },
    tick(t: number, w = 6.5) {
      const h = last == null ? 0 : Math.min(0.05, t - last), still = calm();
      last = t;
      for (const k in T) {
        if (still) { X[k] = T[k]; V[k] = 0; continue; }
        for (let i = 0; i < 2; i++) { V[k] += ((w * w * (T[k] - X[k]) - 2 * w * V[k]) * h) / 2; X[k] += (V[k] * h) / 2; }
      }
      TIME.value = t + 40;
      placeAll();
      slices.forEach((g, k) => {
        const stays = k === Math.min(kept, n - 1);
        g.position.set(0, off[k], stays ? 0 : -X.away * (15 - k * 1.5));
        g.visible = stays || X.away <= 0.985;
        dim[k].value = X[`d${k}`];
      });
      OFF.value = off[0]; SW.value = X.sw; ST.value = X.st; FN.value = X.fan;
      streamIds.forEach((id, i) => {
        const p = ENTRY[i], k = depths[i], dome = rad(Math.hypot(p[0], p[1])) + off[0], end = k ? cut[k] + off[k] : dome;
        Q[i].z = 4.4 + (end - 4.4) * progress(id);
      });
      decs.forEach((d) => {
        d.h.visible = d.attack ? X.st > 0.02 && (d.k ? Q[d.stream].z <= cut[d.k] + off[d.k] + 0.05 : progress(d.id) > 0.35) : progress(d.id) > 0.35;
        if (d.pin) d.pin.visible = d.id === selected;
        d.b.scale.setScalar(d.id === selected ? 1.25 + (still ? 0 : 0.12 * Math.sin(t * 3)) : 1);
      });
      root.rotation.set(dp * (1 - X.away), X.yaw + dy + (still ? 0 : Math.sin(t * 0.2) * 0.07) * (1 - X.away), (X.roll * Math.PI) / 2);
    },
    draw() { r?.render(sc, cam); },
  };
  return api;
}
export type { ShaderMaterial };
