// Shared pieces of both 3D scenes: theme colours as shader uniforms, the matte
// and flat materials, particles, and the small maths helpers. Everything drawn
// here is generated in code; there are no image or model files.

import {
  BufferAttribute, BufferGeometry, Color, ColorManagement, DoubleSide, FrontSide, LinearSRGBColorSpace,
  Mesh, Points, ShaderMaterial, WebGLRenderer,
  type IUniform, type Material, type Object3D,
} from "three";

// The shaders write the theme's sRGB colours straight to the screen, so three
// must not convert them.
ColorManagement.enabled = false;

export type Uni = Record<string, IUniform>;

const THEME_COLOURS = ["bg", "ink", "dust", "hit", "sus", "lit", "l0", "l1", "l2", "l3"] as const;
export type ThemeColour = (typeof THEME_COLOURS)[number];

/** Colours follow the CSS custom properties of the same name on <html>. */
export const COL = Object.fromEntries(THEME_COLOURS.map((n) => [n, { value: new Color() }])) as Record<ThemeColour, { value: Color }>;
export const TIME = { value: 0 };
export const PIXEL = { value: 1 };

const themeListeners = new Set<() => void>();
export function onTheme(fn: () => void): () => void {
  themeListeners.add(fn);
  return () => themeListeners.delete(fn);
}
export function syncTheme(): void {
  const s = getComputedStyle(document.documentElement);
  for (const n of THEME_COLOURS) {
    const v = s.getPropertyValue(`--${n}`).trim();
    if (v) COL[n].value.set(v);
  }
  themeListeners.forEach((f) => f());
}

const motionQuery = typeof matchMedia === "function" ? matchMedia("(prefers-reduced-motion: reduce)") : null;
export const calm = (): boolean => !!motionQuery?.matches;

/** Seeded noise, so the same project always draws the same core. */
export const rng = (seed = 7) => {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};

export function makeRenderer(canvas: HTMLCanvasElement): WebGLRenderer | null {
  try {
    const r = new WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: "high-performance" });
    r.outputColorSpace = LinearSRGBColorSpace;
    return r;
  } catch {
    return null; // no WebGL here: the app still works, without the picture
  }
}

export interface MatteOpts { head?: string; double?: boolean }

/** Solid material with one light. `frag` may change `c` and `al`; it can read
 *  w (world position), o (object position) and N (facing normal). */
export function matte(colour: IUniform, frag = "", uni: Uni = {}, opt: MatteOpts = {}): ShaderMaterial {
  return new ShaderMaterial({
    side: opt.double ? DoubleSide : FrontSide,
    uniforms: { C: colour, L: COL.lit, H: COL.hit, S: COL.sus, B: COL.bg, K: COL.ink, T: TIME, ...uni },
    vertexShader: `varying vec3 n,w,o;void main(){vec4 p=vec4(position,1.);vec3 q=normal;
#ifdef USE_INSTANCING
p=instanceMatrix*p;
#endif
o=position;n=normalize(mat3(modelMatrix)*q);vec4 W=modelMatrix*p;w=W.xyz;gl_Position=projectionMatrix*viewMatrix*W;}`,
    fragmentShader: `uniform vec3 C,L,H,S,B,K;uniform float T;${opt.head ?? ""}varying vec3 n,w,o;
void main(){vec3 N=gl_FrontFacing?n:-n;float k=max(dot(N,normalize(vec3(-.45,.75,.5))),0.);vec3 c=mix(C*.66,mix(C,L,.24),k);float al=1.;${frag} gl_FragColor=vec4(c,al);}`,
  });
}

/** One plain colour with an adjustable opacity (uniform A). */
export function flat(colour: IUniform, opacity = 1): ShaderMaterial {
  return new ShaderMaterial({
    transparent: opacity < 1, side: DoubleSide,
    uniforms: { C: colour, A: { value: opacity } },
    vertexShader: "void main(){gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}",
    fragmentShader: "uniform vec3 C;uniform float A;void main(){gl_FragColor=vec4(C,A);}",
  });
}

const ROT = `mat3 rx(float t){float c=cos(t),s=sin(t);return mat3(1,0,0,0,c,-s,0,s,c);}mat3 ry(float t){float c=cos(t),s=sin(t);return mat3(c,0,s,0,1,0,-s,0,c);}
vec3 ribbon(vec4 a,float r,float tilt){float k=a.x,th=a.y+T*(.16+.12*fract(k*.37)),w=a.z;float n=sin(th*3.+k*1.7+T*.6)*.5+sin(th*5.-k+T*.35)*.3;float wd=.18+.3*abs(sin(th*1.5+k));
vec3 p=normalize(vec3(cos(th),w*wd+n*.22,sin(th)))*(r+n*.42+a.w*.5*abs(w)+.25*sin(k*2.));return ry(k*2.399+T*.03)*rx(sin(k*1.31)*tilt)*p;}`;

type Four = [number, number, number, number];

/** Particles. `body` sets p (position), h (0 dust, 1 proven, 2 suspected), al
 *  (opacity) and s (size) from the per-point attributes a and b. */
export function dust(
  count: number, fill: (i: number, r: () => number) => [Four, Four], body: string,
  uni: Uni = {}, near = 11, far = 19, head = "",
): Points {
  const a = new Float32Array(count * 4), b = new Float32Array(count * 4), r = rng(11);
  for (let i = 0; i < count; i++) {
    const [x, y] = fill(i, r);
    a.set(x, i * 4);
    b.set(y, i * 4);
  }
  const g = new BufferGeometry();
  g.setAttribute("position", new BufferAttribute(new Float32Array(count * 3), 3));
  g.setAttribute("a", new BufferAttribute(a, 4));
  g.setAttribute("b", new BufferAttribute(b, 4));
  const m = new ShaderMaterial({
    transparent: true, depthWrite: false,
    uniforms: { T: TIME, P: PIXEL, D: COL.dust, H: COL.hit, S: COL.sus, ...uni },
    vertexShader: `attribute vec4 a,b;uniform float T,P;varying float vA,vH;${head}${ROT}
void main(){vec3 p=vec3(0.);float h=0.,al=1.,s=1.;{${body}}
vec4 m=modelViewMatrix*vec4(p,1.);gl_Position=projectionMatrix*m;float d=clamp((-m.z-(${near.toFixed(1)}))/${(far - near).toFixed(1)},0.,1.);vA=al*mix(.95,.3,d);vH=h;gl_PointSize=P*s*mix(2.6,1.3,d);}`,
    fragmentShader: "uniform vec3 D,H,S;varying float vA,vH;void main(){if(length(gl_PointCoord-.5)>.5)discard;gl_FragColor=vec4(vH<.5?D:vH<1.5?H:S,vA);}",
  });
  const q = new Points(g, m);
  q.frustumCulled = false;
  q.renderOrder = 50;
  return q;
}

export function mesh(g: BufferGeometry, m: Material, parent: Object3D, order?: number): Mesh {
  const q = new Mesh(g, m);
  parent.add(q);
  if (order != null) q.renderOrder = order;
  return q;
}

/** Free the GPU memory of everything under `o` and detach it. */
export function dispose(o: Object3D): void {
  o.traverse((x) => {
    const m = x as Partial<Mesh>;
    m.geometry?.dispose();
    const mat = m.material as Material | Material[] | undefined;
    (Array.isArray(mat) ? mat : mat ? [mat] : []).forEach((q) => q.dispose());
  });
  o.removeFromParent();
}

/** Where layer k of n sits between the theme's four layer colours: blend a→b by t.
 *  The last colour is the theme's strongest contrast, so only the bottom layer
 *  uses it and nothing is ever blended into it (its text colour flips). */
export function tint(k: number, n: number): { a: number; b: number; t: number } {
  if (n >= 4 && k === n - 1) return { a: 3, b: 3, t: 0 };
  const steps = n >= 4 ? n - 2 : Math.max(1, n - 1);
  const v = n <= 1 ? 0 : (k / steps) * 2;
  const a = Math.min(1, Math.floor(v));
  return { a, b: a + 1, t: v - a };
}
export function tintInto(c: Color, k: number, n: number): void {
  const { a, b, t } = tint(k, n);
  c.copy(COL[`l${a}` as ThemeColour].value).lerp(COL[`l${b}` as ThemeColour].value, t);
}
/** The same colour for CSS, and the text colour that reads on it. */
export function tintCss(k: number, n: number): { background: string; color: string } {
  const { a, b, t } = tint(k, n);
  return {
    background: t < 0.001 ? `var(--l${a})` : t > 0.999 ? `var(--l${b})` : `color-mix(in srgb, var(--l${b}) ${(t * 100).toFixed(0)}%, var(--l${a}))`,
    color: `var(--t${t > 0.5 ? b : a})`,
  };
}
