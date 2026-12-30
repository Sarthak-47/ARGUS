// The live attack: the core lies on its side, cut lengthwise, so you look into
// the section while each agent bores its own tunnel. The layers an attack can
// be followed through (the running app, then the source code behind it) are
// wide; layers that were only read are thin strips at the far end. Everything
// is driven by arrays, so any number of agents and layers fits.

import {
  BoxGeometry, BufferAttribute, BufferGeometry, CircleGeometry, Color, Group, InstancedBufferAttribute, InstancedBufferGeometry,
  Mesh, PerspectiveCamera, RingGeometry, Scene, ShaderMaterial, Vector3, DoubleSide,
  type IUniform, type Material, type WebGLRenderer,
} from "three";
import { COL, TIME, calm, dispose, dust, flat, matte, onTheme, rng, tintInto, type Uni } from "./gl";

export interface BoreLayer { id: string; wide: boolean }
/** Left, right, top and bottom of the space for the core, and where the streams leave the list. */
export type BoreRect = [left: number, right: number, top: number, bottom: number, streamX: number];
export const enum Drill { Skipped = -1, Waiting = 0, Done = 1, Running = 2 }

/** Brick pattern per kind of layer: length range, chance to skip, height. */
const BRICKS: Record<string, { len: [number, number]; skip: number; h: number }> = {
  app: { len: [0.55, 1.05], skip: 0.1, h: 0.07 },
  source: { len: [0.08, 0.42], skip: 0.22, h: 0.085 },
  deps: { len: [0.15, 0.15], skip: 0.1, h: 0.16 },
  models: { len: [0.2, 0.3], skip: 0.3, h: 0.2 },
  container: { len: [0.3, 0.6], skip: 0.12, h: 0.13 },
  pipeline: { len: [0.3, 0.65], skip: 0.16, h: 0.09 },
  tools: { len: [0.1, 0.2], skip: 0.4, h: 0.07 },
};

export type Bore = ReturnType<typeof makeBore>;

export function makeBore(r: WebGLRenderer | null, NA: number) {
  const R = 3.3, RC = 1.15, FOV = 24, D = 26, EL = 0.15, YAW = 0.52;
  const cam = new PerspectiveCamera(FOV, 1.6, 0.1, 200), sc = new Scene();
  const arr = (): IUniform<Float32Array> => ({ value: new Float32Array(NA) });
  const u = {
    TY: arr(), TX: arr(), X0: arr(), SX: arr(), SY: arr(), ON: arr(), PR: arr(), RA: arr(),
    G0: { value: 9 }, G1: { value: 99 }, SEL: { value: 0 }, IN: { value: 1 },
  };
  let G = new Group(), A: number[] = [], B: number[] = [], L = 6, N = 1, W = 1440, H = 900;
  let zoom = 1, ox = 0, oy = 0, yaw = 0, pit = 0, intro = 1, last: number | null = null;
  let marks: { g: Group; d: Mesh; q: Mesh; z: Mesh }[] = [], cols: { value: Color }[] = [];
  sc.add(G);

  const hw = (x: number) => { const d = Math.min(x + L / 2, L / 2 - x); return d >= RC ? R : R - RC + Math.sqrt(Math.max(0, RC * RC - (RC - Math.max(0, d)) ** 2)); };
  const entry = (y: number) => { const a = Math.abs(y) - (R - RC); return a <= 0 ? -L / 2 : -L / 2 + RC - Math.sqrt(Math.max(0, RC * RC - a * a)); };
  const aim = (dy = 0, dp = 0, z = 1) => {
    const a = YAW + dy, e = EL + dp;
    cam.aspect = W / H;
    cam.position.set(-D * Math.sin(a) * Math.cos(e), D * Math.sin(e), D * Math.cos(a) * Math.cos(e));
    cam.lookAt(0, 0, 0);
    cam.zoom = zoom * z;
    cam.setViewOffset(W, H, W / 2 - ox, H / 2 - oy, W, H);
    cam.updateProjectionMatrix();
    cam.updateMatrixWorld();
  };
  const v = new Vector3();
  const px = (x: number, y: number, z = 0): [number, number] => { v.set(x, y, z).project(cam); return [(v.x * 0.5 + 0.5) * W, (-v.y * 0.5 + 0.5) * H]; };
  const back = () => { let m = 1e9; for (let i = 0; i <= 24; i++) { const t = (i / 24) * Math.PI, x = -L / 2 + RC * 0.35, q = hw(x); m = Math.min(m, px(x, q * Math.cos(t), -q * Math.sin(t))[0]); } return m; };

  const HOLE = `float hd=9.;float heat=0.,own=0.;for(int i=0;i<${NA};i++){float rr=RA[i];if(ON[i]>0.&&abs(o.y-TY[i])<.7){`;
  const UN = `uniform float TY[${NA}],TX[${NA}],X0[${NA}],ON[${NA}],PR[${NA}],RA[${NA}];uniform float AA,BB,SEL;`;
  const LIT = "float k=max(dot(N,normalize(vec3(-.45,.75,.5))),0.);";
  const buf = (pos: number[], nor: number[], idx: number[], extra?: number[]) => {
    const g = new BufferGeometry();
    g.setAttribute("position", new BufferAttribute(new Float32Array(pos), 3));
    g.setAttribute("normal", new BufferAttribute(new Float32Array(nor), 3));
    if (extra) g.setAttribute("s", new BufferAttribute(new Float32Array(extra), 2));
    g.setIndex(idx);
    return g;
  };
  const add = (g: BufferGeometry, m: Material, order?: number) => { const q = new Mesh(g, m); q.frustumCulled = false; if (order != null) q.renderOrder = order; G.add(q); };

  const paint = () => cols.forEach((c, k) => tintInto(c.value, k, N));
  const offTheme = onTheme(paint);

  /** Lay the core out for `rows` (screen height of each agent's row) inside `rc`. */
  function build(layers: BoreLayer[], rows: number[], rc: BoreRect, w: number, h: number): void {
    N = layers.length; W = w; H = h;
    dispose(G); G = new Group(); sc.add(G);
    /* fit: as tall as the agent list, as wide as the space given */
    zoom = 1; ox = (rc[0] + rc[1]) / 2; oy = (rc[2] + rc[3]) / 2; L = 6;
    for (let i = 0; i < 60; i++) {
      aim();
      const a = px(-L / 2 + RC, R), b = px(-L / 2 + RC, -R), l = back(), e = px(L / 2, 0)[0];
      zoom *= 1 + ((rc[3] - rc[2]) / (b[1] - a[1]) - 1) * 0.7;
      L = Math.max(2.6, L * (1 + ((rc[1] - rc[0]) / (e - l) - 1) * 0.6));
      ox += rc[0] - l; oy += (rc[2] + rc[3]) / 2 - (a[1] + b[1]) / 2;
    }
    aim();
    const wide = layers.filter((q) => q.wide).length, thin = N - wide, gapW = 0.34, gapT = 0.13, tw = Math.min(0.26, (L * 0.2) / Math.max(1, thin));
    const gaps = Math.max(0, wide - 1) * gapW + thin * gapT + (thin && wide ? 0.1 : 0), ww = (L - gaps - thin * tw) / Math.max(1, wide);
    A = []; B = [];
    let x = -L / 2;
    layers.forEach((q, k) => {
      if (k) x += q.wide ? gapW : layers[k - 1].wide ? gapT + 0.1 : gapT;
      A.push(x); x += q.wide ? ww : tw; B.push(x);
    });
    u.G0.value = B[0]; u.G1.value = N > 1 && layers[1].wide ? A[1] : 99;
    rows.forEach((y, i) => {
      let q = 0;
      for (let j = 0; j < 14; j++) { const e = entry(q), p = px(e, q)[1], p2 = px(e, q + 0.01)[1]; q += (y - p) / ((p2 - p) / 0.01); q = Math.max(-R * 0.985, Math.min(R * 0.985, q)); }
      u.TY.value[i] = q; u.X0.value[i] = entry(q);
      /* where the stream leaves the list: the screen point put back on the section plane */
      v.set((rc[4] / W) * 2 - 1, -(y / H) * 2 + 1, 0.5).unproject(cam);
      const d = v.sub(cam.position), t = -cam.position.z / d.z;
      u.SX.value[i] = cam.position.x + d.x * t; u.SY.value[i] = cam.position.y + d.y * t;
    });
    const pitch = rows.length > 1 ? Math.abs(u.TY.value[0] - u.TY.value[rows.length - 1]) / (rows.length - 1) : 0.6;
    api.radius = Math.min(0.15, Math.max(0.06, pitch * 0.31));

    const rn = rng(9);
    cols = A.map(() => ({ value: new Color() }));
    paint();
    for (let k = 0; k < N; k++) {
      const a = A[k], b = B[k], C = cols[k], un: Uni = { C, AA: { value: a }, BB: { value: b }, ...u }, q = 60;
      const along = (i: number) => a + (b - a) * (0.5 - 0.5 * Math.cos((i / q) * Math.PI));
      /* section face, with the tunnels cut out of it */
      let P: number[] = [], Q: number[] = [], I: number[] = [];
      for (let i = 0; i <= q; i++) { const xx = along(i), y = hw(xx); P.push(xx, y, 0, xx, -y, 0); Q.push(0, 0, 1, 0, 0, 1); if (i < q) I.push(i * 2, i * 2 + 1, i * 2 + 2, i * 2 + 2, i * 2 + 1, i * 2 + 3); }
      add(buf(P, Q, I), matte(C, HOLE + `float d=length(vec2(max(o.x-(TX[i]-rr),0.),o.y-TY[i]))-rr;if(d<0.&&o.x>X0[i]-.3)discard;if(d<hd){hd=d;own=PR[i];}heat+=ON[i]>1.5?exp(-length(vec2(o.x-TX[i],o.y-TY[i]))*6.):0.;}}
c=mix(c,L,.10);float rim=1.-smoothstep(.0,.04,hd);c=mix(c,own>.5?H:mix(C,L,.75),rim*.9);c=mix(c,H,min(heat,1.)*.75);float ed=min(o.x-AA,BB-o.x);c*=1.-.20*smoothstep(-3.3,3.3,-o.y)-.16*smoothstep(.5,0.,BB-o.x);c=mix(c,L,.42*(1.-smoothstep(.0,.035,ed)));`, un, { head: UN, double: true }));
      /* rounded back */
      P = []; Q = []; I = [];
      const m = 48;
      for (let i = 0; i <= q; i++) {
        const xx = along(i), y = hw(xx), s = Math.min(30, Math.max(-30, (hw(xx + 0.004) - hw(xx - 0.004)) / 0.008)), l = Math.hypot(1, s);
        for (let j = 0; j <= m; j++) {
          const t = (j / m) * Math.PI;
          P.push(xx, y * Math.cos(t), -y * Math.sin(t)); Q.push(-s / l, Math.cos(t) / l, -Math.sin(t) / l);
          if (i < q && j < m) { const z = i * (m + 1) + j; I.push(z, z + 1, z + m + 1, z + 1, z + m + 2, z + m + 1); }
        }
      }
      const cut = HOLE + "float d=length(vec2(o.z,o.y-TY[i]))-rr;if(d<0.&&TX[i]>o.x)discard;if(d<hd&&abs(TX[i]-o.x)<.35){hd=d;}heat+=ON[i]>1.5?exp(-length(vec2(o.z,o.y-TY[i]))*4.)*exp(-abs(TX[i]-o.x)*5.):0.;}}c=mix(c,H,min(heat,1.)*.8);";
      add(buf(P, Q, I), matte(C, cut + "float f=pow(1.-abs(N.z),2.);c=mix(c,L,f*.12);", un, { head: UN, double: true }));
      /* the two half-disc ends that show in the gaps */
      for (const [xx, s] of [[a, -1], [b, 1]]) {
        if (k === 0 && s < 0) continue;
        const y = hw(xx);
        P = [xx, 0, 0]; Q = [s, 0, 0]; I = [];
        for (let j = 0; j <= 64; j++) { const t = (j / 64) * Math.PI; P.push(xx, y * Math.cos(t), -y * Math.sin(t)); Q.push(s, 0, 0); if (j < 64) I.push(0, j + 1, j + 2); }
        add(buf(P, Q, I), matte(C, cut + "float q=length(o.yz);c=mix(c,L,.16+.10*smoothstep(.05,.0,abs(fract(q*1.7)-.5)));", un, { head: UN, double: true }));
      }
      /* inside of each tunnel: a half pipe with a round end that grows with the drill */
      P = []; Q = []; I = [];
      const S: number[] = [], nx = 2, ns = 14, nc = 6;
      for (let i = 0; i < NA; i++) {
        const z0 = P.length / 3;
        for (let c = 0; c <= nx + nc; c++) for (let j = 0; j <= ns; j++) {
          const t = (j / ns) * Math.PI, pipe = c <= nx, e = pipe ? 0 : ((c - nx) / nc) * (Math.PI / 2), cr = Math.cos(e);
          P.push(pipe ? c / nx : 1, cr * Math.cos(t), -cr * Math.sin(t)); Q.push(-Math.sin(e), -cr * Math.cos(t), cr * Math.sin(t)); S.push(i, Math.sin(e));
          if (c < nx + nc && j < ns) { const z = z0 + c * (ns + 1) + j; I.push(z, z + 1, z + ns + 1, z + 1, z + ns + 2, z + ns + 1); }
        }
      }
      add(buf(P, Q, I, S), new ShaderMaterial({
        side: DoubleSide, uniforms: { BG: COL.bg, H: COL.hit, L: COL.lit, K: COL.ink, T: TIME, ...un },
        vertexShader: `attribute vec2 s;${UN}varying vec3 n;varying float vP,vX,vT,vO,vD;void main(){float ty=0.,tx=0.,x0=0.,rr=0.,on=0.,pr=0.;for(int i=0;i<${NA};i++)if(abs(float(i)-s.x)<.5){ty=TY[i];tx=TX[i];x0=X0[i];rr=RA[i];on=ON[i];pr=PR[i];}
float a=max(AA,x0),e=min(BB,tx-rr),vis=on>0.&&tx>a+rr*.4?1.:0.;float cap=tx<BB+rr?1.:0.;e=max(e,a);vec3 p=vec3(mix(a,e,position.x)+s.y*rr*cap,ty+position.y*rr,position.z*rr-.012);if(vis<.5)p=vec3(0.,0.,-9.);n=normal;vP=pr;vX=p.x;vT=tx;vO=on;vD=-position.z;gl_Position=projectionMatrix*viewMatrix*vec4(p,1.);}`,
        fragmentShader: `uniform vec3 C,BG,H,L,K;uniform float T;varying vec3 n;varying float vP,vX,vT,vO,vD;void main(){vec3 N=normalize(n);${LIT}vec3 b=vP>.5?H:BG;vec3 c=mix(mix(b,C,.42),b,.35+.65*k);c=mix(c,C*.5,vD*.22);float g=vO>1.5?exp(-abs(vT-vX)*4.):0.;c=mix(c,H,g*.8);gl_FragColor=vec4(c,1.);}`,
      }), 1);
      /* bricks on the section, one course per agent: they burst out of the way as the drill goes by */
      const br = BRICKS[layers[k].id] ?? BRICKS.pipeline, LI: number[][] = [], IA: number[] = [], TYv = u.TY.value;
      for (let i = 0; i < rows.length; i++) {
        const y = TYv[i], up = i ? TYv[i - 1] - y : 0.28, dn = i < rows.length - 1 ? y - TYv[i + 1] : 0.28, hh = Math.min(up, dn, 0.42) * 0.8;
        let bx = Math.max(a, entry(Math.abs(y) + hh / 2)) + 0.07;
        while (bx < b - 0.06) {
          const l = Math.min(br.len[0] + rn() * (br.len[1] - br.len[0]), b - 0.04 - bx);
          if (l < 0.05) break;
          if (rn() >= br.skip && Math.abs(y) + hh / 2 < hw(bx + l) - 0.04 && Math.abs(y) + hh / 2 < hw(bx) - 0.02) { LI.push([bx + l / 2, y, br.h * (0.5 + rn()), l, hh]); IA.push(i, rn(), rn(), rn()); }
          bx += l + 0.05;
        }
      }
      if (!LI.length) continue;
      const box = new BoxGeometry(1, 1, 1), g = new InstancedBufferGeometry();
      g.index = box.index; g.setAttribute("position", box.getAttribute("position")); g.setAttribute("normal", box.getAttribute("normal"));
      g.instanceCount = LI.length;
      g.setAttribute("ia", new InstancedBufferAttribute(new Float32Array(IA), 4));
      g.setAttribute("ib", new InstancedBufferAttribute(new Float32Array(LI.flatMap((z) => z.slice(0, 4))), 4));
      g.setAttribute("ic", new InstancedBufferAttribute(new Float32Array(LI.map((z) => z[4])), 1));
      add(g, new ShaderMaterial({
        uniforms: { L: COL.lit, H: COL.hit, T: TIME, ...un },
        vertexShader: `attribute vec4 ia,ib;attribute float ic;${UN}varying vec3 n;varying float vG,vR;void main(){float tx=-99.,on=0.;for(int i=0;i<${NA};i++)if(abs(float(i)-ia.x)<.5){tx=TX[i];on=ON[i];}
float t=on>0.?clamp((tx-(ib.x-ib.w*.5))/.62,0.,1.):0.,e=1.-(1.-t)*(1.-t);vec3 p=position*vec3(mix(ib.w,ic*.8,min(t*3.,1.)),ic,mix(ib.z,ic*.8,min(t*3.,1.)))*(1.-t*t);float an=e*(ia.y-.5)*7.;p.xy=mat2(cos(an),-sin(an),sin(an),cos(an))*p.xy;
p+=vec3(ib.x-e*(.15+.5*ia.y),ib.y+e*(ia.z-.5)*.9-e*e*.25,ib.z*.5+e*(.25+1.1*ia.w));n=normal;vG=on>1.5?t*(1.-t)*4.:0.;vR=ia.w;gl_Position=projectionMatrix*viewMatrix*vec4(p,1.);}`,
        fragmentShader: `uniform vec3 C,L,H;varying vec3 n;varying float vG,vR;void main(){vec3 N=normalize(n);${LIT}vec3 c=mix(C*.72,mix(C,L,.30),k);c=mix(c,L,.10+.20*vR*step(.5,N.z));c=mix(c,H,vG*.55);gl_FragColor=vec4(c,1.);}`,
      }));
    }
    const HD = `uniform float TY[${NA}],TX[${NA}],X0[${NA}],SX[${NA}],SY[${NA}],ON[${NA}],PR[${NA}],RA[${NA}];uniform float G0,G1,SEL,IN;`;
    const PICK = `float ty=0.,tx=0.,x0=0.,sx=0.,sy=0.,on=0.,pr=0.,rr=0.;for(int i=0;i<${NA};i++)if(abs(float(i)-a.x)<.5){ty=TY[i];tx=TX[i];x0=X0[i];sx=SX[i];sy=SY[i];on=ON[i];pr=PR[i];rr=RA[i];}bool me=abs(SEL-a.x)<.5;`;
    const uni = u as unknown as Uni;
    /* the streams: from the agent's row, into its tunnel, to the tip */
    G.add(dust(NA * 1500, (i, q) => [[i % NA, q(), q(), q()], [q(), q(), 0, 0]], PICK + `float sp=on>1.5?.30:.13;float uu=fract(a.y+T*sp*(.6+.8*a.z)),x;if(on<.5)x=mix(sx,sx+(x0-sx)*.55,a.y*a.y);else x=mix(sx,tx-rr*.5,uu);
float s1=smoothstep(sx,x0,x),t=a.w*6.2832+x*3.+T*.8,o=mix(.12,rr*.72,s1)*sqrt(b.x);p=vec3(x,mix(sy,ty,s1)+cos(t)*o,sin(t)*o);bool gap=x>G0&&x<G1;if(on<.5)p.yz+=.03*vec2(sin(T*2.+a.w*40.),cos(T*1.7+a.z*40.));
h=pr>.5&&(gap||x<x0)?1.:0.;al=on>1.5?1.:on>.5?(pr>.5?.95:.4):.55;if(on>.5&&on<1.5&&pr<.5&&b.y>.45)al=0.;if(on<.5&&b.y>.4)al=0.;if(on<-.5)al=0.;s=me?1.45:1.;if(gap)s*=1.15;if(a.z>IN)al=0.;`, uni, 20, 33, HD));
    /* sparks thrown back out of the hole while it is still being cut */
    G.add(dust(NA * 110, (i, q) => [[i % NA, q(), q(), q()], [q(), q(), 0, 0]], PICK + "float l=fract(a.y+T*(.9+1.3*a.z));p=vec3(tx-(.1+1.1*a.z)*l,ty+(a.w-.5)*1.3*l-.55*l*l,.05+(.2+1.5*b.x)*l);al=on>1.5&&a.z<IN?1.-l*l:0.;h=b.y<.6?1.:0.;s=(me?2.3:1.7)*(1.-l*.7);", uni, 20, 33, HD));
    /* a mark where each hole ends */
    marks = rows.map(() => {
      const g = new Group();
      G.add(g);
      const d = new Mesh(new CircleGeometry(0.135, 40), flat(COL.hit)), q = new Mesh(new RingGeometry(0.19, 0.215, 48), flat(COL.hit)), z = new Mesh(new RingGeometry(0.085, 0.13, 40), flat(COL.sus));
      [d, q, z].forEach((o) => { const mt = o.material as ShaderMaterial; mt.depthTest = false; mt.transparent = true; o.renderOrder = 20; });
      g.add(d, q, z); g.visible = false;
      return { g, d, q, z };
    });
  }

  const api = {
    u, build, radius: 0.088,
    get A() { return A; },
    get B() { return B; },
    /** Screen place of a layer's heading: centre, top edge, width. */
    head(k: number): [number, number, number] {
      aim();
      const x = (A[k] + B[k]) / 2, q = hw(x);
      let y = 1e9;
      for (let i = 0; i <= 16; i++) { const t = (i / 16) * (Math.PI / 2); y = Math.min(y, px(x, q * Math.cos(t), -q * Math.sin(t))[1]); }
      return [px(x, q)[0], y, px(B[k], 0)[0] - px(A[k], 0)[0]];
    },
    /** Layer names step back while the shape is turned. */
    get off() { return Math.max(0, 1 - intro * 8 - Math.max(0, Math.hypot(yaw, pit) - 0.02) * 9); },
    /** kind: 0 none, 1 proven, 2 suspected. */
    mark(i: number, x: number, kind: 0 | 1 | 2, t: number) {
      const m = marks[i];
      if (!m) return;
      m.g.visible = kind > 0;
      if (!kind) return;
      m.g.position.set(x, u.TY.value[i], 0.1);
      m.d.visible = m.q.visible = kind === 1;
      m.z.visible = kind === 2;
      const s = (t % 1.8) / 1.8, still = calm();
      m.q.scale.setScalar(still ? 1 : 0.8 + s * 1.3);
      (m.q.material as ShaderMaterial).uniforms.A.value = still ? 1 : 1 - s;
    },
    spin(x: number, y: number) { yaw = Math.max(-0.55, Math.min(0.5, yaw - x * 0.004)); pit = Math.max(-0.12, Math.min(0.45, pit + y * 0.003)); },
    enter() { intro = calm() ? 0 : 1; yaw = pit = 0; },
    draw(t: number) {
      const h = last == null ? 0 : Math.min(0.05, t - last), still = calm();
      last = t; TIME.value = t + 40;
      intro *= Math.exp(-h * 4.2);
      u.IN.value = Math.max(0, 1 - intro * 7);
      const k = Math.exp(-h * 1.1);
      yaw *= k; pit *= k;
      aim(yaw + intro * 0.75 + (still ? 0 : Math.sin(t * 0.35) * 0.012), pit + intro * 0.25, 1 - intro * 0.16);
      r?.render(sc, cam);
    },
    free() { offTheme(); dispose(G); },
  };
  return api;
}
