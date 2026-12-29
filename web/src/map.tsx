import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Bug, Check, Globe, Hourglass, Link2, Maximize, Minus, Package, Plus, Route, Star, Tag, Trash2, X } from 'lucide-react';
import { api, links as linksApi, type Component, type Link, type LinkKind, type Me } from './api';
import { LV, ago, levelOf, pl, total } from './ui';
import { type Icon, type Shape, kubernetesLogo, lookOf } from './logos';

// Isometric geometry: one cell is P pixels wide.
const P = 118, A = P * 0.866, B = P * 0.5;
const iso = (x: number, y: number): [number, number] => [(x - y) * A, (x + y) * B];
const f1 = (n: number) => n.toFixed(1);
const D = (a: [number, number][]) => 'M' + a.map((p) => f1(p[0]) + ' ' + f1(p[1])).join('L') + 'Z';
const Q = (x: number, y: number, h: number): [number, number] => { const p = iso(x, y); return [p[0], p[1] - h]; };
// Internet stands left of the first zone.
const NET = { x: -1.3, y: 0.6 };

interface Zone { id: string; name: string; sub: string; x: number; y: number; w: number; h: number; items: Component[]; exposed: number }

// Order towards the edge that faces Internet: exposed, reached, the rest.
const edge = (c: Component) => (c.exposure === 'exposed' ? 0 : c.reached ? 1 : 2);

// A source: one cluster, or the declared products, on its own plate.
interface Region { name: string; x: number; y: number; w: number; h: number }

// Places each source on its own plate, plates one under the other, and the
// zones of a source in rows, largest first, so that the map stays compact.
function layout(list: Component[]): { zones: Zone[]; regions: Region[] } {
  const bySource = new Map<string, Map<string, Component[]>>();
  for (const c of list) {
    const g = bySource.get(c.source) ?? new Map<string, Component[]>(); bySource.set(c.source, g);
    const id = c.source + '/' + (c.location || '–'); g.set(id, [...(g.get(id) ?? []), c]);
  }
  const zones: Zone[] = [], regions: Region[] = [];
  const many = bySource.size > 1;
  const plates: { source: string; zs: Zone[]; w: number; h: number; exposed: number }[] = [];
  for (const [source, groups] of [...bySource.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const zs = [...groups.entries()].map(([id, items]) => {
      const w = Math.min(6, Math.max(2, Math.ceil(Math.sqrt(items.length))));
      // Exposed first, then what Internet reaches through links: they fill
      // the first column, on the edge that faces Internet.
      items.sort((a, b) => edge(a) - edge(b) || levelOf(a) - levelOf(b) || total_(b) - total_(a) || a.name.localeCompare(b.name));
      return { id, name: items[0].location || '–', sub: source, w, h: Math.max(1, Math.ceil(items.length / w)), items, x: 0, y: 0, exposed: items.filter((c) => edge(c) < 2).length };
    }).sort((a, b) => b.exposed - a.exposed || b.items.length - a.items.length || a.name.localeCompare(b.name));
    const area = zs.reduce((s, z) => s + (z.w + 0.6) * (z.h + 0.9), 0), maxW = Math.max(many ? 3 : 8, Math.sqrt(area) * 1.15);
    const pad = many ? 0.8 : 0;
    // Zones in columns along the edge that faces Internet: the first
    // column, with the exposed zones, runs along that edge.
    let x = pad, y = pad, colW = 0, bottom = 0;
    for (const z of zs) {
      if (y > pad && y + z.h > maxW + pad) { y = pad; x += colW + 0.6; colW = 0; }
      z.x = x; z.y = y; y += z.h + 0.9; colW = Math.max(colW, z.w); bottom = Math.max(bottom, y);
    }
    plates.push({ source, zs, w: x + colW + pad, h: bottom - 0.4 + pad, exposed: zs.reduce((s, z) => s + z.exposed, 0) });
  }
  // Plates in rows, those with exposed components first, near Internet,
  // then the largest, the whole close to a square.
  plates.sort((a, b) => Number(b.exposed > 0) - Number(a.exposed > 0) || b.w * b.h - a.w * a.h);
  const rowMax = Math.max(...plates.map((p) => p.w), Math.sqrt(plates.reduce((s, p) => s + (p.w + 1.2) * (p.h + 1.2), 0)) * 1.1);
  let px = 0, py = 0, ph = 0;
  for (const p of plates) {
    if (px > 0 && px + p.w > rowMax) { px = 0; py += ph + 1.2; ph = 0; }
    for (const z of p.zs) { z.x += px; z.y += py; zones.push(z); }
    regions.push({ name: p.source, x: px, y: py, w: p.w, h: p.h });
    px += p.w + 1.2; ph = Math.max(ph, p.h);
  }
  return { zones, regions };
}
const total_ = total;

// An icon in SVG: a Simple Icons path, or a Lucide icon.
function Ico({ i, size = 20, x = 0, y = 0 }: { i: Icon; size?: number; x?: number; y?: number }) {
  if (typeof i === 'string') return <svg viewBox="0 0 24 24" width={size} height={size} x={x} y={y} aria-hidden="true"><path fill="currentColor" d={i} /></svg>;
  const I = i;
  return <I size={size} x={x} y={y} aria-hidden="true" />;
}

// A logo lying on the top face of a block.
const Logo = ({ i, h, c, size = 32 }: { i: Icon; h: number; c: string; size?: number }) =>
  <g transform={`matrix(.866 .5 -.866 .5 0 ${-h})`} color={c}><Ico i={i} size={size} x={-size / 2} y={-size / 2} /></g>;

type Faces = { l: string; r: string; top: string };
function Cube({ s, h, z = 0, c }: { s: number; h: number; z?: number; c: Faces }) {
  return <g>
    <path fill={c.l} d={D([Q(-s, s, z), Q(s, s, z), Q(s, s, z + h), Q(-s, s, z + h)])} />
    <path fill={c.r} d={D([Q(s, -s, z), Q(s, s, z), Q(s, s, z + h), Q(s, -s, z + h)])} />
    <path fill={c.top} stroke="#fff" strokeOpacity=".35" d={D([Q(-s, -s, z + h), Q(s, -s, z + h), Q(s, s, z + h), Q(-s, s, z + h)])} />
  </g>;
}

// Heights of the shapes: servers stand tall, network gear lies flat.
const HT: Record<Shape, number> = { srv: 50, db: 40, net: 24, id: 36, box: 36 };

// One volume for each family of component, with the logo of its product.
function Shape3D({ shape, k, i }: { shape: Shape; k: number; i: Icon }) {
  const c = LV[k], ink = c.t, h = HT[shape];
  if (shape === 'db') {
    const rx = 38, ry = 22;
    return <g>
      <path fill={c.l} d={`M${-rx} ${-h}V0A${rx} ${ry} 0 0 0 ${rx} 0V${-h}Z`} />
      <path fill={c.r} d={`M8 ${21.5 - h}V21.5A${rx} ${ry} 0 0 0 ${rx} 0V${-h}Z`} />
      {[13, 26].map((y) => <path key={y} d={`M${-rx} ${-y}A${rx} ${ry} 0 0 0 ${rx} ${-y}`} fill="none" stroke="#fff" strokeOpacity=".5" strokeWidth="1.5" />)}
      <ellipse cy={-h} rx={rx} ry={ry} fill={c.top} stroke="#fff" strokeOpacity=".35" />
      <Logo i={i} h={h} c={ink} size={28} />
    </g>;
  }
  if (shape === 'srv') return <g>
    <Cube s={0.21} h={h} c={c} />
    {[8, 21, 34].map((y) => <g key={y}>
      <path d={D([Q(-0.17, 0.21, y), Q(0.17, 0.21, y), Q(0.17, 0.21, y + 9), Q(-0.17, 0.21, y + 9)])} fill="var(--map-slit)" fillOpacity=".38" />
      <path d={D([Q(0.07, 0.21, y + 3), Q(0.13, 0.21, y + 3), Q(0.13, 0.21, y + 6), Q(0.07, 0.21, y + 6)])} fill={y === 34 && k < 2 ? 'var(--sun)' : 'var(--map-led)'} />
    </g>)}
    <Logo i={i} h={h} c={ink} size={28} />
  </g>;
  if (shape === 'net') return <g>
    <Cube s={0.27} h={h} c={c} />
    {[-0.18, -0.06, 0.06, 0.18].map((x) => <path key={x} d={D([Q(x - 0.035, 0.27, 8), Q(x + 0.035, 0.27, 8), Q(x + 0.035, 0.27, 16), Q(x - 0.035, 0.27, 16)])} fill="var(--map-slit)" fillOpacity=".5" />)}
    <Logo i={i} h={h} c={ink} size={34} />
  </g>;
  if (shape === 'id') return <g>
    <Cube s={0.25} h={11} c={c} /><Cube s={0.19} h={5} z={11} c={{ l: 'var(--map-band)', r: 'var(--map-band-side)', top: 'var(--map-band)' }} /><Cube s={0.25} h={20} z={16} c={c} />
    <Logo i={i} h={h} c={ink} />
  </g>;
  return <g>
    <Cube s={0.23} h={h} c={c} />
    {[-0.12, 0, 0.12].map((x) => <g key={x} stroke="#fff" strokeOpacity=".3" strokeWidth="2"><path d={`M${Q(x, 0.23, 6)}L${Q(x, 0.23, 32)}`} /><path d={`M${Q(0.23, x, 6)}L${Q(0.23, x, 32)}`} /></g>)}
    <Logo i={i} h={h} c={ink} size={30} />
  </g>;
}

function Block({ c, on }: { c: Component; on: boolean }) {
  const k = levelOf(c), L = LV[k], look = lookOf(c), h = HT[look.shape];
  return <g>
    <path d={D([Q(-0.38, -0.38, 0), Q(0.38, -0.38, 0), Q(0.38, 0.38, 0), Q(-0.38, 0.38, 0)])} fill={on ? 'var(--sun)' : 'var(--map-pad)'} fillOpacity={on ? 0.95 : 0.55}
      stroke={on ? '#fff' : L.top} strokeWidth={k < 2 || on ? 2.5 : 1} strokeDasharray={k === 5 ? '6 5' : undefined} />
    {k === 0 && <ellipse className="ping" rx="56" ry="32" fill="none" stroke={L.top} strokeWidth="2.5" />}
    <Shape3D shape={look.shape} k={k} i={look.icon} />
    {c.endOfSupport && <g transform={`translate(34 ${-h - 2})`}><circle r="11" fill="var(--ink)" /><Hourglass size={13} x={-6.5} y={-6.5} color="var(--sun)" /></g>}
    {c.businessCritical && <g transform={`translate(-34 ${-h - 2})`}><circle r="11" fill="var(--ink)" /><Star size={13} x={-6.5} y={-6.5} color="var(--sun)" fill="var(--sun)" /></g>}
  </g>;
}

type Pt = { x: number; y: number };
interface Edge { id: string; a: number | 'net'; b: number }

// Paths from Internet, from the exposure evidence: Internet reaches the
// ingress controllers that own a public load balancer, and through them the
// applications they publish. Without a known controller, Internet reaches the
// application directly.
function edgesOf(all: Component[]): Edge[] {
  const exposed = all.filter((c) => c.exposure === 'exposed');
  const gates = exposed.filter((c) => lookOf(c).shape === 'net' && c.exposedBy.some((v) => v.startsWith('Service ')));
  const out = new Map<string, Edge>();
  const add = (a: number | 'net', b: number) => out.set(a + '-' + b, { id: a + '-' + b, a, b });
  for (const g of gates) add('net', g.id);
  for (const c of exposed) {
    if (gates.includes(c)) continue;
    const near = gates.filter((g) => g.source === c.source);
    const cls = c.exposedBy.map((v) => /class ([\w.-]+)/.exec(v)?.[1]).filter((x): x is string => !!x);
    const by = near.filter((g) => cls.some((k) => g.name.includes(k) || k.includes(g.name) || g.exposedBy.some((v) => v.includes(k))));
    const via = by.length ? by : near.length === 1 ? near : [];
    if (via.length) via.forEach((g) => add(g.id, c.id)); else add('net', c.id);
  }
  return [...out.values()];
}

// A drawn link runs at the height of the blocks, above them.
const lift = (r: { d: string; head: string }) => ({ d: r.d, head: r.head, t: 'translate(0 -34)' });

// A link drawn along the aisles, so that it never runs under a block.
function route(a: Pt, b: Pt, i: number) {
  const o = ((i * 3) % 7 - 3) * 0.035, ly = a.y + (b.y >= a.y ? 0.5 : -0.5) + o, lx = b.x + (b.x >= a.x ? -0.5 : 0.5) + o;
  const straight = a.y === b.y && Math.abs(a.x - b.x) <= 1, down = a.x === b.x && Math.abs(a.y - b.y) <= 1;
  const pts: [number, number][] = straight || down ? [0, 0.25, 0.5, 0.75, 1].map((t) => [a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t]) : [[a.x, a.y], [a.x, ly], [lx, ly], [lx, b.y], [b.x, b.y]];
  let k = 4; while (k > 1 && Math.hypot(pts[k][0] - pts[k - 1][0], pts[k][1] - pts[k - 1][1]) < 0.01) k--;
  const q = pts[k - 1], u = Math.hypot(b.x - q[0], b.y - q[1]) || 1, dx = (b.x - q[0]) / u, dy = (b.y - q[1]) / u, tip: [number, number] = [b.x - dx * 0.33, b.y - dy * 0.33];
  const near = (p: [number, number], r: [number, number]): [number, number] => { const s = Math.hypot(r[0] - p[0], r[1] - p[1]) || 1, m = Math.min(0.12, s / 2) / s; return [p[0] + (r[0] - p[0]) * m, p[1] + (r[1] - p[1]) * m]; };
  const F = (p: [number, number]) => iso(p[0], p[1]).map(f1).join(' ');
  let d = 'M' + F(pts[0]);
  for (let j = 1; j < 4; j++) d += 'L' + F(near(pts[j], pts[j - 1])) + 'Q' + F(pts[j]) + ' ' + F(near(pts[j], pts[j + 1]));
  d += 'L' + F(tip);
  const w = 0.055, bk = [tip[0] - dx * 0.13, tip[1] - dy * 0.13];
  return { d, head: D([iso(tip[0], tip[1]), iso(bk[0] - dy * w, bk[1] + dx * w), iso(bk[0] + dy * w, bk[1] - dx * w)]) };
}

const WRITERS = ['ops', 'security', 'admin'];
export const KINDS: Record<LinkKind, string> = { http: 'appel HTTP', data: 'accès aux données', queue: 'file de messages', admin: 'administration', other: 'autre' };

// Components that Internet reaches: exposed ones, then whatever the links
// drawn by people lead to from them.
function reachOf(all: Component[], links: Link[]): Set<number> {
  const reach = new Set(all.filter((c) => c.exposure === 'exposed').map((c) => c.id));
  for (let grew = true; grew;) { grew = false; for (const l of links) if (reach.has(l.from) && !reach.has(l.to)) { reach.add(l.to); grew = true; } }
  return reach;
}

// What to light when something has the focus: every step from Internet down to
// it, and what it leads to next. The rest of the map steps back.
type Key = number | string;
function trace(edges: { a: Key; b: Key }[], starts: Key[], next: boolean) {
  const from = new Map<Key, Key[]>();
  for (const e of edges) from.set(e.b, [...(from.get(e.b) ?? []), e.a]);
  const up = new Set<Key>(starts), todo = [...starts], after = new Set<Key>();
  while (todo.length) for (const a of from.get(todo.pop()!) ?? []) if (!up.has(a)) { up.add(a); todo.push(a); }
  const first = new Set(starts);
  if (next) for (const e of edges) if (first.has(e.a)) after.add(e.b);
  return { on: new Set([...up, ...after]), lit: (a: Key, b: Key) => (up.has(a) && up.has(b)) || (next && first.has(a)) };
}

type Cam = { x: number; y: number; z: number };
export function MapView({ list, all, sel, open, me, links, reloadLinks, maxAge = 0, close, focus = '', clearFocus }: { list: Component[]; all: Component[]; sel: number | null; open: (id: number) => void; me: Me | null; links: Link[]; reloadLinks: () => void; maxAge?: number; close: () => void; focus?: string; clearFocus: () => void }) {
  const stale = (l: Link) => maxAge > 0 && (Date.now() - new Date(l.confirmedAt).getTime()) / 3600e3 > maxAge;
  const can = !!me && me.roles.some((r) => WRITERS.includes(r));
  const [linkFrom, setLinkFrom] = useState<number | '?' | null>(null);
  const [kind, setKind] = useState<LinkKind>('http');
  const [selLink, setSelLink] = useState<number | null>(null);
  const [msg, setMsg] = useState('');
  const byId = useMemo(() => new Map(all.map((c) => [c.id, c])), [all]);
  const drawn = useMemo(() => links.filter((l) => byId.has(l.from) && byId.has(l.to)), [links, byId]);
  const reach = useMemo(() => reachOf(all, drawn), [all, drawn]);
  const pick = (id: number) => {
    if (linkFrom === null) { setSelLink(null); open(id); return; }
    if (linkFrom === '?' || linkFrom === id) { setLinkFrom(id); return; }
    linksApi.create({ from: linkFrom, to: id, kind }).then(() => { setLinkFrom(null); setMsg(''); reloadLinks(); }, (e: Error) => setMsg(e.message));
  };
  const name = (id: number) => byId.get(id)?.name ?? '?';
  const cur = drawn.find((l) => l.id === selLink);
  const { zones, regions } = useMemo(() => layout(all), [all]);
  // A CVE to look for: only the components it touches stay in full color.
  const [touched, setTouched] = useState<{ cve: string; ids: Set<number>; err: string } | null>(null);
  useEffect(() => {
    if (!focus) { setTouched(null); return; }
    let on = true;
    api.affected(focus).then((l) => { if (on) setTouched({ cve: focus, ids: new Set(l.map((f) => f.componentId)), err: '' }); }, (e: Error) => { if (on) setTouched({ cve: focus, ids: new Set(), err: e.message }); });
    return () => { on = false; };
  }, [focus, list]);
  const hits = touched && touched.cve === focus && !touched.err ? touched.ids : null;
  const shown = useMemo(() => new Set(list.filter((c) => !hits || hits.has(c.id)).map((c) => c.id)), [list, hits]);
  const svg = useRef<SVGSVGElement>(null);
  const [box, setBox] = useState<[number, number]>([1000, 640]);
  const [cam, setCam] = useState<Cam | null>(null);
  const [names, setNames] = useState(true);
  const [paths, setPaths] = useState(true);
  const edges = useMemo(() => edgesOf(all), [all]);
  const [hot, setHotNow] = useState<number | 'net' | null>(null);
  const [hotZone, setHotZoneNow] = useState<string | null>(null);
  // A short wait, so that crossing the map does not make it blink.
  const wait = useRef(0);
  const later = (f: () => void) => { clearTimeout(wait.current); wait.current = window.setTimeout(f, 90); };
  const setHot = (v: number | 'net' | null) => { if (!drag.current?.on) later(() => setHotNow(v)); };
  const setHotZone = (v: string | null) => { if (!drag.current?.on) later(() => setHotZoneNow(v)); };
  const drag = useRef<{ x: number; y: number; c: { x: number; y: number; z: number }; on: boolean } | null>(null);

  const sized = useRef(false);
  useLayoutEffect(() => { const el = svg.current!, ro = new ResizeObserver(([e]) => { sized.current = true; setBox([e.contentRect.width, e.contentRect.height]); }); ro.observe(el); return () => ro.disconnect(); }, []);
  const [x0, y0, x1, y1] = useMemo(() => {
    const pts = zones.flatMap((z) => [iso(z.x, z.y), iso(z.x + z.w, z.y), iso(z.x, z.y + z.h + 0.5), iso(z.x + z.w, z.y + z.h + 0.5)]);
    if (edges.length) pts.push(iso(NET.x - 0.4, NET.y), iso(NET.x, NET.y + 0.6));
    if (regions.length > 1) pts.push(...regions.flatMap((r) => [iso(r.x, r.y), iso(r.x + r.w, r.y), iso(r.x, r.y + r.h), iso(r.x + r.w, r.y + r.h)]));
    if (!pts.length) return [0, 0, 1, 1];
    return [Math.min(...pts.map((p) => p[0])) - 20, Math.min(...pts.map((p) => p[1])) - 80, Math.max(...pts.map((p) => p[0])) + 20, Math.max(...pts.map((p) => p[1])) + 30];
  }, [zones, regions, edges]);
  const W = box[0] - (sel ? Math.min(420, box[0] * 0.4) : 0), H = box[1] - 70;
  const fz = Math.max(0.05, Math.min(1.25, W / (x1 - x0), H / (y1 - y0)));
  const fit = { z: fz, x: W / 2 - fz * (x0 + x1) / 2, y: 40 + H / 2 - fz * (y0 + y1) / 2 }, c = cam ?? fit;
  // A gesture moves the layer itself; React draws again when it settles.
  const layer = useRef<SVGGElement>(null), live = useRef<Cam | null>(null), timer = useRef(0);
  const put = (v: Cam) => { layer.current!.style.transform = `translate(${v.x}px,${v.y}px) scale(${v.z})`; };
  // The camera glides to where a button sends it, and follows a hand at once.
  const still = (on: boolean) => layer.current!.classList.toggle('still', on);
  useEffect(() => { still(true); const t = setTimeout(() => still(false), 400); return () => clearTimeout(t); }, []);
  const jump = (v: Cam | null) => { clearTimeout(timer.current); live.current = null; still(false); setCam(v); };
  const move = (v: Cam) => { live.current = v; still(true); put(v); clearTimeout(timer.current); timer.current = window.setTimeout(() => jump(v), 120); };
  useLayoutEffect(() => { if (!live.current) put(c); });
  useEffect(() => () => { clearTimeout(timer.current); clearTimeout(wait.current); }, []);
  const zoomed = (f: number, px = box[0] / 2, py = box[1] / 2): Cam => { const o = live.current ?? c, z = Math.min(3, Math.max(0.04, o.z * f)), k = z / o.z; return { z, x: px - (px - o.x) * k, y: py - (py - o.y) * k }; };
  const wheel = (f: number, x: number, y: number) => move(zoomed(f, x, y)), zref = useRef(wheel); zref.current = wheel;
  useEffect(() => { const el = svg.current!, h = (e: WheelEvent) => { e.preventDefault(); const r = el.getBoundingClientRect(); zref.current(Math.exp(-e.deltaY * 0.0015), e.clientX - r.left, e.clientY - r.top); }; el.addEventListener('wheel', h, { passive: false }); return () => el.removeEventListener('wheel', h); }, []);

  // Column by column: the first column, facing Internet, holds the exposed.
  const nodes = zones.flatMap((z) => z.items.map((n, i) => ({ n, x: z.x + Math.floor(i / z.h) + 0.5, y: z.y + (i % z.h) + 0.5 }))).sort((a, b) => a.x + a.y - b.x - b.y);
  const at = new Map<number | 'net', Pt>(nodes.map(({ n, x, y }) => [n.id, { x, y }])); at.set('net', NET);
  const foc = linkFrom === null ? hot ?? sel : null;
  const ways = [...edges, ...drawn.map((l) => ({ a: l.from, b: l.to }))];
  const ray = foc === 'net' ? { on: new Set<Key>(['net', ...reach]), lit: (a: Key) => a === 'net' || reach.has(a as number) }
    : foc !== null ? trace(ways, [foc], true) : hits ? trace(ways, [...hits], false) : null;
  const risky = (e: Edge) => { const t = byId.get(e.b); return !!t && levelOf(t) < 2; };
  // How present a component is: in full, set back, or out of the filters.
  // Out of them but on the way to a CVE, it still shows the path.
  const seen = (id: number) => (!shown.has(id) ? (hits && ray?.on.has(id) ? 0.5 : 0.12) : foc !== null && !ray!.on.has(id) ? 0.3 : 1);
  // Zoomed out on a large map, each location becomes one pile: its worst
  // level, how many components, how many urgent. A click zooms on it.
  const compact = nodes.length > 60 && c.z < (nodes.length > 150 ? 0.5 : 0.3);
  const zoneOf = new Map<number, Zone>(zones.flatMap((z) => z.items.map((n) => [n.id, z] as [number, Zone])));
  const mid = (z: Zone): Pt => ({ x: z.x + z.w / 2, y: z.y + z.h / 2 });
  const piles = zones.map((z) => {
    const items = z.items.filter((n) => shown.has(n.id));
    return { z, items, k: items.length ? Math.min(...items.map(levelOf)) : 4, hot: items.filter((n) => levelOf(n) < 2).length, at: mid(z) };
  });
  const zedges = (() => {
    const out = new Map<string, { id: string; from: string; to: string; a: Pt; b: Pt; risk: boolean }>();
    for (const e of edges) {
      const za = e.a === 'net' ? null : zoneOf.get(e.a), zb = zoneOf.get(e.b);
      if (!zb || za === zb) continue;
      const id = (za?.id ?? 'net') + '>' + zb.id, risk = risky(e);
      const o = out.get(id); if (o) { o.risk ||= risk; continue; }
      out.set(id, { id, from: za?.id ?? 'net', to: zb.id, a: za ? mid(za) : NET, b: mid(zb), risk });
    }
    return [...out.values()];
  })();
  // The same for piles: the one under the pointer, or that of the selection.
  const zfoc = hot === 'net' ? 'net' : hotZone ?? (sel != null ? zoneOf.get(sel)?.id ?? null : null), zways = zedges.map((e) => ({ a: e.from, b: e.to }));
  const zray = zfoc === 'net' ? { on: new Set<Key>(['net', ...zways.flatMap((e) => [e.a, e.b])]), lit: () => true }
    : zfoc !== null ? trace(zways, [zfoc], true) : hits ? trace(zways, piles.filter((p) => p.items.length).map((p) => p.z.id), false) : null;
  const zoomTo = (z: Zone) => {
    const pts = [iso(z.x, z.y), iso(z.x + z.w, z.y), iso(z.x, z.y + z.h + 0.5), iso(z.x + z.w, z.y + z.h + 0.5)];
    const ax = Math.min(...pts.map((p) => p[0])) - 40, bx = Math.max(...pts.map((p) => p[0])) + 40, ay = Math.min(...pts.map((p) => p[1])) - 90, by = Math.max(...pts.map((p) => p[1])) + 60;
    const z2 = Math.max(0.6, Math.min(1.1, W / (bx - ax), H / (by - ay)));
    jump({ z: z2, x: W / 2 - z2 * (ax + bx) / 2, y: 40 + H / 2 - z2 * (ay + by) / 2 });
  };
  // A component opened from afar, by the search or a link: go to it, once.
  const gone = useRef<number | null>(null);
  useEffect(() => {
    if (!sized.current || gone.current === sel) return;
    gone.current = sel;
    const z = sel != null ? zoneOf.get(sel) : undefined;
    if (z && compact) zoomTo(z);
  }, [sel, box]);
  // The size of labels follows the zoom by steps, so that zooming and moving
  // change one transform and keep the drawing.
  const zq = 2 ** (Math.round(Math.log2(c.z) * 4) / 4);
  const showNames = names && c.z > 0.85, ls = Math.max(1, Math.min(2.4, 0.84 / zq));
  const key = (fn: () => void) => (e: React.KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } };

  // While linking, a line runs from the first component to the pointer.
  const rope = useRef<SVGPathElement>(null);
  const aim = (e: React.PointerEvent) => {
    const a = typeof linkFrom === 'number' ? at.get(linkFrom) : undefined; if (!a || compact) return;
    const r = svg.current!.getBoundingClientRect(), v = live.current ?? c, p = iso(a.x, a.y);
    rope.current!.setAttribute('d', `M${p.map(f1).join(' ')}L${f1((e.clientX - r.left - v.x) / v.z)} ${f1((e.clientY - r.top - v.y) / v.z)}`);
  };
  useEffect(() => { rope.current!.removeAttribute('d'); }, [linkFrom, compact]);

  const act = useRef({ pick, zoomTo }); act.current = { pick, zoomTo };
  const scene = useMemo(() => <>
        {regions.length > 1 && regions.map((r) => {
          const a = iso(r.x, r.y), b = iso(r.x + r.w, r.y), d = iso(r.x + r.w, r.y + r.h), e = iso(r.x, r.y + r.h), q = 22, t = iso(r.x + 0.58, r.y + r.h - 0.25), size = Math.min(52, 22 / zq, ((r.h - 0.5) * P - 40) / (r.name.length * 0.62));
          return <g key={r.name} pointerEvents="none">
            <path fill="var(--map-plate-side)" d={D([e, d, b, [b[0], b[1] + q], [d[0], d[1] + q], [e[0], e[1] + q]])} />
            <path fill="var(--map-plate)" stroke="var(--map-plate-line)" strokeWidth="2" d={D([a, b, d, e])} />
            {!compact && <g transform={`matrix(.866 -.5 .866 .5 ${t[0]} ${t[1]})`} color="var(--sun)"><Ico i={r.name === 'declared' ? Package : kubernetesLogo} size={30} y={-24} /><text x="40" y="0" fontSize={size} fontWeight="800" fill="var(--map-ink)">{r.name}</text></g>}
          </g>;
        })}
        {zones.map((z) => {
          const h = z.h + 0.5, a = iso(z.x, z.y), b = iso(z.x + z.w, z.y), d = iso(z.x + z.w, z.y + h), e = iso(z.x, z.y + h), q = 14, t = iso(z.x + 0.12, z.y + z.h + 0.36);
          return <g key={z.id}>
            <path fill="var(--map-zone-side)" d={D([e, d, b, [b[0], b[1] + q], [d[0], d[1] + q], [e[0], e[1] + q]])} />
            <path fill="var(--map-zone)" stroke="var(--map-zone-line)" strokeWidth="1.5" d={D([a, b, d, e])} />
            {!compact && <path fill="var(--map-cell)" d={Array.from({ length: z.w * z.h }, (_, i) => { const x = z.x + (i % z.w), y = z.y + Math.floor(i / z.w), m = 0.07; return D([iso(x + m, y + m), iso(x + 1 - m, y + m), iso(x + 1 - m, y + 1 - m), iso(x + m, y + 1 - m)]); }).join('')} />}
            <g transform={`matrix(.866 .5 -.866 .5 ${t[0]} ${t[1]})`} pointerEvents="none" color="var(--map-ink)"><Ico i={z.sub === 'declared' ? Package : kubernetesLogo} size={18} y={-13} />{!compact && <text x="26" y="1" fontSize={Math.min(22, 13 / Math.min(1, zq * 1.4), (z.w * P - 40) / (z.name.length * 0.62))} fontWeight="700" fill="var(--map-ink)">{z.name}{regions.length < 2 && <tspan dx="10" fontWeight="500" fontSize="13" fill="var(--map-ink-soft)">{z.sub}</tspan>}</text>}</g>
          </g>;
        })}
        {paths && compact && zedges.map((e, i) => {
          const r = route(e.a, e.b, i), on = !!zray?.lit(e.from, e.to), col = on || (!zray && e.risk) ? 'var(--sun)' : 'var(--map-path)';
          return <g key={e.id} className="link" style={{ opacity: zray && !on ? 0.12 : 1 }} pointerEvents="none">
            <path d={r.d} fill="none" stroke={col} strokeOpacity=".45" strokeWidth={e.risk ? 7 : 4} />
            <path className="flow" d={r.d} fill="none" stroke={col} strokeWidth={e.risk ? 4 : 3} />
            <path d={r.head} fill={col} />
          </g>;
        })}
        {paths && !compact && edges.map((e, i) => {
          const a = at.get(e.a), b = at.get(e.b); if (!a || !b) return null;
          const r = route(a, b, i), on = !!ray?.lit(e.a, e.b), hotL = on || (!ray && risky(e)), dim = ray ? !on : !shown.has(e.b), col = hotL ? 'var(--sun)' : 'var(--map-path)';
          return <g key={e.id} className="link" style={{ opacity: dim ? 0.15 : 1 }} pointerEvents="none">
            <path d={r.d} fill="none" stroke={col} strokeOpacity=".45" strokeWidth={hotL ? 5 : 3} />
            <path className="flow" d={r.d} fill="none" stroke={col} strokeWidth={hotL ? 3 : 2} />
            <path d={r.head} fill={col} />
          </g>;
        })}
        {edges.length > 0 && (() => { const p = iso(NET.x, NET.y); return <g className="node" aria-label="Internet" onPointerEnter={() => setHot('net')} onPointerLeave={() => setHot(null)} style={{ transform: `translate(${p[0]}px,${p[1]}px) scale(${compact ? Math.min(4, 0.45 / zq) : 1})`, opacity: compact ? (zray && !zray.on.has('net') ? 0.3 : 1) : ray && !ray.on.has('net') ? 0.3 : 1 }}>
          <circle r="40" cy="-14" fill="var(--map-ink)" /><g color="var(--pet)"><Globe size={50} x={-25} y={-39} strokeWidth={1.6} /></g>
          <rect x="-41" y="32" width="82" height="25" rx="8" fill="var(--map-ink)" /><text y="49" textAnchor="middle" fontSize="14" fontWeight="700" fill="var(--ink)">Internet</text>
        </g>; })()}
        {compact && piles.map(({ z, items, k, hot: urgent, at: m }) => {
          const tag = (names && (k === 0 || !!hits) && items.length > 0) || hotZone === z.id, badge = names && !tag && k === 1, sc = Math.min(5, 0.7 / zq);
          const p = iso(m.x, m.y), L = LV[k], s2 = Math.min(0.42, 0.18 + z.w * 0.06), h = 18 + Math.min(60, items.length * 3), off = !items.length, dim = zray && zfoc !== null && !zray.on.has(z.id);
          const label = z.name.length > 20 ? z.name.slice(0, 19) + '…' : z.name, w = label.length * 9.5 + 40 + String(items.length).length * 8 + 50 + (urgent > 0 ? 40 : 0);
          return <g key={z.id} className="node" role="button" tabIndex={off ? -1 : 0} aria-label={`${z.name} (${z.sub}), ${items.length} composants, ${urgent} urgents ou prioritaires. Zoomer.`}
            style={{ transform: `translate(${p[0]}px,${p[1]}px)`, opacity: off ? 0.12 : dim ? 0.3 : 1 }} onClick={() => act.current.zoomTo(z)} onKeyDown={key(() => act.current.zoomTo(z))}
            onPointerEnter={() => setHotZone(z.id)} onPointerLeave={() => setHotZone(null)}>
            {k === 0 && <ellipse className="ping" rx={s2 * 260} ry={s2 * 150} fill="none" stroke={L.top} strokeWidth="4" />}
            <Cube s={s2} h={h} c={L} /><Cube s={s2 * 0.8} h={10} z={h} c={L} />
            <Logo i={z.sub === 'declared' ? Package : kubernetesLogo} h={h + 10} c={L.t} size={44} />
            {badge && <g style={{ transform: `translate(0px,${s2 * 160 + 20}px) scale(${sc})` }} pointerEvents="none"><rect x="-15" y="-30" width="30" height="30" rx="8" fill={L.c} stroke="#fff" strokeWidth="2" /><g color={L.t}><L.i size={18} x={-9} y={-24} aria-hidden="true" /></g></g>}
            {tag && <g style={{ transform: `translate(0px,${s2 * 160 + 30}px) scale(${sc})` }} pointerEvents="none">
              <rect x={-w / 2} y="-34" width={w} height="34" rx="9" fill="#fff" />
              <rect x={-w / 2 + 5} y="-29" width="24" height="24" rx="7" fill={L.c} /><g color={L.t}><L.i size={16} x={-w / 2 + 9} y={-25} aria-hidden="true" /></g>
              <text x={-w / 2 + 38} y="-12" fontSize="16" fontWeight="700" fill="var(--ink)">{label}<tspan dx="8" fontWeight="500" fontSize="13" fill="var(--mut)">{items.length} comp.</tspan></text>
              {urgent > 0 && <><rect x={w / 2 - 38} y="-28" width="32" height="22" rx="7" fill={LV[k < 2 ? k : 1].c} /><text x={w / 2 - 22} y="-12" textAnchor="middle" fontSize="13" fontWeight="700" fill={LV[k < 2 ? k : 1].t}>{urgent}</text></>}
            </g>}
          </g>;
        })}
        {compact && regions.length > 1 && regions.map((r) => {
          // From afar, the name of a source hangs at the front corner of its
          // plate, at a size that does not change with the zoom.
          const p = iso(r.x + r.w, r.y + r.h), name = r.name.length > 24 ? r.name.slice(0, 23) + '…' : r.name, w = name.length * 7.6 + 18;
          return <g key={r.name} pointerEvents="none" style={{ transform: `translate(${p[0]}px,${p[1]}px) scale(${1 / zq})` }}>
            <rect x={-w / 2} y="-12" width={w} height="22" rx="7" fill="var(--sun)" /><text y="4" textAnchor="middle" fontSize="13" fontWeight="700" fill="var(--ink)">{name}</text></g>;
        })}
        {!compact && nodes.map(({ n, x, y }) => {
          const p = iso(x, y), on = sel === n.id, off = !shown.has(n.id);
          return <g key={n.id} className="node" role="button" tabIndex={off ? -1 : 0} aria-label={`${n.name}, ${LV[levelOf(n)].name}, ${total(n)} CVE`}
            style={{ transform: `translate(${p[0]}px,${p[1]}px)`, opacity: seen(n.id) }} onClick={() => !off && act.current.pick(n.id)} onKeyDown={key(() => act.current.pick(n.id))}
            onPointerEnter={() => setHot(n.id)} onPointerLeave={() => setHot(null)}><Block c={n} on={on} /></g>;
        })}
        {!compact && drawn.map((l, i) => {
          const a = at.get(l.from), b = at.get(l.to); if (!a || !b) return null;
          const r = lift(route(a, b, i + 50)), on = selLink === l.id || !!ray?.lit(l.from, l.to), risk = reach.has(l.from), col = selLink === l.id ? '#fff' : stale(l) ? 'var(--map-stale)' : risk ? 'var(--sun)' : 'var(--map-link)';
          const dim = ray ? !on : !shown.has(l.from) || !shown.has(l.to);
          return <g key={'l' + l.id} className="link" role="button" tabIndex={0} aria-label={`Liaison ${name(l.from)} vers ${name(l.to)}, ${KINDS[l.kind]}`} style={{ opacity: dim ? 0.15 : 1 }} transform={r.t}
            onClick={(ev) => { ev.stopPropagation(); setSelLink(l.id); }} onKeyDown={key(() => setSelLink(l.id))}>
            <path d={r.d} fill="none" stroke="transparent" strokeWidth="18" />
            <path d={r.d} fill="none" stroke={col} strokeOpacity=".4" strokeWidth={on ? 6 : 4} strokeDasharray={stale(l) ? '4 8' : l.kind === 'admin' ? '10 7' : undefined} />
            <path className="flow" d={r.d} fill="none" stroke={col} strokeWidth={on ? 3 : 2.2} />
            <path d={r.head} fill={col} />
          </g>;
        })}
        {linkFrom !== null && linkFrom !== '?' && (() => { const a = at.get(linkFrom); if (!a) return null; const p = iso(a.x, a.y);
          return <ellipse cx={p[0]} cy={p[1]} rx="62" ry="36" fill="none" stroke="var(--sun)" strokeWidth="4" strokeDasharray="10 6" pointerEvents="none" />; })()}
        {!compact && nodes.map(({ n, x, y }) => {
          if (!shown.has(n.id)) return null;
          const k = levelOf(n), full = showNames || !!hits || hot === n.id || sel === n.id || (foc !== null && ray!.on.size < 12 && ray!.on.has(n.id));
          if (!full && !(names && k < 2)) return null;
          const p = iso(x, y), L = LV[k], cnt = total(n), name = n.name.length > 16 ? n.name.slice(0, 15) + '…' : n.name, w = name.length * 7.7 + (cnt ? 80 : 42);
          return <g key={n.id} className="lbl" pointerEvents="none" style={{ transform: `translate(${p[0]}px,${p[1] + 46}px) scale(${ls})`, opacity: seen(n.id) }}>
            {full ? <>
              <rect x={-w / 2} y="-29" width={w} height="29" rx="8" fill="#fff" stroke={sel === n.id ? 'var(--sun)' : 'none'} strokeWidth="3" />
              <rect x={-w / 2 + 4} y="-25" width="21" height="21" rx="6" fill={L.c} /><g color={L.t}><L.i size={15} x={-w / 2 + 7} y={-22} aria-hidden="true" /></g>
              <text x={-w / 2 + 32} y="-10" fontSize="13.5" fontWeight="700" fill="var(--ink)">{name}</text>
              {cnt > 0 && <><rect x={w / 2 - 38} y="-24" width="33" height="19" rx="6" fill="var(--track)" /><text x={w / 2 - 21.5} y="-10" textAnchor="middle" fontSize="12" fontWeight="700" fill="var(--ink)">{cnt > 999 ? Math.round(cnt / 100) / 10 + 'k' : cnt}</text></>}
            </> : <><rect x="-15" y="-30" width="30" height="30" rx="8" fill={L.c} stroke="#fff" strokeWidth="2" /><g color={L.t}><L.i size={18} x={-9} y={-24} aria-hidden="true" /></g></>}
          </g>;
        })}
  </>, [zones, regions, edges, drawn, all, shown, reach, zq, compact, showNames, names, paths, hot, hotZone, sel, selLink, linkFrom, maxAge, hits]);

  return <section className={sel != null ? 'stage beside' : 'stage'} aria-label="Carte des composants par emplacement">
    <svg ref={svg} role="group" aria-label="Carte"
      onPointerDown={(e) => { if (!e.button) drag.current = { x: e.clientX, y: e.clientY, c: live.current ?? c, on: false }; }}
      onClick={(e) => { if (linkFrom === null && !(e.target as Element).closest('.node,.link')) { setSelLink(null); if (sel != null) close(); } }}
      onPointerMove={(e) => { aim(e); const s = drag.current; if (!s) return; const dx = e.clientX - s.x, dy = e.clientY - s.y; if (!s.on && Math.abs(dx) + Math.abs(dy) < 6) return; if (!s.on) { s.on = true; svg.current!.classList.add('moving'); svg.current!.setPointerCapture(e.pointerId); } move({ z: s.c.z, x: s.c.x + dx, y: s.c.y + dy }); }}
      onPointerUp={() => { const s = drag.current; drag.current = null; svg.current!.classList.remove('moving'); if (s?.on) { const block = (ev: Event) => { ev.stopPropagation(); }; window.addEventListener('click', block, { capture: true, once: true }); setTimeout(() => window.removeEventListener('click', block, { capture: true }), 0); } }}>
      <defs><pattern id="dots" width="26" height="26" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.1" fill="var(--map-dot)" /></pattern></defs>
      <rect width="100%" height="100%" fill="url(#dots)" pointerEvents="none" />
      <g ref={layer} className="cam">
        {scene}
        <path ref={rope} stroke="var(--sun)" strokeWidth="3" strokeDasharray="8 7" fill="none" pointerEvents="none" />
      </g>
    </svg>
    <div className="tools" role="toolbar" aria-label="Outils de la carte">
      <button aria-pressed={names} onClick={() => setNames(!names)} title="Noms"><Tag size={18} aria-hidden="true" /><b>Noms</b></button>
      <button aria-pressed={paths} onClick={() => setPaths(!paths)} title="Chemins depuis Internet"><Route size={18} aria-hidden="true" /><b>Chemins d’exposition</b></button>
      {can && <><i /><button aria-pressed={linkFrom !== null} onClick={() => { setLinkFrom(linkFrom === null ? (sel ?? '?') : null); setSelLink(null); setMsg(''); }} title="Relier deux composants"><Link2 size={18} aria-hidden="true" /><b>Relier</b></button></>}
    </div>
    {linkFrom !== null && <div className="hint" role="status"><Link2 size={18} aria-hidden="true" />
      <span>{msg || (linkFrom === '?' ? 'Choisissez le composant qui appelle' : `De ${name(linkFrom)} vers… choisissez le composant appelé`)}</span>
      <select aria-label="Type de liaison" value={kind} onChange={(e) => setKind(e.target.value as LinkKind)}>{(Object.keys(KINDS) as LinkKind[]).map((k) => <option key={k} value={k}>{KINDS[k]}</option>)}</select>
      <button onClick={() => { setLinkFrom(null); setMsg(''); }}>Annuler</button></div>}
    {linkFrom === null && !cur && focus && <div className="hint" role="status"><Bug size={18} aria-hidden="true" />
      <span>{focus}{touched?.err ? ` : ${touched.err}` : hits ? ` : ${pl(shown.size, 'composant touché', 'composants touchés')}` : '…'}{hits && shown.size < hits.size ? ` sur ${hits.size}, selon les filtres` : ''}</span>
      <button onClick={clearFocus}>Tout afficher</button></div>}
    {linkFrom === null && cur && <div className="hint" role="status"><Link2 size={18} aria-hidden="true" />
      <span>{name(cur.from)} → {name(cur.to)} · {KINDS[cur.kind]}{cur.note ? ` · ${cur.note}` : ''} · {stale(cur) ? `à revoir : confirmée par ${cur.confirmedBy} ${ago(cur.confirmedAt)}` : `tracée par ${cur.createdBy}`}{reach.has(cur.from) ? ' · sur un chemin depuis Internet' : ''}</span>
      {can && <button onClick={() => linksApi.confirm(cur.id).then(reloadLinks, (e: Error) => setMsg(e.message))}><Check size={15} aria-hidden="true" /> Confirmer</button>}
      {can && <button onClick={() => linksApi.remove(cur.id).then(() => { setSelLink(null); reloadLinks(); }, (e: Error) => setMsg(e.message))}><Trash2 size={15} aria-hidden="true" /> Supprimer</button>}
      <button aria-label="Fermer" onClick={() => setSelLink(null)}><X size={15} aria-hidden="true" /></button></div>}
    <div className="legend">{LV.map((l) => <span key={l.name}><i style={{ background: l.c }} />{l.name}</span>)}<span><Hourglass size={14} aria-hidden="true" />Fin de support</span>{all.some((x) => x.businessCritical) && <span><Star size={14} aria-hidden="true" />Critique</span>}{compact && <span>Vue par emplacement : cliquez pour zoomer</span>}{(edges.length > 0 || drawn.length > 0) && <span><i className="ln y" />Chemin depuis Internet</span>}{drawn.length > 0 && <span><i className="ln" />Liaison tracée</span>}</div>
    <div className="dock">
      <button aria-label="Réduire" onClick={() => jump(zoomed(0.8))}><Minus size={18} /></button><span className="pct">{Math.round(c.z * 100)} %</span>
      <button aria-label="Agrandir" onClick={() => jump(zoomed(1.25))}><Plus size={18} /></button><button aria-label="Tout voir" title="Tout voir" onClick={() => jump(null)}><Maximize size={18} /></button>
    </div>
  </section>;
}
