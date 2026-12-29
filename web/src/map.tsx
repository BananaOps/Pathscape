import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Hourglass, Maximize, Minus, Plus, Tag } from 'lucide-react';
import type { Component } from './api';
import { LV, levelOf, total } from './ui';

// Isometric geometry: one cell is P pixels wide.
const P = 118, A = P * 0.866, B = P * 0.5;
const iso = (x: number, y: number): [number, number] => [(x - y) * A, (x + y) * B];
const f1 = (n: number) => n.toFixed(1);
const D = (a: [number, number][]) => 'M' + a.map((p) => f1(p[0]) + ' ' + f1(p[1])).join('L') + 'Z';
const Q = (x: number, y: number, h: number): [number, number] => { const p = iso(x, y); return [p[0], p[1] - h]; };

interface Zone { id: string; name: string; sub: string; x: number; y: number; w: number; h: number; items: Component[] }

// Places zones in rows, largest first, so that the map stays compact.
function layout(list: Component[]): Zone[] {
  const groups = new Map<string, Component[]>();
  for (const c of list) { const id = c.source + '/' + (c.location || '–'); groups.set(id, [...(groups.get(id) ?? []), c]); }
  const zs = [...groups.entries()].map(([id, items]) => {
    const w = Math.min(6, Math.max(2, Math.ceil(Math.sqrt(items.length))));
    items.sort((a, b) => levelOf(a) - levelOf(b) || total(b) - total(a) || a.name.localeCompare(b.name));
    return { id, name: items[0].location || '–', sub: items[0].source, w, h: Math.max(1, Math.ceil(items.length / w)), items, x: 0, y: 0 };
  }).sort((a, b) => b.items.length - a.items.length || a.name.localeCompare(b.name));
  const area = zs.reduce((s, z) => s + (z.w + 0.6) * (z.h + 0.9), 0), maxW = Math.max(8, Math.sqrt(area) * 1.15);
  let x = 0, y = 0, rowH = 0;
  for (const z of zs) {
    if (x > 0 && x + z.w > maxW) { x = 0; y += rowH + 0.9; rowH = 0; }
    z.x = x; z.y = y; x += z.w + 0.6; rowH = Math.max(rowH, z.h);
  }
  return zs;
}

function Block({ c, on }: { c: Component; on: boolean }) {
  const k = levelOf(c), L = LV[k], n = total(c), h = 16 + Math.min(54, Math.log2(1 + n) * 6), s = 0.26;
  return <g>
    <path d={D([Q(-0.38, -0.38, 0), Q(0.38, -0.38, 0), Q(0.38, 0.38, 0), Q(-0.38, 0.38, 0)])} fill={on ? '#ffd23f' : '#0c383e'} fillOpacity={on ? 0.95 : 0.55}
      stroke={on ? '#fff' : L.top} strokeWidth={k < 2 || on ? 2.5 : 1} strokeDasharray={k === 5 ? '6 5' : undefined} />
    {k === 0 && <ellipse className="ping" rx="56" ry="32" fill="none" stroke={L.top} strokeWidth="2.5" />}
    <path fill={L.l} d={D([Q(-s, s, 0), Q(s, s, 0), Q(s, s, h), Q(-s, s, h)])} />
    <path fill={L.r} d={D([Q(s, -s, 0), Q(s, s, 0), Q(s, s, h), Q(s, -s, h)])} />
    <path fill={L.top} stroke="#fff" strokeOpacity=".35" d={D([Q(-s, -s, h), Q(s, -s, h), Q(s, s, h), Q(-s, s, h)])} />
    {c.endOfSupport && <g transform={`translate(30 ${-h - 4})`}><circle r="11" fill="#10181c" /><Hourglass size={13} x={-6.5} y={-6.5} color="#ffd23f" /></g>}
  </g>;
}

export function MapView({ list, all, sel, open }: { list: Component[]; all: Component[]; sel: number | null; open: (id: number) => void }) {
  const zones = useMemo(() => layout(all), [all]);
  const shown = useMemo(() => new Set(list.map((c) => c.id)), [list]);
  const svg = useRef<SVGSVGElement>(null);
  const [box, setBox] = useState<[number, number]>([1000, 640]);
  const [cam, setCam] = useState<{ x: number; y: number; z: number } | null>(null);
  const [names, setNames] = useState(true);
  const [hot, setHot] = useState<number | null>(null);
  const drag = useRef<{ x: number; y: number; c: { x: number; y: number; z: number }; on: boolean } | null>(null);

  useLayoutEffect(() => { const el = svg.current!, ro = new ResizeObserver(([e]) => setBox([e.contentRect.width, e.contentRect.height])); ro.observe(el); return () => ro.disconnect(); }, []);
  const [x0, y0, x1, y1] = useMemo(() => {
    const pts = zones.flatMap((z) => [iso(z.x, z.y), iso(z.x + z.w, z.y), iso(z.x, z.y + z.h + 0.5), iso(z.x + z.w, z.y + z.h + 0.5)]);
    if (!pts.length) return [0, 0, 1, 1];
    return [Math.min(...pts.map((p) => p[0])) - 20, Math.min(...pts.map((p) => p[1])) - 80, Math.max(...pts.map((p) => p[0])) + 20, Math.max(...pts.map((p) => p[1])) + 30];
  }, [zones]);
  const W = box[0] - (sel ? Math.min(420, box[0] * 0.4) : 0), H = box[1] - 70;
  const fz = Math.max(0.05, Math.min(1.25, W / (x1 - x0), H / (y1 - y0)));
  const fit = { z: fz, x: W / 2 - fz * (x0 + x1) / 2, y: 40 + H / 2 - fz * (y0 + y1) / 2 }, c = cam ?? fit;
  const zoomAt = (f: number, px = box[0] / 2, py = box[1] / 2) => setCam((s) => { const o = s ?? fit, z = Math.min(3, Math.max(0.04, o.z * f)), k = z / o.z; return { z, x: px - (px - o.x) * k, y: py - (py - o.y) * k }; });
  const zref = useRef(zoomAt); zref.current = zoomAt;
  useEffect(() => { const el = svg.current!, h = (e: WheelEvent) => { e.preventDefault(); const r = el.getBoundingClientRect(); zref.current(Math.exp(-e.deltaY * 0.0015), e.clientX - r.left, e.clientY - r.top); }; el.addEventListener('wheel', h, { passive: false }); return () => el.removeEventListener('wheel', h); }, []);

  const nodes = zones.flatMap((z) => z.items.map((n, i) => ({ n, x: z.x + (i % z.w) + 0.5, y: z.y + Math.floor(i / z.w) + 0.5 }))).sort((a, b) => a.x + a.y - b.x - b.y);
  const showNames = names && c.z > 0.42, ls = Math.max(1, Math.min(2.4, 0.84 / c.z));
  const key = (fn: () => void) => (e: React.KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); } };

  return <section className="stage" aria-label="Carte des composants par emplacement">
    <svg ref={svg} className={drag.current?.on ? 'moving' : ''}
      onPointerDown={(e) => { if (!e.button) drag.current = { x: e.clientX, y: e.clientY, c, on: false }; }}
      onPointerMove={(e) => { const s = drag.current; if (!s) return; const dx = e.clientX - s.x, dy = e.clientY - s.y; if (!s.on && Math.abs(dx) + Math.abs(dy) < 6) return; if (!s.on) { s.on = true; svg.current!.setPointerCapture(e.pointerId); } setCam({ z: s.c.z, x: s.c.x + dx, y: s.c.y + dy }); }}
      onPointerUp={() => { const s = drag.current; drag.current = null; if (s?.on) { const block = (ev: Event) => { ev.stopPropagation(); }; window.addEventListener('click', block, { capture: true, once: true }); setTimeout(() => window.removeEventListener('click', block, { capture: true }), 0); } }}>
      <defs><pattern id="dots" width="26" height="26" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.1" fill="#3c7f86" /></pattern></defs>
      <rect width="100%" height="100%" fill="url(#dots)" pointerEvents="none" />
      <g style={{ transform: `translate(${c.x}px,${c.y}px) scale(${c.z})` }}>
        {zones.map((z) => {
          const h = z.h + 0.5, a = iso(z.x, z.y), b = iso(z.x + z.w, z.y), d = iso(z.x + z.w, z.y + h), e = iso(z.x, z.y + h), q = 14, t = iso(z.x + 0.12, z.y + z.h + 0.36);
          return <g key={z.id}>
            <path fill="#07272c" d={D([e, d, b, [b[0], b[1] + q], [d[0], d[1] + q], [e[0], e[1] + q]])} />
            <path fill="#17525a" stroke="#4a9198" strokeWidth="1.5" d={D([a, b, d, e])} />
            <g transform={`matrix(.866 .5 -.866 .5 ${t[0]} ${t[1]})`} pointerEvents="none"><text x="4" y="1" fontSize={Math.min(22, 13 / Math.min(1, c.z * 1.4))} fontWeight="700" fill="#e2f5f5">{z.name}<tspan dx="10" fontWeight="500" fontSize="13" fill="#b5d9da">{z.sub}</tspan></text></g>
          </g>;
        })}
        {nodes.map(({ n, x, y }) => {
          const p = iso(x, y), on = sel === n.id, off = !shown.has(n.id);
          return <g key={n.id} className="node" role="button" tabIndex={off ? -1 : 0} aria-label={`${n.name}, ${LV[levelOf(n)].name}, ${total(n)} CVE`}
            style={{ transform: `translate(${p[0]}px,${p[1]}px)`, opacity: off ? 0.12 : 1 }} onClick={() => !off && open(n.id)} onKeyDown={key(() => open(n.id))}
            onPointerEnter={() => setHot(n.id)} onPointerLeave={() => setHot(null)}><Block c={n} on={on} /></g>;
        })}
        {nodes.map(({ n, x, y }) => {
          const full = (showNames || hot === n.id || sel === n.id) && shown.has(n.id); if (!full) return null;
          const p = iso(x, y), L = LV[levelOf(n)], cnt = total(n), w = n.name.length * 7.6 + (cnt ? 70 : 40);
          return <g key={n.id} pointerEvents="none" style={{ transform: `translate(${p[0]}px,${p[1] + 46}px) scale(${ls})` }}>
            <rect x={-w / 2} y="-29" width={w} height="29" rx="8" fill="#fff" stroke={sel === n.id ? '#ffd23f' : 'none'} strokeWidth="3" />
            <rect x={-w / 2 + 4} y="-25" width="21" height="21" rx="6" fill={L.c} />
            <text x={-w / 2 + 32} y="-10" fontSize="13.5" fontWeight="700" fill="#10181c">{n.name}</text>
            {cnt > 0 && <><rect x={w / 2 - 38} y="-24" width="33" height="19" rx="6" fill="#e1eaeb" /><text x={w / 2 - 21.5} y="-10" textAnchor="middle" fontSize="12" fontWeight="700" fill="#10181c">{cnt > 999 ? Math.round(cnt / 100) / 10 + 'k' : cnt}</text></>}
          </g>;
        })}
      </g>
    </svg>
    <div className="tools" role="toolbar" aria-label="Outils de la carte">
      <button aria-pressed={names} onClick={() => setNames(!names)} title="Noms"><Tag size={18} aria-hidden="true" /><b>Noms</b></button>
    </div>
    <div className="legend">{LV.map((l) => <span key={l.name}><i style={{ background: l.c }} />{l.name}</span>)}<span><Hourglass size={14} aria-hidden="true" />Fin de support</span></div>
    <div className="dock">
      <button aria-label="Réduire" onClick={() => zoomAt(0.8)}><Minus size={18} /></button><span className="pct">{Math.round(c.z * 100)} %</span>
      <button aria-label="Agrandir" onClick={() => zoomAt(1.25)}><Plus size={18} /></button><button aria-label="Tout voir" title="Tout voir" onClick={() => setCam(null)}><Maximize size={18} /></button>
    </div>
  </section>;
}
