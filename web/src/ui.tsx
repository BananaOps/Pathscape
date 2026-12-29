import { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import type { LucideIcon } from 'lucide-react';
import { CalendarClock, CheckCircle2, CircleHelp, Eye, Flame, TriangleAlert, Hourglass, Skull, Globe, Lock } from 'lucide-react';
import type { Component, Exposure, Level, Severity } from './api';
import { lookOf, type Icon } from './logos';

// Levels of the triage, from the rules of the server. "Not verified" is never
// shown as "nothing to do".
export interface Lv {
  name: string;
  due: string;
  c: string; // fill
  t: string; // text on fill
  top: string;
  l: string;
  r: string;
  bg: string;
  ink: string;
  i: LucideIcon;
}

// The colors are in styles.css, one set of variables for each level.
const colors = (n: string) => ({ c: `var(--${n})`, t: `var(--${n}-t)`, top: `var(--${n}-top)`, l: `var(--${n}-l)`, r: `var(--${n}-r)`, bg: `var(--${n}-bg)`, ink: `var(--${n}-ink)` });

export const LV: Lv[] = [
  { name: 'Urgence', due: 'sous 72 h', ...colors('urgent'), i: Flame },
  { name: 'Prioritaire', due: 'sous 14 jours', ...colors('high'), i: TriangleAlert },
  { name: 'Planifié', due: 'au prochain cycle', ...colors('planned'), i: CalendarClock },
  { name: 'Suivi', due: 'sans correctif, ou risque accepté', ...colors('watch'), i: Eye },
  { name: 'Rien à faire', due: 'aucune faille ouverte', ...colors('none'), i: CheckCircle2 },
  { name: 'Non vérifié', due: 'version en service jamais scannée', ...colors('unverified'), i: CircleHelp },
];

export const LEVEL: Record<Level, number> = { urgent: 0, high: 1, planned: 2, watch: 3, none: 4 };

export const levelOf = (c: Component): number => {
  const k = LEVEL[c.level] ?? 4;
  return k === 4 && !c.verified ? 5 : k;
};

// Severity stays visible, but it no longer decides.
export const SEVN: Record<Severity, string> = { CRITICAL: 'critique', HIGH: 'élevée', MEDIUM: 'moyenne', LOW: 'faible', UNKNOWN: 'inconnue' };
export const SEVC: Record<Severity, string> = { CRITICAL: 'var(--urgent)', HIGH: 'var(--high)', MEDIUM: 'var(--planned)', LOW: 'var(--watch)', UNKNOWN: 'var(--watch)' };

// The same colors as text, dark enough to read on a light background.
export const SEVI: Record<Severity, string> = { CRITICAL: 'var(--urgent-ink)', HIGH: 'var(--high-ink)', MEDIUM: 'var(--planned-ink)', LOW: 'var(--watch-ink)', UNKNOWN: 'var(--watch-ink)' };

export const REASON: Record<string, string> = {
  kev: 'Exploitée (catalogue KEV)',
  epss: 'Exploitation probable (EPSS)',
  exposed: 'Exposé à Internet',
  exposure_unknown: 'Exposition inconnue',
  reached: 'Atteint depuis Internet par une liaison',
  critical: 'Critique pour l’activité',
  fix: 'Correctif disponible',
  no_fix: 'Aucun correctif',
  accepted: 'Risque accepté',
  end_of_support: 'Plus de support éditeur',
};

export const total = (c: Component) => c.critical + c.high + c.medium + c.low + c.unknown;

export const pl = (n: number, one: string, many: string) => `${n.toLocaleString('fr-FR')} ${n > 1 ? many : one}`;

export const pct = (p: number | null) => (p == null ? '–' : p >= 0.1 ? `${Math.round(p * 100)} %` : `${(p * 100).toFixed(1).replace('.', ',')} %`);

export function ago(iso: string | null): string {
  if (!iso) return 'jamais';
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 90) return 'à l’instant';
  if (s < 3600) return `il y a ${Math.round(s / 60)} min`;
  if (s < 86400) return `il y a ${Math.round(s / 3600)} h`;
  return `il y a ${Math.round(s / 86400)} j`;
}

export const date = (iso: string) => new Date(iso).toLocaleDateString('fr-FR', { day: 'numeric', month: 'short', year: 'numeric' });

// Due date of a deadline, "en retard" once it has passed.
export function due(iso: string | null): { text: string; late: boolean } | null {
  if (!iso) return null;
  const d = new Date(iso), h = (d.getTime() - Date.now()) / 3600e3;
  if (h < 0) return { text: `en retard depuis ${date(iso)}`, late: true };
  if (h < 48) return { text: `avant ${d.toLocaleString('fr-FR', { weekday: 'short', hour: '2-digit', minute: '2-digit' })}`, late: false };
  return { text: `avant le ${date(iso)}`, late: false };
}

export function Pill({ k, label }: { k: number; label?: string }) {
  const L = LV[k], I = L.i;
  return <span className="pill" style={{ background: L.bg, color: L.ink }}><I size={15} aria-hidden="true" />{label ?? L.name}</span>;
}

// The logo of a product, or the icon of its family.
export function Logo({ i, size = 20, x, y }: { i: Icon; size?: number; x?: number; y?: number }) {
  if (typeof i === 'string') return <svg viewBox="0 0 24 24" width={size} height={size} x={x} y={y} aria-hidden="true"><path fill="currentColor" d={i} /></svg>;
  const I = i;
  return <I size={size} x={x} y={y} aria-hidden="true" />;
}

// A component wears the same logo here as on the map, on the color of a level.
export function Tile({ k, c, size = 38 }: { k: number; c: Parameters<typeof lookOf>[0]; size?: number }) {
  return <span className="tile" style={{ width: size, height: size, background: LV[k].c, color: LV[k].t }}><Logo i={lookOf(c).icon} size={size * 0.55} /></span>;
}

export const Eol = () => <span className="tag warn"><Hourglass size={14} aria-hidden="true" />Fin de support</span>;
export const Unverified = () => <span className="tag cyan"><CircleHelp size={14} aria-hidden="true" />Non vérifié</span>;
export const Kev = ({ n }: { n?: number }) => <span className="tag red"><Flame size={14} aria-hidden="true" />{n && n > 1 ? `${n} exploitées` : 'Exploitée'}</span>;
export function Expo({ x }: { x: Exposure }) {
  if (x === 'exposed') return <span className="tag red"><Globe size={14} aria-hidden="true" />Exposé</span>;
  if (x === 'internal') return <span className="tag"><Lock size={14} aria-hidden="true" />Interne</span>;
  return <span className="tag cyan"><CircleHelp size={14} aria-hidden="true" />Exposition inconnue</span>;
}
export const EXPO: Record<Exposure, string> = { exposed: 'exposé à Internet', internal: 'interne', unknown: 'inconnue' };
export const Ransom = () => <span className="tag dark"><Skull size={14} aria-hidden="true" />Rançongiciel</span>;

export function Due({ iso }: { iso: string | null }) {
  const d = due(iso);
  return d ? <span className={'due' + (d.late ? ' late' : '')}>{d.text}</span> : <span className="muted">–</span>;
}

// Mini bar of the open flaws of a component, by level of triage.
export function Bars({ c }: { c: Component }) {
  const n = total(c), parts = (['urgent', 'high', 'planned', 'watch'] as Level[]).map((l) => c.levels?.[l] ?? 0);
  if (!n) return <span className="muted">–</span>;
  return <span className="bars" title={parts.map((v, k) => `${LV[k].name} ${v}`).join(', ')}>
    <span className="bar">{parts.map((v, k) => v > 0 && <i key={k} style={{ flexGrow: Math.max(v, n / 60), background: LV[k].c }} />)}</span>
    <b>{n.toLocaleString('fr-FR')}</b>
  </span>;
}

// An error that appears is also read aloud.
export const Err = ({ children, bar }: { children: React.ReactNode; bar?: boolean }) => <p className={'err' + (bar ? ' bar' : '')} role="alert">{children}</p>;

// Tabs: arrows move between them, and only the current one is in the order
// of the Tab key. The content is a tabpanel with tabPanel(id, cur).
export function Tabs<T extends string>({ id, label, items, cur, set, className = 'tabs', line }: { id: string; label: string; items: readonly (readonly [T, string, LucideIcon])[]; cur: T; set: (t: T) => void; className?: string; line?: boolean }) {
  const move = (e: React.KeyboardEvent) => {
    const i = items.findIndex((x) => x[0] === cur), n = items.length;
    const j = e.key === 'ArrowRight' ? (i + 1) % n : e.key === 'ArrowLeft' ? (i + n - 1) % n : e.key === 'Home' ? 0 : e.key === 'End' ? n - 1 : -1;
    if (j < 0) return;
    e.preventDefault(); set(items[j][0]); document.getElementById(`${id}-${items[j][0]}`)?.focus();
  };
  return <div className={className} role="tablist" aria-label={label} onKeyDown={move}>
    {items.map(([k, name, I]) => <button key={k} id={`${id}-${k}`} role="tab" aria-selected={cur === k} aria-controls={`${id}-panel`} tabIndex={cur === k ? 0 : -1} onClick={() => set(k)}>
      <I size={16} aria-hidden="true" />{name}{line && cur === k && <motion.i layoutId={`${id}-line`} transition={{ type: 'spring', stiffness: 220, damping: 28 }} />}</button>)}
  </div>;
}
export const tabPanel = (id: string, cur: string) => ({ id: `${id}-panel`, role: 'tabpanel', 'aria-labelledby': `${id}-${cur}` });

// The value once typing pauses, so that each key does not ask the server.
export function useSettled<T>(v: T, ms = 250): T {
  const [x, setX] = useState(v);
  useEffect(() => { const t = setTimeout(() => setX(v), ms); return () => clearTimeout(t); }, [v, ms]);
  return x;
}
