import type { LucideIcon } from 'lucide-react';
import { CalendarClock, CheckCircle2, CircleHelp, Eye, Flame, TriangleAlert, Hourglass, Skull, Globe, Lock } from 'lucide-react';
import type { Component, Exposure, Level, Severity } from './api';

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

export const LV: Lv[] = [
  { name: 'Urgence', due: 'sous 72 h', c: '#d92b20', t: '#fff', top: '#f4503f', l: '#c4261b', r: '#8f1610', bg: '#fde6e3', ink: '#9c1a11', i: Flame },
  { name: 'Prioritaire', due: 'sous 14 jours', c: '#f5a02a', t: '#1b1406', top: '#ffb545', l: '#e58d12', r: '#a96203', bg: '#fff0d6', ink: '#7a4700', i: TriangleAlert },
  { name: 'Planifié', due: 'au prochain cycle', c: '#3a6fe6', t: '#fff', top: '#6090fb', l: '#3f6fdc', r: '#2648a0', bg: '#e4ecff', ink: '#2348a6', i: CalendarClock },
  { name: 'Suivi', due: 'sans correctif, à surveiller', c: '#84949c', t: '#10181c', top: '#b3c1c7', l: '#84949c', r: '#5d6c74', bg: '#e6ebed', ink: '#3d4b52', i: Eye },
  { name: 'Rien à faire', due: 'aucune faille ouverte', c: '#cfdadd', t: '#10181c', top: '#f0f6f7', l: '#c3d0d3', r: '#93a4a9', bg: '#edf3f3', ink: '#3d4b52', i: CheckCircle2 },
  { name: 'Non vérifié', due: 'version en service jamais scannée', c: '#7fb9bd', t: '#10181c', top: '#a5d6d8', l: '#78b1b5', r: '#4d8489', bg: '#def0f0', ink: '#1d5a5f', i: CircleHelp },
];

export const LEVEL: Record<Level, number> = { urgent: 0, high: 1, planned: 2, watch: 3, none: 4 };

export const levelOf = (c: Component): number => {
  const k = LEVEL[c.level] ?? 4;
  return k === 4 && !c.verified ? 5 : k;
};

// Severity stays visible, but it no longer decides.
export const SEVN: Record<Severity, string> = { CRITICAL: 'critique', HIGH: 'élevée', MEDIUM: 'moyenne', LOW: 'faible', UNKNOWN: 'inconnue' };
export const SEVC: Record<Severity, string> = { CRITICAL: '#d92b20', HIGH: '#f5a02a', MEDIUM: '#3a6fe6', LOW: '#84949c', UNKNOWN: '#84949c' };

export const REASON: Record<string, string> = {
  kev: 'Exploitée (catalogue KEV)',
  epss: 'Exploitation probable (EPSS)',
  exposed: 'Exposé à Internet',
  exposure_unknown: 'Exposition inconnue',
  reached: 'Atteint depuis Internet par une liaison',
  critical: 'Critique pour l’activité',
  fix: 'Correctif disponible',
  no_fix: 'Aucun correctif',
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

export function Tile({ k, icon: I, size = 38 }: { k: number; icon: LucideIcon; size?: number }) {
  return <span className="tile" style={{ width: size, height: size, background: LV[k].c, color: LV[k].t }}><I size={size * 0.55} aria-hidden="true" /></span>;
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
