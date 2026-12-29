import type { LucideIcon } from 'lucide-react';
import { CheckCircle2, CircleHelp, Eye, Flame, Info, TriangleAlert, Hourglass } from 'lucide-react';
import type { Component, Severity } from './api';

// Levels shown until triage exists (step 3): the worst severity of the open
// flaws. "Not verified" is never shown as healthy.
export interface Level {
  name: string;
  c: string; // fill
  t: string; // text on fill
  top: string;
  l: string;
  r: string;
  bg: string;
  ink: string;
  i: LucideIcon;
}

export const LV: Level[] = [
  { name: 'Critique', c: '#d92b20', t: '#fff', top: '#f4503f', l: '#c4261b', r: '#8f1610', bg: '#fde6e3', ink: '#9c1a11', i: Flame },
  { name: 'Élevée', c: '#f5a02a', t: '#1b1406', top: '#ffb545', l: '#e58d12', r: '#a96203', bg: '#fff0d6', ink: '#7a4700', i: TriangleAlert },
  { name: 'Moyenne', c: '#3a6fe6', t: '#fff', top: '#6090fb', l: '#3f6fdc', r: '#2648a0', bg: '#e4ecff', ink: '#2348a6', i: Info },
  { name: 'Faible', c: '#84949c', t: '#10181c', top: '#b3c1c7', l: '#84949c', r: '#5d6c74', bg: '#e6ebed', ink: '#3d4b52', i: Eye },
  { name: 'Aucune faille', c: '#cfdadd', t: '#10181c', top: '#f0f6f7', l: '#c3d0d3', r: '#93a4a9', bg: '#edf3f3', ink: '#3d4b52', i: CheckCircle2 },
  { name: 'Non vérifié', c: '#7fb9bd', t: '#10181c', top: '#a5d6d8', l: '#78b1b5', r: '#4d8489', bg: '#def0f0', ink: '#1d5a5f', i: CircleHelp },
];

export const SEV: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 3 };

export const levelOf = (c: Component): number =>
  c.critical ? 0 : c.high ? 1 : c.medium ? 2 : c.low || c.unknown ? 3 : c.verified ? 4 : 5;

export const total = (c: Component) => c.critical + c.high + c.medium + c.low + c.unknown;

export const pl = (n: number, one: string, many: string) => `${n.toLocaleString('fr-FR')} ${n > 1 ? many : one}`;

export function ago(iso: string | null): string {
  if (!iso) return 'jamais';
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 90) return 'à l’instant';
  if (s < 3600) return `il y a ${Math.round(s / 60)} min`;
  if (s < 86400) return `il y a ${Math.round(s / 3600)} h`;
  return `il y a ${Math.round(s / 86400)} j`;
}

export const date = (iso: string) => new Date(iso).toLocaleDateString('fr-FR', { day: 'numeric', month: 'short', year: 'numeric' });

export function Pill({ k, label }: { k: number; label?: string }) {
  const L = LV[k], I = L.i;
  return <span className="pill" style={{ background: L.bg, color: L.ink }}><I size={15} aria-hidden="true" />{label ?? L.name}</span>;
}

export function Tile({ k, icon: I, size = 38 }: { k: number; icon: LucideIcon; size?: number }) {
  return <span className="tile" style={{ width: size, height: size, background: LV[k].c, color: LV[k].t }}><I size={size * 0.55} aria-hidden="true" /></span>;
}

export function Eol() {
  return <span className="tag warn"><Hourglass size={14} aria-hidden="true" />Fin de support</span>;
}

export function Unverified() {
  return <span className="tag cyan"><CircleHelp size={14} aria-hidden="true" />Non vérifié</span>;
}

// Mini bar of the open flaws of a component, by severity.
export function Bars({ c }: { c: Component }) {
  const n = total(c), parts = [c.critical, c.high, c.medium, c.low + c.unknown];
  if (!n) return <span className="muted">–</span>;
  return <span className="bars" title={parts.map((v, k) => `${LV[k].name} ${v}`).join(', ')}>
    <span className="bar">{parts.map((v, k) => v > 0 && <i key={k} style={{ flexGrow: v, background: LV[k].c }} />)}</span>
    <b>{n.toLocaleString('fr-FR')}</b>
  </span>;
}
