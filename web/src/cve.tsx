import { useMemo, useState } from 'react';
import { motion } from 'motion/react';
import { ArrowUpCircle, CircleSlash, ExternalLink, Bug, Flame, MapPinned } from 'lucide-react';
import type { Component, Finding, Tickets, Vulnerability } from './api';
import { AcceptedTag, Decide, accepted } from './decisions';
import { fixedIn, some, uniq } from './panel';
import { TicketTag, ticketsOf } from './tickets';
import { LEVEL, LV, SEVN, Due, Expo, Tile, date, due, pct, pl } from './ui';

// The components a CVE reaches, each with its findings.
interface Use { id: number; k: number; list: Finding[] }

// What to install, and on how many components: one line for the packages that
// go together.
interface Step { pkgs: string[]; fixed: string; installed: string; comps: Set<number>; hot: Set<number>; k: number }
function stepsOf(list: Finding[]): Step[] {
  const by = new Map<string, Step>();
  for (const f of list) {
    const key = f.package + '\u0000' + f.fixed, s = by.get(key) ?? { pkgs: [f.package], fixed: f.fixed, installed: f.installed, comps: new Set<number>(), hot: new Set<number>(), k: 9 };
    s.comps.add(f.componentId); if (f.level === 'urgent') s.hot.add(f.componentId); s.k = Math.min(s.k, LEVEL[f.level]); by.set(key, s);
  }
  const same = new Map<string, Step>();
  for (const s of by.values()) {
    const key = s.fixed + '\u0000' + [...s.comps].sort().join(), o = same.get(key);
    if (o) o.pkgs.push(...s.pkgs); else same.set(key, s);
  }
  return [...same.values()].sort((a, b) => a.k - b.k || b.comps.size - a.comps.size);
}

// Why the CVE has its level, in one or two sentences, from the reasons the
// server gave.
function because(v: Vulnerability, uses: Use[] | null, unknownExposed: boolean): string {
  const r = new Set(v.reasons), where: string[] = [];
  if (r.has('accepted')) return 'Son risque a été accepté sur tous les composants touchés.';
  if (r.has('no_fix')) return 'Aucun correctif n’existe encore, et elle n’est pas connue comme exploitée : elle est à surveiller.';
  if (r.has('fix')) return 'Un correctif existe, et elle n’est pas connue comme exploitée : elle peut attendre le prochain cycle de mise à jour.';
  const count = (x: string) => uses?.filter((u) => u.list[0].exposure === x).length ?? 0, n = count('exposed'), m = count('unknown');
  if (r.has('exposed')) where.push(n > 1 ? `elle touche ${n} composants accessibles depuis Internet` : 'elle touche un composant accessible depuis Internet');
  if (r.has('reached')) where.push('Internet atteint un composant touché par une liaison tracée sur la carte');
  if (r.has('exposure_unknown') && unknownExposed) where.push(m > 1 ? `on ignore si ${m} composants touchés sont accessibles depuis Internet, donc ils comptent comme exposés` : 'on ignore si un composant touché est accessible depuis Internet, donc il compte comme exposé');
  if (r.has('critical')) where.push('elle touche un composant critique pour l’activité');
  const and = where.length ? `, et ${where.join(' ; ')}.` : ', mais aucun composant touché n’est exposé à Internet ni critique.';
  return (r.has('kev') ? `Des attaquants l’utilisent déjà dans le monde${v.ransomware ? ', notamment pour des rançongiciels' : ''}` : 'Elle a un risque notable d’être exploitée dans les 30 jours') + and;
}

const FEW = 10;

export function CveDetail({ v, findings, byId, tickets, canWrite, canAccept, done, open, toMap, unknownExposed }: { v: Vulnerability; findings: Finding[] | null; byId: Map<number, Component>; tickets: Tickets; canWrite: boolean; canAccept: boolean; done: (levels: boolean) => void; open: (id: number) => void; toMap: (id: string) => void; unknownExposed: boolean }) {
  const k = LEVEL[v.level], L = LV[k], I = v.kev ? Flame : Bug, J = L.i;
  const uses = useMemo(() => {
    if (!findings) return null;
    const m = new Map<number, Use>();
    for (const f of findings) { const u = m.get(f.componentId) ?? { id: f.componentId, k: 9, list: [] }; u.list.push(f); u.k = Math.min(u.k, LEVEL[f.level]); m.set(f.componentId, u); }
    return [...m.values()].sort((a, b) => a.k - b.k || a.list[0].component.localeCompare(b.list[0].component));
  }, [findings]);
  const steps = useMemo(() => stepsOf((findings ?? []).filter((f) => !accepted(f))), [findings]);
  const toFix = steps.filter((s) => s.fixed), stuck = new Set(steps.filter((s) => !s.fixed).flatMap((s) => [...s.comps]));
  const limit = due((findings ?? []).reduce<string | null>((d, f) => (f.deadline && (!d || f.deadline < d) ? f.deadline : d), null));
  const tks = ticketsOf(findings ?? [], tickets).tickets, oks = [...new Map((findings ?? []).filter(accepted).map((f) => [f.acceptanceId, f])).values()];
  const n = uses?.length ?? v.components;
  return <motion.div className="card flush cve" initial={{ opacity: 0.4, y: 8 }} animate={{ opacity: 1, y: 0 }}>
    <div className="top" style={{ background: L.c, color: L.t }}>
      <span className="tile" style={{ width: 52, height: 52, background: 'rgba(255,255,255,.94)', color: 'var(--ink)' }}><I size={28} aria-hidden="true" /></span>
      <div><h2>{v.title || v.id}</h2><p><J size={16} aria-hidden="true" /><span><b>{L.name}</b>{limit && k < 3 && `, ${limit.late ? limit.text : `à corriger ${limit.text}`}`}{v.title && ` · ${v.id}`}</span></p></div>
    </div>
    <div className="dt">
      <section><h3>Pourquoi « {L.name} »</h3><p>{because(v, uses, unknownExposed)}</p></section>

      <section><h3>À faire</h3>
        {!findings && <p className="muted">Chargement…</p>}
        {steps.length > 0 && <ul className="todo">
          {toFix.slice(0, 4).map((s) => <li key={s.pkgs.join() + s.fixed}><div><ArrowUpCircle size={18} aria-hidden="true" /><span><b>Passer {some(s.pkgs)} à {fixedIn(s.fixed, s.installed)}</b><small>sur {pl(s.comps.size, 'composant', 'composants')}{s.hot.size > 0 && s.hot.size < s.comps.size && `, dont ${s.hot.size} en urgence`}</small></span></div></li>)}
          {toFix.length > 4 && <li><div><ArrowUpCircle size={18} aria-hidden="true" /><span><b>{pl(toFix.length - 4, 'autre version corrective', 'autres versions correctives')}</b><small>selon le système de chaque image : voir la liste des composants</small></span></div></li>}
          {stuck.size > 0 && <li><div><CircleSlash size={18} aria-hidden="true" /><span><b>{k < 2 ? 'Protéger autrement' : 'Surveiller'} {pl(stuck.size, 'composant', 'composants')}</b><small>Aucun correctif n’existe encore pour {stuck.size > 1 ? 'eux' : 'lui'}{k < 2 ? ' : couper l’accès, ou accepter le risque' : ''}.</small></span></div></li>}
        </ul>}
        {findings && !steps.length && <p className="muted">Rien : le risque est accepté partout où elle est présente.</p>}
        {(tks.length > 0 || oks.length > 0) && <div className="badges">{tks.map((t) => <TicketTag key={t.id} t={t} />)}{oks.map((f) => <AcceptedTag key={f.acceptanceId} f={f} />)}</div>}
        {findings && <Decide findings={findings} tickets={tickets} canWrite={canWrite} canAccept={canAccept} done={done} />}</section>

      <section><h3>Ce qu’on sait d’elle</h3><dl className="facts">
        <dt>Attaques</dt><dd>{v.kev ? `constatées dans le monde${v.kevAdded ? `, signalées le ${date(v.kevAdded)}` : ''}` : 'aucune connue'}<small>selon le catalogue KEV, tenu par l’agence américaine CISA</small></dd>
        <dt>Risque d’exploitation</dt><dd>{v.epss == null ? 'non évalué' : `${pct(v.epss)} dans les 30 jours`}<small>estimation publique EPSS, mise à jour chaque jour</small></dd>
        <dt>Gravité</dt><dd>{SEVN[v.severity]}{v.score != null && `, ${v.score.toFixed(1).replace('.', ',')} sur 10`}<small>les dégâts possibles si elle est exploitée (score CVSS)</small></dd>
        <dt>Vue dans le parc</dt><dd>depuis le {date(v.openedAt)}</dd>
      </dl>{v.link && <p><a className="lk2" href={v.link} target="_blank" rel="noreferrer noopener">Lire la fiche technique, en anglais <ExternalLink size={14} aria-hidden="true" /></a></p>}</section>

      <section><div className="gh"><h3>{pl(n, 'composant touché', 'composants touchés')}</h3><button className="btn sec sm" onClick={() => toMap(v.id)}><MapPinned size={16} aria-hidden="true" />Voir sur la carte</button></div>
        {[0, 1, 2, 3].map((l) => <Reached key={l} k={l} list={(uses ?? []).filter((u) => u.k === l)} byId={byId} open={open} />)}</section>
    </div>
  </motion.div>;
}

// The components of one level, one line each.
function Reached({ k, list, byId, open }: { k: number; list: Use[]; byId: Map<number, Component>; open: (id: number) => void }) {
  const [max, setMax] = useState(FEW), L = LV[k], I = L.i;
  if (!list.length) return null;
  return <div className="rch"><h4 style={{ color: L.ink }}><I size={16} aria-hidden="true" />{L.name} ({list.length})</h4>
    <ul>{list.slice(0, max).map((u) => { const f = u.list[0], c = byId.get(u.id), ways = uniq(u.list.map((x) => `${x.package} ${x.installed}${x.fixed ? ` → ${fixedIn(x.fixed, x.installed)}` : ', aucun correctif'}`)); return <li key={u.id}><button onClick={() => open(u.id)}>
      <Tile k={k} c={c ?? { name: f.component, kind: '', versions: [] }} size={34} />
      <span><strong>{f.component}</strong><small>{[f.location, f.source].filter(Boolean).join(' · ')}</small></span>
      <span>{ways.slice(0, 2).map((w) => <span key={w}>{w}</span>)}{ways.length > 2 && <small>et {ways.length - 2} de plus</small>}{k < 3 && <small><Due iso={f.deadline} /></small>}</span>
      {c && c.exposure !== 'internal' && <Expo x={c.exposure} />}</button></li>; })}</ul>
    {list.length > max && <button className="btn sec sm" onClick={() => setMax(max + 50)}>Afficher plus ({list.length - max})</button>}
  </div>;
}
