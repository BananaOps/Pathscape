import { KINDS } from './map';
import { useEffect, useMemo, useState } from 'react';
import { motion } from 'motion/react';
import { Bug, FileText, MapPin, Plug, Box, Clock, Wrench, X, ArrowUpCircle, CircleSlash, Check, Minus, Flame, Globe, PackageCheck, Hourglass } from 'lucide-react';
import { api, type Component, type Finding, type Link } from './api';
import { LV, LEVEL, REASON, SEVC, EXPO, levelOf, Pill, Eol, Unverified, Kev, Expo, Due, ago, pl, pct, total, date } from './ui';

const spring = { type: 'spring', stiffness: 220, damping: 28 } as const;

// A fix closes every flaw of one package in one target: the unit of work.
export interface Fix {
  key: string;
  target: string;
  pkg: string;
  installed: string;
  fixed: string;
  k: number;
  kev: number;
  epss: number;
  deadline: string | null;
  findings: Finding[];
}

export function fixesOf(findings: Finding[]): Fix[] {
  const m = new Map<string, Fix>();
  for (const f of findings) {
    const key = `${f.target}\u0000${f.package}\u0000${f.installed}\u0000${f.fixed}`;
    let x = m.get(key);
    if (!x) m.set(key, (x = { key, target: f.target, pkg: f.package, installed: f.installed, fixed: f.fixed, k: 3, kev: 0, epss: 0, deadline: null, findings: [] }));
    x.findings.push(f);
    x.k = Math.min(x.k, LEVEL[f.level] ?? 3);
    if (f.kev) x.kev++;
    x.epss = Math.max(x.epss, f.epss ?? 0);
    if (f.deadline && (!x.deadline || f.deadline < x.deadline)) x.deadline = f.deadline;
  }
  for (const x of m.values()) x.findings.sort((a, b) => Number(b.kev) - Number(a.kev) || (b.epss ?? 0) - (a.epss ?? 0));
  return [...m.values()].sort((a, b) => a.k - b.k || Number(!a.fixed) - Number(!b.fixed) || b.kev - a.kev || b.epss - a.epss || b.findings.length - a.findings.length);
}

const ALL_REASONS = ['kev', 'epss', 'exposed', 'reached', 'exposure_unknown', 'critical', 'end_of_support', 'fix'];

export function Panel({ c, close, goCve, links = [], names = new Map(), open }: { c: Component; close: () => void; goCve: (id: string) => void; links?: Link[]; names?: Map<number, string>; open?: (id: number) => void }) {
  const mine = links.filter((l) => l.from === c.id || l.to === c.id);
  const [tab, setTab] = useState<'sum' | 'fix'>('sum');
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [err, setErr] = useState('');
  const [more, setMore] = useState(40);
  const k = levelOf(c), L = LV[k], I = L.i;

  useEffect(() => {
    setFindings(null); setErr(''); setMore(40);
    api.findings(c.id).then(setFindings, (e: Error) => setErr(e.message));
  }, [c.id]);
  const fixes = useMemo(() => (findings ? fixesOf(findings) : []), [findings]);
  const withFix = fixes.filter((f) => f.fixed);
  const urgentFix = fixes.filter((f) => f.k <= 1 && f.fixed);
  const n = total(c);
  const reasons = new Set(c.reasons);
  if (findings?.some((f) => f.fixed)) reasons.add('fix');
  // Facts of the component, even when no flaw makes them count.
  if (c.exposure === 'exposed') reasons.add('exposed');
  if (c.exposure === 'unknown') reasons.add('exposure_unknown');
  if (c.endOfSupport) reasons.add('end_of_support');
  const shown = ALL_REASONS.filter((r) => r !== (c.exposure === 'unknown' ? 'exposed' : 'exposure_unknown') && (r !== 'reached' || c.reached));

  return <>
    <div className="top" style={{ background: L.c, color: L.t }}>
      <span className="tile" style={{ width: 52, height: 52, background: 'rgba(255,255,255,.94)', color: '#10181c' }}><Box size={28} aria-hidden="true" /></span>
      <div><h2>{c.name}</h2><p><I size={16} aria-hidden="true" />{L.name}{c.deadline && k < 4 ? ', ' : ''}{k < 4 && <Due iso={c.deadline} />}</p></div>
      <button className="icb" aria-label="Fermer le détail" onClick={close}><X size={20} /></button>
    </div>
    <div className="tabs" role="tablist">
      {([['sum', 'Résumé', FileText], ['fix', `Correctifs ${findings ? withFix.length : ''}`, Wrench]] as const).map(([id, name, Ic]) =>
        <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}><Ic size={16} aria-hidden="true" />{name}{tab === id && <motion.i layoutId="ptab" transition={spring} />}</button>)}
    </div>
    <div className="body">
      {tab === 'sum' && <>
        <div className="badges">{c.kev > 0 && <Kev n={c.kev} />}<Expo x={c.exposure} />{!c.verified && <Unverified />}{c.endOfSupport && <Eol />}</div>
        {urgentFix.length > 0 && <button className="nt act" onClick={() => setTab('fix')}><Flame size={16} aria-hidden="true" /><span><b>{pl(urgentFix.length, 'correctif à passer en priorité', 'correctifs à passer en priorité')}</b> : {urgentFix.slice(0, 3).map((f) => `${f.pkg} ${f.fixed}`).join(', ')}{urgentFix.length > 3 ? '…' : ''}</span></button>}
        <h3>Pourquoi ce niveau</h3>
        <ul className="why">{shown.map((r) => { const on = reasons.has(r); return <li key={r} className={on ? 'y' : ''}>{on ? <Check size={16} aria-hidden="true" /> : <Minus size={16} aria-hidden="true" />}{REASON[r]}<span className="sr">{on ? ' : oui' : ' : non'}</span></li>; })}</ul>
        <dl>
          <dt><MapPin size={16} aria-hidden="true" />Emplacement</dt><dd>{c.location || '–'}</dd>
          <dt><Box size={16} aria-hidden="true" />Type</dt><dd>{c.kind}</dd>
          <dt><Plug size={16} aria-hidden="true" />Source</dt><dd>{c.source}</dd>
          <dt><Globe size={16} aria-hidden="true" />Exposition</dt><dd>{EXPO[c.exposure]}</dd>
          <dt><Clock size={16} aria-hidden="true" />Vérifié</dt><dd>{c.verified ? ago(c.verifiedAt) : 'non : la version en service n’a pas été scannée'}</dd>
          <dt><Bug size={16} aria-hidden="true" />Failles ouvertes</dt><dd>{n ? pl(n, 'CVE', 'CVE') : c.verified ? 'aucune' : 'inconnu'}</dd>
        </dl>
        {c.exposedBy.length > 0 && <><h3>{c.exposure === 'exposed' ? 'Chemins depuis Internet' : c.exposure === 'internal' ? 'Accès, tous internes' : 'Pourquoi l’exposition est inconnue'}</h3>
          <ul className="vers via">{c.exposedBy.map((v) => <li key={v}>{v}</li>)}</ul></>}
        {mine.length > 0 && <><h3>Liaisons tracées</h3>
          <ul className="vers lks">{mine.map((l) => { const other = l.from === c.id ? l.to : l.from; return <li key={l.id}>
            <button onClick={() => open?.(other)}>{l.from === c.id ? <>appelle <b>{names.get(other) ?? '?'}</b></> : <>appelé par <b>{names.get(other) ?? '?'}</b></>}</button>
            <small>{KINDS[l.kind]} · tracée par {l.createdBy}</small></li>; })}</ul></>}
        <h3>Versions en service</h3>
        <ul className="vers">{[...new Set(c.versions)].map((v) => <li key={v}><code>{v}</code></li>)}</ul>
        {c.productFixes?.length > 0 && <><h3>Produits</h3>
          <ul className="vers prods">{c.productFixes.map((p) => <li key={p.product + p.version}><PackageCheck size={15} aria-hidden="true" /><span>{p.name} <code>{p.version}</code></span>
            {p.fix ? <span className="fx"><ArrowUpCircle size={15} aria-hidden="true" />passer à <b>{p.fix}</b> ferme {pl(p.cves - p.unfixed, 'CVE', 'CVE')}{p.unfixed ? `, ${p.unfixed} sans correctif` : ''}</span>
              : p.cves ? <small>{pl(p.cves, 'CVE', 'CVE')}, sans version corrective connue</small> : <small>aucune CVE connue pour cette version</small>}
            {p.endOfSupport && <span className="fx eol"><Hourglass size={15} aria-hidden="true" />plus de support éditeur{p.eolFrom ? ` depuis le ${date(p.eolFrom)}` : ''}</span>}</li>)}</ul></>}
        {findings && withFix.length > 0 && <p className="nt"><ArrowUpCircle size={16} aria-hidden="true" />{pl(withFix.length, 'correctif disponible', 'correctifs disponibles')}, qui {withFix.length > 1 ? 'ferment' : 'ferme'} {pl(withFix.reduce((a, f) => a + f.findings.length, 0), 'faille', 'failles')}.</p>}
        {c.endOfSupport && <p className="nt warn">Le système de base n’est plus supporté : plus aucun correctif ne sortira pour lui.</p>}
      </>}
      {tab === 'fix' && <>
        {err && <p className="err">{err}</p>}
        {!findings && !err && <p className="muted">Chargement…</p>}
        {findings && !fixes.length && <p className="muted">{c.verified ? 'Aucune faille ouverte.' : 'Aucun scan de la version en service : impossible de dire s’il y a des failles.'}</p>}
        {fixes.slice(0, more).map((f) => <div key={f.key} className="fix" style={{ borderLeftColor: LV[f.k].c }}>
          <div className="fh"><Pill k={f.k} />{f.kev > 0 && <Kev n={f.kev} />}<span className="muted">{f.target}</span></div>
          <strong>{f.pkg}</strong>
          <p className="ex">{f.fixed ? <><Wrench size={15} aria-hidden="true" />{f.installed} → {f.fixed}</> : <><CircleSlash size={15} aria-hidden="true" />{f.installed}, aucun correctif</>}</p>
          <p className="muted">{f.fixed ? `Ferme ${pl(f.findings.length, 'CVE', 'CVE')}` : pl(f.findings.length, 'CVE sans correctif', 'CVE sans correctif')}{f.epss >= 0.01 ? ` · EPSS max. ${pct(f.epss)}` : ''}{f.deadline && f.k < 3 ? ' · ' : ''}{f.k < 3 && <Due iso={f.deadline} />}</p>
          <div className="cves">{f.findings.slice(0, 8).map((x) => <button key={x.vulnerability} onClick={() => goCve(x.vulnerability)} style={{ color: SEVC[x.severity] === '#84949c' ? '#3d4b52' : SEVC[x.severity] }} title={x.title}>{x.kev && <Flame size={12} aria-label="exploitée" />}{x.vulnerability}</button>)}{f.findings.length > 8 && <span className="more">+{f.findings.length - 8}</span>}</div>
        </div>)}
        {fixes.length > more && <button className="btn sec" onClick={() => setMore(more + 40)}>Afficher plus ({fixes.length - more})</button>}
      </>}
    </div>
    <div className="pf"><span className="muted">{c.exposure === 'unknown' ? 'Exposition inconnue : la règle de tri dit comment la compter.' : 'Exposition détectée par la source, à chaque collecte.'}</span></div>
  </>;
}
