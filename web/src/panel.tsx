import { useEffect, useMemo, useState } from 'react';
import { motion } from 'motion/react';
import { Bug, FileText, MapPin, Plug, Box, Clock, Wrench, X, ArrowUpCircle, CircleSlash } from 'lucide-react';
import { api, type Component, type Finding } from './api';
import { LV, SEV, levelOf, Pill, Eol, Unverified, ago, pl, total } from './ui';

const spring = { type: 'spring', stiffness: 220, damping: 28 } as const;

// A fix closes every flaw of one package in one target: the unit of work.
interface Fix {
  key: string;
  target: string;
  pkg: string;
  installed: string;
  fixed: string;
  k: number;
  findings: Finding[];
}

export function fixesOf(findings: Finding[]): Fix[] {
  const m = new Map<string, Fix>();
  for (const f of findings) {
    const key = `${f.target}\u0000${f.package}\u0000${f.installed}\u0000${f.fixed}`;
    let x = m.get(key);
    if (!x) m.set(key, (x = { key, target: f.target, pkg: f.package, installed: f.installed, fixed: f.fixed, k: 3, findings: [] }));
    x.findings.push(f);
    x.k = Math.min(x.k, SEV[f.severity]);
  }
  return [...m.values()].sort((a, b) => Number(!a.fixed) - Number(!b.fixed) || a.k - b.k || b.findings.length - a.findings.length);
}

export function Panel({ c, close, goCve }: { c: Component; close: () => void; goCve: (id: string) => void }) {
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
  const n = total(c);

  return <>
    <div className="top" style={{ background: L.c, color: L.t }}>
      <span className="tile" style={{ width: 52, height: 52, background: 'rgba(255,255,255,.94)', color: '#10181c' }}><Box size={28} aria-hidden="true" /></span>
      <div><h2>{c.name}</h2><p><I size={16} aria-hidden="true" />{k < 4 ? `Gravité max. ${L.name.toLowerCase()}` : L.name}</p></div>
      <button className="icb" aria-label="Fermer le détail" onClick={close}><X size={20} /></button>
    </div>
    <div className="tabs" role="tablist">
      {([['sum', 'Résumé', FileText], ['fix', `Correctifs ${findings ? withFix.length : ''}`, Wrench]] as const).map(([id, name, Ic]) =>
        <button key={id} role="tab" aria-selected={tab === id} onClick={() => setTab(id)}><Ic size={16} aria-hidden="true" />{name}{tab === id && <motion.i layoutId="ptab" transition={spring} />}</button>)}
    </div>
    <div className="body">
      {tab === 'sum' && <>
        <div className="badges">{!c.verified && <Unverified />}{c.endOfSupport && <Eol />}</div>
        <dl>
          <dt><MapPin size={16} aria-hidden="true" />Emplacement</dt><dd>{c.location || '–'}</dd>
          <dt><Box size={16} aria-hidden="true" />Type</dt><dd>{c.kind}</dd>
          <dt><Plug size={16} aria-hidden="true" />Source</dt><dd>{c.source}</dd>
          <dt><Clock size={16} aria-hidden="true" />Vérifié</dt><dd>{c.verified ? ago(c.verifiedAt) : 'non : la version en service n’a pas été scannée'}</dd>
          <dt><Bug size={16} aria-hidden="true" />Failles ouvertes</dt><dd>{n ? pl(n, 'CVE', 'CVE') : c.verified ? 'aucune' : 'inconnu'}</dd>
        </dl>
        <h3>Versions en service</h3>
        <ul className="vers">{c.versions.map((v) => <li key={v}><code>{v}</code></li>)}</ul>
        {findings && withFix.length > 0 && <p className="nt"><ArrowUpCircle size={16} aria-hidden="true" />{pl(withFix.length, 'correctif disponible', 'correctifs disponibles')}, qui {withFix.length > 1 ? 'ferment' : 'ferme'} {pl(withFix.reduce((a, f) => a + f.findings.length, 0), 'faille', 'failles')}.</p>}
        {c.endOfSupport && <p className="nt warn">Le système de base n’est plus supporté : plus aucun correctif ne sortira pour lui.</p>}
      </>}
      {tab === 'fix' && <>
        {err && <p className="err">{err}</p>}
        {!findings && !err && <p className="muted">Chargement…</p>}
        {findings && !fixes.length && <p className="muted">{c.verified ? 'Aucune faille ouverte.' : 'Aucun scan de la version en service : impossible de dire s’il y a des failles.'}</p>}
        {fixes.slice(0, more).map((f) => <div key={f.key} className="fix" style={{ borderLeftColor: LV[f.k].c }}>
          <div className="fh"><Pill k={f.k} /><span className="muted">{f.target}</span></div>
          <strong>{f.pkg}</strong>
          <p className="ex">{f.fixed ? <><Wrench size={15} aria-hidden="true" />{f.installed} → {f.fixed}</> : <><CircleSlash size={15} aria-hidden="true" />{f.installed}, aucun correctif</>}</p>
          <p className="muted">{f.fixed ? `Ferme ${pl(f.findings.length, 'CVE', 'CVE')}` : pl(f.findings.length, 'CVE sans correctif', 'CVE sans correctif')}</p>
          <div className="cves">{f.findings.slice(0, 8).map((x) => <button key={x.vulnerability} onClick={() => goCve(x.vulnerability)} style={{ color: LV[SEV[x.severity]].ink }} title={x.title}>{x.vulnerability}</button>)}{f.findings.length > 8 && <span className="more">+{f.findings.length - 8}</span>}</div>
        </div>)}
        {fixes.length > more && <button className="btn sec" onClick={() => setMore(more + 40)}>Afficher plus ({fixes.length - more})</button>}
      </>}
    </div>
    <div className="pf"><span className="muted">Le tri par risque réel (KEV, EPSS, exposition) arrive avec l’étape 3.</span></div>
  </>;
}
