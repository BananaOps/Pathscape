import { useEffect, useMemo, useState } from 'react';
import { motion } from 'motion/react';
import NumberFlow from '@number-flow/react';
import { Boxes, Bug, CircleHelp, CheckCircle2, ExternalLink, Flame, Hourglass, Layers, Plug, TriangleAlert, Wrench, XCircle, Box } from 'lucide-react';
import { api, type Component, type Finding, type Source, type Vulnerability } from './api';
import { LV, SEV, levelOf, total, Pill, Tile, Bars, Eol, Unverified, ago, date, pl } from './ui';

const spring = { type: 'spring', stiffness: 220, damping: 28 } as const;

function Title({ i: I, children, side }: { i: typeof Bug; children: React.ReactNode; side?: React.ReactNode }) {
  return <div className="ct"><I size={19} aria-hidden="true" /><h3>{children}</h3>{side}</div>;
}

export function Summary({ list, vulns, sources, open, go }: { list: Component[]; vulns: Vulnerability[] | null; sources: Source[]; open: (id: number) => void; go: (v: string) => void }) {
  const crit = vulns?.filter((v) => v.severity === 'CRITICAL') ?? [];
  const unv = list.filter((c) => !c.verified), eol = list.filter((c) => c.endOfSupport);
  const kpi: [string, number, typeof Bug, string, number][] = [
    ['Composants', list.length, Boxes, `${unv.length} non vérifiés`, unv.length ? 5 : 4],
    ['CVE critiques', crit.length, Flame, `dont ${crit.filter((v) => v.fixable).length} avec correctif`, 0],
    ['Composants touchés par une critique', list.filter((c) => c.critical).length, TriangleAlert, `sur ${list.length}`, 1],
    ['Sans support', eol.length, Hourglass, 'système de base en fin de vie', 3],
  ];
  const first = [...list].filter((c) => levelOf(c) < 2).sort((a, b) => b.critical - a.critical || b.high - a.high).slice(0, 8);
  const places = useMemo(() => {
    const m = new Map<string, Component[]>();
    for (const c of list) m.set(c.location || '–', [...(m.get(c.location || '–') ?? []), c]);
    return [...m.entries()].sort((a, b) => b[1].reduce((s, c) => s + c.critical, 0) - a[1].reduce((s, c) => s + c.critical, 0)).slice(0, 10);
  }, [list]);
  return <section className="page">
    <div className="kpis">{kpi.map(([t, v, I, s, k]) => <div className="card kpi" key={t}><span className="tile" style={{ width: 40, height: 40, background: LV[k].bg, color: LV[k].ink }}><I size={22} aria-hidden="true" /></span><p>{t}</p><strong><NumberFlow value={v} /></strong><small>{s}</small></div>)}</div>
    <div className="cols">
      <div className="card wide"><Title i={Flame}>À regarder en premier</Title>
        {first.map((c) => <button key={c.id} className="row" onClick={() => open(c.id)}><Tile k={levelOf(c)} icon={Box} /><span><strong>{c.name}</strong><small>{c.location} · {c.source}</small></span>{!c.verified && <Unverified />}{c.endOfSupport && <Eol />}<Bars c={c} /></button>)}
        {!first.length && <p className="muted">Aucun composant avec une faille critique ou élevée.</p>}
      </div>
      <div className="stack">
        <div className="card"><Title i={Plug}>Sources</Title>
          {sources.map((s) => <div key={s.name} className="src1"><SourceIcon s={s} /><span><strong>{s.name}</strong><small>{s.status ? `${statusName(s)} ${ago(s.lastScan)}` : 'aucun rapport reçu'}</small></span></div>)}
          {!sources.length && <p className="muted">Aucune source déclarée.</p>}
        </div>
        <div className="card"><Title i={Layers}>Par emplacement</Title>
          {places.map(([p, cs]) => <div key={p} className="zb"><p>{p}<strong>{cs.length}</strong></p>
            <div role="img" aria-label={LV.map((l, k) => `${l.name} ${cs.filter((c) => levelOf(c) === k).length}`).join(', ')}>{LV.map((l, k) => { const q = cs.filter((c) => levelOf(c) === k).length; return q > 0 && <motion.i key={k} title={`${l.name} : ${q}`} initial={{ flexGrow: 0 }} animate={{ flexGrow: q }} transition={spring} style={{ background: l.c }} />; })}</div></div>)}
        </div>
      </div>
    </div>
    {crit.length > 0 && <div className="card"><Title i={Bug} side={<button className="lk side" onClick={() => go('')}>Toutes les CVE</button>}>CVE critiques les plus répandues</Title>
      <div className="chips2">{crit.slice(0, 12).map((v) => <button key={v.id} onClick={() => go(v.id)}><b>{v.id}</b><span>{pl(v.components, 'composant', 'composants')}</span></button>)}</div></div>}
  </section>;
}

const statusName = (s: Source) => (s.status === 'success' ? 'complet' : s.status === 'partial' ? 'partiel' : 'en échec');
function SourceIcon({ s }: { s: Source }) {
  const [I, k] = s.status === 'success' ? [CheckCircle2, 4] : s.status === 'partial' ? [TriangleAlert, 1] : s.status === 'failed' ? [XCircle, 0] : [CircleHelp, 5];
  return <span className="tile" style={{ width: 34, height: 34, background: LV[k].bg, color: LV[k].ink }}><I size={18} aria-hidden="true" /></span>;
}

type Sort = 'level' | 'name' | 'count' | 'place';
export function List({ list, open, sel }: { list: Component[]; open: (id: number) => void; sel: number | null }) {
  const [sort, setSort] = useState<Sort>('level');
  const rows = useMemo(() => [...list].sort((a, b) =>
    sort === 'name' ? a.name.localeCompare(b.name, 'fr') : sort === 'count' ? total(b) - total(a) : sort === 'place' ? a.location.localeCompare(b.location, 'fr') || a.name.localeCompare(b.name, 'fr')
      : levelOf(a) - levelOf(b) || b.critical - a.critical || b.high - a.high || total(b) - total(a)), [list, sort]);
  const th = (id: Sort, n: string) => <button onClick={() => setSort(id)} aria-pressed={sort === id}>{n}{sort === id && ' ↓'}</button>;
  return <section className="page full">
    <div className="card flush"><div className="tb">
      <div className="tr th">{th('name', 'Composant')}{th('place', 'Emplacement')}{th('level', 'Gravité max.')}{th('count', 'CVE ouvertes')}<span>État</span><span>Source</span></div>
      {rows.map((c) => <div key={c.id} className={'tr' + (sel === c.id ? ' on' : '')}>
        <button className="nm" onClick={() => open(c.id)}><Tile k={levelOf(c)} icon={Box} /><span><strong>{c.name}</strong><small>{c.kind}</small></span></button>
        <span className="ex">{c.location}</span>
        <span><Pill k={levelOf(c)} /></span>
        <Bars c={c} />
        <span className="badges">{!c.verified && <Unverified />}{c.endOfSupport && <Eol />}{c.verified && !c.endOfSupport && <span className="muted">vérifié {ago(c.verifiedAt)}</span>}</span>
        <span className="ex">{c.source}</span>
      </div>)}
    </div>{!rows.length && <div className="none"><p>Aucun composant ne correspond aux filtres.</p></div>}</div>
  </section>;
}

export function CveView({ vulns, pick, setPick, open }: { vulns: Vulnerability[] | null; pick: string; setPick: (id: string) => void; open: (id: number) => void }) {
  const [q, setQ] = useState(''), [fix, setFix] = useState(false), [more, setMore] = useState(150);
  const [aff, setAff] = useState<Finding[] | null>(null);
  const all = useMemo(() => { const s = q.trim().toLowerCase(); return (vulns ?? []).filter((v) => (!fix || v.fixable) && (!s || `${v.id} ${v.title}`.toLowerCase().includes(s))); }, [vulns, q, fix]);
  const cur = all.find((v) => v.id === pick) ?? (vulns ?? []).find((v) => v.id === pick) ?? all[0];
  useEffect(() => { setAff(null); if (cur) api.affected(cur.id).then(setAff, () => setAff([])); }, [cur?.id]);
  const comps = useMemo(() => { const m = new Map<number, Finding[]>(); for (const f of aff ?? []) m.set(f.componentId, [...(m.get(f.componentId) ?? []), f]); return [...m.values()]; }, [aff]);
  if (!vulns) return <section className="page"><p className="muted">Chargement…</p></section>;
  return <section className="page two full">
    <div className="card flush cvl">
      <div className="ct pad"><Bug size={19} aria-hidden="true" /><h3>{pl(all.length, 'CVE', 'CVE')}</h3><label className="side"><input type="checkbox" checked={fix} onChange={(e) => setFix(e.target.checked)} />Avec correctif</label></div>
      <label className="srch in"><input type="search" placeholder="Filtrer par identifiant ou titre" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filtrer les CVE" /></label>
      <div className="scroll">{all.slice(0, more).map((v) => { const k = SEV[v.severity]; return <button key={v.id} className="row" aria-pressed={v === cur} onClick={() => setPick(v.id)}>{v === cur && <motion.i layoutId="cve" className="pick" transition={spring} />}<span className="tile" style={{ width: 34, height: 34, background: LV[k].c, color: LV[k].t }}><Bug size={18} aria-hidden="true" /></span><span><strong>{v.title || v.id}</strong><small>{v.id}{v.score != null && `, CVSS ${v.score.toFixed(1).replace('.', ',')}`}</small></span><em>{v.components}<Boxes size={15} aria-label="composants" /></em></button>; })}
        {all.length > more && <button className="btn sec" onClick={() => setMore(more + 150)}>Afficher plus ({(all.length - more).toLocaleString('fr-FR')})</button>}</div>
    </div>
    {cur ? <motion.div className="card dt" key={cur.id} initial={{ opacity: 0.4, y: 8 }} animate={{ opacity: 1, y: 0 }}>
      <div className="dh"><div><p className="ex">{cur.id}</p><h2>{cur.title || cur.id}</h2></div><Pill k={SEV[cur.severity]} /></div>
      <div className="g3">
        <div className="gz"><p>Score CVSS<strong>{cur.score != null ? cur.score.toFixed(1).replace('.', ',') : 'inconnu'}</strong></p><div><motion.i initial={{ width: 0 }} animate={{ width: (cur.score ?? 0) * 10 + '%' }} transition={spring} style={{ background: LV[SEV[cur.severity]].c }} /></div></div>
        <div className="gz"><p>Correctif</p><span className="ex">{cur.fixable ? <><Wrench size={16} aria-hidden="true" />disponible</> : 'aucun pour l’instant'}</span></div>
        <div className="gz"><p>Ouverte depuis</p><span className="ex">{date(cur.openedAt)}</span></div>
      </div>
      <p className="nt">Exploitation connue (KEV) et probabilité (EPSS) : à venir avec l’étape 3.{cur.link && <> <a href={cur.link} target="_blank" rel="noreferrer noopener">Fiche détaillée <ExternalLink size={14} aria-hidden="true" /></a></>}</p>
      <Title i={Boxes}>{pl(comps.length || cur.components, 'composant touché', 'composants touchés')}</Title>
      {!aff && <p className="muted">Chargement…</p>}
      <div className="af">{comps.map((fs) => { const f = fs[0]; return <button key={f.componentId} onClick={() => open(f.componentId)}><span className="tile" style={{ width: 34, height: 34, background: LV[SEV[f.severity]].c, color: LV[SEV[f.severity]].t }}><Box size={18} aria-hidden="true" /></span><span><strong>{f.component}</strong><small>{f.location}</small><small className="ex">{[...new Set(fs.map((x) => `${x.package} ${x.installed}${x.fixed ? ' → ' + x.fixed : ''}`))].join(' · ')}</small></span></button>; })}</div>
    </motion.div> : <div className="card none"><p>Aucune CVE ne correspond.</p></div>}
  </section>;
}

export function Sources({ sources }: { sources: Source[] }) {
  return <section className="page full"><div className="srcs">{sources.map((s) => <div key={s.name} className="card">
    <div className="sh"><SourceIcon s={s} /><div><h3>{s.name}</h3><small>{s.status ? `Dernier rapport ${statusName(s)}` : 'Aucun rapport reçu'}</small></div></div>
    <dl><dt>Dernier rapport</dt><dd>{ago(s.lastScan)}</dd><dt>Dernier rapport complet</dt><dd>{ago(s.lastSuccess)}</dd><dt>Composants suivis</dt><dd><NumberFlow value={s.components} /></dd><dt>Non vérifiés</dt><dd><NumberFlow value={s.unverified} /></dd></dl>
    {s.error && <p className="err">{s.error}</p>}
    <p className="nt">Un rapport partiel ou en échec ne ferme aucune faille.</p>
  </div>)}{!sources.length && <div className="card none"><p>Aucune source. Créez-en une avec <code>patchscape source &lt;nom&gt;</code>.</p></div>}</div></section>;
}
