import { useEffect, useMemo, useState } from 'react';
import { motion } from 'motion/react';
import NumberFlow from '@number-flow/react';
import { Boxes, Bug, CircleHelp, CheckCircle2, ExternalLink, Flame, Hourglass, Layers, Plug, TriangleAlert, Wrench, XCircle, Box, Rss, Info } from 'lucide-react';
import { api, type Component, type Feed, type Finding, type Rules, type Source, type Vulnerability } from './api';
import { LV, LEVEL, SEVN, SEVC, EXPO, levelOf, total, Pill, Tile, Bars, Eol, Unverified, Kev, Expo, Ransom, Due, ago, date, pl, pct } from './ui';

const spring = { type: 'spring', stiffness: 220, damping: 28 } as const;

function Title({ i: I, children, side }: { i: typeof Bug; children: React.ReactNode; side?: React.ReactNode }) {
  return <div className="ct"><I size={19} aria-hidden="true" /><h3>{children}</h3>{side}</div>;
}

export function RulesNote({ rules, list }: { rules: Rules | null; list: Component[] }) {
  if (!rules) return null;
  const n = (x: string) => list.filter((c) => c.exposure === x).length;
  return <p className="nt"><Info size={16} aria-hidden="true" /><span>Tri par risque réel : exploitée (KEV), ou EPSS d’au moins {Math.round(rules.epssThreshold * 100)} %, sur un composant exposé ou critique. Exposition détectée : {pl(n('exposed'), 'composant exposé', 'composants exposés')}, {n('internal')} internes, {n('unknown')} inconnus, comptés comme {rules.unknownExposure === 'exposed' ? 'exposés' : 'internes'}.</span></p>;
}

export function Summary({ list, vulns, sources, rules, open, go }: { list: Component[]; vulns: Vulnerability[] | null; sources: Source[]; rules: Rules | null; open: (id: number) => void; go: (v: string) => void }) {
  const kev = vulns?.filter((v) => v.kev) ?? [];
  const n = (k: number) => list.filter((c) => levelOf(c) === k).length;
  const late = list.filter((c) => c.deadline && levelOf(c) < 3 && new Date(c.deadline) < new Date()).length;
  const eol = list.filter((c) => c.endOfSupport), unv = list.filter((c) => !c.verified);
  const kpi: [string, number, typeof Bug, string, number][] = [
    ['À corriger en urgence', n(0), Flame, `composants, ${LV[0].due}`, 0],
    ['CVE exploitées', kev.length, Flame, 'présentes dans le parc (KEV)', 0],
    ['Prioritaires', n(1), TriangleAlert, `composants, ${LV[1].due}`, 1],
    ['Sans support', eol.length, Hourglass, 'système de base en fin de vie', 3],
    ['Non vérifiés', unv.length, CircleHelp, 'version en service jamais scannée', 5],
  ];
  const first = [...list].filter((c) => levelOf(c) < 2).slice(0, 8);
  const places = useMemo(() => {
    const m = new Map<string, Component[]>();
    for (const c of list) m.set(c.location || '–', [...(m.get(c.location || '–') ?? []), c]);
    const score = (cs: Component[]) => cs.reduce((s, c) => s + [1000, 30, 1, 0, 0, 0][levelOf(c)], 0);
    return [...m.entries()].sort((a, b) => score(b[1]) - score(a[1])).slice(0, 10);
  }, [list]);
  return <section className="page">
    <div className="kpis">{kpi.map(([t, v, I, s, k]) => <div className="card kpi" key={t}><span className="tile" style={{ width: 40, height: 40, background: LV[k].bg, color: LV[k].ink }}><I size={22} aria-hidden="true" /></span><p>{t}</p><strong><NumberFlow value={v} /></strong><small>{s}</small></div>)}</div>
    <RulesNote rules={rules} list={list} />
    <div className="cols">
      <div className="card wide"><Title i={Flame} side={late > 0 ? <span className="due late side">{pl(late, 'composant en retard', 'composants en retard')}</span> : undefined}>À traiter en premier</Title>
        {first.map((c) => <button key={c.id} className="row" onClick={() => open(c.id)}><Tile k={levelOf(c)} icon={Box} /><span><strong>{c.name}</strong><small>{c.location} · {c.source}</small></span>{c.kev > 0 && <Kev n={c.kev} />}{c.exposure === 'exposed' && <Expo x="exposed" />}{c.endOfSupport && <Eol />}<Pill k={levelOf(c)} /><em className="dl"><Due iso={c.deadline} /></em></button>)}
        {!first.length && <p className="muted">Aucun composant en urgence ni prioritaire.</p>}
      </div>
      <div className="stack">
        <div className="card"><Title i={Flame}>CVE exploitées dans le parc</Title>
          {kev.slice(0, 8).map((v) => <button key={v.id} className="row" onClick={() => go(v.id)}><span className="tile" style={{ width: 34, height: 34, background: LV[LEVEL[v.level]].c, color: LV[LEVEL[v.level]].t }}><Flame size={18} aria-hidden="true" /></span><span><strong>{v.id}</strong><small>{v.title || 'sans titre'}</small></span><em>{v.components}<Boxes size={15} aria-label="composants" /></em></button>)}
          {vulns && !kev.length && <p className="muted">Aucune CVE du catalogue KEV dans le parc.</p>}
        </div>
        <div className="card"><Title i={Layers}>Par emplacement</Title>
          {places.map(([p, cs]) => <div key={p} className="zb"><p>{p}<strong>{cs.length}</strong></p>
            <div role="img" aria-label={LV.map((l, k) => `${l.name} ${cs.filter((c) => levelOf(c) === k).length}`).join(', ')}>{LV.map((l, k) => { const q = cs.filter((c) => levelOf(c) === k).length; return q > 0 && <motion.i key={k} title={`${l.name} : ${q}`} initial={{ flexGrow: 0 }} animate={{ flexGrow: q }} transition={spring} style={{ background: l.c }} />; })}</div></div>)}
        </div>
        <div className="card"><Title i={Plug}>Sources</Title>
          {sources.map((s) => <div key={s.name} className="src1"><SourceIcon status={s.status} /><span><strong>{s.name}</strong><small>{s.status ? `${statusName(s.status)} ${ago(s.lastScan)}` : 'aucun rapport reçu'}</small></span></div>)}
        </div>
      </div>
    </div>
  </section>;
}

const statusName = (s: string) => (s === 'success' ? 'complet' : s === 'partial' ? 'partiel' : 'en échec');
function SourceIcon({ status }: { status: string | null }) {
  const [I, k] = status === 'success' ? [CheckCircle2, 4] : status === 'partial' ? [TriangleAlert, 1] : status === 'failed' ? [XCircle, 0] : [CircleHelp, 5];
  return <span className="tile" style={{ width: 34, height: 34, background: LV[k].bg, color: LV[k].ink }}><I size={18} aria-hidden="true" /></span>;
}

type Sort = 'level' | 'name' | 'count' | 'place' | 'due';
export function List({ list, open, sel }: { list: Component[]; open: (id: number) => void; sel: number | null }) {
  const [sort, setSort] = useState<Sort>('level');
  const rows = useMemo(() => [...list].sort((a, b) =>
    sort === 'name' ? a.name.localeCompare(b.name, 'fr') : sort === 'count' ? total(b) - total(a) : sort === 'place' ? a.location.localeCompare(b.location, 'fr') || a.name.localeCompare(b.name, 'fr')
      : sort === 'due' ? (a.deadline ?? '9').localeCompare(b.deadline ?? '9')
        : levelOf(a) - levelOf(b) || b.kev - a.kev || (a.deadline ?? '9').localeCompare(b.deadline ?? '9') || total(b) - total(a)), [list, sort]);
  const th = (id: Sort, n: string) => <button onClick={() => setSort(id)} aria-pressed={sort === id}>{n}{sort === id && ' ↓'}</button>;
  return <section className="page full">
    <div className="card flush"><div className="tb">
      <div className="tr th">{th('name', 'Composant')}{th('place', 'Emplacement')}{th('level', 'Niveau')}{th('due', 'Échéance')}{th('count', 'CVE ouvertes')}<span>État</span><span>Source</span></div>
      {rows.map((c) => <div key={c.id} className={'tr' + (sel === c.id ? ' on' : '')}>
        <button className="nm" onClick={() => open(c.id)}><Tile k={levelOf(c)} icon={Box} /><span><strong>{c.name}</strong><small>{c.kind}</small></span></button>
        <span className="ex">{c.location}</span>
        <span><Pill k={levelOf(c)} /></span>
        <span>{levelOf(c) < 3 ? <Due iso={c.deadline} /> : <span className="muted">–</span>}</span>
        <Bars c={c} />
        <span className="badges">{c.kev > 0 && <Kev n={c.kev} />}{c.exposure !== 'internal' && <Expo x={c.exposure} />}{!c.verified && <Unverified />}{c.endOfSupport && <Eol />}{c.verified && !c.endOfSupport && !c.kev && c.exposure === 'internal' && <span className="muted">vérifié {ago(c.verifiedAt)}</span>}</span>
        <span className="ex">{c.source}</span>
      </div>)}
    </div>{!rows.length && <div className="none"><p>Aucun composant ne correspond aux filtres.</p></div>}</div>
  </section>;
}

export function CveView({ vulns, pick, setPick, open }: { vulns: Vulnerability[] | null; pick: string; setPick: (id: string) => void; open: (id: number) => void }) {
  const [q, setQ] = useState(''), [only, setOnly] = useState<'' | 'kev' | 'fix'>(''), [more, setMore] = useState(150);
  const [aff, setAff] = useState<Finding[] | null>(null);
  const all = useMemo(() => { const s = q.trim().toLowerCase(); return (vulns ?? []).filter((v) => (only !== 'kev' || v.kev) && (only !== 'fix' || v.fixable) && (!s || `${v.id} ${v.title}`.toLowerCase().includes(s))); }, [vulns, q, only]);
  const cur = all.find((v) => v.id === pick) ?? (vulns ?? []).find((v) => v.id === pick) ?? all[0];
  useEffect(() => { setAff(null); if (cur) api.affected(cur.id).then(setAff, () => setAff([])); }, [cur?.id]);
  const comps = useMemo(() => { const m = new Map<number, Finding[]>(); for (const f of aff ?? []) m.set(f.componentId, [...(m.get(f.componentId) ?? []), f]); return [...m.values()]; }, [aff]);
  if (!vulns) return <section className="page"><p className="muted">Chargement…</p></section>;
  const k = cur ? LEVEL[cur.level] : 3;
  return <section className="page two full">
    <div className="card flush cvl">
      <div className="ct pad"><Bug size={19} aria-hidden="true" /><h3>{pl(all.length, 'CVE', 'CVE')}</h3>
        <select className="side" aria-label="Filtrer" value={only} onChange={(e) => setOnly(e.target.value as '' | 'kev' | 'fix')}><option value="">Toutes</option><option value="kev">Exploitées (KEV)</option><option value="fix">Avec correctif</option></select></div>
      <label className="srch in"><input type="search" placeholder="Filtrer par identifiant ou titre" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filtrer les CVE" /></label>
      <div className="scroll">{all.slice(0, more).map((v) => { const lk = LEVEL[v.level]; return <button key={v.id} className="row" aria-pressed={v === cur} onClick={() => setPick(v.id)}>{v === cur && <motion.i layoutId="cve" className="pick" transition={spring} />}<span className="tile" style={{ width: 34, height: 34, background: LV[lk].c, color: LV[lk].t }}>{v.kev ? <Flame size={18} aria-hidden="true" /> : <Bug size={18} aria-hidden="true" />}</span><span><strong>{v.title || v.id}</strong><small>{v.id}, EPSS {pct(v.epss)}</small></span><em>{v.components}<Boxes size={15} aria-label="composants" /></em></button>; })}
        {all.length > more && <button className="btn sec" onClick={() => setMore(more + 150)}>Afficher plus ({(all.length - more).toLocaleString('fr-FR')})</button>}</div>
    </div>
    {cur ? <motion.div className="card dt" key={cur.id} initial={{ opacity: 0.4, y: 8 }} animate={{ opacity: 1, y: 0 }}>
      <div className="dh"><div><p className="ex">{cur.id}</p><h2>{cur.title || cur.id}</h2></div><Pill k={k} /></div>
      <div className="badges">{cur.kev && <Kev />}{cur.ransomware && <Ransom />}<span className="tag" style={{ background: '#f2f6f6', color: SEVC[cur.severity] === '#84949c' ? '#3d4b52' : SEVC[cur.severity] }}>Gravité {SEVN[cur.severity]}</span></div>
      <div className="g3">
        <div className="gz"><p>Probabilité EPSS<strong>{pct(cur.epss)}</strong></p><div><motion.i initial={{ width: 0 }} animate={{ width: (cur.epss ?? 0) * 100 + '%' }} transition={spring} style={{ background: LV[k].c }} /></div><small>{cur.epssPercentile != null ? `plus probable que ${Math.round(cur.epssPercentile * 100)} % des CVE` : 'non publiée'}</small></div>
        <div className="gz"><p>Score CVSS<strong>{cur.score != null ? cur.score.toFixed(1).replace('.', ',') : 'inconnu'}</strong></p><div><motion.i initial={{ width: 0 }} animate={{ width: (cur.score ?? 0) * 10 + '%' }} transition={spring} style={{ background: SEVC[cur.severity] }} /></div></div>
        <div className="gz"><p>Exploitation</p><span className="ex">{cur.kev ? <><Flame size={16} aria-hidden="true" />constatée{cur.kevAdded ? ` depuis le ${date(cur.kevAdded)}` : ''}</> : 'non constatée'}</span></div>
      </div>
      <div className="g3">
        <div className="gz"><p>Correctif</p><span className="ex">{cur.fixable ? <><Wrench size={16} aria-hidden="true" />disponible</> : 'aucun pour l’instant'}</span></div>
        <div className="gz"><p>Ouverte depuis</p><span className="ex">{date(cur.openedAt)}</span></div>
        <div className="gz"><p>Exposition</p><span className="ex">{EXPO[cur.exposure]}</span></div>
      </div>
      {cur.link && <p><a className="lk2" href={cur.link} target="_blank" rel="noreferrer noopener">Fiche détaillée <ExternalLink size={14} aria-hidden="true" /></a></p>}
      <Title i={Boxes}>{pl(comps.length || cur.components, 'composant touché', 'composants touchés')}</Title>
      {!aff && <p className="muted">Chargement…</p>}
      <div className="af">{comps.map((fs) => { const f = fs[0], fk = LEVEL[f.level]; return <button key={f.componentId} onClick={() => open(f.componentId)}><span className="tile" style={{ width: 34, height: 34, background: LV[fk].c, color: LV[fk].t }}><Box size={18} aria-hidden="true" /></span><span><strong>{f.component}</strong><small>{f.location}</small><small className="ex">{[...new Set(fs.map((x) => `${x.package} ${x.installed}${x.fixed ? ' → ' + x.fixed : ''}`))].join(' · ')}</small><small><Due iso={f.deadline} /></small></span></button>; })}</div>
    </motion.div> : <div className="card none"><p>Aucune CVE ne correspond.</p></div>}
  </section>;
}

const FEEDS: Record<string, [string, string]> = {
  kev: ['Catalogue KEV de la CISA', 'Failles dont l’exploitation est constatée'],
  epss: ['EPSS', 'Probabilité d’exploitation dans les 30 jours'],
};

export function Sources({ sources, feeds }: { sources: Source[]; feeds: Feed[] }) {
  return <section className="page full">
    <h3 className="sub"><Plug size={18} aria-hidden="true" />Inventaire</h3>
    <div className="srcs">{sources.map((s) => <div key={s.name} className="card">
      <div className="sh"><SourceIcon status={s.status} /><div><h3>{s.name}</h3><small>{s.status ? `Dernier rapport ${statusName(s.status)}` : 'Aucun rapport reçu'}</small></div></div>
      <dl><dt>Dernier rapport</dt><dd>{ago(s.lastScan)}</dd><dt>Dernier rapport complet</dt><dd>{ago(s.lastSuccess)}</dd><dt>Composants suivis</dt><dd><NumberFlow value={s.components} /></dd><dt>Non vérifiés</dt><dd><NumberFlow value={s.unverified} /></dd></dl>
      {s.error && <p className="err">{s.error}</p>}
      <p className="nt">Un rapport partiel ou en échec ne ferme aucune faille.</p>
    </div>)}{!sources.length && <div className="card none"><p>Aucune source. Créez-en une avec <code>patchscape source &lt;nom&gt;</code>.</p></div>}</div>
    <h3 className="sub"><Rss size={18} aria-hidden="true" />Flux publics</h3>
    <div className="srcs">{feeds.map((f) => <div key={f.name} className="card">
      <div className="sh"><SourceIcon status={f.error ? (f.lastSuccess ? 'partial' : 'failed') : 'success'} /><div><h3>{FEEDS[f.name]?.[0] ?? f.name}</h3><small>{FEEDS[f.name]?.[1]}</small></div></div>
      <dl><dt>Dernière mise à jour</dt><dd>{ago(f.lastSuccess)}</dd><dt>Entrées</dt><dd><NumberFlow value={f.entries} /></dd><dt>Version</dt><dd className="ver">{f.version || '–'}</dd></dl>
      {f.error && <p className="err">{f.lastSuccess ? 'Dernier téléchargement en échec, les données précédentes restent : ' : ''}{f.error}</p>}
    </div>)}{!feeds.length && <div className="card none"><p>Les flux n’ont pas encore été téléchargés. Le serveur le fait au démarrage, puis chaque jour.</p></div>}</div>
  </section>;
}
