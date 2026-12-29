import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'motion/react';
import NumberFlow from '@number-flow/react';
import { ArrowDown, ArrowUp, Boxes, Bug, CircleHelp, CheckCircle2, ExternalLink, Flame, Layers, Plug, TriangleAlert, Wrench, XCircle, Rss, Info, MapPinned, Radar, ShieldOff, Ticket as TicketIcon } from 'lucide-react';
import { LATELY, acceptances, api, last, type RecentRisks, type Acceptance, type Component, type Feed, type Finding, type Rules, type Source, type Tickets, type VulnPage, type Vulnerability } from './api';
import { LV, LEVEL, SEVN, SEVC, SEVI, Err, useSettled, EXPO, levelOf, total, Pill, Tile, Bars, Eol, Unverified, Kev, Expo, Ransom, Due, ago, date, pl, pct } from './ui';
import { AcceptanceList, AcceptedTag, Decide, accepted } from './decisions';
import { TicketList, TicketTag, ticketsOf } from './tickets';

const spring = { type: 'spring', stiffness: 220, damping: 28 } as const;

function Title({ i: I, children, side, sub }: { i: typeof Bug; children: React.ReactNode; side?: React.ReactNode; sub?: boolean }) {
  const H = sub ? 'h3' : 'h2';
  return <div className="ct"><I size={19} aria-hidden="true" /><H className="h">{children}</H>{side}</div>;
}

export function RulesNote({ rules, list }: { rules: Rules | null; list: Component[] }) {
  if (!rules) return null;
  const n = (x: string) => list.filter((c) => c.exposure === x).length;
  return <p className="nt"><Info size={16} aria-hidden="true" /><span>Tri par risque réel : exploitée (KEV), ou EPSS d’au moins {Math.round(rules.epssThreshold * 100)} %, sur un composant exposé ou critique. Exposition détectée : {pl(n('exposed'), 'composant exposé', 'composants exposés')}, {n('internal')} internes, {n('unknown')} inconnus, comptés comme {rules.unknownExposure === 'exposed' ? 'exposés' : 'internes'}.</span></p>;
}

export function Summary({ list, tickets, rev, sources, rules, canWrite, canAccept, reload, reloadTickets, open, go, toList, toNew }: { list: Component[]; tickets: Tickets; rev: number; sources: Source[]; rules: Rules | null; canWrite: boolean; canAccept: boolean; reload: () => void; reloadTickets: () => void; open: (id: number) => void; go: (v: string) => void; toList: (level: number) => void; toNew: () => void }) {
  const [kev, setKev] = useState(() => last<VulnPage>('kev')), [err, setErr] = useState('');
  const [fresh, setFresh] = useState<number | null>(() => last<RecentRisks>('recent')?.total ?? null), [risks, setRisks] = useState(() => last<Acceptance[]>('acceptances') ?? []);
  useEffect(() => {
    let live = true;
    api.opening('kev', { only: 'kev', limit: 8 }).then((p) => { if (live) { setKev(p); setErr(''); } }, (e: Error) => { if (live) setErr(e.message); });
    api.recent(LATELY).then((r) => { if (live) setFresh(r.total); }, () => { if (live) setFresh(null); });
    acceptances.list().then((l) => { if (live) setRisks(l); }, () => { if (live) setRisks([]); });
    return () => { live = false; };
  }, [rev]);
  const n = (k: number) => list.filter((c) => levelOf(c) === k).length;
  const late = list.filter((c) => c.deadline && levelOf(c) < 3 && new Date(c.deadline) < new Date()).length;
  const eol = list.filter((c) => c.endOfSupport).length;
  // Each card opens the list it counts, with the same name and color there.
  const kpi: [string, number | null, typeof Bug, string, number, () => void][] = [
    ...[0, 1, 2, 5].map((k): [string, number, typeof Bug, string, number, () => void] => [LV[k].name, n(k), LV[k].i, `${n(k) > 1 ? 'composants' : 'composant'}, ${LV[k].due}`, k, () => toList(k)]),
    ['Nouveaux risques', fresh, Radar, 'CVE à décider, 7 derniers jours', 3, toNew],
  ];
  const first = [...list].filter((c) => levelOf(c) < 2).slice(0, 8);
  const places = useMemo(() => {
    const m = new Map<string, Component[]>();
    for (const c of list) m.set(c.location || '–', [...(m.get(c.location || '–') ?? []), c]);
    const score = (cs: Component[]) => cs.reduce((s, c) => s + [1000, 30, 1, 0, 0, 0][levelOf(c)], 0);
    return [...m.entries()].sort((a, b) => score(b[1]) - score(a[1])).slice(0, 10);
  }, [list]);
  return <section className="page">
    <div className="kpis">{kpi.map(([t, v, I, s, k, to]) => <button className="card kpi" key={t} onClick={to}><span className="tile" style={{ width: 40, height: 40, background: LV[k].c, color: LV[k].t }}><I size={22} aria-hidden="true" /></span><p>{t}</p><strong>{v == null ? '–' : <NumberFlow value={v} />}</strong><small>{s}</small></button>)}</div>
    <RulesNote rules={rules} list={list} />
    <div className="cols">
      <div className="stack"><div className="card wide"><Title i={Flame} side={late > 0 ? <span className="due late side">{pl(late, 'composant en retard', 'composants en retard')}</span> : undefined}>À traiter en premier</Title>
        {eol > 0 && <p className="muted">{pl(eol, 'composant repose', 'composants reposent')} sur un système sans support éditeur.</p>}
        {first.map((c) => <button key={c.id} className="row" onClick={() => open(c.id)}><Tile k={levelOf(c)} c={c} /><span><strong>{c.name}</strong><small>{c.location} · {c.source}</small></span>{c.kev > 0 && <Kev n={c.kev} />}{c.exposure === 'exposed' && <Expo x="exposed" />}{c.endOfSupport && <Eol />}<Pill k={levelOf(c)} /><em className="dl"><Due iso={c.deadline} /></em></button>)}
        {!first.length && <p className="muted">Aucun composant en urgence ni prioritaire.</p>}
      </div>
      {(tickets.enabled || tickets.tickets.length > 0) && <div className="card wide"><Title i={TicketIcon}>Tickets</Title><TicketList all={tickets} canWrite={canWrite} reload={reloadTickets} /></div>}
      {(canAccept || risks.some((a) => a.state === 'active')) && <div className="card wide"><Title i={ShieldOff}>Risques acceptés</Title><AcceptanceList list={risks} canAccept={canAccept} reload={reload} /></div>}
      </div>
      <div className="stack">
        <div className="card"><Title i={Flame}>CVE exploitées dans le parc{kev ? ` (${kev.total})` : ''}</Title>
          {err && <Err>{err}</Err>}
          {kev?.list.map((v) => <button key={v.id} className="row" onClick={() => go(v.id)}><span className="tile" style={{ width: 34, height: 34, background: LV[LEVEL[v.level]].c, color: LV[LEVEL[v.level]].t }}><Flame size={18} aria-hidden="true" /></span><span><strong>{v.id}</strong><small>{v.title || 'sans titre'}</small></span><em>{v.components}<Boxes size={15} aria-label="composants" /></em></button>)}
          {kev && !kev.total && <p className="muted">Aucune CVE du catalogue KEV dans le parc.</p>}
        </div>
        <div className="card"><Title i={Layers}>Composants par emplacement</Title>
          <p className="key">{LV.map((l, k) => n(k) > 0 && <span key={k}><i style={{ background: l.c }} />{l.name}</span>)}</p>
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

const ROWS = 50;
type Sort = 'level' | 'name' | 'count' | 'place' | 'due';
// Kept as drawn while its component is the same: opening one, or loading the
// fleet again, does not draw the others.
const Line = memo(function Line({ c, i, on, open }: { c: Component; i: number; on: boolean; open: (id: number) => void }) {
  return <div role="row" aria-rowindex={i + 2} className={'tr' + (on ? ' on' : '')}>
    <span role="cell"><button className="nm" onClick={() => open(c.id)}><Tile k={levelOf(c)} c={c} /><span><strong>{c.name}</strong><small>{c.kind}</small></span></button></span>
    <span role="cell" className="ex">{c.location}</span>
    <span role="cell"><Pill k={levelOf(c)} /></span>
    <span role="cell">{levelOf(c) < 3 ? <Due iso={c.deadline} /> : <span className="muted">–</span>}</span>
    <span role="cell"><Bars c={c} /></span>
    <span role="cell" className="badges">{c.kev > 0 && <Kev n={c.kev} />}{c.exposure !== 'internal' && <Expo x={c.exposure} />}{!c.verified && <Unverified />}{c.endOfSupport && <Eol />}{c.verified && !c.endOfSupport && !c.kev && c.exposure === 'internal' && <span className="muted">vérifié {ago(c.verifiedAt)}</span>}</span>
    <span role="cell" className="ex">{c.source}</span>
  </div>;
});

export const List = memo(function List({ list, open, sel }: { list: Component[]; open: (id: number) => void; sel: number | null }) {
  const [sort, setSort] = useState<Sort>('level');
  const rows = useMemo(() => [...list].sort((a, b) =>
    sort === 'name' ? a.name.localeCompare(b.name, 'fr') : sort === 'count' ? total(b) - total(a) : sort === 'place' ? a.location.localeCompare(b.location, 'fr') || a.name.localeCompare(b.name, 'fr')
      : sort === 'due' ? (a.deadline ?? '9').localeCompare(b.deadline ?? '9')
        : levelOf(a) - levelOf(b) || b.kev - a.kev || (a.deadline ?? '9').localeCompare(b.deadline ?? '9') || total(b) - total(a)), [list, sort]);
  // A page at a time: a whole fleet makes thousands of elements to go through.
  const [max, setMax] = useState(ROWS), body = useRef<HTMLDivElement>(null), first = useRef(0);
  useEffect(() => setMax(ROWS), [list, sort]);
  // The button may go away: the focus moves to the first row it added.
  useEffect(() => { if (first.current) { body.current?.querySelectorAll<HTMLElement>('.nm')[first.current]?.focus(); first.current = 0; } }, [max]);
  const down = sort === 'count', Arrow = down ? ArrowDown : ArrowUp;
  const th = (id: Sort, n: string) => <span role="columnheader" aria-sort={sort !== id ? 'none' : down ? 'descending' : 'ascending'}><button onClick={() => setSort(id)}>{n}{sort === id && <Arrow size={14} aria-hidden="true" />}</button></span>;
  return <section className="page full">
    <div className="card flush"><div className="tb comps" ref={body} role="table" aria-label="Composants" aria-rowcount={rows.length + 1}>
      <div className="tr th" role="row">{th('name', 'Composant')}{th('place', 'Emplacement')}{th('level', 'Niveau')}{th('due', 'Échéance')}{th('count', 'CVE ouvertes')}<span role="columnheader">État</span><span role="columnheader">Source</span></div>
      {rows.slice(0, max).map((c, i) => <Line key={c.id} c={c} i={i} on={sel === c.id} open={open} />)}
    </div>{rows.length > max && <button className="btn sec next" onClick={() => { first.current = max; setMax(max + ROWS); }}>Afficher plus ({rows.length - max})</button>}{!rows.length && <div className="none"><p>Aucun composant ne correspond aux filtres.</p></div>}</div>
  </section>;
});

const PAGE = 100;
export function CveView({ all: fleet, rev, tickets, canWrite, canAccept, reload, reloadTickets, pick, setPick, open, toMap }: { all: Component[]; rev: number; tickets: Tickets; canWrite: boolean; canAccept: boolean; reload: () => void; reloadTickets: () => void; pick: string; setPick: (id: string) => void; open: (id: number) => void; toMap: (id: string) => void }) {
  const [q, setQ] = useState(''), [only, setOnly] = useState<'' | 'kev' | 'fixable'>('');
  const asked = useSettled(q.trim());
  const [page, setPage] = useState(() => last<VulnPage>('cves')), [err, setErr] = useState(''), [busy, setBusy] = useState(false);
  const turn = useRef(0);
  useEffect(() => {
    const t = ++turn.current;
    (asked || only ? api.vulnerabilities({ q: asked, only, limit: PAGE }) : api.opening('cves', { limit: PAGE })).then((p) => { if (t === turn.current) { setPage(p); setErr(''); setBusy(false); } }, (e: Error) => { if (t === turn.current) { setErr(e.message); setBusy(false); } });
  }, [asked, only, rev]);
  const all = page?.list ?? [];
  const more = () => {
    const t = turn.current; setBusy(true);
    api.vulnerabilities({ q: asked, only, limit: PAGE, offset: all.length }).then((p) => { if (t === turn.current) setPage({ list: [...all, ...p.list], total: p.total }); }, (e: Error) => { if (t === turn.current) setErr(e.message); }).finally(() => { if (t === turn.current) setBusy(false); });
  };
  // A CVE opened by its address may be outside the page: ask for it alone.
  const [alone, setAlone] = useState<{ id: string; v: Vulnerability | null } | null>(null);
  const listed = pick ? all.find((v) => v.id === pick) : all[0];
  const missing = !!pick && !!page && !listed && alone?.id !== pick;
  useEffect(() => {
    if (!missing) return;
    let live = true;
    api.vulnerabilities({ id: pick, limit: 1 }).then((p) => { if (live) setAlone({ id: pick, v: p.list[0] ?? null }); }, (e: Error) => { if (live) setErr(e.message); });
    return () => { live = false; };
  }, [missing, pick]);
  const cur = listed ?? (alone?.id === pick ? alone.v : null);
  const byId = useMemo(() => new Map(fleet.map((c) => [c.id, c])), [fleet]);
  const [aff, setAff] = useState<Finding[] | null>(null);
  const [again, setAgain] = useState(0);
  useEffect(() => setAff(null), [cur?.id]);
  useEffect(() => {
    let live = true;
    if (cur) api.affected(cur.id).then((l) => { if (live) setAff(l); }, (e: Error) => { if (live) { setAff([]); setErr(e.message); } });
    return () => { live = false; };
  }, [cur?.id, rev, again]);
  const comps = useMemo(() => { const m = new Map<number, Finding[]>(); for (const f of aff ?? []) m.set(f.componentId, [...(m.get(f.componentId) ?? []), f]); return [...m.values()]; }, [aff]);
  if (!page) return <section className="page">{err ? <Err>{err}</Err> : <p className="muted">Chargement…</p>}</section>;
  const k = cur ? LEVEL[cur.level] : 3, tks = ticketsOf(aff ?? [], tickets).tickets, oks = [...new Map((aff ?? []).filter(accepted).map((f) => [f.acceptanceId, f])).values()];
  return <section className="page two full">
    <div className="card flush cvl">
      <div className="ct pad"><Bug size={19} aria-hidden="true" /><h2 className="h" role="status">{pl(page.total, 'CVE', 'CVE')}</h2>
        <select className="side" aria-label="Filtrer" value={only} onChange={(e) => setOnly(e.target.value as '' | 'kev' | 'fixable')}><option value="">Toutes</option><option value="kev">Exploitées (KEV)</option><option value="fixable">Avec correctif</option></select></div>
      <label className="srch"><input type="search" placeholder="Filtrer par identifiant ou titre" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filtrer les CVE" /></label>
      {err && <Err bar>{err}</Err>}
      <div className="scroll">{all.map((v) => { const lk = LEVEL[v.level]; return <button key={v.id} className="row" aria-current={v.id === cur?.id ? 'true' : undefined} onClick={() => setPick(v.id)}>{v.id === cur?.id && <motion.i layoutId="cve" className="pick" transition={spring} />}<span className="tile" style={{ width: 34, height: 34, background: LV[lk].c, color: LV[lk].t }}>{v.kev ? <Flame size={18} aria-hidden="true" /> : <Bug size={18} aria-hidden="true" />}</span><span><strong>{v.title || v.id}</strong><small>{v.id}, EPSS {pct(v.epss)}</small></span><em>{v.components}<Boxes size={15} aria-label="composants" /></em></button>; })}
        {page.total > all.length && <button className="btn sec" aria-disabled={busy} onClick={() => { if (!busy) more(); }}>Afficher plus ({(page.total - all.length).toLocaleString('fr-FR')})</button>}</div>
    </div>
    {cur ? <motion.div className="card dt" key={cur.id} initial={{ opacity: 0.4, y: 8 }} animate={{ opacity: 1, y: 0 }}>
      <div className="dh"><div><p className="ex">{cur.id}</p><h2>{cur.title || cur.id}</h2></div><Pill k={k} /></div>
      <div className="badges">{cur.kev && <Kev />}{cur.ransomware && <Ransom />}<span className="tag" style={{ background: 'var(--fill)', color: SEVI[cur.severity] }}>Gravité {SEVN[cur.severity]}</span></div>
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
      <Title sub i={Boxes} side={<button className="btn sec sm side" onClick={() => toMap(cur.id)}><MapPinned size={16} aria-hidden="true" />Voir sur la carte</button>}>{pl(comps.length || cur.components, 'composant touché', 'composants touchés')}</Title>
      {!aff && <p className="muted">Chargement…</p>}
      <div className="af">{comps.map((fs) => { const f = fs[0], fk = LEVEL[f.level]; return <button key={f.componentId} onClick={() => open(f.componentId)}><Tile k={fk} c={byId.get(f.componentId) ?? { name: f.component, kind: '', versions: [] }} size={34} /><span><strong>{f.component}</strong><small>{[f.location, f.source].filter(Boolean).join(' · ')}</small><small className="ex">{[...new Set(fs.map((x) => `${x.package} ${x.installed}${x.fixed ? ' → ' + x.fixed : ''}`))].join(' · ')}</small><small><Due iso={f.deadline} /></small></span></button>; })}</div>
      {(tks.length > 0 || oks.length > 0) && <div className="badges">{tks.map((t) => <TicketTag key={t.id} t={t} />)}{oks.map((f) => <AcceptedTag key={f.acceptanceId} f={f} />)}</div>}
      {aff && <Decide findings={aff} tickets={tickets} canWrite={canWrite} canAccept={canAccept} done={(levels) => { setAgain((n) => n + 1); if (levels) reload(); else reloadTickets(); }} />}
    </motion.div> : <div className="card none"><p>{missing ? 'Chargement…' : pick ? `${pick} n’est ouverte sur aucun composant.` : 'Aucune CVE ne correspond.'}</p></div>}
  </section>;
}

const FEEDS: Record<string, [string, string]> = {
  kev: ['Catalogue KEV de la CISA', 'Failles dont l’exploitation est constatée'],
  epss: ['EPSS', 'Probabilité d’exploitation dans les 30 jours'],
};

export function Sources({ sources, feeds }: { sources: Source[]; feeds: Feed[] }) {
  return <section className="page full">
    <h2 className="h sub"><Plug size={18} aria-hidden="true" />Inventaire</h2>
    <div className="srcs">{sources.map((s) => <div key={s.name} className="card">
      <div className="sh"><SourceIcon status={s.status} /><div><h3>{s.name}</h3><small>{s.status ? `Dernier rapport ${statusName(s.status)}` : 'Aucun rapport reçu'}</small></div></div>
      <dl><dt>Dernier rapport</dt><dd>{ago(s.lastScan)}</dd><dt>Dernier rapport complet</dt><dd>{ago(s.lastSuccess)}</dd><dt>Composants suivis</dt><dd><NumberFlow value={s.components} /></dd><dt>Non vérifiés</dt><dd><NumberFlow value={s.unverified} /></dd></dl>
      {s.error && <p className="err">{s.error}</p>}
      <p className="nt">Un rapport partiel ou en échec ne ferme aucune faille.</p>
    </div>)}{!sources.length && <div className="card none"><p>Aucune source. Créez-en une avec <code>patchscape source &lt;nom&gt;</code>.</p></div>}</div>
    <h2 className="h sub"><Rss size={18} aria-hidden="true" />Flux publics</h2>
    <div className="srcs">{feeds.map((f) => <div key={f.name} className="card">
      <div className="sh"><SourceIcon status={f.error ? (f.lastSuccess ? 'partial' : 'failed') : 'success'} /><div><h3>{FEEDS[f.name]?.[0] ?? f.name}</h3><small>{FEEDS[f.name]?.[1]}</small></div></div>
      <dl><dt>Dernière mise à jour</dt><dd>{ago(f.lastSuccess)}</dd><dt>Entrées</dt><dd><NumberFlow value={f.entries} /></dd><dt>Version</dt><dd className="ver">{f.version || '–'}</dd></dl>
      {f.error && <p className="err">{f.lastSuccess ? 'Dernier téléchargement en échec, les données précédentes restent : ' : ''}{f.error}</p>}
    </div>)}{!feeds.length && <div className="card none"><p>Les flux n’ont pas encore été téléchargés. Le serveur le fait au démarrage, puis chaque jour.</p></div>}</div>
  </section>;
}
