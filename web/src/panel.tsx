import { KINDS } from './map';
import { AcceptedTag, Decide, accepted } from './decisions';
import { NO_TICKETS, TicketTag, ticketsOf } from './tickets';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Bug, FileText, MapPin, Plug, Box, Clock, Wrench, X, ArrowUpCircle, CircleSlash, Check, Minus, Flame, Globe, PackageCheck, Hourglass, Users, History } from 'lucide-react';
import { api, context, type Component, type ContextEvent, type Finding, type Link, type Tickets } from './api';
import { lookOf } from './logos';
import { LV, LEVEL, REASON, Logo, SEVI, EXPO, Err, Tabs, tabPanel, levelOf, Pill, Eol, Unverified, Kev, Expo, Due, ago, pl, pct, total, date } from './ui';

// A fix closes every flaw of a package at one version, wherever the component
// holds it: the unit of work.
export interface Fix {
  key: string;
  targets: string[];
  pkgs: string[];
  installed: string;
  fixed: string;
  k: number;
  kev: number;
  epss: number;
  deadline: string | null;
  findings: Finding[];
  // One finding for each CVE: the same one may be in several containers.
  cves: Finding[];
}

const uniq = (l: string[]) => [...new Set(l)];

export function fixesOf(findings: Finding[]): Fix[] {
  const byPkg = new Map<string, Finding[]>();
  for (const f of findings) {
    const key = [f.package, f.installed, f.fixed].join('\u0000');
    byPkg.set(key, [...(byPkg.get(key) ?? []), f]);
  }
  // Packages built from the same source share versions and flaws (curl,
  // libcurl4): one upgrade, so one line.
  const m = new Map<string, Finding[]>();
  for (const l of byPkg.values()) {
    const key = [l[0].installed, l[0].fixed, ...uniq(l.map((f) => f.vulnerability)).sort()].join('\u0000');
    m.set(key, [...(m.get(key) ?? []), ...l]);
  }
  const out = [...m.entries()].map(([key, l]): Fix => {
    l.sort((a, b) => Number(b.kev) - Number(a.kev) || (b.epss ?? 0) - (a.epss ?? 0));
    const cves = [...new Map(l.map((f) => [f.vulnerability, f])).values()];
    return { key, findings: l, cves, targets: uniq(l.map((f) => f.target)), pkgs: uniq(l.map((f) => f.package)), installed: l[0].installed, fixed: l[0].fixed,
      k: Math.min(3, ...l.map((f) => LEVEL[f.level] ?? 3)), kev: cves.filter((f) => f.kev).length, epss: Math.max(0, ...l.map((f) => f.epss ?? 0)),
      deadline: l.reduce<string | null>((d, f) => (f.deadline && (!d || f.deadline < d) ? f.deadline : d), null) };
  });
  return out.sort((a, b) => a.k - b.k || Number(!a.fixed) - Number(!b.fixed) || b.kev - a.kev || b.epss - a.epss || b.cves.length - a.cves.length);
}

const ALL_REASONS = ['kev', 'epss', 'exposed', 'reached', 'exposure_unknown', 'critical', 'end_of_support', 'fix'];

export function Panel({ c, close, goCve, links = [], names = new Map(), open, canWrite = false, canAccept = false, reload, tickets = NO_TICKETS, reloadTickets }: { c: Component; close: () => void; goCve: (id: string) => void; links?: Link[]; names?: Map<number, string>; open?: (id: number) => void; canWrite?: boolean; canAccept?: boolean; reload?: () => void; tickets?: Tickets; reloadTickets?: () => void }) {
  const mine = links.filter((l) => l.from === c.id || l.to === c.id);
  const [tab, setTab] = useState<'sum' | 'fix'>('sum');
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [err, setErr] = useState('');
  const [more, setMore] = useState(40);
  const [picked, setPicked] = useState<Set<string>>(new Set()), [again, setAgain] = useState(0);
  const k = levelOf(c), L = LV[k], I = L.i;

  useEffect(() => {
    setFindings(null); setErr(''); setMore(40); setPicked(new Set());
  }, [c.id]);
  useEffect(() => {
    let live = true;
    api.findings(c.id).then((l) => { if (live) setFindings(l); }, (e: Error) => { if (live) setErr(e.message); });
    return () => { live = false; };
  }, [c.id, again]);
  const fixes = useMemo(() => (findings ? fixesOf(findings) : []), [findings]);
  const withFix = fixes.filter((f) => f.fixed);
  const canDecide = canAccept || (canWrite && tickets.enabled);
  const chosen = useMemo(() => fixes.filter((f) => picked.has(f.key)), [fixes, picked]);
  const pick = (key: string) => setPicked((o) => { const n = new Set(o); if (!n.delete(key)) n.add(key); return n; });
  const urgentFix = fixes.filter((f) => f.k <= 1 && f.fixed);
  const n = total(c);
  const reasons = new Set(c.reasons);
  if (findings?.some((f) => f.fixed)) reasons.add('fix');
  // Facts of the component, even when no flaw makes them count.
  if (c.exposure === 'exposed') reasons.add('exposed');
  if (c.exposure === 'unknown') reasons.add('exposure_unknown');
  if (c.endOfSupport) reasons.add('end_of_support');
  if (c.businessCritical) reasons.add('critical');
  const shown = ALL_REASONS.filter((r) => r !== (c.exposure === 'unknown' ? 'exposed' : 'exposure_unknown') && (r !== 'reached' || c.reached));

  return <>
    <div className="top" style={{ background: L.c, color: L.t }}>
      <span className="tile" style={{ width: 52, height: 52, background: 'rgba(255,255,255,.94)', color: 'var(--ink)' }}><Logo i={lookOf(c).icon} size={30} /></span>
      <div><h2>{c.name}</h2><p><I size={16} aria-hidden="true" />{L.name}{c.deadline && k < 4 ? ', ' : ''}{k < 4 && <Due iso={c.deadline} />}</p></div>
      <button className="icb" aria-label="Fermer le détail" onClick={close}><X size={20} /></button>
    </div>
    <Tabs id="ptab" label="Détail du composant" line cur={tab} set={setTab} items={[['sum', 'Résumé', FileText], ['fix', `Correctifs ${findings ? withFix.length : ''}`, Wrench]]} />
    <div className="body" {...tabPanel('ptab', tab)}>
      {tab === 'sum' && <>
        <div className="badges">{c.kev > 0 && <Kev n={c.kev} />}{c.accepted > 0 && <span className="tag plain">{pl(c.accepted, 'CVE acceptée', 'CVE acceptées')}</span>}<Expo x={c.exposure} />{!c.verified && <Unverified />}{c.endOfSupport && <Eol />}</div>
        {urgentFix.length > 0 && <button className="nt act" onClick={() => setTab('fix')}><Flame size={16} aria-hidden="true" /><span><b>{pl(urgentFix.length, 'correctif à passer en priorité', 'correctifs à passer en priorité')}</b> : {urgentFix.slice(0, 3).map((f) => `${f.pkgs[0]} ${f.fixed}`).join(', ')}{urgentFix.length > 3 ? '…' : ''}</span></button>}
        <h3>Pourquoi ce niveau</h3>
        <ul className="why">{shown.map((r) => { const on = reasons.has(r); return <li key={r} className={on ? 'y' : ''}>{on ? <Check size={16} aria-hidden="true" /> : <Minus size={16} aria-hidden="true" />}{REASON[r]}<span className="sr">{on ? ' : oui' : ' : non'}</span></li>; })}</ul>
        <dl>
          <dt><MapPin size={16} aria-hidden="true" />Emplacement</dt><dd>{c.location || '–'}</dd>
          <dt><Box size={16} aria-hidden="true" />Type</dt><dd>{c.kind}</dd>
          <dt><Plug size={16} aria-hidden="true" />Source</dt><dd>{c.source}</dd>
          <dt><Globe size={16} aria-hidden="true" />Exposition</dt><dd>{EXPO[c.exposure]}</dd>
          <dt><Users size={16} aria-hidden="true" />Propriétaire</dt><dd>{c.owner || '–'}</dd>
          <dt><Clock size={16} aria-hidden="true" />Vérifié</dt><dd>{c.verified ? ago(c.verifiedAt) : 'non : la version en service n’a pas été scannée'}</dd>
          <dt><Bug size={16} aria-hidden="true" />Failles ouvertes</dt><dd>{n ? pl(n, 'CVE', 'CVE') : c.verified ? 'aucune' : 'inconnu'}</dd>
        </dl>
        {c.exposedBy.length > 0 && <><h3>{c.exposure === 'exposed' ? 'Chemins depuis Internet' : c.exposure === 'internal' ? 'Accès, tous internes' : 'Pourquoi l’exposition est inconnue'}</h3>
          <ul className="vers via">{c.exposedBy.map((v) => <li key={v}>{v}</li>)}</ul></>}
        {mine.length > 0 && <><h3>Liaisons tracées</h3>
          <ul className="vers lks">{mine.map((l) => { const other = l.from === c.id ? l.to : l.from; return <li key={l.id}>
            <button onClick={() => open?.(other)}>{l.from === c.id ? <>appelle <b>{names.get(other) ?? '?'}</b></> : <>appelé par <b>{names.get(other) ?? '?'}</b></>}</button>
            <small>{KINDS[l.kind]} · tracée par {l.createdBy}</small></li>; })}</ul></>}
        <Ctx c={c} canWrite={canWrite} reload={reload} />
        <h3>Versions en service</h3>
        <ul className="vers">{[...new Set(c.versions)].map((v) => <li key={v}><code>{v}</code></li>)}</ul>
        {c.productFixes?.length > 0 && <><h3>Produits</h3>
          <ul className="vers prods">{c.productFixes.map((p) => <li key={p.product + p.version}><PackageCheck size={15} aria-hidden="true" /><span>{p.name} <code>{p.version}</code></span>
            {p.fix ? <span className="fx"><ArrowUpCircle size={15} aria-hidden="true" />passer à <b>{p.fix}</b> ferme {pl(p.cves - p.unfixed, 'CVE', 'CVE')}{p.unfixed ? `, ${p.unfixed} sans correctif` : ''}</span>
              : p.cves ? <small>{pl(p.cves, 'CVE', 'CVE')}, sans version corrective connue</small> : <small>aucune CVE connue pour cette version</small>}
            {p.endOfSupport && <span className="fx eol"><Hourglass size={15} aria-hidden="true" />plus de support éditeur{p.eolFrom ? ` depuis le ${date(p.eolFrom)}` : ''}</span>}</li>)}</ul></>}
        {findings && withFix.length > 0 && <p className="nt"><ArrowUpCircle size={16} aria-hidden="true" />{pl(withFix.length, 'correctif disponible', 'correctifs disponibles')}, qui {withFix.length > 1 ? 'ferment' : 'ferme'} {pl(new Set(withFix.flatMap((f) => f.cves.map((x) => x.vulnerability))).size, 'CVE', 'CVE')}.</p>}
        {c.endOfSupport && <p className="nt warn">Le système de base n’est plus supporté : plus aucun correctif ne sortira pour lui.</p>}
      </>}
      {tab === 'fix' && <>
        {err && <Err>{err}</Err>}
        {!findings && !err && <p className="muted">Chargement…</p>}
        {findings && !fixes.length && <p className="muted">{c.verified ? 'Aucune faille ouverte.' : 'Aucun scan de la version en service : impossible de dire s’il y a des failles.'}</p>}
        {fixes.slice(0, more).map((f) => { const tk = ticketsOf(f.findings, tickets), ok = f.findings.find(accepted), left = new Set(f.findings.filter((x) => tk.free.includes(x.id)).map((x) => x.vulnerability)).size; return <div key={f.key} className="fix">
          <div className="fh"><Pill k={f.k} />{f.kev > 0 && <Kev n={f.kev} />}<span className="muted">{f.targets.join(', ')}</span></div>
          <strong title={f.pkgs.join(', ')}>{f.pkgs.slice(0, 3).join(', ')}{f.pkgs.length > 3 ? ` et ${f.pkgs.length - 3} de plus` : ''}</strong>
          <p className="ex">{f.fixed ? <><Wrench size={15} aria-hidden="true" />{f.installed} → {f.fixed}</> : <><CircleSlash size={15} aria-hidden="true" />{f.installed}, aucun correctif</>}</p>
          <p className="muted">{f.fixed ? `Ferme ${pl(f.cves.length, 'CVE', 'CVE')}` : pl(f.cves.length, 'CVE sans correctif', 'CVE sans correctif')}{f.epss >= 0.01 ? ` · EPSS max. ${pct(f.epss)}` : ''}{f.deadline && f.k < 3 ? ' · ' : ''}{f.k < 3 && <Due iso={f.deadline} />}</p>
          <div className="cves">{f.cves.slice(0, 8).map((x) => <button key={x.vulnerability} onClick={() => goCve(x.vulnerability)} style={{ color: SEVI[x.severity] }} title={x.title}>{x.kev && <Flame size={12} aria-label="exploitée" />}{x.vulnerability}</button>)}{f.cves.length > 8 && <span className="more">+{f.cves.length - 8}</span>}</div>
          {(tk.tickets.length > 0 || ok) && <div className="badges">{tk.tickets.map((t) => <TicketTag key={t.id} t={t} />)}{ok && <AcceptedTag f={ok} />}</div>}
          {canDecide && tk.free.length > 0 && <label className="sw"><input type="checkbox" checked={picked.has(f.key)} onChange={() => pick(f.key)} /><span>Choisir{left < f.cves.length ? ` (${pl(left, 'CVE', 'CVE')} à décider)` : ''}<span className="sr"> : {f.pkgs.join(', ')}</span></span></label>}
        </div>; })}
        {fixes.length > more && <button className="btn sec" onClick={() => setMore(more + 40)}>Afficher plus ({fixes.length - more})</button>}
      </>}
    </div>
    {tab === 'fix' && canDecide && chosen.length > 0 ? <div className="pf"><Decide findings={chosen.flatMap((f) => f.findings)} tickets={tickets} canWrite={canWrite} canAccept={canAccept} what={pl(chosen.filter((f) => ticketsOf(f.findings, tickets).free.length > 0).length, 'correctif', 'correctifs')} done={(levels) => { setAgain((n) => n + 1); if (levels) reload?.(); else reloadTickets?.(); }} /></div>
    : <div className="pf"><span className="muted">{c.exposure === 'unknown' ? 'Exposition inconnue : la règle de tri dit comment la compter.' : 'Exposition détectée par la source, à chaque collecte.'}</span></div>}
  </>;
}

// What people know of the component: the business depends on it, its owner.
// Writers change it here; every change is kept, with its author.
function Ctx({ c, canWrite, reload }: { c: Component; canWrite: boolean; reload?: () => void }) {
  const [owner, setOwner] = useState(c.owner);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [hist, setHist] = useState<ContextEvent[] | null>(null);
  useEffect(() => { setOwner(c.owner); setHist(null); }, [c.id, c.owner]);
  // Never disabled while it saves: a disabled field loses the focus.
  const [asked, setAsked] = useState<boolean | null>(null), field = useRef<HTMLInputElement>(null);
  useEffect(() => setAsked(null), [c.businessCritical]);
  const save = async (ch: { critical?: boolean; owner?: string }) => {
    if (busy) return;
    setBusy(true); setErr('');
    try { await context.set(c.id, ch); setHist(null); reload?.(); } catch (e) { setAsked(null); setErr((e as Error).message); } finally { setBusy(false); }
  };
  const showHist = () => (hist ? setHist(null) : context.events(c.id).then(setHist, (e: Error) => setErr(e.message)));
  return <>
    <h3>Contexte</h3>
    {canWrite ? <div className="ctx">
      <label className="sw"><input type="checkbox" checked={asked ?? c.businessCritical} aria-busy={busy} onChange={(e) => { if (!busy) { setAsked(e.target.checked); save({ critical: e.target.checked }); } }} /><span>Critique pour l’activité</span></label>
      <form onSubmit={(e) => { e.preventDefault(); field.current?.focus(); save({ owner }); }}>
        <input ref={field} value={owner} maxLength={200} placeholder="Équipe ou personne propriétaire" aria-label="Propriétaire" onChange={(e) => setOwner(e.target.value)} />
        {owner.trim() !== c.owner && <button className="btn sm" aria-disabled={busy}>Enregistrer</button>}
      </form>
    </div> : <p className="muted">{c.businessCritical ? 'Critique pour l’activité.' : 'Pas marqué critique.'} Les rôles ops, security et admin peuvent le changer.</p>}
    {c.businessCritical && <p className="muted small">Un composant critique est trié comme un composant exposé.</p>}
    {err && <Err>{err}</Err>}
    <button className="lnk" onClick={showHist}><History size={14} aria-hidden="true" /> {hist ? 'Masquer l’historique' : 'Historique du contexte'}</button>
    {hist && (hist.length ? <ul className="hist">{hist.map((h, i) => <li key={i}><b>{h.name}</b>{h.via === 'mcp' && <span className="tag cyan">via MCP</span>} · {ago(h.at)} : {describe(h)}</li>)}</ul> : <p className="muted">Aucun changement.</p>)}
  </>;
}

function describe(h: ContextEvent): string {
  const a = h.data.before, b = h.data.after, out: string[] = [];
  if (a.critical !== b.critical) out.push(b.critical ? 'marqué critique' : 'n’est plus critique');
  if (a.owner !== b.owner) out.push(b.owner ? `propriétaire : ${b.owner}` : 'propriétaire retiré');
  return out.join(', ');
}
