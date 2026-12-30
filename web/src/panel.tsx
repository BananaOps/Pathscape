import { KINDS } from './map';
import { AcceptedTag, Decide, accepted } from './decisions';
import { NO_TICKETS, TicketTag, ticketsOf } from './tickets';
import { useEffect, useMemo, useRef, useState } from 'react';
import { FileText, Wrench, X, ArrowUpCircle, ChevronDown, ChevronRight, CircleHelp, CircleSlash, Flame, Hourglass, History } from 'lucide-react';
import { api, context, type Component, type ContextEvent, type Finding, type Link, type Tickets } from './api';
import { lookOf } from './logos';
import { LV, LEVEL, Logo, SEVN, Err, Tabs, tabPanel, levelOf, Pill, Kev, Due, due, ago, pl, pct, total, date } from './ui';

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

export const uniq = (l: string[]) => [...new Set(l)];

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

// Where a package can be fixed in several branches, the one in service first.
export function fixedIn(fixed: string, installed: string): string {
  const branch = (v: string) => v.split('.').slice(0, 2).join('.');
  return fixed.split(/,\s*/).sort((a, b) => Number(branch(b) === branch(installed)) - Number(branch(a) === branch(installed))).join(' ou ');
}
export const some = (l: string[]) => l.slice(0, 3).join(', ') + (l.length > 3 ? ` et ${l.length - 3} de plus` : '');
const named = (f: Fix) => some(f.pkgs);

// Why the component has its level, in one or two sentences. It follows the
// reasons the server gave, and adds none.
function because(c: Component, k: number, unknownExposed: boolean): string {
  const r = new Set(c.reasons), where: string[] = [];
  if (k === 5) return 'La version en service n’a jamais été scannée : on ne peut pas dire si elle a des failles.';
  if (k === 4) return 'Aucune faille ouverte dans la version en service.';
  if (k === 3) return 'Rien à corriger pour l’instant : ses failles n’ont pas de correctif, ou leur risque a été accepté.';
  if (r.has('exposed')) where.push('il est accessible depuis Internet');
  if (r.has('reached')) where.push('Internet l’atteint par une liaison tracée sur la carte');
  if (r.has('exposure_unknown') && unknownExposed) where.push('on ignore s’il est accessible depuis Internet, donc il compte comme exposé');
  if (r.has('critical')) where.push('il est critique pour l’activité');
  const and = where.length ? `, et ${where.join(' ; ')}` : '';
  if (r.has('kev')) return (c.kev > 1 ? `${c.kev} de ses failles sont déjà utilisées par des attaquants dans le monde` : 'Une de ses failles est déjà utilisée par des attaquants dans le monde') + (and || ', mais il n’est ni exposé à Internet ni critique') + '.';
  if (r.has('epss')) return `Au moins une de ses failles a un risque notable d’être exploitée dans les 30 jours${and}.`;
  if (r.has('end_of_support')) return `Il repose sur un logiciel que son éditeur ne corrige plus${and}.`;
  return 'Des correctifs existent, et aucune de ses failles n’est connue comme exploitée : ils peuvent attendre le prochain cycle de mise à jour.';
}

// What each level means for a flaw, in words.
const MEANS = ['attaques constatées dans le monde, sur un composant exposé ou critique', 'attaques constatées, ou risque notable sous 30 jours', 'un correctif existe, rien ne presse', 'pas encore de correctif, ou risque accepté'];
const FEW = 30;

interface PanelProps { c: Component; close: () => void; goCve: (id: string) => void; links?: Link[]; names?: Map<number, string>; open?: (id: number) => void; canWrite?: boolean; canAccept?: boolean; reload?: () => void; tickets?: Tickets; reloadTickets?: () => void; unknownExposed?: boolean }
export function Panel({ c, close, goCve, links = [], names = new Map(), open, canWrite = false, canAccept = false, reload, tickets = NO_TICKETS, reloadTickets, unknownExposed = true }: PanelProps) {
  const mine = links.filter((l) => l.from === c.id || l.to === c.id);
  const [tab, setTab] = useState<'sum' | 'fix'>('sum');
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [err, setErr] = useState('');
  const [picked, setPicked] = useState<Set<string>>(new Set()), [again, setAgain] = useState(0);
  const k = levelOf(c), L = LV[k], I = L.i, body = useRef<HTMLDivElement>(null);

  useEffect(() => { setFindings(null); setErr(''); setPicked(new Set()); }, [c.id]);
  useEffect(() => {
    let live = true;
    api.findings(c.id).then((l) => { if (live) setFindings(l); }, (e: Error) => { if (live) setErr(e.message); });
    return () => { live = false; };
  }, [c.id, again]);
  const fixes = useMemo(() => (findings ? fixesOf(findings) : []), [findings]);
  const first = fixes.filter((f) => f.k <= 1), later = fixes.filter((f) => f.k === 2), none = fixes.filter((f) => f.k > 2);
  const ready = first.filter((f) => f.fixed), stuck = first.filter((f) => !f.fixed);
  const canDecide = canAccept || (canWrite && tickets.enabled);
  const chosen = useMemo(() => fixes.filter((f) => picked.has(f.key)), [fixes, picked]);
  const pick = (keys: string[], on: boolean) => setPicked((o) => { const n = new Set(o); for (const x of keys) if (on) n.add(x); else n.delete(x); return n; });
  const toFixes = () => { setTab('fix'); body.current?.scrollTo(0, 0); document.getElementById('ptab-fix')?.focus(); };
  const n = total(c), limit = due(c.deadline);
  // Declared products and nodes hold no image to rebuild.
  const image = c.kind !== 'Product' && c.kind !== 'Node';
  const products = (c.productFixes ?? []).filter((p) => p.endOfSupport || p.fix || p.upgrade), oldProduct = products.some((p) => p.endOfSupport);
  // The product itself has its own line, with the version that closes all.
  const alone = (f: Fix) => !f.findings.some((x) => products.some((p) => p.product === x.product && p.fix));
  const packages = ready.filter(alone), planned = later.filter(alone);
  const pressing = (product: string) => new Set(first.flatMap((f) => f.findings).filter((x) => x.product === product && LEVEL[x.level] <= 1).map((x) => x.vulnerability)).size;
  const todo = fixes.length > none.length || products.length > 0 || c.endOfSupport || !c.verified;
  const group = { pick, picked, tickets, goCve, canDecide };

  return <>
    <div className="top" style={{ background: L.c, color: L.t }}>
      <span className="tile" style={{ width: 52, height: 52, background: 'rgba(255,255,255,.94)', color: 'var(--ink)' }}><Logo i={lookOf(c).icon} size={30} /></span>
      <div><h2>{c.name}</h2><p><I size={16} aria-hidden="true" /><span><b>{L.name}</b>{limit && k < 3 && `, ${limit.late ? limit.text : `à corriger ${limit.text}`}`}</span></p></div>
      <button className="icb" aria-label="Fermer le détail" onClick={close}><X size={20} /></button>
    </div>
    <Tabs id="ptab" label="Détail du composant" line cur={tab} set={setTab} items={[['sum', 'L’essentiel', FileText], ['fix', `Correctifs${ready.length + later.length ? ` (${ready.length + later.length})` : ''}`, Wrench]]} />
    <div className="body" ref={body} {...tabPanel('ptab', tab)}>
      {err && <Err>{err}</Err>}
      {tab === 'sum' && <>
        <section><h3>{k < 3 ? `Pourquoi « ${L.name} »` : 'En bref'}</h3><p>{because(c, k, unknownExposed)}</p>
          {!c.verified && k !== 5 && <p className="muted">La version en service n’a pas encore été scannée : une partie de ces failles peut venir de la précédente.</p>}</section>

        {todo && <section><h3>À faire</h3><ul className="todo">
          {packages.length > 0 && <li><button onClick={toFixes}><Flame size={18} aria-hidden="true" /><span><b>Passer {pl(packages.length, 'correctif prioritaire', 'correctifs prioritaires')}</b><small>{some(uniq(packages.map((f) => f.pkgs[0])))}</small></span><ChevronRight size={18} aria-hidden="true" /></button></li>}
          {stuck.length > 0 && <li><button onClick={toFixes}><CircleSlash size={18} aria-hidden="true" /><span><b>Protéger autrement {stuck.length > 1 ? `${stuck.length} paquets` : stuck[0].pkgs[0]}</b><small>Faille prioritaire, mais aucun correctif n’existe encore : couper l’accès, ou accepter le risque.</small></span><ChevronRight size={18} aria-hidden="true" /></button></li>}
          {products.map((p) => { const q = pressing(p.product); return <li key={p.product + p.version}><div>{p.endOfSupport ? <Hourglass size={18} aria-hidden="true" /> : <ArrowUpCircle size={18} aria-hidden="true" />}<span>
            <b>{p.upgrade ? `Passer ${p.name} de ${p.version} à ${p.upgrade.version}` : p.endOfSupport ? `Changer de version de ${p.name}` : `Passer ${p.name} de ${p.version} à ${p.fix}`}</b>
            {p.endOfSupport && <small>L’éditeur ne corrige plus la version {p.version}{p.eolFrom ? ` depuis le ${date(p.eolFrom)}` : ''}.</small>}
            {!p.endOfSupport && p.upgrade && p.eolFrom && <small>Le support de la version {p.version} se termine le {date(p.eolFrom)}.</small>}
            {p.upgrade && <small>Branche {p.upgrade.release} supportée{p.upgrade.until ? ` jusqu’au ${date(p.upgrade.until)}` : ', sans date de fin annoncée'}.</small>}
            {p.fix && <small>{p.endOfSupport || p.upgrade ? `La ${p.fix} ferme déjà` : 'Ferme'} {pl(p.cves - p.unfixed, 'faille', 'failles')}{q ? `, dont ${pl(q, 'prioritaire', 'prioritaires')}` : ''}{p.unfixed ? ` ; ${p.unfixed} sans correctif` : ''}.</small>}</span></div></li>; })}
          {c.endOfSupport && !oldProduct && <li><div><Hourglass size={18} aria-hidden="true" /><span><b>{image ? 'Passer à une image plus récente' : 'Mettre à niveau vers une version supportée'}</b><small>{image ? 'Le système contenu dans l’image' : 'La version en service'} n’est plus maintenu{image ? '' : 'e'} par son éditeur : plus aucun correctif ne sortira.</small></span></div></li>}
          {!first.length && planned.length > 0 && <li><button onClick={toFixes}><Wrench size={18} aria-hidden="true" /><span><b>Passer {pl(planned.length, 'correctif', 'correctifs')} au prochain cycle</b><small>{some(uniq(planned.map((f) => f.pkgs[0])))}</small></span><ChevronRight size={18} aria-hidden="true" /></button></li>}
          {!c.verified && <li><div><CircleHelp size={18} aria-hidden="true" /><span><b>Faire scanner la version en service</b><small>Sans scan, l’absence de faille ne veut rien dire.</small></span></div></li>}
        </ul></section>}

        {n > 0 && <section><h3>{pl(n, 'faille ouverte', 'failles ouvertes')}</h3><ul className="lvls">{(['urgent', 'high', 'planned', 'watch'] as const).map((l, i) => { const q = c.levels?.[l] ?? 0, J = LV[i].i; return q > 0 && <li key={l}><span className="tile" style={{ background: LV[i].c, color: LV[i].t }}><J size={16} aria-hidden="true" /></span><b>{q.toLocaleString('fr-FR')}</b><span><strong>{LV[i].name}</strong><small>{MEANS[i]}</small></span></li>; })}</ul>
          {c.accepted > 0 && <p className="muted">Dont {pl(c.accepted, 'risque accepté', 'risques acceptés')}.</p>}</section>}

        <section><h3>{c.exposure === 'exposed' ? 'Accessible depuis Internet' : c.exposure === 'internal' ? 'Pas accessible depuis Internet' : 'Accès depuis Internet inconnu'}</h3>
          {c.exposedBy.length > 0 ? <><p className="muted">{c.exposure === 'exposed' ? 'Par ces entrées, vues à la dernière collecte :' : c.exposure === 'internal' ? 'Ces entrées sont internes :' : 'Ce qui empêche de conclure :'}</p><ul className="via">{c.exposedBy.map((v) => <li key={v}>{v}</li>)}</ul></>
            : <p className="muted">{c.exposure === 'unknown' ? 'La source ne dit rien de ses accès.' : 'Aucune entrée vue à la dernière collecte.'}</p>}
          {mine.length > 0 && <ul className="vers lks">{mine.map((l) => { const other = l.from === c.id ? l.to : l.from; return <li key={l.id}>
            <button onClick={() => open?.(other)}>{l.from === c.id ? <>Appelle <b>{names.get(other) ?? '?'}</b></> : <>Appelé par <b>{names.get(other) ?? '?'}</b></>}</button>
            <small>{KINDS[l.kind]}, liaison tracée par {l.createdBy}</small></li>; })}</ul>}</section>

        <Ctx c={c} canWrite={canWrite} reload={reload} />

        <section><h3>Ce qui tourne</h3>
          <ul className="vers">{uniq(c.versions).map((v) => <li key={v}><code>{v}</code></li>)}{(c.productFixes ?? []).filter((p) => !p.fix).map((p) => <li key={p.product + p.version}>{p.name} <code>{p.version}</code><small>{p.cves ? `${pl(p.cves, 'faille', 'failles')}, sans version corrective connue` : 'aucune faille connue pour cette version'}</small></li>)}</ul>
          <dl><dt>Type</dt><dd>{c.kind}</dd><dt>Emplacement</dt><dd>{c.location || '–'}</dd><dt>Source</dt><dd>{c.source}</dd><dt>Dernier scan</dt><dd>{c.verified ? ago(c.verifiedAt) : 'à faire'}</dd></dl></section>
      </>}
      {tab === 'fix' && <>
        {!findings && !err && <p className="muted">Chargement…</p>}
        {findings && !fixes.length && <p className="muted">{c.verified ? 'Aucune faille ouverte.' : 'Aucun scan de la version en service : impossible de dire s’il y a des failles.'}</p>}
        {fixes.length > 0 && <p className="muted">{image ? 'Ces paquets sont dans l’image : on les corrige en la reconstruisant, ou en passant à une image plus récente.' : 'Un correctif par ligne, avec les failles qu’il ferme.'}{canDecide ? ' Cochez des lignes pour créer un ticket ou accepter le risque.' : ''}</p>}
        <Group key={'a' + c.id} title="À traiter en premier" hint="Attaques constatées dans le monde, ou risque notable sous 30 jours." list={first} {...group} level />
        <Group key={'b' + c.id} title="Au prochain cycle" hint="Un correctif existe, et aucune de ces failles n’est connue comme exploitée." list={later} {...group} />
        <Group key={'c' + c.id} title="À surveiller" hint="Pas encore de correctif, ou risque accepté." list={none} {...group} />
      </>}
    </div>
    {tab === 'fix' && canDecide && chosen.length > 0 && <div className="pf"><Decide findings={chosen.flatMap((f) => f.findings)} tickets={tickets} canWrite={canWrite} canAccept={canAccept} what={pl(chosen.filter((f) => ticketsOf(f.findings, tickets).free.length > 0).length, 'correctif', 'correctifs')} done={(levels) => { setPicked(new Set()); setAgain((n) => n + 1); if (levels) reload?.(); else reloadTickets?.(); }} /></div>}
  </>;
}

// Fixes of the same urgency. One line each; its flaws show on demand.
function Group({ title, hint, list, level, pick, picked, tickets, goCve, canDecide }: { title: string; hint: string; list: Fix[]; level?: boolean; pick: (keys: string[], on: boolean) => void; picked: Set<string>; tickets: Tickets; goCve: (id: string) => void; canDecide: boolean }) {
  const [max, setMax] = useState(FEW);
  if (!list.length) return null;
  const free = list.filter((f) => ticketsOf(f.findings, tickets).free.length > 0), all = free.length > 0 && free.every((f) => picked.has(f.key));
  return <section className="fixes"><div className="gh"><h3>{title} ({list.length})</h3>
    {canDecide && level && free.length > 1 && <label className="sw"><input type="checkbox" checked={all} onChange={() => pick(free.map((f) => f.key), !all)} /><span>Tout cocher</span></label>}</div>
    <p className="muted">{hint}</p>
    <ul>{list.slice(0, max).map((f) => { const tk = ticketsOf(f.findings, tickets), ok = f.findings.find(accepted), n = f.cves.length; return <li key={f.key}>
      {canDecide && (tk.free.length > 0 ? <input type="checkbox" checked={picked.has(f.key)} onChange={() => pick([f.key], !picked.has(f.key))} aria-label={`Choisir ${named(f)}`} /> : <span className="nobox" />)}
      <details><summary><span className="fx"><strong>{named(f)}</strong>
        <span>{f.fixed ? <>{f.installed} → <b>{fixedIn(f.fixed, f.installed)}</b></> : <>{f.installed}, aucun correctif</>}</span>
        <small>{f.fixed ? 'Ferme ' : ''}{pl(n, 'faille', 'failles')}{f.kev > 0 ? `, dont ${pl(f.kev, 'exploitée', 'exploitées')}` : ''}{level && f.deadline ? <>, <Due iso={f.deadline} /></> : ''}</small></span>
        {level && <Pill k={f.k} />}<ChevronDown size={18} aria-hidden="true" /></summary>
        <ul className="cvs">{f.cves.map((x) => <li key={x.vulnerability}><button onClick={() => goCve(x.vulnerability)}><b>{x.vulnerability}</b>{x.kev && <Kev />}<span>{x.title || 'Sans titre'}</span>
          <small>Gravité {SEVN[x.severity]}{x.epss != null ? `, risque d’exploitation ${pct(x.epss)}` : ''}</small></button></li>)}</ul>
        <p className="muted">Trouvé dans : {f.targets.join(', ')}</p></details>
      {(tk.tickets.length > 0 || ok) && <div className="badges">{tk.tickets.map((t) => <TicketTag key={t.id} t={t} />)}{ok && <AcceptedTag f={ok} />}</div>}</li>; })}</ul>
    {list.length > max && <button className="btn sec" onClick={() => setMax(max + 50)}>Afficher plus ({list.length - max})</button>}
  </section>;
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
  return <section>
    <h3>Qui s’en occupe</h3>
    {canWrite ? <div className="ctx">
      <label className="sw crit"><input type="checkbox" checked={asked ?? c.businessCritical} aria-busy={busy} onChange={(e) => { if (!busy) { setAsked(e.target.checked); save({ critical: e.target.checked }); } }} /><span>Critique pour l’activité<small>À cocher si l’activité ne peut pas s’en passer. Ses failles sont alors triées comme s’il était exposé à Internet.</small></span></label>
      <form onSubmit={(e) => { e.preventDefault(); field.current?.focus(); save({ owner }); }}>
        <label htmlFor="owner">Propriétaire</label>
        <input id="owner" ref={field} value={owner} maxLength={200} placeholder="Équipe ou personne" onChange={(e) => setOwner(e.target.value)} />
        {owner.trim() !== c.owner && <button className="btn sm" aria-disabled={busy}>Enregistrer</button>}
      </form>
    </div> : <p>{c.owner || 'Aucun propriétaire indiqué.'} <span className="muted">{c.businessCritical ? 'Critique pour l’activité.' : 'Pas marqué critique.'} Les rôles ops, security et admin peuvent le changer.</span></p>}
    {err && <Err>{err}</Err>}
    <button className="lnk" onClick={showHist}><History size={14} aria-hidden="true" /> {hist ? 'Masquer l’historique' : 'Historique des changements'}</button>
    {hist && (hist.length ? <ul className="hist">{hist.map((h, i) => <li key={i}><b>{h.name}</b>{h.via === 'mcp' && <span className="tag cyan">via MCP</span>} · {ago(h.at)} : {describe(h)}</li>)}</ul> : <p className="muted">Aucun changement.</p>)}
  </section>;
}

function describe(h: ContextEvent): string {
  const a = h.data.before, b = h.data.after, out: string[] = [];
  if (a.critical !== b.critical) out.push(b.critical ? 'marqué critique' : 'n’est plus critique');
  if (a.owner !== b.owner) out.push(b.owner ? `propriétaire : ${b.owner}` : 'propriétaire retiré');
  return out.join(', ');
}
