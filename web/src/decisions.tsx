import { useEffect, useMemo, useState } from 'react';
import { Boxes, Bug, CircleCheckBig, Flame, Link2, ShieldOff, Ticket as TicketIcon } from 'lucide-react';
import { LATELY, last, acceptances as acceptApi, api, tickets as ticketsApi, type Acceptance, type Finding, type RecentRisk, type RecentRisks, type Tickets } from './api';
import { Modal } from './products';
import { TicketDialog, ticketsOf } from './tickets';
import { LEVEL, LV, Due, Err, Pill, ago, date, pl } from './ui';

export const accepted = (f: Finding) => f.acceptanceId != null;
export const AcceptedTag = ({ f }: { f: Finding }) => <span className="tag plain" title={`${f.acceptedReason} (${f.acceptedBy})`}><ShieldOff size={14} aria-hidden="true" />Risque accepté jusqu’au {date(f.acceptedUntil!)}</span>;

// The three answers to a flaw: a new ticket, a ticket that exists, or
// accepting the risk. The same ones wherever flaws are shown.
export function Decide({ findings, tickets, canWrite, canAccept, done, what }: { findings: Finding[]; tickets: Tickets; canWrite: boolean; canAccept: boolean; done: (levels: boolean) => void; what?: string }) {
  const [ask, setAsk] = useState<'' | 'new' | 'link' | 'accept'>('');
  // Kept while a dialog is open: its own success would empty the list.
  const [ids, setIds] = useState<number[]>([]);
  const free = ticketsOf(findings, tickets).free, ticket = canWrite && tickets.enabled;
  const go = (a: 'new' | 'link' | 'accept') => { setIds(free); setAsk(a); };
  const shut = () => setAsk('');
  return <>
    {free.length > 0 && (ticket || canAccept) && <div className="decide">
      {ticket && <button className="btn" onClick={() => go('new')}><TicketIcon size={17} aria-hidden="true" />Créer un ticket{what ? ` (${what})` : ''}</button>}
      {ticket && <button className="btn sec" onClick={() => go('link')}><Link2 size={17} aria-hidden="true" />Lier un ticket</button>}
      {canAccept && <button className="btn sec" onClick={() => go('accept')}><ShieldOff size={17} aria-hidden="true" />Accepter le risque</button>}
    </div>}
    {ask === 'new' && <TicketDialog ids={ids} project={tickets.project} close={shut} created={() => done(false)} />}
    {ask === 'link' && <LinkDialog ids={ids} close={shut} done={() => done(false)} />}
    {ask === 'accept' && <AcceptDialog findings={findings.filter((f) => ids.includes(f.id))} close={shut} done={() => done(true)} />}
  </>;
}

function LinkDialog({ ids, close, done }: { ids: number[]; close: () => void; done: () => void }) {
  const [key, setKey] = useState(''), [err, setErr] = useState(''), [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true); setErr('');
    try { await ticketsApi.link(ids, key); done(); close(); } catch (x) { setErr((x as Error).message); setBusy(false); }
  };
  return <Modal title="Lier un ticket existant" close={close}><form className="pf2" onSubmit={submit}>
    <label>Clé ou adresse du ticket Jira<input value={key} required maxLength={500} placeholder="OPS-123" autoComplete="off" onChange={(e) => setKey(e.target.value)} /></label>
    <p className="muted">Patchscape suivra son état, sans rien écrire dans Jira.</p>
    {err && <Err>{err}</Err>}
    <div className="mf"><button type="button" className="btn sec" onClick={close}>Annuler</button><button className="btn" aria-disabled={busy}>{busy ? 'Vérification…' : 'Lier le ticket'}</button></div>
  </form></Modal>;
}

const DAY = 864e5;
const isoDay = (t: number) => { const d = new Date(t); return new Date(t - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 10); };
function AcceptDialog({ findings, close, done }: { findings: Finding[]; close: () => void; done: () => void }) {
  const [reason, setReason] = useState(''), [until, setUntil] = useState(''), [max, setMax] = useState(0);
  const [err, setErr] = useState(''), [busy, setBusy] = useState(false);
  useEffect(() => {
    api.rules().then((r) => { const days = Math.floor(Number(/^(\d+)h/.exec(r.acceptMax)?.[1] ?? 0) / 24) - 1; setMax(days); setUntil(isoDay(Date.now() + Math.min(90, days) * DAY)); }, (e: Error) => setErr(e.message));
  }, []);
  const cves = new Set(findings.map((f) => f.vulnerability)).size, comps = new Set(findings.map((f) => f.componentId)).size, kev = findings.some((f) => f.kev);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy || !until) return;
    setBusy(true); setErr('');
    try { await acceptApi.create(findings.map((f) => f.id), reason, new Date(until + 'T23:59:59').toISOString()); done(); close(); } catch (x) { setErr((x as Error).message); setBusy(false); }
  };
  return <Modal title="Accepter le risque" close={close}><form className="pf2" onSubmit={submit}>
    <p>{pl(cves, 'CVE', 'CVE')} sur {pl(comps, 'composant', 'composants')} : plus d’échéance ni d’alerte jusqu’à la date choisie. {cves > 1 ? 'Les failles restent ouvertes et visibles.' : 'La faille reste ouverte et visible.'}</p>
    {kev && <p className="nt warn"><Flame size={16} aria-hidden="true" /><span>Au moins une de ces failles est déjà exploitée par des attaquants.</span></p>}
    <label>Motif<textarea value={reason} rows={3} required maxLength={2000} placeholder="Pourquoi ne pas corriger ? Quelle protection en attendant ?" onChange={(e) => setReason(e.target.value)} /></label>
    <label>Jusqu’au<input type="date" value={until} required min={isoDay(Date.now() + DAY)} max={max ? isoDay(Date.now() + max * DAY) : undefined} onChange={(e) => setUntil(e.target.value)} /></label>
    <p className="muted">L’acceptation tombe d’elle-même à cette date, ou si la faille devient exploitée entre-temps.</p>
    {err && <Err>{err}</Err>}
    <div className="mf"><button type="button" className="btn sec" onClick={close}>Annuler</button><button className="btn" aria-disabled={busy || !until}>{busy ? 'Enregistrement…' : 'Accepter le risque'}</button></div>
  </form></Modal>;
}

// Risks accepted now, those that need a new look first.
export function AcceptanceList({ list, canAccept, reload }: { list: Acceptance[]; canAccept: boolean; reload: () => void }) {
  const [sure, setSure] = useState<number | null>(null), [err, setErr] = useState('');
  const live = list.filter((a) => a.state === 'active' && a.open > 0).sort((a, b) => Number(b.exploited > 0) - Number(a.exploited > 0));
  const some = (l: string[]) => l.slice(0, 3).join(', ') + (l.length > 3 ? ` et ${l.length - 3} de plus` : '');
  const revoke = (id: number) => { if (sure !== id) { setSure(id); return; } setSure(null); acceptApi.revoke(id).then(reload, (e: Error) => setErr(e.message)); };
  return <>
    {err && <Err>{err}</Err>}
    {live.map((a) => <div key={a.id} className="row"><span className="tile"><ShieldOff size={18} aria-hidden="true" /></span>
      <span><strong>{some(a.vulnerabilities)}</strong><small>{some(a.components)} · {a.reason}</small><small>par {a.createdBy} {ago(a.createdAt)}</small></span>
      {a.exploited > 0 ? <span className="tag red"><Flame size={14} aria-hidden="true" />Exploitée depuis, à revoir</span> : <span className="tag plain">jusqu’au {date(a.until)}</span>}
      {canAccept && <button className="lnk" onClick={() => revoke(a.id)} onBlur={() => setSure(null)}>{sure === a.id ? 'Confirmer le retrait' : 'Retirer'}</button>}</div>)}
    {!live.length && <p className="muted">Aucun risque accepté en ce moment.</p>}
  </>;
}

const day = (d: string) => {
  const diff = Math.round((new Date(isoDay(Date.now())).getTime() - new Date(d).getTime()) / DAY);
  return diff <= 0 ? 'Aujourd’hui' : diff === 1 ? 'Hier' : new Date(d + 'T12:00:00').toLocaleDateString('fr-FR', { weekday: 'long', day: 'numeric', month: 'long' });
};

// What was found, or became exploited, lately, and still waits for a decision.
export function RecentView({ rev, goCve }: { rev: number; goCve: (id: string) => void }) {
  const [ask, setAsk] = useState(LATELY), { days, level, open, first } = ask;
  const set = (v: Partial<typeof LATELY>) => setAsk({ ...ask, ...v });
  const [data, setData] = useState(() => last<RecentRisks>('recent')), [err, setErr] = useState('');
  useEffect(() => {
    let live = true;
    api.recent(ask).then((d) => { if (live) { setData(d); setErr(''); } }, (e: Error) => { if (live) setErr(e.message); });
    return () => { live = false; };
  }, [ask, rev]);
  const groups = useMemo(() => { const m = new Map<string, RecentRisk[]>(); for (const r of data?.list ?? []) m.set(r.day, [...(m.get(r.day) ?? []), r]); return [...m.entries()]; }, [data]);
  return <section className="page full">
    <div className="ctl">
      <select aria-label="Période" value={days} onChange={(e) => set({ days: Number(e.target.value) })}><option value={1}>Dernières 24 heures</option><option value={7}>7 derniers jours</option><option value={30}>30 derniers jours</option></select>
      <select aria-label="Niveau" value={level} onChange={(e) => set({ level: e.target.value })}><option value="urgent">Urgences seulement</option><option value="high">Urgences et prioritaires</option><option value="planned">Avec les planifiés</option><option value="">Tous les niveaux</option></select>
      <label className="sw"><input type="checkbox" checked={open} onChange={(e) => set({ open: e.target.checked })} /><span>À décider seulement</span></label>
      <span className="muted" role="status">{data ? pl(data.total, 'CVE', 'CVE') : 'Chargement…'}</span>
    </div>
    {err && <Err>{err}</Err>}
    {data && (data.first > 0 || first) && <p className="nt"><span>{first ? 'Le premier inventaire de chaque source est compris : ces failles étaient sans doute là avant.' : `${pl(data.first, 'CVE vient', 'CVE viennent')} du premier inventaire d’une source : nouvelles pour Patchscape, pas pour le parc.`} <button className="lnk" onClick={() => set({ first: !first })}>{first ? 'Les masquer' : 'Les afficher'}</button></span></p>}
    {groups.map(([d, list]) => <div key={d} className="card wide"><div className="ct"><h2 className="h">{day(d)}</h2><span className="muted side">{pl(list.length, 'CVE', 'CVE')}</span></div>
      {list.map((r) => { const k = LEVEL[r.level], left = r.components.length - r.ticketed - r.accepted; return <button key={r.id} className="row" onClick={() => goCve(r.id)}>
        <span className="tile" style={{ width: 34, height: 34, background: LV[k].c, color: LV[k].t }}>{r.kev ? <Flame size={18} aria-hidden="true" /> : <Bug size={18} aria-hidden="true" />}</span>
        <span><strong>{r.title || r.id}</strong><small>{r.id} · {r.components.slice(0, 3).map((c) => c.name).join(', ')}{r.components.length > 3 ? ` et ${r.components.length - 3} de plus` : ''}</small></span>
        {r.exploited ? <span className="tag red"><Flame size={14} aria-hidden="true" />Devenue exploitée</span> : r.kev && <span className="tag red"><Flame size={14} aria-hidden="true" />Exploitée</span>}
        {left <= 0 && <span className="tag ok"><CircleCheckBig size={14} aria-hidden="true" />{r.ticketed ? 'En ticket' : 'Acceptée'}</span>}
        <Pill k={k} /><em>{r.components.length}<Boxes size={15} aria-label="composants" /></em><em className="dl"><Due iso={r.deadline} /></em></button>; })}</div>)}
    {data && data.total > data.list.length && <p className="muted">Les {data.list.length} plus récentes sur {data.total.toLocaleString('fr-FR')}.</p>}
    {data && !data.total && <div className="card none"><p>Rien de nouveau à décider sur cette période.</p></div>}
  </section>;
}
