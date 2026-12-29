import { useEffect, useState } from 'react';
import { ExternalLink, Ticket as TicketIcon } from 'lucide-react';
import { tickets as ticketsApi, type Finding, type Ticket, type TicketDraft, type TicketState, type Tickets } from './api';
import { Modal } from './products';
import { LEVEL, Due, Err, Pill, ago, pl } from './ui';

export const NO_TICKETS: Tickets = { enabled: false, project: '', tickets: [] };

const STATE: Record<TicketState, [name: string, tag: string]> = {
  still_open: ['Fermé, faille encore là', 'red'],
  missing: ['Introuvable dans Jira', 'warn'],
  to_close: ['Corrigé, ticket à fermer', 'ok'],
  pending: ['Création à confirmer', 'cyan'],
  to_verify: ['Fermé, scan attendu', 'cyan'],
  open: ['En cours', 'plain'],
  done: ['Corrigé et fermé', 'ok'],
};

// A ticket that is done, or gone, no longer covers a finding still open.
const covers = (t?: Ticket) => !!t && ['open', 'pending', 'to_close'].includes(t.state);

// The tickets of some findings, and the findings nobody decided on: neither
// in a ticket nor accepted.
export function ticketsOf(list: Finding[], all: Tickets) {
  const by = new Map(all.tickets.map((t) => [t.id, t]));
  const found = new Map<number, Ticket>(), free: number[] = [];
  for (const f of list) {
    const t = f.ticketId != null ? by.get(f.ticketId) : undefined;
    if (t) found.set(t.id, t);
    if (!covers(t) && f.acceptanceId == null) free.push(f.id);
  }
  return { tickets: [...found.values()], free };
}

export function TicketTag({ t }: { t: Ticket }) {
  const [name, tag] = STATE[t.state], text = <><TicketIcon size={14} aria-hidden="true" />{t.key || 'Ticket'} · {t.state === 'open' && t.status ? t.status : name}</>;
  return t.url ? <a className={'tag ' + tag} href={t.url} target="_blank" rel="noreferrer noopener" title={t.title}>{text}</a> : <span className={'tag ' + tag} title={t.title}>{text}</span>;
}

export function TicketDialog({ ids, project, close, created }: { ids: number[]; project: string; close: () => void; created: () => void }) {
  const [draft, setDraft] = useState<TicketDraft | null>(null), [title, setTitle] = useState(''), [note, setNote] = useState('');
  const [err, setErr] = useState(''), [busy, setBusy] = useState(false), [made, setMade] = useState<Ticket | null>(null);
  useEffect(() => {
    let live = true;
    ticketsApi.preview(ids).then((d) => { if (live) { setDraft(d); setTitle(d.title); } }, (e: Error) => { if (live) setErr(e.message); });
    return () => { live = false; };
  }, []);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy || !draft) return;
    setBusy(true); setErr('');
    try { setMade(await ticketsApi.create(ids, title, note)); created(); } catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  };
  return <Modal title={made ? (made.key ? `Ticket ${made.key} créé` : 'Création à confirmer') : `Créer un ticket dans ${project}`} close={close}>
    {made ? <div className="pf2" role="status">
      <p>{made.key ? 'Patchscape relit son état toutes les cinq minutes. Les failles ne se ferment que sur un scan de la version en service.' : 'Jira n’a pas répondu. Le ticket a peut-être été créé : Patchscape le cherche dans quelques minutes, inutile d’en refaire un.'}</p>
      <div className="mf"><button type="button" className="btn sec" onClick={close}>Fermer</button>{made.url && <a className="btn" href={made.url} target="_blank" rel="noreferrer noopener">Ouvrir {made.key}<ExternalLink size={16} aria-hidden="true" /></a>}</div>
    </div> : <form className="pf2" onSubmit={submit}>
      {draft && <div className="badges"><Pill k={LEVEL[draft.level] ?? 4} />{draft.deadline && <Due iso={draft.deadline} />}<span className="muted">{pl(draft.vulnerabilities, 'CVE', 'CVE')} sur {pl(draft.components, 'composant', 'composants')}</span></div>}
      <label>Titre<input value={title} required maxLength={255} onChange={(e) => setTitle(e.target.value)} /></label>
      <label>Note pour l’équipe<textarea value={note} rows={3} maxLength={2000} placeholder="Facultatif : contexte, fenêtre d’intervention" onChange={(e) => setNote(e.target.value)} /></label>
      {draft && <details><summary>Texte envoyé à Jira</summary><pre className="raw" tabIndex={0}>{draft.description}</pre></details>}
      {!draft && !err && <p className="muted">Préparation…</p>}
      {err && <Err>{err}</Err>}
      <div className="mf"><button type="button" className="btn sec" onClick={close}>Annuler</button><button className="btn" aria-disabled={busy || !draft}>{busy ? 'Création…' : 'Créer le ticket'}</button></div>
    </form>}
  </Modal>;
}

export function TicketList({ all, canWrite, reload }: { all: Tickets; canWrite: boolean; reload: () => void }) {
  const [more, setMore] = useState(false), [sure, setSure] = useState<number | null>(null), [err, setErr] = useState('');
  const untie = (id: number) => { if (sure !== id) { setSure(id); return; } setSure(null); ticketsApi.unlink(id).then(reload, (e: Error) => setErr(e.message)); };
  const list = more ? all.tickets : all.tickets.slice(0, 6);
  const failed = all.tickets.find((t) => t.error && t.key);
  return <>
    {err && <Err>{err}</Err>}
    {failed && <Err>État non relu dans Jira : {failed.error}</Err>}
    {list.map((t) => {
      const inner = <><span className="tile"><TicketIcon size={18} aria-hidden="true" /></span>
        <span><strong>{t.key ? t.key + ' · ' : ''}{t.title}</strong><small>{[t.status, t.assignee || (t.checkedAt && 'non affecté'), `${t.linked ? 'lié' : 'créé'} par ${t.createdBy} ${ago(t.createdAt)}`].filter(Boolean).join(' · ')}</small></span>
        <span className={'tag ' + STATE[t.state][1]}>{STATE[t.state][0]}</span><em className="dl">{t.open ? `${pl(t.open, 'faille ouverte', 'failles ouvertes')} sur ${t.findings}` : 'aucune faille ouverte'}</em></>;
      return <div key={t.id} className="rw">{t.url ? <a className="row" href={t.url} target="_blank" rel="noreferrer noopener">{inner}</a> : <div className="row">{inner}</div>}
        {canWrite && t.linked > 0 && <button className="lnk" onClick={() => untie(t.id)} onBlur={() => setSure(null)} aria-label={sure === t.id ? undefined : `Détacher ${t.key}`}>{sure === t.id ? 'Confirmer' : 'Détacher'}</button>}</div>;
    })}
    {!all.tickets.length && <p className="muted">Aucun ticket. Créez-en un, ou liez-en un, depuis les correctifs d’un composant, ou depuis une CVE.</p>}
    {all.tickets.length > 6 && <button className="lnk" onClick={() => setMore(!more)}>{more ? 'Réduire' : `Voir les ${all.tickets.length} tickets`}</button>}
  </>;
}
