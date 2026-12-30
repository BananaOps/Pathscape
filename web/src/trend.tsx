import { useEffect, useState } from 'react';
import { ChartColumn, TrendingDown, TrendingUp } from 'lucide-react';
import { api, last, type HistoryPoint, type Level, type Step } from './api';
import { LV, Err, pl } from './ui';

type Shown = Exclude<Level, 'none'>;
const LEVELS: Shown[] = ['urgent', 'high', 'planned', 'watch'];
const STEPS: [Step, string][] = [['day', '30 derniers jours'], ['week', '13 dernières semaines'], ['month', '12 derniers mois']];

// The days of the server are in UTC: read elsewhere, they would shift.
const fmt = (day: string, o: Intl.DateTimeFormatOptions) => new Date(day + 'T00:00:00Z').toLocaleDateString('fr-FR', { ...o, timeZone: 'UTC' }).replace(/^1 /, '1er ');
const short = (p: HistoryPoint, step: Step) => fmt(p.from, step === 'month' ? { month: 'short', year: '2-digit' } : { day: 'numeric', month: 'short' });
const long = (p: HistoryPoint, step: Step) => (step === 'month' ? fmt(p.from, { month: 'long', year: 'numeric' }) : (step === 'week' ? 'semaine du ' : '') + fmt(p.from, { day: 'numeric', month: 'long', year: 'numeric' }));
const num = (n: number) => n.toLocaleString('fr-FR');

// A round top for the axis, and the step between its lines.
function axis(max: number): number[] {
  const raw = Math.max(max, 1) / 4, mag = 10 ** Math.floor(Math.log10(raw));
  const by = Math.max(1, [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw && Number.isInteger(s)) ?? 1);
  return Array.from({ length: Math.ceil(Math.max(max, 1) / by) + 1 }, (_, i) => i * by);
}

// The open CVEs over time, one bar for each period, by level of triage.
export function Trend({ source, place, rev }: { source: string; place: string; rev: number }) {
  const [step, setStep] = useState<Step>('day');
  const [got, setGot] = useState<{ step: Step; points: HistoryPoint[] } | null>(() => { const points = !source && !place ? last<HistoryPoint[]>('history') : null; return points && { step: 'day', points }; });
  const [err, setErr] = useState(''), [busy, setBusy] = useState(false), [off, setOff] = useState<Shown[]>([]), [at, setAt] = useState<number | null>(null);
  useEffect(() => {
    let live = true;
    setBusy(true);
    api.history(step, source, place).then((points) => { if (live) { setGot({ step, points }); setErr(''); setAt(null); } }, (e: Error) => { if (live) setErr(e.message); }).finally(() => { if (live) setBusy(false); });
    return () => { live = false; };
  }, [step, source, place, rev]);

  const points = got?.points ?? [], shown = LEVELS.filter((l) => !off.includes(l)), end = points[points.length - 1];
  const sum = (p: HistoryPoint) => shown.reduce((n, l) => n + p.levels[l], 0);
  const ticks = axis(Math.max(0, ...points.map(sum))), top = ticks[ticks.length - 1];
  const every = Math.ceil(points.length / 8), delta = points.length > 1 ? sum(end) - sum(points[0]) : 0, D = delta > 0 ? TrendingUp : TrendingDown;
  const cur = at != null ? points[at] : undefined;
  const joined = points.slice(1).filter((p) => p.joined.length);
  const move = (e: React.KeyboardEvent) => {
    const n = points.length, i = at ?? n - 1;
    const j = e.key === 'ArrowRight' ? Math.min(n - 1, i + 1) : e.key === 'ArrowLeft' ? Math.max(0, i - 1) : e.key === 'Home' ? 0 : e.key === 'End' ? n - 1 : -1;
    if (j >= 0) { e.preventDefault(); setAt(j); }
  };
  const say = (p: HistoryPoint) => `${long(p, got!.step)} : ${pl(sum(p), 'CVE ouverte', 'CVE ouvertes')}, ${shown.map((l) => `${LV[LEVELS.indexOf(l)].name} ${p.levels[l]}`).join(', ')}`;

  return <section className="card trend" aria-busy={busy}>
    <div className="ct"><ChartColumn size={19} aria-hidden="true" /><h2 className="h">Évolution des CVE ouvertes</h2>
      <select className="side" aria-label="Période" value={step} onChange={(e) => setStep(e.target.value as Step)}>{STEPS.map(([k, n]) => <option key={k} value={k}>{n}</option>)}</select></div>
    {err && <Err>{err}</Err>}
    {!got && !err && <p className="muted">Chargement…</p>}
    {got && !end && <p className="muted">Aucun rapport reçu : l’historique commencera avec le premier.</p>}
    {got && end && <>
      <div className="thead">
        <p><strong>{num(sum(end))}</strong> {sum(end) > 1 ? 'ouvertes' : 'ouverte'} aujourd’hui{points.length > 1 && <span className="muted">{delta !== 0 && <D size={16} aria-hidden="true" />}{delta === 0 ? 'autant' : `${num(Math.abs(delta))} de ${delta > 0 ? 'plus' : 'moins'}`} que {got.step === 'day' ? 'le ' : got.step === 'week' ? 'la ' : 'fin '}{long(points[0], got.step)}</span>}</p>
        <div className="tkey" role="group" aria-label="Niveaux affichés">{LEVELS.map((l, k) => <button key={l} aria-pressed={!off.includes(l)} disabled={shown.length === 1 && shown[0] === l} onClick={() => setOff(off.includes(l) ? off.filter((x) => x !== l) : [...off, l])}><i style={{ background: LV[k].c }} />{LV[k].name}</button>)}</div>
      </div>
      <div className="plot">
        <div className="grid" aria-hidden="true">{ticks.map((t) => <span key={t} style={{ bottom: `${(t / top) * 100}%` }}><small>{num(t)}</small></span>)}</div>
        <div className="colz" tabIndex={0} role="group" aria-label={`Graphique en barres. ${say(end)}. Flèches gauche et droite pour parcourir les périodes.`} onKeyDown={move} onFocus={(e) => { if (e.currentTarget.matches(':focus-visible')) setAt(points.length - 1); }} onBlur={() => setAt(null)} onPointerLeave={() => setAt(null)}>
          {points.map((p, i) => <div key={p.from} className={'colm' + (at === i ? ' on' : '')} onPointerEnter={() => setAt(i)} onPointerDown={() => setAt(i)}>
            <div className="stk" style={{ height: `${(sum(p) / top) * 100}%` }}>{shown.map((l) => p.levels[l] > 0 && <i key={l} style={{ flexGrow: p.levels[l], background: LV[LEVELS.indexOf(l)].c }} />)}</div>
            {(points.length - 1 - i) % every === 0 && <small>{short(p, got.step)}</small>}
          </div>)}
          {cur && <div className="tip" style={{ [at! < points.length / 2 ? 'left' : 'right']: `clamp(0px, ${((at! < points.length / 2 ? at! + 0.5 : points.length - at! - 0.5) / points.length) * 100}% + 10px, 100% - 246px)` }}>
            <p>{long(cur, got.step)}</p>
            <ul>{shown.map((l) => { const L = LV[LEVELS.indexOf(l)]; return <li key={l}><i style={{ background: L.c }} /><b>{num(cur.levels[l])}</b>{L.name}</li>; })}</ul>
            {at! > 0 && <p className="mv">{pl(cur.opened, 'apparue', 'apparues')}, {pl(cur.closed, 'disparue', 'disparues')}<small>tous niveaux</small></p>}
            {at! > 0 && cur.joined.length > 0 && <p className="mv">Nouvelle source : {cur.joined.join(', ')}</p>}
          </div>}
        </div>
      </div>
      <p className="sr" role="status">{cur ? say(cur) : ''}</p>
      {joined.length > 0 && <p className="muted small">{joined.map((p) => `${p.joined.join(', ')} (${short(p, got.step)})`).join(', ')} : {joined.reduce((n, p) => n + p.joined.length, 0) > 1 ? 'sources ajoutées' : 'source ajoutée'} pendant la période. La hausse à cette date vient de l’inventaire, pas forcément de nouvelles failles.</p>}
      <p className="muted small">Une CVE compte une fois, à son pire niveau, selon les règles et le contexte d’aujourd’hui. L’historique commence au premier rapport reçu.</p>
      <details><summary>Voir les chiffres</summary><div className="tb"><table>
        <thead><tr><th scope="col">Période</th>{LEVELS.map((l, k) => <th scope="col" key={l}>{LV[k].name}</th>)}<th scope="col">Total</th><th scope="col">Apparues</th><th scope="col">Disparues</th></tr></thead>
        <tbody>{points.map((p, i) => <tr key={p.from}><th scope="row">{long(p, got.step)}</th>{LEVELS.map((l) => <td key={l}>{num(p.levels[l])}</td>)}<td><b>{num(p.total)}</b></td><td>{i ? num(p.opened) : '–'}</td><td>{i ? num(p.closed) : '–'}</td></tr>).reverse()}</tbody>
      </table></div></details>
    </>}
  </section>;
}
