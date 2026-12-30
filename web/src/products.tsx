import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { ArrowUpCircle, BadgeCheck, Box, ChevronDown, ClipboardList, Globe, History, Hourglass, Layers, Pencil, Plus, Search, ShieldCheck, Trash2, TriangleAlert, X, CircleAlert, CircleHelp, Loader } from 'lucide-react';
import { api, last, products, type Component, type InventoryProduct, type ProductVersion, type CpeName, type Me, type Product, type ProductEvent, type ProductInput, type Rules } from './api';
import { LV, LEVEL, SEVI, SEVN, Err, Tabs, tabPanel, levelOf, Pill, Tile, Logo, Expo, Eol, Bars, Kev, ago, date, pl, pct } from './ui';
import { lookOf } from './logos';

const WRITERS = ['ops', 'security', 'admin'];
const EMPTY: ProductInput = { name: '', part: 'a', vendor: '', product: '', version: '', location: '', exposure: 'unknown', endOfSupport: false, owner: '', notes: '' };
const PART: Record<string, string> = { a: 'logiciel', o: 'système', h: 'matériel' };
const ACTION: Record<string, string> = { created: 'Déclaré', updated: 'Modifié', confirmed: 'Version confirmée', deleted: 'Supprimé' };

// "2160h0m0s" → hours.
const hours = (d?: string) => (d ? Number(/^(\d+)h/.exec(d)?.[1] ?? 0) : 0);

export function ProductsView({ me, comps, rules, open, reload, goCve }: { me: Me; comps: Component[]; rules: Rules | null; open: (id: number) => void; reload: () => void; goCve: (id: string) => void }) {
  const [tab, setTab] = useState<'run' | 'decl'>('run');
  return <section className="page full">
    <Tabs id="prod" label="Produits" className="ptabs" cur={tab} set={setTab} items={[['run', 'En service', Layers], ['decl', 'Déclarations', ClipboardList]]} />
    <div {...tabPanel('prod', tab)}>{tab === 'run' ? <Inventory soon={hours(rules?.supportWarning)} open={open} goCve={goCve} /> : <Declarations me={me} comps={comps} rules={rules} open={open} reload={reload} />}</div>
  </section>;
}

// Where a version stands with its support, the most pressing first. Unknown
// comes before supported: it is never taken for it.
const SUP = [
  { name: 'Support terminé', i: TriangleAlert, cls: 'over' },
  { name: 'Se termine bientôt', i: Hourglass, cls: 'soon' },
  { name: 'Support inconnu', i: CircleHelp, cls: 'unk' },
  { name: 'Supporté', i: ShieldCheck, cls: 'fine' },
];
const daysTo = (iso: string) => Math.ceil((new Date(iso).getTime() - Date.now()) / 864e5);
const supOf = (v: ProductVersion, soon: number) => (v.endOfSupport ? 0 : !v.release ? 2 : v.eolFrom && daysTo(v.eolFrom) * 24 <= soon ? 1 : 3);
const endOf = (v: ProductVersion) => (v.eolFrom ? new Date(v.eolFrom).getTime() : v.endOfSupport ? 0 : Infinity);
// The version of a product to look at first: the state, then the date.
const oldest = (p: InventoryProduct, soon: number) => [...p.versions].sort((a, b) => supOf(a, soon) - supOf(b, soon) || (endOf(a) === endOf(b) ? 0 : endOf(a) - endOf(b)))[0];

// The end of support of a product, read without opening it.
function End({ p, soon }: { p: InventoryProduct; soon: number }) {
  const v = oldest(p, soon);
  if (!v) return <span className="ips" />;
  const k = supOf(v, soon), S = SUP[k], I = S.i, n = v.eolFrom ? daysTo(v.eolFrom) : 0;
  const which = p.versions.length > 1 ? `version ${v.version}` : v.release ? `branche ${v.release}` : '';
  const [main, sub] = k === 0 ? ['Support terminé', v.eolFrom ? `depuis le ${date(v.eolFrom)}` : '']
    : k === 1 ? [n > 60 ? `Fin dans ${Math.round(n / 30)} mois` : `Fin dans ${pl(n, 'jour', 'jours')}`, `le ${date(v.eolFrom!)}`]
    : k === 2 ? ['Support inconnu', 'pas sur endoflife.date']
    : v.eolFrom ? ['Supporté', `jusqu’au ${date(v.eolFrom)}`] : ['Supporté', 'sans date de fin'];
  return <span className={'ips ' + S.cls}><I size={17} aria-hidden="true" /><span><b>{main}</b><small>{[sub, which].filter(Boolean).join(' · ')}</small></span></span>;
}

// The products in service: recognized in images or declared, by version,
// with their CVEs, the components that run them and the version that fixes.
function Inventory({ soon, open, goCve }: { soon: number; open: (id: number) => void; goCve: (id: string) => void }) {
  const [inv, setInv] = useState(() => last<InventoryProduct[]>('inventory'));
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  const [sup, setSup] = useState(-1), [sort, setSort] = useState<'risk' | 'end'>('risk');
  const [openP, setOpenP] = useState<string | null>(null);
  useEffect(() => { api.inventory().then(setInv, (e: Error) => setErr(e.message)); }, []);
  const s = q.trim().toLowerCase();
  const found = (inv ?? []).filter((p) => !s || `${p.name} ${p.product} ${p.versions.map((v) => v.version).join(' ')}`.toLowerCase().includes(s));
  // A product counts once, by its version in the worst state.
  const state = new Map(found.map((p) => { const v = oldest(p, soon); return [p.product, { k: v ? supOf(v, soon) : 2, end: v ? endOf(v) : Infinity }] as const; }));
  const list = found.filter((p) => sup < 0 || state.get(p.product)!.k === sup);
  if (sort === 'end') list.sort((a, b) => { const x = state.get(a.product)!, y = state.get(b.product)!; const r = (k: number) => (k === 2 ? 4 : k); return r(x.k) - r(y.k) || (x.end === y.end ? 0 : x.end - y.end); });
  return <>
    <div className="ph">
      <p className="muted">Les produits qui tournent chez vous : reconnus dans les images des clusters, ou déclarés. Pour chaque version : les composants qui la font tourner, ses CVE, et la version qui les corrige.</p>
      <label className="srch"><Search size={17} aria-hidden="true" /><input type="search" placeholder="Produit ou version" aria-label="Chercher un produit" value={q} onChange={(e) => setQ(e.target.value)} /></label>
    </div>
    {err && <Err>{err}</Err>}
    {!inv && !err && <p className="muted">Chargement…</p>}
    {inv && inv.length > 0 && <div className="filters sups">
      {SUP.map((S, k) => { const n = found.filter((p) => state.get(p.product)!.k === k).length, I = S.i; return (n > 0 || sup === k) && <button key={k} aria-pressed={sup === k} onClick={() => setSup(sup === k ? -1 : k)}><span className={S.cls}><I size={15} aria-hidden="true" /></span>{S.name}<strong>{n}</strong></button>; })}
      <label><select aria-label="Trier les produits" value={sort} onChange={(e) => setSort(e.target.value as 'risk' | 'end')}><option value="risk">Trier par risque</option><option value="end">Trier par fin de support</option></select></label>
    </div>}
    {inv && !list.length && <div className="card none"><p>{inv.length ? 'Aucun produit ne correspond.' : 'Aucun produit reconnu ni déclaré pour l’instant.'}</p></div>}
    <div className="inv">{list.map((p) => {
      const k = LEVEL[p.level] ?? 4, look = lookOf({ name: p.name, kind: p.recognized ? 'Deployment' : 'Product', versions: [p.product], products: [p.name] }), on = openP === p.product;
      const old = oldest(p, soon), move = old?.upgrade ? old : undefined;
      const worst = p.versions.find((v) => v.cves.length) ?? p.versions[0];
      return <div key={p.product} className={'card ip' + (on ? ' on' : '')}>
        <h2 className="ipt"><button className="iph" aria-expanded={on} onClick={() => setOpenP(on ? null : p.product)}>
          <span className="tile" style={{ width: 42, height: 42, background: LV[k].c, color: LV[k].t }}><Logo i={look.icon} size={22} /></span>
          <span className="ipn"><strong>{p.name}</strong><small>{p.product.split(':').slice(1).join(':')}{p.recognized ? ' · reconnu dans les images' : ''}{p.declared ? ' · déclaré' : ''}</small></span>
          <span className="ipv">{p.versions.slice(0, 4).map((v) => <code key={v.version} className={v.cves.length || v.endOfSupport ? 'bad' : ''} title={v.endOfSupport ? 'Plus de support éditeur' : undefined}>{v.version}{v.endOfSupport && <Hourglass size={12} aria-label="plus de support éditeur" />}</code>)}{p.versions.length > 4 && <small>+{p.versions.length - 4}</small>}</span>
          <End p={p} soon={soon} />
          <span className="ipc"><b>{p.components}</b><small>{p.components > 1 ? 'composants' : 'composant'}</small></span>
          <span className="ipc"><b>{p.cves}</b><small>CVE</small></span>
          <span>{k < 4 ? <Pill k={k} /> : <span className="tag ok"><BadgeCheck size={14} aria-hidden="true" />Aucune CVE</span>}</span>
          <span className="ipf">{move ? <><ArrowUpCircle size={16} aria-hidden="true" /><span>{move.version} → <b>{move.upgrade!.version}</b><small>supportée</small></span></> : worst && worst.fix ? <><ArrowUpCircle size={16} aria-hidden="true" />{worst.version} → <b>{worst.fix}</b></> : worst && worst.unfixed ? <span className="muted">sans correctif</span> : null}</span>
          <ChevronDown size={18} aria-hidden="true" className="chev" />
        </button></h2>
        {on && <div className="ipd">{p.versions.map((v) => <Version key={v.version} v={v} open={open} goCve={goCve} />)}</div>}
      </div>;
    })}</div>
  </>;
}

function Version({ v, open, goCve }: { v: ProductVersion; open: (id: number) => void; goCve: (id: string) => void }) {
  const [all, setAll] = useState(false);
  const cves = all ? v.cves : v.cves.slice(0, 12);
  return <div className="pv">
    <h3><code>{v.version}</code><span className="muted">{pl(v.uses.length, 'composant', 'composants')} · {pl(v.cves.length, 'CVE', 'CVE')}</span></h3>
    <Support v={v} />
    {v.upgrade ? <p className="nt"><ArrowUpCircle size={16} aria-hidden="true" /><span>Passer à <b>{v.upgrade.version}</b> : première branche supportée assez longtemps{v.upgrade.until ? `, jusqu’au ${date(v.upgrade.until)}` : ', sans date de fin annoncée'}{v.fixable ? `. Elle ferme aussi ${pl(v.fixable, 'CVE', 'CVE')}` : ''}{v.unfixed ? `, ${pl(v.unfixed, 'reste', 'restent')} sans correctif` : ''}.{v.fix && v.release && v.fix.startsWith(v.release + '.') ? ` En attendant, ${v.fix} ferme déjà les CVE corrigées.` : ''}</span></p>
      : v.fix ? <p className="nt"><ArrowUpCircle size={16} aria-hidden="true" /><span>Passer à <b>{v.fix}</b> ferme {pl(v.fixable, 'CVE', 'CVE')}{v.unfixed ? `, ${pl(v.unfixed, 'reste', 'restent')} sans correctif` : ''}.</span></p>
      : v.cves.length ? <p className="nt warn">Aucune version corrective connue pour ces CVE.</p> : <p className="nt ok">Aucune CVE connue pour cette version.</p>}
    <div className="uses">{v.uses.map((u) => <button key={u.id + u.source} onClick={() => open(u.id)} title={`${u.source} · ${u.location}`}><Box size={14} aria-hidden="true" />{u.name}<small>{u.location}{u.location ? ' · ' : ''}{u.source}</small>{u.exposure === 'exposed' && <Globe size={13} aria-label="exposé à Internet" />}</button>)}</div>
    {v.cves.length > 0 && <div className="tb cves" role="table" aria-label={`CVE de la version ${v.version}`}>
      <div className="tr th" role="row">{['CVE', 'Niveau', 'Sévérité', 'Exploitation', 'Corrigée en'].map((n) => <span key={n} role="columnheader">{n}</span>)}</div>
      {cves.map((c) => <div key={c.id} className="tr" role="row">
        <span role="cell"><button className="nm" onClick={() => goCve(c.id)}><span><strong>{c.id}</strong><small>{c.title}</small></span></button></span>
        <span role="cell"><Pill k={LEVEL[c.level] ?? 4} /></span>
        <span role="cell" style={{ color: SEVI[c.severity] }}>{SEVN[c.severity]}{c.score != null ? ` · ${c.score}` : ''}</span>
        <span role="cell">{c.kev ? <Kev /> : <span className="muted">EPSS {pct(c.epss)}</span>}</span>
        <span role="cell" data-l="Corrigée en">{c.fixed ? <code>{c.fixed}</code> : <span className="muted">aucun correctif</span>}</span>
      </div>)}
    </div>}
    {v.cves.length > 12 && <button className="lnk" onClick={() => setAll(!all)}>{all ? 'Réduire' : `Voir les ${v.cves.length} CVE`}</button>}
  </div>;
}

// Support of a version, from endoflife.date: unknown when it does not list
// the product, never shown as supported.
function Support({ v }: { v: ProductVersion }) {
  if (!v.release && !v.endOfSupport) return <p className="sup muted"><Hourglass size={15} aria-hidden="true" />Fin de support inconnue : endoflife.date ne suit pas ce produit.</p>;
  const until = v.eolFrom ? date(v.eolFrom) : null;
  if (v.endOfSupport) return <p className="nt warn"><Hourglass size={16} aria-hidden="true" /><span><b>Plus de support éditeur</b>{v.release ? ` pour la branche ${v.release}` : ''}{until ? ` depuis le ${until}` : ''}{v.latest ? ` · dernière version de la branche : ${v.latest}` : ''}. Il faut changer de branche.</span></p>;
  return <p className="sup"><Hourglass size={15} aria-hidden="true" />Branche {v.release} supportée{until ? ` jusqu’au ${until}` : ', sans date de fin annoncée'}{v.latest ? ` · dernière version : ${v.latest}` : ''}</p>;
}

function Declarations({ me, comps, rules, open, reload }: { me: Me; comps: Component[]; rules: Rules | null; open: (id: number) => void; reload: () => void }) {
  const [list, setList] = useState<Product[] | null>(null);
  const [err, setErr] = useState('');
  const [edit, setEdit] = useState<Product | 'new' | null>(null);
  const [hist, setHist] = useState<Product | null>(null);
  const can = me.roles.some((r) => WRITERS.includes(r));
  const maxAge = hours(rules?.confirmDeclarations);
  const timers = useRef<number[]>([]);

  const load = useCallback(() => products.list().then((l) => { setList(l); setErr(''); }, (e: Error) => setErr(e.message)), []);
  useEffect(() => { load(); return () => timers.current.forEach(clearTimeout); }, [load]);
  // The server looks up the CVEs in the background: look again shortly.
  const after = () => { load(); reload(); timers.current.push(window.setTimeout(() => { load(); reload(); }, 8000), window.setTimeout(() => { load(); reload(); }, 25000)); };

  const act = async (f: () => Promise<unknown>) => { try { await f(); after(); } catch (e) { setErr((e as Error).message); } };
  const byId = new Map(comps.map((c) => [c.id, c]));

  return <>
    <div className="ph">
      <p className="muted">Ce qu’aucun scanner ne voit : équipements, pare-feu, bases managées, logiciels d’éditeur. Les CVE viennent de la NVD, pour la version déclarée.{maxAge > 0 && ` Une version non confirmée depuis ${Math.round(maxAge / 24)} jours redevient « non vérifiée ».`}</p>
      {can && <button className="btn" onClick={() => setEdit('new')}><Plus size={18} aria-hidden="true" />Déclarer un produit</button>}
    </div>
    {err && <Err>{err}</Err>}
    {!list && !err && <p className="muted">Chargement…</p>}
    {list && !list.length && <div className="card none"><p>Aucun produit déclaré.{can ? ' Commencez par ceux exposés à Internet : VPN, pare-feu, passerelles.' : ' Les rôles ops, security et admin peuvent en déclarer.'}</p></div>}
    {list && list.length > 0 && <div className="card flush"><div className="tb prod" role="table" aria-label="Produits déclarés">
      <div className="tr th" role="row">{['Produit', 'Version', 'Niveau', 'CVE ouvertes', 'État', 'Confirmé'].map((n) => <span key={n} role="columnheader">{n}</span>)}<span role="columnheader"><span className="sr">Actions</span></span></div>
      {list.map((p) => {
        const c = p.componentId != null ? byId.get(p.componentId) : undefined, k = c ? levelOf(c) : 5;
        const stale = maxAge > 0 && (Date.now() - new Date(p.confirmedAt).getTime()) / 3600e3 > maxAge;
        return <div key={p.id} className="tr" role="row">
          <span role="cell"><button className="nm" onClick={() => c && open(c.id)} disabled={!c}><Tile k={k} c={c ?? { name: p.name, kind: 'Product', versions: [p.product] }} /><span><strong>{p.name}</strong><small>{p.vendor}:{p.product} · {PART[p.part]}{p.location ? ' · ' + p.location : ''}</small></span></button></span>
          <span role="cell" data-l="Version"><code>{p.version}</code></span>
          <span role="cell">{c ? <Pill k={k} /> : <span className="muted">en attente</span>}</span>
          <span role="cell">{c ? <Bars c={c} /> : '–'}</span>
          <span role="cell" className="badges"><Expo x={p.exposure} />{p.endOfSupport && <Eol />}
            {p.nvdError ? <span className="tag warn" title={p.nvdError}><CircleAlert size={14} aria-hidden="true" />NVD en échec</span>
              : !p.nvdSuccess ? <span className="tag cyan"><Loader size={14} aria-hidden="true" />Recherche des CVE</span> : null}</span>
          <span role="cell" data-l="Confirmé" className={stale ? 'due late' : 'muted'} title={`par ${p.confirmedBy}`}>{stale ? 'à reconfirmer' : ago(p.confirmedAt)}</span>
          <span role="cell" className="acts">
            {can && <button className="icb" title="Confirmer la version" aria-label={`Confirmer la version de ${p.name}`} onClick={() => act(() => products.confirm(p.id))}><BadgeCheck size={18} /></button>}
            {can && <button className="icb" title="Modifier" aria-label={`Modifier ${p.name}`} onClick={() => setEdit(p)}><Pencil size={18} /></button>}
            <button className="icb" title="Historique" aria-label={`Historique de ${p.name}`} onClick={() => setHist(p)}><History size={18} /></button>
            {can && <button className="icb" title="Supprimer" aria-label={`Supprimer ${p.name}`} onClick={() => { if (confirm(`Supprimer ${p.name} ? Ses failles seront fermées.`)) act(() => products.remove(p.id)); }}><Trash2 size={18} /></button>}
          </span>
        </div>;
      })}
    </div></div>}
      {edit && <Form key="f" init={edit === 'new' ? null : edit} close={() => setEdit(null)} saved={() => { setEdit(null); after(); }} />}
      {hist && <Histo key="h" p={hist} close={() => setHist(null)} />}
  </>;
}

// The browser's own dialog keeps the focus inside, closes on Escape and gives
// the focus back.
export function Modal({ title, close, children }: { title: string; close: () => void; children: React.ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => { const d = ref.current!; d.showModal(); d.querySelector<HTMLElement>('input,select,textarea')?.focus(); return () => d.close(); }, []);
  return <dialog ref={ref} className="modal" aria-label={title} onCancel={(e) => { e.preventDefault(); close(); }} onMouseDown={(e) => { if (e.target === e.currentTarget) close(); }}>
    <div className="mb"><div className="mh"><h2>{title}</h2><button type="button" className="icb" aria-label="Fermer" onClick={close}><X size={20} aria-hidden="true" /></button></div>{children}</div>
  </dialog>;
}

function Form({ init, close, saved }: { init: Product | null; close: () => void; saved: () => void }) {
  const [v, setV] = useState<ProductInput>(init ? { ...EMPTY, ...init } : EMPTY);
  const [q, setQ] = useState(''), [found, setFound] = useState<CpeName[] | null>(null), [searching, setSearching] = useState(false);
  const [err, setErr] = useState(''), [busy, setBusy] = useState(false);
  const set = <K extends keyof ProductInput>(k: K, x: ProductInput[K]) => setV((o) => ({ ...o, [k]: x }));
  const search = async () => {
    setSearching(true); setErr('');
    try { setFound(await products.search(q)); } catch (e) { setErr((e as Error).message); } finally { setSearching(false); }
  };
  const pick = (n: CpeName) => { setV((o) => ({ ...o, part: n.part, vendor: n.vendor, product: n.product, name: o.name || n.title })); setFound(null); };
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr('');
    try { if (init) await products.update(init.id, v); else await products.create(v); saved(); } catch (x) { setErr((x as Error).message); } finally { setBusy(false); }
  };
  return <Modal title={init ? `Modifier ${init.name}` : 'Déclarer un produit'} close={close}>
    <form className="pf2" onSubmit={submit}>
      <fieldset><legend>Produit dans le dictionnaire de la NVD</legend>
        <div className="row2"><label className="grow">Rechercher<input value={q} onChange={(e) => setQ(e.target.value)} placeholder="ex. fortios, postgresql, windows server" onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); search(); } }} /></label>
          <button type="button" className="btn sec" onClick={search} disabled={searching || q.trim().length < 3}><Search size={17} aria-hidden="true" />{searching ? 'Recherche…' : 'Chercher'}</button></div>
        {found && <ul className="found">{found.map((n) => <li key={`${n.part}:${n.vendor}:${n.product}`}><button type="button" onClick={() => pick(n)}><strong>{n.title}</strong><small>{n.vendor}:{n.product} · {PART[n.part]}</small></button></li>)}{!found.length && <li className="muted">Aucun produit trouvé.</li>}</ul>}
        <div className="row3">
          <label>Type<select value={v.part} onChange={(e) => set('part', e.target.value as ProductInput['part'])}><option value="a">logiciel</option><option value="o">système</option><option value="h">matériel</option></select></label>
          <label>Éditeur<input value={v.vendor} onChange={(e) => set('vendor', e.target.value)} required placeholder="acme" /></label>
          <label>Produit<input value={v.product} onChange={(e) => set('product', e.target.value)} required placeholder="widget" /></label>
        </div>
        <small className="muted">Seuls l’éditeur et le produit sont envoyés à la NVD, jamais la version.</small>
      </fieldset>
      <div className="row3">
        <label className="span2">Nom affiché<input value={v.name} onChange={(e) => set('name', e.target.value)} required placeholder="VPN du siège" /></label>
        <label>Version en service<input value={v.version} onChange={(e) => set('version', e.target.value)} required placeholder="7.2.5" /></label>
      </div>
      <div className="row3">
        <label>Emplacement<input value={v.location} onChange={(e) => set('location', e.target.value)} placeholder="site, compte, réseau" /></label>
        <label>Exposition<select value={v.exposure} onChange={(e) => set('exposure', e.target.value as ProductInput['exposure'])}><option value="exposed">exposé à Internet</option><option value="internal">interne</option><option value="unknown">inconnue</option></select></label>
        <label>Responsable<input value={v.owner} onChange={(e) => set('owner', e.target.value)} placeholder="équipe ou personne" /></label>
      </div>
      <label className="chk"><input type="checkbox" checked={v.endOfSupport} onChange={(e) => set('endOfSupport', e.target.checked)} />Plus de support de l’éditeur</label>
      <label>Notes<textarea rows={2} value={v.notes} onChange={(e) => set('notes', e.target.value)} /></label>
      {err && <Err>{err}</Err>}
      <div className="mf"><button type="button" className="btn sec" onClick={close}>Annuler</button><button className="btn" disabled={busy}>{init ? 'Enregistrer et confirmer' : 'Déclarer'}</button></div>
    </form>
  </Modal>;
}

function Histo({ p, close }: { p: Product; close: () => void }) {
  const [ev, setEv] = useState<ProductEvent[] | null>(null);
  useEffect(() => { products.events(p.id).then(setEv, () => setEv([])); }, [p.id]);
  const diff = (e: ProductEvent) => {
    const b = e.data.before ?? {}, a = e.data.after ?? {};
    return (Object.keys(a) as (keyof ProductInput)[]).filter((k) => e.action === 'updated' && String(b[k] ?? '') !== String(a[k] ?? '')).map((k) => `${k} : ${String(b[k] ?? '–')} → ${String(a[k] ?? '–')}`);
  };
  return <Modal title={`Historique de ${p.name}`} close={close}>
    {!ev && <p className="muted">Chargement…</p>}
    <ol className="events">{ev?.map((e, i) => <li key={i}><strong>{ACTION[e.action]}</strong> par {e.name || e.subject}<small>{date(e.at)}, {ago(e.at)}</small>
      {diff(e).length > 0 && <ul>{diff(e).map((d) => <li key={d}><code>{d}</code></li>)}</ul>}</li>)}</ol>
    {ev && <p className="muted">{pl(ev.length, 'changement', 'changements')}, gardés même après suppression.</p>}
  </Modal>;
}
