import { StrictMode, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { AnimatePresence, MotionConfig, motion } from 'motion/react';
import NumberFlow from '@number-flow/react';
import { Map as IMap, LayoutDashboard, Boxes, Bug, Plug, ShieldCheck, Search, PanelLeft, Layers, LogOut, RefreshCw, KeyRound, LogIn, PackageCheck, Radar } from 'lucide-react';
import { api, auth, links as linksApi, tickets as ticketsApi, type Tickets, token, Unauthorized, type Component, type Link, type Feed, type Me, type Rules, type Source, type Vulnerability } from './api';
import { NO_TICKETS } from './tickets';
import { LV, levelOf, pl, Tile, Err, useSettled } from './ui';
import { MapView } from './map';
import { Panel } from './panel';
import { RecentView } from './decisions';
import { ProductsView } from './products';
import { Summary, List, CveView, Sources } from './views';

const spring = { type: 'spring', stiffness: 220, damping: 28 } as const;
const VIEWS = [
  ['map', 'Carte', IMap, 'Carte des composants'],
  ['sum', 'Synthèse', LayoutDashboard, 'Synthèse'],
  ['new', 'Nouveaux', Radar, 'Derniers risques détectés'],
  ['list', 'Composants', Boxes, 'Composants'],
  ['cve', 'CVE', Bug, 'CVE dans le parc'],
  ['prod', 'Produits', PackageCheck, 'Produits'],
  ['src', 'Sources', Plug, 'Sources et connecteurs'],
] as const;
type View = (typeof VIEWS)[number][0];

// The address holds the view and the selection, so that a link can be shared.
// On the map, a CVE may follow the selection: #/map/12/CVE-2026-1.
function readHash(): { view: View; sel: number | null; cve: string } {
  const [v, a, b] = location.hash.replace(/^#\/?/, '').split('/');
  const view = (VIEWS.some((x) => x[0] === v) ? v : 'map') as View;
  return { view, sel: view !== 'cve' && a ? Number(a) || null : null, cve: view === 'cve' && a ? decodeURIComponent(a) : view === 'map' ? decodeURIComponent(b ?? (a && !Number(a) ? a : '')) : '' };
}

// Moving only writes the address, so these never change and the views they are
// given to are not drawn again for them.
const nav = (view: View, a: string | number | null = null) => { location.hash = `/${view}${a != null && a !== '' ? '/' + encodeURIComponent(String(a)) : ''}`; };
const onMap = (id: number | null, cve: string) => { location.hash = '/map' + (id != null ? '/' + id : '') + (cve ? '/' + encodeURIComponent(cve) : ''); };
const open = (id: number) => { const { view, cve } = readHash(); if (view === 'map') onMap(id, cve); else nav(view === 'cve' || view === 'prod' || view === 'new' ? 'list' : view, id); };
const shut = () => { const { view, cve } = readHash(); if (view === 'map') onMap(null, cve); else nav(view); };
const goCve = (id: string) => nav('cve', id);

function Login({ done }: { done: (m: Me) => void }) {
  const [t, setT] = useState(''), [err, setErr] = useState(''), [busy, setBusy] = useState(false);
  const [cfg, setCfg] = useState<{ sso: boolean; token: boolean } | null>(null);
  useEffect(() => { auth.config().then(setCfg, () => setErr('Serveur injoignable.')); }, []);
  const send = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr('');
    try { const m = await api.check(t.trim()); token.set(t.trim()); done(m); } catch (x) { setErr(x instanceof Unauthorized ? 'Jeton refusé.' : 'Serveur injoignable.'); } finally { setBusy(false); }
  };
  const sso = () => { location.href = '/auth/login?next=' + encodeURIComponent('/' + location.hash); };
  return <div className="login"><form className="card" onSubmit={send}>
    <div className="brand dark"><span><ShieldCheck size={22} aria-hidden="true" /></span><b>Patchscape</b></div>
    <p>L’inventaire liste des failles non corrigées : sa lecture demande une authentification.</p>
    {cfg?.sso && <button type="button" className="btn" onClick={sso} autoFocus><LogIn size={18} aria-hidden="true" />Se connecter avec le compte de l’entreprise</button>}
    {cfg?.token && <>
      {cfg.sso && <small className="or">ou, pour un essai</small>}
      <label>Jeton de lecture<input type="password" autoComplete="current-password" value={t} onChange={(e) => setT(e.target.value)} autoFocus={!cfg.sso} required /></label>
      <button className={'btn' + (cfg.sso ? ' sec' : '')} disabled={busy || !t.trim()}><KeyRound size={18} aria-hidden="true" />Entrer</button>
    </>}
    {err && <Err>{err}</Err>}
  </form></div>;
}

function GlobalSearch({ list, open, cve }: { list: Component[]; open: (id: number) => void; cve: (id: string) => void }) {
  const [q, setQ] = useState(''), [on, setOn] = useState(false), box = useRef<HTMLDivElement>(null), s = q.trim().toLowerCase();
  const cs = s ? list.filter((c) => `${c.name} ${c.location} ${c.versions.join(' ')}`.toLowerCase().includes(s)).slice(0, 6) : [];
  const asked = useSettled(s), [vs, setVs] = useState<Vulnerability[]>([]), [done, setDone] = useState('');
  useEffect(() => {
    let live = true;
    if (asked.length < 2) { setVs([]); setDone(asked); return; }
    api.vulnerabilities({ q: asked, limit: 5 }).then((p) => p.list, () => []).then((l) => { if (live) { setVs(l); setDone(asked); } });
    return () => { live = false; };
  }, [asked]);
  const go = (f: () => void) => { f(); setQ(''); setOn(false); };
  return <div className="gs" ref={box} onBlur={(e) => { if (!box.current!.contains(e.relatedTarget as Node)) setOn(false); }} onKeyDown={(e) => { if (e.key === 'Escape') setOn(false); }}>
    <label className="srch"><Search size={18} aria-hidden="true" /><input type="search" aria-label="Rechercher un composant ou une CVE" placeholder="Composant, image ou CVE" value={q} onFocus={() => setOn(true)} onChange={(e) => { setQ(e.target.value); setOn(true); }} /></label>
    {on && s && <div className="res">
      {cs.map((c) => <button key={c.id} onClick={() => go(() => open(c.id))}><Tile k={levelOf(c)} c={c} size={32} /><span><strong>{c.name}</strong><small>{c.location} · {c.source}</small></span></button>)}
      {vs.map((v) => <button key={v.id} onClick={() => go(() => cve(v.id))}><span className="tile" style={{ width: 32, height: 32, background: 'var(--watch-bg)' }}><Bug size={18} aria-hidden="true" /></span><span><strong>{v.title || v.id}</strong><small>{v.id}</small></span></button>)}
      {!cs.length && !vs.length && <p role="status">{done === s ? 'Aucun résultat' : 'Recherche…'}</p>}
    </div>}
  </div>;
}

function App() {
  // null while checking for a session or a stored token.
  const [me, setMe] = useState<Me | null | false>(null);
  const authed = !!me;
  const setAuthed = (v: boolean) => { if (!v) setMe(false); };
  useEffect(() => { api.me().then(setMe, (x) => { if (x instanceof Unauthorized) token.clear(); setMe(false); }); }, []);
  const logout = async () => {
    if (me && me.via === 'session') { location.href = await auth.logout(); return; }
    token.clear(); setMe(false);
  };
  const [route, setRoute] = useState(readHash);
  const [comps, setComps] = useState<Component[] | null>(null);
  const [cves, setCves] = useState<number | null>(null);
  // Grows at each load, so that a view reads its own data again.
  const [rev, setRev] = useState(0);
  const [sources, setSources] = useState<Source[]>([]);
  const [feeds, setFeeds] = useState<Feed[]>([]);
  const [rules, setRules] = useState<Rules | null>(null);
  const [links, setLinks] = useState<Link[]>([]);
  const [tickets, setTickets] = useState<Tickets>(NO_TICKETS);
  const loadTickets = useCallback(() => { ticketsApi.list().then(setTickets, () => setTickets(NO_TICKETS)); }, []);
  const loadLinks = useCallback(() => { linksApi.list().then(setLinks, () => setLinks([])); }, []);
  const [err, setErr] = useState('');
  const [lv, setLv] = useState(-1), [place, setPlace] = useState(''), [src, setSrcState] = useState(() => localStorage.getItem('patchscape.source') ?? ''), [slim, setSlim] = useState(false), [busy, setBusy] = useState(false);

  useEffect(() => { const h = () => setRoute(readHash()); addEventListener('hashchange', h); return () => removeEventListener('hashchange', h); }, []);
  const load = useCallback(async () => {
    setBusy(true); setErr('');
    try {
      const got = Promise.all([api.components(), api.sources()]);
      api.vulnerabilities({ limit: 1 }).then((p) => setCves(p.total), () => setCves(null));
      api.feeds().then(setFeeds, () => setFeeds([]));
      api.rules().then(setRules, () => setRules(null));
      linksApi.list().then(setLinks, () => setLinks([]));
      loadTickets();
      const [c, s] = await got;
      // What did not change keeps its identity, and so its drawing.
      setComps((old) => { const by = new Map(old?.map((x) => [x.id, x])); return c.map((x) => { const o = by.get(x.id); return o && JSON.stringify(o) === JSON.stringify(x) ? o : x; }); });
      setSources(s); setRev((n) => n + 1);
    } catch (x) {
      if (x instanceof Unauthorized) { token.clear(); setAuthed(false); } else setErr('Le serveur ne répond pas : ' + (x as Error).message);
    } finally { setBusy(false); }
  }, []);
  useEffect(() => { if (authed) load(); }, [authed, load]);
  useEffect(() => { const h = (e: KeyboardEvent) => { if (e.key === 'Escape' && route.sel) nav(route.view, route.view === 'map' ? route.cve : null); }; addEventListener('keydown', h); return () => removeEventListener('keydown', h); });

  const all = comps ?? [];
  const setSrc = (v: string) => { setSrcState(v); if (v) localStorage.setItem('patchscape.source', v); else localStorage.removeItem('patchscape.source'); };
  useEffect(() => { if (src && all.length && !all.some((c) => c.source === src)) setSrc(''); }, [all, src]);
  const base = useMemo(() => all.filter((c) => (!place || c.location === place) && (!src || c.source === src)), [all, place, src]);
  const list = useMemo(() => base.filter((c) => lv < 0 || levelOf(c) === lv), [base, lv]);
  const places = useMemo(() => [...new Set(all.filter((c) => !src || c.source === src).map((c) => c.location))].sort(), [all, src]);
  const srcs = useMemo(() => [...new Set(all.map((c) => c.source))].sort(), [all]);

  const cur = route.sel != null ? all.find((c) => c.id === route.sel) : undefined, curId = cur?.id;
  const title = VIEWS.find((v) => v[0] === route.view)![3];
  useEffect(() => { document.title = [cur?.name ?? (route.cve || null), title, 'Patchscape'].filter(Boolean).join(' · '); }, [cur?.name, route.cve, title]);
  // The detail takes the focus when it opens, and gives it back to what
  // opened it when it closes.
  const panel = useRef<HTMLElement>(null), h1 = useRef<HTMLHeadingElement>(null), opener = useRef<HTMLElement | SVGElement | null>(null), wasOpen = useRef(false);
  useEffect(() => {
    const at = document.activeElement as HTMLElement | null, lost = !at || at === document.body || !!at.closest('.panel');
    if (curId != null) {
      if (!lost) opener.current = at; else if (!wasOpen.current) opener.current = null;
      wasOpen.current = true; panel.current?.focus({ preventScroll: true });
    } else if (wasOpen.current) {
      wasOpen.current = false;
      if (lost) (opener.current?.isConnected ? opener.current : h1.current)?.focus({ preventScroll: true });
    }
  }, [curId]);

  if (me === null) return <div className="login"><p className="muted">Chargement…</p></div>;
  if (!me) return <Login done={setMe} />;
  const { view, sel } = route;
  const canWrite = me.roles.some((r) => ['ops', 'security', 'admin'].includes(r));
  const canAccept = me.roles.some((r) => ['security', 'admin'].includes(r));
  // Seen from every view: what a source in trouble does not say is missing.
  const ill = sources.filter((s) => s.status === 'failed' || s.status === 'partial').length;
  const badge: Partial<Record<View, number>> = { list: all.length, cve: cves ?? undefined };

  return <MotionConfig reducedMotion="user"><div className={'shell' + (slim ? ' slim' : '')}>
    <button className="skip" onClick={() => document.querySelector('main')?.focus()}>Aller au contenu</button>
    <aside className="nav"><div className="brand"><span><ShieldCheck size={22} aria-hidden="true" /></span><b>Patchscape</b></div>
      <nav aria-label="Vues">{VIEWS.map(([id, n, I]) => <button key={id} title={n} aria-current={view === id ? 'page' : undefined} onClick={() => nav(id)}>{view === id && <motion.span layoutId="tab" className="tab" transition={spring} />}<I size={20} aria-hidden="true" /><b>{n}</b>{badge[id] !== undefined && <em><NumberFlow value={badge[id]!} /></em>}{id === 'src' && ill > 0 && <em className="ill" title={pl(ill, 'source en échec ou partielle', 'sources en échec ou partielles')}>{ill}<span className="sr"> en échec ou partielles</span></em>}</button>)}</nav>
      <button className="col1 out" onClick={logout} title={`Se déconnecter (${me.email || me.name})`} aria-label={`Se déconnecter ${me.name}`}><LogOut size={19} aria-hidden="true" /><b>Se déconnecter<small className="who">{me.name}</small></b></button>
      <button className="col1 fold" onClick={() => setSlim(!slim)} aria-label={slim ? 'Déplier le menu' : 'Replier le menu'}><PanelLeft size={19} aria-hidden="true" /><b>Replier</b></button>
    </aside>
    <div className="main">
      <header><h1 ref={h1} tabIndex={-1}>{title}</h1>
        <GlobalSearch list={all} open={open} cve={goCve} />
        <button className="icb" aria-label="Recharger" title="Recharger" onClick={() => { if (!busy) load(); }} aria-disabled={busy}><RefreshCw size={18} className={busy ? 'rot' : ''} aria-hidden="true" /></button>
        <button className="icb leave" aria-label={`Se déconnecter ${me.name}`} title="Se déconnecter" onClick={logout}><LogOut size={18} aria-hidden="true" /></button>
      </header>
      {err && <Err bar>{err}</Err>}
      {['map', 'sum', 'list'].includes(view) && <div className="filters">
        {view !== 'sum' && LV.map((l, k) => { const n = base.filter((c) => levelOf(c) === k).length, I = l.i; return n > 0 && <button key={l.name} aria-pressed={lv === k} onClick={() => setLv(lv === k ? -1 : k)}><span style={{ background: l.c, color: l.t }}><I size={15} aria-hidden="true" /></span>{l.name}<strong><NumberFlow value={n} /></strong></button>; })}
        {srcs.length > 1 && <label><Plug size={17} aria-hidden="true" /><select aria-label="Source" value={src} onChange={(e) => { setSrc(e.target.value); setPlace(''); }}><option value="">Toutes les sources</option>{srcs.map((s) => <option key={s}>{s}</option>)}</select></label>}
        <label><Layers size={17} aria-hidden="true" /><select aria-label="Emplacement" value={place} onChange={(e) => setPlace(e.target.value)}><option value="">Tous les emplacements</option>{places.map((p) => <option key={p}>{p}</option>)}</select></label>
        <span className="sr" role="status">{comps ? pl(list.length, 'composant affiché', 'composants affichés') : ''}</span>
      </div>}
      <main key={view} tabIndex={-1}>
        {!comps && !err && <p className="muted pad">Chargement…</p>}
        {comps && view === 'map' && <MapView list={list} all={base} sel={sel} open={open} close={shut} focus={route.cve} clearFocus={() => onMap(sel, '')} me={me || null} links={links} reloadLinks={loadLinks} maxAge={Number(/^(\d+)h/.exec(rules?.confirmLinks ?? '')?.[1] ?? 0)} />}
        {comps && view === 'sum' && <Summary list={base} source={src} place={place} tickets={tickets} rev={rev} sources={sources} rules={rules} canWrite={canWrite} canAccept={canAccept} reload={load} reloadTickets={loadTickets} open={open} go={goCve} toList={(k) => { setLv(k); nav('list'); }} toNew={() => nav('new')} />}
        {comps && view === 'new' && <RecentView rev={rev} goCve={goCve} />}
        {comps && view === 'list' && <List list={list} open={open} sel={sel} />}
        {comps && view === 'cve' && <CveView all={all} unknownExposed={rules?.unknownExposure !== 'internal'} rev={rev} tickets={tickets} canWrite={canWrite} canAccept={canAccept} reload={load} reloadTickets={loadTickets} pick={route.cve} setPick={(id) => nav('cve', id)} open={(id) => nav('list', id)} toMap={(id) => { setLv(-1); setPlace(''); setSrc(''); nav('map', id); }} />}
        {comps && view === 'src' && <Sources sources={sources} feeds={feeds} />}
        {comps && view === 'prod' && <ProductsView me={me} comps={all} rules={rules} open={(id) => nav('list', id)} reload={load} goCve={goCve} />}
      </main>
    </div>
    <AnimatePresence>{cur && <motion.aside ref={panel} tabIndex={-1} className="panel" key="p" aria-label={`Détail de ${cur.name}`} initial={{ x: 490 }} animate={{ x: 0 }} exit={{ x: 490 }} transition={spring}>
      <Panel key={cur.id} c={cur} unknownExposed={rules?.unknownExposure !== 'internal'} close={shut} goCve={goCve} links={links} names={new Map(all.map((x) => [x.id, x.name]))} open={open} canWrite={canWrite} canAccept={canAccept} reload={load} tickets={tickets} reloadTickets={loadTickets} />
    </motion.aside>}</AnimatePresence>
  </div></MotionConfig>;
}

createRoot(document.getElementById('app')!).render(<StrictMode><App /></StrictMode>);
