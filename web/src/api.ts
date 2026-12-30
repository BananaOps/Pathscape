// Client of the read API. Until single sign-on exists, the read token is kept
// for the browser session only.

export interface Component {
  id: number;
  source: string;
  name: string;
  kind: string;
  location: string;
  versions: string[];
  products: string[];
  productFixes: ProductFix[];
  endOfSupport: boolean;
  lastSeen: string;
  verified: boolean;
  verifiedAt: string | null;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  exposure: Exposure;
  exposedBy: string[];
  reached: boolean;
  businessCritical: boolean;
  owner: string;
  level: Level;
  reasons: string[];
  deadline: string | null;
  kev: number;
  levels: Partial<Record<Level, number>>;
  accepted: number;
}

export type Level = 'urgent' | 'high' | 'planned' | 'watch' | 'none';
export type Exposure = 'exposed' | 'internal' | 'unknown';

export interface Finding {
  id: number;
  ticketId: number | null;
  acceptanceId: number | null;
  acceptedUntil: string | null;
  acceptedBy: string | null;
  acceptedReason: string | null;
  source: string;
  componentId: number;
  component: string;
  location: string;
  target: string;
  product?: string;
  vulnerability: string;
  title: string;
  link: string;
  package: string;
  installed: string;
  fixed: string;
  severity: Severity;
  score: number | null;
  openedAt: string;
  lastSeen: string;
  kev: boolean;
  epss: number | null;
  epssPercentile: number | null;
  exposure: Exposure;
  level: Level;
  reasons: string[];
  deadline: string | null;
}

export interface Vulnerability {
  id: string;
  title: string;
  link: string;
  severity: Severity;
  score: number | null;
  components: number;
  fixable: boolean;
  openedAt: string;
  kev: boolean;
  kevAdded: string | null;
  ransomware: boolean;
  epss: number | null;
  epssPercentile: number | null;
  exposure: Exposure;
  accepted: boolean;
  level: Level;
  reasons: string[];
}

export interface Feed {
  name: string;
  lastAttempt: string;
  lastSuccess: string | null;
  version: string;
  entries: number;
  error: string;
}

export interface Rules {
  epssThreshold: number;
  unknownExposure: 'exposed' | 'internal';
  deadlines: { urgent: string; high: string; planned: string };
  confirmDeclarations: string;
  reachedThroughLinks: 'exposed' | 'internal';
  confirmLinks: string;
  acceptMax: string;
  supportWarning: string;
}

export interface Source {
  name: string;
  status: 'success' | 'partial' | 'failed' | null;
  error: string | null;
  lastScan: string | null;
  lastSuccess: string | null;
  components: number;
  unverified: number;
}

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

const KEY = 'patchscape.token';

export class Unauthorized extends Error {}

// The last answer of each view, to show it at once when coming back; the view
// asks again all the same. Only what a view opens with: a search is not kept.
const kept = new Map<string, unknown>();
const keep = <T,>(key: string, p: Promise<T>) => p.then((v) => { kept.set(key, v); return v; });
export const last = <T,>(key: string) => (kept.get(key) as T | undefined) ?? null;
export const forget = () => kept.clear();

export const token = {
  get: () => sessionStorage.getItem(KEY) ?? '',
  set: (t: string) => sessionStorage.setItem(KEY, t),
  clear: () => { sessionStorage.removeItem(KEY); forget(); },
};

export interface Me {
  subject: string;
  name: string;
  email?: string;
  roles: string[];
  via: 'session' | 'token' | 'read-token';
}

// Without a token, the session cookie of single sign-on is sent.
async function get<T>(path: string, t = token.get()): Promise<T> {
  const res = await fetch('/api/v1/' + path, { headers: t ? { Authorization: 'Bearer ' + t } : {} });
  if (res.status === 401) throw new Unauthorized();
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json() as Promise<T>;
}

export interface VulnQuery { id?: string; q?: string; only?: '' | 'kev' | 'fixable'; limit?: number; offset?: number }
export interface VulnPage { list: Vulnerability[]; total: number }

// The server filters and cuts the list: a fleet has thousands of CVEs.
async function vulnerabilities(query: VulnQuery): Promise<VulnPage> {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v) p.set(k, String(v));
  const t = token.get();
  const res = await fetch('/api/v1/vulnerabilities?' + p, { headers: t ? { Authorization: 'Bearer ' + t } : {} });
  if (res.status === 401) throw new Unauthorized();
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  const list = (await res.json()) as Vulnerability[];
  return { list, total: Number(res.headers.get('X-Total-Count') ?? list.length) };
}

// Sends a change; the server's message explains a refusal.
async function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  const t = token.get();
  const headers: Record<string, string> = body !== undefined ? { 'Content-Type': 'application/json' } : {};
  if (t) headers.Authorization = 'Bearer ' + t;
  const res = await fetch('/api/v1/' + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  if (res.status === 401) throw new Unauthorized();
  if (!res.ok) throw new Error(((await res.json().catch(() => null)) as { error?: string } | null)?.error ?? `${res.status} ${res.statusText}`);
  return res.json() as Promise<T>;
}

export interface ProductInput {
  name: string;
  part: 'a' | 'o' | 'h';
  vendor: string;
  product: string;
  version: string;
  location: string;
  exposure: Exposure;
  endOfSupport: boolean;
  owner: string;
  notes: string;
}

export interface Product extends ProductInput {
  id: number;
  confirmedAt: string;
  confirmedBy: string;
  updatedAt: string;
  nvdSuccess: string | null;
  nvdError: string;
  cves: number;
  componentId: number | null;
}

export interface CpeName { part: 'a' | 'o' | 'h'; vendor: string; product: string; title: string }

export interface ProductEvent { at: string; subject: string; name: string; action: 'created' | 'updated' | 'confirmed' | 'deleted'; data: { before?: Partial<ProductInput>; after?: Partial<ProductInput> } }

export interface ProductFix { name: string; product: string; version: string; fix: string; cves: number; unfixed: number; endOfSupport: boolean; eolFrom?: string; latest?: string; upgrade?: Upgrade }
// The supported branch to move to, when the one in service is over or soon.
export interface Upgrade { release: string; version: string; until?: string }
export interface ProductUse { id: number; name: string; kind: string; location: string; source: string; exposure: Exposure; verified: boolean }
export interface ProductCVE { id: string; title: string; severity: Severity; score: number | null; fixed: string; kev: boolean; epss: number | null; level: Level; components: number }
export interface ProductVersion { version: string; fix: string; fixable: number; unfixed: number; level: Level; release?: string; eolFrom?: string; latest?: string; upgrade?: Upgrade; endOfSupport: boolean; uses: ProductUse[]; cves: ProductCVE[] }
export interface InventoryProduct { product: string; name: string; declared: boolean; recognized: boolean; level: Level; components: number; cves: number; versions: ProductVersion[] }

export type LinkKind = 'http' | 'data' | 'queue' | 'admin' | 'other';
export interface Link { id: number; from: number; to: number; kind: LinkKind; note: string; createdAt: string; createdBy: string; confirmedAt: string; confirmedBy: string }

export interface ContextEvent { at: string; name: string; via: string; data: { before: { critical: boolean; owner: string }; after: { critical: boolean; owner: string } } }
export const context = {
  set: (id: number, c: { critical?: boolean; owner?: string }) => send<unknown>('PUT', `components/${id}/context`, c),
  events: (id: number) => get<ContextEvent[]>(`components/${id}/context/events`),
};

export const links = {
  list: () => get<Link[]>('links'),
  create: (l: { from: number; to: number; kind: LinkKind; note?: string }) => send<Link>('POST', 'links', l),
  confirm: (id: number) => send<Link>('POST', `links/${id}/confirm`),
  remove: (id: number) => send<unknown>('DELETE', `links/${id}`),
};

export type TicketState = 'still_open' | 'missing' | 'to_close' | 'pending' | 'to_verify' | 'open' | 'done';
export interface Ticket { id: number; key: string; url: string; title: string; status: string; assignee: string; doneAt: string | null; checkedAt: string | null; error: string; createdAt: string; createdBy: string; findings: number; linked: number; open: number; components: string[]; state: TicketState }
export interface Tickets { enabled: boolean; project: string; tickets: Ticket[] }
export interface TicketDraft { title: string; description: string; level: Level; deadline: string | null; components: number; vulnerabilities: number }
export const tickets = {
  list: () => get<Tickets>('tickets'),
  preview: (findings: number[]) => send<TicketDraft>('POST', 'tickets/preview', { findings }),
  create: (findings: number[], title: string, note: string) => send<Ticket>('POST', 'tickets', { findings, title, note }),
  link: (findings: number[], key: string) => send<Ticket>('POST', 'tickets/link', { findings, key }),
  unlink: (id: number) => send<unknown>('POST', `tickets/${id}/unlink`),
};

export interface Acceptance { id: number; reason: string; until: string; createdAt: string; createdBy: string; revokedAt: string | null; revokedBy: string; state: 'active' | 'expired' | 'revoked'; findings: number; open: number; exploited: number; components: string[]; vulnerabilities: string[] }
export const acceptances = {
  list: () => keep('acceptances', get<Acceptance[]>('acceptances')),
  create: (findings: number[], reason: string, until: string) => send<unknown>('POST', 'acceptances', { findings, reason, until }),
  revoke: (id: number) => send<unknown>('POST', `acceptances/${id}/revoke`),
};

export interface RecentRisk { id: string; title: string; level: Level; deadline: string | null; kev: boolean; epss: number | null; fixable: boolean; exploited: boolean; day: string; components: { id: number; name: string; location: string; source: string }[]; ticketed: number; accepted: number }
export interface RecentRisks { list: RecentRisk[]; total: number; first: number }

export const products = {
  list: () => get<Product[]>('products'),
  events: (id: number) => get<ProductEvent[]>(`products/${id}/events`),
  create: (p: ProductInput) => send<Product>('POST', 'products', p),
  update: (id: number, p: ProductInput) => send<Product>('PUT', `products/${id}`, p),
  confirm: (id: number) => send<Product>('POST', `products/${id}/confirm`),
  remove: (id: number) => send<unknown>('DELETE', `products/${id}`),
  search: (q: string) => get<CpeName[]>('cpe?q=' + encodeURIComponent(q)),
};

export const auth = {
  config: async (): Promise<{ sso: boolean; token: boolean }> => (await fetch('/auth/config')).json(),
  // Ends the session here, then at the provider.
  logout: async (): Promise<string> => {
    const res = await fetch('/auth/logout', { method: 'POST' });
    return res.ok ? ((await res.json()) as { redirect: string }).redirect : '/';
  },
};

export interface RecentQuery { days: number; level: string; open: boolean; first: boolean }
const recentPath = (q: RecentQuery) => `recent?days=${q.days}${q.level ? '&level=' + q.level : ''}${q.open ? '&open=1' : ''}${q.first ? '&first=1' : ''}`;
// What the view of recent risks opens with, and the summary counts.
export const LATELY: RecentQuery = { days: 7, level: 'high', open: true, first: false };

// The CVEs open at the end of each period; the last one is now.
export type Step = 'day' | 'week' | 'month';
export interface HistoryPoint { from: string; to: string; levels: Record<Exclude<Level, 'none'>, number>; total: number; opened: number; closed: number; joined: string[] }
async function history(step: Step, source: string, location: string): Promise<HistoryPoint[]> {
  const p = new URLSearchParams({ step });
  if (source) p.set('source', source);
  if (location) p.set('location', location);
  const list = get<HistoryPoint[]>('history?' + p);
  return step === 'day' && !source && !location ? keep('history', list) : list;
}

export const api = {
  check: (t: string) => get<Me>('me', t),
  me: () => get<Me>('me'),
  components: () => get<Component[]>('components'),
  findings: (id: number) => get<Finding[]>(`components/${id}/findings`),
  recent: (q: RecentQuery) => (q === LATELY ? keep('recent', get<RecentRisks>(recentPath(q))) : get<RecentRisks>(recentPath(q))),
  vulnerabilities,
  // The first page of the CVEs, and the exploited ones of the summary.
  opening: (key: 'cves' | 'kev', query: VulnQuery) => keep(key, vulnerabilities(query)),
  affected: (id: string) => get<Finding[]>(`vulnerabilities/${encodeURIComponent(id)}/findings`),
  history,
  sources: () => get<Source[]>('sources'),
  feeds: () => get<Feed[]>('feeds'),
  rules: () => get<Rules>('triage'),
  inventory: () => keep('inventory', get<InventoryProduct[]>('inventory')),
};
