// Client of the read API. Until single sign-on exists, the read token is kept
// for the browser session only.

export interface Component {
  id: number;
  source: string;
  name: string;
  kind: string;
  location: string;
  versions: string[];
  endOfSupport: boolean;
  lastSeen: string;
  verified: boolean;
  verifiedAt: string | null;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
}

export interface Finding {
  componentId: number;
  component: string;
  location: string;
  target: string;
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

export const token = {
  get: () => sessionStorage.getItem(KEY) ?? '',
  set: (t: string) => sessionStorage.setItem(KEY, t),
  clear: () => sessionStorage.removeItem(KEY),
};

async function get<T>(path: string, t = token.get()): Promise<T> {
  const res = await fetch('/api/v1/' + path, { headers: { Authorization: 'Bearer ' + t } });
  if (res.status === 401) throw new Unauthorized();
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json() as Promise<T>;
}

export const api = {
  check: (t: string) => get<Source[]>('sources', t),
  components: () => get<Component[]>('components'),
  findings: (id: number) => get<Finding[]>(`components/${id}/findings`),
  vulnerabilities: () => get<Vulnerability[]>('vulnerabilities'),
  affected: (id: string) => get<Finding[]>(`vulnerabilities/${encodeURIComponent(id)}/findings`),
  sources: () => get<Source[]>('sources'),
};
