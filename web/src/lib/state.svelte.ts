// App-wide state: the signed-in user, the current route, and toasts.
import { get, setUnauthorizedHandler, type User, type ClusterStatus } from './api';

export const auth = $state<{ user: User | null; ready: boolean; needsSetup: boolean }>({ user: null, ready: false, needsSetup: false });

setUnauthorizedHandler(() => {
  auth.user = null;
});

export async function loadSession() {
  try {
    auth.user = await get<User>('/api/v1/auth/me');
  } catch {
    auth.user = null;
    try {
      auth.needsSetup = (await get<{ needs_setup: boolean }>('/api/v1/setup')).needs_setup;
    } catch {
      auth.needsSetup = false;
    }
  }
  auth.ready = true;
}

// ---- hash router: #/hosts, #/hosts/12, #/analytics?host_id=3 ----

function parse(hash: string) {
  const raw = hash.replace(/^#/, '') || '/';
  const [path, query = ''] = raw.split('?');
  return { path, parts: path.split('/').filter(Boolean), query: new URLSearchParams(query) };
}

export const route = $state(parse(location.hash));

window.addEventListener('hashchange', () => {
  Object.assign(route, parse(location.hash));
});

export function go(path: string) {
  location.hash = path;
}

// ---- toasts ----

export interface Toast { id: number; kind: 'ok' | 'error'; text: string }
export const toasts = $state<Toast[]>([]);
let nextToast = 1;

export function toast(text: string, kind: 'ok' | 'error' = 'ok') {
  const id = nextToast++;
  toasts.push({ id, kind, text });
  setTimeout(() => {
    const i = toasts.findIndex((t) => t.id === id);
    if (i >= 0) toasts.splice(i, 1);
  }, kind === 'error' ? 8000 : 3500);
}

// What the signed-in user may do. The server enforces all of this; the
// interface only hides what would be refused.
// Whether this server records analytics at all (it may be switched off, or
// its CPU may not be able to run the analytics database).
export const features = $state({ analytics: true, analyticsOffReason: '' });

export async function loadFeatures() {
  try {
    const s = await get<{ analytics_enabled?: boolean; analytics_off_reason?: string }>('/api/v1/settings');
    features.analytics = s.analytics_enabled !== false;
    features.analyticsOffReason = s.analytics_off_reason ?? '';
  } catch {
    features.analytics = true;
  }
}

// There is something to show on the analytics pages: this server records
// analytics, or another node of the cluster does.
export function analyticsAvailable(): boolean {
  return features.analytics || cluster.status.nodes.some((n) => !n.self && n.node?.analytics);
}

export const can = {
  get admin() { return !!auth.user?.is_admin; },
  get analytics() { return !!auth.user && (auth.user.is_admin || auth.user.roles.includes('analytics')) && analyticsAvailable(); },
  get configRead() { return !!auth.user && (auth.user.is_admin || auth.user.roles.includes('config_read') || auth.user.roles.includes('config_write')); },
  get configWrite() { return !!auth.user && (auth.user.is_admin || auth.user.roles.includes('config_write')); },
  // Not limited to some domains.
  get everywhere() { return !!auth.user && (auth.user.is_admin || auth.user.scope.includes('*')); },
};

// ---- cluster: which nodes exist, and whose analytics to show ----

export const cluster = $state<{ status: ClusterStatus; selected: string[] }>({ status: { enabled: false, nodes: [] }, selected: [] });

function remembered(): string[] {
  try {
    const v = JSON.parse(localStorage.getItem('ngmym.nodes') ?? '[]');
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

export async function loadCluster() {
  try {
    cluster.status = await get<ClusterStatus>('/api/v1/cluster');
  } catch {
    cluster.status = { enabled: false, nodes: [] };
  }
  // Keep the remembered choice as far as those nodes still exist; otherwise this node.
  const ids = new Set(cluster.status.nodes.map((n) => n.id));
  const keep = (cluster.selected.length ? cluster.selected : remembered()).filter((id) => ids.has(id));
  // By default this node; if it records no analytics, the nodes that do.
  const self = cluster.status.nodes.find((n) => n.self);
  const fallback = self && self.node?.analytics === false
    ? cluster.status.nodes.filter((n) => n.node?.analytics).map((n) => n.id)
    : cluster.status.self ? [cluster.status.self] : [];
  cluster.selected = keep.length ? keep : fallback;
}

export function selectNodes(ids: string[]) {
  cluster.selected = ids;
  try {
    localStorage.setItem('ngmym.nodes', JSON.stringify(ids));
  } catch {
    // remembering is a convenience only
  }
}

// The ?nodes= value for analytics requests: empty when only this node is
// chosen (it then answers alone, exactly as outside a cluster).
export function nodesParam(): string {
  const st = cluster.status;
  if (!st.enabled || st.nodes.length < 2) return '';
  if (cluster.selected.length === 1 && cluster.selected[0] === st.self) return '';
  return cluster.selected.join(',');
}
