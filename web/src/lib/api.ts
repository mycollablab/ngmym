// Thin client for the ngmym API. Every mutating request carries the header the
// server requires as CSRF defense; the session is a cookie.

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { 'X-Requested-With': 'ngmym' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let resp: Response;
  try {
    resp = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin' });
  } catch {
    throw new ApiError(0, 'Cannot reach the ngmym server.');
  }
  if (resp.status === 204) return undefined as T;
  let data: any = null;
  const text = await resp.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!resp.ok) {
    // A 401 on anything but the login itself means the session ended.
    if (resp.status === 401 && !path.startsWith('/api/v1/auth/login')) onUnauthorized();
    throw new ApiError(resp.status, data?.error ?? `Request failed (HTTP ${resp.status}).`);
  }
  return data as T;
}

export const get = <T>(path: string) => api<T>('GET', path);
export const post = <T>(path: string, body?: unknown) => api<T>('POST', path, body ?? {});
export const put = <T>(path: string, body: unknown) => api<T>('PUT', path, body);
export const del = <T>(path: string) => api<T>('DELETE', path);

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// ---- API shapes ----

export interface User {
  id: number; email: string; name: string; is_admin: boolean; disabled: boolean; created_at: number; roles: string[]; scope: string[];
  // From /api/v1/auth/me: whether a password is set, how this session was made, and what it may do.
  has_password?: boolean; via?: string; scopes?: string[];
}

// ---- OAuth, OpenID Connect and scopes ----
export interface ScopeInfo { name: string; label: string }
export interface ScopeCatalog { permission: ScopeInfo[]; identity: ScopeInfo[]; mine: string[] }
export interface UserIdentity { id: number; user_id: number; provider: string; subject: string; email: string; created_at: number }
export interface UserConsent { client_id: string; client_name: string; scopes: string[]; created_at: number }
export interface IdentityProvider {
  id: string; label: string; issuer: string; client_id: string; client_secret?: string; scopes?: string[]; enabled: boolean; has_secret?: boolean;
}
export interface OAuthClient {
  id: number; client_id: string; name: string; confidential: boolean; redirect_uris: string[]; grants: string[];
  scopes: string[]; domains: string[]; enabled: boolean; dynamic?: boolean; created_at: number; updated_at: number;
}
export interface StaticFile { path: string; body: string }

export interface Upstream { host: string; port: number; weight: number; backup: boolean; max_fails: number | null; fail_timeout_s: number | null }
export interface Header { direction: 'request' | 'response'; name: string; value: string }
export interface Location { match: string; forward_scheme: string; forward_host: string; forward_port: number; advanced_config: string; headers: Header[] }
export interface ApplyResult { generation: number; status: string; error?: string }
// Typed nginx options. A missing field is "not set here": a host then follows
// the server-wide value, and an unset server-wide value leaves nginx's own.
export interface NginxOptions {
  max_body_mb?: number | null; connect_timeout_s?: number | null; read_timeout_s?: number | null; client_timeout_s?: number | null;
  buffering?: boolean | null; gzip?: boolean | null; gzip_min_bytes?: number | null; cache_minutes?: number | null;
  cache_skip_logged_in?: boolean | null; lb_method?: string | null; upstream_keepalive?: number | null;
  rate_limit_rps?: number | null; rate_limit_burst?: number | null; security_headers?: boolean | null;
  tls_profile?: string | null; hide_version?: boolean | null; cache_epoch?: number;
  real_ip_from?: string[] | null; real_ip_header?: string | null;
  bots?: BotOptions | null;
}

// A proxy host's bot protection (per host only). Zero or empty means the default or off.
export interface BotOptions {
  categories?: Record<string, '' | 'block' | 'limit'>; limit_per_minute?: number; limit_burst?: number; robots_txt?: boolean;
  verify_crawlers?: boolean; block_probes?: boolean;
  auto_ban?: boolean; ban_minutes?: number; ban_probes?: number; ban_not_found?: number; ban_limited?: number;
  country_mode?: '' | 'allow' | 'block'; countries?: string[];
  challenge?: '' | 'all' | 'paths'; challenge_paths?: string[]; challenge_hours?: number; challenge_bits?: number;
}

// The groups a User-Agent is sorted into, in the order nginx checks them.
export const botCategories: { key: string; label: string; hint: string }[] = [
  { key: 'empty', label: 'No User-Agent', hint: 'Requests that do not say what they are. Browsers always do.' },
  { key: 'scanner', label: 'Vulnerability scanners', hint: 'sqlmap, Nikto, Nuclei, WPScan, ZGrab and similar.' },
  { key: 'ai', label: 'AI crawlers and assistants', hint: 'GPTBot, ClaudeBot, CCBot, PerplexityBot, Bytespider, Meta and others.' },
  { key: 'seo', label: 'SEO crawlers', hint: 'Ahrefs, Semrush, Majestic, DotBot and similar.' },
  { key: 'search', label: 'Search engines', hint: 'Google, Bing, DuckDuckGo, Yandex, Baidu, Apple. Blocking them removes the site from search results.' },
  { key: 'social', label: 'Link previews', hint: 'Facebook, X, LinkedIn, Slack, Discord, WhatsApp, Telegram: the cards shown when someone shares a link.' },
  { key: 'tool', label: 'Scripts and HTTP libraries', hint: 'curl, wget, python-requests, Go, Java, axios. Also API clients and monitoring: block with care.' },
  { key: 'other', label: 'Other bots', hint: 'Anything else that calls itself a bot, crawler or spider.' },
];

export interface CrawlerStatus { name: string; label: string; networks: number; updated?: string; checked?: string; error?: string }
export interface BotStatus {
  available: boolean; analytics?: boolean;
  status?: { active: boolean; crawlers: CrawlerStatus[]; countries: { wanted: string[]; database: boolean; networks: number; built?: string; error?: string }; bans: number };
}
export interface Ban { addr: string; reason: string; host_id?: number; since: string; until: string }

// Drops the fields left empty in a form, so they are stored as "not set".
export function cleanOptions(o: NginxOptions): NginxOptions {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(o)) {
    if (v !== null && v !== undefined && v !== '' && k !== 'cache_epoch' && !(Array.isArray(v) && !v.length)) out[k] = v;
  }
  return out as NginxOptions;
}

export interface ProxyHost {
  id: number; enabled: boolean; domains: string[]; forward_scheme: 'http' | 'https'; upstreams: Upstream[];
  certificate_id: number | null; access_list_id: number | null; ssl_forced: boolean; http2: boolean; hsts: boolean;
  hsts_subdomains: boolean; websockets: boolean; block_exploits: boolean; caching: boolean; analytics: boolean;
  file_log: boolean; error_pages: boolean; intercept_errors: boolean; mode: 'proxy' | 'static'; static_fallback: boolean; files: StaticFile[]; advanced_config: string; locations: Location[]; headers: Header[]; options: NginxOptions;
  created_at?: number; updated_at?: number; apply?: ApplyResult | null;
}

export interface Certificate {
  id: number; name: string; source: string; domains: string[]; email: string; directory: string; challenge: string;
  dns_credential_id: number | null; key_type: string; status: string; not_before: number | null; not_after: number | null;
  renew_after: number | null; last_error: string | null; fingerprint: string | null; failures: number; created_at: number;
}
export interface ACMECA { id: number; name: string; label: string; directory_url: string; eab_kid?: string; has_eab: boolean; ca_cert?: string; builtin: boolean }
export interface PluginField { name: string; label: string; help?: string; secret?: boolean; required?: boolean }
export interface DNSPlugin { type: string; label: string; description?: string; source: string; fields: PluginField[] }
export interface DNSCredential { id: number; name: string; provider: string }

export interface NginxStatus {
  running: boolean; generation?: number; live_generation?: number; in_sync: boolean; held_generation?: number; skipped?: { kind: 'proxy' | 'redirect' | 'dead'; id: number; error: string }[]; error?: string; time: number;
  connections?: { active: number; accepts: number; handled: number; requests: number; reading: number; writing: number; waiting: number };
}
export interface Revision { id: number; content_hash: string; status: string; error: string | null; created_by: number | null; created_at: number }
export interface LogFile { name: string; size: number; modified: number }

export interface Summary {
  requests: number; bytes: number; errors_4xx: number; errors_5xx: number; error_rate: number; unique_clients: number;
  page_views: number; visitors: number; bot_requests: number;
  p50_us: number | null; p95_us: number | null; p99_us: number | null;
}
export interface Series { metric: string; step_seconds: number; points: { t: number; v: number | null }[] }
export interface StatusBreakdown {
  step_seconds: number; by_status: { status: number; count: number }[];
  over_time: { t: number; '1xx': number; '2xx': number; '3xx': number; '4xx': number; '5xx': number }[];
}
export interface Latency {
  step_seconds: number;
  total: Record<'p50_us' | 'p90_us' | 'p95_us' | 'p99_us', number | null>;
  upstream: Record<'p50_us' | 'p90_us' | 'p95_us' | 'p99_us', number | null>;
  over_time: { t: number; p50_us: number | null; p90_us: number | null; p95_us: number | null; p99_us: number | null }[];
}
export interface TopRow { key: string | null; label?: string | null; requests: number; page_views?: number; visitors?: number; bytes: number; p95_us: number | null }
export interface RequestRow {
  ts: string; host_id: number; host: string | null; client_ip: string | null; method: string | null; path: string | null;
  query: string | null; protocol: string | null; status: number; bytes_sent: number | null; request_time_us: number | null;
  upstream_time_us: number | null; upstream_status: number | null; upstream_addr: string | null; referer: string | null;
  user_agent: string | null; request_id: string;
  browser?: string | null; os?: string | null; device?: string | null; country?: string | null; city?: string | null;
  as_org?: string | null; is_bot?: boolean | null;
}

// Visitor analytics settings (admin, per server).
export interface VisitorSettings {
  geo_source: '' | 'dbip' | 'maxmind' | 'files'; geo_city: boolean; maxmind_account_id?: string; maxmind_license_key?: string;
  location_file?: string; asn_file?: string; shorten_ips: boolean; has_maxmind_license_key?: boolean;
}
export interface GeoStatus { state: 'off' | 'downloading' | 'ready' | 'error'; location?: string; asn?: string; built?: string; checked?: string; error?: string }
export interface IngestStats {
  ingest: { datagrams_received: number; dropped_recv: number; dropped_parse: number; parse_errors: number; truncated: number };
  writer: { rows_appended: number; rows_lost: number; rows_out_of_range: number; flush_errors: number; last_flush_ms: number; rows_per_second: number };
}

// ---- phase 5 objects ----

export interface Applied<T> { item: T; apply: ApplyResult | null }
// True when nginx took the change (or nginx management is off).
export const applyOK = (a: ApplyResult | null | undefined) => !a || a.status === 'applied' || a.status === 'unchanged';

export interface RedirectionHost {
  id: number; enabled: boolean; domains: string[]; forward_scheme: 'auto' | 'http' | 'https'; forward_domain: string;
  http_code: number; preserve_path: boolean; certificate_id: number | null; ssl_forced: boolean; advanced_config: string;
}
export interface DeadHost { id: number; enabled: boolean; domains: string[]; certificate_id: number | null }
export interface Stream { id: number; enabled: boolean; listen_port: number; tcp: boolean; udp: boolean; forward_host: string; forward_port: number }
export interface AccessRule { action: 'allow' | 'deny'; cidr: string }
export interface AccessUser { username: string; password?: string }
export interface AccessList { id: number; name: string; satisfy_any: boolean; pass_auth_upstream: boolean; rules: AccessRule[]; users: AccessUser[]; used_by: number }
export interface ErrorPage { code: number; body: string; updated_at: number }

// ---- GraphQL (analytics) ----

// gql runs a query against /api/graphql. GraphQL reports failures in the
// body, so the first error becomes an ApiError like any other failed call.
export interface HostRef { id: number; domains: string[]; enabled: boolean }

export async function gql<T>(query: string, variables: Record<string, unknown> = {}): Promise<T> {
  return (await gqlNodes<T>(query, variables, '')).data;
}

// What a node said when several were asked.
export interface NodeReport { id: string; name: string; ok: boolean; error?: string }

// gqlNodes asks the given cluster nodes ("" for this node only, otherwise a
// comma-separated list of node ids) and returns the combined data with the
// report on the nodes.
export async function gqlNodes<T>(query: string, variables: Record<string, unknown>, nodes: string): Promise<{ data: T; nodes: NodeReport[] }> {
  const path = '/api/graphql' + (nodes ? `?nodes=${encodeURIComponent(nodes)}` : '');
  const res = await api<{ data: T | null; errors?: { message: string }[]; extensions?: { nodes?: NodeReport[] } }>('POST', path, { query, variables });
  if (res.errors?.length) throw new ApiError(400, res.errors[0].message);
  if (res.data === null) throw new ApiError(502, 'None of the selected nodes answered.');
  return { data: res.data as T, nodes: res.extensions?.nodes ?? [] };
}

// ---- cluster ----

export interface ClusterNode {
  id: string; name: string; url?: string; joined_at?: number; self: boolean; issues_certificates?: boolean; reachable: boolean; error?: string;
  last_seen?: number; software?: string; config_version?: number; config_from?: string; config_at?: number; in_sync?: boolean; behind?: number;
  clock_offset_seconds?: number; uptime_seconds?: number; software_mismatch?: boolean;
  node?: { nginx?: NginxStatus; analytics?: boolean; rows_appended?: number; rows_per_second?: number; rows_lost?: number };
}
export interface ClusterStatus { enabled: boolean; self?: string; config_version?: number; nodes: ClusterNode[]; suggested_url?: string }

// ---- time ranges for analytics ----

export interface TimeRange { key: string; label: string; long: string; seconds: number }
const allRanges: TimeRange[] = [
  { key: '-15m', label: '15 min', long: 'Last 15 minutes', seconds: 900 },
  { key: '-1h', label: '1 hour', long: 'Last hour', seconds: 3600 },
  { key: '-6h', label: '6 hours', long: 'Last 6 hours', seconds: 21600 },
  { key: '-24h', label: '24 hours', long: 'Last 24 hours', seconds: 86400 },
  { key: '-72h', label: '3 days', long: 'Last 3 days', seconds: 259200 },
  { key: '-168h', label: '7 days', long: 'Last 7 days', seconds: 604800 },
  { key: '-720h', label: '30 days', long: 'Last 30 days', seconds: 2592000 },
  { key: '-2160h', label: '90 days', long: 'Last 90 days', seconds: 7776000 },
];

// The ranges on offer follow how long analytics data is kept: nothing longer
// than the retention, and the retention itself as the longest choice.
export function timeRanges(retentionHours: number): TimeRange[] {
  const keep = retentionHours * 3600;
  const out = allRanges.filter((r) => r.seconds <= keep);
  if (!out.length || out[out.length - 1].seconds < keep) {
    const days = retentionHours / 24;
    const text = retentionHours % 24 === 0 ? `${days} day${days === 1 ? '' : 's'}` : `${retentionHours} hours`;
    out.push({ key: `-${retentionHours}h`, label: text, long: `Everything kept (${text})`, seconds: keep });
  }
  return out;
}

export async function retentionHours(): Promise<number> {
  try {
    return (await get<{ analytics_retention_hours: number }>('/api/v1/settings')).analytics_retention_hours;
  } catch {
    return 72;
  }
}
