<script lang="ts">
  import { get, gql, gqlNodes, errorText, timeRanges, retentionHours, type NodeReport, type Summary, type Series, type StatusBreakdown, type Latency, type TopRow, type HostRef, type IngestStats, botCategories } from '../lib/api';
  import { num, short, bytes, micros, percent, countryName } from '../lib/format';
  import Chart from '../components/Chart.svelte';
  import { route, cluster, nodesParam, auth } from '../lib/state.svelte';
  import NodePicker from '../components/NodePicker.svelte';

  let ranges = $state(timeRanges(72));
  retentionHours().then((h) => (ranges = timeRanges(h)));
  const dims = [
    { key: 'path', label: 'Paths' },
    { key: 'host', label: 'Hostnames' },
    { key: 'client_ip', label: 'Clients' },
    { key: 'user_agent', label: 'User agents' },
    { key: 'referer', label: 'Referers' },
    { key: 'upstream_addr', label: 'Upstreams' },
    { key: 'browser', label: 'Browsers' },
    { key: 'browser_version', label: 'Browser versions' },
    { key: 'os', label: 'Operating systems' },
    { key: 'device', label: 'Devices' },
    { key: 'country', label: 'Countries' },
    { key: 'region', label: 'Regions' },
    { key: 'city', label: 'Cities' },
    { key: 'asn', label: 'Networks' },
    { key: 'source', label: 'Traffic sources' },
    { key: 'ref_domain', label: 'Referring sites' },
    { key: 'utm_source', label: 'Campaign sources' },
    { key: 'utm_campaign', label: 'Campaigns' },
    { key: 'lang', label: 'Languages' },
    { key: 'blocked', label: 'Stopped by bot protection' },
  ];

  // Visitor fields a click on a row filters by: column -> GraphQL filter field.
  const matchFields: Record<string, string> = {
    browser: 'browser', os: 'os', device: 'device', country: 'country', asn: 'asn', ref_domain: 'refDomain',
    source: 'source', utm_source: 'utmSource', utm_campaign: 'utmCampaign', lang: 'lang', blocked: 'blocked',
  };
  const matchLabels: Record<string, string> = {
    browser: 'browser', os: 'system', device: 'device', country: 'country', asn: 'network', ref_domain: 'from',
    source: 'source', utm_source: 'campaign source', utm_campaign: 'campaign', lang: 'language', blocked: 'stopped',
  };
  let who = $state<'' | 'humans' | 'bots'>('');
  let matches = $state<Record<string, string>>({});
  let geoSource = $state('');
  get<{ geo_source?: string }>('/api/v1/settings').then((s) => (geoSource = s.geo_source ?? '')).catch(() => {});

  // Filters live in one row above everything they affect.
  let range = $state('-1h');
  let hostId = $state(Number(route.query.get('host_id')) || 0);
  let statusClass = $state('');
  let pathPrefix = $state('');
  let dim = $state('path');
  let refresh = $state(true);

  let hosts = $state<HostRef[]>([]);
  let summary = $state<Summary | null>(null);
  let requests = $state<Series | null>(null);
  let errors = $state<Series | null>(null);
  let status = $state<StatusBreakdown | null>(null);
  let latency = $state<Latency | null>(null);
  let top = $state<TopRow[]>([]);
  let byHost = $state<TopRow[]>([]);
  let allHosts = $state(false);
  let ingest = $state<IngestStats | null>(null);
  let error = $state('');
  let loading = $state(true);
  let seq = 0;

  // The filter as GraphQL variables; changing any part reloads every panel.
  const filter = $derived.by(() => {
    const f: Record<string, unknown> = { from: range };
    if (hostId) f.hostId = hostId;
    if (statusClass) f.statusClass = Number(statusClass);
    if (pathPrefix) f.pathPrefix = pathPrefix;
    if (who) f.traffic = who.toUpperCase();
    for (const [col, v] of Object.entries(matches)) f[matchFields[col]] = col === 'asn' ? Number(v) : v;
    return f;
  });

  // The visitor panels count page views, by people unless bots were picked.
  const visitorFilter = $derived({ ...filter, pageViews: true, traffic: who ? who.toUpperCase() : 'HUMANS' });
  const botFilter = $derived({ ...filter, traffic: 'BOTS' });

  // The share of each proxy host is always of all hosts, also while one is
  // selected: the filter without its host.
  const filterAllHosts = $derived.by(() => {
    const { hostId: _, ...rest } = filter;
    return rest;
  });

  // Every panel in one request.
  const DASHBOARD = `query Dashboard($f: Filter, $all: Filter, $dim: Dimension!) {
    summary(filter: $f) { requests bytes errors4xx errors5xx errorRate uniqueClients pageViews visitors botRequests p50Us p95Us p99Us }
    requests: timeseries(filter: $f, metric: REQUESTS) { stepSeconds points { t v } }
    errors: timeseries(filter: $f, metric: ERRORS) { stepSeconds points { t v } }
    status(filter: $f) { stepSeconds byStatus { status count } overTime { t c1xx c2xx c3xx c4xx c5xx } }
    latency(filter: $f) { stepSeconds total { p50Us p90Us p95Us p99Us } upstream { p50Us p90Us p95Us p99Us } overTime { t p50Us p90Us p95Us p99Us } }
    top(filter: $f, dimension: $dim, limit: 10) { key label requests pageViews visitors bytes p95Us }
    byHost: top(filter: $all, dimension: PROXY_HOST, limit: 100) { key requests bytes p95Us }
    ingest { datagramsReceived droppedReceive droppedParse parseErrors truncated rowsAppended rowsLost rowsOutOfRange flushErrors lastFlushMs rowsPerSecond }
  }`;

  type Q = { p50Us: number | null; p90Us: number | null; p95Us: number | null; p99Us: number | null };
  interface DashboardData {
    summary: { requests: number; bytes: number; errors4xx: number; errors5xx: number; errorRate: number; uniqueClients: number; pageViews: number; visitors: number; botRequests: number; p50Us: number | null; p95Us: number | null; p99Us: number | null };
    requests: { stepSeconds: number; points: { t: number; v: number | null }[] };
    errors: { stepSeconds: number; points: { t: number; v: number | null }[] };
    status: { stepSeconds: number; byStatus: { status: number; count: number }[]; overTime: { t: number; c1xx: number; c2xx: number; c3xx: number; c4xx: number; c5xx: number }[] };
    latency: { stepSeconds: number; total: Q; upstream: Q; overTime: ({ t: number } & Q)[] };
    top: { key: string | null; label: string | null; requests: number; pageViews: number; visitors: number; bytes: number; p95Us: number | null }[];
    byHost: { key: string | null; requests: number; bytes: number; p95Us: number | null }[];
    ingest: { datagramsReceived: number; droppedReceive: number; droppedParse: number; parseErrors: number; truncated: number; rowsAppended: number; rowsLost: number; rowsOutOfRange: number; flushErrors: number; lastFlushMs: number; rowsPerSecond: number };
  }

  const quantiles = (q: Q) => ({ p50_us: q.p50Us, p90_us: q.p90Us, p95_us: q.p95Us, p99_us: q.p99Us });

  // Nodes that were asked and did not answer.
  let nodeProblems = $state<NodeReport[]>([]);
  let combined = $state(0);

  async function load(f: Record<string, unknown>, all: Record<string, unknown>, d: string, nodes: string) {
    const mine = ++seq;
    try {
      const res = await gqlNodes<DashboardData>(DASHBOARD, { f, all, dim: d.toUpperCase() }, nodes);
      if (mine !== seq) return; // a newer request superseded this one
      const data = res.data;
      nodeProblems = res.nodes.filter((n) => !n.ok);
      combined = res.nodes.filter((n) => n.ok).length;
      const sm = data.summary;
      summary = { requests: sm.requests, bytes: sm.bytes, errors_4xx: sm.errors4xx, errors_5xx: sm.errors5xx, error_rate: sm.errorRate,
        unique_clients: sm.uniqueClients, page_views: sm.pageViews, visitors: sm.visitors, bot_requests: sm.botRequests, p50_us: sm.p50Us, p95_us: sm.p95Us, p99_us: sm.p99Us };
      requests = { metric: 'requests', step_seconds: data.requests.stepSeconds, points: data.requests.points };
      errors = { metric: 'errors', step_seconds: data.errors.stepSeconds, points: data.errors.points };
      status = { step_seconds: data.status.stepSeconds, by_status: data.status.byStatus,
        over_time: data.status.overTime.map((b) => ({ t: b.t, '1xx': b.c1xx, '2xx': b.c2xx, '3xx': b.c3xx, '4xx': b.c4xx, '5xx': b.c5xx })) };
      latency = { step_seconds: data.latency.stepSeconds, total: quantiles(data.latency.total), upstream: quantiles(data.latency.upstream),
        over_time: data.latency.overTime.map((b) => ({ t: b.t, ...quantiles(b) })) };
      top = data.top.map((t) => ({ key: t.key, label: t.label, requests: t.requests, page_views: t.pageViews, visitors: t.visitors, bytes: t.bytes, p95_us: t.p95Us }));
      byHost = data.byHost.map((t) => ({ key: t.key, requests: t.requests, bytes: t.bytes, p95_us: t.p95Us }));
      const ig = data.ingest;
      ingest = {
        ingest: { datagrams_received: ig.datagramsReceived, dropped_recv: ig.droppedReceive, dropped_parse: ig.droppedParse, parse_errors: ig.parseErrors, truncated: ig.truncated },
        writer: { rows_appended: ig.rowsAppended, rows_lost: ig.rowsLost, rows_out_of_range: ig.rowsOutOfRange, flush_errors: ig.flushErrors, last_flush_ms: ig.lastFlushMs, rows_per_second: ig.rowsPerSecond },
      };
      error = '';
    } catch (err) {
      if (mine === seq) error = errorText(err);
    } finally {
      if (mine === seq) loading = false;
    }
  }

  // From the analytics API: it needs only the analytics role and respects the account's domains.
  // (Asked of the selected nodes: the host list is the same on all, and this node may record no analytics.)
  gqlNodes<{ hosts: HostRef[] }>('{ hosts { id domains enabled } }', {}, nodesParam()).then((d) => (hosts = d.data.hosts)).catch(() => {});

  $effect(() => {
    const f = filter;
    const all = filterAllHosts;
    const d = dim;
    const nodes = nodesParam();
    loading = true;
    load(f, all, d, nodes);
    if (!refresh) return;
    const timer = setInterval(() => load(f, all, d, nodes), 10_000);
    return () => clearInterval(timer);
  });

  // ---- visitors: who the people (or bots) are and where they come from ----
  type VRow = { key: string | null; label: string | null; requests: number; pageViews: number; visitors: number };
  interface VisitorData {
    vs: { pageViews: number; visitors: number };
    countries: VRow[]; devices: VRow[]; browsers: VRow[]; oses: VRow[]; sources: VRow[]; referrers: VRow[];
    campaigns: VRow[]; langs: VRow[]; networks: VRow[]; bots: VRow[]; blocked: VRow[];
    visits: { visits: number; bounces: number; pageViews: number; durationS: number };
    entries: VisitRow[]; exits: VisitRow[];
  }
  type VisitRow = { key: string | null; visits: number; bounces: number; pageViews: number; durationS: number };
  const VISITORS = `query Visitors($v: Filter, $b: Filter, $a: Filter) {
    vs: summary(filter: $v) { pageViews visitors }
    countries: top(filter: $v, dimension: COUNTRY, limit: 10, orderBy: VISITORS) { key label requests pageViews visitors }
    devices: top(filter: $v, dimension: DEVICE, limit: 6, orderBy: VISITORS) { key label requests pageViews visitors }
    browsers: top(filter: $v, dimension: BROWSER, limit: 8, orderBy: VISITORS) { key label requests pageViews visitors }
    oses: top(filter: $v, dimension: OS, limit: 8, orderBy: VISITORS) { key label requests pageViews visitors }
    sources: top(filter: $v, dimension: SOURCE, limit: 8, orderBy: VISITORS) { key label requests pageViews visitors }
    referrers: top(filter: $v, dimension: REF_DOMAIN, limit: 11, orderBy: VISITORS) { key label requests pageViews visitors }
    campaigns: top(filter: $v, dimension: UTM_CAMPAIGN, limit: 9, orderBy: VISITORS) { key label requests pageViews visitors }
    langs: top(filter: $v, dimension: LANG, limit: 8, orderBy: VISITORS) { key label requests pageViews visitors }
    networks: top(filter: $v, dimension: ASN, limit: 9, orderBy: VISITORS) { key label requests pageViews visitors }
    bots: top(filter: $b, dimension: BROWSER, limit: 8) { key label requests pageViews visitors }
    blocked: top(filter: $a, dimension: BLOCKED, limit: 11) { key label requests pageViews visitors }
    visits(filter: $v) { visits bounces pageViews durationS }
    entries: visitTop(filter: $v, by: ENTRY_PAGE, limit: 8) { key visits bounces pageViews durationS }
    exits: visitTop(filter: $v, by: EXIT_PAGE, limit: 8) { key visits bounces pageViews durationS }
  }`;
  // A visit's length in words: "45 s", "3 min 20 s", "1 h 5 min".
  function length(seconds: number): string {
    if (seconds > 0 && seconds < 1) return 'under 1 s';
    const s = Math.round(seconds);
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min${s % 60 ? ` ${s % 60} s` : ''}`;
    return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
  }
  const ratio = (a: number, b: number) => (b ? a / b : 0);
  let vdata = $state<VisitorData | null>(null);
  let vseq = 0;
  async function loadVisitors(v: Record<string, unknown>, b: Record<string, unknown>, a: Record<string, unknown>, nodes: string) {
    const mine = ++vseq;
    try {
      const res = await gqlNodes<VisitorData>(VISITORS, { v, b, a }, nodes);
      if (mine === vseq) vdata = res.data;
    } catch {
      // The main panels report errors.
    }
  }
  $effect(() => {
    const v = visitorFilter;
    const b = botFilter;
    const a = filter;
    const nodes = nodesParam();
    loadVisitors(v, b, a, nodes);
    if (!refresh) return;
    const timer = setInterval(() => loadVisitors(v, b, a, nodes), 10_000);
    return () => clearInterval(timer);
  });
  const known = (rows: VRow[] | undefined) => (rows ?? []).filter((r) => r.key !== null);
  // Why bot protection stopped requests (the "blocked" column).
  const blockedNames: Record<string, string> = {
    banned: 'Banned address', fake_crawler: 'Fake crawler', country: 'Country rule', probe: 'Probe path', challenge: 'Shown the challenge',
  };
  function blockedName(key: string): string {
    if (key.startsWith('bot:')) return 'Bot type: ' + (botCategories.find((c) => c.key === key.slice(4))?.label ?? key.slice(4));
    return blockedNames[key] ?? key;
  }
  const deviceNames: Record<string, string> = { desktop: 'Desktop', mobile: 'Mobile', tablet: 'Tablet', tv: 'TV', bot: 'Automated', other: 'Other' };
  const sourceNames: Record<string, string> = { direct: 'Direct (no referrer)', internal: 'Within the site', search: 'Search engines', social: 'Social media', email: 'Email', website: 'Other websites' };
  const langNames = (() => {
    try { return new Intl.DisplayNames(undefined, { type: 'language' }); } catch { return null; }
  })();
  function nameOf(col: string, r: VRow): string {
    if (r.key === null) return '(unknown)';
    switch (col) {
      case 'country': return countryName(r.key);
      case 'device': return deviceNames[r.key] ?? r.key;
      case 'source': return sourceNames[r.key] ?? r.key;
      case 'lang': try { return langNames?.of(r.key) ?? r.key; } catch { return r.key; }
      case 'asn': return r.label ? `${r.label} (AS${r.key})` : `AS${r.key}`;
      case 'blocked': return blockedName(r.key);
    }
    return r.key;
  }
  function pick(col: string, key: string | null) {
    if (key === null || !(col in matchFields)) return;
    matches = { ...matches, [col]: key };
  }
  function unpick(col: string) {
    const { [col]: _, ...rest } = matches;
    matches = rest;
  }

  // The server returns only buckets that saw traffic. Charts need every
  // bucket of the selected range: an idle bucket is zero requests (and no
  // latency sample), not a straight line between its busy neighbors.
  function buckets(step: number): number[] {
    const now = Math.floor(Date.now() / 1000);
    const out: number[] = [];
    // Never further back than data is kept: older buckets would be drawn as
    // zero traffic, when in truth nothing is known about them.
    const span = Math.min(ranges.find((r) => r.key === range)?.seconds ?? 3600, ranges[ranges.length - 1].seconds);
    // Guard against a step from the previous range while a new one loads.
    if (span / step > 5000) return out;
    for (let t = Math.floor((now - span) / step) * step; t <= now; t += step) out.push(t);
    return out;
  }

  const traffic = $derived.by(() => {
    if (!requests || !requests.points.length) return null;
    const total = new Map(requests.points.map((p) => [p.t, p.v ?? 0]));
    const errs = new Map(errors?.points.map((p) => [p.t, p.v ?? 0]));
    const times = buckets(requests.step_seconds);
    return { times, total: times.map((t) => total.get(t) ?? 0), failed: times.map((t) => errs.get(t) ?? 0) };
  });

  const timing = $derived.by(() => {
    if (!latency || !latency.over_time.length) return null;
    const by = new Map(latency.over_time.map((p) => [p.t, p]));
    const times = buckets(latency.step_seconds);
    const pick = (k: 'p50_us' | 'p95_us' | 'p99_us') => times.map((t) => by.get(t)?.[k] ?? null);
    return { times, p50: pick('p50_us'), p95: pick('p95_us'), p99: pick('p99_us') };
  });

  const classes = $derived.by(() => {
    const sum = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
    for (const b of status?.over_time ?? []) {
      sum['2xx'] += b['2xx'] + b['1xx'];
      sum['3xx'] += b['3xx'];
      sum['4xx'] += b['4xx'];
      sum['5xx'] += b['5xx'];
    }
    const total = sum['2xx'] + sum['3xx'] + sum['4xx'] + sum['5xx'];
    return { sum, total };
  });
  const classMeta = [
    { key: '2xx', label: 'Success', tone: 'good', color: 'var(--status-good)' },
    { key: '3xx', label: 'Redirect', tone: '', color: 'var(--status-neutral)' },
    { key: '4xx', label: 'Client error', tone: 'warn', color: 'var(--status-warning)' },
    { key: '5xx', label: 'Server error', tone: 'bad', color: 'var(--status-critical)' },
  ] as const;

  const dropped = $derived(ingest ? ingest.ingest.dropped_recv + ingest.ingest.dropped_parse + ingest.writer.rows_lost : 0);
  const hostLabel = (h: HostRef) => h.domains[0] + (h.domains.length > 1 ? ` +${h.domains.length - 1}` : '');
  const topMax = $derived(Math.max(1, ...top.map((t) => t.requests)));

  // Each proxy host's share of the requests in view.
  const hostTotal = $derived(byHost.reduce((n, r) => n + r.requests, 0));
  const hostMax = $derived(Math.max(1, ...byHost.map((r) => r.requests)));
  const hostRows = $derived(allHosts ? byHost : byHost.slice(0, 8));
  function hostName(key: string | null): string {
    const id = Number(key);
    if (!id) return 'Redirection and 404 hosts';
    const h = hosts.find((x) => x.id === id);
    return h ? hostLabel(h) : `Host ${id} (deleted)`;
  }

  function drill(row: TopRow) {
    if (dim === 'path' && row.key) pathPrefix = row.key;
    else pick(dim, row.key);
  }
</script>

<div class="spread">
  <h1>Analytics</h1>
  <label class="check"><input type="checkbox" bind:checked={refresh} /> Refresh every 10 s</label>
</div>

{#if cluster.status.enabled && cluster.status.nodes.length > 1}
  <div class="card row wrap" style="padding:10px 12px">
    <NodePicker />
    {#if combined > 1}<span class="hint">Combined from {combined} nodes: counts are added up; response-time percentiles are averaged by each node's traffic, and a visitor seen by two nodes counts twice.</span>{/if}
  </div>
  {#if nodeProblems.length}
    <div class="notice warn" role="status">
      Not included: {nodeProblems.map((n) => `${n.name} (${n.error ?? 'no answer'})`).join(', ')}. The numbers below are from the other selected nodes only.
    </div>
  {/if}
{/if}

<div class="card filters row wrap">
  <div class="seg" role="group" aria-label="Time range">
    {#each ranges as r}
      <button class:on={range === r.key} aria-pressed={range === r.key} onclick={() => (range = r.key)}>{r.label}</button>
    {/each}
  </div>
  <select bind:value={hostId} aria-label="Host" style="width:auto">
    <option value={0}>All hosts</option>
    {#each hosts as h}<option value={h.id}>{hostLabel(h)}</option>{/each}
  </select>
  <select bind:value={statusClass} aria-label="Status class" style="width:auto">
    <option value="">Any status</option>
    <option value="2">2xx</option><option value="3">3xx</option><option value="4">4xx</option><option value="5">5xx</option>
  </select>
  <div class="seg" role="group" aria-label="Traffic">
    <button class:on={who === ''} aria-pressed={who === ''} onclick={() => (who = '')}>All traffic</button>
    <button class:on={who === 'humans'} aria-pressed={who === 'humans'} onclick={() => (who = 'humans')} title="Neither a bot by its user agent nor from a hosting or cloud network">People</button>
    <button class:on={who === 'bots'} aria-pressed={who === 'bots'} onclick={() => (who = 'bots')}>Bots</button>
  </div>
  {#if pathPrefix}
    <span class="tag">path starts with {pathPrefix}</span>
    <button class="small" onclick={() => (pathPrefix = '')}>Clear path filter</button>
  {/if}
  {#each Object.entries(matches) as [col, v] (col)}
    <span class="tag">{matchLabels[col]}: {nameOf(col, { key: v, label: null, requests: 0, pageViews: 0, visitors: 0 })}
      <button class="link untag" aria-label="Remove this filter" onclick={() => unpick(col)}>×</button></span>
  {/each}
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}
{#if dropped > 0}
  <div class="notice warn">
    {num(dropped)} log lines were dropped since ngmym started, so the numbers below undercount.
    This happens when traffic bursts exceed the socket buffer. Run <code>ngmym doctor</code> on the server to see the limits.
  </div>
{/if}
{#if ingest && ingest.ingest.truncated > 0}
  <div class="notice">{num(ingest.ingest.truncated)} log lines arrived damaged and could not be read; those requests are not counted.</div>
{/if}

<div class="tiles">
  <div class="card tile"><div class="label">Requests</div><div class="value num">{short(summary?.requests)}</div>
    <div class="sub num">{num(summary?.requests)} total</div></div>
  <div class="card tile"><div class="label">Server errors (5xx)</div><div class="value num">{summary ? percent(summary.error_rate) : '-'}</div>
    <div class="sub num">{num(summary?.errors_5xx)} of {short(summary?.requests)}</div></div>
  <div class="card tile"><div class="label">Latency, 95th percentile</div><div class="value num">{micros(summary?.p95_us)}</div>
    <div class="sub num">median {micros(summary?.p50_us)}, 99th {micros(summary?.p99_us)}</div></div>
  <div class="card tile"><div class="label">Data sent</div><div class="value num">{bytes(summary?.bytes)}</div>
    <div class="sub num">about {short(summary?.unique_clients)} distinct clients</div></div>
  <div class="card tile"><div class="label">Visitors{who === 'bots' ? ' (bots)' : ''}</div><div class="value num">{short(vdata?.vs.visitors)}</div>
    <div class="sub num">{num(vdata?.vs.pageViews)} page views{#if who === '' && summary?.requests}; {percent(summary.bot_requests / summary.requests)} of requests from bots{/if}</div></div>
</div>

<section class="card flush">
  <header class="spread">
    <div class="row" style="align-items:baseline;gap:8px"><h2>Traffic by proxy host</h2><p class="muted">share of requests{statusClass ? `, ${statusClass}xx only` : ''}{pathPrefix ? ', this path only' : ''}</p></div>
    {#if hostId}<button class="small" onclick={() => (hostId = 0)}>Show all hosts</button>{/if}
  </header>
  {#if byHost.length}
    <div class="table-wrap">
      <table>
        <thead><tr><th>Proxy host</th><th class="right">Share</th><th class="right">Requests</th><th class="right">Data</th><th class="right">95th</th></tr></thead>
        <tbody>
          {#each hostRows as row (row.key)}
            <tr class:picked={hostId !== 0 && Number(row.key) === hostId}>
              <td class="keycell">
                <!-- The bar encodes magnitude; the percentage beside it states it. -->
                <div class="bar" style="width:{(row.requests / hostMax) * 100}%"></div>
                {#if Number(row.key)}
                  <button class="link key" title="Show only this host" onclick={() => (hostId = Number(row.key))}>{hostName(row.key)}</button>
                {:else}
                  <span class="key">{hostName(row.key)}</span>
                {/if}
              </td>
              <td class="right num nowrap share">{percent(row.requests / hostTotal)}</td>
              <td class="right num nowrap">{num(row.requests)}</td>
              <td class="right num nowrap">{bytes(row.bytes)}</td>
              <td class="right num nowrap">{micros(row.p95_us)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if byHost.length > 8}
      <p class="more"><button class="link" onclick={() => (allHosts = !allHosts)}>{allHosts ? 'Show the top 8' : `Show all ${byHost.length} hosts`}</button></p>
    {/if}
  {:else}<div class="empty">{loading ? 'Loading...' : 'No requests in this range.'}</div>{/if}
</section>

<div class="grid2">
  <section class="card">
    <header><h2>Requests</h2><p class="muted">per {requests ? stepLabel(requests.step_seconds) : 'interval'}</p></header>
    {#if traffic}
      <Chart times={traffic.times} format={short}
        series={[{ label: 'All requests', slot: 1, values: traffic.total }, { label: 'Server errors (5xx)', slot: 2, values: traffic.failed }]} />
    {:else}<div class="empty">{loading ? 'Loading...' : 'No requests in this range.'}</div>{/if}
  </section>

  <section class="card">
    <header><h2>Response time</h2><p class="muted">percentiles per {latency ? stepLabel(latency.step_seconds) : 'interval'}</p></header>
    {#if latency && timing}
      <Chart times={timing.times} format={micros}
        series={[
          { label: 'Median', slot: 1, values: timing.p50 },
          { label: '95th', slot: 2, values: timing.p95 },
          { label: '99th', slot: 3, values: timing.p99 },
        ]} />
      <p class="muted foot num">Upstream alone: median {micros(latency.upstream.p50_us)}, 95th {micros(latency.upstream.p95_us)}</p>
    {:else}<div class="empty">{loading ? 'Loading...' : 'No requests in this range.'}</div>{/if}
  </section>
</div>

<div class="grid2">
  <section class="card">
    <header><h2>Status codes</h2></header>
    {#if classes.total}
      <!-- One stacked bar with a 2px gap between segments; every segment is
           named and counted in the list below, so color is never alone. -->
      <div class="stackbar" role="img" aria-label="Share of responses by status class">
        {#each classMeta as c}
          {#if classes.sum[c.key]}
            <div style="flex:{classes.sum[c.key]};background:{c.color}" title="{c.key}: {num(classes.sum[c.key])}"></div>
          {/if}
        {/each}
      </div>
      <table class="plain">
        <tbody>
          {#each classMeta as c}
            <tr>
              <td><span class="badge {c.tone}">{c.key} {c.label}</span></td>
              <td class="right num">{num(classes.sum[c.key])}</td>
              <td class="right num muted">{percent(classes.sum[c.key] / classes.total)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      <p class="muted foot">Most frequent:
        {#each (status?.by_status ?? []).slice(0, 6) as s, i}{i ? ', ' : ' '}<span class="num">{s.status} ({short(s.count)})</span>{/each}
      </p>
    {:else}<div class="empty">{loading ? 'Loading...' : 'No requests in this range.'}</div>{/if}
  </section>

  <section class="card flush">
    <header class="spread">
      <h2>Top</h2>
      <select bind:value={dim} aria-label="Dimension" style="width:auto">
        {#each dims as d}<option value={d.key}>{d.label}</option>{/each}
      </select>
    </header>
    {#if top.length}
      <div class="table-wrap">
        <table>
          <thead><tr><th>{dims.find((d) => d.key === dim)?.label}</th><th class="right">Requests</th><th class="right">Data</th><th class="right">95th</th></tr></thead>
          <tbody>
            {#each top as row}
              <tr>
                <td class="keycell">
                  <!-- The bar encodes magnitude; the number beside it states it. -->
                  <div class="bar" style="width:{(row.requests / topMax) * 100}%"></div>
                  {#if dim === 'path' && row.key}
                    <button class="link mono key" title="Filter by this path" onclick={() => drill(row)}>{row.key}</button>
                  {:else if dim in matchFields && row.key}
                    <button class="link key" title="Show only this" onclick={() => drill(row)}>{nameOf(dim, { key: row.key, label: row.label ?? null, requests: 0, pageViews: 0, visitors: 0 })}</button>
                  {:else}
                    <span class="mono key" title={row.key ?? ''}>{row.key ? nameOf(dim, { key: row.key, label: row.label ?? null, requests: 0, pageViews: 0, visitors: 0 }) : '(none)'}</span>
                  {/if}
                </td>
                <td class="right num nowrap">{num(row.requests)}</td>
                <td class="right num nowrap">{bytes(row.bytes)}</td>
                <td class="right num nowrap">{micros(row.p95_us)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}<div class="empty">{loading ? 'Loading...' : 'Nothing to show.'}</div>{/if}
  </section>
</div>

{#snippet panel(title: string, col: string, rows: VRow[] | undefined, note = '', hideUnknown = false)}
  {@const list = hideUnknown ? known(rows) : (rows ?? [])}
  {@const perRequest = col === 'bot' || col === 'blocked'}
  {@const max = Math.max(1, ...list.map((r) => (perRequest ? r.requests : r.visitors)))}
  <section class="card flush">
    <header class="spread"><h2>{title}</h2>{#if note}<p class="muted">{note}</p>{/if}</header>
    {#if list.length}
      <div class="table-wrap">
        <table>
          <thead><tr><th class="keyhead" title={title}>{title}</th><th class="right nowrap">Visitors</th><th class="right nowrap">{perRequest ? 'Requests' : 'Views'}</th></tr></thead>
          <tbody>
            {#each list as row (row.key)}
              <tr>
                <td class="keycell">
                  <div class="bar" style="width:{((perRequest ? row.requests : row.visitors) / max) * 100}%"></div>
                  {#if col in matchFields && row.key !== null && !(col in matches)}
                    <button class="link key" title="Show only this" onclick={() => pick(col, row.key)}>{nameOf(col, row)}</button>
                  {:else}
                    <span class="key">{col === 'bot' ? (row.key ?? '(unknown)') : nameOf(col, row)}</span>
                  {/if}
                </td>
                <td class="right num nowrap">{short(row.visitors)}</td>
                <td class="right num nowrap">{num(perRequest ? row.requests : row.pageViews)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}<div class="empty">{loading ? 'Loading...' : 'Nothing to show.'}</div>{/if}
  </section>
{/snippet}

{#snippet visitPanel(title: string, rows: VisitRow[], entry: boolean)}
  {@const max = Math.max(1, ...rows.map((r) => r.visits))}
  <section class="card flush">
    <header class="spread"><h2>{title}</h2><p class="muted">{entry ? 'where visits start' : 'where visits end'}</p></header>
    {#if rows.length}
      <div class="table-wrap">
        <table>
          <thead><tr><th>Page</th><th class="right nowrap">Visits</th><th class="right nowrap">{entry ? 'Bounce' : 'Pages'}</th></tr></thead>
          <tbody>
            {#each rows as row (row.key)}
              <tr>
                <td class="keycell">
                  <div class="bar" style="width:{(row.visits / max) * 100}%"></div>
                  <span class="mono key" title={row.key ?? ''}>{row.key ?? '(unknown)'}</span>
                </td>
                <td class="right num nowrap">{num(row.visits)}</td>
                <td class="right num nowrap">{entry ? percent(ratio(row.bounces, row.visits)) : ratio(row.pageViews, row.visits).toFixed(1)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}<div class="empty">{loading ? 'Loading...' : 'Nothing to show.'}</div>{/if}
  </section>
{/snippet}

{#if vdata}
  <div class="spread vhead">
    <div class="row" style="align-items:baseline;gap:8px">
      <h2>Visitors</h2>
      <p class="muted">page views {who === 'bots' ? 'by bots' : 'by people'}; visitors are counted per day, without cookies</p>
    </div>
    {#if geoSource === 'dbip'}<p class="muted attribution"><a href="https://db-ip.com" target="_blank" rel="noreferrer">IP geolocation by DB-IP</a></p>{/if}
  </div>
  {#if vdata.visits}
    {@const vs = vdata.visits}
    <div class="tiles">
      <div class="card tile"><div class="label">Visits</div><div class="value num">{short(vs.visits)}</div>
        <div class="sub">page views less than 30 min apart</div></div>
      <div class="card tile"><div class="label">Pages per visit</div><div class="value num">{ratio(vs.pageViews, vs.visits).toFixed(1)}</div>
        <div class="sub num">{num(vs.pageViews)} page views</div></div>
      <div class="card tile"><div class="label">Bounce rate</div><div class="value num">{percent(ratio(vs.bounces, vs.visits))}</div>
        <div class="sub num">{num(vs.bounces)} visits of one page</div></div>
      <div class="card tile"><div class="label">Average visit</div><div class="value num">{length(ratio(vs.durationS, vs.visits - vs.bounces))}</div>
        <div class="sub">visits of more than one page</div></div>
    </div>
  {/if}
  <div class="grid2">
    {#if geoSource}
      {@render panel('Countries', 'country', vdata.countries)}
    {:else}
      <section class="card"><header><h2>Countries</h2></header>
        <div class="empty">Locations are not looked up yet.{#if auth.user?.is_admin} Choose an IP database under <a href="#/settings">Settings</a>, Visitor analytics.{/if}</div></section>
    {/if}
    {@render panel('Devices', 'device', vdata.devices)}
    {@render panel('Browsers', 'browser', vdata.browsers)}
    {@render panel('Operating systems', 'os', vdata.oses)}
    {@render panel('Traffic sources', 'source', vdata.sources)}
    {@render panel('Referring sites', 'ref_domain', vdata.referrers, 'other sites only', true)}
    {#if known(vdata.campaigns).length}{@render panel('Campaigns', 'utm_campaign', vdata.campaigns, 'utm_campaign tag', true)}{/if}
    {@render panel('Languages', 'lang', vdata.langs, 'the browser\'s first choice', true)}
    {#if geoSource && known(vdata.networks).length}{@render panel('Networks', 'asn', vdata.networks, 'internet provider or host', true)}{/if}
    {@render visitPanel('Entry pages', vdata.entries, true)}
    {@render visitPanel('Exit pages', vdata.exits, false)}
    {#if who !== 'bots'}{@render panel('Bots and scripts', 'bot', vdata.bots, 'requests, all kinds')}{/if}
    {#if known(vdata.blocked).length}{@render panel('Stopped by bot protection', 'blocked', vdata.blocked, 'requests, why', true)}{/if}
  </div>
{/if}

<script lang="ts" module>
  function stepLabel(seconds: number): string {
    if (seconds < 60) return `${seconds} s`;
    if (seconds < 3600) return `${seconds / 60} min`;
    return `${seconds / 3600} h`;
  }
</script>

<style>
  .filters { padding: 10px 12px; }
  .seg { display: inline-flex; border: 1px solid var(--border-strong); border-radius: 6px; overflow: hidden; }
  .seg button { border: 0; border-radius: 0; border-right: 1px solid var(--border-strong); font-weight: 500; }
  .seg button:last-child { border-right: 0; }
  .seg button.on { background: var(--accent-soft); font-weight: 650; }
  @media (max-width: 480px) {
    .seg { width: 100%; }
    .seg button { flex: 1; padding: 6px 4px; font-size: 12.5px; }
  }
  .tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 16px; }
  .tile .label { font-size: 12.5px; color: var(--text-2); font-weight: 550; }
  .tile .value { font-size: 28px; font-weight: 650; letter-spacing: -0.02em; margin: 2px 0; }
  .tile .sub { font-size: 12.5px; color: var(--muted); }
  section > header { display: flex; align-items: baseline; gap: 8px; }
  .foot { margin-top: 10px; font-size: 12.5px; }
  .stackbar { display: flex; gap: 2px; height: 14px; margin-bottom: 12px; }
  .stackbar > div { min-width: 3px; border-radius: 3px; }
  table.plain td { padding: 6px 0; }
  .keycell { position: relative; max-width: 0; width: 100%; }
  .keyhead { max-width: 0; width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .keycell .bar { position: absolute; left: 8px; top: 5px; bottom: 5px; background: color-mix(in srgb, var(--series-1) 16%, transparent); border-radius: 0 4px 4px 0; pointer-events: none; }
  .share { font-weight: 650; }
  tr.picked > td { background: var(--accent-soft); }
  .more { margin: 0; padding: 8px 16px; border-top: 1px solid var(--border); font-size: 13px; }
  .vhead { margin-top: 8px; }
  .vhead h2 { margin: 0; font-size: 17px; }
  .attribution { font-size: 12px; margin: 0; }
  .untag { margin-left: 4px; padding: 0 2px; text-decoration: none; }
  .key { position: relative; display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: left; max-width: 100%; }
</style>
