<script lang="ts">
  import { get, gql, gqlNodes, errorText, timeRanges, retentionHours, type NodeReport, type RequestRow, type HostRef } from '../lib/api';
  import { cluster, nodesParam } from '../lib/state.svelte';
  import NodePicker from '../components/NodePicker.svelte';
  import { bytes, micros, countryName } from '../lib/format';

  let range = $state('-1h');
  let ranges = $state(timeRanges(72));
  retentionHours().then((h) => (ranges = timeRanges(h)));
  let hostId = $state(0);
  let statusClass = $state('');
  let pathPrefix = $state('');
  let rows = $state<(RequestRow & { node?: string })[]>([]);
  let nodeProblems = $state<NodeReport[]>([]);
  let multi = $state(false);
  let next = $state('');
  let error = $state('');
  let loading = $state(false);
  let open = $state<string | null>(null);
  let hosts = $state<HostRef[]>([]);

  // From the analytics API: it needs only the analytics role and respects the account's domains.
  // (Asked of the selected nodes: the host list is the same on all, and this node may record no analytics.)
  gqlNodes<{ hosts: HostRef[] }>('{ hosts { id domains enabled } }', {}, nodesParam()).then((d) => (hosts = d.data.hosts)).catch(() => {});

  const query = $derived.by(() => {
    const q = new URLSearchParams({ from: range, limit: '100' });
    const nodes = nodesParam();
    if (nodes) q.set('nodes', nodes);
    if (hostId) q.set('host_id', String(hostId));
    if (statusClass) q.set('status_class', statusClass);
    if (pathPrefix) q.set('path_prefix', pathPrefix);
    return q.toString();
  });

  // Answers can arrive out of order while filters change: only the latest counts.
  let seq = 0;
  async function load(more: boolean) {
    const mine = ++seq;
    loading = true;
    try {
      const page = await get<{ rows: (RequestRow & { node?: string })[]; next?: string; nodes?: NodeReport[] }>(`/api/analytics/requests?${query}${more && next ? `&before=${encodeURIComponent(next)}` : ''}`);
      if (mine !== seq) return;
      rows = more ? [...rows, ...page.rows] : page.rows;
      next = page.next ?? '';
      nodeProblems = (page.nodes ?? []).filter((n) => !n.ok);
      multi = (page.nodes ?? []).length > 1;
      error = '';
    } catch (e) {
      error = errorText(e);
    } finally {
      if (mine === seq) loading = false;
    }
  }

  // A short pause, so typing a path does not send a request per key.
  $effect(() => {
    void query;
    const t = setTimeout(() => load(false), 200);
    return () => clearTimeout(t);
  });

  const tone = (s: number) => (s >= 500 ? 'bad' : s >= 400 ? 'warn' : s >= 300 ? '' : 'good');
  const today = new Date().toDateString();
  const time = (ts: string) => (new Date(ts).toDateString() === today ? '' : new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ' ') + new Date(ts).toLocaleTimeString(undefined, { hour12: false }) + '.' + String(new Date(ts).getMilliseconds()).padStart(3, '0');
</script>

<div class="spread">
  <h1>Requests</h1>
  <button onclick={() => load(false)} disabled={loading}>Refresh</button>
</div>

{#if cluster.status.enabled && cluster.status.nodes.length > 1}
  <div class="card row wrap" style="padding:10px 12px"><NodePicker /></div>
  {#if nodeProblems.length}
    <div class="notice warn" role="status">Not included: {nodeProblems.map((n) => `${n.name} (${n.error ?? 'no answer'})`).join(', ')}.</div>
  {/if}
{/if}

<div class="card row wrap" style="padding:10px 12px">
  <select bind:value={range} aria-label="Time range" style="width:auto">
    {#each ranges as r}<option value={r.key}>{r.long}</option>{/each}
  </select>
  <select bind:value={hostId} aria-label="Host" style="width:auto">
    <option value={0}>All hosts</option>
    {#each hosts as h}<option value={h.id}>{h.domains[0]}</option>{/each}
  </select>
  <select bind:value={statusClass} aria-label="Status class" style="width:auto">
    <option value="">Any status</option><option value="2">2xx</option><option value="3">3xx</option><option value="4">4xx</option><option value="5">5xx</option>
  </select>
  <input type="text" placeholder="Path starts with..." bind:value={pathPrefix} style="width:220px" aria-label="Path prefix" />
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}

<div class="card flush">
  {#if rows.length}
    <div class="table-wrap">
      <table>
        <thead><tr><th>Time</th>{#if multi}<th>Node</th>{/if}<th>Status</th><th>Method</th><th>Host and path</th><th>Client</th><th class="right">Time taken</th><th class="right">Size</th></tr></thead>
        <tbody>
          {#each rows as r ((r.node ?? '') + r.ts + r.request_id)}
            <tr class="click" tabindex="0" aria-expanded={open === r.request_id} onclick={() => (open = open === r.request_id ? null : r.request_id)}
              onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open = open === r.request_id ? null : r.request_id; } }}>
              <td class="num nowrap">{time(r.ts)}</td>
              {#if multi}<td class="nowrap">{r.node}</td>{/if}
              <td><span class="badge {tone(r.status)}">{r.status}</span></td>
              <td class="mono">{r.method ?? '-'}</td>
              <td class="pathcell"><span class="mono path" title={(r.host ?? '') + (r.path ?? '')}><span class="muted">{r.host}</span>{r.path}{r.query ? '?' + r.query : ''}</span></td>
              <td class="nowrap"><span class="mono">{r.client_ip ?? '-'}</span>{#if r.country}<span class="muted" title={countryName(r.country)}> {r.country}</span>{/if}{#if r.is_bot}<span class="badge small-badge">bot</span>{/if}</td>
              <td class="right num nowrap">{micros(r.request_time_us)}</td>
              <td class="right num nowrap">{bytes(r.bytes_sent)}</td>
            </tr>
            {#if open === r.request_id}
              <tr class="detail"><td colspan={multi ? 8 : 7}>
                <dl>
                  <dt>When</dt><dd>{new Date(r.ts).toLocaleString()}</dd>
                  <dt>Protocol</dt><dd>{r.protocol ?? '-'}</dd>
                  <dt>Upstream</dt><dd class="mono">{r.upstream_addr ?? 'none'}{r.upstream_status ? `, status ${r.upstream_status}` : ''}{r.upstream_time_us != null ? `, ${micros(r.upstream_time_us)}` : ''}</dd>
                  <dt>Referer</dt><dd class="mono">{r.referer ?? '-'}</dd>
                  <dt>User agent</dt><dd class="mono">{r.user_agent ?? '-'}</dd>
                  {#if r.browser || r.device}<dt>Visitor</dt><dd>{[r.browser, r.os, r.device].filter(Boolean).join(', ')}{r.is_bot ? ' (automated)' : ''}</dd>{/if}
                  {#if r.country || r.as_org}<dt>Location</dt><dd>{[r.city, r.country ? countryName(r.country) : null].filter(Boolean).join(', ') || '-'}{r.as_org ? `, network ${r.as_org}` : ''}</dd>{/if}
                  <dt>Request ID</dt><dd class="mono">{r.request_id}</dd>
                </dl>
              </td></tr>
            {/if}
          {/each}
        </tbody>
      </table>
    </div>
    {#if next}
      <div class="more"><button onclick={() => load(true)} disabled={loading}>Load older requests</button></div>
    {/if}
  {:else}
    <div class="empty">{loading ? 'Loading...' : 'No requests match.'}</div>
  {/if}
</div>

<style>
  .small-badge { margin-left: 6px; font-size: 11px; padding: 0 5px; }
  tr.click { cursor: pointer; }
  .pathcell { max-width: 0; width: 45%; }
  .path { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  tr.detail > td { background: var(--surface-2); }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0; font-size: 13px; }
  dt { color: var(--text-2); font-weight: 550; }
  dd { margin: 0; word-break: break-all; }
  .more { padding: 12px; text-align: center; border-top: 1px solid var(--border); }
</style>
