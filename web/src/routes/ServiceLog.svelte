<script lang="ts">
  // Administrators: ngmym's own recent log, the MCP service's lines included.
  // The nginx log files are on the nginx service page.
  import { get, errorText } from '../lib/api';

  interface Line { seq: number; time: string; level: string; source: string; msg: string; attrs?: Record<string, string> }
  interface Result { lines: Line[]; last: number; first: number }

  let lines = $state<Line[]>([]);
  let first = $state(0);
  let level = $state('');
  let source = $state('');
  let text = $state('');
  let follow = $state(true);
  let error = $state('');
  let last = 0;

  const params = (after = 0) => {
    const p = new URLSearchParams({ limit: '1000' });
    if (level) p.set('level', level);
    if (source) p.set('source', source);
    if (text.trim()) p.set('q', text.trim());
    if (after) p.set('after', String(after));
    return p.toString();
  };
  async function reload() {
    try {
      const r = await get<Result>('/api/v1/system/log?' + params());
      lines = r.lines;
      last = r.last;
      first = r.first;
      error = '';
    } catch (e) {
      error = errorText(e);
    }
  }
  async function more() {
    try {
      const r = await get<Result>('/api/v1/system/log?' + params(last));
      if (r.lines.length) lines = [...lines, ...r.lines].slice(-2000);
      last = r.last;
      first = r.first;
    } catch {
      /* the next tick tries again */
    }
  }
  // Any filter change loads afresh.
  $effect(() => {
    level; source; text;
    reload();
  });
  $effect(() => {
    if (!follow) return;
    const t = setInterval(more, 3000);
    return () => clearInterval(t);
  });
  const shown = $derived([...lines].reverse());
  const time = (iso: string) => new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const attrText = (a?: Record<string, string>) => (a ? Object.entries(a).map(([k, v]) => `${k}=${v}`).join('  ') : '');
</script>

<div class="spread"><h1>Service log</h1></div>
{#if error}<div class="notice error" role="alert">{error}</div>{/if}

<div class="card stack">
  <p class="hint" style="margin:0">ngmym's own recent log, newest first: applies, certificates, sign-in and OAuth problems, bot protection, and the MCP
    service's lines (source mcp). It keeps the last 5,000 lines in memory; the system journal has everything (<span class="mono">journalctl -u ngmym</span>).
    Values of fields that look like secrets are never kept. The nginx log files are on the <a href="#/nginx">nginx service</a> page.</p>
  <div class="row">
    <select bind:value={level} aria-label="Level" style="width:auto">
      <option value="">All levels</option><option value="info">Info and above</option><option value="warn">Warnings and errors</option><option value="error">Errors</option>
    </select>
    <select bind:value={source} aria-label="Source" style="width:auto">
      <option value="">All sources</option><option value="ngmym">ngmym</option><option value="mcp">MCP service</option>
    </select>
    <input type="search" bind:value={text} placeholder="Search" aria-label="Search" style="flex:1;min-width:160px" />
    <label class="check"><input type="checkbox" bind:checked={follow} /> Follow</label>
    <a class="button-link" href={'/api/v1/system/log?format=text&limit=5000&' + params().replace(/(^|&)limit=\d+/, '')} download="ngmym.log">Download</a>
  </div>
</div>

<div class="card flush">
  {#if shown.length}
    <div class="table-wrap">
      <table class="log">
        <thead><tr><th>Time</th><th>Level</th><th>Source</th><th>Message</th></tr></thead>
        <tbody>
          {#each shown as l (l.seq)}
            <tr class={l.level.toLowerCase()}>
              <td class="nowrap mono">{time(l.time)}</td>
              <td><span class="lvl">{l.level}</span></td>
              <td>{l.source}</td>
              <td><span class="msg">{l.msg}</span>{#if l.attrs}<div class="attrs mono">{attrText(l.attrs)}</div>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <div class="empty">Nothing{level || source || text ? ' matches' : ' logged yet'}.</div>
  {/if}
</div>

<style>
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .log td { vertical-align: top; font-size: 12.5px; }
  .attrs { color: var(--text-2); font-size: 11.5px; word-break: break-all; margin-top: 2px; }
  .lvl { font-size: 11px; font-weight: 650; }
  tr.warn .lvl { color: var(--status-warning); }
  tr.error .lvl { color: var(--status-critical); }
  tr.debug td { opacity: 0.7; }
  a.button-link { padding: 6px 12px; border: 1px solid var(--border); border-radius: 7px; text-decoration: none; font-weight: 550; }
  .nowrap { white-space: nowrap; }
</style>
