<script lang="ts">
  import { get, post, errorText, type NginxStatus, type Revision, type LogFile } from '../lib/api';
  import { auth, can, toast } from '../lib/state.svelte';
  import { num, bytes, dateTime, relative } from '../lib/format';
  import Modal from '../components/Modal.svelte';

  const admin = $derived(!!auth.user?.is_admin);

  // ---- live status over server-sent events ----
  let status = $state<NginxStatus | null>(null);
  let live = $state(false);
  let rate = $state<number | null>(null);
  let last: { requests: number; time: number } | null = null;

  function onStatus(s: NginxStatus) {
    // stub_status counts requests since nginx started; the difference
    // between two samples is the current rate.
    if (s.connections && last && s.time > last.time && s.connections.requests >= last.requests) {
      rate = (s.connections.requests - last.requests) / (s.time - last.time);
    } else if (!s.connections) {
      rate = null;
    }
    last = s.connections ? { requests: s.connections.requests, time: s.time } : null;
    status = s;
  }

  $effect(() => {
    const es = new EventSource('/api/v1/nginx/status/stream');
    es.onopen = () => (live = true);
    es.onmessage = (e) => onStatus(JSON.parse(e.data));
    es.onerror = () => (live = false); // the browser reconnects on its own
    return () => es.close();
  });

  // ---- service control ----
  let acting = $state('');
  let actionError = $state('');

  const actions = [
    { key: 'reload', label: 'Reload', confirm: '' },
    { key: 'restart', label: 'Restart', confirm: 'Restart nginx? Open connections are dropped, including this page for a moment.' },
    { key: 'stop', label: 'Stop', confirm: 'Stop nginx? Every site it serves goes offline, and so does this admin interface, which nginx serves too. To start it again you will need the server itself: sudo systemctl start nginx' },
    { key: 'start', label: 'Start', confirm: '' },
  ];

  async function act(a: (typeof actions)[number]) {
    if (a.confirm && !confirm(a.confirm)) return;
    acting = a.key;
    actionError = '';
    try {
      const res = await post<{ status: NginxStatus }>(`/api/v1/nginx/${a.key}`);
      onStatus(res.status);
      toast(`nginx: ${a.label.toLowerCase()} done.`);
    } catch (err) {
      actionError = errorText(err);
    } finally {
      acting = '';
      loadRevisions();
    }
  }

  // ---- configuration history ----
  let revisions = $state<Revision[]>([]);
  let revError = $state<Revision | null>(null);

  async function loadRevisions() {
    try {
      revisions = await get<Revision[]>('/api/v1/nginx/revisions');
    } catch {
      /* shown elsewhere */
    }
  }
  loadRevisions();

  async function applyNow() {
    acting = 'apply';
    actionError = '';
    try {
      const res = await post<{ status: string; error?: string; generation: number }>('/api/v1/nginx/apply');
      if (res.status === 'applied' || res.status === 'unchanged') toast(res.status === 'unchanged' ? 'nginx already matches the saved configuration.' : `Generation ${res.generation} applied.`);
      else actionError = res.error ?? res.status;
    } catch (err) {
      actionError = errorText(err);
    } finally {
      acting = '';
      loadRevisions();
    }
  }

  async function rollback(r: Revision) {
    if (!confirm(`Make nginx serve generation ${r.id} again? Saved hosts are not changed, so the next save or apply brings the current settings back.`)) return;
    try {
      const res = await post<{ status: string; error?: string }>(`/api/v1/nginx/revisions/${r.id}/rollback`);
      if (res.status === 'applied') toast(`nginx now serves generation ${r.id}.`);
      else toast(res.error ?? res.status, 'error');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    loadRevisions();
  }

  const revMeta: Record<string, { tone: string; label: string }> = {
    applied: { tone: 'good', label: 'Applied' },
    failed_test: { tone: 'bad', label: 'Rejected by nginx' },
    failed_reload: { tone: 'bad', label: 'Failed to load' },
    rolled_back: { tone: '', label: 'Rolled back' },
  };

  // ---- logs ----
  let logs = $state<LogFile[]>([]);
  let logsError = $state('');
  let viewing = $state<{ name: string; text: string } | null>(null);

  async function loadLogs() {
    try {
      logs = await get<LogFile[]>('/api/v1/nginx/logs');
      logsError = '';
    } catch (err) {
      logsError = errorText(err);
    }
  }
  $effect(() => {
    if (admin) loadLogs();
  });

  async function view(f: LogFile) {
    try {
      const resp = await fetch(`/api/v1/nginx/logs/${encodeURIComponent(f.name)}?tail=65536&inline=1`, { credentials: 'same-origin' });
      if (!resp.ok) throw new Error((await resp.json()).error ?? `HTTP ${resp.status}`);
      viewing = { name: f.name, text: (await resp.text()) || '(empty)' };
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }
</script>

<div class="spread">
  <h1>nginx</h1>
  <span class="badge {live ? 'good' : 'warn'}">{live ? 'Live' : 'Reconnecting'}</span>
</div>

<div class="grid2">
  <section class="card">
    <header class="spread">
      <h2>Service</h2>
      {#if status}
        <span class="badge {status.running ? 'good' : 'bad'}">{status.running ? 'Running' : 'Stopped'}</span>
      {/if}
    </header>
    {#if status}
      <dl>
        <dt>Configuration</dt>
        <dd>
          {#if !status.running}<span class="muted">not serving</span>
          {:else if status.in_sync}generation {status.generation}, in sync
          {:else}<span class="badge warn">serving generation {status.generation}, but {status.live_generation} is on disk</span>{/if}
        </dd>
        <dt>Requests per second</dt><dd class="num">{rate == null ? '-' : rate.toFixed(rate < 10 ? 1 : 0)}</dd>
        <dt>Open connections</dt><dd class="num">{num(status.connections?.active)}
          {#if status.connections}<span class="muted">({status.connections.reading} reading, {status.connections.writing} writing, {status.connections.waiting} idle)</span>{/if}</dd>
        <dt>Requests since start</dt><dd class="num">{num(status.connections?.requests)}</dd>
      </dl>
      {#if !status.running && status.error}<p class="muted" style="font-size:12.5px;margin-top:8px">{status.error}</p>{/if}
    {:else}
      <div class="empty">Waiting for status...</div>
    {/if}
    {#if admin}
      <div class="row wrap" style="margin-top:14px">
        {#each actions as a}
          <button class:danger={a.key === 'stop'} disabled={!!acting || (a.key === 'start' ? status?.running : !status?.running)} onclick={() => act(a)}>
            {acting === a.key ? `${a.label}...` : a.label}
          </button>
        {/each}
      </div>
      <p class="hint" style="margin-top:8px">Reload applies configuration without dropping connections. Restart and stop interrupt traffic.</p>
    {/if}
    {#if actionError}<div class="notice error" role="alert" style="margin-top:12px"><pre style="margin:0">{actionError}</pre></div>{/if}
  </section>

  <section class="card flush">
    <header class="spread">
      <div><h2>Log files</h2></div>
      {#if admin}<button class="small" onclick={loadLogs}>Refresh</button>{/if}
    </header>
    {#if !admin}
      <div class="empty">Only administrators can read the nginx logs.</div>
    {:else if logsError}
      <div class="empty">{logsError}</div>
    {:else if logs.length}
      <div class="table-wrap">
        <table>
          <thead><tr><th>File</th><th class="right">Size</th><th>Last written</th><th></th></tr></thead>
          <tbody>
            {#each logs as f (f.name)}
              <tr>
                <td class="mono">{f.name}</td>
                <td class="right num nowrap">{bytes(f.size)}</td>
                <td class="nowrap muted">{relative(f.modified)}</td>
                <td class="actions">
                  {#if !f.name.endsWith('.gz')}<button class="small" onclick={() => view(f)}>View end</button>{/if}
                  <a class="dl" href={`/api/v1/nginx/logs/${encodeURIComponent(f.name)}`} download={f.name}>Download</a>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <div class="empty">No log files found.</div>
    {/if}
  </section>
</div>

<section class="card flush">
  <header class="spread">
    <div><h2>Configuration history</h2><p class="muted">Each change renders a new generation. nginx tests it before it goes live.</p></div>
    {#if can.configWrite}<button onclick={applyNow} disabled={!!acting}>{acting === 'apply' ? 'Applying...' : 'Apply saved configuration'}</button>{/if}
  </header>
  {#if status?.skipped?.length}
    <div class="notice warn" role="status" style="margin:12px 16px">
      nginx refuses {status.skipped.length === 1 ? 'one host' : `${status.skipped.length} hosts`}; the rest of the configuration is live without {status.skipped.length === 1 ? 'it' : 'them'}.
      {#each status.skipped as k}<pre>{k.kind} host {k.id}: {k.error}</pre>{/each}
    </div>
  {/if}
  {#if status?.held_generation}
    <div class="notice warn" role="status" style="margin:12px 16px">
      nginx is held at generation {status.held_generation} after a rollback. Changes are saved but do not go live, and a restart
      or certificate renewal will not bring the newer configuration back. "Apply saved configuration" ends the hold and goes live with what is saved.
    </div>
  {/if}
  {#if revisions.length}
    <div class="table-wrap">
      <table>
        <thead><tr><th>Generation</th><th>Result</th><th>When</th><th></th></tr></thead>
        <tbody>
          {#each revisions as r (r.id)}
            <tr>
              <td class="num">{r.id}{#if status?.generation === r.id}<span class="badge good" style="margin-left:8px">Serving</span>{/if}</td>
              <td>
                <span class="badge {revMeta[r.status]?.tone ?? ''}">{revMeta[r.status]?.label ?? r.status}</span>
                {#if r.error}<button class="link" style="font-size:12px;margin-left:8px" onclick={() => (revError = r)}>Show error</button>{/if}
              </td>
              <td class="nowrap">{dateTime(r.created_at)}</td>
              <td class="actions">
                {#if can.configWrite && can.everywhere && r.status !== 'failed_test' && status?.generation !== r.id}<button class="small" onclick={() => rollback(r)}>Roll back to this</button>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <div class="empty">No changes have been applied yet.</div>
  {/if}
</section>

{#if viewing}
  <Modal title={`End of ${viewing.name}`} wide onclose={() => (viewing = null)}>
    <pre class="log">{viewing.text}</pre>
  </Modal>
{/if}

{#if revError}
  <Modal title={`Generation ${revError.id}`} wide onclose={() => (revError = null)}>
    <p class="dim">nginx kept serving the previous configuration.</p>
    <div class="notice error"><pre style="margin:0">{revError.error}</pre></div>
  </Modal>
{/if}

<style>
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 8px 20px; margin: 0; }
  dt { color: var(--text-2); }
  dd { margin: 0; font-weight: 550; }
  dd .muted { font-weight: 400; }
  .dl { font-size: 12.5px; font-weight: 550; }
  .log { margin: 0; font-family: var(--mono); font-size: 12px; white-space: pre-wrap; word-break: break-all; }
</style>
