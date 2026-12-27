<script lang="ts">
  import { get, post, put, del, errorText, cleanOptions, type NginxOptions, type NginxStatus, type ProxyHost, type Certificate, type ApplyResult, type Header, type Location, type AccessList, type BotOptions } from '../lib/api';
  import { auth, can, features, cluster, toast } from '../lib/state.svelte';
  import Modal from '../components/Modal.svelte';
  import { relative, uncovered } from '../lib/format';
  import OptionsForm from '../components/OptionsForm.svelte';
  import BotForm from '../components/BotForm.svelte';
  import TableHead from '../components/TableHead.svelte';
  import SearchBox from '../components/SearchBox.svelte';
  import { TableView, type Column } from '../lib/table.svelte';

  let hosts = $state<ProxyHost[]>([]);
  let certs = $state<Certificate[]>([]);
  let accessLists = $state<AccessList[]>([]);
  let loading = $state(true);
  let error = $state('');
  let editing = $state<ProxyHost | null>(null);
  let domainsText = $state('');
  let saving = $state(false);
  let formError = $state('');
  let applyError = $state('');
  let showAdvanced = $state(false);
  let showBots = $state(false);
  let defaults = $state<NginxOptions>({});
  let wasCaching = $state(false);
  // Hosts nginx refuses to load; they are left out so the others keep working.
  let refused = $state<Record<number, string>>({});
  let purging = $state(false);

  // The admin interface goes through the same nginx: shown first, read-only.
  interface AdminSiteView {
    published: boolean; fqdn: string; port: number; certificate_id: number | null; open: boolean; allowed: string[]; url?: string;
    protection: { group: string; name: string; detail: string }[];
  }
  let adminSite = $state<AdminSiteView | null>(null);
  let showAdmin = $state(false);
  const adminGroups = $derived.by(() => {
    const out: [string, { name: string; detail: string }[]][] = [];
    for (const p of adminSite?.protection ?? []) {
      let g = out.find(([name]) => name === p.group);
      if (!g) out.push((g = [p.group, []]));
      g[1].push(p);
    }
    return out;
  });

  async function load() {
    get<AdminSiteView>('/api/v1/admin-site').then((a) => (adminSite = a)).catch(() => (adminSite = null));
    try {
      [hosts, certs, accessLists] = await Promise.all([get<ProxyHost[]>('/api/v1/proxy-hosts'), get<Certificate[]>('/api/v1/certificates'), get<AccessList[]>('/api/v1/access-lists')]);
      defaults = await get<NginxOptions>('/api/v1/nginx/options');
      get<NginxStatus>('/api/v1/nginx/status')
        .then((st) => (refused = Object.fromEntries((st.skipped ?? []).filter((k) => k.kind === 'proxy').map((k) => [k.id, k.error]))))
        .catch(() => (refused = {}));
      error = '';
    } catch (e) {
      error = errorText(e);
    } finally {
      loading = false;
    }
  }
  load();

  const blank = (): ProxyHost => ({
    id: 0, enabled: true, domains: [], forward_scheme: 'http',
    upstreams: [{ host: '', port: 80, weight: 1, backup: false, max_fails: null, fail_timeout_s: null }],
    certificate_id: null, access_list_id: null, ssl_forced: false, http2: true, hsts: false, hsts_subdomains: false,
    websockets: false, block_exploits: false, caching: false, analytics: true, file_log: false, error_pages: true, intercept_errors: false,
    mode: 'proxy', static_fallback: true, files: [], advanced_config: '',
    locations: [], headers: [], options: {},
  });

  function edit(h: ProxyHost | null) {
    // A deep copy, so cancelling leaves the list untouched.
    editing = h ? JSON.parse(JSON.stringify(h)) : blank();
    // The backend fields stay in the form while a host serves files, so give them something to bind to.
    if (!editing!.upstreams.length) editing!.upstreams = blank().upstreams;
    editing!.options ??= {};
    editing!.options.bots ??= {};
    wasCaching = !!h?.caching;
    domainsText = editing!.domains.join('\n');
    formError = applyError = '';
    const { bots, ...plain } = h?.options ?? {};
    showAdvanced = !!h && (h.locations.length > 0 || h.headers.length > 0 || h.advanced_config !== '' || h.upstreams.length > 1 || Object.keys(cleanOptions(plain)).length > 0);
    showBots = botRules(bots) > 0;
  }

  // How many kinds of bot protection a host uses, for the toggle's label.
  function botRules(b: BotOptions | null | undefined): number {
    if (!b) return 0;
    return [Object.values(b.categories ?? {}).some(Boolean), b.verify_crawlers, b.block_probes, b.auto_ban,
      !!b.country_mode && !!b.countries?.length, b.challenge === 'all' || (b.challenge === 'paths' && !!b.challenge_paths?.length)].filter(Boolean).length;
  }

  // What happened when nginx was asked to load the change. The host is saved
  // either way; a failed apply leaves nginx on its previous configuration.
  function report(apply: ApplyResult | null | undefined, done: string) {
    if (!apply || apply.status === 'applied' || apply.status === 'unchanged') {
      toast(done);
      return true;
    }
    applyError = apply.error ?? apply.status;
    return false;
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    saving = true;
    formError = applyError = '';
    const { id, created_at, updated_at, apply, ...body } = editing;
    body.domains = domainsText.split(/[\s,]+/).filter(Boolean);
    body.options = cleanOptions(body.options ?? {});
    if (body.mode === 'static') {
      body.upstreams = [];
      body.locations = [];
    } else {
      body.files = [];
    }
    if (!body.access_list_id) body.access_list_id = null;
    if (!body.error_pages) body.intercept_errors = false;
    if (!body.certificate_id) {
      body.certificate_id = null;
      body.ssl_forced = body.hsts = body.hsts_subdomains = false;
    }
    try {
      const saved = id ? await put<ProxyHost>(`/api/v1/proxy-hosts/${id}`, body) : await post<ProxyHost>('/api/v1/proxy-hosts', body);
      await load();
      if (report(saved.apply, id ? 'Host saved and applied.' : 'Host created and applied.')) editing = null;
      else {
        editing = { ...saved, apply: undefined };
        if (!editing.upstreams.length) editing.upstreams = blank().upstreams;
        editing.options ??= {};
        editing.options.bots ??= {};
        wasCaching = saved.caching;
      }
    } catch (err) {
      formError = errorText(err);
    } finally {
      saving = false;
    }
  }

  async function toggle(h: ProxyHost) {
    const { id, created_at, updated_at, apply, ...body } = h;
    try {
      const saved = await put<ProxyHost>(`/api/v1/proxy-hosts/${id}`, { ...body, enabled: !h.enabled });
      const ok = !saved.apply || saved.apply.status === 'applied' || saved.apply.status === 'unchanged';
      toast(ok ? (saved.enabled ? 'Host enabled.' : 'Host disabled.') : `Saved, but not live: ${saved.apply?.error ?? ''}`, ok ? 'ok' : 'error');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  // Purging raises the host's cache epoch on the server; nothing else changes.
  async function purge() {
    if (!editing?.id) return;
    purging = true;
    try {
      const r = await post<{ apply: ApplyResult | null }>(`/api/v1/proxy-hosts/${editing.id}/purge-cache`);
      if (report(r.apply, 'Cache purged.')) load();
    } catch (err) {
      formError = errorText(err);
    } finally {
      purging = false;
    }
  }

  async function remove(h: ProxyHost) {
    if (!confirm(`Delete the proxy host for ${h.domains.join(', ')}? Its traffic history stays in analytics.`)) return;
    try {
      await del(`/api/v1/proxy-hosts/${h.id}`);
      toast('Host deleted.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  const parkedPage = (domain: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${domain}</title>
<style>
  tr.admin-row td { background: var(--surface-2, transparent); }
  .small { font-size: 12px; }
  h3 { margin: 0 0 6px; font-size: 13px; font-weight: 650; }
  dl { display: grid; grid-template-columns: minmax(140px, max-content) 1fr; gap: 4px 14px; margin: 0; }
  dt { font-weight: 550; }
  dd { margin: 0; color: var(--text-2); }
  @media (max-width: 600px) { dl { grid-template-columns: 1fr; } dd { margin-bottom: 6px; } }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 16px/1.5 system-ui, sans-serif; background: #f6f6f3; color: #1c1c1a; }
  main { text-align: center; padding: 2rem; }
  h1 { font-size: 2rem; margin: 0 0 0.5rem; }
  p { margin: 0; color: #55544f; }
  @media (prefers-color-scheme: dark) { body { background: #151514; color: #efeeea; } p { color: #b9b8ae; } }
</style>
</head>
<body>
<main>
  <h1>${domain}</h1>
  <p>This domain is parked.</p>
</main>
</body>
</html>
`;
  function setMode() {
    if (editing && editing.mode === 'static' && !editing.files.length) {
      editing.files = [{ path: 'index.html', body: parkedPage(domainsText.split(/[\s,]+/).filter(Boolean)[0] ?? 'This domain') }];
    }
  }

  const target = (h: ProxyHost) =>
    h.mode === 'static' ? `its own files (${h.files.length})` : h.upstreams.length === 1 ? `${h.forward_scheme}://${h.upstreams[0].host}:${h.upstreams[0].port}` : `${h.upstreams.length} upstreams (${h.forward_scheme})`;
  const certFor = (h: ProxyHost) => certs.find((c) => c.id === h.certificate_id);
  // Domains of the host being edited that its chosen certificate does not name.
  const editingCert = $derived(certs.find((c) => c.id === editing?.certificate_id));
  const notCovered = $derived(editingCert ? uncovered(editingCert.domains, domainsText.split(/[\s,]+/).filter(Boolean)) : []);
  const mismatch = (h: ProxyHost) => { const c = certFor(h); return c ? uncovered(c.domains, h.domains) : []; };
  const usable = $derived(certs.filter((c) => c.status === 'valid' || c.status === 'renewing' || c.id === editing?.certificate_id));

  // An error can land below the visible part of the dialog: bring it into view.
  $effect(() => {
    if (formError || applyError) document.querySelector('#host-form .notice.error')?.scrollIntoView({ block: 'nearest' });
  });

  const newHeader = (): Header => ({ direction: 'request', name: '', value: '' });
  const newLocation = (): Location => ({ match: '', forward_scheme: 'http', forward_host: '', forward_port: 80, advanced_config: '', headers: [] });

  // ---- live state: how each host's most recent requests went ----
  interface Health { host_id: number; sampled: number; down: number; errors_5xx: number; last: number }
  let health = $state<Record<number, Health>>({});
  let healthKnown = $state(false);
  async function loadHealth() {
    try {
      const nodes = cluster.status.enabled && cluster.status.nodes.length > 1 ? '?nodes=all' : '';
      const res = await get<{ hosts: Health[] }>('/api/analytics/host-health' + nodes);
      health = Object.fromEntries(res.hosts.map((h) => [h.host_id, h]));
      healthKnown = true;
    } catch {
      healthKnown = false; // the column says so, and the next round tries again
    }
  }
  $effect(() => {
    if (!can.analytics) return;
    loadHealth();
    const timer = setInterval(() => { if (!document.hidden) loadHealth(); }, 10_000);
    return () => clearInterval(timer);
  });
  // A request answered 502 or 504 means nginx could not reach the backend or
  // got no answer from it. More than half of the recent requests ending that
  // way is amber, more than 95% is red.
  interface Live { tone: string; label: string; title: string; share: number | null }
  function live(h: ProxyHost): Live {
    if (!h.enabled) return { tone: '', label: 'Disabled', title: 'This host is switched off.', share: null };
    if (!h.analytics) return { tone: '', label: 'Not recorded', title: 'Analytics are switched off for this host, so its requests are not seen.', share: null };
    if (!healthKnown) return { tone: '', label: 'Unknown', title: 'The state could not be read just now.', share: null };
    const x = health[h.id];
    if (!x || !x.sampled) return { tone: '', label: 'No traffic', title: 'No requests in the last hour.', share: null };
    const share = x.down / x.sampled;
    const many = `the last ${x.sampled} request${x.sampled === 1 ? '' : 's'}`;
    const what = x.down ? `${x.down} of ${many} got no answer from the backend (502 or 504)` : `The backend answered ${x.sampled === 1 ? 'the last request' : 'all of ' + many}`;
    const other = x.errors_5xx > x.down ? `; ${x.errors_5xx - x.down} other server error${x.errors_5xx - x.down === 1 ? '' : 's'}` : '';
    const title = `${what}${other}. Last request ${relative(x.last)}.`;
    if (share > 0.95) return { tone: 'bad', label: 'Down', title, share };
    if (share > 0.5) return { tone: 'warn', label: 'Failing', title, share };
    return { tone: 'good', label: 'Up', title, share };
  }

  // ---- sorting and search ----
  const view = new TableView();
  const accessName = (h: ProxyHost) => (h.access_list_id ? (accessLists.find((a) => a.id === h.access_list_id)?.name ?? 'restricted') : '');
  const stateText = (h: ProxyHost) => (h.enabled ? 'Enabled' : 'Disabled') + (refused[h.id] ? ' Not live' : '');
  const columns = $derived<Column<ProxyHost>[]>([
    // Sorted ascending, the hosts in the worst shape come first.
    ...(can.analytics ? [{ key: 'live', label: 'Live', class: 'live', sort: (h: ProxyHost) => { const s = live(h).share; return s === null ? null : 1 - s; } }] : []),
    { key: 'domains', label: 'Domains', sort: (h) => h.domains[0] },
    { key: 'target', label: 'Forwards to', sort: (h) => target(h) },
    { key: 'tls', label: 'TLS', sort: (h) => certFor(h)?.name },
    { key: 'access', label: 'Access', sort: (h) => accessName(h) },
    { key: 'state', label: 'State', sort: (h) => stateText(h) },
    { key: 'actions', label: '' }
  ]);
  const shown = $derived(view.apply(hosts, columns, (h) =>
    [...h.domains, target(h), ...h.upstreams.map((u) => `${u.host}:${u.port}`), certFor(h)?.name ?? 'HTTP only', accessName(h) || 'Open', stateText(h), can.analytics ? live(h).label : ''].join(' ')));
</script>

<div class="spread">
  <h1>Proxy hosts</h1>
  {#if can.configWrite}<button class="primary" onclick={() => edit(null)}>Add proxy host</button>{/if}
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}
{#if Object.keys(refused).length}
  <div class="notice warn" role="status">
    nginx refuses {Object.keys(refused).length === 1 ? 'one host' : `${Object.keys(refused).length} hosts`}, marked "Not live" below. The other hosts are unaffected.
    Usually a backend name no longer resolves or a file it needs is gone; edit the host to fix it, and it goes live again.
    {#each Object.entries(refused) as [id, why]}<pre>{hosts.find((h) => h.id === +id)?.domains[0] ?? `host ${id}`}: {why}</pre>{/each}
  </div>
{/if}

<SearchBox {view} shown={shown.length} total={hosts.length} placeholder="Search proxy hosts" />

<div class="card flush">
  {#if shown.length || (adminSite?.published && !view.query.trim())}
    <div class="table-wrap">
      <table>
        <TableHead {view} columns={columns} />
        <tbody>
          {#if adminSite?.published && (!view.query.trim() || `admin interface ngmym ${adminSite.fqdn}`.includes(view.query.trim().toLowerCase()))}
            <tr class="admin-row">
              {#if can.analytics}<td class="live"><span class="dot good" role="img" aria-label="Admin interface" title="The admin interface: not recorded in analytics."></span></td>{/if}
              <td>
                <div class="mono">{adminSite.fqdn}{adminSite.port !== 443 ? `:${adminSite.port}` : ''}</div>
                <div class="muted small">Admin interface</div>
              </td>
              <td class="mono">ngmym (built in)</td>
              <td>{adminSite.certificate_id ? (certs.find((c) => c.id === adminSite?.certificate_id)?.name ?? 'Certificate') : 'Self-signed'}</td>
              <td>{adminSite.open ? 'Open' : 'Private networks'}</td>
              <td><span class="badge good" title="Fixed, strictest protection">Protected</span> <span class="badge">Read-only</span></td>
              <td class="actions"><button class="small" onclick={() => (showAdmin = true)}>View</button></td>
            </tr>
          {/if}
          {#each shown as h (h.id)}
            <tr>
              {#if can.analytics}
                <td class="live"><span class="dot {live(h).tone}" role="img" aria-label={live(h).label} title="{live(h).label}. {live(h).title}"></span></td>
              {/if}
              <td>
                {#each h.domains as d}<div class="mono">{d}</div>{/each}
              </td>
              <td class="mono">{target(h)}</td>
              <td>
                {#if certFor(h)}
                  {#if mismatch(h).length}
                    <span class="badge warn" title="This certificate is not valid for {mismatch(h).join(', ')}: browsers will warn there.">{certFor(h)?.name}</span>
                  {:else}
                    <span class="badge {certFor(h)?.status === 'valid' ? 'good' : 'warn'}">{certFor(h)?.name}</span>
                  {/if}
                {:else}<span class="muted">HTTP only</span>{/if}
              </td>
              <td>{#if h.access_list_id}{accessLists.find((a) => a.id === h.access_list_id)?.name ?? 'restricted'}{:else}<span class="muted">Open</span>{/if}</td>
              <td><span class="badge {h.enabled ? 'good' : ''}">{h.enabled ? 'Enabled' : 'Disabled'}</span>
                {#if refused[h.id]}<span class="badge bad" title={refused[h.id]}>Not live</span>{/if}</td>
              <td class="actions">
                {#if can.analytics}<a class="btn-link" href={'#/?host_id=' + h.id}>Analytics</a>{/if}
                {#if can.configWrite}<button class="small" onclick={() => toggle(h)}>{h.enabled ? 'Disable' : 'Enable'}</button>{/if}
                <button class="small" onclick={() => edit(h)}>{can.configWrite ? 'Edit' : 'View'}</button>
                {#if can.configWrite}<button class="small danger" onclick={() => remove(h)}>Delete</button>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else if hosts.length}
    <div class="empty">Nothing matches "{view.query.trim()}". <button class="link" onclick={() => (view.query = '')}>Clear the search</button></div>
  {:else}
    <div class="empty">{loading ? 'Loading...' : 'No proxy hosts yet. Add one to start routing a domain to a backend.'}</div>
  {/if}
</div>

{#if editing}
  <Modal title={editing.id ? 'Edit proxy host' : 'Add proxy host'} wide onclose={() => (editing = null)}>
    <form id="host-form" class="stack" onsubmit={save}>
      <label class="field">Domain names
        <textarea bind:value={domainsText} rows="2" required placeholder="app.example.com" style="min-height:54px"></textarea>
        <small>One per line. A wildcard such as *.example.com is allowed as the first label.</small>
      </label>

      <label class="field">This host
        <select bind:value={editing.mode} onchange={setMode}>
          <option value="proxy">Forwards requests to a backend</option>
          <option value="static">Serves its own files (a parked domain or a small static site)</option>
        </select>
      </label>

      {#if editing.mode === 'static'}
        <fieldset>
          <legend>Files</legend>
          <p class="hint">Text files only (HTML, CSS, JavaScript, SVG, robots.txt), up to 256 KB each. A file named index.html is required.</p>
          {#each editing.files as f, i}
            <div class="file">
              <div class="line">
                <input type="text" bind:value={f.path} required placeholder="index.html or css/site.css" spellcheck="false" aria-label="File path" />
                <button type="button" class="small" onclick={() => editing!.files.splice(i, 1)} disabled={f.path === 'index.html' && editing.files.filter((x) => x.path === 'index.html').length === 1}>Remove</button>
              </div>
              <textarea bind:value={f.body} spellcheck="false" aria-label={`Content of ${f.path || 'the file'}`} style="min-height:140px"></textarea>
            </div>
          {/each}
          <button type="button" class="small" onclick={() => editing!.files.push({ path: '', body: '' })}>Add file</button>
          <label class="check"><input type="checkbox" bind:checked={editing.static_fallback} /> Show index.html for every other address (otherwise unknown addresses are "not found")</label>
        </fieldset>
      {:else}
      <div class="form-grid" style="grid-template-columns: 110px 1fr 110px">
        <label class="field">Scheme
          <select bind:value={editing.forward_scheme}><option>http</option><option>https</option></select>
        </label>
        <label class="field">Forward to host
          <input type="text" bind:value={editing.upstreams[0].host} required placeholder="10.0.0.5 or backend.internal" />
        </label>
        <label class="field">Port
          <input type="number" bind:value={editing.upstreams[0].port} min="1" max="65535" required />
        </label>
      </div>
      {/if}

      <div class="form-grid">
        <label class="field">Certificate
          <select bind:value={editing.certificate_id}>
            <option value={null}>None (HTTP only)</option>
            {#each usable as c}<option value={c.id}>{c.name} ({c.domains.join(', ')})</option>{/each}
          </select>
          <small>Request certificates on the <a href="#/certificates">Certificates</a> page.</small>
          {#if notCovered.length}
            <div class="notice warn" role="status" style="font-weight:400">
              This certificate is not valid for <span class="mono">{notCovered.join(', ')}</span>: browsers will warn there.
              {#if notCovered.some((d) => editingCert?.domains.some((c) => c.toLowerCase() === '*.' + d.toLowerCase()))}A wildcard does not cover the domain itself.{/if}
              Choose a certificate that names {notCovered.length === 1 ? 'it' : 'them'}, or request one.
            </div>
          {/if}
        </label>
        <div class="stack" style="gap:6px;padding-top:18px">
          <label class="check"><input type="checkbox" bind:checked={editing.ssl_forced} disabled={!editing.certificate_id} /> Redirect HTTP to HTTPS</label>
          <label class="check"><input type="checkbox" bind:checked={editing.hsts} disabled={!editing.certificate_id} /> Send HSTS header</label>
          <label class="check"><input type="checkbox" bind:checked={editing.http2} disabled={!editing.certificate_id} /> HTTP/2</label>
        </div>
      </div>

      <div class="form-grid">
        <label class="field">Access list
          <select bind:value={editing.access_list_id}>
            <option value={null}>Open to everyone</option>
            {#each accessLists as a}<option value={a.id}>{a.name}</option>{/each}
          </select>
          <small>Restrict by address or login. Manage lists under <a href="#/access-lists">Access lists</a>.</small>
        </label>
        <div class="stack" style="gap:6px;padding-top:18px">
          <label class="check"><input type="checkbox" bind:checked={editing.error_pages} /> Use the custom error pages</label>
          <label class="check"><input type="checkbox" bind:checked={editing.intercept_errors} disabled={!editing.error_pages} /> Replace the backend's error pages too</label>
        </div>
      </div>

      <div class="checks">
        <label class="check"><input type="checkbox" bind:checked={editing.enabled} /> Enabled</label>
        <label class="check"><input type="checkbox" bind:checked={editing.websockets} /> WebSocket support</label>
        <label class="check"><input type="checkbox" bind:checked={editing.block_exploits} /> Block common exploits</label>
        <label class="check"><input type="checkbox" bind:checked={editing.caching} disabled={editing.mode === 'static'} /> Cache responses
          {#if editing.id && wasCaching && editing.caching}<button type="button" class="small" onclick={purge} disabled={purging}>{purging ? 'Purging...' : 'Purge cache'}</button>{/if}
        </label>
        {#if features.analytics || cluster.status.enabled}<label class="check"><input type="checkbox" bind:checked={editing.analytics} /> Record analytics</label>{/if}
        <label class="check"><input type="checkbox" bind:checked={editing.file_log} /> Also write a log file</label>
      </div>

      <button type="button" class="link" style="align-self:flex-start" onclick={() => (showBots = !showBots)} aria-expanded={showBots}>
        {showBots ? 'Hide' : 'Show'} bot protection ({botRules(editing.options.bots) ? `${botRules(editing.options.bots)} on` : 'off'})
      </button>
      {#if showBots}
        <fieldset>
          <legend>Bot protection</legend>
          <BotForm bind:bots={editing.options.bots!} analytics={editing.analytics} analyticsAvailable={features.analytics || cluster.status.enabled} />
        </fieldset>
      {/if}

      <button type="button" class="link" style="align-self:flex-start" onclick={() => (showAdvanced = !showAdvanced)}>
        {showAdvanced ? 'Hide' : 'Show'} load balancing, headers, locations, nginx options and custom config
      </button>

      {#if showAdvanced}
        <fieldset>
          <legend>Additional upstreams (load balancing)</legend>
          {#each editing.upstreams.slice(1) as u, i}
            <div class="line">
              <input type="text" bind:value={u.host} placeholder="host" required aria-label="Upstream host" />
              <input type="number" bind:value={u.port} min="1" max="65535" required aria-label="Port" style="width:90px" />
              <input type="number" bind:value={u.weight} min="1" max="1000" aria-label="Weight" title="Weight" style="width:70px" />
              <label class="check"><input type="checkbox" bind:checked={u.backup} /> Backup</label>
              <button type="button" class="small" onclick={() => editing!.upstreams.splice(i + 1, 1)}>Remove</button>
            </div>
          {/each}
          <button type="button" class="small" onclick={() => editing!.upstreams.push({ host: '', port: editing!.upstreams[0].port, weight: 1, backup: false, max_fails: null, fail_timeout_s: null })}>Add upstream</button>
        </fieldset>

        <fieldset>
          <legend>Headers</legend>
          {#each editing.headers as h, i}
            <div class="line">
              <select bind:value={h.direction} style="width:150px" aria-label="Direction">
                <option value="request">To the backend</option><option value="response">To the client</option>
              </select>
              <input type="text" bind:value={h.name} placeholder="X-Header-Name" required aria-label="Header name" />
              <input type="text" bind:value={h.value} placeholder="value (nginx variables allowed)" aria-label="Header value" />
              <button type="button" class="small" onclick={() => editing!.headers.splice(i, 1)}>Remove</button>
            </div>
          {/each}
          <button type="button" class="small" onclick={() => editing!.headers.push(newHeader())}>Add header</button>
        </fieldset>

        <fieldset>
          <legend>Custom locations</legend>
          {#each editing.locations as l, i}
            <div class="loc stack">
              <div class="line">
                <input type="text" bind:value={l.match} placeholder="/api   or   ~ ^/img/" required aria-label="Location match" />
                <select bind:value={l.forward_scheme} style="width:90px" aria-label="Scheme"><option>http</option><option>https</option></select>
                <input type="text" bind:value={l.forward_host} placeholder="host (empty: same backend)" aria-label="Forward host" />
                <input type="number" bind:value={l.forward_port} min="1" max="65535" style="width:90px" aria-label="Port" />
                <button type="button" class="small" onclick={() => editing!.locations.splice(i, 1)}>Remove</button>
              </div>
            </div>
          {/each}
          <button type="button" class="small" onclick={() => editing!.locations.push(newLocation())}>Add location</button>
        </fieldset>

        <fieldset>
          <legend>nginx options for this host</legend>
          <p class="hint">Anything left empty follows the <a href="#/options">server-wide options</a>.</p>
          <OptionsForm bind:options={editing.options} {defaults} scope="host" isStatic={editing.mode === 'static'} caching={editing.caching} />
        </fieldset>

        <label class="field">Custom nginx configuration
          <textarea bind:value={editing.advanced_config} spellcheck="false" placeholder="client_max_body_size 50m;" readonly={!auth.user?.is_admin}></textarea>
          <small>{#if !auth.user?.is_admin}Only administrators can change this. {/if}Placed inside this host's server block as written. nginx tests it before it goes live; if the test fails, the previous configuration stays in place.</small>
        </label>
      {/if}

      {#if formError}<div class="notice error" role="alert" style="white-space:pre-wrap">{formError}</div>{/if}
      {#if applyError}
        <div class="notice error" role="alert">
          The host was saved, but it is not live: nginx is still on the previous configuration.
          <pre>{applyError}</pre>
        </div>
      {/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (editing = null)}>Cancel</button>
      <button class="primary" form="host-form" disabled={saving || !can.configWrite} title={can.configWrite ? undefined : 'Your account can view the configuration but not change it'}>{saving ? 'Applying...' : 'Save and apply'}</button>
    {/snippet}
  </Modal>
{/if}

{#if showAdmin && adminSite}
  <Modal title="Admin interface" wide onclose={() => (showAdmin = false)}>
    <div class="stack">
      <p>ngmym's own interface at <a href={adminSite.url} class="mono">{adminSite.url}</a> goes through the same nginx as your sites, with the
        strictest protection ngmym has. It is fixed, so this entry is read-only. Its name, port, certificate and who can reach it are set under
        <a href="#/settings" onclick={() => (showAdmin = false)}>Settings, Admin interface</a>.</p>
      {#each adminGroups as [group, items]}
        <section>
          <h3>{group}</h3>
          <dl>
            {#each items as it}<dt>{it.name}</dt><dd>{it.detail}</dd>{/each}
          </dl>
        </section>
      {/each}
    </div>
    {#snippet footer()}<button class="primary" onclick={() => (showAdmin = false)}>Close</button>{/snippet}
  </Modal>
{/if}

<style>
  /* The live state is a dot alone; its meaning is in the tooltip and the
     accessible name, and the column still sorts and can be searched. */
  :global(th.live), td.live { width: 1%; padding-right: 0; white-space: nowrap; }
  .dot { display: inline-block; width: 11px; height: 11px; border-radius: 50%; background: var(--status-neutral); vertical-align: middle; }
  .dot.good { background: var(--status-good); }
  .dot.warn { background: var(--status-warning); }
  .dot.bad { background: var(--status-critical); }
  .checks { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 8px 16px; }
  fieldset { border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin: 0; display: flex; flex-direction: column; gap: 8px; align-items: flex-start; }
  legend { font-size: 12.5px; font-weight: 600; color: var(--text-2); padding: 0 6px; }
  .line { display: flex; gap: 8px; align-items: center; width: 100%; flex-wrap: wrap; }
  .line > input[type='text'] { flex: 1; min-width: 140px; }
  .loc { width: 100%; }
  .btn-link { font-size: 12.5px; margin-right: 4px; }
  .file { width: 100%; display: flex; flex-direction: column; gap: 6px; }
</style>
