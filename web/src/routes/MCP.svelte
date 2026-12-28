<script lang="ts">
  // Administrators: the MCP service, which lets AI assistants (Claude,
  // ChatGPT, IDEs) work with proxy hosts and analytics.
  import { get, put, post, errorText, type Certificate, type AccessList, type ApplyResult } from '../lib/api';
  import { toast } from '../lib/state.svelte';
  import { dateTime, relative } from '../lib/format';

  interface Site { enabled: boolean; fqdn: string; port: number; certificate_id: number | null; access_list_id: number | null; no_password_login?: boolean }
  interface View {
    available: boolean; site: Site; url?: string; published: boolean; analytics: boolean; callback?: string;
    status?: { running: boolean; pid?: number; started?: string; restarts: number; last_error?: string };
    tools: string[]; scopes: string[]; clients: number;
  }
  let view = $state<View | null>(null);
  let form = $state<Site>({ enabled: false, fqdn: '', port: 443, certificate_id: null, access_list_id: null, no_password_login: false });
  let certs = $state<Certificate[]>([]);
  let lists = $state<AccessList[]>([]);
  let error = $state('');
  let formError = $state('');
  let saving = $state(false);

  async function load(withForm = false) {
    try {
      const v = await get<View>('/api/v1/mcp');
      view = v;
      if (withForm) form = { ...v.site, port: v.site.port || 443 };
      error = '';
    } catch (e) {
      error = errorText(e);
    }
  }
  load(true);
  get<Certificate[]>('/api/v1/certificates').then((c) => (certs = c ?? [])).catch(() => {});
  get<AccessList[]>('/api/v1/access-lists').then((l) => (lists = l ?? [])).catch(() => {});
  $effect(() => {
    const t = setInterval(() => load(), 5000);
    return () => clearInterval(t);
  });

  const covering = $derived(certs.filter((c) => c.domains.some((d) => d === form.fqdn || (d.startsWith('*.') && form.fqdn.endsWith(d.slice(1)) && form.fqdn.split('.').length === d.split('.').length))));

  async function save(e: SubmitEvent) {
    e.preventDefault();
    saving = true;
    formError = '';
    try {
      const r = await put<{ mcp: View; apply: ApplyResult | null }>('/api/v1/mcp', form);
      view = r.mcp;
      if (r.apply && r.apply.status !== 'applied' && r.apply.status !== 'unchanged') formError = `Saved, but nginx is not serving it yet: ${r.apply.error ?? r.apply.status}`;
      else toast(form.enabled ? 'MCP service saved and published.' : 'MCP service turned off.');
    } catch (err) {
      formError = errorText(err);
    } finally {
      saving = false;
    }
  }
  async function restart() {
    try {
      await post('/api/v1/mcp/restart');
      toast('Restarting the MCP service.');
      setTimeout(() => load(), 1500);
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }
  const secs = (iso?: string) => (iso ? Math.floor(new Date(iso).getTime() / 1000) : null);
</script>

<div class="spread"><h1>MCP service</h1></div>
{#if error}<div class="notice error" role="alert">{error}</div>{/if}

{#if view && !view.available}
  <div class="card"><p>The MCP service is published through nginx, and ngmym does not manage nginx on this server.</p></div>
{:else if view}
  <section class="card stack">
    <header>
      <h2>What it is</h2>
      <p class="muted">An MCP server for AI assistants such as Claude, ChatGPT or an IDE. It has three tools: <b>config</b> reads proxy hosts,
        <b>config_write</b> creates and changes them and turns them on or off (it can never delete one, and clients ask before using it), and
        <b>analytics</b> queries traffic data through GraphQL, handing back download links for anything large. People sign in with their ngmym account
        and allow the assistant; it can then do what their roles allow, within those tools. Using it is a permission of its own: grant "Use the MCP service" under <a href="#/settings">Settings, Users</a>
        (administrators have it). It runs as its own process, which ngmym starts and watches while it is turned on.</p>
    </header>
  </section>

  <section class="card stack">
    <header class="spread">
      <h2>State</h2>
      {#if view.published}<button class="small" onclick={restart}>Restart</button>{/if}
    </header>
    {#if !view.published}
      <p class="muted">Off. Turn it on below.</p>
    {:else}
      <div class="row">
        {#if view.status?.running}<span class="badge good">Running</span> <span class="muted">process {view.status.pid}, since {relative(secs(view.status.started))}</span>
        {:else}<span class="badge bad">Not running</span>{/if}
        {#if view.status?.restarts}<span class="muted">{view.status.restarts} restart{view.status.restarts === 1 ? '' : 's'}</span>{/if}
      </div>
      {#if view.status?.last_error}<div class="notice warn">Last stop: {view.status.last_error}</div>{/if}
      <label class="field">Address for MCP clients
        <input type="text" readonly value={view.url} class="mono" onfocus={(e) => e.currentTarget.select()} />
        <small>Add it as a custom connector (Claude: Settings, Connectors; Claude Code: <span class="mono">claude mcp add --transport http ngmym {view.url}</span>).
          The client registers itself and sends you to sign in. {view.clients} client{view.clients === 1 ? ' has' : 's have'} registered so far
          (<a href="#/oauth">Sign-in and OAuth</a>).</small>
      </label>
      {#if !view.analytics}<div class="notice warn">Analytics are off on this server, so the analytics tool has nothing to read.</div>{/if}
      {#if view.callback}<p class="hint">Using an identity provider? Also register <span class="mono">{view.callback.replace('{id}', '<name>')}</span> as a callback there,
        since people may sign in at this address.</p>{/if}
    {/if}
  </section>

  <section class="card stack">
    <header><h2>Settings</h2></header>
    <form class="stack" onsubmit={save}>
      <label class="check"><input type="checkbox" bind:checked={form.enabled} /> Publish the MCP service</label>
      <div class="form-grid">
        <label class="field">Name
          <input type="text" bind:value={form.fqdn} placeholder="mcp.example.com" required={form.enabled} spellcheck="false" />
          <small>A name of its own that points at this server, not the admin interface's.</small>
        </label>
        <label class="field">HTTPS port
          <input type="number" bind:value={form.port} min="1" max="65535" required />
        </label>
        <label class="field">Certificate
          <select bind:value={form.certificate_id} required={form.enabled}>
            <option value={null}>Choose a certificate</option>
            {#each certs as c}<option value={c.id}>{c.name} ({c.domains.join(', ')}){covering.includes(c) ? '' : ' - does not cover this name'}</option>{/each}
          </select>
          <small>Request one for this name on the <a href="#/certificates">Certificates</a> page first.</small>
        </label>
        <label class="field">Reachable from
          <select bind:value={form.access_list_id}>
            <option value={null}>Any address</option>
            {#each lists.filter((l) => l.rules.length > 0) as l}<option value={l.id}>{l.name} ({l.rules.filter((r) => r.action === 'allow').map((r) => r.cidr).join(', ')})</option>{/each}
          </select>
          <small>Cloud assistants (claude.ai, ChatGPT) connect from the internet and need "Any address". Local ones (Claude Code, desktop apps) work with a list of your networks.</small>
        </label>
      </div>
      <label class="check"><input type="checkbox" bind:checked={form.no_password_login} /> Only single sign-on at this address</label>
      <small class="hint">Turns off signing in with a password at the MCP address, so a guessed password is no use from there. People then sign in
        through an identity provider (Sign-in and OAuth page). The admin interface keeps password sign-in.</small>
      <p class="hint">At this name nginx only passes on the MCP endpoint, sign-in, consent and the OAuth endpoints; the rest of the admin interface
        answers "not found" there. Sign-in and token requests are limited to 10 a minute per address, scanners are refused, and tokens issued for the MCP
        service only reach proxy hosts and analytics, and never delete.</p>
      {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
      <div><button class="primary" disabled={saving}>{saving ? 'Applying...' : 'Save and apply'}</button></div>
    </form>
  </section>
{/if}

<style>
  section { margin-bottom: 16px; }
  h2 { font-size: 14px; margin: 0 0 4px; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .form-grid { grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); }
</style>
