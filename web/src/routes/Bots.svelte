<script lang="ts">
  // The parts of bot protection that belong to this server rather than to a
  // host: the crawler networks and country data nginx looks up, and the bans.
  import { get, post, del, errorText, type BotStatus, type Ban, type ProxyHost } from '../lib/api';
  import { auth, toast } from '../lib/state.svelte';
  import { dateTime, relative, countryName } from '../lib/format';

  let status = $state<BotStatus | null>(null);
  let bans = $state<Ban[]>([]);
  let hosts = $state<ProxyHost[]>([]);
  let error = $state('');
  let banAddr = $state('');
  let banMinutes = $state<number | null>(null);
  let banError = $state('');
  let busy = $state(false);
  const admin = $derived(!!auth.user?.is_admin);

  const secs = (iso?: string) => (iso ? Math.floor(new Date(iso).getTime() / 1000) : null);
  const reasons: Record<string, string> = {
    probe: 'Asked for probe paths', not_found: 'Many "not found" answers', limited: 'Many "too many requests" answers', manual: 'Banned by hand',
  };

  async function load() {
    try {
      [status, bans, hosts] = await Promise.all([get<BotStatus>('/api/v1/bots/status'), get<Ban[]>('/api/v1/bots/bans'), get<ProxyHost[]>('/api/v1/proxy-hosts')]);
      error = '';
    } catch (e) {
      error = errorText(e);
    }
  }
  load();
  $effect(() => {
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  });

  const hostName = (id?: number) => hosts.find((h) => h.id === id)?.domains[0] ?? (id ? `host ${id}` : '');
  // What each host uses, for the overview.
  function uses(h: ProxyHost): string[] {
    const b = h.options?.bots;
    if (!b) return [];
    const out: string[] = [];
    const cats = Object.entries(b.categories ?? {}).filter(([, a]) => a);
    if (cats.some(([, a]) => a === 'block')) out.push('blocks bot types');
    if (cats.some(([, a]) => a === 'limit')) out.push('limits bot types');
    if (b.verify_crawlers) out.push('fake crawlers');
    if (b.block_probes) out.push('probe paths');
    if (b.auto_ban) out.push('automatic bans');
    if (b.country_mode && b.countries?.length) out.push(`${b.country_mode === 'allow' ? 'only' : 'not'} ${b.countries.join(', ')}`);
    if (b.challenge === 'all') out.push('challenge on every page');
    else if (b.challenge === 'paths' && b.challenge_paths?.length) out.push(`challenge on ${b.challenge_paths.join(', ')}`);
    return out;
  }
  const protectedHosts = $derived(hosts.filter((h) => uses(h).length));

  async function ban(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    banError = '';
    try {
      await post('/api/v1/bots/bans', { addr: banAddr, minutes: banMinutes ?? 60 });
      toast(`${banAddr} is banned.`);
      banAddr = '';
      await load();
    } catch (err) {
      banError = errorText(err);
    } finally {
      busy = false;
    }
  }
  async function unban(b: Ban) {
    try {
      await del(`/api/v1/bots/bans/${encodeURIComponent(b.addr)}`);
      toast(`${b.addr} is no longer banned.`);
      await load();
    } catch (err) {
      error = errorText(err);
    }
  }
  async function clearAll() {
    if (!confirm(`Lift all ${bans.length} bans?`)) return;
    try {
      const r = await del<{ lifted: number }>('/api/v1/bots/bans');
      toast(`${r.lifted} bans lifted.`);
      await load();
    } catch (err) {
      error = errorText(err);
    }
  }
</script>

<div class="spread"><h1>Bot protection</h1></div>
{#if error}<div class="notice error" role="alert">{error}</div>{/if}

{#if status && !status.available}
  <div class="card"><p>Bot protection works through nginx, and ngmym does not manage nginx on this server.</p></div>
{:else if status?.status}
  {@const st = status.status}
  <div class="card stack">
    <h2>Hosts</h2>
    <p class="hint">Bot protection is set per host, in the host's editor under "Show bot protection".</p>
    {#if protectedHosts.length}
      <table>
        <thead><tr><th>Host</th><th>Uses</th></tr></thead>
        <tbody>
          {#each protectedHosts as h}
            <tr><td><a href="#/hosts">{h.domains[0]}</a>{#if !h.enabled} <span class="muted">(disabled)</span>{/if}</td><td>{uses(h).join(' · ')}</td></tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="muted">No host uses bot protection yet.</p>
    {/if}
  </div>

  <div class="card stack">
    <div class="spread">
      <h2>Bans</h2>
      {#if admin && bans.length}<button class="small danger" onclick={clearAll}>Lift all</button>{/if}
    </div>
    <p class="hint">Addresses banned on this server (IPv6 addresses by their /64 network). An automatic ban applies only to the host
      whose rules made it; a ban by hand applies to every host with automatic bans, the admin interface and the MCP service.</p>
    {#if status.analytics === false}<div class="notice warn">Analytics are off on this server, so nothing is banned automatically. Bans by hand still work.</div>{/if}
    {#if bans.length}
      <table>
        <thead><tr><th>Address</th><th>Why</th><th>Host</th><th>Since</th><th>Until</th>{#if admin}<th></th>{/if}</tr></thead>
        <tbody>
          {#each bans as b (b.addr)}
            <tr>
              <td class="mono">{b.addr}</td>
              <td>{reasons[b.reason] ?? b.reason}</td>
              <td>{hostName(b.host_id)}</td>
              <td title={dateTime(secs(b.since))}>{relative(secs(b.since))}</td>
              <td>{dateTime(secs(b.until))}</td>
              {#if admin}<td class="actions"><button class="small" onclick={() => unban(b)}>Lift</button></td>{/if}
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="muted">Nobody is banned.</p>
    {/if}
    {#if admin}
      <form class="line" onsubmit={ban}>
        <input type="text" bind:value={banAddr} required placeholder="Address to ban, such as 203.0.113.7" aria-label="Address to ban" spellcheck="false" />
        <input type="number" bind:value={banMinutes} min="1" max="525600" placeholder="60" aria-label="Minutes" title="Minutes" style="width:110px" />
        <button disabled={busy}>Ban</button>
      </form>
      {#if banError}<div class="notice error" role="alert">{banError}</div>{/if}
    {/if}
  </div>

  <div class="card stack">
    <h2>Crawler networks</h2>
    <p class="hint">Downloaded once a day while a host uses bot protection. A crawler whose networks could not be loaded is not checked, so a failed download never blocks the real one.</p>
    <table>
      <thead><tr><th>Operator</th><th>Networks</th><th>Updated</th><th>Problem</th></tr></thead>
      <tbody>
        {#each st.crawlers as c}
          <tr>
            <td>{c.label}</td>
            <td>{c.networks || '-'}</td>
            <td title={dateTime(secs(c.updated))}>{c.updated ? relative(secs(c.updated)) : 'never'}</td>
            <td class:bad={!!c.error}>{c.error ?? ''}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>

  <div class="card stack">
    <h2>Country data</h2>
    {#if !st.countries.wanted.length}
      <p class="muted">No host has a country rule.</p>
    {:else}
      <p>Rules name {st.countries.wanted.map((c) => countryName(c)).join(', ')}.</p>
      {#if st.countries.error}
        <div class="notice warn">{st.countries.error}. Load an IP location database under <a href="#/settings">Settings</a> (visitor analytics).</div>
      {:else}
        <p class="muted">{st.countries.networks} networks{#if st.countries.built}, built {relative(secs(st.countries.built))}{/if}. Rebuilt when the IP database is updated.</p>
      {/if}
    {/if}
  </div>
{/if}

<style>
  h2 { font-size: 14px; margin: 0; }
  .line { display: flex; gap: 8px; flex-wrap: wrap; }
  .line input[type='text'] { flex: 1; min-width: 200px; }
  td.bad { color: var(--status-critical); }
  td.actions { text-align: right; width: 1%; }
</style>
