<script lang="ts">
  // The consent screen of ngmym's OAuth server: an application asks for
  // access; the signed-in user allows or declines.
  import { get, post, errorText } from '../lib/api';
  import { auth, route } from '../lib/state.svelte';

  interface Info {
    client: { client_id: string; name: string };
    scopes: { name: string; label: string; granted: boolean }[];
    redirect_host: string;
    remembered: boolean;
    mcp_denied?: boolean;
  }
  const req = route.query.get('req') ?? '';
  let info = $state<Info | null>(null);
  let error = $state('');
  let busy = $state(false);

  async function answer(approve: boolean) {
    busy = true;
    try {
      const r = await post<{ redirect: string }>('/api/v1/oauth/authorize', { req, approve });
      location.href = r.redirect;
    } catch (e) {
      error = errorText(e);
      busy = false;
    }
  }

  get<Info>(`/api/v1/oauth/authorize?req=${encodeURIComponent(req)}`)
    .then((i) => {
      info = i;
      // Allowed before, and nothing new asked for: go straight back.
      if (i.remembered) answer(true);
    })
    .catch((e) => (error = errorText(e)));

  const refused = $derived(info?.scopes.filter((s) => !s.granted) ?? []);
</script>

<div class="wrap">
  <div class="card stack">
    {#if error}
      <h1>Authorization failed</h1>
      <div class="notice error" role="alert">{error}</div>
      <a href="#/">Go to ngmym</a>
    {:else if !info || info.remembered}
      <p class="muted">Loading...</p>
    {:else}
      <h1><span class="app">{info.client.name}</span> wants to use your ngmym account</h1>
      {#if info.mcp_denied}
        <div class="notice error" role="alert">Your account may not use the MCP service. An administrator can allow it under Settings, Users
          ("Use the MCP service").</div>
        <div class="row"><button disabled={busy} onclick={() => answer(false)}>Back to the application</button></div>
      {:else}
      <p class="muted">Signed in as {auth.user?.email}. After you answer, you go back to <span class="mono">{info.redirect_host}</span>.</p>
      <ul>
        {#each info.scopes.filter((s) => s.granted) as s}<li>{s.label}</li>{/each}
      </ul>
      {#if refused.length}
        <div class="notice warn">Your account cannot allow everything it asks for, so it will not get:
          {refused.map((s) => s.label.toLowerCase()).join('; ')}.</div>
      {/if}
      <p class="hint">You can withdraw this later under Settings, Authorized applications.</p>
      <div class="row">
        <button class="primary" disabled={busy} onclick={() => answer(true)}>Allow</button>
        <button disabled={busy} onclick={() => answer(false)}>Decline</button>
      </div>
      {/if}
    {/if}
  </div>
</div>

<style>
  .wrap { min-height: 100vh; display: grid; place-items: center; padding: 16px; }
  .card { width: min(460px, 100%); padding: 24px; gap: 12px; }
  h1 { font-size: 18px; margin: 0; line-height: 1.35; }
  .app { color: var(--accent); }
  ul { margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 4px; }
  .row { display: flex; gap: 8px; }
</style>
