<script lang="ts">
  import { auth, can, loadSession, loadCluster, loadFeatures, route, toasts, go } from './lib/state.svelte';
  import { post } from './lib/api';
  import Login from './routes/Login.svelte';
  import Dashboard from './routes/Dashboard.svelte';
  import Hosts from './routes/Hosts.svelte';
  import Certificates from './routes/Certificates.svelte';
  import Providers from './routes/Providers.svelte';
  import Nginx from './routes/Nginx.svelte';
  import Requests from './routes/Requests.svelte';
  import Settings from './routes/Settings.svelte';
  import Redirections from './routes/Redirections.svelte';
  import Streams from './routes/Streams.svelte';
  import AccessLists from './routes/AccessLists.svelte';
  import ErrorPages from './routes/ErrorPages.svelte';
  import Options from './routes/Options.svelte';
  import Cluster from './routes/Cluster.svelte';
  import Bots from './routes/Bots.svelte';
  import Authorize from './routes/Authorize.svelte';
  import OAuth from './routes/OAuth.svelte';
  import MCP from './routes/MCP.svelte';
  import ServiceLog from './routes/ServiceLog.svelte';

  loadSession();
  // Which nodes exist matters as soon as someone is signed in.
  $effect(() => {
    if (auth.user) {
      loadFeatures();
      loadCluster();
    }
  });

  // Each group is shown to those whose role can use it.
  const nav = $derived([
    { group: 'Traffic', show: can.analytics, items: [{ path: '/', label: 'Analytics' }, { path: '/requests', label: 'Requests' }] },
    { group: 'Routing', show: can.configRead, items: [
      { path: '/hosts', label: 'Proxy hosts' },
      { path: '/redirections', label: 'Redirections' },
      { path: '/dead-hosts', label: '404 hosts' },
      { path: '/streams', label: 'Streams' },
    ] },
    { group: 'Security', show: can.configRead, items: [
      { path: '/access-lists', label: 'Access lists' },
      { path: '/certificates', label: 'Certificates' },
      { path: '/providers', label: 'CAs and DNS' },
    ] },
    { group: 'Server', show: can.configRead, items: [
      { path: '/error-pages', label: 'Error pages' },
      { path: '/options', label: 'nginx options' },
      { path: '/bots', label: 'Bot protection' },
      ...(auth.user?.is_admin ? [{ path: '/oauth', label: 'Sign-in and OAuth' }, { path: '/mcp', label: 'MCP service' }, { path: '/log', label: 'Service log' }] : []),
      { path: '/nginx', label: 'nginx service' },
      { path: '/cluster', label: 'Cluster' },
    ] },
    { group: 'Account', show: true, items: [{ path: '/settings', label: 'Settings' }] },
  ].filter((g) => g.show));

  const section = $derived('/' + (route.parts[0] ?? ''));

  async function logout() {
    try {
      await post('/api/v1/auth/logout');
    } finally {
      auth.user = null;
      go('/');
    }
  }
</script>

{#if !auth.ready}
  <div class="center muted">Loading...</div>
{:else if !auth.user}
  <Login />
{:else if route.path === '/authorize'}
  <Authorize />
{:else}
  <div class="shell">
    <nav aria-label="Main">
      <div class="brand" title='ngmym /ˈŋiː.mɪm/, from "NGinx Monitor y Manager"'>
        <span class="logo" aria-hidden="true">N</span>
        <span>ngmym</span>
      </div>
      {#each nav as g}
        <div class="group">{g.group}</div>
        {#each g.items as item}
          <a href={'#' + item.path} class:active={section === item.path} aria-current={section === item.path ? 'page' : undefined}>{item.label}</a>
        {/each}
      {/each}
      <div class="grow"></div>
      <div class="who">
        <div class="name" title={auth.user.email}>{auth.user.name}</div>
        <button class="link" onclick={logout}>Sign out</button>
      </div>
    </nav>
    <main>
      {#if section === '/'}
        {#if can.analytics}<Dashboard />{:else if can.configRead}<Hosts />{:else}<Settings />{/if}
      {:else if section === '/requests'}
        <Requests />
      {:else if section === '/hosts'}
        <Hosts />
      {:else if section === '/redirections'}
        <Redirections kind="redirect" />
      {:else if section === '/dead-hosts'}
        <Redirections kind="dead" />
      {:else if section === '/streams'}
        <Streams />
      {:else if section === '/access-lists'}
        <AccessLists />
      {:else if section === '/error-pages'}
        <ErrorPages />
      {:else if section === '/certificates'}
        <Certificates />
      {:else if section === '/providers'}
        <Providers />
      {:else if section === '/options'}
        <Options />
      {:else if section === '/log'}
        <ServiceLog />
      {:else if section === '/mcp'}
        <MCP />
      {:else if section === '/oauth'}
        <OAuth />
      {:else if section === '/bots'}
        <Bots />
      {:else if section === '/cluster'}
        <Cluster />
      {:else if section === '/nginx'}
        <Nginx />
      {:else if section === '/settings'}
        <Settings />
      {:else}
        <div class="card"><p>There is no page at this address. <a href="#/">Go to analytics</a>.</p></div>
      {/if}
    </main>
  </div>
{/if}

<div class="toasts" aria-live="polite">
  {#each toasts as t (t.id)}
    <div class="toast {t.kind}">{t.text}</div>
  {/each}
</div>

<style>
  .center { display: grid; place-items: center; height: 100vh; }
  .shell { display: grid; grid-template-columns: 200px minmax(0, 1fr); min-height: 100vh; }
  nav {
    display: flex; flex-direction: column; gap: 2px; padding: 14px 10px;
    background: var(--surface); border-right: 1px solid var(--border);
    position: sticky; top: 0; height: 100vh; overflow-y: auto;
  }
  .brand { display: flex; align-items: center; gap: 9px; font-weight: 700; font-size: 16px; padding: 4px 8px 14px; }
  .logo {
    width: 24px; height: 24px; border-radius: 6px; background: var(--accent); color: var(--on-accent);
    display: grid; place-items: center; font-size: 13px; font-weight: 800;
  }
  .group { font-size: 11px; font-weight: 650; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); padding: 12px 10px 3px; }
  nav a { padding: 6px 10px; border-radius: 6px; color: var(--text-2); font-weight: 500; }
  nav a:hover { background: var(--surface-2); text-decoration: none; color: var(--text); }
  nav a.active { background: var(--accent-soft); color: var(--text); font-weight: 600; }
  .who { padding: 10px; border-top: 1px solid var(--border); font-size: 13px; }
  .who .name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  main { padding: 22px 26px 48px; display: flex; flex-direction: column; gap: 16px; width: 100%; min-width: 0; }

  @media (max-width: 760px) {
    .shell { grid-template-columns: minmax(0, 1fr); }
    nav { position: static; height: auto; flex-direction: row; flex-wrap: wrap; align-items: center; border-right: 0; border-bottom: 1px solid var(--border); }
    .brand { padding: 4px 8px; }
    .group { display: none; }
    .who { border: 0; padding: 4px 8px; display: flex; gap: 10px; align-items: center; }
    main { padding: 16px; }
  }

  .toasts { position: fixed; right: 16px; bottom: 16px; display: flex; flex-direction: column; gap: 8px; z-index: 1000; max-width: min(420px, calc(100vw - 32px)); }
  .toast {
    padding: 10px 14px; border-radius: 8px; background: var(--text); color: var(--bg); font-size: 13.5px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.2);
  }
  .toast.error { background: var(--danger); color: #fff; }
</style>
