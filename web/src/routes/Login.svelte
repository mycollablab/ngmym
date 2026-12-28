<script lang="ts">
  import { get, post, errorText, type User } from '../lib/api';
  import { auth, route } from '../lib/state.svelte';

  // Sign-in through identity providers, and a message one may have sent back.
  let providers = $state<{ id: string; label: string }[]>([]);
  get<{ id: string; label: string }[]>('/api/v1/auth/providers/public').then((p) => (providers = p)).catch(() => {});
  // The server seals the message it sends here (a link cannot put its own
  // text on this page); ask it what the message says.
  const sealedError = route.path === '/login' ? (route.query.get('error') ?? '') : '';
  let providerError = $state('');
  if (sealedError)
    get<{ message: string }>(`/api/v1/auth/signin-error?e=${encodeURIComponent(sealedError)}`)
      .then((r) => (providerError = r.message))
      .catch(() => (providerError = 'Signing in through the identity provider failed.'));
  // An application's authorization request continues after signing in.
  const returnTo = route.path === '/authorize' ? location.hash : '#/';
  const startURL = (id: string) => `/auth/oidc/${encodeURIComponent(id)}/start?return=${encodeURIComponent(returnTo)}`;

  let email = $state('');
  let password = $state('');
  let name = $state('');
  let token = $state('');
  let error = $state('');
  let busy = $state(false);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      auth.user = auth.needsSetup
        ? await post<User>('/api/v1/setup', { token: token.trim(), email, name, password })
        : await post<User>('/api/v1/auth/login', { email, password });
      auth.needsSetup = false;
      if (route.path === '/login') location.hash = '#/';
    } catch (err) {
      error = errorText(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="wrap">
  <form class="card stack" onsubmit={submit}>
    <div class="row">
      <span class="logo" aria-hidden="true">N</span>
      <h1>{auth.needsSetup ? 'Set up ngmym' : 'Sign in to ngmym'}</h1>
    </div>
    {#if auth.needsSetup}
      <p class="dim">Create the first administrator. The setup token was printed by <code>ngmym install</code>, or is in the ngmym log from its first start.</p>
      <label class="field">Setup token
        <input type="text" bind:value={token} required autocomplete="off" spellcheck="false" />
      </label>
      <label class="field">Name
        <input type="text" bind:value={name} autocomplete="name" />
      </label>
    {/if}
    <label class="field">Email
      <input type="email" bind:value={email} required autocomplete="username" />
    </label>
    <label class="field">Password
      <input type="password" bind:value={password} required minlength={auth.needsSetup ? 10 : undefined}
        autocomplete={auth.needsSetup ? 'new-password' : 'current-password'} />
      {#if auth.needsSetup}<small>At least 10 characters.</small>{/if}
    </label>
    {#if route.path === '/authorize' && !auth.needsSetup}<p class="dim">An application asks for access to ngmym. Sign in to continue.</p>{/if}
    {#if providerError}<div class="notice error" role="alert">{providerError}</div>{/if}
    {#if error}<div class="notice error" role="alert">{error}</div>{/if}
    <button class="primary" disabled={busy}>{auth.needsSetup ? 'Create administrator' : 'Sign in'}</button>
    {#if providers.length && !auth.needsSetup}
      <div class="or" aria-hidden="true"><span>or</span></div>
      {#each providers as p}
        <a class="button" href={startURL(p.id)}>Sign in with {p.label}</a>
      {/each}
    {/if}
  </form>
</div>

<style>
  .wrap { min-height: 100vh; display: grid; place-items: center; padding: 16px; }
  form { width: min(380px, 100%); padding: 24px; gap: 14px; }
  .or { display: flex; align-items: center; gap: 10px; color: var(--text-3, var(--text-2)); font-size: 12px; }
  .or::before, .or::after { content: ''; flex: 1; border-top: 1px solid var(--border); }
  a.button { display: block; text-align: center; padding: 8px 12px; border: 1px solid var(--border); border-radius: 7px; color: var(--text); text-decoration: none; font-weight: 550; }
  a.button:hover { background: var(--surface-2, transparent); }
  .logo {
    width: 30px; height: 30px; border-radius: 7px; background: var(--accent); color: var(--on-accent);
    display: grid; place-items: center; font-weight: 800;
  }
</style>
