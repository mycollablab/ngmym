<script lang="ts">
  import { post, errorText, type User } from '../lib/api';
  import { auth } from '../lib/state.svelte';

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
    {#if error}<div class="notice error" role="alert">{error}</div>{/if}
    <button class="primary" disabled={busy}>{auth.needsSetup ? 'Create administrator' : 'Sign in'}</button>
  </form>
</div>

<style>
  .wrap { min-height: 100vh; display: grid; place-items: center; padding: 16px; }
  form { width: min(380px, 100%); padding: 24px; gap: 14px; }
  .logo {
    width: 30px; height: 30px; border-radius: 7px; background: var(--accent); color: var(--on-accent);
    display: grid; place-items: center; font-weight: 800;
  }
</style>
