<script lang="ts">
  // Administrators: identity providers people can sign in with, and the
  // applications that use ngmym as their OAuth server.
  import { get, post, put, del, errorText, type IdentityProvider, type OAuthClient, type ScopeCatalog } from '../lib/api';
  import { toast } from '../lib/state.svelte';
  import { dateTime } from '../lib/format';
  import Modal from '../components/Modal.svelte';

  let error = $state('');
  const origin = location.origin;

  // ---- identity providers ----
  let providers = $state<IdentityProvider[]>([]);
  let callback = $state('');
  let provError = $state('');
  let provSaving = $state(false);
  async function loadProviders() {
    try {
      const r = await get<{ providers: IdentityProvider[]; callback?: string }>('/api/v1/auth/providers');
      providers = (r.providers ?? []).map((p) => ({ ...p, client_secret: '' }));
      callback = r.callback ?? '';
    } catch (e) {
      error = errorText(e);
    }
  }
  loadProviders();
  const scopeText = (p: IdentityProvider) => (p.scopes ?? []).join(' ');
  function addProvider() {
    providers.push({ id: providers.length ? `idp${providers.length + 1}` : 'sso', label: '', issuer: '', client_id: '', client_secret: '', scopes: [], enabled: true });
  }
  async function saveProviders() {
    provSaving = true;
    provError = '';
    try {
      const body = providers.map((p) => ({ ...p, client_secret: p.client_secret || undefined }));
      const r = await put<{ providers: IdentityProvider[]; callback?: string }>('/api/v1/auth/providers', body);
      providers = (r.providers ?? []).map((p) => ({ ...p, client_secret: '' }));
      toast('Identity providers saved.');
    } catch (e) {
      provError = errorText(e);
    } finally {
      provSaving = false;
    }
  }

  // ---- OAuth clients ----
  let clients = $state<OAuthClient[]>([]);
  let catalog = $state<ScopeCatalog | null>(null);
  async function loadClients() {
    try {
      const [c, cat] = await Promise.all([get<OAuthClient[]>('/api/v1/oauth/clients'), get<ScopeCatalog>('/api/v1/oauth/scopes')]);
      clients = c ?? [];
      catalog = cat;
    } catch (e) {
      error = errorText(e);
    }
  }
  loadClients();

  interface Form { id: number; name: string; confidential: boolean; code: boolean; credentials: boolean; uris: string; scopes: string[]; domains: string; enabled: boolean }
  let form = $state<Form | null>(null);
  let formError = $state('');
  let secretShown = $state<{ client_id: string; secret: string } | null>(null);
  function edit(c: OAuthClient | null) {
    formError = '';
    form = c
      ? { id: c.id, name: c.name, confidential: c.confidential, code: c.grants.includes('authorization_code'), credentials: c.grants.includes('client_credentials'),
          uris: c.redirect_uris.join('\n'), scopes: [...c.scopes], domains: c.domains.filter((d) => d !== '*').join('\n'), enabled: c.enabled }
      : { id: 0, name: '', confidential: false, code: true, credentials: false, uris: '', scopes: ['openid', 'profile', 'email'], domains: '', enabled: true };
  }
  function toggle(list: string[], s: string) {
    const i = list.indexOf(s);
    if (i >= 0) list.splice(i, 1);
    else list.push(s);
  }
  async function saveClient(e: SubmitEvent) {
    e.preventDefault();
    if (!form) return;
    formError = '';
    const body = {
      name: form.name, confidential: form.confidential,
      grants: [...(form.code ? ['authorization_code'] : []), ...(form.credentials ? ['client_credentials'] : [])],
      redirect_uris: form.uris.split('\n').map((x) => x.trim()).filter(Boolean),
      scopes: form.scopes, domains: form.domains.split(/[\s,]+/).filter(Boolean), enabled: form.enabled,
    };
    try {
      if (form.id) {
        await put(`/api/v1/oauth/clients/${form.id}`, body);
        toast('Application saved. Its refresh tokens were dropped, so users authorize it again.');
      } else {
        const r = await post<{ client: OAuthClient; client_secret?: string }>('/api/v1/oauth/clients', body);
        if (r.client_secret) secretShown = { client_id: r.client.client_id, secret: r.client_secret };
        else toast('Application registered.');
      }
      form = null;
      loadClients();
    } catch (err) {
      formError = errorText(err);
    }
  }
  async function rotate(c: OAuthClient) {
    if (!confirm(`Give "${c.name}" a new client secret? The current one stops working at once.`)) return;
    try {
      const r = await post<{ client_secret: string }>(`/api/v1/oauth/clients/${c.id}/secret`);
      secretShown = { client_id: c.client_id, secret: r.client_secret };
      loadClients();
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }
  async function remove(c: OAuthClient) {
    if (!confirm(`Delete "${c.name}"? Its tokens stop working at once.`)) return;
    try {
      await del(`/api/v1/oauth/clients/${c.id}`);
      toast('Application deleted.');
      loadClients();
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }
</script>

<div class="spread"><h1>Sign-in and OAuth</h1></div>
{#if error}<div class="notice error" role="alert">{error}</div>{/if}

<section class="card stack">
  <header>
    <h2>Identity providers</h2>
    <p class="muted">Let people sign in with an account they already have: Microsoft Entra ID, Okta, Google Workspace, Keycloak, Authentik or any
      OpenID Connect provider. The first sign-in creates an account without any access; grant roles under Settings, Users. Existing users link their
      account under Settings. Password sign-in keeps working.</p>
  </header>
  {#each providers as p, i}
    <fieldset>
      <legend>{p.label || 'New provider'}</legend>
      <div class="form-grid">
        <label class="field">Short name<input type="text" bind:value={p.id} required pattern="[a-z0-9][a-z0-9-]*" spellcheck="false" />
          <small>Lower-case letters, digits, dashes. Part of the callback address.</small></label>
        <label class="field">Button label<input type="text" bind:value={p.label} required maxlength="60" placeholder="Corp SSO" />
          <small>The button says "Sign in with {p.label || '...'}".</small></label>
        <label class="field">Issuer<input type="url" bind:value={p.issuer} required placeholder="https://login.microsoftonline.com/TENANT/v2.0" spellcheck="false" />
          <small>Its discovery document is at issuer + /.well-known/openid-configuration.</small></label>
        <label class="field">Client ID<input type="text" bind:value={p.client_id} required spellcheck="false" /></label>
        <label class="field">Client secret
          <input type="password" bind:value={p.client_secret} autocomplete="new-password" placeholder={p.has_secret ? 'unchanged' : 'none (public client)'} /></label>
        <label class="field">More scopes
          <input type="text" value={scopeText(p)} oninput={(e) => (p.scopes = e.currentTarget.value.split(/\s+/).filter(Boolean))} placeholder="openid, email and profile are always asked for" spellcheck="false" /></label>
      </div>
      <p class="hint">Register this callback (redirect) address at the provider:
        <span class="mono">{(callback || origin + '/auth/oidc/{id}/callback').replace('{id}', p.id || '...')}</span></p>
      <div class="row">
        <label class="check"><input type="checkbox" bind:checked={p.enabled} /> Enabled</label>
        <button type="button" class="small danger" onclick={() => providers.splice(i, 1)}>Remove</button>
      </div>
    </fieldset>
  {/each}
  {#if provError}<div class="notice error" role="alert">{provError}</div>{/if}
  <div class="row">
    <button type="button" onclick={addProvider}>Add provider</button>
    <button class="primary" onclick={saveProviders} disabled={provSaving}>{provSaving ? 'Saving...' : 'Save providers'}</button>
  </div>
</section>

<section class="card stack">
  <header class="spread">
    <div>
      <h2>Applications (OAuth clients)</h2>
      <p class="muted">Programs that use ngmym's API, or sign people in with their ngmym account. A user's application gets at most what the user's
        own roles allow; a machine (client credentials) gets exactly the scopes you give it here.</p>
    </div>
    <button class="primary" onclick={() => edit(null)}>Register application</button>
  </header>
  {#if clients.length}
    <div class="table-wrap">
      <table>
        <thead><tr><th>Name</th><th>Client ID</th><th>Type</th><th>Scopes</th><th>Updated</th><th></th></tr></thead>
        <tbody>
          {#each clients as c (c.id)}
            <tr class:off={!c.enabled}>
              <td style="font-weight:600">{c.name}{#if !c.enabled} <span class="muted">(disabled)</span>{/if}</td>
              <td class="mono small">{c.client_id}</td>
              <td>{#if c.dynamic}MCP client (registered itself){:else}{c.grants.includes('client_credentials') ? 'Machine' : ''}{c.grants.length > 1 ? ' + ' : ''}{c.grants.includes('authorization_code') ? (c.confidential ? 'Web app' : 'Public app (PKCE)') : ''}{/if}</td>
              <td class="small">{c.scopes.join(' ')}</td>
              <td class="muted">{dateTime(c.updated_at)}</td>
              <td class="actions">
                <button class="small" onclick={() => edit(c)}>Edit</button>
                {#if c.confidential}<button class="small" onclick={() => rotate(c)}>New secret</button>{/if}
                <button class="small danger" onclick={() => remove(c)}>Delete</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <p class="muted">No applications registered.</p>
  {/if}
  <details>
    <summary>Endpoints</summary>
    <dl class="mono small">
      <dt>Discovery</dt><dd>{origin}/.well-known/openid-configuration</dd>
      <dt>Authorization</dt><dd>{origin}/oauth/authorize (PKCE with S256 required)</dd>
      <dt>Token</dt><dd>{origin}/oauth/token</dd>
      <dt>User info</dt><dd>{origin}/oauth/userinfo</dd>
      <dt>Keys</dt><dd>{origin}/oauth/jwks</dd>
    </dl>
    <p class="hint">Access tokens are JWTs valid for 15 minutes; send them as <code>Authorization: Bearer &lt;token&gt;</code>. Refresh tokens
      (scope offline_access) last 30 days and change on every use. If the admin interface is published under its own name, the issuer is that name.</p>
  </details>
</section>

{#if form}
  <Modal title={form.id ? 'Edit application' : 'Register application'} wide onclose={() => (form = null)}>
    <form id="client-form" class="stack" onsubmit={saveClient}>
      <label class="field">Name<input type="text" bind:value={form.name} required maxlength="100" /></label>
      {#if !form.id}
        <label class="field">Kind
          <select bind:value={form.confidential} onchange={() => { if (!form!.confidential) form!.credentials = false; }}>
            <option value={false}>Public: browser or mobile app (PKCE, no secret)</option>
            <option value={true}>Confidential: server app or machine (has a secret)</option>
          </select>
        </label>
      {/if}
      <fieldset>
        <legend>How it gets tokens</legend>
        <label class="check"><input type="checkbox" bind:checked={form.code} /> For a user, who signs in and allows it (authorization code with PKCE)</label>
        <label class="check"><input type="checkbox" bind:checked={form.credentials} disabled={!form.confidential} /> For itself, with its secret (client credentials){#if !form.confidential} <span class="muted">(confidential only)</span>{/if}</label>
      </fieldset>
      {#if form.code}
        <label class="field">Redirect URIs
          <textarea bind:value={form.uris} rows="2" required placeholder="https://app.example.com/oauth/callback" spellcheck="false"></textarea>
          <small>One per line, matched exactly. https://, http://localhost for desktop tools, or a private-use scheme such as com.example.app:/cb.</small>
        </label>
      {/if}
      <fieldset>
        <legend>Scopes it may be given</legend>
        <div class="scopes">
          {#each catalog?.permission ?? [] as s}
            <label class="check"><input type="checkbox" checked={form.scopes.includes(s.name)} onchange={() => toggle(form!.scopes, s.name)} />
              <span><span class="mono">{s.name}</span> <small class="muted">{s.label}</small></span></label>
          {/each}
          {#if form.code}
            {#each catalog?.identity ?? [] as s}
              <label class="check"><input type="checkbox" checked={form.scopes.includes(s.name)} onchange={() => toggle(form!.scopes, s.name)} />
                <span><span class="mono">{s.name}</span> <small class="muted">{s.label}</small></span></label>
            {/each}
          {/if}
        </div>
      </fieldset>
      <label class="field">Limit to domains (optional)
        <textarea bind:value={form.domains} rows="2" placeholder={'app.example.com\n*.team.example.com'} spellcheck="false"></textarea>
        <small>Its tokens then only see and change hosts whose domains all fall inside this list. Empty: no extra limit.</small>
      </label>
      {#if form.id}<label class="check"><input type="checkbox" bind:checked={form.enabled} /> Enabled (turning it off ends its tokens at once)</label>{/if}
      {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (form = null)}>Cancel</button>
      <button class="primary" form="client-form">{form?.id ? 'Save' : 'Register'}</button>
    {/snippet}
  </Modal>
{/if}

{#if secretShown}
  <Modal title="Client credentials" onclose={() => (secretShown = null)}>
    <p>Copy the secret now. It is shown only this once.</p>
    <label class="field">Client ID<input type="text" readonly value={secretShown.client_id} class="mono" onfocus={(e) => e.currentTarget.select()} /></label>
    <label class="field">Client secret<input type="text" readonly value={secretShown.secret} class="mono" onfocus={(e) => e.currentTarget.select()} /></label>
    {#snippet footer()}
      <button onclick={() => navigator.clipboard?.writeText(secretShown!.secret).then(() => toast('Copied.'))}>Copy secret</button>
      <button class="primary" onclick={() => (secretShown = null)}>Done</button>
    {/snippet}
  </Modal>
{/if}

<style>
  section { margin-bottom: 16px; }
  h2 { font-size: 14px; margin: 0 0 4px; }
  fieldset { border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin: 0; display: flex; flex-direction: column; gap: 8px; }
  legend { font-size: 12.5px; font-weight: 600; color: var(--text-2); padding: 0 6px; }
  .form-grid { grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .scopes { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 6px 14px; }
  .small { font-size: 12px; }
  tr.off td { opacity: 0.6; }
  td.actions { text-align: right; white-space: nowrap; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 8px 0; }
  dt { color: var(--text-2); }
  dd { margin: 0; word-break: break-all; }
</style>
