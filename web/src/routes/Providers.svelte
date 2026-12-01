<script lang="ts">
  import { get, post, del, errorText, type ACMECA, type DNSPlugin, type DNSCredential } from '../lib/api';
  import { auth, toast } from '../lib/state.svelte';
  import Modal from '../components/Modal.svelte';

  let cas = $state<ACMECA[]>([]);
  let plugins = $state<DNSPlugin[]>([]);
  let problems = $state<string[]>([]);
  let creds = $state<DNSCredential[]>([]);
  let error = $state('');
  let loading = $state(true);
  const admin = $derived(!!auth.user?.is_admin);

  async function load() {
    try {
      const [c, p, d] = await Promise.all([
        get<ACMECA[]>('/api/v1/acme-cas'),
        get<{ providers: DNSPlugin[]; problems: string[] | null }>('/api/v1/dns-providers'),
        get<DNSCredential[]>('/api/v1/dns-credentials'),
      ]);
      [cas, plugins, problems, creds, error] = [c, p.providers, p.problems ?? [], d, ''];
    } catch (e) {
      error = errorText(e);
    } finally {
      loading = false;
    }
  }
  load();

  // ---- DNS credentials: the form is built from the plugin's field list ----
  let addingCred = $state(false);
  let credType = $state('');
  let credName = $state('');
  let credValues = $state<Record<string, string>>({});
  let credError = $state('');
  let busy = $state(false);
  const plugin = $derived(plugins.find((p) => p.type === credType));

  function openCred() {
    credType = plugins[0]?.type ?? '';
    credName = '';
    credValues = {};
    credError = '';
    addingCred = true;
  }

  async function saveCred(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    credError = '';
    // Send only fields of the chosen plugin that have a value.
    const config: Record<string, string> = {};
    for (const f of plugin?.fields ?? []) if (credValues[f.name]) config[f.name] = credValues[f.name];
    try {
      await post('/api/v1/dns-credentials', { name: credName, provider: credType, config });
      addingCred = false;
      toast('DNS credential saved.');
      load();
    } catch (err) {
      credError = errorText(err);
    } finally {
      busy = false;
    }
  }

  async function removeCred(c: DNSCredential) {
    if (!confirm(`Delete the DNS credential "${c.name}"?`)) return;
    try {
      await del(`/api/v1/dns-credentials/${c.id}`);
      toast('Credential deleted.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  async function reloadPlugins() {
    try {
      const p = await post<{ providers: DNSPlugin[]; problems: string[] }>('/api/v1/dns-providers/reload');
      plugins = p.providers;
      problems = p.problems ?? [];
      toast(`Plugins reloaded: ${p.providers.length} provider types available.`);
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }

  // ---- certificate authorities ----
  let addingCA = $state(false);
  let ca = $state({ name: '', label: '', directory_url: '', eab_kid: '', eab_hmac: '', ca_cert: '' });
  let caError = $state('');

  function openCA() {
    ca = { name: '', label: '', directory_url: '', eab_kid: '', eab_hmac: '', ca_cert: '' };
    caError = '';
    addingCA = true;
  }

  async function saveCA(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    caError = '';
    try {
      await post('/api/v1/acme-cas', ca);
      addingCA = false;
      toast('Certificate authority added.');
      load();
    } catch (err) {
      caError = errorText(err);
    } finally {
      busy = false;
    }
  }

  async function removeCA(c: ACMECA) {
    if (!confirm(`Remove the certificate authority "${c.label}"?`)) return;
    try {
      await del(`/api/v1/acme-cas/${c.id}`);
      toast('Certificate authority removed.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  const pluginLabel = (type: string) => plugins.find((p) => p.type === type)?.label ?? `${type} (plugin not installed)`;
</script>

<h1>Certificate authorities and DNS providers</h1>
{#if error}<div class="notice error" role="alert">{error}</div>{/if}

<section class="card flush">
  <header class="spread">
    <div><h2>Certificate authorities</h2><p class="muted">Any CA that speaks the ACME protocol can issue certificates.</p></div>
    {#if admin}<button onclick={openCA}>Add certificate authority</button>{/if}
  </header>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Name</th><th>Directory URL</th><th>Notes</th><th></th></tr></thead>
      <tbody>
        {#each cas as c (c.id)}
          <tr>
            <td><div style="font-weight:600">{c.label}</div><div class="mono muted">{c.name}</div></td>
            <td class="mono">{c.directory_url}</td>
            <td>
              {#if c.builtin}<span class="badge">Built in</span>{/if}
              {#if c.has_eab}<span class="badge">Account binding</span>{/if}
              {#if c.ca_cert}<span class="badge">Private trust anchor</span>{/if}
            </td>
            <td class="actions">{#if admin && !c.builtin}<button class="small danger" onclick={() => removeCA(c)}>Remove</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</section>

<section class="card flush">
  <header class="spread">
    <div><h2>DNS credentials</h2><p class="muted">Used for DNS validation, which wildcard certificates require. Values are stored encrypted and never shown again.</p></div>
    {#if admin}<button onclick={openCred} disabled={!plugins.length}>Add DNS credential</button>{/if}
  </header>
  {#if creds.length}
    <div class="table-wrap">
      <table>
        <thead><tr><th>Name</th><th>Provider</th><th></th></tr></thead>
        <tbody>
          {#each creds as c (c.id)}
            <tr>
              <td style="font-weight:600">{c.name}</td>
              <td>{pluginLabel(c.provider)}</td>
              <td class="actions">{#if admin}<button class="small danger" onclick={() => removeCred(c)}>Delete</button>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <div class="empty">{loading ? 'Loading...' : 'No DNS credentials yet.'}</div>
  {/if}
</section>

<section class="card">
  <header class="spread">
    <div><h2>DNS provider plugins</h2>
      <p class="muted">Add providers by placing a program and its manifest in the plugins directory on the server (<code>/etc/ngmym/plugins/dns</code>).</p></div>
    {#if admin}<button onclick={reloadPlugins}>Reload plugins</button>{/if}
  </header>
  <div class="plugins">
    {#each plugins as p (p.type)}
      <div class="plugin">
        <div class="row"><h3>{p.label}</h3><span class="badge">{p.source === 'builtin' ? 'Built in' : 'Plugin'}</span></div>
        <div class="mono muted">{p.type}</div>
        {#if p.description}<p class="dim desc">{p.description}</p>{/if}
        <p class="muted desc">Fields: {p.fields.length ? p.fields.map((f) => f.label + (f.required ? ' (required)' : '')).join(', ') : 'none'}</p>
      </div>
    {/each}
  </div>
  {#if problems.length}
    <div class="notice warn" style="margin-top:12px">
      Some plugins were found but not loaded:
      <pre>{problems.join('\n')}</pre>
    </div>
  {/if}
</section>

{#if addingCred}
  <Modal title="Add DNS credential" onclose={() => (addingCred = false)}>
    <form id="cred-form" class="stack" onsubmit={saveCred}>
      <div class="form-grid">
        <label class="field">Provider
          <select bind:value={credType} onchange={() => (credValues = {})}>
            {#each plugins as p}<option value={p.type}>{p.label}</option>{/each}
          </select>
        </label>
        <label class="field">Name
          <input type="text" bind:value={credName} required maxlength="100" placeholder="Production AWS account" />
        </label>
      </div>
      {#if plugin?.description}<p class="hint">{plugin.description}</p>{/if}
      {#each plugin?.fields ?? [] as f (credType + f.name)}
        <label class="field">{f.label}{f.required ? '' : ' (optional)'}
          <input type={f.secret ? 'password' : 'text'} bind:value={credValues[f.name]} required={f.required}
            autocomplete={f.secret ? 'new-password' : 'off'} spellcheck="false" />
          {#if f.help}<small>{f.help}</small>{/if}
        </label>
      {/each}
      {#if credError}<div class="notice error" role="alert">{credError}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (addingCred = false)}>Cancel</button>
      <button class="primary" form="cred-form" disabled={busy}>Save</button>
    {/snippet}
  </Modal>
{/if}

{#if addingCA}
  <Modal title="Add certificate authority" onclose={() => (addingCA = false)}>
    <form id="ca-form" class="stack" onsubmit={saveCA}>
      <div class="form-grid">
        <label class="field">Display name
          <input type="text" bind:value={ca.label} required placeholder="ZeroSSL" />
        </label>
        <label class="field">Key
          <input type="text" bind:value={ca.name} required pattern="[a-z][a-z0-9_\-]*" placeholder="zerossl" spellcheck="false" />
          <small>Lowercase letters, digits, - and _. Cannot be changed later.</small>
        </label>
      </div>
      <label class="field">ACME directory URL
        <input type="url" bind:value={ca.directory_url} required placeholder="https://acme.zerossl.com/v2/DV90" spellcheck="false" />
      </label>
      <div class="form-grid">
        <label class="field">Account binding key ID (optional)
          <input type="text" bind:value={ca.eab_kid} autocomplete="off" spellcheck="false" />
        </label>
        <label class="field">Account binding HMAC key (optional)
          <input type="password" bind:value={ca.eab_hmac} autocomplete="new-password" />
        </label>
      </div>
      <p class="hint">Some CAs require external account binding: they give you a key ID and an HMAC key when you sign up.</p>
      <label class="field">Trust anchor (optional)
        <textarea bind:value={ca.ca_cert} spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
        <small>Only for a private CA whose own HTTPS certificate is not publicly trusted.</small>
      </label>
      {#if caError}<div class="notice error" role="alert">{caError}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (addingCA = false)}>Cancel</button>
      <button class="primary" form="ca-form" disabled={busy}>Add</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .plugins { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }
  .plugin { border: 1px solid var(--border); border-radius: 8px; padding: 12px; }
  .desc { margin-top: 6px; font-size: 12.5px; }
</style>
