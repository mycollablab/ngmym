<script lang="ts">
  import { get, post, del, errorText, type Certificate, type ACMECA, type DNSCredential } from '../lib/api';
  import { auth, can, toast } from '../lib/state.svelte';
  import { date, relative } from '../lib/format';
  import Modal from '../components/Modal.svelte';
  import TableHead from '../components/TableHead.svelte';
  import SearchBox from '../components/SearchBox.svelte';
  import { TableView, type Column } from '../lib/table.svelte';

  let certs = $state<Certificate[]>([]);
  let cas = $state<ACMECA[]>([]);
  let creds = $state<DNSCredential[]>([]);
  let loading = $state(true);
  let error = $state('');
  let adding = $state(false);
  let formError = $state('');
  let busy = $state(false);
  let detail = $state<Certificate | null>(null);

  let form = $state({ domains: '', email: '', ca: 'letsencrypt', challenge: 'http-01', dns_credential_id: null as number | null, key_type: 'ec256' });

  async function load() {
    try {
      [certs, cas, creds] = await Promise.all([
        get<Certificate[]>('/api/v1/certificates'), get<ACMECA[]>('/api/v1/acme-cas'), get<DNSCredential[]>('/api/v1/dns-credentials'),
      ]);
      error = '';
    } catch (e) {
      error = errorText(e);
    } finally {
      loading = false;
    }
  }
  load();

  // Issuance runs in the background: poll while anything is in flight.
  const inFlight = $derived(certs.some((c) => c.status === 'pending' || c.status === 'renewing'));
  $effect(() => {
    if (!inFlight) return;
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  });

  function open() {
    form = { domains: '', email: auth.user?.email ?? '', ca: 'letsencrypt', challenge: 'http-01', dns_credential_id: creds[0]?.id ?? null, key_type: 'ec256' };
    formError = '';
    adding = true;
  }

  const domains = $derived(form.domains.split(/[\s,]+/).filter(Boolean));
  // Wildcards asked for without the domain they hang under.
  const bareMissing = $derived(domains.filter((d) => d.startsWith('*.')).map((d) => d.slice(2)).filter((b) => !domains.some((d) => d.toLowerCase() === b.toLowerCase())));
  function addBare() {
    form.domains = [...domains, ...bareMissing].join('\n');
  }
  const hasWildcard = $derived(domains.some((d) => d.startsWith('*.')));
  $effect(() => {
    if (hasWildcard) form.challenge = 'dns-01';
  });

  async function request(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    formError = '';
    try {
      await post('/api/v1/certificates', {
        domains, email: form.email, ca: form.ca, challenge: form.challenge, key_type: form.key_type,
        dns_credential_id: form.challenge === 'dns-01' ? form.dns_credential_id : null,
      });
      adding = false;
      toast('Certificate requested. This usually takes under a minute.');
      load();
    } catch (err) {
      formError = errorText(err);
    } finally {
      busy = false;
    }
  }

  // ---- upload an existing certificate ----
  let uploading = $state(false);
  let upload = $state({ name: '', certificate: '', key: '' });
  let uploadError = $state('');

  async function saveUpload(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    uploadError = '';
    try {
      await post('/api/v1/certificates/custom', upload);
      uploading = false;
      toast('Certificate uploaded. Assign it to a host to use it.');
      load();
    } catch (err) {
      uploadError = errorText(err);
    } finally {
      busy = false;
    }
  }

  // Lets the user pick a .pem file instead of pasting its text.
  async function readFile(e: Event, field: 'certificate' | 'key') {
    const file = (e.currentTarget as HTMLInputElement).files?.[0];
    if (file) upload[field] = await file.text();
  }

  async function renew(c: Certificate) {
    try {
      await post(`/api/v1/certificates/${c.id}/renew`);
      toast('Renewal started.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  async function remove(c: Certificate) {
    if (!confirm(`Delete the certificate "${c.name}" and its key?`)) return;
    try {
      await del(`/api/v1/certificates/${c.id}`);
      toast('Certificate deleted.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  const statusMeta: Record<string, { tone: string; label: string }> = {
    valid: { tone: 'good', label: 'Valid' },
    pending: { tone: 'warn', label: 'Issuing' },
    renewing: { tone: 'warn', label: 'Renewing' },
    error: { tone: 'bad', label: 'Failed' },
    expired: { tone: 'bad', label: 'Expired' },
  };
  const meta = (c: Certificate) => statusMeta[c.status] ?? { tone: '', label: c.status };
  const caLabel = (name: string) => cas.find((c) => c.name === name)?.label ?? name;
  const expiringSoon = (c: Certificate) => c.not_after != null && c.not_after - Date.now() / 1000 < 7 * 86400 && c.status !== 'expired';

  // ---- sorting and search ----
  const view = new TableView();
  const issuer = (c: Certificate) => (c.source === 'custom' ? 'Uploaded' : `${caLabel(c.directory)} ${c.challenge === 'dns-01' ? 'DNS validation' : 'HTTP validation'}`);
  const columns: Column<Certificate>[] = [
    { key: 'name', label: 'Name and domains', sort: (c) => c.name },
    { key: 'issuer', label: 'Issued by', sort: (c) => issuer(c) },
    { key: 'status', label: 'Status', sort: (c) => meta(c).label },
    { key: 'expires', label: 'Expires', sort: (c) => c.not_after },
    { key: 'renews', label: 'Renews', sort: (c) => (c.source === 'custom' ? null : c.renew_after) },
    { key: 'actions', label: '' }
  ];
  const shown = $derived(view.apply(certs, columns, (c) => [c.name, ...c.domains, issuer(c), meta(c).label].join(' ')));
</script>

<div class="spread">
  <h1>Certificates</h1>
  <div class="row">
    {#if can.configWrite && can.everywhere}<button onclick={() => { upload = { name: '', certificate: '', key: '' }; uploadError = ''; uploading = true; }}>Upload certificate</button>{/if}
    {#if can.configWrite}<button class="primary" onclick={open}>Request certificate</button>{/if}
  </div>
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}
{#if certs.some(expiringSoon)}
  <div class="notice warn">A certificate expires within 7 days. If ngmym issued it, check its error below; if it was uploaded, upload its replacement.</div>
{/if}

<SearchBox {view} shown={shown.length} total={certs.length} placeholder="Search certificates" />

<div class="card flush">
  {#if shown.length}
    <div class="table-wrap">
      <table>
        <TableHead {view} columns={columns} />
        <tbody>
          {#each shown as c (c.id)}
            <tr>
              <td>
                <div style="font-weight:600">{c.name}</div>
                <div class="mono muted">{c.domains.join(', ')}</div>
              </td>
              <td>
                {#if c.source === 'custom'}Uploaded<div class="muted" style="font-size:12px">not renewed by ngmym</div>
                {:else}{caLabel(c.directory)}<div class="muted" style="font-size:12px">{c.challenge === 'dns-01' ? 'DNS validation' : 'HTTP validation'}</div>{/if}
              </td>
              <td>
                <span class="badge {meta(c).tone}">{meta(c).label}</span>
                {#if c.last_error}<div><button class="link" style="font-size:12px" onclick={() => (detail = c)}>Show error</button></div>{/if}
              </td>
              <td class="nowrap">{date(c.not_after)}<div class="muted" style="font-size:12px">{c.not_after ? relative(c.not_after) : ''}</div></td>
              <td class="nowrap muted">{c.source === 'custom' ? 'manually' : c.status === 'error' ? `retry ${relative(c.renew_after)}` : c.renew_after ? relative(c.renew_after) : '-'}</td>
              <td class="actions">
                {#if c.source !== 'custom' && can.configWrite}<button class="small" onclick={() => renew(c)} disabled={c.status === 'pending' || c.status === 'renewing'}>{c.not_after ? 'Renew now' : 'Retry'}</button>{/if}
                {#if can.configWrite}<button class="small danger" onclick={() => remove(c)}>Delete</button>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else if certs.length}
    <div class="empty">Nothing matches "{view.query.trim()}". <button class="link" onclick={() => (view.query = '')}>Clear the search</button></div>
  {:else}
    <div class="empty">{loading ? 'Loading...' : 'No certificates yet.'}</div>
  {/if}
</div>

{#if adding}
  <Modal title="Request certificate" onclose={() => (adding = false)}>
    <form id="cert-form" class="stack" onsubmit={request}>
      <label class="field">Domain names
        <textarea bind:value={form.domains} rows="2" required placeholder="app.example.com" style="min-height:54px"></textarea>
        <small>One per line. Wildcards (*.example.com) need DNS validation.</small>
      </label>
      {#if bareMissing.length}
        <div class="notice" role="status">
          A wildcard does not cover the domain itself: <span class="mono">*.{bareMissing[0]}</span> is not valid for <span class="mono">{bareMissing[0]}</span>.
          <button type="button" class="small" onclick={addBare}>Add {bareMissing.join(', ')}</button>
        </div>
      {/if}
      <div class="form-grid">
        <label class="field">Certificate authority
          <select bind:value={form.ca}>{#each cas as ca}<option value={ca.name}>{ca.label}</option>{/each}</select>
        </label>
        <label class="field">Contact email
          <input type="email" bind:value={form.email} required />
        </label>
      </div>
      <div class="form-grid">
        <label class="field">Validation
          <select bind:value={form.challenge} disabled={hasWildcard}>
            <option value="http-01">HTTP (the domain must be a proxy host)</option>
            <option value="dns-01">DNS (a TXT record through a DNS provider)</option>
          </select>
        </label>
        <label class="field">Key type
          <select bind:value={form.key_type}>
            <option value="ec256">ECDSA P-256 (recommended)</option><option value="ec384">ECDSA P-384</option>
            <option value="rsa2048">RSA 2048</option><option value="rsa4096">RSA 4096</option>
          </select>
        </label>
      </div>
      {#if form.challenge === 'dns-01'}
        <label class="field">DNS credential
          <select bind:value={form.dns_credential_id} required>
            {#each creds as c}<option value={c.id}>{c.name} ({c.provider})</option>{/each}
          </select>
          {#if !creds.length}<small>No DNS credentials yet. Add one under <a href="#/providers">CAs and DNS</a>.</small>{/if}
        </label>
      {:else}
        <p class="hint">For HTTP validation, each domain must already be a proxy host here and reachable from the internet on port 80.</p>
      {/if}
      {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (adding = false)}>Cancel</button>
      <button class="primary" form="cert-form" disabled={busy || (form.challenge === 'dns-01' && !creds.length)}>Request</button>
    {/snippet}
  </Modal>
{/if}

{#if uploading}
  <Modal title="Upload certificate" wide onclose={() => (uploading = false)}>
    <form id="upload-form" class="stack" onsubmit={saveUpload}>
      <p class="dim">For a certificate you obtained elsewhere. ngmym serves it but cannot renew it: upload its replacement before it expires.</p>
      <label class="field">Name (optional)
        <input type="text" bind:value={upload.name} maxlength="200" placeholder="Taken from the certificate when empty" />
      </label>
      <label class="field">Certificate, followed by its intermediate certificates (PEM)
        <textarea bind:value={upload.certificate} required spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea>
        <input type="file" accept=".pem,.crt,.cer,.txt" onchange={(e) => readFile(e, 'certificate')} aria-label="Certificate file" />
      </label>
      <label class="field">Private key (PEM, not password protected)
        <textarea bind:value={upload.key} required spellcheck="false" placeholder="-----BEGIN PRIVATE KEY-----"></textarea>
        <input type="file" accept=".pem,.key,.txt" onchange={(e) => readFile(e, 'key')} aria-label="Key file" />
      </label>
      {#if uploadError}<div class="notice error" role="alert">{uploadError}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (uploading = false)}>Cancel</button>
      <button class="primary" form="upload-form" disabled={busy}>Upload</button>
    {/snippet}
  </Modal>
{/if}

{#if detail}
  <Modal title={`Last error for ${detail.name}`} onclose={() => (detail = null)}>
    <p class="dim">Failed attempts in a row: {detail.failures}. Next automatic retry {relative(detail.renew_after)}.
      {#if detail.not_after}The current certificate stays in use until then.{/if}</p>
    <div class="notice error"><pre style="margin:0">{detail.last_error}</pre></div>
  </Modal>
{/if}
