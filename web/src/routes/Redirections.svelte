<script lang="ts">
  // Redirection hosts and 404 hosts: two small kinds of host that do not
  // proxy anywhere. `kind` picks which one this screen manages.
  import { get, post, put, del, errorText, applyOK, type RedirectionHost, type DeadHost, type Certificate, type Applied } from '../lib/api';
  import { can, toast } from '../lib/state.svelte';
  import Modal from '../components/Modal.svelte';
  import TableHead from '../components/TableHead.svelte';
  import SearchBox from '../components/SearchBox.svelte';
  import { TableView, type Column } from '../lib/table.svelte';

  let { kind }: { kind: 'redirect' | 'dead' } = $props();
  const path = $derived(kind === 'redirect' ? '/api/v1/redirection-hosts' : '/api/v1/dead-hosts');
  const noun = $derived(kind === 'redirect' ? 'redirection' : '404 host');

  type Row = RedirectionHost & DeadHost;
  let rows = $state<Row[]>([]);
  let certs = $state<Certificate[]>([]);
  let loading = $state(true);
  let error = $state('');
  let editing = $state<Row | null>(null);
  let domainsText = $state('');
  let formError = $state('');
  let applyError = $state('');
  let saving = $state(false);

  async function load() {
    try {
      [rows, certs] = await Promise.all([get<Row[]>(path), get<Certificate[]>('/api/v1/certificates')]);
      error = '';
    } catch (e) {
      error = errorText(e);
    } finally {
      loading = false;
    }
  }
  $effect(() => {
    void path;
    loading = true;
    load();
  });

  const blank = (): Row => ({
    id: 0, enabled: true, domains: [], forward_scheme: 'auto', forward_domain: '', http_code: 301, preserve_path: true,
    certificate_id: null, ssl_forced: false, advanced_config: '',
  });

  function edit(r: Row | null) {
    editing = r ? JSON.parse(JSON.stringify(r)) : blank();
    domainsText = editing!.domains.join('\n');
    formError = applyError = '';
  }

  function body(r: Row) {
    const domains = domainsText.split(/[\s,]+/).filter(Boolean);
    const certificate_id = r.certificate_id || null;
    return kind === 'redirect'
      ? { enabled: r.enabled, domains, forward_scheme: r.forward_scheme, forward_domain: r.forward_domain, http_code: Number(r.http_code),
          preserve_path: r.preserve_path, certificate_id, ssl_forced: false, advanced_config: r.advanced_config }
      : { enabled: r.enabled, domains, certificate_id };
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    saving = true;
    formError = applyError = '';
    try {
      const res = editing.id ? await put<Applied<Row>>(`${path}/${editing.id}`, body(editing)) : await post<Applied<Row>>(path, body(editing));
      await load();
      if (applyOK(res.apply)) {
        toast(`Saved and applied.`);
        editing = null;
      } else {
        applyError = res.apply?.error ?? res.apply?.status ?? '';
        editing = { ...editing, id: res.item.id };
      }
    } catch (err) {
      formError = errorText(err);
    } finally {
      saving = false;
    }
  }

  async function toggle(r: Row) {
    domainsText = r.domains.join('\n');
    try {
      const res = await put<Applied<Row>>(`${path}/${r.id}`, body({ ...r, enabled: !r.enabled }));
      toast(applyOK(res.apply) ? (r.enabled ? 'Disabled.' : 'Enabled.') : `Saved, but not live: ${res.apply?.error ?? ''}`, applyOK(res.apply) ? 'ok' : 'error');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  async function remove(r: Row) {
    if (!confirm(`Delete the ${noun} for ${r.domains.join(', ')}?`)) return;
    try {
      await del(`${path}/${r.id}`);
      toast('Deleted.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  const usable = $derived(certs.filter((c) => c.status === 'valid' || c.status === 'renewing' || c.id === editing?.certificate_id));
  const target = (r: Row) => `${r.forward_scheme === 'auto' ? 'same scheme' : r.forward_scheme}://${r.forward_domain}${r.preserve_path ? '/...' : ''}`;

  // ---- sorting and search ----
  const view = new TableView();
  const certName = (r: Row) => (r.certificate_id ? (certs.find((c) => c.id === r.certificate_id)?.name ?? 'certificate') : '');
  const columns = $derived<Column<Row>[]>([
    { key: 'domains', label: 'Domains', sort: (r) => r.domains[0] },
    ...(kind === 'redirect'
      ? [
          { key: 'target', label: 'Redirects to', sort: (r: Row) => target(r) },
          { key: 'code', label: 'Code', sort: (r: Row) => (r as RedirectionHost).http_code }
        ]
      : []),
    { key: 'tls', label: 'TLS', sort: (r) => certName(r) },
    { key: 'state', label: 'State', sort: (r) => (r.enabled ? 'Enabled' : 'Disabled') },
    { key: 'actions', label: '' }
  ]);
  const shown = $derived(view.apply(rows, columns, (r) =>
    [...r.domains, kind === 'redirect' ? target(r) + ' ' + (r as RedirectionHost).http_code : '', certName(r) || 'HTTP only', r.enabled ? 'Enabled' : 'Disabled'].join(' ')));
</script>

<div class="spread">
  <div>
    <h1>{kind === 'redirect' ? 'Redirection hosts' : '404 hosts'}</h1>
    <p class="muted">{kind === 'redirect'
      ? 'Send every request for a domain to another address.'
      : 'Answer "not found" for domains that should point nowhere, instead of falling through to another site.'}</p>
  </div>
  {#if can.configWrite}<button class="primary" onclick={() => edit(null)}>Add {noun}</button>{/if}
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}

<SearchBox {view} shown={shown.length} total={rows.length} placeholder="Search" />

<div class="card flush">
  {#if shown.length}
    <div class="table-wrap">
      <table>
        <TableHead {view} columns={columns} />
        <tbody>
          {#each shown as r (r.id)}
            <tr>
              <td>{#each r.domains as d}<div class="mono">{d}</div>{/each}</td>
              {#if kind === 'redirect'}
                <td class="mono">{target(r)}</td>
                <td class="num">{r.http_code}</td>
              {/if}
              <td>{#if r.certificate_id}<span class="badge good">{certs.find((c) => c.id === r.certificate_id)?.name ?? 'certificate'}</span>{:else}<span class="muted">HTTP only</span>{/if}</td>
              <td><span class="badge {r.enabled ? 'good' : ''}">{r.enabled ? 'Enabled' : 'Disabled'}</span></td>
              <td class="actions">
                {#if can.configWrite}<button class="small" onclick={() => toggle(r)}>{r.enabled ? 'Disable' : 'Enable'}</button>{/if}
                <button class="small" onclick={() => edit(r)}>{can.configWrite ? 'Edit' : 'View'}</button>
                {#if can.configWrite}<button class="small danger" onclick={() => remove(r)}>Delete</button>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else if rows.length}
    <div class="empty">Nothing matches "{view.query.trim()}". <button class="link" onclick={() => (view.query = '')}>Clear the search</button></div>
  {:else}
    <div class="empty">{loading ? 'Loading...' : `No ${noun}s yet.`}</div>
  {/if}
</div>

{#if editing}
  <Modal title={`${editing.id ? 'Edit' : 'Add'} ${noun}`} onclose={() => (editing = null)}>
    <form id="rd-form" class="stack" onsubmit={save}>
      <label class="field">Domain names
        <textarea bind:value={domainsText} rows="2" required placeholder="old.example.com" style="min-height:54px"></textarea>
        <small>One per line.</small>
      </label>
      {#if kind === 'redirect'}
        <div class="form-grid" style="grid-template-columns: 150px 1fr">
          <label class="field">Scheme
            <select bind:value={editing.forward_scheme}>
              <option value="auto">Same as request</option><option value="https">https</option><option value="http">http</option>
            </select>
          </label>
          <label class="field">Redirect to
            <input type="text" bind:value={editing.forward_domain} required placeholder="new.example.com" spellcheck="false" />
            <small>A host name, optionally with a port.</small>
          </label>
        </div>
        <div class="form-grid">
          <label class="field">Redirect type
            <select bind:value={editing.http_code}>
              <option value={301}>301 Permanent</option><option value={302}>302 Temporary</option>
              <option value={307}>307 Temporary, keep method</option><option value={308}>308 Permanent, keep method</option>
            </select>
          </label>
          <label class="check" style="padding-top:20px"><input type="checkbox" bind:checked={editing.preserve_path} /> Keep the path and query string</label>
        </div>
      {/if}
      <label class="field">Certificate
        <select bind:value={editing.certificate_id}>
          <option value={null}>None (HTTP only)</option>
          {#each usable as c}<option value={c.id}>{c.name} ({c.domains.join(', ')})</option>{/each}
        </select>
        <small>With a certificate the host also answers on HTTPS.</small>
      </label>
      <label class="check"><input type="checkbox" bind:checked={editing.enabled} /> Enabled</label>
      {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
      {#if applyError}
        <div class="notice error" role="alert">Saved, but not live: nginx is still on the previous configuration.<pre>{applyError}</pre></div>
      {/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (editing = null)}>Cancel</button>
      <button class="primary" form="rd-form" disabled={saving || !can.configWrite}>{saving ? 'Applying...' : 'Save and apply'}</button>
    {/snippet}
  </Modal>
{/if}
