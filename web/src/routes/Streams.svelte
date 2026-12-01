<script lang="ts">
  import { get, post, put, del, errorText, applyOK, type Stream, type Applied } from '../lib/api';
  import { can, toast } from '../lib/state.svelte';

  // Streams are not tied to a domain, so they need an account without a domain limit.
  const writable = $derived(can.configWrite && can.everywhere);
  import Modal from '../components/Modal.svelte';
  import TableHead from '../components/TableHead.svelte';
  import SearchBox from '../components/SearchBox.svelte';
  import { TableView, type Column } from '../lib/table.svelte';

  let rows = $state<Stream[]>([]);
  let enabled = $state(true);
  let loading = $state(true);
  let error = $state('');
  let editing = $state<Stream | null>(null);
  let formError = $state('');
  let applyError = $state('');
  let saving = $state(false);

  async function load() {
    try {
      const [s, st] = await Promise.all([get<Stream[]>('/api/v1/streams'), get<{ enabled: boolean }>('/api/v1/streams/status')]);
      [rows, enabled, error] = [s, st.enabled, ''];
    } catch (e) {
      error = errorText(e);
    } finally {
      loading = false;
    }
  }
  load();

  function edit(s: Stream | null) {
    editing = s ? { ...s } : { id: 0, enabled: true, listen_port: 0, tcp: true, udp: false, forward_host: '', forward_port: 0 };
    formError = applyError = '';
  }

  const body = (s: Stream) => ({ enabled: s.enabled, listen_port: Number(s.listen_port), tcp: s.tcp, udp: s.udp, forward_host: s.forward_host, forward_port: Number(s.forward_port) });

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    saving = true;
    formError = applyError = '';
    try {
      const res = editing.id ? await put<Applied<Stream>>(`/api/v1/streams/${editing.id}`, body(editing)) : await post<Applied<Stream>>('/api/v1/streams', body(editing));
      await load();
      if (applyOK(res.apply)) {
        toast('Stream saved and applied.');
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

  async function toggle(s: Stream) {
    try {
      const res = await put<Applied<Stream>>(`/api/v1/streams/${s.id}`, body({ ...s, enabled: !s.enabled }));
      toast(applyOK(res.apply) ? (s.enabled ? 'Stream disabled.' : 'Stream enabled.') : `Saved, but not live: ${res.apply?.error ?? ''}`, applyOK(res.apply) ? 'ok' : 'error');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  async function remove(s: Stream) {
    if (!confirm(`Delete the stream on port ${s.listen_port}?`)) return;
    try {
      await del(`/api/v1/streams/${s.id}`);
      toast('Stream deleted.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  const proto = (s: Stream) => [s.tcp ? 'TCP' : '', s.udp ? 'UDP' : ''].filter(Boolean).join(' and ');

  // ---- sorting and search ----
  const view = new TableView();
  const columns: Column<Stream>[] = [
    { key: 'port', label: 'Listens on', sort: (s) => s.listen_port },
    { key: 'proto', label: 'Protocol', sort: (s) => proto(s) },
    { key: 'target', label: 'Forwards to', sort: (s) => `${s.forward_host}:${s.forward_port}` },
    { key: 'state', label: 'State', sort: (s) => (s.enabled ? 'Enabled' : 'Disabled') },
    { key: 'actions', label: '' }
  ];
  const shown = $derived(view.apply(rows, columns, (s) =>
    [`port ${s.listen_port}`, proto(s), `${s.forward_host}:${s.forward_port}`, s.enabled ? 'Enabled' : 'Disabled'].join(' ')));
</script>

<div class="spread">
  <div>
    <h1>Streams</h1>
    <p class="muted">Forward raw TCP or UDP ports (databases, mail, game servers) to another machine.</p>
  </div>
  {#if writable}<button class="primary" onclick={() => edit(null)} disabled={!enabled}>Add stream</button>{/if}
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}
{#if !enabled && !loading}
  <div class="notice warn">
    Streams are not available on this server. nginx needs its stream module (on Debian and Ubuntu: <code>apt install libnginx-mod-stream</code>),
    then run <code>ngmym install</code> again so ngmym is hooked into it.
  </div>
{/if}

<SearchBox {view} shown={shown.length} total={rows.length} placeholder="Search streams" />

<div class="card flush">
  {#if shown.length}
    <div class="table-wrap">
      <table>
        <TableHead {view} columns={columns} />
        <tbody>
          {#each shown as s (s.id)}
            <tr>
              <td class="num">port {s.listen_port}</td>
              <td>{proto(s)}</td>
              <td class="mono">{s.forward_host}:{s.forward_port}</td>
              <td><span class="badge {s.enabled ? 'good' : ''}">{s.enabled ? 'Enabled' : 'Disabled'}</span></td>
              <td class="actions">
                {#if writable}<button class="small" onclick={() => toggle(s)}>{s.enabled ? 'Disable' : 'Enable'}</button>{/if}
                <button class="small" onclick={() => edit(s)}>{writable ? 'Edit' : 'View'}</button>
                {#if writable}<button class="small danger" onclick={() => remove(s)}>Delete</button>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else if rows.length}
    <div class="empty">Nothing matches "{view.query.trim()}". <button class="link" onclick={() => (view.query = '')}>Clear the search</button></div>
  {:else}
    <div class="empty">{loading ? 'Loading...' : 'No streams yet.'}</div>
  {/if}
</div>

{#if editing}
  <Modal title={editing.id ? 'Edit stream' : 'Add stream'} onclose={() => (editing = null)}>
    <form id="stream-form" class="stack" onsubmit={save}>
      <div class="form-grid">
        <label class="field">Listen on port
          <input type="number" bind:value={editing.listen_port} min="1" max="65535" required />
          <small>The port nginx opens on this server.</small>
        </label>
        <div class="stack" style="gap:6px;padding-top:20px">
          <label class="check"><input type="checkbox" bind:checked={editing.tcp} /> TCP</label>
          <label class="check"><input type="checkbox" bind:checked={editing.udp} /> UDP</label>
        </div>
      </div>
      <div class="form-grid" style="grid-template-columns: 1fr 130px">
        <label class="field">Forward to host
          <input type="text" bind:value={editing.forward_host} required placeholder="10.0.0.8 or db.internal" spellcheck="false" />
        </label>
        <label class="field">Port
          <input type="number" bind:value={editing.forward_port} min="1" max="65535" required />
        </label>
      </div>
      <label class="check"><input type="checkbox" bind:checked={editing.enabled} /> Enabled</label>
      {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
      {#if applyError}
        <div class="notice error" role="alert">Saved, but nginx could not load it and kept the previous configuration. A port that is already in use is the usual cause.<pre>{applyError}</pre></div>
      {/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (editing = null)}>Cancel</button>
      <button class="primary" form="stream-form" disabled={saving || !writable || (!editing?.tcp && !editing?.udp)}>{saving ? 'Applying...' : 'Save and apply'}</button>
    {/snippet}
  </Modal>
{/if}
