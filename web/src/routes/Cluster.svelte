<script lang="ts">
  import { get, post, put, del, errorText, type ClusterStatus, type ClusterNode } from '../lib/api';
  import { can, cluster, loadCluster, toast } from '../lib/state.svelte';
  import { relative as ago } from '../lib/format';
  import Modal from '../components/Modal.svelte';

  let status = $state<ClusterStatus | null>(null);
  let error = $state('');
  let busy = $state('');
  let dialog = $state<'' | 'create' | 'join' | 'token'>('');
  let form = $state({ name: '', url: '', token: '', replace: false });
  let formError = $state('');
  let token = $state('');

  async function load() {
    try {
      status = await get<ClusterStatus>('/api/v1/cluster');
      cluster.status = status;
      error = '';
    } catch (e) {
      error = errorText(e);
    }
  }
  load();
  // The page is a status display: keep it current.
  $effect(() => {
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  });

  function open(kind: 'create' | 'join') {
    form = { name: location.hostname.split('.')[0], url: status?.suggested_url ?? location.origin, token: '', replace: false };
    formError = '';
    dialog = kind;
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = dialog;
    formError = '';
    try {
      if (dialog === 'create') {
        status = await post<ClusterStatus>('/api/v1/cluster', { name: form.name, url: form.url });
        toast('Cluster created. Add the other servers with a join token.');
        dialog = '';
      } else {
        status = await post<ClusterStatus>('/api/v1/cluster/join', { token: form.token, name: form.name, url: form.url, replace_configuration: form.replace });
        // The accounts are now the cluster's; this session may be gone.
        toast('This server joined the cluster.');
        dialog = '';
      }
      await loadCluster();
    } catch (err) {
      formError = errorText(err);
    } finally {
      busy = '';
    }
  }

  async function showToken() {
    try {
      token = (await get<{ token: string }>('/api/v1/cluster/token')).token;
      dialog = 'token';
    } catch (e) {
      toast(errorText(e), 'error');
    }
  }

  async function act(what: string, fn: () => Promise<ClusterStatus>, done: string) {
    busy = what;
    try {
      status = await fn();
      toast(done);
      await loadCluster();
    } catch (e) {
      toast(errorText(e), 'error');
    } finally {
      busy = '';
    }
  }
  const sync = () => act('sync', () => post<ClusterStatus>('/api/v1/cluster/sync'), 'Compared with every node.');
  function remove(n: ClusterNode) {
    if (!confirm(`Remove ${n.name} from the cluster? It keeps the configuration it has and continues as a single server; it no longer receives changes.`)) return;
    act('remove', () => del<ClusterStatus>(`/api/v1/cluster/nodes/${n.id}`), `${n.name} removed.`);
  }
  function leave() {
    if (!confirm('Take this server out of the cluster? It keeps its configuration and continues on its own.')) return;
    act('leave', () => post<ClusterStatus>('/api/v1/cluster/leave'), 'This server left the cluster.');
  }
  const makeIssuer = (n: ClusterNode) => act('issuer', () => put<ClusterStatus>('/api/v1/cluster/certificate-node', { id: n.id }), `${n.name} now requests and renews certificates.`);

  function syncState(n: ClusterNode): { tone: string; text: string } {
    if (!n.reachable) return { tone: 'bad', text: 'Unreachable' };
    if (n.software_mismatch) return { tone: 'serious', text: 'Different ngmym version' };
    if (n.in_sync) return { tone: 'good', text: 'In sync' };
    if ((n.behind ?? 0) > 0) return { tone: 'warn', text: `${n.behind} change${n.behind === 1 ? '' : 's'} behind` };
    if ((n.behind ?? 0) < 0) return { tone: 'warn', text: 'Has newer changes' };
    return { tone: 'warn', text: 'Out of sync' };
  }
  function nginxState(n: ClusterNode): { tone: string; text: string } {
    const x = n.node?.nginx;
    if (!n.reachable && !n.self) return { tone: '', text: 'Unknown' };
    if (!x) return { tone: '', text: 'Not managed' };
    if (!x.running) return { tone: 'bad', text: 'Stopped' };
    if (x.held_generation) return { tone: 'warn', text: `Held at generation ${x.held_generation}` };
    if (x.skipped?.length) return { tone: 'warn', text: `Running, ${x.skipped.length} host${x.skipped.length === 1 ? '' : 's'} not live` };
    if (!x.in_sync) return { tone: 'warn', text: 'Running, not on the newest generation' };
    return { tone: 'good', text: `Running, generation ${x.generation}` };
  }
  const allGood = $derived(!!status?.nodes.every((n) => n.reachable && n.in_sync && !n.software_mismatch));
</script>

<div class="spread">
  <h1>Cluster</h1>
  {#if status?.enabled}
    <div class="row">
      {#if can.configWrite}<button onclick={sync} disabled={!!busy}>{busy === 'sync' ? 'Comparing...' : 'Sync now'}</button>{/if}
      {#if can.admin}<button class="primary" onclick={showToken}>Add a node</button>{/if}
    </div>
  {/if}
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}

{#if status && !status.enabled}
  <div class="card stack">
    <p style="margin:0">
      This server runs on its own. In a cluster, several ngmym servers (each with its own nginx) hold the same hosts, certificates, users
      and settings: a change made on any of them reaches the others within seconds. Analytics stay on the server that recorded them;
      the analytics pages can show any node, or several combined.
    </p>
    {#if can.admin}
      <div class="row wrap">
        <button class="primary" onclick={() => open('create')}>Create a cluster with this server</button>
        <button onclick={() => open('join')}>Join an existing cluster</button>
      </div>
    {:else}
      <p class="hint" style="margin:0">An administrator can create or join a cluster.</p>
    {/if}
  </div>
{/if}

{#if status?.enabled}
  <div class="notice {allGood ? 'ok' : 'warn'}" role="status">
    {#if allGood}
      All {status.nodes.length === 1 ? 'nodes (just this one so far)' : `${status.nodes.length} nodes`} hold configuration version {status.config_version}.
    {:else}
      Not every node is in step with this one. A node that is behind catches up by itself once it can be reached.
    {/if}
  </div>

  <section class="card flush">
    <div class="table-wrap">
      <table>
        <thead><tr><th>Node</th><th>Configuration</th><th>nginx</th><th>Analytics</th><th>Last contact</th><th></th></tr></thead>
        <tbody>
          {#each status.nodes as n (n.id)}
            {@const s = syncState(n)}
            {@const x = nginxState(n)}
            <tr>
              <td>
                <div style="font-weight:600">{n.name}{#if n.self} <span class="badge">This node</span>{/if}</div>
                {#if n.url}<div class="mono muted small">{n.url}</div>{/if}
                {#if n.issues_certificates}<div class="small muted">Requests and renews certificates</div>{/if}
              </td>
              <td>
                <span class="badge {s.tone}">{s.text}</span>
                {#if n.config_version !== undefined && (n.reachable || n.self)}
                  <div class="small muted">{`Version ${n.config_version}` + (n.config_from ? `, last changed on ${n.config_from}` : '') + (n.config_at ? `, ${ago(n.config_at)}` : '')}</div>
                {/if}
                {#if n.error}<div class="small err">{n.error}</div>{/if}
                {#if Math.abs(n.clock_offset_seconds ?? 0) > 30}<div class="small err">Clock differs by {Math.abs(n.clock_offset_seconds ?? 0)} s</div>{/if}
              </td>
              <td>
                <span class="badge {x.tone}">{x.text}</span>
                {#if n.software}<div class="small muted">ngmym {n.software}</div>{/if}
              </td>
              <td class="small">
                {#if n.node?.analytics === false}
                  <span class="muted">Off on this node</span>
                {:else if n.node}
                  {(n.node.rows_appended ?? 0).toLocaleString()} requests recorded
                  {#if n.node.rows_lost}<div class="err">{n.node.rows_lost.toLocaleString()} lost</div>{/if}
                {:else}<span class="muted">-</span>{/if}
              </td>
              <td class="small nowrap">{#if n.self}-{:else if n.last_seen}{ago(n.last_seen)}{:else}never{/if}</td>
              <td class="actions">
                {#if can.admin}
                  {#if !n.issues_certificates && n.reachable}<button class="small" onclick={() => makeIssuer(n)} disabled={!!busy}>Make certificate node</button>{/if}
                  {#if n.self}
                    <button class="small danger" onclick={leave} disabled={!!busy}>Leave</button>
                  {:else}
                    <button class="small danger" onclick={() => remove(n)} disabled={!!busy}>Remove</button>
                  {/if}
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>

  <p class="hint">
    Shared between the nodes: proxy hosts, redirections, 404 hosts, streams, access lists, error pages, certificates, certificate authorities and
    DNS credentials, nginx options, users and API tokens. Kept per node: the address of its admin interface, sign-in sessions, the activity log,
    nginx's configuration history, and analytics. If two nodes are changed at the same moment, one of the two changes wins as a whole.
  </p>
{/if}

{#if dialog === 'create' || dialog === 'join'}
  <Modal title={dialog === 'create' ? 'Create a cluster' : 'Join a cluster'} onclose={() => (dialog = '')}>
    <form id="cluster-form" class="stack" onsubmit={submit}>
      {#if dialog === 'join'}
        <label class="field">Join token
          <textarea bind:value={form.token} required rows="3" spellcheck="false" placeholder="ngmymjoin_..." style="min-height:70px"></textarea>
          <small>From "Add a node" on a server that is already in the cluster.</small>
        </label>
      {/if}
      <label class="field">Name of this node
        <input type="text" bind:value={form.name} required maxlength="64" />
      </label>
      <label class="field">Address of this node
        <input type="text" bind:value={form.url} required placeholder="https://proxy2.example.com" spellcheck="false" />
        <small>Where the other nodes reach this server's ngmym: its admin address, as seen from them. A self-signed certificate is fine;
          the nodes authenticate and encrypt what they exchange with the cluster's own key.</small>
      </label>
      {#if dialog === 'join'}
        <label class="check"><input type="checkbox" bind:checked={form.replace} required />
          Replace this server's hosts, certificates, users and settings with the cluster's</label>
        <p class="hint" style="margin:0">You will sign in with a cluster account afterwards. This server's analytics and admin address stay as they are.</p>
      {/if}
      {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (dialog = '')}>Cancel</button>
      <button class="primary" form="cluster-form" disabled={!!busy}>{busy ? 'Working...' : dialog === 'create' ? 'Create cluster' : 'Join cluster'}</button>
    {/snippet}
  </Modal>
{/if}

{#if dialog === 'token'}
  <Modal title="Add a node" onclose={() => { dialog = ''; token = ''; }}>
    <div class="stack">
      <p style="margin:0">On the server to add (with ngmym installed), open Cluster, choose "Join an existing cluster" and paste this token.</p>
      <textarea readonly rows="4" spellcheck="false" aria-label="Join token" style="min-height:90px" onfocus={(e) => e.currentTarget.select()}>{token}</textarea>
      <div class="notice warn">Treat the token like an administrator password: it gives access to the whole configuration, including certificate keys.</div>
      <div><button onclick={() => navigator.clipboard?.writeText(token).then(() => toast('Token copied.'))}>Copy</button></div>
    </div>
    {#snippet footer()}
      <button class="primary" onclick={() => { dialog = ''; token = ''; }}>Done</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .small { font-size: 12.5px; }
  .err { color: var(--danger); }
</style>
