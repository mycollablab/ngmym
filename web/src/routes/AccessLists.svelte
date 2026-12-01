<script lang="ts">
  import { get, post, put, del, errorText, applyOK, type AccessList, type Applied } from '../lib/api';
  import { can, toast } from '../lib/state.svelte';

  // A list can protect any host, so changing one needs an account without a domain limit.
  const writable = $derived(can.configWrite && can.everywhere);
  import Modal from '../components/Modal.svelte';
  import TableHead from '../components/TableHead.svelte';
  import SearchBox from '../components/SearchBox.svelte';
  import { TableView, type Column } from '../lib/table.svelte';

  // In the editor a user row remembers whether it already exists on the
  // server: an existing user may leave the password empty to keep it.
  interface UserRow { username: string; password: string; existing: boolean }
  interface Draft { id: number; name: string; satisfy_any: boolean; pass_auth_upstream: boolean; rules: AccessList['rules']; users: UserRow[] }

  let lists = $state<AccessList[]>([]);
  let loading = $state(true);
  let error = $state('');
  let editing = $state<Draft | null>(null);
  let formError = $state('');
  let applyError = $state('');
  let saving = $state(false);

  async function load() {
    try {
      lists = await get<AccessList[]>('/api/v1/access-lists');
      error = '';
    } catch (e) {
      error = errorText(e);
    } finally {
      loading = false;
    }
  }
  load();

  function edit(a: AccessList | null) {
    editing = a
      ? { id: a.id, name: a.name, satisfy_any: a.satisfy_any, pass_auth_upstream: a.pass_auth_upstream, rules: a.rules.map((r) => ({ ...r })),
          users: a.users.map((u) => ({ username: u.username, password: '', existing: true })) }
      : { id: 0, name: '', satisfy_any: false, pass_auth_upstream: false, rules: [], users: [] };
    formError = applyError = '';
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    saving = true;
    formError = applyError = '';
    const body = {
      name: editing.name, satisfy_any: editing.satisfy_any, pass_auth_upstream: editing.pass_auth_upstream,
      rules: editing.rules,
      users: editing.users.map((u) => (u.password ? { username: u.username, password: u.password } : { username: u.username })),
    };
    try {
      const res = editing.id ? await put<Applied<AccessList>>(`/api/v1/access-lists/${editing.id}`, body) : await post<Applied<AccessList>>('/api/v1/access-lists', body);
      await load();
      if (applyOK(res.apply)) {
        toast('Access list saved and applied.');
        editing = null;
      } else {
        applyError = res.apply?.error ?? res.apply?.status ?? '';
        editing.id = res.item.id;
        editing.users = editing.users.map((u) => ({ username: u.username, password: '', existing: true }));
      }
    } catch (err) {
      formError = errorText(err);
    } finally {
      saving = false;
    }
  }

  async function remove(a: AccessList) {
    if (!confirm(`Delete the access list "${a.name}"?`)) return;
    try {
      await del(`/api/v1/access-lists/${a.id}`);
      toast('Access list deleted.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  function summary(a: AccessList): string {
    const parts: string[] = [];
    if (a.rules.length) parts.push(`${a.rules.length} address rule${a.rules.length === 1 ? '' : 's'}`);
    if (a.users.length) parts.push(`${a.users.length} login${a.users.length === 1 ? '' : 's'}`);
    return parts.join(a.satisfy_any ? ' or ' : ' and ');
  }

  // ---- sorting and search ----
  const view = new TableView();
  const columns: Column<AccessList>[] = [
    { key: 'name', label: 'Name', sort: (a) => a.name },
    { key: 'requires', label: 'Requires', sort: (a) => summary(a) },
    { key: 'used', label: 'Used by', sort: (a) => a.used_by },
    { key: 'actions', label: '' }
  ];
  const shown = $derived(view.apply(lists, columns, (a) =>
    [a.name, summary(a), ...a.rules.map((r) => r.cidr), ...(a.users ?? []).map((u) => u.username), a.used_by ? '' : 'not in use'].join(' ')));
</script>

<div class="spread">
  <div>
    <h1>Access lists</h1>
    <p class="muted">Restrict a proxy host by visitor address, by login, or both. Assign a list in the proxy host's settings.</p>
  </div>
  {#if writable}<button class="primary" onclick={() => edit(null)}>Add access list</button>{/if}
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}

<SearchBox {view} shown={shown.length} total={lists.length} placeholder="Search access lists" />

<div class="card flush">
  {#if shown.length}
    <div class="table-wrap">
      <table>
        <TableHead {view} columns={columns} />
        <tbody>
          {#each shown as a (a.id)}
            <tr>
              <td style="font-weight:600">{a.name}</td>
              <td>{summary(a)}</td>
              <td>{a.used_by ? `${a.used_by} proxy host${a.used_by === 1 ? '' : 's'}` : 'not in use'}</td>
              <td class="actions">
                <button class="small" onclick={() => edit(a)}>{writable ? 'Edit' : 'View'}</button>
                <button class="small danger" hidden={!writable} onclick={() => remove(a)} disabled={a.used_by > 0}
                  title={a.used_by ? 'Remove it from its proxy hosts first' : ''}>Delete</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else if lists.length}
    <div class="empty">Nothing matches "{view.query.trim()}". <button class="link" onclick={() => (view.query = '')}>Clear the search</button></div>
  {:else}
    <div class="empty">{loading ? 'Loading...' : 'No access lists yet.'}</div>
  {/if}
</div>

{#if editing}
  <Modal title={editing.id ? 'Edit access list' : 'Add access list'} wide onclose={() => (editing = null)}>
    <form id="al-form" class="stack" onsubmit={save}>
      <label class="field">Name
        <input type="text" bind:value={editing.name} required maxlength="100" placeholder="Office and staff" />
      </label>

      <fieldset>
        <legend>Address rules</legend>
        <p class="hint">Checked top to bottom; the first match decides. If the list has rules, anyone who matches none is refused.</p>
        {#each editing.rules as r, i}
          <div class="line">
            <select bind:value={r.action} style="width:110px" aria-label="Action"><option value="allow">Allow</option><option value="deny">Deny</option></select>
            <input type="text" bind:value={r.cidr} required placeholder="192.168.1.0/24, 203.0.113.7 or all" spellcheck="false" aria-label="Address or network" />
            <button type="button" class="small" onclick={() => editing!.rules.splice(i, 1)}>Remove</button>
          </div>
        {/each}
        <button type="button" class="small" onclick={() => editing!.rules.push({ action: 'allow', cidr: '' })}>Add address rule</button>
      </fieldset>

      <fieldset>
        <legend>Logins</legend>
        <p class="hint">Visitors are asked for a user name and password by their browser.</p>
        {#each editing.users as u, i}
          <div class="line">
            <input type="text" bind:value={u.username} required placeholder="User name" autocomplete="off" spellcheck="false" aria-label="User name" readonly={u.existing} />
            <input type="password" bind:value={u.password} required={!u.existing} minlength="6" autocomplete="new-password"
              placeholder={u.existing ? 'Leave empty to keep the password' : 'Password (6 characters or more)'} aria-label="Password" />
            <button type="button" class="small" onclick={() => editing!.users.splice(i, 1)}>Remove</button>
          </div>
        {/each}
        <button type="button" class="small" onclick={() => editing!.users.push({ username: '', password: '', existing: false })}>Add login</button>
      </fieldset>

      {#if editing.rules.length && editing.users.length}
        <label class="field">When both are set
          <select bind:value={editing.satisfy_any}>
            <option value={false}>Require an allowed address and a login</option>
            <option value={true}>Either an allowed address or a login is enough</option>
          </select>
        </label>
      {/if}
      {#if editing.users.length}
        <label class="check"><input type="checkbox" bind:checked={editing.pass_auth_upstream} /> Pass the login on to the backend (for backends that check it themselves)</label>
      {/if}

      {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
      {#if applyError}
        <div class="notice error" role="alert">Saved, but not live: nginx is still on the previous configuration.<pre>{applyError}</pre></div>
      {/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (editing = null)}>Cancel</button>
      <button class="primary" form="al-form" disabled={saving || !writable || (!editing?.rules.length && !editing?.users.length)}>{saving ? 'Applying...' : 'Save and apply'}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  fieldset { border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin: 0; display: flex; flex-direction: column; gap: 8px; align-items: flex-start; }
  legend { font-size: 12.5px; font-weight: 600; color: var(--text-2); padding: 0 6px; }
  .line { display: flex; gap: 8px; align-items: center; width: 100%; flex-wrap: wrap; }
  .line > input { flex: 1; min-width: 160px; }
</style>
