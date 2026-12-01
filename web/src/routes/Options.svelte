<script lang="ts">
  import { get, put, errorText, cleanOptions, applyOK, type NginxOptions, type ApplyResult } from '../lib/api';
  import { can, toast } from '../lib/state.svelte';
  import OptionsForm from '../components/OptionsForm.svelte';

  let options = $state<NginxOptions>({});
  let loaded = $state(false);
  let error = $state('');
  let formError = $state('');
  let applyError = $state('');
  let saving = $state(false);
  // The defaults touch every host, so an account limited to some domains may only look.
  const editable = $derived(can.configWrite && can.everywhere);

  async function load() {
    try {
      options = await get<NginxOptions>('/api/v1/nginx/options');
      error = '';
      loaded = true;
    } catch (e) {
      error = errorText(e);
    }
  }
  load();

  async function save(e: SubmitEvent) {
    e.preventDefault();
    saving = true;
    formError = applyError = '';
    try {
      const r = await put<{ options: NginxOptions; apply: ApplyResult | null }>('/api/v1/nginx/options', cleanOptions(options));
      options = r.options;
      if (applyOK(r.apply)) toast('Options saved and applied.');
      else applyError = r.apply?.error ?? r.apply?.status ?? '';
    } catch (err) {
      formError = errorText(err);
    } finally {
      saving = false;
    }
  }
</script>

<div class="spread">
  <h1>nginx options</h1>
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}

{#if loaded}
  <form class="card stack" onsubmit={save}>
    <p class="hint" style="margin:0">
      These apply to every proxy host that does not set its own value (in the host's editor, under the advanced section).
      They only touch sites ngmym manages; other sites in your nginx configuration are left alone. Leave a field empty to keep nginx's own behaviour.
    </p>
    <OptionsForm bind:options scope="server" disabled={!editable} />
    {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
    {#if applyError}
      <div class="notice error" role="alert">
        The options were saved, but they are not live: nginx is still on the previous configuration.
        <pre>{applyError}</pre>
      </div>
    {/if}
    <div>
      {#if editable}
        <button class="primary" disabled={saving}>{saving ? 'Applying...' : 'Save and apply'}</button>
      {:else}
        <span class="hint">Changing these needs the "config write" role without a domain limit.</span>
      {/if}
    </div>
  </form>
{/if}
