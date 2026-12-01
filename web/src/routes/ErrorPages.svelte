<script lang="ts">
  import { get, put, del, errorText, applyOK, type ErrorPage, type ApplyResult } from '../lib/api';
  import { auth, toast } from '../lib/state.svelte';
  import { dateTime } from '../lib/format';
  import Modal from '../components/Modal.svelte';

  // The errors visitors actually meet, with what causes each one here.
  const known: { code: number; title: string; when: string }[] = [
    { code: 400, title: 'Bad request', when: 'The request was malformed.' },
    { code: 401, title: 'Sign-in required', when: 'An access list asks for a login.' },
    { code: 403, title: 'Forbidden', when: 'An access list refused the address, or an exploit rule matched.' },
    { code: 404, title: 'Not found', when: '404 hosts, and missing pages when backend errors are replaced.' },
    { code: 405, title: 'Method not allowed', when: 'The request method is not accepted.' },
    { code: 408, title: 'Request timeout', when: 'The visitor sent the request too slowly.' },
    { code: 413, title: 'Upload too large', when: 'The request body exceeds the size limit.' },
    { code: 429, title: 'Too many requests', when: 'A rate limit was hit.' },
    { code: 500, title: 'Server error', when: 'An internal error occurred.' },
    { code: 502, title: 'Bad gateway', when: 'The backend is down or refused the connection.' },
    { code: 503, title: 'Service unavailable', when: 'The backend is overloaded or in maintenance.' },
    { code: 504, title: 'Gateway timeout', when: 'The backend did not answer in time.' },
  ];

  let pages = $state<ErrorPage[]>([]);
  let loading = $state(true);
  let error = $state('');
  let editing = $state<{ code: number; body: string; isNew: boolean } | null>(null);
  let formError = $state('');
  let saving = $state(false);
  let otherCode = $state<number | null>(null);
  const admin = $derived(!!auth.user?.is_admin);

  async function load() {
    try {
      pages = await get<ErrorPage[]>('/api/v1/error-pages');
      error = '';
    } catch (e) {
      error = errorText(e);
    } finally {
      loading = false;
    }
  }
  load();

  const custom = (code: number) => pages.find((p) => p.code === code);
  // Custom pages for codes outside the usual list still need a row.
  const rows = $derived([
    ...known,
    ...pages.filter((p) => !known.some((k) => k.code === p.code)).map((p) => ({ code: p.code, title: `Status ${p.code}`, when: '' })),
  ].sort((a, b) => a.code - b.code));

  // A self-contained starting point: no external files, light and dark.
  function template(code: number, title: string): string {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${code} ${title}</title>
<style>
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 16px/1.5 system-ui, sans-serif; background: #f6f6f3; color: #1c1c1a; }
  main { text-align: center; padding: 2rem; max-width: 32rem; }
  .code { font-size: 4.5rem; font-weight: 700; letter-spacing: -0.03em; margin: 0; color: #0f7f5a; }
  h1 { font-size: 1.4rem; margin: 0.25rem 0 0.75rem; }
  p { margin: 0; color: #55544f; }
  @media (prefers-color-scheme: dark) { body { background: #151514; color: #efeeea; } p { color: #b9b8ae; } .code { color: #2fb88a; } }
</style>
</head>
<body>
<main>
  <p class="code">${code}</p>
  <h1>${title}</h1>
  <p>Something went wrong on our side of the connection. Please try again in a moment.</p>
</main>
</body>
</html>
`;
  }

  function edit(code: number, title: string) {
    const existing = custom(code);
    editing = { code, body: existing?.body ?? template(code, title), isNew: !existing };
    formError = '';
  }

  function addOther() {
    if (otherCode == null || otherCode < 400 || otherCode > 599) {
      toast('Enter a status code between 400 and 599.', 'error');
      return;
    }
    edit(otherCode, rows.find((r) => r.code === otherCode)?.title ?? 'Error');
    otherCode = null;
  }

  function report(apply: ApplyResult | null | undefined, done: string) {
    if (applyOK(apply)) toast(done);
    else toast(`Saved, but not live: ${apply?.error ?? apply?.status}`, 'error');
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!editing) return;
    saving = true;
    formError = '';
    try {
      const res = await put<{ apply: ApplyResult | null }>(`/api/v1/error-pages/${editing.code}`, { body: editing.body });
      report(res.apply, `Page for ${editing.code} saved and live.`);
      editing = null;
      load();
    } catch (err) {
      formError = errorText(err);
    } finally {
      saving = false;
    }
  }

  async function reset(code: number) {
    if (!confirm(`Remove the custom page for ${code}? Visitors will see nginx's plain built-in page again.`)) return;
    try {
      const res = await del<{ apply: ApplyResult | null }>(`/api/v1/error-pages/${code}`);
      report(res.apply, `Page for ${code} removed.`);
    } catch (err) {
      toast(errorText(err), 'error');
    }
    load();
  }

  const size = (s: string) => (s.length < 1024 ? `${s.length} bytes` : `${(s.length / 1024).toFixed(1)} KB`);
</script>

<div class="spread">
  <div>
    <h1>Error pages</h1>
    <p class="muted">Replace nginx's plain error pages with your own, per status code. They apply to every host managed here;
      a proxy host can opt out in its settings.</p>
  </div>
  {#if admin}<form class="row" onsubmit={(e) => { e.preventDefault(); addOther(); }}>
    <input type="number" bind:value={otherCode} min="400" max="599" placeholder="Other code" style="width:120px" aria-label="Other status code" />
    <button>Customize</button>
  </form>{/if}
</div>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}

<div class="card flush">
  <div class="table-wrap">
    <table>
      <thead><tr><th>Status</th><th>Shown when</th><th>Page</th><th></th></tr></thead>
      <tbody>
        {#each rows as r (r.code)}
          {@const page = custom(r.code)}
          <tr>
            <td class="nowrap"><span class="num" style="font-weight:650">{r.code}</span> <span class="dim">{r.title}</span></td>
            <td class="muted">{r.when}</td>
            <td class="nowrap">
              {#if page}<span class="badge good">Custom</span> <span class="muted" style="font-size:12px">{size(page.body)}, {dateTime(page.updated_at)}</span>
              {:else}<span class="muted">{loading ? '' : 'nginx default'}</span>{/if}
            </td>
            <td class="actions">
              {#if admin}
                <button class="small" onclick={() => edit(r.code, r.title)}>{page ? 'Edit' : 'Customize'}</button>
                {#if page}<button class="small danger" onclick={() => reset(r.code)}>Remove</button>{/if}
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

{#if !admin}<p class="hint">Only administrators can change error pages.</p>{/if}
<p class="hint">Pages are plain HTML and must be self-contained: put styles inline and embed images as data URLs, because the page
  is served while the site itself may be unreachable. Scripts do not run and outside files are not loaded, since a page is shown
  under the address of whichever site failed. Pages for backend errors such as 404 or 500 only replace the backend's own
  page on proxy hosts where "Replace the backend's error pages" is switched on.</p>

{#if editing}
  <Modal title={`Error page for ${editing.code}`} wide onclose={() => (editing = null)}>
    <form id="ep-form" class="editor" onsubmit={save}>
      <label class="field">HTML
        <textarea bind:value={editing.body} spellcheck="false" required></textarea>
      </label>
      <div class="field">Preview
        <!-- sandbox with no permissions: scripts in the draft do not run here. -->
        <iframe title="Preview" sandbox="" srcdoc={editing.body}></iframe>
      </div>
    </form>
    {#if editing.isNew}<p class="hint">This is a starting template. Edit it freely; nothing is live until you save.</p>{/if}
    {#if formError}<div class="notice error" role="alert">{formError}</div>{/if}
    {#snippet footer()}
      <button onclick={() => (editing = null)}>Cancel</button>
      <button class="primary" form="ep-form" disabled={saving}>{saving ? 'Applying...' : 'Save and apply'}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .editor { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  @media (max-width: 720px) { .editor { grid-template-columns: 1fr; } }
  .field { display: flex; flex-direction: column; gap: 4px; font-size: 12.5px; font-weight: 550; color: var(--text-2); }
  textarea, iframe { height: 380px; }
  iframe { width: 100%; border: 1px solid var(--border-strong); border-radius: 6px; background: #fff; }
</style>
