<script lang="ts">
  import { get, post, put, del, errorText, type User, type UserIdentity, type UserConsent, type ScopeCatalog, type AccessList, type VisitorSettings, type GeoStatus } from '../lib/api';
  import { auth, toast, features, cluster, route } from '../lib/state.svelte';
  import { dateTime, date } from '../lib/format';
  import Modal from '../components/Modal.svelte';

  interface Token { id: number; name: string; scopes: string; domains: string[]; last_used_at: number | null; expires_at: number | null; created_at: number }

  const admin = $derived(!!auth.user?.is_admin);
  let error = $state('');

  // ---- analytics retention ----
  let retention = $state(72);
  let savingRetention = $state(false);
  get<{ analytics_retention_hours: number }>('/api/v1/settings').then((s) => (retention = s.analytics_retention_hours)).catch((e) => (error = errorText(e)));

  async function saveRetention(e: SubmitEvent) {
    e.preventDefault();
    savingRetention = true;
    try {
      await put('/api/v1/settings', { analytics_retention_hours: retention });
      toast('Retention saved. Older data is removed within 10 minutes.');
    } catch (err) {
      toast(errorText(err), 'error');
    } finally {
      savingRetention = false;
    }
  }

  // ---- visitor analytics: IP database and address shortening ----
  let vis = $state<VisitorSettings | null>(null);
  let geo = $state<GeoStatus>({ state: 'off' });
  let savingVis = $state(false);
  let visError = $state('');
  async function loadVisitors() {
    try {
      const r = await get<{ settings: VisitorSettings; geo: GeoStatus }>('/api/v1/settings/visitors');
      vis = { ...r.settings, maxmind_license_key: '' };
      geo = r.geo;
    } catch {
      vis = null; // analytics off, or not an administrator
    }
  }
  $effect(() => {
    if (admin && features.analytics) loadVisitors();
  });
  // While a download runs, look again now and then.
  $effect(() => {
    if (geo.state !== 'downloading') return;
    const t = setInterval(loadVisitors, 3000);
    return () => clearInterval(t);
  });
  async function saveVisitors(e: SubmitEvent) {
    e.preventDefault();
    if (!vis) return;
    savingVis = true;
    visError = '';
    try {
      const r = await put<{ settings: VisitorSettings; geo: GeoStatus }>('/api/v1/settings/visitors', vis);
      vis = { ...r.settings, maxmind_license_key: '' };
      geo = r.geo;
      toast(vis.geo_source ? 'Saved. The IP database is being fetched; stored requests are filled in afterwards.' : 'Saved.');
      setTimeout(loadVisitors, 1500);
    } catch (err) {
      visError = errorText(err);
    } finally {
      savingVis = false;
    }
  }
  async function updateGeoNow() {
    try {
      await post('/api/v1/settings/visitors/update', {});
      toast('Checking for a newer IP database.');
      setTimeout(loadVisitors, 1500);
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }

  // ---- password ----
  let pw = $state({ current_password: '', new_password: '' });
  const hasPassword = $derived(auth.user?.has_password !== false);
  async function changePassword(e: SubmitEvent) {
    e.preventDefault();
    try {
      await post('/api/v1/auth/password', pw);
      pw = { current_password: '', new_password: '' };
      toast(hasPassword ? 'Password changed. Other sessions were signed out.' : 'Password set. You can now also sign in with it.');
      if (auth.user) auth.user.has_password = true;
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }

  // ---- sign-in methods (identity providers) ----
  let identities = $state<UserIdentity[]>([]);
  let idProviders = $state<{ id: string; label: string }[]>([]);
  const loadIdentities = () =>
    Promise.all([get<{ identities: UserIdentity[] }>('/api/v1/auth/identities'), get<{ id: string; label: string }[]>('/api/v1/auth/providers/public')])
      .then(([i, p]) => { identities = i.identities; idProviders = p; })
      .catch(() => {});
  loadIdentities();
  const providerLabel = (id: string) => idProviders.find((p) => p.id === id)?.label ?? id;
  // Fixed texts only: anyone can make a link with any query.
  const linkedNote = route.query.get('linked') ? 'Account linked.' : '';
  const linkError = route.query.get('link_error') ? 'That account is already linked, to this or another user.' : '';
  async function unlink(i: UserIdentity) {
    if (!confirm(`Stop signing in with ${providerLabel(i.provider)} (${i.email || i.subject})?`)) return;
    try {
      await del(`/api/v1/auth/identities/${i.id}`);
      toast('Unlinked.');
      loadIdentities();
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }

  // ---- authorized applications ----
  let consents = $state<UserConsent[]>([]);
  const loadConsents = () => get<UserConsent[]>('/api/v1/oauth/consents').then((c) => (consents = c)).catch(() => {});
  loadConsents();
  async function revokeConsent(c: UserConsent) {
    if (!confirm(`Withdraw ${c.client_name}'s access? It has to ask again.`)) return;
    try {
      await del(`/api/v1/oauth/consents/${encodeURIComponent(c.client_id)}`);
      toast('Access withdrawn.');
      loadConsents();
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }

  // ---- API tokens ----
  let tokens = $state<Token[]>([]);
  // A token gets presets (everything the account can see / do) or chosen scopes.
  const blankToken = () => ({ name: '', mode: 'read', chosen: [] as string[], domains: '', expires_in_days: 0 });
  let tokenForm = $state(blankToken());
  let newToken = $state('');
  let catalog = $state<ScopeCatalog | null>(null);
  get<ScopeCatalog>('/api/v1/oauth/scopes').then((c) => (catalog = c)).catch(() => {});
  const loadTokens = () => get<Token[]>('/api/v1/tokens').then((t) => (tokens = t)).catch(() => {});
  loadTokens();
  const tokenAccess = (t: Token) => (t.scopes === 'write' ? 'Everything the account can do' : t.scopes === 'read' ? 'Everything the account can see' : t.scopes);

  async function createToken(e: SubmitEvent) {
    e.preventDefault();
    const f = tokenForm;
    if (f.mode === 'custom' && !f.chosen.length) {
      toast('Choose at least one scope.', 'error');
      return;
    }
    try {
      const res = await post<{ token: string }>('/api/v1/tokens', {
        name: f.name, scopes: f.mode === 'custom' ? f.chosen.join(' ') : f.mode,
        domains: f.domains.split(/[\s,]+/).filter(Boolean), expires_in_days: f.expires_in_days,
      });
      newToken = res.token;
      tokenForm = blankToken();
      loadTokens();
    } catch (err) {
      toast(errorText(err), 'error');
    }
  }

  async function removeToken(t: Token) {
    if (!confirm(`Revoke the token "${t.name}"? Anything using it stops working.`)) return;
    try {
      await del(`/api/v1/tokens/${t.id}`);
      toast('Token revoked.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    loadTokens();
  }

  // ---- users (administrators) ----
  let users = $state<User[]>([]);
  let addingUser = $state(false);
  const blankUser = () => ({ id: 0, email: '', name: '', password: '', disabled: false, is_admin: false, config_read: true, config_write: false, analytics: true, mcp: false, everywhere: true, domains: '' });
  let userForm = $state(blankUser());

  // The form's checkboxes and text, as the API's roles and scope.
  function accessOf(f: typeof userForm) {
    const roles = [f.config_write ? 'config_write' : f.config_read ? 'config_read' : '', f.analytics ? 'analytics' : '', f.mcp ? 'mcp' : ''].filter(Boolean);
    const scope = f.everywhere ? ['*'] : f.domains.split(/[\s,]+/).filter(Boolean);
    return { is_admin: f.is_admin, roles, scope };
  }
  // Editing an account can also turn it off or give it a new password.
  function changesOf(f: typeof userForm) {
    return { ...accessOf(f), disabled: f.disabled, ...(f.password ? { password: f.password } : {}) };
  }
  function editUser(u: User) {
    userForm = { id: u.id, email: u.email, name: u.name, password: '', disabled: u.disabled, is_admin: u.is_admin,
      config_read: u.roles.includes('config_read') || u.roles.includes('config_write'), config_write: u.roles.includes('config_write'),
      analytics: u.roles.includes('analytics'), mcp: u.roles.includes('mcp'), everywhere: u.scope.includes('*'), domains: u.scope.filter((d) => d !== '*').join('\n') };
    userError = '';
    addingUser = true;
  }
  const roleText = (u: User) => u.is_admin ? 'Administrator'
    : [u.roles.includes('config_write') ? 'Change configuration' : u.roles.includes('config_read') ? 'View configuration' : '', u.roles.includes('analytics') ? 'Analytics' : '', u.roles.includes('mcp') ? 'MCP' : ''].filter(Boolean).join(', ') || 'No access';
  // Which identity providers each user signs in with.
  let allIdentities = $state<UserIdentity[]>([]);
  const viaOf = (u: User) => [...new Set(allIdentities.filter((i) => i.user_id === u.id).map((i) => providerLabel(i.provider)))];
  const scopeText = (u: User) => (u.is_admin || u.scope.includes('*') ? 'Everything' : u.scope.join(', '));
  let userError = $state('');
  const loadUsers = () => {
    get<UserIdentity[]>('/api/v1/identities').then((i) => (allIdentities = i)).catch(() => {});
    return get<User[]>('/api/v1/users').then((u) => (users = u)).catch(() => {});
  };
  $effect(() => {
    if (admin) loadUsers();
  });

  // ---- how the admin interface itself is published ----
  interface AdminSite { published: boolean; fqdn: string; port: number; certificate_id: number | null; url?: string;
    access_list_id: number | null; open: boolean; allowed: string[];
    self_signed_fingerprint?: string; self_signed_expires?: number; apply?: { status: string; error?: string } | null }
  interface CertOption { id: number; name: string; status: string; domains: string[] }
  let site = $state<AdminSite | null>(null);
  let siteCerts = $state<CertOption[]>([]);
  let siteLists = $state<AccessList[]>([]);
  // 0 stands for "any address" in the select.
  let siteReach = $state(0);
  let siteError = $state('');
  let siteSaving = $state(false);
  async function loadSite() {
    try {
      [site, siteCerts, siteLists] = await Promise.all([
        get<AdminSite>('/api/v1/admin-site'),
        get<CertOption[]>('/api/v1/certificates'),
        get<AccessList[]>('/api/v1/access-lists').catch(() => [] as AccessList[])
      ]);
      siteReach = site.open ? 0 : (site.access_list_id ?? 0);
    } catch {
      /* the section stays hidden */
    }
  }
  loadSite();

  async function saveSite(e: SubmitEvent) {
    e.preventDefault();
    if (!site) return;
    const moving = site.url && !location.href.startsWith(`https://${site.fqdn}${site.port === 443 ? '' : ':' + site.port}/`);
    siteSaving = true;
    siteError = '';
    try {
      const res = await put<AdminSite>('/api/v1/admin-site', { fqdn: site.fqdn, port: Number(site.port), certificate_id: site.certificate_id || null,
        open: siteReach === 0, access_list_id: siteReach || null });
      if (res.apply && res.apply.status !== 'applied' && res.apply.status !== 'unchanged') {
        siteError = `Saved, but not live: ${res.apply.error ?? res.apply.status}`;
      } else {
        toast(moving ? `Saved. The admin interface is now at ${res.url}` : 'Saved.');
      }
      site = { ...res, apply: null };
      siteReach = res.open ? 0 : (res.access_list_id ?? 0);
    } catch (err) {
      siteError = errorText(err);
    } finally {
      siteSaving = false;
    }
  }

  // ---- upgrading ngmym itself (administrators) ----
  interface Offer { version?: string; published?: number; url?: string; newer: boolean; error?: string }
  interface UpgradeStatus { state: string; channel: string; from: string; to?: string; step?: string; error?: string; nginx?: string; warning?: string; started: number; finished?: number }
  interface Update { current: string; build: string; channel: string; supported: boolean; packaged?: boolean; reason?: string; offers: Record<string, Offer>; checked: number; status?: UpgradeStatus }
  let upd = $state<Update | null>(null);
  let updChannel = $state('stable');
  let updChecking = $state(false);
  let updError = $state('');
  let upgrading = $state(false);
  let upgradeStep = $state('');
  const offer = $derived(upd?.offers[updChannel]);
  async function loadUpdate(check: '' | '1' | 'now', keepChannel = false) {
    updChecking = check !== '';
    try {
      upd = await get<Update>('/api/v1/system/update' + (check ? `?check=${check}` : ''));
      if (!keepChannel) updChannel = upd.packaged ? 'stable' : upd.channel;
      updError = '';
    } catch (err) {
      updError = errorText(err);
    } finally {
      updChecking = false;
    }
  }
  $effect(() => {
    if (admin) loadUpdate('1');
  });
  async function upgrade() {
    if (!upd || !offer?.version) return;
    if (!confirm(`Upgrade ngmym from ${upd.current} to ${offer.version}?\n\nngmym restarts, which takes a few seconds. Your sites keep serving meanwhile; this interface is briefly unavailable.`)) return;
    const before = upd.current;
    const asked = Math.floor(Date.now() / 1000) - 5;
    updError = '';
    try {
      await post('/api/v1/system/update', { channel: updChannel });
    } catch (err) {
      updError = errorText(err);
      return;
    }
    upgrading = true;
    upgradeStep = 'Starting';
    // Follow the helper. Requests fail while ngmym restarts: keep asking.
    const deadline = Date.now() + 15 * 60_000;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 2000));
      let now: Update;
      try {
        now = await get<Update>('/api/v1/system/update');
      } catch {
        upgradeStep = 'ngmym is restarting';
        continue;
      }
      const st = now.status;
      if (!st || st.started < asked) continue; // the helper has not reported yet
      upgradeStep = st.step ?? '';
      if (st.state === 'failed') {
        upgrading = false;
        upd = { ...now, offers: upd.offers, checked: upd.checked };
        updError = st.error ?? 'The upgrade failed.';
        return;
      }
      if (st.state === 'done') {
        upgrading = false;
        if (now.current !== before) {
          toast(`ngmym is now ${now.current}.${st.nginx ? ` ${st.nginx}.` : ''} Reloading the page.`);
          setTimeout(() => location.reload(), 1500);
        } else {
          await loadUpdate('now', true);
          toast(st.step ?? 'Nothing to upgrade.');
        }
        return;
      }
    }
    upgrading = false;
    updError = 'The upgrade did not report back in 15 minutes. On the server, see: journalctl -u ngmym-upgrade';
  }

  // ---- audit log (administrators) ----
  interface AuditEntry { id: number; user: string; action: string; object_type: string; object_id: number; created_at: number }
  let audit = $state<AuditEntry[]>([]);
  let auditMore = $state(false);
  async function loadAudit(more = false) {
    try {
      const page = await get<AuditEntry[]>(`/api/v1/audit${more && audit.length ? `?before=${audit[audit.length - 1].id}` : ''}`);
      audit = more ? [...audit, ...page] : page;
      auditMore = page.length === 100;
    } catch {
      /* the section stays empty */
    }
  }
  $effect(() => {
    if (admin) loadAudit();
  });
  const what = (e: AuditEntry) => e.object_type.replaceAll('_', ' ') + (e.object_id ? ` ${e.object_id}` : '');

  async function createUser(e: SubmitEvent) {
    e.preventDefault();
    userError = '';
    try {
      if (userForm.id) {
        await put(`/api/v1/users/${userForm.id}`, changesOf(userForm));
      } else {
        await post('/api/v1/users', { email: userForm.email, name: userForm.name, password: userForm.password, ...accessOf(userForm) });
      }
      addingUser = false;
      toast(userForm.id ? 'Access updated.' : 'User created.');
      loadUsers();
    } catch (err) {
      userError = errorText(err);
    }
  }

  async function removeUser(u: User) {
    if (!confirm(`Delete the user ${u.email}? Their sessions and API tokens end immediately.`)) return;
    try {
      await del(`/api/v1/users/${u.id}`);
      toast('User deleted.');
    } catch (err) {
      toast(errorText(err), 'error');
    }
    loadUsers();
  }
</script>

<h1>Settings</h1>

{#if error}<div class="notice error" role="alert">{error}</div>{/if}

<!-- Two columns of panes where the window allows; users and the activity log span both. -->
<div class="panes">
  <!-- Each column stacks its panes on its own, so a tall pane leaves no gap beside it. -->
  <div class="col">
{#if admin && upd}
  <section class="card">
    <header><h2>Software</h2><p class="muted">This server runs ngmym <span class="mono">{upd.current}</span>{upd.build === 'lite' ? ' (the build without analytics)' : ''}.</p></header>
    {#if !upd.supported}
      <div class="notice" role="status">Upgrades cannot be started from here: {upd.reason}.</div>
    {/if}
    <div class="stack">
      <div class="row wrap" style="gap:12px;align-items:flex-end">
        <label class="field" style="max-width:300px">Get builds from
          <select bind:value={updChannel} disabled={upgrading || upd.packaged}>
            <option value="stable">Releases (recommended)</option>
            {#if !upd.packaged}<option value="edge">The newest build, before release</option>{/if}
          </select>
        </label>
        <button onclick={() => loadUpdate('now', true)} disabled={updChecking || upgrading}>{updChecking ? 'Checking...' : 'Check now'}</button>
      </div>
      {#if upgrading}
        <div class="notice" role="status">Upgrading: {upgradeStep || 'working'}... Leave this page open.</div>
      {:else if offer?.error}
        <div class="notice warn">Could not ask GitHub: {offer.error}</div>
      {:else if offer?.version}
        <p>
          {#if offer.newer}
            <span class="badge warn">Available</span>
            <a href={offer.url} target="_blank" rel="noreferrer" class="mono">{offer.version}</a>,
            published {date(offer.published)}.
            {#if upd.channel !== updChannel}{updChannel === 'stable' ? 'This moves the server from pre-release builds to numbered releases; that release may be older than what runs now.' : 'This moves the server to pre-release builds.'}{/if}
          {:else}
            <span class="badge good">Up to date</span> <span class="mono">{offer.version}</span> is the newest on offer here.
          {/if}
        </p>
        {#if offer.newer && upd.supported}
          <div><button class="primary" onclick={upgrade}>Upgrade to {offer.version}</button></div>
        {/if}
      {/if}
      {#if updError}<div class="notice error" role="alert" style="white-space:pre-wrap">{updError}</div>{/if}
      {#if !upgrading && upd.status?.state === 'done' && (upd.status.finished ?? 0) > Date.now() / 1000 - 86400}
        {#if upd.status.warning}<div class="notice warn" role="status" style="white-space:pre-wrap">{upd.status.warning}</div>
        {:else if upd.status.nginx}<p class="muted">Last upgrade: {upd.status.to}; {upd.status.nginx}.</p>{/if}
      {/if}
      <p class="hint">{#if upd.packaged}ngmym was installed with apt here, so the upgrade runs apt for the ngmym package from the project's signed apt repository,
        then upgrades nginx and its modules with apt as far as your package sources allow (a package on hold stays as it is).
        <span class="mono">sudo apt update &amp;&amp; sudo apt upgrade</span> on the server keeps working too. The apt repository carries releases only.
        If apt cannot install the new version, the current one keeps running.
        {:else}Builds come from <a href="https://github.com/mycollablab/ngmym/releases" target="_blank" rel="noreferrer">github.com/mycollablab/ngmym</a> and are checked
        against the release's signed checksums before anything is replaced. If the new build fails to install, the current one is put back.{/if}
        {#if upd.checked}Last asked {dateTime(upd.checked)}.{/if}
        {#if cluster.status.enabled}Each node of a cluster is upgraded by itself, from its own Settings page.{/if}</p>
    </div>
  </section>
{/if}

  <section class="card">
    <header><h2>Analytics retention</h2></header>
    {#if !features.analytics}
      <div class="notice" role="status" style="margin-bottom:12px">
        This server records no analytics: {features.analyticsOffReason || 'analytics are off'}.
        {#if cluster.status.enabled}The setting below applies to the cluster's other nodes.{/if}
      </div>
    {/if}
    <form class="stack" onsubmit={saveRetention} hidden={!features.analytics && !cluster.status.enabled}>
      <label class="field">Keep request data for (hours)
        <input type="number" bind:value={retention} min="1" max="8760" required disabled={!admin} style="max-width:160px" />
        <small>{(retention / 24).toFixed(retention % 24 ? 1 : 0)} days. Older requests are deleted and cannot be recovered.</small>
      </label>
      {#if admin}<div><button class="primary" disabled={savingRetention}>Save</button></div>{/if}
    </form>
  </section>

  {#if admin && features.analytics && vis}
    <section class="card">
      <header><h2>Visitor analytics</h2><p class="muted">Browser, device and traffic source are always worked out from the logs. Locations need an IP database.</p></header>
      <form class="stack" onsubmit={saveVisitors}>
        <label class="field">Visitor locations
          <select bind:value={vis.geo_source} style="max-width:420px">
            <option value="">Off</option>
            <option value="dbip">DB-IP Lite (free, no account, updated monthly)</option>
            <option value="maxmind">MaxMind GeoLite2 (free account and license key)</option>
            <option value="files">My own database files (.mmdb)</option>
          </select>
          <small>
            {#if vis.geo_source === 'dbip'}Downloaded from db-ip.com by this server; addresses are looked up here, never sent anywhere.
              Licensed CC BY 4.0: the dashboard credits DB-IP.
            {:else if vis.geo_source === 'maxmind'}Downloaded from maxmind.com with your key, twice a week; addresses are looked up here, never sent anywhere.
            {:else if vis.geo_source === 'files'}Any MaxMind DB format file (MaxMind, DB-IP, IPinfo). ngmym reads it again when it changes; keeping it current is up to you.
            {:else}Country, city and network of each visitor are not looked up.{/if}
          </small>
        </label>
        {#if vis.geo_source === 'dbip' || vis.geo_source === 'maxmind'}
          <div class="row wrap" role="radiogroup" aria-label="Detail">
            <label class="check"><input type="radio" bind:group={vis.geo_city} value={false} /> Country (about 10 MB)</label>
            <label class="check"><input type="radio" bind:group={vis.geo_city} value={true} /> Country, region and city (about {vis.geo_source === 'dbip' ? '130' : '60'} MB)</label>
          </div>
        {/if}
        {#if vis.geo_source === 'maxmind'}
          <div class="form-grid">
            <label class="field">Account ID<input bind:value={vis.maxmind_account_id} inputmode="numeric" autocomplete="off" required /></label>
            <label class="field">License key
              <input type="password" bind:value={vis.maxmind_license_key} autocomplete="new-password"
                placeholder={vis.has_maxmind_license_key ? 'Stored; leave empty to keep it' : ''} required={!vis.has_maxmind_license_key} />
            </label>
          </div>
        {/if}
        {#if vis.geo_source === 'files'}
          <div class="form-grid">
            <label class="field">Country or city database<input bind:value={vis.location_file} class="mono" placeholder="/var/lib/GeoIP/GeoLite2-City.mmdb" required /></label>
            <label class="field">Network (ASN) database, optional<input bind:value={vis.asn_file} class="mono" placeholder="/var/lib/GeoIP/GeoLite2-ASN.mmdb" /></label>
          </div>
        {/if}
        <label class="check"><input type="checkbox" bind:checked={vis.shorten_ips} /> Shorten stored visitor addresses</label>
        <small class="hint" style="margin-top:-8px">Keeps 203.0.113.0 instead of 203.0.113.77 (IPv6: the first 48 bits), after the location and the daily
          visitor id were worked out from the full address. Applies to stored requests too. Access lists and rate limits are not affected.</small>
        {#if visError}<div class="notice error" role="alert">{visError}</div>{/if}
        <div class="row wrap">
          <button class="primary" disabled={savingVis}>Save</button>
          {#if geo.state !== 'off'}
            <span class="badge {geo.state === 'ready' ? 'good' : geo.state === 'error' ? 'bad' : ''}">{geo.state === 'ready' ? 'In use' : geo.state === 'downloading' ? 'Downloading...' : 'Not working'}</span>
            {#if geo.location}<span class="hint">{geo.location}{geo.asn ? ` and ${geo.asn}` : ''}{geo.built ? `, built ${date(Date.parse(geo.built) / 1000)}` : ''}</span>{/if}
            {#if vis.geo_source === 'dbip' || vis.geo_source === 'maxmind'}<button type="button" class="small" onclick={updateGeoNow}>Update now</button>{/if}
          {/if}
        </div>
        {#if geo.error}<div class="notice {geo.state === 'ready' ? 'warn' : 'error'}" role="status">{geo.error}{geo.state === 'ready' ? ' The database already loaded stays in use.' : ''}</div>{/if}
      </form>
    </section>
  {/if}

  {#if !auth.user?.is_admin && !(auth.user?.roles ?? []).length}
    <div class="notice warn" role="status">Your account has no access yet. An administrator grants it under Settings, Users.</div>
  {/if}

  <section class="card">
    <header><h2>{hasPassword ? 'Your password' : 'Set a password'}</h2>
      {#if !hasPassword}<p class="muted">You sign in through an identity provider. A password lets you sign in without it too.</p>{/if}</header>
    <form class="stack" onsubmit={changePassword}>
      {#if hasPassword}
      <label class="field">Current password
        <input type="password" bind:value={pw.current_password} required autocomplete="current-password" />
      </label>
      {/if}
      <label class="field">New password
        <input type="password" bind:value={pw.new_password} required minlength="10" autocomplete="new-password" />
        <small>At least 10 characters.</small>
      </label>
      <div><button>{hasPassword ? 'Change password' : 'Set password'}</button></div>
    </form>
  </section>

  {#if idProviders.length || identities.length}
  <section class="card">
    <header><h2>Sign-in methods</h2><p class="muted">Accounts at identity providers you can sign in with, besides your password.</p></header>
    {#if linkedNote}<div class="notice" role="status">{linkedNote}</div>{/if}
    {#if linkError}<div class="notice error" role="alert">{linkError}</div>{/if}
    <div class="stack">
      {#each identities as i (i.id)}
        <div class="row spread">
          <span><span style="font-weight:600">{providerLabel(i.provider)}</span> <span class="muted">{i.email || i.subject}</span></span>
          <button class="small" onclick={() => unlink(i)}>Unlink</button>
        </div>
      {/each}
      {#each idProviders.filter((p) => !identities.some((i) => i.provider === p.id)) as p}
        <div><a class="button-link" href={`/auth/oidc/${encodeURIComponent(p.id)}/start?link=1`}>Link {p.label}</a></div>
      {/each}
    </div>
  </section>
  {/if}

  {#if consents.length}
  <section class="card">
    <header><h2>Authorized applications</h2><p class="muted">Applications you allowed to use your ngmym account.</p></header>
    <div class="stack">
      {#each consents as c (c.client_id)}
        <div class="row spread">
          <span><span style="font-weight:600">{c.client_name}</span> <span class="muted small">{c.scopes.join(' ')}</span></span>
          <button class="small danger" onclick={() => revokeConsent(c)}>Withdraw</button>
        </div>
      {/each}
    </div>
  </section>
  {/if}
  </div>
  <div class="col">
{#if site?.published}
  <section class="card">
    <header><h2>Admin interface</h2><p class="muted">Where this interface is served, over HTTPS only. It also answers by IP address.</p></header>
    <form class="stack" onsubmit={saveSite}>
      <div class="form-grid" style="grid-template-columns: 1fr 130px 1fr">
        <label class="field">Server name (FQDN)
          <input type="text" bind:value={site.fqdn} required disabled={!admin} spellcheck="false" />
        </label>
        <label class="field">HTTPS port
          <input type="number" bind:value={site.port} min="1" max="65535" required disabled={!admin} />
        </label>
        <label class="field">Certificate
          <select bind:value={site.certificate_id} disabled={!admin}>
            <option value={null}>Self-signed</option>
            {#each siteCerts.filter((c) => c.status === 'valid' || c.status === 'renewing' || c.id === site?.certificate_id) as c}
              <option value={c.id}>{c.name} ({c.domains.join(', ')})</option>
            {/each}
          </select>
        </label>
      </div>
      <label class="field">Reachable from
        <select bind:value={siteReach} disabled={!admin}>
          {#each siteLists.filter((l) => l.rules.length > 0 || l.id === site?.access_list_id) as l}
            <option value={l.id}>{l.name} ({l.rules.filter((r) => r.action === 'allow').map((r) => r.cidr).join(', ')})</option>
          {/each}
          <option value={0}>Any address</option>
        </select>
      </label>
      <p class="hint">
        {#if siteReach === 0}
          Any address that can reach this server can open the sign-in page. Consider limiting it to the networks you manage from.
        {:else}
          Only the allowed addresses of the chosen access list, and this server itself, get an answer; everyone else gets 403.
          The list's logins are not used here. Edit the addresses on the <a href="#/access-lists">Access lists</a> page.
          A change that would shut out the address you are on is refused. Locked out anyway? On the server:
          <span class="mono">sudo ngmym admin-access private</span> (or <span class="mono">open</span>).
        {/if}
      </p>
      {#if site.certificate_id == null && site.self_signed_fingerprint}
        <p class="hint">The self-signed certificate makes browsers warn. Its SHA-256 fingerprint is
          <span class="mono" style="word-break:break-all">{site.self_signed_fingerprint}</span>, valid until {date(site.self_signed_expires)};
          it renews itself. For a trusted one, request a certificate for this name on the
          <a href="#/certificates">Certificates</a> page and select it here.</p>
      {/if}
      {#if siteError}<div class="notice error" role="alert">{siteError}</div>{/if}
      {#if admin}<div class="row"><button class="primary" disabled={siteSaving}>{siteSaving ? 'Applying...' : 'Save and apply'}</button>
        <span class="hint">Changing the name or port moves this page to the new address.</span></div>{/if}
    </form>
  </section>
{/if}

<section class="card flush">
  <header><h2>API tokens</h2><p class="muted">For scripts and automation. Send as <code>Authorization: Bearer &lt;token&gt;</code>.
    Prometheus can scrape <code>/metrics</code> with a read-only token.</p></header>
  {#if tokens.length}
    <div class="table-wrap">
      <table>
        <thead><tr><th>Name</th><th>Access</th><th>Domains</th><th>Last used</th><th>Expires</th><th></th></tr></thead>
        <tbody>
          {#each tokens as t (t.id)}
            <tr>
              <td style="font-weight:600">{t.name}</td>
              <td class="small">{tokenAccess(t)}</td>
              <td class="mono small">{t.domains?.filter((d) => d !== '*').join(', ') || 'all'}</td>
              <td class="muted">{t.last_used_at ? dateTime(t.last_used_at) : 'never'}</td>
              <td class="muted">{t.expires_at ? date(t.expires_at) : 'never'}</td>
              <td class="actions"><button class="small danger" onclick={() => removeToken(t)}>Revoke</button></td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <form class="stack newtoken" onsubmit={createToken}>
    <div class="row wrap">
      <input type="text" bind:value={tokenForm.name} placeholder="Token name" required maxlength="100" style="width:220px" aria-label="Token name" />
      <select bind:value={tokenForm.mode} style="width:auto" aria-label="Access">
        <option value="read">Everything my account can see</option>
        <option value="write">Everything my account can do</option>
        <option value="custom">Chosen scopes</option>
      </select>
      <select bind:value={tokenForm.expires_in_days} style="width:auto" aria-label="Expiry">
        <option value={0}>Never expires</option><option value={30}>30 days</option><option value={90}>90 days</option><option value={365}>1 year</option>
      </select>
      <button>Create token</button>
    </div>
    {#if tokenForm.mode === 'custom'}
      <div class="scopes">
        {#each (catalog?.permission ?? []).filter((x) => catalog?.mine.includes(x.name)) as sc}
          <label class="check"><input type="checkbox" checked={tokenForm.chosen.includes(sc.name)}
            onchange={(e) => (tokenForm.chosen = e.currentTarget.checked ? [...tokenForm.chosen, sc.name] : tokenForm.chosen.filter((x) => x !== sc.name))} />
            <span><span class="mono">{sc.name}</span> <small class="muted">{sc.label}</small></span></label>
        {/each}
      </div>
    {/if}
    <input type="text" bind:value={tokenForm.domains} placeholder="Limit to domains (optional): app.example.com, *.team.example.com" aria-label="Limit to domains" spellcheck="false" />
  </form>
</section>
  </div>

{#if admin}
  <section class="card flush wide">
    <header class="spread"><h2>Users</h2><button onclick={() => { userForm = blankUser(); userError = ''; addingUser = true; }}>Add user</button></header>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Name</th><th>Email</th><th>Can</th><th>For</th><th></th></tr></thead>
        <tbody>
          {#each users as u (u.id)}
            <tr>
              <td style="font-weight:600">{u.name}{#if u.disabled} <span class="badge">Disabled</span>{/if}</td>
              <td>{u.email}</td>
              <td>{roleText(u)}{#each viaOf(u) as v} <span class="badge">{v}</span>{/each}</td>
              <td class="mono">{scopeText(u)}</td>
              <td class="actions"><button class="small" onclick={() => editUser(u)}>Access</button>
                {#if u.id !== auth.user?.id}<button class="small danger" onclick={() => removeUser(u)}>Delete</button>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
{/if}

{#if admin}
  <section class="card flush wide">
    <header class="spread"><div><h2>Activity</h2><p class="muted">Every change made through ngmym, newest first.</p></div>
      <button class="small" onclick={() => loadAudit()}>Refresh</button></header>
    {#if audit.length}
      <div class="table-wrap activity">
        <table>
          <thead><tr><th>When</th><th>Who</th><th>Action</th><th>What</th></tr></thead>
          <tbody>
            {#each audit as e (e.id)}
              <tr><td class="nowrap">{dateTime(e.created_at)}</td><td class="nowrap">{e.user || 'ngmym'}</td><td class="nowrap">{e.action}</td><td class="what" title={what(e)}>{what(e)}</td></tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if auditMore}<div class="newtoken" style="text-align:center"><button onclick={() => loadAudit(true)}>Load older activity</button></div>{/if}
    {:else}
      <div class="empty">Nothing recorded yet.</div>
    {/if}
  </section>
{/if}
</div>

{#if newToken}
  <Modal title="Your new token" onclose={() => (newToken = '')}>
    <p>Copy it now. It is shown only this once.</p>
    <input type="text" readonly value={newToken} class="mono" onfocus={(e) => e.currentTarget.select()} aria-label="Token" />
    {#snippet footer()}
      <button onclick={() => navigator.clipboard?.writeText(newToken).then(() => toast('Copied.'))}>Copy</button>
      <button class="primary" onclick={() => (newToken = '')}>Done</button>
    {/snippet}
  </Modal>
{/if}

{#if addingUser}
  <Modal title={userForm.id ? `Access for ${userForm.email}` : 'Add user'} onclose={() => (addingUser = false)}>
    <form id="user-form" class="stack" onsubmit={createUser}>
      {#if !userForm.id}
        <label class="field">Email<input type="email" bind:value={userForm.email} required autocomplete="off" /></label>
        <label class="field">Name<input type="text" bind:value={userForm.name} autocomplete="off" /></label>
        <label class="field">Password
          <input type="password" bind:value={userForm.password} required minlength="10" autocomplete="new-password" />
          <small>At least 10 characters. The user can change it after signing in.</small>
        </label>
      {/if}
      <label class="check"><input type="checkbox" bind:checked={userForm.is_admin} /> Administrator: everything, including users, nginx itself, raw nginx configuration and error pages</label>
      {#if !userForm.is_admin}
        <fieldset class="access">
          <legend>What they can do</legend>
          <label class="check"><input type="checkbox" bind:checked={userForm.config_read} disabled={userForm.config_write} /> View configuration (hosts, certificates, access lists)</label>
          <label class="check"><input type="checkbox" bind:checked={userForm.config_write} onchange={() => { if (userForm.config_write) userForm.config_read = true; }} /> Change configuration</label>
          <label class="check"><input type="checkbox" bind:checked={userForm.analytics} /> View analytics</label>
          <label class="check"><input type="checkbox" bind:checked={userForm.mcp} /> Use the MCP service (AI assistants, within the roles above)</label>
        </fieldset>
        <fieldset class="access">
          <legend>For which domains</legend>
          <label class="check"><input type="radio" bind:group={userForm.everywhere} value={true} /> All domains</label>
          <label class="check"><input type="radio" bind:group={userForm.everywhere} value={false} /> Only these</label>
          {#if !userForm.everywhere}
            <textarea bind:value={userForm.domains} required rows="3" placeholder={'app.example.com\n*.team.example.com'} style="min-height:70px" aria-label="Domains"></textarea>
            <small class="hint">One per line. <code>*.example.com</code> covers every name below example.com. The user sees and changes only hosts whose
              domains all fall inside this list, and analytics for those hosts. Streams, access lists and rollbacks need "All domains".</small>
          {/if}
        </fieldset>
      {/if}
      {#if userForm.id}
        <label class="field">New password (leave empty to keep the current one)
          <input type="password" bind:value={userForm.password} minlength="10" autocomplete="new-password" />
          <small>Setting one signs the user out everywhere.</small>
        </label>
        {#if userForm.id !== auth.user?.id}
          <label class="check"><input type="checkbox" bind:checked={userForm.disabled} /> Account disabled: cannot sign in; its sessions and API tokens are removed</label>
        {/if}
      {/if}
      {#if userError}<div class="notice error" role="alert">{userError}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (addingUser = false)}>Cancel</button>
      <button class="primary" form="user-form">{userForm.id ? 'Save' : 'Create user'}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .scopes { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 6px 14px; }
  .small { font-size: 12px; }
  a.button-link { display: inline-block; padding: 6px 12px; border: 1px solid var(--border); border-radius: 7px; text-decoration: none; font-weight: 550; }
  .panes { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; align-items: start; }
  .panes > :global(.wide) { grid-column: 1 / -1; }
  .col { display: flex; flex-direction: column; gap: 16px; min-width: 0; }
  .col:empty { display: none; }
  @media (max-width: 1100px) { .panes { grid-template-columns: minmax(0, 1fr); } }
  /* Ten rows of activity, the rest by scrolling; the column titles stay put. */
  .activity { --row: 38px; max-height: calc(var(--row) * 11); overflow-y: auto; }
  .activity :global(thead th) { position: sticky; top: 0; background: var(--surface); z-index: 1; height: var(--row); box-shadow: 0 1px 0 var(--border); }
  .activity :global(tbody tr) { height: var(--row); }
  .activity :global(td) { padding-top: 0; padding-bottom: 0; }
  .what { max-width: 0; width: 60%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .newtoken { padding: 12px 16px; border-top: 1px solid var(--border); }
  .access { border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin: 0; display: flex; flex-direction: column; gap: 6px; }
  .access legend { font-size: 12.5px; font-weight: 600; color: var(--text-2); padding: 0 6px; }
</style>
