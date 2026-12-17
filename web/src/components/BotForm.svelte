<script lang="ts">
  // One proxy host's bot protection. The lists nginx looks up (crawler
  // networks, countries, bans) are kept by the server; see the Bot protection page.
  import { botCategories, type BotOptions } from '../lib/api';
  import { countryName } from '../lib/format';

  let { bots = $bindable(), analytics = true, analyticsAvailable = true }: {
    bots: BotOptions; analytics?: boolean; analyticsAvailable?: boolean;
  } = $props();

  bots.categories ??= {};
  const limiting = $derived(Object.values(bots.categories ?? {}).includes('limit'));

  // Lists are edited as text and kept as arrays.
  const split = (t: string) => t.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
  let countryText = $state((bots.countries ?? []).join(', '));
  let pathText = $state((bots.challenge_paths ?? []).join('\n'));
  function setCountries(t: string) {
    countryText = t;
    bots.countries = split(t).map((c) => c.toUpperCase());
  }
  function setPaths(t: string) {
    pathText = t;
    bots.challenge_paths = t.split('\n').map((x) => x.trim()).filter(Boolean);
  }
  const badCountries = $derived((bots.countries ?? []).filter((c) => !/^[A-Z]{2}$/.test(c)));
</script>

<div class="bots">
  <section>
    <h3>Bots by type</h3>
    <p class="hint">Sorted by the User-Agent they send. Bots that lie about it are caught by the checks below, not here.</p>
    <div class="cats">
      {#each botCategories as c}
        <label class="cat">
          <span><span class="name">{c.label}</span><small>{c.hint}</small></span>
          <select bind:value={bots.categories![c.key]} aria-label={c.label}>
            <option value={undefined}>Allow</option>
            <option value="limit">Limit</option>
            <option value="block">Block</option>
          </select>
        </label>
      {/each}
    </div>
    <div class="form-grid">
      <label class="field">Limited bots: requests per minute
        <input type="number" min="1" max="60000" bind:value={bots.limit_per_minute} placeholder="30" disabled={!limiting} />
        <small>Per address. Beyond it they get "429 too many requests".</small>
      </label>
      <label class="field">Burst allowed above the limit
        <input type="number" min="1" max="10000" bind:value={bots.limit_burst} placeholder="10" disabled={!limiting} />
      </label>
    </div>
    <label class="check"><input type="checkbox" bind:checked={bots.robots_txt} /> Serve a robots.txt that asks limited and blocked crawlers to stay away</label>
    <small class="hint">It replaces the site's own robots.txt. Well-behaved crawlers then stop asking at all.</small>
  </section>

  <section>
    <h3>Checks</h3>
    <label class="check"><input type="checkbox" bind:checked={bots.verify_crawlers} /> Block fake search engines and AI crawlers</label>
    <small class="hint">Google, Bing, Apple, DuckDuckGo, OpenAI and Perplexity publish the networks their crawlers use. A request that claims to be one of them from anywhere else is blocked.</small>
    <label class="check"><input type="checkbox" bind:checked={bots.block_probes} /> Drop requests for paths that only vulnerability scanners ask for</label>
    <small class="hint">Such as /.env, /.git/, /wp-login.php, /xmlrpc.php, /phpmyadmin, /cgi-bin/. Leave this off for a WordPress or PHP site that really has them.</small>
  </section>

  <section>
    <h3>Automatic bans</h3>
    <label class="check"><input type="checkbox" bind:checked={bots.auto_ban} disabled={!analytics || !analyticsAvailable} /> Ban addresses that keep misbehaving</label>
    {#if !analyticsAvailable}
      <div class="notice warn">Bans learn from the access log, which this server only reads when analytics are on.</div>
    {:else if !analytics}
      <small class="hint">Turn on "Record analytics" for this host first: bans learn from its requests.</small>
    {/if}
    <div class="form-grid">
      <label class="field">Probe paths requested
        <input type="number" min="1" max="1000" bind:value={bots.ban_probes} placeholder="3" disabled={!bots.auto_ban} />
        <small>Within 10 minutes. Counts the paths dropped above.</small>
      </label>
      <label class="field">"Not found" answers per minute
        <input type="number" min="1" max="100000" bind:value={bots.ban_not_found} placeholder="30" disabled={!bots.auto_ban} />
      </label>
      <label class="field">"Too many requests" answers per minute
        <input type="number" min="1" max="100000" bind:value={bots.ban_limited} placeholder="60" disabled={!bots.auto_ban} />
      </label>
      <label class="field">Ban for (minutes)
        <input type="number" min="1" max="43200" bind:value={bots.ban_minutes} placeholder="60" disabled={!bots.auto_ban} />
      </label>
    </div>
    <small class="hint">A banned address is turned away by every host that uses automatic bans. Trusted proxies and verified crawlers are never banned. Each server of a cluster bans on its own.</small>
  </section>

  <section>
    <h3>Countries</h3>
    <div class="form-grid">
      <label class="field">Rule
        <select bind:value={bots.country_mode}>
          <option value={undefined}>Off</option>
          <option value="allow">Only let these countries in</option>
          <option value="block">Keep these countries out</option>
        </select>
      </label>
      <label class="field">Countries
        <input type="text" value={countryText} oninput={(e) => setCountries(e.currentTarget.value)} placeholder="DE, AT, CH" disabled={!bots.country_mode} spellcheck="false" />
        <small>
          {#if badCountries.length}<span class="bad">Not a two-letter code: {badCountries.join(', ')}</span>
          {:else if bots.countries?.length}{bots.countries.map((c) => countryName(c)).join(', ')}
          {:else}Two-letter codes (ISO 3166), separated by commas.{/if}
        </small>
      </label>
    </div>
    <small class="hint">Needs the IP location database of the visitor analytics (Settings). Until one is loaded the rule lets everyone in. Visitors on private networks, verified crawlers and certificate checks always pass.</small>
  </section>

  <section>
    <h3>Browser challenge</h3>
    <div class="form-grid">
      <label class="field">Ask visitors to pass a check
        <select bind:value={bots.challenge}>
          <option value={undefined}>Off</option>
          <option value="all">On every page</option>
          <option value="paths">Only on these paths</option>
        </select>
      </label>
      <label class="field">Difficulty
        <select bind:value={bots.challenge_bits} disabled={!bots.challenge}>
          <option value={16}>Light (a fraction of a second)</option>
          <option value={undefined}>Normal (about a second on a phone)</option>
          <option value={20}>Hard (a few seconds)</option>
          <option value={22}>Very hard (for an ongoing attack)</option>
        </select>
      </label>
      <label class="field">Passed check is valid for (hours)
        <input type="number" min="1" max="720" bind:value={bots.challenge_hours} placeholder="24" disabled={!bots.challenge} />
      </label>
    </div>
    {#if bots.challenge === 'paths'}
      <label class="field">Paths
        <textarea rows="3" value={pathText} oninput={(e) => setPaths(e.currentTarget.value)} placeholder={'/login\n/search'} spellcheck="false"></textarea>
        <small>One per line. Every address that starts with one of them is checked.</small>
      </label>
    {/if}
    <small class="hint">The browser solves a small puzzle, then gets a cookie for this address. Scrapers that copy a browser's User-Agent cannot get past it.
      Visitors without JavaScript, API clients, feeds and webhooks cannot either, so limit it to paths for sites that have those. Verified search engines skip it.</small>
  </section>
</div>

<style>
  .bots { display: flex; flex-direction: column; gap: 18px; width: 100%; }
  section { display: flex; flex-direction: column; gap: 8px; }
  h3 { margin: 0; font-size: 13px; font-weight: 650; }
  .hint { margin: 0; }
  small.hint { margin-top: -4px; padding-left: 24px; }
  .cats { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 8px 16px; }
  .cat { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
  .cat > span { display: flex; flex-direction: column; min-width: 0; }
  .cat .name { font-weight: 550; }
  .cat select { width: 104px; flex: none; }
  .form-grid { grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); }
  .bad { color: var(--status-critical); }
</style>
