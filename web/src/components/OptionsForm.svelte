<script lang="ts">
  // The typed nginx options, used twice: for the server-wide values and for
  // one host's overrides. An empty field means "not set here".
  import type { NginxOptions } from '../lib/api';

  let { options = $bindable(), defaults = {}, scope, isStatic = false, caching = true, disabled = false }: {
    options: NginxOptions; defaults?: NginxOptions; scope: 'server' | 'host'; isStatic?: boolean; caching?: boolean; disabled?: boolean;
  } = $props();

  const host = $derived(scope === 'host');
  // What an empty field falls back to: the server-wide value, or nginx's own.
  const builtin: Record<string, string> = {
    max_body_mb: '1', connect_timeout_s: '60', read_timeout_s: '60', client_timeout_s: '75', gzip_min_bytes: '1024',
    cache_minutes: '10', rate_limit_rps: 'no limit', rate_limit_burst: '0', upstream_keepalive: 'off',
  };
  function hint(key: keyof NginxOptions): string {
    const d = defaults[key];
    if (host && d !== undefined && d !== null) return `${d} (server-wide)`;
    return builtin[key] ?? '';
  }
  // The label of the "not set" choice of an on/off option.
  function unset(key: keyof NginxOptions, nginxDefault: boolean): string {
    const d = defaults[key];
    if (host && typeof d === 'boolean') return `Server-wide value (${d ? 'on' : 'off'})`;
    return `${host ? 'Server-wide value' : 'nginx default'} (${nginxDefault ? 'on' : 'off'})`;
  }
  // Trusted proxies: one address or range per line in the form, a list in the options.
  const parse = (text: string) => text.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  let proxies = $state('');
  // Follow the options when they change from outside (loaded, saved).
  $effect(() => {
    const list = options.real_ip_from ?? [];
    if (list.join('\n') !== parse(proxies).join('\n')) proxies = list.join('\n');
  });
  function setProxies(text: string) {
    proxies = text;
    const list = parse(text);
    options.real_ip_from = list.length ? list : null;
  }
  const limited = $derived((options.rate_limit_rps ?? (host ? defaults.rate_limit_rps : null) ?? 0) > 0);
</script>

<div class="groups">
  <section>
    <h3>Request handling</h3>
    <div class="form-grid">
      <label class="field">Largest upload (MB)
        <input type="number" min="0" max="102400" bind:value={options.max_body_mb} placeholder={hint('max_body_mb')} {disabled} />
        <small>Bigger requests get "413 upload too large". 0 removes the limit.</small>
      </label>
      <label class="field">Client idle timeout (seconds)
        <input type="number" min="1" max="3600" bind:value={options.client_timeout_s} placeholder={hint('client_timeout_s')} {disabled} />
        <small>How long an idle visitor connection is kept open.</small>
      </label>
      {#if !isStatic}
        <label class="field">Backend connect timeout (seconds)
          <input type="number" min="1" max="600" bind:value={options.connect_timeout_s} placeholder={hint('connect_timeout_s')} {disabled} />
          <small>Longer than this to reach the backend gives "504".</small>
        </label>
        <label class="field">Backend response timeout (seconds)
          <input type="number" min="1" max="86400" bind:value={options.read_timeout_s} placeholder={hint('read_timeout_s')} {disabled} />
          <small>Raise it for slow reports, long polling and idle WebSockets.</small>
        </label>
        <label class="field">Buffer backend responses
          <select bind:value={options.buffering} {disabled}>
            <option value={null}>{unset('buffering', true)}</option>
            <option value={true}>On</option>
            <option value={false}>Off (streaming, server-sent events, large uploads)</option>
          </select>
        </label>
      {/if}
    </div>
  </section>

  <section>
    <h3>Performance</h3>
    <div class="form-grid">
      <label class="field">Compress responses (gzip)
        <select bind:value={options.gzip} {disabled}>
          <option value={null}>{unset('gzip', false)}</option>
          <option value={true}>On</option>
          <option value={false}>Off</option>
        </select>
        <small>Text formats only: HTML, CSS, JavaScript, JSON, XML, SVG.</small>
      </label>
      <label class="field">Smallest response to compress (bytes)
        <input type="number" min="0" bind:value={options.gzip_min_bytes} placeholder={hint('gzip_min_bytes')} {disabled} />
      </label>
      {#if !isStatic}
        <label class="field">Cache time (minutes)
          <input type="number" min="1" max="525600" bind:value={options.cache_minutes} placeholder={hint('cache_minutes')} disabled={disabled || (host && !caching)} />
          <small>{#if host && !caching}Turn on "Cache responses" first.{:else}For hosts with "Cache responses" on.{/if}</small>
        </label>
        <label class="field">Skip the cache for signed-in visitors
          <select bind:value={options.cache_skip_logged_in} disabled={disabled || (host && !caching)}>
            <option value={null}>{unset('cache_skip_logged_in', true)}</option>
            <option value={true}>On</option>
            <option value={false}>Off</option>
          </select>
          <small>Requests with a cookie or an Authorization header always go to the backend.</small>
        </label>
        {#if host}
          <label class="field">Load balancing
            <select bind:value={options.lb_method} {disabled}>
              <option value={null}>Round robin</option>
              <option value="round_robin">Round robin (set explicitly)</option>
              <option value="least_conn">Fewest connections</option>
              <option value="ip_hash">Sticky by visitor address</option>
            </select>
            <small>Matters with more than one upstream.</small>
          </label>
          <label class="field">Idle backend connections kept open
            <input type="number" min="0" max="1024" bind:value={options.upstream_keepalive} placeholder={hint('upstream_keepalive')} {disabled} />
            <small>Reuses connections to the backend instead of opening one per request.</small>
          </label>
        {/if}
      {/if}
    </div>
  </section>

  <section>
    <h3>Security</h3>
    <div class="form-grid">
      <label class="field">Rate limit (requests per second, per visitor address)
        <input type="number" min="0" max="100000" bind:value={options.rate_limit_rps} placeholder={hint('rate_limit_rps')} {disabled} />
        <small>Beyond it visitors get "429 too many requests". 0 turns it off.</small>
      </label>
      <label class="field">Burst allowed above the rate
        <input type="number" min="0" max="100000" bind:value={options.rate_limit_burst} placeholder={hint('rate_limit_burst')} disabled={disabled || !limited} />
        <small>Extra requests let through at once, so a page with many assets still loads.</small>
      </label>
      <label class="field">Security headers
        <select bind:value={options.security_headers} {disabled}>
          <option value={null}>{unset('security_headers', false)}</option>
          <option value={true}>On</option>
          <option value={false}>Off</option>
        </select>
        <small>X-Content-Type-Options, X-Frame-Options (same origin) and Referrer-Policy.</small>
      </label>
      {#if !host}
        <label class="field">TLS versions
          <select bind:value={options.tls_profile} {disabled}>
            <option value={null}>TLS 1.2 and 1.3</option>
            <option value="intermediate">TLS 1.2 and 1.3 (set explicitly)</option>
            <option value="modern">TLS 1.3 only</option>
          </select>
          <small>One setting for every HTTPS site ngmym manages, the admin interface included. Clients older than about 2018 need TLS 1.2.</small>
        </label>
        <label class="field">Hide the nginx version
          <select bind:value={options.hide_version} {disabled}>
            <option value={null}>Off</option>
            <option value={true}>On</option>
          </select>
          <small>Removes the version number from the Server header and from error pages.</small>
        </label>
      {/if}
    </div>
  </section>

  {#if !host}
    <section>
      <h3>Visitor addresses</h3>
      <div class="form-grid">
        <label class="field">Trusted proxies
          <textarea rows="3" value={proxies} oninput={(e) => setProxies(e.currentTarget.value)} placeholder="One address or range per line, such as 173.245.48.0/20" {disabled}></textarea>
          <small>When ngmym is behind a CDN or load balancer, requests come from its addresses. Listed here, nginx takes the
            visitor's own address from the header below instead: for access lists, rate limits and analytics.
            List only proxies you run or pay for: anyone else could make up the address they appear to come from.</small>
        </label>
        <label class="field">Header with the visitor's address
          <select bind:value={options.real_ip_header} disabled={disabled || !options.real_ip_from?.length}>
            <option value={null}>X-Forwarded-For</option>
            <option value="X-Real-IP">X-Real-IP</option>
            <option value="CF-Connecting-IP">CF-Connecting-IP (Cloudflare)</option>
            <option value="True-Client-IP">True-Client-IP (Akamai, Cloudflare Enterprise)</option>
          </select>
          <small>Which header the proxies set. For X-Forwarded-For, nginx skips trusted addresses from the right and takes the first one that is not.</small>
        </label>
      </div>
    </section>
  {/if}
</div>

<style>
  .groups { display: flex; flex-direction: column; gap: 18px; width: 100%; }
  h3 { margin: 0 0 8px; font-size: 13px; font-weight: 650; }
  .form-grid { grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); }
</style>
