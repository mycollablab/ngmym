// End-to-end check of a real installation: nginx from the distribution,
// ngmym installed with "ngmym install", the admin interface at https://ngmym.test
// (a name in /etc/hosts), administrator admin@example.com with the password
// "admin test password". Everything is built through the browser or the API
// the browser uses, and confirmed with real requests on ports 80 and 443.
// The script starts its own backend on 127.0.0.1:19000 and uses names under
// e2e.test, sent to 127.0.0.1. Run: node walkthrough-install.cjs <screenshot dir>
const { chromium } = require('playwright');
const { execSync, spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const S = process.argv[2];
const base = 'https://ngmym.test';
const problems = [];
let pg;
const step = async (name, fn) => { try { await fn(); console.log('ok   ' + name); } catch (e) { let shown = ''; try { shown = (await pg.locator('.notice.error').allInnerTexts()).join(' | '); await pg.keyboard.press('Escape'); } catch {} const m = e.message.split('\n').slice(0, 4).join(' / ') + (shown ? ' [shown: ' + shown.slice(0, 300) + ']' : ''); problems.push(name + ': ' + m); console.log('FAIL ' + name + ': ' + m); } };
const sh = (cmd) => execSync(cmd, { shell: '/bin/bash' }).toString();
// Requests as a visitor would make them: the name, on the real ports.
const http = (host, p = '/', extra = '') => sh(`curl -s -m 8 -i ${extra} -H 'Host: ${host}' 'http://127.0.0.1${p}' | head -c 3000`);
const https = (host, p = '/', extra = '') => sh(`curl -sk -m 8 -i ${extra} --resolve ${host}:443:127.0.0.1 'https://${host}${p}' | head -c 3000`);
const eventually = async (what, fn) => { let last = ''; for (let i = 0; i < 60; i++) { try { last = fn(); } catch (e) { last = String(e.message).slice(0, 200); } if (last === true) return; await new Promise((r) => setTimeout(r, 150)); } throw new Error(what + ': got ' + String(last).slice(0, 220).replace(/\r?\n/g, ' / ')); };
const expect = (what, get, test) => eventually(what, () => { const r = get(); return test(r) ? true : r; });

const backend = spawn(process.execPath, ['-e', `
let hits = 0;
require('http').createServer((req, res) => {
  if (req.url === '/big') { res.setHeader('Content-Type', 'text/plain'); return res.end('compress me please. '.repeat(500)); }
  req.resume();
  req.on('end', () => res.end('hello from backend ' + ++hits + ' ' + req.url + ' xfp=' + (req.headers['x-forwarded-proto'] || '')));
}).listen(19000, '127.0.0.1');`], { stdio: 'inherit' });
process.on('exit', () => backend.kill());

(async () => {
  const browser = await chromium.launch();
  const page = await (await browser.newContext({ viewport: { width: 1360, height: 900 }, ignoreHTTPSErrors: true })).newPage();
  pg = page;
  page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
  page.on('dialog', (d) => d.accept());
  const shot = (n) => page.screenshot({ path: `${S}/${n}.png`, fullPage: true });
  const nav = (name) => page.getByRole('navigation').getByRole('link', { name, exact: true }).click();
  // The API as the signed-in browser calls it.
  const api = (method, url, body) => page.evaluate(async ([method, url, body]) => {
    const r = await fetch(url, { method, headers: { 'X-Requested-With': 'ngmym', 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await r.text();
    let data = null; try { data = JSON.parse(text); } catch {}
    return { status: r.status, data };
  }, [method, url, body]);
  const must = async (what, method, url, body, want = [200, 201]) => {
    const r = await api(method, url, body);
    if (!want.includes(r.status)) throw new Error(`${what}: HTTP ${r.status} ${JSON.stringify(r.data).slice(0, 300)}`);
    const a = r.data && r.data.apply;
    if (a && a.status !== 'applied' && a.status !== 'unchanged') throw new Error(`${what}: saved but not live: ${a.status} ${a.error || ''}`);
    return r.data;
  };
  const saveDialog = async () => {
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByRole('dialog').waitFor({ state: 'detached', timeout: 25000 });
  };
  const up = [{ host: '127.0.0.1', port: 19000 }];

  await step('sign in over HTTPS', async () => {
    await page.goto(base);
    await page.getByLabel('Email').fill('admin@example.com');
    await page.getByLabel('Password').fill('admin test password');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.getByRole('navigation').waitFor();
  });

  await step('proxy host built in the browser serves the backend on port 80', async () => {
    await nav('Proxy hosts');
    await page.getByRole('button', { name: 'Add proxy host' }).click();
    await page.getByLabel('Domain names').fill('shop.e2e.test\nwww.shop.e2e.test');
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    await page.getByLabel('WebSocket support').check();
    await saveDialog();
    await page.getByRole('cell', { name: /shop\.e2e\.test/ }).first().waitFor();
    await expect('first name', () => http('shop.e2e.test', '/cart?x=1'), (r) => r.startsWith('HTTP/1.1 200') && r.includes('hello from backend') && r.includes('/cart?x=1'));
    await expect('second name', () => http('www.shop.e2e.test'), (r) => r.startsWith('HTTP/1.1 200') && r.includes('hello from backend'));
    await shot('60-install-hosts');
  });

  await step('uploaded certificate: HTTPS host with redirect and HSTS', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ngmym-e2e-'));
    sh(`openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=secure.e2e.test -addext subjectAltName=DNS:secure.e2e.test -keyout ${dir}/key.pem -out ${dir}/cert.pem 2>/dev/null`);
    await nav('Certificates');
    await page.getByRole('button', { name: 'Upload certificate' }).click();
    await page.getByLabel('Certificate file').setInputFiles(`${dir}/cert.pem`);
    await page.getByLabel('Key file').setInputFiles(`${dir}/key.pem`);
    await page.getByRole('button', { name: 'Upload', exact: true }).click();
    await page.getByRole('dialog').waitFor({ state: 'detached', timeout: 20000 });
    await page.getByRole('cell', { name: /secure\.e2e\.test/ }).first().waitFor();
    await nav('Proxy hosts');
    await page.getByRole('button', { name: 'Add proxy host' }).click();
    await page.getByLabel('Domain names').fill('secure.e2e.test');
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    const cert = page.locator('label.field', { hasText: 'Request certificates on the' }).locator('select');
    const value = await cert.locator('option', { hasText: 'secure.e2e.test' }).first().getAttribute('value');
    await cert.selectOption(value);
    await page.getByLabel('Redirect HTTP to HTTPS').check();
    await page.getByLabel('Send HSTS header').check();
    await saveDialog();
    await expect('https through the uploaded certificate', () => https('secure.e2e.test', '/account'), (r) => /^HTTP\/\S+ 200/.test(r) && r.includes('xfp=https') && /strict-transport-security: max-age=/i.test(r));
    await expect('http is redirected', () => http('secure.e2e.test', '/account'), (r) => r.startsWith('HTTP/1.1 301') && /location: https:\/\/secure\.e2e\.test\/account/i.test(r));
    const subject = sh(`echo | openssl s_client -connect 127.0.0.1:443 -servername secure.e2e.test 2>/dev/null | openssl x509 -noout -subject`);
    if (!subject.includes('secure.e2e.test')) throw new Error('nginx serves another certificate for this name: ' + subject);
    // The admin interface on the same port still has its own certificate.
    const adminSubject = sh(`echo | openssl s_client -connect 127.0.0.1:443 -servername ngmym.test 2>/dev/null | openssl x509 -noout -subject`);
    if (!adminSubject.includes('ngmym.test')) throw new Error('admin certificate: ' + adminSubject);
  });

  await step('a change nginx rejects is not saved', async () => {
    const r = await api('POST', '/api/v1/proxy-hosts', { domains: ['bad.e2e.test'], upstreams: up, advanced_config: 'no_such_directive on;' });
    if (r.status !== 422 || !/no_such_directive/.test(r.data.error)) throw new Error(`HTTP ${r.status} ${JSON.stringify(r.data)}`);
    const hosts = (await api('GET', '/api/v1/proxy-hosts')).data;
    if (hosts.some((h) => h.domains.includes('bad.e2e.test'))) throw new Error('the rejected host was saved');
    await expect('other hosts unaffected', () => http('shop.e2e.test'), (r) => r.startsWith('HTTP/1.1 200'));
  });

  let listID;
  await step('access list: login required, then accepted', async () => {
    const al = await must('access list', 'POST', '/api/v1/access-lists', { name: 'Staff e2e', satisfy_any: false, pass_auth_upstream: false, rules: [], users: [{ username: 'alice', password: 'open sesame' }] });
    listID = al.item.id;
    await must('private host', 'POST', '/api/v1/proxy-hosts', { domains: ['private.e2e.test'], upstreams: up, access_list_id: listID });
    await expect('no login', () => http('private.e2e.test'), (r) => r.startsWith('HTTP/1.1 401'));
    await expect('wrong login', () => http('private.e2e.test', '/', '-u alice:wrong'), (r) => r.startsWith('HTTP/1.1 401'));
    await expect('right login', () => http('private.e2e.test', '/', `-u 'alice:open sesame'`), (r) => r.startsWith('HTTP/1.1 200') && r.includes('hello from backend'));
  });

  await step('redirection host, 404 host and a custom error page', async () => {
    await must('redirection', 'POST', '/api/v1/redirection-hosts', { domains: ['old.e2e.test'], forward_scheme: 'https', forward_domain: 'shop.e2e.test', http_code: 301, preserve_path: true });
    await expect('redirect keeps the path', () => http('old.e2e.test', '/a/b?c=1'), (r) => r.startsWith('HTTP/1.1 301') && /location: https:\/\/shop\.e2e\.test\/a\/b\?c=1/i.test(r));
    await must('error page', 'PUT', '/api/v1/error-pages/404', { body: '<!doctype html><title>Gone</title><h1>Nothing here (e2e)</h1>' });
    await must('404 host', 'POST', '/api/v1/dead-hosts', { domains: ['gone.e2e.test'] });
    await expect('404 host shows the custom page', () => http('gone.e2e.test', '/anything'), (r) => r.startsWith('HTTP/1.1 404') && r.includes('Nothing here (e2e)'));
  });

  await step('TCP stream forwards a port', async () => {
    await must('stream', 'POST', '/api/v1/streams', { listen_port: 19100, tcp: true, udp: false, forward_host: '127.0.0.1', forward_port: 19000 });
    await expect('through the stream', () => sh(`curl -s -m 5 -i http://127.0.0.1:19100/via-stream | head -c 600`), (r) => r.startsWith('HTTP/1.1 200') && r.includes('/via-stream'));
  });

  await step('static host serves its own files', async () => {
    await must('static host', 'POST', '/api/v1/proxy-hosts', { domains: ['park.e2e.test'], mode: 'static', static_fallback: true,
      files: [{ path: 'index.html', body: '<h1>park.e2e.test is parked</h1>' }, { path: 'robots.txt', body: 'User-agent: *\nDisallow: /' }] });
    await expect('index', () => http('park.e2e.test', '/whatever'), (r) => r.startsWith('HTTP/1.1 200') && r.includes('is parked'));
    await expect('robots', () => http('park.e2e.test', '/robots.txt'), (r) => r.startsWith('HTTP/1.1 200') && r.includes('Disallow'));
  });

  await step('nginx options: server-wide, per host, cache and purge', async () => {
    await must('server-wide options', 'PUT', '/api/v1/nginx/options', { security_headers: true, hide_version: true, gzip: true, max_body_mb: 8 });
    await expect('headers and hidden version', () => http('shop.e2e.test', '/big', `-H 'Accept-Encoding: gzip'`), (r) => /^Server: nginx\r?$/mi.test(r) && /x-frame-options: SAMEORIGIN/i.test(r) && /content-encoding: gzip/i.test(r));
    const limited = await must('rate-limited host', 'POST', '/api/v1/proxy-hosts', { domains: ['limited.e2e.test'], upstreams: up, options: { rate_limit_rps: 2, rate_limit_burst: 2, security_headers: false } });
    await expect('host override', () => http('limited.e2e.test'), (r) => !/x-frame-options/i.test(r) && /^HTTP\/1.1 (200|429)/.test(r));
    await new Promise((r) => setTimeout(r, 2500));
    const codes = sh(`for i in $(seq 1 15); do curl -s -o /dev/null -w '%{http_code} ' -H 'Host: limited.e2e.test' http://127.0.0.1/; done`);
    if ((codes.match(/429/g) || []).length < 8 || !codes.includes('200')) throw new Error('rate limit: ' + codes);
    const cached = await must('cached host', 'POST', '/api/v1/proxy-hosts', { domains: ['cached.e2e.test'], upstreams: up, caching: true });
    const body = (r) => (r.match(/hello from backend \d+/) || [''])[0];
    let first;
    await expect('cache hit', () => http('cached.e2e.test', '/page'), (r) => { first = body(r); return /x-cache-status: HIT/i.test(r); });
    await expect('cookie bypasses the cache', () => http('cached.e2e.test', '/page', `-H 'Cookie: s=1'`), (r) => /x-cache-status: BYPASS/i.test(r));
    await must('purge', 'POST', `/api/v1/proxy-hosts/${cached.id}/purge-cache`);
    await expect('fresh after purge', () => http('cached.e2e.test', '/page'), (r) => /x-cache-status: (MISS|HIT)/i.test(r) && body(r) !== first);
    void limited;
  });

  await step('an edit that would break a live host is refused; the host stays live', async () => {
    // Break a saved host behind ngmym's back, the way a vanished backend name or file would.
    const hosts = (await api('GET', '/api/v1/proxy-hosts')).data;
    const shop = hosts.find((h) => h.domains.includes('shop.e2e.test'));
    const { id, created_at, updated_at, apply, ...rest } = shop;
    const pending = await api('GET', '/api/v1/nginx/status');
    if ((pending.data.skipped || []).length) throw new Error('hosts already set aside: ' + JSON.stringify(pending.data.skipped));
    // A missing include file passes ngmym's own checks and fails in nginx.
    const r = await api('PUT', `/api/v1/proxy-hosts/${id}`, { ...rest, advanced_config: 'include /etc/nginx/ngmym-e2e-missing.conf;' });
    if (r.status !== 422) throw new Error('a breaking edit should be refused: HTTP ' + r.status);
    await expect('host still live after the refused edit', () => http('shop.e2e.test'), (x) => x.startsWith('HTTP/1.1 200'));
  });

  await step('analytics shows the traffic just made', async () => {
    sh(`for i in $(seq 1 40); do curl -s -o /dev/null -H 'Host: shop.e2e.test' "http://127.0.0.1/item/$i"; done`);
    await new Promise((r) => setTimeout(r, 3000));
    const q = await api('POST', '/api/graphql', { query: '{ summary(filter: {from: "-15m"}) { requests } hosts { id domains } }' });
    if (q.status !== 200 || !(q.data.data.summary.requests >= 40)) throw new Error('summary: ' + JSON.stringify(q.data).slice(0, 300));
    await nav('Analytics');
    await page.getByRole('heading', { name: 'Analytics' }).waitFor();
    await page.waitForTimeout(1500);
    await shot('61-install-analytics');
    await nav('Requests');
    await page.getByText('/item/40').first().waitFor({ timeout: 15000 });
  });

  await step('rollback holds until an explicit apply', async () => {
    const revs = (await api('GET', '/api/v1/nginx/revisions')).data.filter((r) => r.status === 'applied');
    const target = revs[1]; // the applied generation before the current one
    await must('one more change', 'POST', '/api/v1/dead-hosts', { domains: ['later.e2e.test'] });
    await expect('new 404 host live', () => http('later.e2e.test'), (r) => r.startsWith('HTTP/1.1 404'));
    const current = (await api('GET', '/api/v1/nginx/status')).data.generation;
    const rb = await api('POST', `/api/v1/nginx/revisions/${current - 1}/rollback`);
    if (rb.status !== 200) throw new Error('rollback: HTTP ' + rb.status + ' ' + JSON.stringify(rb.data));
    await expect('rolled back: the newest host is gone again', () => http('later.e2e.test'), (r) => !r.includes('Nothing here (e2e)'));
    const saved = await api('POST', '/api/v1/dead-hosts', { domains: ['held.e2e.test'] });
    if (!saved.data.apply || saved.data.apply.status !== 'held') throw new Error('a save during the hold: ' + JSON.stringify(saved.data.apply));
    sh('sudo systemctl restart ngmym');
    await new Promise((r) => setTimeout(r, 4000));
    if (http('later.e2e.test').includes('Nothing here (e2e)')) throw new Error('a restart of ngmym undid the rollback');
    await nav('nginx service');
    await page.getByText(/nginx is held at generation/).waitFor({ timeout: 15000 });
    await shot('62-install-held');
    await page.getByRole('button', { name: 'Apply saved configuration' }).click();
    await expect('explicit apply goes live with everything saved', () => http('held.e2e.test') + http('later.e2e.test'), (r) => (r.match(/Nothing here \(e2e\)/g) || []).length === 2);
    void target;
  });

  await step('nginx reload from the UI keeps everything serving', async () => {
    await nav('nginx service');
    await page.getByRole('button', { name: 'Reload', exact: true }).click();
    await page.waitForTimeout(1500);
    await expect('after reload', () => http('shop.e2e.test') + https('secure.e2e.test'), (r) => (r.match(/hello from backend/g) || []).length === 2);
  });

  await browser.close();
  backend.kill();
  console.log(problems.length ? '\nPROBLEMS:\n' + problems.join('\n') : '\nno problems');
  process.exit(problems.length ? 1 : 0);
})();
