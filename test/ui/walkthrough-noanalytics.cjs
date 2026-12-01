// Browser walkthrough of ngmym running WITHOUT analytics: switched off in the
// configuration, on a CPU that cannot run the analytics database, or the
// build that does not contain it ("make lite"). ngmym must manage nginx as
// usual and simply not offer analytics.
//
// Expects a fresh instance from scratch-instance.sh at index 0 (ngmym on
// 127.0.0.1:28081, its nginx on 28080) in <dir>. The script starts its own
// backend on 127.0.0.1:19000. Run: node walkthrough-noanalytics.cjs <dir>
const { chromium } = require('playwright');
const { execSync, spawn } = require('child_process');
const fs = require('fs');
const D = process.argv[2];
const base = 'http://127.0.0.1:28081';
const token = fs.readFileSync(D + '/ngmym.log', 'utf8').match(/setup_token=(\S+)/)[1];
const problems = [];
let pg;
const step = async (name, fn) => { try { await fn(); console.log('ok   ' + name); } catch (e) { let shown = ''; try { shown = (await pg.locator('.notice.error').allInnerTexts()).join(' | '); await pg.keyboard.press('Escape'); } catch {} const m = e.message.split('\n').slice(0, 4).join(' / ') + (shown ? ' [shown: ' + shown.slice(0, 300) + ']' : ''); problems.push(name + ': ' + m); console.log('FAIL ' + name + ': ' + m); } };
const sh = (cmd) => execSync(cmd, { shell: '/bin/bash' }).toString();
const via = (host, p = '/') => sh(`curl -s -m 8 -i -H 'Host: ${host}' 'http://127.0.0.1:28080${p}' | head -c 1500`);
const eventually = async (what, fn) => { let last = ''; for (let i = 0; i < 80; i++) { try { last = await fn(); } catch (e) { last = String(e.message).slice(0, 200); } if (last === true) return; await new Promise((r) => setTimeout(r, 250)); } throw new Error(what + ': got ' + String(last).slice(0, 220).replace(/\r?\n/g, ' / ')); };

const backend = spawn(process.execPath, ['-e', `require('http').createServer((q,s)=>{q.resume();q.on('end',()=>s.end('hello from backend'))}).listen(19000,'127.0.0.1')`], { stdio: 'inherit' });
process.on('exit', () => backend.kill());

(async () => {
  const browser = await chromium.launch();
  const page = await (await browser.newContext({ viewport: { width: 1360, height: 900 } })).newPage();
  pg = page;
  page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
  page.on('dialog', (d) => d.accept());
  const nav = (name) => page.getByRole('navigation').getByRole('link', { name, exact: true }).click();
  const api = (method, url, body) => page.evaluate(async ([method, url, body]) => {
    const r = await fetch(url, { method, headers: { 'X-Requested-With': 'ngmym', 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    let data = null; try { data = await r.json(); } catch {}
    return { status: r.status, data };
  }, [method, url, body]);

  await step('the log says why analytics are off', async () => {
    const log = fs.readFileSync(D + '/ngmym.log', 'utf8');
    if (!/analytics are off/.test(log)) throw new Error('no such line in ngmym.log');
    console.log('       ' + (log.match(/analytics are off.*reason="?([^"\n]*)/) || ['', '?'])[1]);
  });

  await step('setup; the interface offers no analytics pages', async () => {
    await page.goto(base);
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Email').fill('admin@example.com');
    await page.getByLabel('Password').fill('a long test password');
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await page.getByRole('navigation').waitFor();
    // Without analytics the first page is the host list.
    await page.getByRole('heading', { name: 'Proxy hosts' }).waitFor({ timeout: 15000 });
    const links = await page.getByRole('navigation').getByRole('link').allInnerTexts();
    if (links.includes('Analytics') || links.includes('Requests')) throw new Error('analytics pages are offered: ' + links.join(', '));
    for (const want of ['Proxy hosts', 'Certificates', 'nginx service', 'Cluster', 'Settings']) if (!links.includes(want)) throw new Error('missing page ' + want);
    await page.screenshot({ path: `${D}/80-no-analytics.png`, fullPage: true });
  });

  await step('a proxy host is built and served as usual', async () => {
    await page.getByRole('button', { name: 'Add proxy host' }).click();
    if (await page.getByLabel('Record analytics').count()) throw new Error('the host editor offers "Record analytics"');
    await page.getByLabel('Domain names').fill('site.example.com');
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByRole('dialog').waitFor({ state: 'detached', timeout: 25000 });
    await eventually('served through nginx', () => { const r = via('site.example.com'); return (r.startsWith('HTTP/1.1 200') && r.includes('hello from backend')) || r; });
    if (await page.getByRole('row', { name: /site\.example\.com/ }).getByRole('link', { name: 'Analytics' }).count()) throw new Error('the host row links to analytics');
  });

  await step('nginx is not told to log to ngmym, and does not complain', async () => {
    const conf = sh(`cat ${D}/ngmym/live/hosts/*.conf ${D}/ngmym/live/*.conf`);
    if (/access\.sock/.test(conf)) throw new Error('the rendered configuration still names the log socket');
    sh(`for i in $(seq 1 40); do curl -s -o /dev/null -H 'Host: site.example.com' http://127.0.0.1:28080/x/$i; done`);
    const errors = sh(`grep -c -E "access.sock|sendto|syslog" ${D}/error.log || true`).trim();
    if (errors !== '0') throw new Error(errors + ' log-delivery errors in nginx\'s error log');
    if (fs.existsSync(D + '/run/access.sock')) throw new Error('ngmym opened the log socket');
    if (fs.existsSync(D + '/data/analytics.duckdb')) throw new Error('an analytics database was created');
  });

  await step('the analytics API says it is off; the rest of the API works', async () => {
    for (const [method, url, body] of [['GET', '/api/analytics/summary'], ['GET', '/api/analytics/requests'], ['POST', '/api/graphql', { query: '{ summary { requests } }' }]]) {
      const r = await api(method, url, body);
      if (r.status !== 404 || !/analytics are off/.test(r.data.error)) throw new Error(`${url}: ${r.status} ${JSON.stringify(r.data)}`);
    }
    const s = await api('GET', '/api/v1/settings');
    if (s.data.analytics_enabled !== false || !s.data.analytics_off_reason) throw new Error('settings: ' + JSON.stringify(s.data));
    const h = sh('curl -s http://127.0.0.1:28081/healthz');
    if (!/"status":"ok"/.test(h)) throw new Error('healthz: ' + h);
    const st = await api('GET', '/api/v1/nginx/status');
    if (!st.data.running || !st.data.in_sync) throw new Error('nginx status: ' + JSON.stringify(st.data));
  });

  await step('other features: options, a 404 host, a static host, rollback history', async () => {
    const o = await api('PUT', '/api/v1/nginx/options', { security_headers: true, hide_version: true });
    if (o.status !== 200 || (o.data.apply && o.data.apply.status !== 'applied')) throw new Error('options: ' + JSON.stringify(o.data));
    await eventually('options live', () => { const r = via('site.example.com'); return (/x-frame-options: SAMEORIGIN/i.test(r) && /^Server: nginx\r?$/mi.test(r)) || r; });
    const d = await api('POST', '/api/v1/dead-hosts', { domains: ['gone.example.com'] });
    if (d.status !== 201) throw new Error('404 host: ' + d.status);
    await eventually('404 host', () => { const r = via('gone.example.com'); return r.startsWith('HTTP/1.1 404') || r; });
    const p = await api('POST', '/api/v1/proxy-hosts', { domains: ['park.example.com'], mode: 'static', files: [{ path: 'index.html', body: '<h1>parked</h1>' }] });
    if (p.status !== 201) throw new Error('static host: ' + p.status + ' ' + JSON.stringify(p.data));
    await eventually('static host', () => { const r = via('park.example.com'); return (r.startsWith('HTTP/1.1 200') && r.includes('parked')) || r; });
    const bad = await api('POST', '/api/v1/proxy-hosts', { domains: ['bad.example.com'], upstreams: [{ host: '127.0.0.1', port: 19000 }], advanced_config: 'no_such_directive on;' });
    if (bad.status !== 422) throw new Error('a rejected change: ' + bad.status);
  });

  await step('settings explain it; the cluster page works', async () => {
    await nav('Settings');
    await page.getByText(/This server records no analytics/).waitFor({ timeout: 15000 });
    await page.screenshot({ path: `${D}/81-no-analytics-settings.png`, fullPage: true });
    await nav('Cluster');
    await page.getByText('This server runs on its own.').waitFor();
    await nav('nginx service');
    await page.getByText(/in sync/).first().waitFor({ timeout: 15000 });
  });

  await browser.close();
  backend.kill();
  console.log(problems.length ? '\nPROBLEMS:\n' + problems.join('\n') : '\nno problems');
  process.exit(problems.length ? 1 : 0);
})();
