// Browser walkthrough of the nginx options: server-wide values, per-host
// overrides and the cache purge. Each change is confirmed with real requests
// through nginx. Same setup as walkthrough.cjs; this script starts its own
// backend on 127.0.0.1:19000. Run: node walkthrough-options.cjs <dir>
const { chromium } = require('playwright');
const { execSync } = require('child_process');
const http = require('http');
const fs = require('fs');
const S = process.argv[2];
const base = 'http://127.0.0.1:18181';
const token = fs.readFileSync(S + '/e2e/ngmym.log', 'utf8').match(/setup_token=(\S+)/)[1];
const problems = [];
let pg;
const step = async (name, fn) => { try { await fn(); console.log('ok   ' + name); } catch (e) { let shown = ''; try { shown = (await pg.locator('.notice.error').allInnerTexts()).join(' | '); await pg.keyboard.press('Escape'); } catch {} const m = e.message.split('\n').slice(0, 4).join(' / ') + (shown ? ' [shown: ' + shown.slice(0, 300) + ']' : ''); problems.push(name + ': ' + m); console.log('FAIL ' + name + ': ' + m); } };
// curl through nginx: returns the response headers followed by the body.
const curl = (host, path, extra = '') => execSync(`curl -s -m 8 -i ${extra} -H 'Host: ${host}' 'http://127.0.0.1:18080${path}' | head -c 2000`, { shell: '/bin/bash' }).toString();
const eventually = async (what, fn) => { let last; for (let i = 0; i < 50; i++) { last = fn(); if (last.ok) return; await new Promise((r) => setTimeout(r, 100)); } throw new Error(what + ': got ' + last.got); };
const expect = (what, host, path, test, extra) => eventually(what, () => { const got = curl(host, path, extra); return { ok: test(got), got: got.slice(0, 200).replace(/\r?\n/g, ' / ') }; });

// The backend runs in its own process: the checks above use a blocking curl,
// during which this process could not answer.
const backend = require('child_process').spawn(process.execPath, ['-e', `
let hits = 0;
require('http').createServer((req, res) => {
  if (req.url === '/big') { res.setHeader('Content-Type', 'text/plain'); return res.end('compress me please. '.repeat(500)); }
  if (req.url === '/slow') return setTimeout(() => res.end('slow answer'), 2500);
  req.resume();
  req.on('end', () => res.end('backend answer ' + ++hits));
}).listen(19000, '127.0.0.1');`], { stdio: 'inherit' });
process.on('exit', () => backend.kill());

(async () => {
  const browser = await chromium.launch();
  const page = await (await browser.newContext({ viewport: { width: 1360, height: 900 } })).newPage();
  pg = page;
  page.on('console', (m) => { if (m.type() === 'error' && !/40[0139]/.test(m.text())) problems.push('console: ' + m.text()); });
  page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
  page.on('dialog', (d) => d.accept());
  const shot = (n) => page.screenshot({ path: `${S}/shots/${n}.png`, fullPage: true });
  const nav = (name) => page.getByRole('navigation').getByRole('link', { name, exact: true }).click();
  const addHost = async (domain) => {
    await page.getByRole('button', { name: 'Add proxy host' }).click();
    await page.getByLabel('Domain names').fill(domain);
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
  };
  const saveHost = async (text) => {
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByRole('dialog').waitFor({ state: 'detached', timeout: 20000 });
    await page.getByText(text).first().waitFor();
  };
  const editHost = async (domain) => {
    await page.getByRole('row', { name: new RegExp(domain.replace(/\./g, '\\.')) }).getByRole('button', { name: 'Edit' }).click();
    const more = page.getByRole('button', { name: /^Show load balancing/ });
    if (await more.count()) await more.click();
  };

  await step('setup and two proxy hosts', async () => {
    await page.goto(base);
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Email').fill('admin@example.com');
    await page.getByLabel('Password').fill('a long test password');
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await nav('Proxy hosts');
    await addHost('one.example.com');
    await saveHost('Host created and applied.');
    await addHost('two.example.com');
    await page.getByLabel('Cache responses').check();
    await saveHost('Host created and applied.');
    await expect('nginx default: version shown, no security headers', 'one.example.com', '/', (r) => /^Server: nginx\/\d/mi.test(r) && !/x-frame-options/i.test(r));
  });

  await step('server-wide options reach every host', async () => {
    await nav('nginx options');
    await page.getByRole('heading', { name: 'nginx options' }).waitFor();
    await page.getByLabel('Largest upload (MB)').fill('8');
    await page.getByLabel('Compress responses (gzip)').selectOption({ label: 'On' });
    await page.getByLabel('Security headers').selectOption({ label: 'On' });
    await page.getByLabel('Hide the nginx version').selectOption({ label: 'On' });
    await shot('50-options-server');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Options saved and applied.').waitFor({ timeout: 20000 });
    for (const host of ['one.example.com', 'two.example.com']) {
      await expect(host + ' follows the server-wide options', host, '/big', (r) => /^Server: nginx\r?$/mi.test(r) && /x-frame-options: SAMEORIGIN/i.test(r) && /content-encoding: gzip/i.test(r), `-H 'Accept-Encoding: gzip'`);
    }
    await page.reload();
    if ((await page.getByLabel('Largest upload (MB)').inputValue()) !== '8') throw new Error('the saved value is not shown after a reload');
    await page.getByLabel('Largest upload (MB)').fill('-3');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    if (await page.getByText('Options saved and applied.').count()) throw new Error('a negative size was accepted');
    await page.getByLabel('Largest upload (MB)').fill('8');
  });

  await step('a host overrides the server-wide options', async () => {
    await nav('Proxy hosts');
    await editHost('one.example.com');
    const upload = page.getByLabel('Largest upload (MB)');
    if ((await upload.getAttribute('placeholder')) !== '8 (server-wide)') throw new Error('the inherited value is not shown: ' + (await upload.getAttribute('placeholder')));
    await page.getByLabel('Security headers').selectOption({ label: 'Off' });
    await page.getByLabel('Backend response timeout (seconds)').fill('1');
    await page.getByLabel('Rate limit (requests per second, per visitor address)').fill('2');
    await page.getByLabel('Burst allowed above the rate').fill('3');
    await shot('51-options-host');
    await saveHost('Host saved and applied.');
    await expect('override: no security headers on this host', 'one.example.com', '/', (r) => !/x-frame-options/i.test(r) && /^Server: nginx\r?$/mi.test(r));
    await expect('the other host keeps them', 'two.example.com', '/', (r) => /x-frame-options: SAMEORIGIN/i.test(r));
    await expect('1 s response timeout gives 504', 'one.example.com', '/slow', (r) => r.startsWith('HTTP/1.1 504'));
    await expect('no override: the slow answer arrives', 'two.example.com', '/slow', (r) => r.startsWith('HTTP/1.1 200') && r.includes('slow answer'));
    await new Promise((r) => setTimeout(r, 2500));
    const codes = execSync(`for i in $(seq 1 15); do curl -s -o /dev/null -w '%{http_code} ' -H 'Host: one.example.com' http://127.0.0.1:18080/; done`, { shell: '/bin/bash' }).toString();
    const refused = (codes.match(/429/g) || []).length;
    if (refused < 8 || !codes.includes('200')) throw new Error('rate limit of 2/s with burst 3: ' + codes);
    // The override survives a reopen of the editor.
    await editHost('one.example.com');
    if ((await page.getByLabel('Backend response timeout (seconds)').inputValue()) !== '1') throw new Error('the override is not shown when editing again');
    await page.getByRole('button', { name: 'Cancel' }).click();
  });

  await step('cache options and purge', async () => {
    await editHost('two.example.com');
    await page.getByLabel('Cache time (minutes)').fill('30');
    await page.getByLabel('Skip the cache for signed-in visitors').selectOption({ label: 'On' });
    await page.getByLabel('Idle backend connections kept open').fill('4');
    await saveHost('Host saved and applied.');
    const body = (r) => (r.match(/backend answer \d+/) || [''])[0];
    let cached;
    await expect('second request is a cache hit', 'two.example.com', '/page', (r) => { cached = body(r); return /x-cache-status: HIT/i.test(r); });
    await expect('a request with a cookie bypasses the cache', 'two.example.com', '/page', (r) => /x-cache-status: BYPASS/i.test(r) && body(r) !== cached, `-H 'Cookie: session=1'`);
    await editHost('two.example.com');
    await page.getByRole('button', { name: 'Purge cache' }).click();
    await page.getByText('Cache purged.').waitFor({ timeout: 20000 });
    await page.getByRole('button', { name: 'Cancel' }).click();
    let sawMiss = false;
    await eventually('purge: a fresh answer, then cached again', () => {
      const r = curl('two.example.com', '/page');
      if (/x-cache-status: MISS/i.test(r) && body(r) !== cached) sawMiss = true;
      return { ok: sawMiss && /x-cache-status: HIT/i.test(r) && body(r) !== cached, got: r.slice(0, 200) };
    });
  });

  await step('phone width', async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await nav('nginx options');
    await page.waitForTimeout(300);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (overflow > 1) throw new Error('page scrolls sideways by ' + overflow + 'px at phone width');
    await shot('52-options-phone');
  });

  await browser.close();
  backend.kill();
  console.log(problems.length ? '\nPROBLEMS:\n' + problems.join('\n') : '\nno problems');
  process.exit(problems.length ? 1 : 0);
})();
