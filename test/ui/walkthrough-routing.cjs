// Browser walkthrough of the routing and security screens: access lists,
// custom error pages, redirection hosts, 404 hosts and TCP streams. Each
// change is confirmed with a real request through nginx.
//
// Same setup as walkthrough.cjs, plus: the nginx stream module loaded and a
// stream block including <conf_dir>/live/stream.conf ("streams: true" in the
// ngmym config). Run: node walkthrough-routing.cjs <dir>
const { chromium } = require('playwright');
const { execSync } = require('child_process');
const fs = require('fs');
const S = process.argv[2];
const base = 'http://127.0.0.1:18181';
const token = fs.readFileSync(S + '/e2e/ngmym.log', 'utf8').match(/setup_token=(\S+)/)[1];
const problems = [];
let pg;
const step = async (name, fn) => { try { await fn(); console.log('ok   ' + name); } catch (e) { try { await pg.keyboard.press('Escape'); } catch {} const m = e.message.split('\n').slice(0, 4).join(' / '); problems.push(name + ': ' + m); console.log('FAIL ' + name + ': ' + m); } };
// curl through nginx: returns "status|location|body".
const curl = (host, path, extra = '') => execSync(`curl -s -m 5 ${extra} -o /tmp/ngmym-ui-body -w '%{http_code}|%{redirect_url}|' -H 'Host: ${host}' 'http://127.0.0.1:18080${path}'; cat /tmp/ngmym-ui-body`, { shell: '/bin/bash' }).toString();
// A reload takes a moment to reach every worker: retry until the check holds.
const eventually = async (what, fn) => { let last; for (let i = 0; i < 40; i++) { last = fn(); if (last.ok) return; await new Promise((r) => setTimeout(r, 100)); } throw new Error(what + ': got ' + last.got); };
const expect = (what, host, path, test, extra) => eventually(what, () => { const got = curl(host, path, extra); return { ok: test(got), got: got.slice(0, 160) }; });

(async () => {
  const browser = await chromium.launch();
  const page = await (await browser.newContext({ viewport: { width: 1360, height: 900 } })).newPage();
  pg = page;
  page.on('console', (m) => { if (m.type() === 'error' && !/40[019]/.test(m.text())) problems.push('console: ' + m.text()); });
  page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
  page.on('dialog', (d) => d.accept());
  const shot = (n) => page.screenshot({ path: `${S}/shots/${n}.png` });
  const nav = (name) => page.getByRole('navigation').getByRole('link', { name, exact: true }).click();

  await step('setup and a proxy host', async () => {
    await page.goto(base);
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Email').fill('admin@example.com');
    await page.getByLabel('Password').fill('a long test password');
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await nav('Proxy hosts');
    await page.getByRole('button', { name: 'Add proxy host' }).click();
    await page.getByLabel('Domain names').fill('site.example.com');
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Host created and applied.').waitFor({ timeout: 20000 });
    await expect('open host', 'site.example.com', '/', (r) => r.startsWith('200|') && r.includes('hello from backend'));
  });

  await step('access list with a login, assigned to the host', async () => {
    await nav('Access lists');
    await page.getByText('No access lists yet.').waitFor();
    await page.getByRole('button', { name: 'Add access list' }).click();
    await page.getByLabel('Name', { exact: true }).fill('Staff');
    await page.getByRole('button', { name: 'Add login' }).click();
    await page.getByLabel('User name').fill('alice');
    await page.getByLabel('Password', { exact: true }).fill('open sesame');
    await page.getByRole('button', { name: 'Add address rule' }).click();
    await page.getByLabel('Address or network').fill('127.0.0.0/8');
    await shot('20-access-list');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Access list saved and applied.').waitFor({ timeout: 20000 });
    await page.getByRole('cell', { name: '1 address rule and 1 login' }).waitFor();

    await nav('Proxy hosts');
    await page.getByRole('button', { name: 'Edit' }).click();
    await page.getByLabel('Access list').selectOption({ label: 'Staff' });
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Host saved and applied.').waitFor({ timeout: 20000 });
    await page.getByRole('cell', { name: 'Staff', exact: true }).waitFor();
    await expect('login required', 'site.example.com', '/', (r) => r.startsWith('401|'));
    await expect('right login', 'site.example.com', '/', (r) => r.startsWith('200|') && r.includes('hello from backend'), '-u "alice:open sesame"');
    await expect('wrong login', 'site.example.com', '/', (r) => r.startsWith('401|'), '-u alice:nope');
    // The list is in use, so it cannot be deleted.
    await nav('Access lists');
    await page.getByRole('cell', { name: '1 proxy host' }).waitFor();
    if (!(await page.getByRole('button', { name: 'Delete' }).isDisabled())) throw new Error('an access list in use can be deleted');
    // Changing the password keeps working without retyping the user.
    await page.getByRole('button', { name: 'Edit' }).click();
    await page.getByLabel('Password', { exact: true }).fill('new password');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Access list saved and applied.').waitFor({ timeout: 20000 });
    await expect('new password', 'site.example.com', '/', (r) => r.startsWith('200|'), '-u "alice:new password"');
    await expect('old password refused', 'site.example.com', '/', (r) => r.startsWith('401|'), '-u "alice:open sesame"');
  });

  await step('custom error pages with preview', async () => {
    await nav('Error pages');
    await page.getByRole('row', { name: /401 Sign-in required/ }).getByRole('button', { name: 'Customize' }).click();
    const html = page.getByLabel('HTML');
    await html.fill((await html.inputValue()).replace('Something went wrong on our side of the connection. Please try again in a moment.', 'Members only. Please sign in.'));
    await page.frameLocator('iframe[title="Preview"]').getByText('Members only. Please sign in.').waitFor();
    await shot('21-error-page-editor');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Page for 401 saved and live.').waitFor({ timeout: 20000 });
    await page.getByRole('row', { name: /401 Sign-in required/ }).getByText('Custom').waitFor();
    await expect('custom 401', 'site.example.com', '/', (r) => r.startsWith('401|') && r.includes('Members only. Please sign in.'));

    // 404 and 502, and a code outside the usual list.
    for (const [row, code] of [[/404 Not found/, 404], [/502 Bad gateway/, 502]]) {
      await page.getByRole('row', { name: row }).getByRole('button', { name: 'Customize' }).click();
      await page.getByRole('button', { name: 'Save and apply' }).click();
      await page.getByText(`Page for ${code} saved and live.`).waitFor({ timeout: 20000 });
    }
    await page.getByLabel('Other status code').fill('418');
    await page.getByRole('button', { name: 'Customize', exact: true }).first().click();
    await page.getByRole('heading', { name: 'Error page for 418' }).waitFor();
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Page for 418 saved and live.').waitFor({ timeout: 20000 });
    await page.getByRole('row', { name: /418 Status 418/ }).waitFor();
    await shot('22-error-pages');
  });

  await step('404 host serves the custom 404 page', async () => {
    await nav('404 hosts');
    await page.getByRole('button', { name: 'Add 404 host' }).click();
    await page.getByLabel('Domain names').fill('gone.example.com');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Saved and applied.').waitFor({ timeout: 20000 });
    await expect('404 host', 'gone.example.com', '/anything', (r) => r.startsWith('404|') && r.includes('<p class="code">404</p>'));
  });

  await step('redirection host', async () => {
    await nav('Redirections');
    await page.getByRole('button', { name: 'Add redirection' }).click();
    await page.getByLabel('Domain names').fill('old.example.com');
    await page.getByLabel('Scheme').selectOption('https');
    await page.getByLabel('Redirect to').fill('new.example.com');
    await page.getByLabel('Redirect type').selectOption('308');
    await shot('23-redirection');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Saved and applied.').waitFor({ timeout: 20000 });
    await page.getByRole('cell', { name: 'https://new.example.com/...' }).waitFor();
    await expect('redirect', 'old.example.com', '/a?b=1', (r) => r.startsWith('308|https://new.example.com/a?b=1|'));
    // A domain can only belong to one host of any kind.
    await page.getByRole('button', { name: 'Add redirection' }).click();
    await page.getByLabel('Domain names').fill('gone.example.com');
    await page.getByLabel('Redirect to').fill('x.example.com');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText(/already used by another host/).waitFor();
    await page.getByRole('button', { name: 'Cancel' }).click();
  });

  await step('TCP stream', async () => {
    await nav('Streams');
    await page.getByRole('button', { name: 'Add stream' }).click();
    await page.getByLabel('Listen on port').fill('18500');
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Stream saved and applied.').waitFor({ timeout: 20000 });
    await shot('24-streams');
    await eventually('stream forwards', () => { let got = ''; try { got = execSync("curl -s -m 5 http://127.0.0.1:18500/").toString(); } catch (e) { got = String(e.message).slice(0, 80); } return { ok: got.includes('hello from backend'), got }; });
    // A reserved port is refused before nginx is touched.
    await page.getByRole('button', { name: 'Add stream' }).click();
    await page.getByLabel('Listen on port').fill('18080');
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('port 18080 is already used by nginx or ngmym').waitFor();
    await page.getByRole('button', { name: 'Cancel' }).click();
  });

  await step('a host can opt out of custom pages; removing a page restores the default', async () => {
    await nav('Proxy hosts');
    await page.getByRole('button', { name: 'Edit' }).click();
    await page.getByLabel('Use the custom error pages').uncheck();
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Host saved and applied.').waitFor({ timeout: 20000 });
    await expect('opted-out host', 'site.example.com', '/', (r) => r.startsWith('401|') && !r.includes('Members only') && r.includes('nginx'));
    await nav('Error pages');
    await page.getByRole('row', { name: /404 Not found/ }).getByRole('button', { name: 'Remove' }).click();
    await page.getByText('Page for 404 removed.').waitFor({ timeout: 20000 });
    await expect('default 404 again', 'gone.example.com', '/', (r) => r.startsWith('404|') && !r.includes('<p class="code">') && r.includes('nginx'));
  });

  await step('navigation groups and phone width', async () => {
    await nav('Analytics');
    await shot('25-nav');
    await page.setViewportSize({ width: 390, height: 844 });
    await nav('Error pages');
    await page.waitForTimeout(300);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (overflow > 1) throw new Error('page scrolls sideways by ' + overflow + 'px at phone width');
  });

  await browser.close();
  console.log(problems.length ? '\nPROBLEMS:\n' + problems.join('\n') : '\nno problems');
  process.exit(problems.length ? 1 : 0);
})();
