// Browser walkthrough of roles, domain scopes and static hosts, against a
// real install published at https://ngmym.test (a name in /etc/hosts), with a
// backend on 127.0.0.1:19000. Names used: parked.test, app.team.test,
// other.test. Run: node walkthrough-roles.cjs <screenshot dir>
const { chromium } = require('playwright');
const { execSync } = require('child_process');
const S = process.argv[2];
const base = 'https://ngmym.test';
const problems = [];
let pg;
const step = async (name, fn) => { try { await fn(); console.log('ok   ' + name); } catch (e) { try { await pg.keyboard.press('Escape'); } catch {} const m = e.message.split('\n').slice(0, 4).join(' / '); problems.push(name + ': ' + m); console.log('FAIL ' + name + ': ' + m); } };
const curl = (url, extra = '') => execSync(`curl -sk -m 5 ${extra} -o /tmp/ngmym-ui-body -w '%{http_code}|' '${url}'; cat /tmp/ngmym-ui-body`, { shell: '/bin/bash' }).toString();
const eventually = async (what, fn) => { let last; for (let i = 0; i < 40; i++) { last = fn(); if (last.ok) return; await new Promise((r) => setTimeout(r, 100)); } throw new Error(what + ': got ' + last.got); };

(async () => {
  const browser = await chromium.launch();
  const open = async () => {
    const page = await (await browser.newContext({ viewport: { width: 1360, height: 900 }, ignoreHTTPSErrors: true })).newPage();
    page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
    page.on('dialog', (d) => d.accept());
    return page;
  };
  const login = async (page, email, password) => {
    await page.goto(base);
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Password').fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.getByRole('navigation').waitFor();
  };
  const nav = (page, name) => page.getByRole('navigation').getByRole('link', { name, exact: true }).click();
  const admin = await open();
  pg = admin;

  await step('admin signs in over HTTPS with the installer password', async () => {
    await login(admin, 'admin@example.com', 'admin test password');
    await admin.getByRole('heading', { name: 'Analytics' }).waitFor();
  });

  await step('static host: a parked domain serving its own page', async () => {
    await nav(admin, 'Proxy hosts');
    await admin.getByRole('button', { name: 'Add proxy host' }).click();
    await admin.getByLabel('Domain names').fill('parked.test');
    await admin.getByLabel('This host').selectOption('static');
    const body = admin.getByLabel('Content of index.html');
    if (!(await body.inputValue()).includes('<h1>parked.test</h1>')) throw new Error('no starter page for the domain');
    await body.fill((await body.inputValue()).replace('This domain is parked.', 'This domain is for sale.'));
    await admin.getByRole('button', { name: 'Add file' }).click();
    await admin.getByLabel('File path').last().fill('robots.txt');
    await admin.getByLabel('Content of robots.txt').fill('User-agent: *\nDisallow: /');
    await admin.screenshot({ path: `${S}/40-static-host.png` });
    await admin.getByRole('button', { name: 'Save and apply' }).click();
    await admin.getByText('Host created and applied.').waitFor({ timeout: 20000 });
    await admin.getByRole('cell', { name: 'its own files (2)' }).waitFor();
    await eventually('parked page', () => { const got = curl('http://parked.test/'); return { ok: got.startsWith('200|') && got.includes('This domain is for sale.'), got: got.slice(0, 80) }; });
    await eventually('any path shows the page', () => { const got = curl('http://parked.test/some/old/link'); return { ok: got.startsWith('200|') && got.includes('for sale'), got: got.slice(0, 80) }; });
    await eventually('robots.txt', () => { const got = curl('http://parked.test/robots.txt'); return { ok: got.startsWith('200|') && got.includes('Disallow'), got: got.slice(0, 80) }; });
  });

  await step('admin adds a host outside the team scope and a scoped user', async () => {
    await admin.getByRole('button', { name: 'Add proxy host' }).click();
    await admin.getByLabel('Domain names').fill('other.test');
    await admin.getByLabel('Forward to host').fill('127.0.0.1');
    await admin.getByLabel('Port', { exact: true }).fill('19000');
    await admin.getByRole('button', { name: 'Save and apply' }).click();
    await admin.getByText('Host created and applied.').waitFor({ timeout: 20000 });

    await nav(admin, 'Settings');
    await admin.getByRole('button', { name: 'Add user' }).click();
    await admin.getByLabel('Email').fill('team@example.com');
    await admin.getByLabel('Name', { exact: true }).fill('Team Lead');
    await admin.getByLabel('Password').last().fill('team test password');
    await admin.getByLabel('Change configuration').check();
    await admin.getByLabel('Only these').check();
    await admin.getByRole('textbox', { name: 'Domains' }).fill('*.team.test');
    await admin.screenshot({ path: `${S}/41-user-access.png` });
    await admin.getByRole('button', { name: 'Create user' }).click();
    await admin.getByText('User created.').waitFor();
    const row = admin.getByRole('row', { name: /team@example\.com/ });
    await row.getByText('Change configuration, Analytics').waitFor();
    await row.getByText('*.team.test').waitFor();
  });

  const team = await open();
  await step('scoped user: sees only its domains, can add inside, is refused outside', async () => {
    pg = team;
    await login(team, 'team@example.com', 'team test password');
    await nav(team, 'Proxy hosts');
    await team.getByText('No proxy hosts yet.').waitFor();   // other.test and parked.test are invisible
    await team.getByRole('button', { name: 'Add proxy host' }).click();
    await team.getByLabel('Domain names').fill('app.team.test');
    await team.getByLabel('Forward to host').fill('127.0.0.1');
    await team.getByLabel('Port', { exact: true }).fill('19000');
    await team.getByRole('button', { name: 'Save and apply' }).click();
    await team.getByText('Host created and applied.').waitFor({ timeout: 20000 });
    await eventually('team host proxies', () => { const got = curl('http://app.team.test/'); return { ok: got.startsWith('200|') && got.includes('hello from backend'), got: got.slice(0, 60) }; });

    await team.getByRole('button', { name: 'Add proxy host' }).click();
    await team.getByLabel('Domain names').fill('sneaky.test');
    await team.getByLabel('Forward to host').fill('127.0.0.1');
    await team.getByLabel('Port', { exact: true }).fill('19000');
    await team.getByRole('button', { name: 'Save and apply' }).click();
    await team.getByText('outside the domains your account is limited to').waitFor();
    await team.screenshot({ path: `${S}/42-out-of-scope.png` });
    await team.getByRole('button', { name: 'Cancel' }).click();
    // No users section, no administrator-only groups.
    await nav(team, 'Settings');
    await team.getByRole('heading', { name: 'Your password' }).waitFor();
    if (await team.getByRole('heading', { name: 'Users' }).count()) throw new Error('a non-admin sees the Users section');
  });

  await step('scoped user: analytics shows only its own host', async () => {
    execSync(`for i in $(seq 1 12); do curl -s -o /dev/null http://app.team.test/; done; for i in $(seq 1 30); do curl -s -o /dev/null http://other.test/; done; for i in $(seq 1 7); do curl -s -o /dev/null http://parked.test/; done`, { shell: '/bin/bash' });
    await team.waitForTimeout(2500);
    await nav(team, 'Analytics');
    await team.getByRole('button', { name: '15 min' }).click();
    await team.locator('.tile .value').first().filter({ hasText: /^1[23]$/ }).waitFor({ timeout: 15000 });   // 12, plus the proxy check above
    const hosts = await team.getByLabel('Host').locator('option').allTextContents();
    if (hosts.join('|') !== 'All hosts|app.team.test') throw new Error('host filter offers: ' + hosts.join(', '));
    await team.screenshot({ path: `${S}/43-scoped-analytics.png` });
    pg = admin;
    await nav(admin, 'Analytics');
    await admin.getByRole('button', { name: '15 min' }).click();
    await admin.locator('.tile .value').first().filter({ hasText: /^(5\d|6\d)$/ }).waitFor({ timeout: 15000 });   // everyone's traffic
  });

  const viewer = await open();
  await step('analytics-only user: no configuration pages at all', async () => {
    pg = admin;
    await nav(admin, 'Settings');
    await admin.getByRole('button', { name: 'Add user' }).click();
    await admin.getByLabel('Email').fill('viewer@example.com');
    await admin.getByLabel('Password').last().fill('viewer test password');
    await admin.getByLabel('View configuration').uncheck();
    await admin.getByRole('button', { name: 'Create user' }).click();
    await admin.getByText('User created.').waitFor();
    pg = viewer;
    await login(viewer, 'viewer@example.com', 'viewer test password');
    const links = await viewer.getByRole('navigation').getByRole('link').allTextContents();
    if (links.join('|') !== 'Analytics|Requests|Settings') throw new Error('navigation shows: ' + links.join(', '));
    await viewer.getByRole('heading', { name: 'Analytics' }).waitFor();
    const direct = await viewer.evaluate(() => fetch('/api/v1/proxy-hosts').then((r) => r.status));
    if (direct !== 403) throw new Error('configuration API answered ' + direct + ' to an analytics-only user');
  });

  await step('admin changes a user\'s access and it takes effect at once', async () => {
    pg = admin;
    await admin.getByRole('row', { name: /team@example\.com/ }).getByRole('button', { name: 'Access' }).click();
    await admin.getByLabel('Change configuration').uncheck();
    await admin.getByRole('dialog').getByRole('button', { name: 'Save', exact: true }).click();
    await admin.getByText('Access updated.').waitFor();
    const status = await team.evaluate(() => fetch('/api/v1/proxy-hosts', { method: 'POST', headers: { 'X-Requested-With': 'ngmym', 'Content-Type': 'application/json' },
      body: JSON.stringify({ domains: ['api.team.test'], upstreams: [{ host: '127.0.0.1', port: 19000 }] }) }).then((r) => r.status));
    if (status !== 403) throw new Error('the demoted user could still create a host: ' + status);
  });

  await browser.close();
  console.log(problems.length ? '\nPROBLEMS:\n' + problems.join('\n') : '\nno problems');
  process.exit(problems.length ? 1 : 0);
})();
