// Browser walkthrough of the whole UI with Playwright: setup, hosts, a rejected
// nginx config, analytics with real traffic, certificates, CAs and DNS
// plugins, nginx service control, settings, dark mode and a phone layout.
//
// It expects a fresh ngmym on 127.0.0.1:18181 managing an nginx whose managed
// hosts listen on 127.0.0.1:18080, a backend on 127.0.0.1:19000, and the ngmym
// log (for the setup token) at <dir>/e2e/ngmym.log. Screenshots go to
// <dir>/shots. Run: node walkthrough.cjs <dir>

const { chromium } = require('playwright');
const { execSync } = require('child_process');
const fs = require('fs');
const S = process.argv[2];
const base = 'http://127.0.0.1:18181';
const token = fs.readFileSync(S + '/e2e/ngmym.log', 'utf8').match(/setup_token=(\S+)/)[1];
const problems = [];
let pg; const step = async (name, fn) => { try { await fn(); console.log('ok   ' + name); } catch (e) { try { await pg.keyboard.press('Escape'); } catch {} problems.push(name + ': ' + e.message.split('\n').slice(0, 4).join(' / ')); console.log('FAIL ' + name + ': ' + e.message.split('\n').slice(0, 4).join(' / ')); } };

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 1 });
  const page = await ctx.newPage(); pg = page;
  page.on('console', (m) => { if (m.type() === 'error' && !/401|422/.test(m.text())) problems.push('console: ' + m.text()); });
  page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
  page.on('dialog', (d) => d.accept());
  const shot = (n) => page.screenshot({ path: `${S}/shots/${n}.png` });

  await step('setup screen and first admin', async () => {
    await page.goto(base);
    await page.getByRole('heading', { name: 'Set up ngmym' }).waitFor();
    await shot('01-setup');
    await page.getByLabel('Setup token').fill(token);
    await page.getByLabel('Name').fill('Ada Admin');
    await page.getByLabel('Email').fill('admin@example.com');
    await page.getByLabel('Password').fill('a long test password');
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await page.getByRole('heading', { name: 'Analytics' }).waitFor();
  });

  await step('create a proxy host', async () => {
    await page.getByRole('navigation').getByRole('link', { name: 'Proxy hosts', exact: true }).click();
    await page.getByRole('button', { name: 'Add proxy host' }).click();
    await page.getByLabel('Domain names').fill('site.example.com\nwww.example.com');
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    await page.getByLabel('Block common exploits').check();
    await shot('02-host-editor');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('Host created and applied.').waitFor({ timeout: 20000 });
    await page.getByRole('cell', { name: 'http://127.0.0.1:19000' }).waitFor();
  });

  await step('a rejected nginx config is shown inline', async () => {
    await page.getByRole('button', { name: 'Add proxy host' }).click();
    await page.getByLabel('Domain names').fill('bad.example.com');
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    await page.getByRole('button', { name: /Show load balancing/ }).click();
    await page.getByLabel('Custom nginx configuration').fill('bogus_directive on;');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByText('nginx rejected this change').waitFor({ timeout: 20000 });
    await page.getByText('unknown directive "bogus_directive"').waitFor();
    await shot('03-host-rejected');
    // A rejected change is not saved. Fix it and save again: the dialog
    // must close and the host be created.
    await page.getByLabel('Custom nginx configuration').fill('');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByRole('dialog').waitFor({ state: 'detached', timeout: 20000 });
    await page.getByRole('cell', { name: 'bad.example.com' }).waitFor();
    await shot('04-hosts');
  });

  // Real traffic through nginx.
  execSync(`for i in $(seq 1 240); do curl -s -o /dev/null -H "Host: site.example.com" "http://127.0.0.1:18080/?n=$i"; [ $((i % 60)) = 0 ] && sleep 6; done; for i in $(seq 1 40); do curl -s -o /dev/null -H "Host: www.example.com" http://127.0.0.1:18080/missing-$((i % 4)); done; sleep 11; for i in $(seq 1 25); do curl -s -o /dev/null -H "Host: bad.example.com" http://127.0.0.1:18080/; done; curl -s -o /dev/null -H "Host: site.example.com" "http://127.0.0.1:18080/?q=<script>x</script>"`, { shell: '/bin/bash' });
  await page.waitForTimeout(2500);

  await step('analytics dashboard shows the traffic', async () => {
    await page.getByRole('navigation').getByRole('link', { name: 'Analytics', exact: true }).click();
    await page.getByRole('button', { name: '15 min' }).click();
    await page.locator('.tile .value').first().filter({ hasText: '306' }).waitFor({ timeout: 15000 });
    await page.locator('.chart canvas').first().waitFor();
    await page.getByText('Client error').waitFor();
    await page.waitForTimeout(400);
    await shot('05-dashboard');
    // Click-to-filter on a path, then clear.
    await page.getByRole('button', { name: '/missing-1' }).click();
    await page.getByText('path starts with /missing-1').waitFor();
    await page.locator('.tile .value').first().filter({ hasText: '10' }).waitFor({ timeout: 15000 });
    await page.getByRole('button', { name: 'Clear path filter' }).click();
    // Host filter.
    await page.getByLabel('Host').selectOption({ label: 'bad.example.com' });
    await page.locator('.tile .value').first().filter({ hasText: '25' }).waitFor({ timeout: 15000 });
  });

  await step('request log with details and filters', async () => {
    await page.getByRole('navigation').getByRole('link', { name: 'Requests', exact: true }).click();
    await page.locator('tbody tr').first().waitFor();
    await page.getByLabel('Status class', { exact: true }).selectOption('4');
    await page.locator('tbody tr .badge', { hasText: '403' }).first().waitFor({ timeout: 10000 });
    await page.locator('tbody tr', { hasText: '403' }).first().click();
    await page.getByText('Request ID').waitFor();
    await shot('06-requests');
  });

  await step('certificate request form', async () => {
    await page.getByRole('navigation').getByRole('link', { name: 'Certificates', exact: true }).click();
    await page.getByText('No certificates yet.').waitFor();
    await page.getByRole('button', { name: 'Request certificate' }).click();
    await page.getByLabel('Domain names').fill('*.example.com');
    // A wildcard forces DNS validation and asks for a credential.
    await page.getByText('No DNS credentials yet.').waitFor();
    await shot('07-cert-request');
    await page.getByRole('button', { name: 'Cancel' }).click();
  });

  await step('add a DNS credential from plugin fields and a CA', async () => {
    await page.getByRole('navigation').getByRole('link', { name: 'CAs and DNS', exact: true }).click();
    await page.getByText("Let's Encrypt (staging)").waitFor();
    await page.getByRole('button', { name: 'Add DNS credential' }).click();
    await page.getByLabel('Provider').selectOption('route53');
    await page.getByLabel('Name', { exact: true }).fill('Production AWS');
    await page.getByLabel('Access key ID (optional)').fill('AKIAEXAMPLE');
    await page.getByLabel('Secret access key (optional)').fill('secret-value');
    await shot('08-dns-credential');
    await page.getByRole('button', { name: 'Save' }).click();
    await page.getByText('DNS credential saved.').waitFor();
    await page.getByRole('button', { name: 'Add certificate authority' }).click();
    await page.getByPlaceholder('ZeroSSL', { exact: true }).fill('ZeroSSL');
    await page.getByPlaceholder('zerossl', { exact: true }).fill('zerossl');
    await page.getByLabel('ACME directory URL').fill('https://acme.zerossl.com/v2/DV90');
    await page.getByRole('button', { name: 'Add', exact: true }).click();
    await page.getByText('Certificate authority added.').waitFor();
    await page.getByRole('cell', { name: 'ZeroSSL zerossl' }).waitFor();
    await shot('09-providers');
  });

  await step('nginx page: live status, reload, history, logs', async () => {
    await page.getByRole('navigation').getByRole('link', { name: 'nginx service', exact: true }).click();
    await page.getByText('Running').waitFor({ timeout: 10000 });
    await page.getByText(/generation \d+, in sync/).waitFor();
    await page.getByText('Rejected by nginx').waitFor();
    await page.getByRole('cell', { name: 'error.log' }).waitFor();
    await page.getByRole('button', { name: 'Reload', exact: true }).click();
    await page.getByText('nginx: reload done.').waitFor({ timeout: 15000 });
    await page.waitForTimeout(2500); // let the live rate settle
    await shot('10-nginx');
    await page.getByRole('row', { name: /error\.log/ }).getByRole('button', { name: 'View end' }).click();
    await page.getByRole('heading', { name: 'End of error.log' }).waitFor();
    await page.locator('pre.log').filter({ hasText: 'nginx' }).waitFor();
    await page.getByRole('button', { name: 'Close' }).click();
    await page.getByRole('button', { name: 'Show error' }).first().click();
    await page.getByText('bogus_directive').waitFor();
    await page.getByRole('button', { name: 'Close' }).click();
  });

  await step('nginx stop and start from the UI', async () => {
    await page.getByRole('button', { name: 'Stop', exact: true }).click();
    await page.getByText('Stopped').waitFor({ timeout: 20000 });
    await shot('11-nginx-stopped');
    await page.getByRole('button', { name: 'Start', exact: true }).click();
    await page.getByText('Running').waitFor({ timeout: 20000 });
  });

  await step('settings: token and user', async () => {
    await page.getByRole('navigation').getByRole('link', { name: 'Settings', exact: true }).click();
    await page.getByLabel('Token name').fill('ci');
    await page.getByRole('button', { name: 'Create token' }).click();
    await page.getByRole('heading', { name: 'Your new token' }).waitFor();
    const value = await page.getByLabel('Token', { exact: true }).inputValue();
    if (!value.startsWith('ngmym_')) throw new Error('token not shown: ' + value);
    await page.getByRole('button', { name: 'Done' }).click();
    await page.getByRole('button', { name: 'Add user' }).click();
    await page.getByLabel('Email').fill('bob@example.com');
    await page.getByLabel('Password').last().fill('bobs long password');
    await page.getByRole('button', { name: 'Create user' }).click();
    await page.getByText('User created.').waitFor();
    await shot('12-settings');
  });

  await step('sign out and sign in', async () => {
    await page.getByRole('button', { name: 'Sign out' }).click();
    await page.getByRole('heading', { name: 'Sign in to ngmym' }).waitFor();
    await page.getByLabel('Email').fill('admin@example.com');
    await page.getByLabel('Password').fill('wrong password here');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.getByText('invalid email or password').waitFor();
    await page.getByLabel('Password').fill('a long test password');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await page.getByRole('heading', { name: 'Analytics' }).waitFor();
  });

  // Dark mode and a phone-width view of the dashboard.
  await step('dark mode and narrow layout', async () => {
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.getByRole('button', { name: '15 min' }).click();
    await page.locator('.chart canvas').first().waitFor();
    await page.waitForTimeout(600);
    await shot('13-dashboard-dark');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(600);
    await shot('14-dashboard-phone');
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (overflow > 1) throw new Error('page scrolls sideways by ' + overflow + 'px at phone width');
  });

  await browser.close();
  console.log(problems.length ? '\nPROBLEMS:\n' + problems.join('\n') : '\nno problems');
  process.exit(problems.length ? 1 : 0);
})();
