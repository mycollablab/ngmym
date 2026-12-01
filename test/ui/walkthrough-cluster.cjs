// Browser walkthrough of clustering with two real ngmym instances, each with
// its own nginx (created by scratch-instance.sh as <dir>/a with index 0 and
// <dir>/b with index 1). Everything is done through the two admin
// interfaces and confirmed with real requests through each node's nginx.
// The script starts its own backend on 127.0.0.1:19000.
// Run: node walkthrough-cluster.cjs <dir> <path to scratch-instance.sh>
const { chromium } = require('playwright');
const { execSync, spawn } = require('child_process');
const fs = require('fs');
const D = process.argv[2];
const scratch = process.argv[3];
const A = { name: 'alpha', url: 'http://127.0.0.1:28081', http: 28080, dir: D + '/a' };
const B = { name: 'beta', url: 'http://127.0.0.1:28181', http: 28180, dir: D + '/b' };
const tokenOf = (n) => fs.readFileSync(n.dir + '/ngmym.log', 'utf8').match(/setup_token=(\S+)/)[1];
const problems = [];
let pg;
const step = async (name, fn) => { try { await fn(); console.log('ok   ' + name); } catch (e) { let shown = ''; try { shown = (await pg.locator('.notice.error').allInnerTexts()).join(' | '); await pg.keyboard.press('Escape'); } catch {} const m = e.message.split('\n').slice(0, 4).join(' / ') + (shown ? ' [shown: ' + shown.slice(0, 300) + ']' : ''); problems.push(name + ': ' + m); console.log('FAIL ' + name + ': ' + m); } };
const sh = (cmd) => execSync(cmd, { shell: '/bin/bash' }).toString();
const via = (n, host, p = '/') => sh(`curl -s -m 8 -i -H 'Host: ${host}' 'http://127.0.0.1:${n.http}${p}' | head -c 1500`);
const eventually = async (what, fn, tries = 80) => { let last = ''; for (let i = 0; i < tries; i++) { try { last = await fn(); } catch (e) { last = String(e.message).slice(0, 200); } if (last === true) return; await new Promise((r) => setTimeout(r, 250)); } throw new Error(what + ': got ' + String(last).slice(0, 220).replace(/\r?\n/g, ' / ')); };
// Whether a node has a host is asked of its API: these throwaway nginx
// instances have no catch-all site, so a request for an unknown name lands
// on some other host and proves nothing.
const hasHost = async (api, page, domain) => ((await api(page, 'GET', '/api/v1/proxy-hosts')).data || []).some((h) => h.domains.includes(domain));
const served = (n, host) => eventually(`${host} through ${n.name}'s nginx`, () => { const r = via(n, host); return (r.startsWith('HTTP/1.1 200') && r.includes('hello from backend')) || r; });

const backend = spawn(process.execPath, ['-e', `require('http').createServer((q,s)=>{q.resume();q.on('end',()=>s.end('hello from backend'))}).listen(19000,'127.0.0.1')`], { stdio: 'inherit' });
process.on('exit', () => backend.kill());

(async () => {
  const browser = await chromium.launch();
  const open = async () => {
    const page = await (await browser.newContext({ viewport: { width: 1360, height: 900 } })).newPage();
    page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
    page.on('dialog', (d) => d.accept());
    return page;
  };
  const a = await open();
  const b = await open();
  pg = a;
  const shot = (page, n) => page.screenshot({ path: `${D}/${n}.png`, fullPage: true });
  const nav = (page, name) => page.getByRole('navigation').getByRole('link', { name, exact: true }).click();
  const api = (page, method, url, body) => page.evaluate(async ([method, url, body]) => {
    const r = await fetch(url, { method, headers: { 'X-Requested-With': 'ngmym', 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    let data = null; try { data = await r.json(); } catch {}
    return { status: r.status, data };
  }, [method, url, body]);
  const setup = async (page, n, email) => {
    await page.goto(n.url);
    await page.getByLabel('Setup token').fill(tokenOf(n));
    await page.getByLabel('Email').fill(email);
    await page.getByLabel('Password').fill('a long test password');
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await page.getByRole('navigation').waitFor();
  };
  const addHost = async (page, domain) => {
    await nav(page, 'Proxy hosts');
    await page.getByRole('button', { name: 'Add proxy host' }).click();
    await page.getByLabel('Domain names').fill(domain);
    await page.getByLabel('Forward to host').fill('127.0.0.1');
    await page.getByLabel('Port', { exact: true }).fill('19000');
    await page.getByRole('button', { name: 'Save and apply' }).click();
    await page.getByRole('dialog').waitFor({ state: 'detached', timeout: 25000 });
  };
  const up = [{ host: '127.0.0.1', port: 19000 }];
  let joinToken = '';

  await step('two separate servers, each with its own administrator and host', async () => {
    await setup(a, A, 'admin@example.com');
    await setup(b, B, 'someone-else@example.com');
    await addHost(a, 'shop.example.com');
    await addHost(b, 'only-on-beta.example.com');
    await served(A, 'shop.example.com');
    await served(B, 'only-on-beta.example.com');
    if (await hasHost(api, b, 'shop.example.com')) throw new Error('beta already has alpha\'s host');
  });

  await step('alpha creates a cluster and hands out a join token', async () => {
    await nav(a, 'Cluster');
    await a.getByText('This server runs on its own.').waitFor();
    await shot(a, '70-cluster-standalone');
    await a.getByRole('button', { name: 'Create a cluster with this server' }).click();
    await a.getByLabel('Name of this node').fill(A.name);
    await a.getByLabel('Address of this node').fill(A.url);
    await a.getByRole('button', { name: 'Create cluster' }).click();
    await a.getByRole('dialog').waitFor({ state: 'detached', timeout: 15000 });
    await a.getByRole('cell', { name: /alpha/ }).first().waitFor();
    await a.getByRole('button', { name: 'Add a node' }).click();
    joinToken = await a.getByLabel('Join token').inputValue();
    if (!joinToken.startsWith('ngmymjoin_')) throw new Error('no join token shown: ' + joinToken.slice(0, 30));
    await a.getByRole('button', { name: 'Done' }).click();
  });

  await step('beta joins: it takes over the cluster configuration and accounts', async () => {
    pg = b;
    await nav(b, 'Cluster');
    await b.getByRole('button', { name: 'Join an existing cluster' }).click();
    await b.getByLabel('Join token').fill(joinToken);
    await b.getByLabel('Name of this node').fill(B.name);
    await b.getByLabel('Address of this node').fill(B.url);
    await b.getByRole('button', { name: 'Join cluster' }).click();
    // Not confirmed yet: the browser insists on the checkbox.
    if (!(await b.getByRole('dialog').isVisible())) throw new Error('joined without confirming the replacement');
    await b.getByLabel(/Replace this server's hosts/).check();
    await b.getByRole('button', { name: 'Join cluster' }).click();
    // beta's own administrator no longer exists: sign in with the cluster's.
    await b.getByRole('button', { name: 'Sign in' }).waitFor({ timeout: 30000 });
    await b.getByLabel('Email').fill('admin@example.com');
    await b.getByLabel('Password').fill('a long test password');
    await b.getByRole('button', { name: 'Sign in' }).click();
    await b.getByRole('navigation').waitFor();
    await served(B, 'shop.example.com');
    if (await hasHost(api, b, 'only-on-beta.example.com')) throw new Error('beta kept the host it had before joining');
    if (!(await hasHost(api, b, 'shop.example.com'))) throw new Error('beta does not list the cluster\'s host');
  });

  await step('a change on either node reaches the other', async () => {
    pg = a;
    await addHost(a, 'made-on-alpha.example.com');
    await served(B, 'made-on-alpha.example.com');
    pg = b;
    await addHost(b, 'made-on-beta.example.com');
    await served(A, 'made-on-beta.example.com');
    // An uploaded certificate travels with its files and serves on the other node.
    const dir = fs.mkdtempSync('/tmp/ngmym-cluster-');
    sh(`openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=secure.example.com -addext subjectAltName=DNS:secure.example.com -keyout ${dir}/key.pem -out ${dir}/cert.pem 2>/dev/null`);
    const cert = await api(a, 'POST', '/api/v1/certificates/custom', { name: 'secure', certificate: fs.readFileSync(dir + '/cert.pem', 'utf8'), key: fs.readFileSync(dir + '/key.pem', 'utf8') });
    if (cert.status !== 201) throw new Error('upload: ' + cert.status + ' ' + JSON.stringify(cert.data));
    const host = await api(a, 'POST', '/api/v1/proxy-hosts', { domains: ['secure.example.com'], upstreams: up, certificate_id: cert.data.id });
    if (host.status !== 201) throw new Error('tls host: ' + host.status + ' ' + JSON.stringify(host.data));
    await eventually('the certificate is served by beta', () => {
      const r = sh(`curl -sk -m 8 -i --resolve secure.example.com:${B.http - 37}:127.0.0.1 https://secure.example.com:${B.http - 37}/ | head -c 600`);
      return (/^HTTP\/\S+ 200/.test(r) && r.includes('hello from backend')) || r;
    });
  });

  await step('cluster status page: both nodes, in sync', async () => {
    pg = a;
    await nav(a, 'Cluster');
    await a.getByRole('button', { name: 'Sync now' }).click();
    await a.getByText(/All 2 nodes hold configuration version/).waitFor({ timeout: 20000 });
    const rows = a.getByRole('row');
    await rows.filter({ hasText: 'alpha' }).filter({ hasText: 'This node' }).filter({ hasText: 'In sync' }).waitFor();
    await rows.filter({ hasText: 'beta' }).filter({ hasText: 'In sync' }).filter({ hasText: /Running, generation/ }).waitFor();
    await rows.filter({ hasText: 'alpha' }).filter({ hasText: 'Requests and renews certificates' }).waitFor();
    await shot(a, '71-cluster-status');
    await nav(b, 'Cluster');
    await b.getByText(/All 2 nodes hold configuration version/).waitFor({ timeout: 20000 });
    await b.getByRole('row').filter({ hasText: 'beta' }).filter({ hasText: 'This node' }).waitFor();
  });

  await step('analytics: this node, the other node, or both combined', async () => {
    sh(`for i in $(seq 1 30); do curl -s -o /dev/null -H 'Host: shop.example.com' "http://127.0.0.1:${A.http}/on-alpha/$i"; done`);
    sh(`for i in $(seq 1 50); do curl -s -o /dev/null -H 'Host: shop.example.com' "http://127.0.0.1:${B.http}/on-beta/$i"; done`);
    const nodes = (await api(a, 'GET', '/api/v1/cluster')).data.nodes;
    const idA = nodes.find((n) => n.name === 'alpha').id, idB = nodes.find((n) => n.name === 'beta').id;
    const hostID = (await api(a, 'GET', '/api/v1/proxy-hosts')).data.find((h) => h.domains.includes('shop.example.com')).id;
    const count = async (sel) => {
      const r = await api(a, 'POST', '/api/graphql' + (sel ? '?nodes=' + sel : ''), { query: `{ summary(filter: {from: "-15m", hostId: ${hostID}, pathPrefix: "/on-"}) { requests } }` });
      return r.data.data.summary.requests;
    };
    await eventually('alpha alone counts its own 30', async () => (await count('')) === 30 || (await count('')));
    await eventually('beta, asked through alpha, counts its own 50', async () => (await count(idB)) === 50 || (await count(idB)));
    const both = await count(`${idA},${idB}`);
    if (both !== 80) throw new Error('both nodes combined: ' + both + ', want 80');
    if ((await count('all')) !== 80) throw new Error('"all" should be both nodes');
    // In the browser.
    await nav(a, 'Analytics');
    const picker = a.getByRole('group', { name: 'Nodes to show data from' });
    await picker.getByLabel(/beta/).check();
    await a.getByText(/Combined from 2 nodes/).waitFor({ timeout: 15000 });
    await a.waitForTimeout(1200);
    await shot(a, '72-cluster-analytics');
    await nav(a, 'Requests');
    await a.getByRole('columnheader', { name: 'Node' }).waitFor({ timeout: 15000 });
    await a.getByRole('row').filter({ hasText: '/on-beta/' }).filter({ hasText: 'beta' }).first().waitFor();
    await a.getByRole('row').filter({ hasText: '/on-alpha/' }).filter({ hasText: 'alpha' }).first().waitFor();
    await shot(a, '73-cluster-requests');
    // Only the other node.
    await a.getByRole('group', { name: 'Nodes to show data from' }).getByLabel(/alpha/).uncheck();
    await a.getByRole('row').filter({ hasText: '/on-beta/' }).first().waitFor();
    await eventually('alpha rows are gone when only beta is chosen', async () => (await a.getByRole('row').filter({ hasText: '/on-alpha/' }).count()) === 0 || 'still shown');
  });

  await step('a node that is down is shown as such, and catches up when it returns', async () => {
    sh(`bash ${scratch} stop ${B.dir}`);
    const hosts = await api(a, 'POST', '/api/v1/proxy-hosts', { domains: ['while-beta-was-down.example.com'], upstreams: up });
    if (hosts.status !== 201) throw new Error('create: ' + hosts.status);
    await nav(a, 'Cluster');
    await a.getByRole('row').filter({ hasText: 'beta' }).filter({ hasText: 'Unreachable' }).waitFor({ timeout: 30000 });
    await a.getByText(/Not every node is in step/).waitFor();
    await shot(a, '74-cluster-node-down');
    // Analytics for both: the answer says beta is missing instead of failing.
    await nav(a, 'Analytics');
    await a.getByRole('group', { name: 'Nodes to show data from' }).getByRole('button', { name: 'All nodes' }).click();
    await a.getByText(/Not included: beta/).waitFor({ timeout: 40000 });
    sh(`bash ${scratch} run ${B.dir}`);
    await served(B, 'while-beta-was-down.example.com');
    await nav(a, 'Cluster');
    await a.getByText(/All 2 nodes hold configuration version/).waitFor({ timeout: 30000 });
  });

  await step('removing a node: it keeps its configuration and stands alone', async () => {
    await nav(a, 'Cluster');
    await a.getByRole('row').filter({ hasText: 'beta' }).getByRole('button', { name: 'Remove' }).click();
    await a.getByText(/just this one so far/).waitFor({ timeout: 20000 });
    await eventually('beta knows it is on its own', async () => { const r = await api(b, 'GET', '/api/v1/cluster'); return (r.status === 200 && r.data.enabled === false) || JSON.stringify(r.data).slice(0, 120); });
    await served(B, 'shop.example.com');
    const made = await api(a, 'POST', '/api/v1/proxy-hosts', { domains: ['after-removal.example.com'], upstreams: up });
    if (made.status !== 201) throw new Error('create: ' + made.status);
    await served(A, 'after-removal.example.com');
    await new Promise((r) => setTimeout(r, 7000));
    if (await hasHost(api, b, 'after-removal.example.com')) throw new Error('a removed node still receives changes');
  });

  await browser.close();
  backend.kill();
  console.log(problems.length ? '\nPROBLEMS:\n' + problems.join('\n') : '\nno problems');
  process.exit(problems.length ? 1 : 0);
})();
