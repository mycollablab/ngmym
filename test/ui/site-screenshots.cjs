// Takes the captures on the project site (site/img) from an instance that
// test/ui/site-demo.sh filled with sample data.
//
//   node site-screenshots.cjs <base url> <admin password> <out dir>
//
// 1440x900 at device scale 2, light theme; the dashboard also in dark.
const { chromium } = require('playwright');

(async () => {
  const [base, pw, out] = process.argv.slice(2);
  const exe = process.env.CHROMIUM || undefined;
  const browser = await chromium.launch(exe ? { executablePath: exe } : {});
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, colorScheme: 'light' });
  const page = await ctx.newPage();
  const shot = async (name) => { await page.waitForTimeout(700); await page.screenshot({ path: `${out}/${name}.png` }); console.log(name); };
  const go = async (hash, waitFor) => { await page.goto(base + '/#/' + hash); if (waitFor) await page.waitForSelector(waitFor); };

  await page.goto(base + '/');
  await page.fill('input[type=email]', 'admin@example.com');
  await page.fill('input[type=password]', pw);
  await page.click('button.primary');
  await page.waitForSelector('nav[aria-label=Main]');

  // The dashboard over the last six hours.
  const dashboard = async () => {
    await go('', 'button[aria-pressed]');
    await page.getByRole('button', { name: '6 hours', exact: true }).click();
    await page.waitForTimeout(2500);
  };
  await dashboard();
  await shot('analytics');
  // Further down: the visitor panels, with why bot protection stopped requests.
  await page.locator('h2:has-text("Stopped by bot protection")').scrollIntoViewIfNeeded();
  await page.mouse.wheel(0, 250);
  await shot('visitors');
  await page.emulateMedia({ colorScheme: 'dark' });
  await dashboard();
  await shot('analytics-dark');
  await page.emulateMedia({ colorScheme: 'light' });

  await go('hosts', 'table'); await shot('hosts');
  await page.getByRole('button', { name: 'Edit' }).nth(0).click();
  await page.waitForSelector('dialog[open]');
  await shot('host-edit');
  const bots = page.locator('fieldset:has(legend:text("Bot protection"))');
  await bots.evaluate((el) => el.scrollIntoView({ block: 'start' }));
  await shot('bot-protection');
  await page.keyboard.press('Escape');

  await go('requests', 'table'); await page.waitForTimeout(1200); await shot('requests');
  await go('certificates', 'table'); await shot('certificates');
  await go('access-lists', 'table'); await shot('access-lists');
  await go('streams'); await page.waitForTimeout(800); await shot('streams');
  await go('options', 'form'); await shot('options');
  await go('bots', 'h2'); await shot('bots');
  await go('oauth', 'h2'); await shot('oauth');
  await go('mcp', 'h2'); await page.waitForSelector('text=Address for MCP clients'); await shot('mcp');
  await go('log', 'table.log'); await shot('service-log');
  await go('nginx', 'h1'); await page.waitForTimeout(1500); await shot('nginx');
  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
