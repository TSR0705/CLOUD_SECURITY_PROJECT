// =============================================================================
// Secure Upload Gateway - responsive layout and navigation regression test (browser, Playwright).
// Drives the REAL running dashboard + API. Selectors use accessible roles and labels only.
//
// Usage (stack running; Playwright installed: `npx playwright install chromium` if needed):
//   SUG_WEB=http://localhost:3000 node scripts/e2e-responsive.mjs
//   # also test the operator dashboard (an existing staff admin account):
//   SUG_WEB=... SUG_STAFF_EMAIL=... SUG_STAFF_PASSWORD_FILE=path/to/file node scripts/e2e-responsive.mjs
//
// What it checks:
//   - no horizontal page overflow and no content clipped by <main> at phone, tablet, laptop and
//     desktop widths, on public, customer-console and (optional) operator routes;
//   - the mobile navigation drawer: opens from the menu button, aria-expanded, focus moves in,
//     Tab stays inside, Escape / backdrop / close button / link all close it, focus returns to the
//     menu button, it does not reopen after navigation, widening to desktop closes it;
//   - the public product page: navigation anchors, pause control for the hero animation, the four
//     simulated outcomes, code tabs, the sign-up link, reduced motion and the mobile menu;
//   - sign-in forms: empty submit shows field errors, credentials never land in the URL;
//   - confirmation dialogs: open as dialogs, fit the viewport, take focus, close on Escape.
// A fresh customer account is registered for the console checks (random password, never printed).
// Exit code 0 = all checks passed, 1 = at least one failed.
// =============================================================================
import { createRequire } from 'node:module';
import crypto from 'node:crypto';
import fs from 'node:fs';

const { chromium } = createRequire(import.meta.url)('playwright');

const WEB = (process.env.SUG_WEB ?? 'http://localhost:3000').replace(/\/+$/, '');
const STAFF_EMAIL = process.env.SUG_STAFF_EMAIL;
const STAFF_PASSWORD = process.env.SUG_STAFF_PASSWORD_FILE
  ? fs.readFileSync(process.env.SUG_STAFF_PASSWORD_FILE, 'utf8').trim()
  : process.env.SUG_STAFF_PASSWORD;

const WIDTHS = [
  [320, 568],
  [390, 844],
  [768, 1024],
  [1024, 768],
  [1440, 900],
];
const results = [];
const check = (name, pass, detail = '') => {
  results.push({ pass: Boolean(pass), name, detail });
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${name}${!pass && detail ? `  (${detail})` : ''}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function settle(page, ms = 800) {
  try {
    await page.waitForLoadState('networkidle', { timeout: 15000 });
  } catch {
    /* long-polling screens never go idle; continue */
  }
  await sleep(ms);
}

async function hydrated(page) {
  await page.waitForFunction(
    () => {
      const f = document.querySelector('form');
      return f && Object.keys(f).some((k) => k.startsWith('__reactProps'));
    },
    null,
    { timeout: 60000 },
  );
}

/** Page-level horizontal overflow plus elements that stick out of <main> and get clipped. */
async function layoutProblems(page) {
  return page.evaluate(() => {
    const vw = document.documentElement.clientWidth;
    const doc = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth);
    const problems = [];
    if (doc > vw + 1) problems.push(`page is ${doc}px wide in a ${vw}px viewport`);
    const main = document.querySelector('main');
    if (main) {
      const mr = main.getBoundingClientRect();
      for (const el of main.querySelectorAll('*')) {
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height || r.right <= mr.right + 1) continue;
        let p = el.parentElement;
        let contained = false;
        while (p && p !== main) {
          if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(p).overflowX)) {
            contained = true;
            break;
          }
          p = p.parentElement;
        }
        if (!contained) {
          problems.push(
            `<${el.tagName.toLowerCase()}> clipped by ${Math.round(r.right - mr.right)}px`,
          );
          break;
        }
      }
    }
    return problems;
  });
}

// The product page has no form; wait until React has attached handlers to its buttons instead.
async function landingReady(page) {
  await page.waitForFunction(
    () => {
      const b = document.querySelector('#simulation button');
      return b && Object.keys(b).some((k) => k.startsWith('__reactProps'));
    },
    null,
    { timeout: 60000 },
  );
}

async function newContext(browser, [w, h]) {
  const mobile = w < 768;
  return browser.newContext({
    viewport: { width: w, height: h },
    hasTouch: mobile,
    isMobile: mobile,
  });
}

async function checkDrawer(page, label, linkName, expectPath) {
  const trigger = page.getByRole('button', { name: 'Open navigation' });
  const dialog = page.getByRole('dialog');
  check(`${label}: menu button visible on a phone`, await trigger.isVisible());
  check(`${label}: drawer closed initially`, (await dialog.count()) === 0);
  check(
    `${label}: aria-expanded is false when closed`,
    (await trigger.getAttribute('aria-expanded')) === 'false',
  );
  await trigger.click();
  await sleep(300);
  check(`${label}: menu button opens the drawer`, await dialog.isVisible());
  check(
    `${label}: aria-expanded is true when open`,
    (await trigger.getAttribute('aria-expanded')) === 'true',
  );
  check(
    `${label}: focus moves into the drawer`,
    await page.evaluate(() => !!document.activeElement?.closest('[role=dialog]')),
  );
  check(`${label}: no overflow with the drawer open`, (await layoutProblems(page)).length === 0);
  for (let i = 0; i < 20; i++) await page.keyboard.press('Tab');
  check(
    `${label}: Tab stays inside the drawer`,
    await page.evaluate(() => !!document.activeElement?.closest('[role=dialog]')),
  );
  await page.keyboard.press('Escape');
  await sleep(200);
  check(`${label}: Escape closes the drawer`, (await dialog.count()) === 0);
  check(
    `${label}: focus returns to the menu button`,
    await page.evaluate(
      () => document.activeElement?.getAttribute('aria-label') === 'Open navigation',
    ),
  );
  await trigger.click();
  await sleep(300);
  const vw = page.viewportSize().width;
  await page.mouse.click(vw - 10, 400);
  await sleep(200);
  check(`${label}: backdrop click closes the drawer`, (await dialog.count()) === 0);
  await trigger.click();
  await sleep(300);
  await page.getByRole('button', { name: 'Close navigation' }).click();
  await sleep(200);
  check(`${label}: close button closes the drawer`, (await dialog.count()) === 0);
  let repeated = true;
  for (let i = 0; i < 5; i++) {
    await trigger.click();
    await sleep(150);
    repeated &&= await dialog.isVisible();
    await page.keyboard.press('Escape');
    await sleep(120);
    repeated &&= (await dialog.count()) === 0;
  }
  check(`${label}: opens and closes reliably 5 times`, repeated);
  await trigger.click();
  await sleep(300);
  await dialog.getByRole('link', { name: linkName }).click();
  await page.waitForURL(`**${expectPath}`, { timeout: 30000 });
  await settle(page, 1200);
  check(`${label}: a link navigates and closes the drawer`, (await dialog.count()) === 0);
  await trigger.click();
  await sleep(300);
  check(
    `${label}: current page is marked aria-current`,
    (await dialog.getByRole('link', { name: linkName }).getAttribute('aria-current')) === 'page',
  );
  await page.setViewportSize({ width: 1280, height: 800 });
  await sleep(500);
  check(`${label}: widening to desktop closes the drawer`, (await dialog.count()) === 0);
  check(`${label}: menu button hidden on desktop`, !(await trigger.isVisible()));
  await page.setViewportSize({ width: 390, height: 844 });
  await sleep(300);
}

async function checkDialog(page, label, open) {
  await open();
  await sleep(400);
  const dialog = page.getByRole('dialog').last();
  const visible = await dialog.isVisible().catch(() => false);
  check(`${label}: opens as a dialog`, visible);
  if (!visible) return;
  const box = await dialog.boundingBox();
  const vw = page.viewportSize().width;
  check(`${label}: fits the viewport width`, box && box.x >= -1 && box.x + box.width <= vw + 1);
  check(
    `${label}: focus moves into the dialog`,
    await page.evaluate(() => !!document.activeElement?.closest('[role=dialog]')),
  );
  await page.keyboard.press('Escape');
  await sleep(300);
  check(`${label}: Escape closes it`, !(await dialog.isVisible().catch(() => false)));
}

/**
 * One signed-in context per area; each route is loaded once and then checked at every width by
 * resizing (keeps the number of sign-ins and token refreshes low; the console API rate-limits them).
 */
async function routesAcrossWidths(browser, label, routes, login) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  await login(page);
  for (const route of routes) {
    await page.goto(WEB + route);
    await settle(page);
    for (const [w, h] of WIDTHS) {
      await page.setViewportSize({ width: w, height: h });
      await sleep(400);
      const problems = await layoutProblems(page);
      check(
        `${label} ${route} @${w}px: no overflow or clipping`,
        problems.length === 0,
        problems.join('; '),
      );
    }
  }
  await ctx.close();
}

const browser = await chromium.launch();
try {
  // ---- public pages
  await routesAcrossWidths(
    browser,
    'public',
    ['/welcome', '/login', '/console/login', '/console/signup', '/no-such-page'],
    async () => {},
  );
  {
    const ctx = await newContext(browser, [390, 844]);
    const page = await ctx.newPage();
    await page.goto(`${WEB}/login`);
    await settle(page, 300);
    await hydrated(page);
    await page.getByRole('button', { name: /sign in/i }).click();
    await sleep(300);
    check(
      'operator sign-in: empty submit shows field errors',
      (await page.getByText('Email is required').isVisible()) &&
        (await page.getByText('Password is required').isVisible()),
    );
    check('operator sign-in: no credentials in the URL', !/password|email=/.test(page.url()));
    await ctx.close();
  }

  // ---- public product page: navigation, animation control, simulation, code sample
  {
    const ctx = await newContext(browser, [1440, 900]);
    const page = await ctx.newPage();
    await page.goto(`${WEB}/welcome`);
    await settle(page, 300);
    await landingReady(page);
    const anchors = await page.evaluate(() =>
      [...document.querySelectorAll('nav[aria-label="Main"] a[href^="#"]')].map(
        (a) => !!document.querySelector(a.getAttribute('href')),
      ),
    );
    check(
      'landing: every navigation anchor has a target',
      anchors.length >= 5 && anchors.every(Boolean),
    );
    check('landing: exactly one h1', (await page.locator('h1').count()) === 1);
    await page.getByRole('button', { name: 'Pause animation' }).click();
    check(
      'landing: the hero animation can be paused',
      await page.getByRole('button', { name: 'Play animation' }).isVisible(),
    );
    for (const [sample, status] of [
      ['clean', 'PROMOTED'],
      ['eicar', 'BLOCKED'],
      ['renamed', 'IN_REVIEW'],
      ['swapped', 'BLOCKED'],
    ]) {
      await page.locator(`input[name="sim-sample"][value="${sample}"]`).check();
      await page.getByRole('button', { name: /^Run/ }).click();
      await page
        .locator('#simulation [role="status"]')
        .filter({ hasText: status })
        .waitFor({ timeout: 15000 })
        .catch(() => {});
      await page
        .getByRole('button', { name: 'Run again' })
        .waitFor({ timeout: 15000 })
        .catch(() => {});
      check(
        `landing: simulation "${sample}" ends ${status}`,
        (await page.locator('#simulation [role="status"]').textContent()) === status,
      );
    }
    await page.getByRole('tab', { name: 'TypeScript' }).click();
    check(
      'landing: code tabs switch the sample',
      /SugClient/.test(await page.locator('#code-panel').textContent()),
    );
    await page.getByRole('link', { name: 'Get started', exact: true }).click();
    await page.waitForURL(/\/console\/signup$/, { timeout: 15000 }).catch(() => {});
    check('landing: "Get started" opens console sign-up', page.url().endsWith('/console/signup'));
    await ctx.close();
  }
  {
    const ctx = await browser.newContext({
      viewport: { width: 390, height: 844 },
      reducedMotion: 'reduce',
    });
    const page = await ctx.newPage();
    await page.goto(`${WEB}/welcome`);
    await settle(page, 300);
    await landingReady(page);
    check(
      'landing: reduced motion shows a finished state and no pause control',
      (await page.getByText('PROMOTED · AES-256-GCM').isVisible()) &&
        (await page.getByRole('button', { name: 'Pause animation' }).count()) === 0,
    );
    await page.getByRole('button', { name: 'Open menu' }).click();
    const menuOpen = await page.getByRole('button', { name: 'Close menu' }).isVisible();
    await page.keyboard.press('Escape');
    check(
      'landing: mobile menu opens and closes with Escape',
      menuOpen && (await page.getByRole('button', { name: 'Open menu' }).isVisible()),
    );
    await ctx.close();
  }

  // ---- customer console (fresh account)
  const tag = crypto.randomBytes(3).toString('hex');
  const customer = {
    email: `e2e.responsive.${tag}@example.test`,
    password: `Rs-${crypto.randomBytes(9).toString('base64url')}9aA`,
  };
  const loginCustomer = async (page) => {
    await page.goto(`${WEB}/console/login`);
    await settle(page, 300);
    await hydrated(page);
    await page.getByLabel('E-mail').fill(customer.email);
    await page.getByLabel('Password').fill(customer.password);
    await page.getByRole('button', { name: /sign in/i }).click();
    await page.waitForURL((u) => u.pathname === '/console', { timeout: 30000 });
    await settle(page);
  };
  {
    const ctx = await newContext(browser, [390, 844]);
    const page = await ctx.newPage();
    await page.goto(`${WEB}/console/signup`);
    await settle(page, 300);
    await hydrated(page);
    await page.getByLabel('Your name').fill('Responsive Test');
    await page.getByLabel('Work e-mail').fill(customer.email);
    await page.getByLabel('Organization name').fill(`Responsive Test ${tag}`);
    await page.getByLabel('Password').fill(customer.password);
    await page.getByRole('button', { name: /create account/i }).click();
    await page.waitForURL((u) => u.pathname === '/console', { timeout: 30000 });
    await settle(page);
    check('console: sign-up lands on the console', true);
    await checkDrawer(page, 'console drawer', 'Team', '/console/team');
    await ctx.close();
  }
  await routesAcrossWidths(
    browser,
    'console',
    ['/console', '/console/team', '/console/docs'],
    loginCustomer,
  );

  // ---- operator dashboard (optional)
  if (STAFF_EMAIL && STAFF_PASSWORD) {
    const loginStaff = async (page) => {
      await page.goto(`${WEB}/login`);
      await settle(page, 300);
      await hydrated(page);
      await page.getByLabel('Operator e-mail').fill(STAFF_EMAIL);
      await page.getByLabel('Password').fill(STAFF_PASSWORD);
      await page.getByRole('button', { name: /sign in/i }).click();
      await page.waitForURL('**/overview', { timeout: 30000 });
      await settle(page);
    };
    const ctx = await newContext(browser, [390, 844]);
    const page = await ctx.newPage();
    await loginStaff(page);
    await checkDrawer(page, 'operator drawer', 'File Explorer', '/files');
    await page.goto(`${WEB}/users`);
    await settle(page);
    await checkDialog(page, 'operator Add User', () =>
      page.getByRole('button', { name: /add user/i }).click(),
    );
    await ctx.close();
    await routesAcrossWidths(
      browser,
      'operator',
      [
        '/overview',
        '/upload',
        '/files',
        '/threats',
        '/quarantine',
        '/storage',
        '/policies',
        '/audit',
        '/analytics',
        '/admin',
        '/users',
        '/health',
        '/settings',
      ],
      loginStaff,
    );
  } else {
    console.log(
      'SKIP  operator dashboard checks (set SUG_STAFF_EMAIL and SUG_STAFF_PASSWORD_FILE)',
    );
  }
} finally {
  await browser.close();
}

const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
process.exit(failed.length ? 1 : 0);
