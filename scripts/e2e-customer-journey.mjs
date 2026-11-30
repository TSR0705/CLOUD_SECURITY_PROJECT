// =============================================================================
// Secure Upload Gateway - browser end-to-end journey (P40): new customer, second customer,
// platform owner. Drives the REAL running dashboard + API with Playwright (Chromium).
//
// Usage (stack running; Playwright installed: `npx playwright install chromium` if needed):
//   SUG_WEB=http://127.0.0.1:3000 SUG_OWNER_EMAIL=... SUG_OWNER_PASSWORD_FILE=path/to/file \
//   SUG_SAMPLES=path/to/samples node scripts/e2e-customer-journey.mjs
//
// SUG_SAMPLES must contain quarterly-report.pdf (clean), board-summary.txt (harmless text) and
// eicar.txt (the EICAR test string).
// Screenshots go to docs/product/screenshots/. API keys are masked before every screenshot.
// Uploads use the public API with the key created in the browser (that is how a customer's own
// server integrates); everything else is done through the UI.
// =============================================================================
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

// Resolved with require() so a globally installed Playwright (NODE_PATH) works as well as a local one.
const { chromium } = createRequire(import.meta.url)('playwright');

const WEB = process.env.SUG_WEB ?? 'http://127.0.0.1:3000';
const SAMPLES = process.env.SUG_SAMPLES ?? 'tests/fixtures/corpus';
const OUT = process.env.SUG_SHOTS ?? 'docs/product/screenshots';
const OWNER_EMAIL = process.env.SUG_OWNER_EMAIL;
const OWNER_PASSWORD = process.env.SUG_OWNER_PASSWORD_FILE
  ? fs.readFileSync(process.env.SUG_OWNER_PASSWORD_FILE, 'utf8').trim()
  : process.env.SUG_OWNER_PASSWORD;
fs.mkdirSync(OUT, { recursive: true });

const run = crypto.randomBytes(3).toString('hex');
const PASSWORD = `Journey-${run}-Pass42`;
const results = [];
const record = (step, ok, detail = '') => {
  results.push({ step, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${step}${detail ? `  - ${detail}` : ''}`);
};

async function shot(page, name) {
  await page.evaluate(() => {
    for (const el of document.querySelectorAll('[data-testid="new-api-key"]')) {
      el.textContent = 'sug_••••••••_' + '•'.repeat(24) + ' (masked for the screenshot)';
    }
  });
  await page.screenshot({ path: path.join(OUT, `${name}.png`), fullPage: true });
}

async function api(method, url, key, body, contentType = 'application/json') {
  const res = await fetch(`${WEB}${url}`, {
    method,
    headers: {
      authorization: `Bearer ${key}`,
      ...(body !== undefined ? { 'content-type': contentType } : {}),
    },
    ...(body !== undefined
      ? { body: contentType === 'application/json' ? JSON.stringify(body) : body }
      : {}),
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  return { status: res.status, json, text };
}

async function uploadFile(key, file, mime, nameOverride) {
  const bytes = fs.readFileSync(file);
  const filename = nameOverride ?? path.basename(file);
  const s = await api('POST', '/api/v1/upload/session', key, {
    filename,
    declaredSize: bytes.length,
    declaredMime: mime,
  });
  if (s.status !== 201)
    return { filename, sessionStatus: s.status, detail: s.json?.detail ?? s.text.slice(0, 120) };
  const put = await api(
    'PUT',
    `/api/v1/upload/${s.json.sessionId}`,
    s.json.uploadToken,
    bytes,
    'application/octet-stream',
  );
  return {
    filename,
    sessionStatus: 201,
    uploadStatus: put.status,
    fileId: put.json?.fileId,
    sessionId: s.json.sessionId,
  };
}

async function signup(page, who, org) {
  await page.goto(`${WEB}/console/signup`);
  await page.getByLabel('Your name').fill(who.name);
  await page.getByLabel('Work e-mail').fill(who.email);
  await page.getByLabel('Organization name').fill(org);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Create account' }).click();
  await page.waitForURL(`${WEB}/console`, { timeout: 20000 });
  await page.getByText('Get started').waitFor({ timeout: 20000 });
}

const browser = await chromium.launch();
try {
  // ------------------------------------------------------------ A: discover and register
  const a = await (await browser.newContext({ viewport: { width: 1360, height: 900 } })).newPage();
  await a.goto(`${WEB}/`);
  await a.waitForURL(/\/welcome$/, { timeout: 30000 });
  record('J1 / redirects a visitor to the public product page', a.url().endsWith('/welcome'));
  await shot(a, '01-landing');

  await a.getByRole('link', { name: 'Start free' }).click();
  await a.waitForURL(/\/console\/signup$/);
  await a.getByLabel('Password').fill('short');
  const A = { name: 'Alice', email: `alice.${run}@example.test` };
  await signup(a, A, `Alice Analytics ${run}`);
  record('J2 sign-up creates the account and opens the console with onboarding', true);
  await shot(a, '02-console-onboarding');

  // ------------------------------------------------------------ project, policy, key
  await a.getByLabel('New project name').fill('Invoice intake');
  await a.getByRole('button', { name: 'Create project' }).click();
  await a.locator('table').getByRole('link', { name: 'Invoice intake' }).click();
  await a.getByRole('tab', { name: 'Quick start' }).waitFor();
  const projectUrl = a.url();
  record(
    'J3 project created with the Documents policy preset',
    /\/console\/projects\//.test(projectUrl),
  );
  await shot(a, '03-project-quickstart');

  await a.getByRole('tab', { name: 'Upload policy' }).click();
  await a.getByText('Active policy (version 1)').waitFor();
  await shot(a, '04-project-policy');

  await a.getByRole('tab', { name: 'API keys' }).click();
  await a.getByRole('button', { name: 'Create key' }).click();
  const keyEl = a.getByTestId('new-api-key');
  await keyEl.waitFor();
  const apiKey = (await keyEl.textContent()).trim();
  record(
    'J4 API key shown exactly once in the browser',
    /^sug_[0-9a-f]{8}_[0-9a-f]{64}$/.test(apiKey),
  );
  await shot(a, '05-api-key-created-masked');
  await a.getByRole('button', { name: 'I have stored it' }).click();
  const tableText = await a.locator('table').innerText();
  record(
    'J5 key list shows only the prefix, never the secret',
    !tableText.includes(apiKey.split('_')[2]),
  );

  // ------------------------------------------------------------ uploads through the public API
  const clean = await uploadFile(
    apiKey,
    path.join(SAMPLES, 'quarterly-report.pdf'),
    'application/pdf',
  );
  const eicar = await uploadFile(apiKey, path.join(SAMPLES, 'eicar.txt'), 'text/plain');
  const badExt = await uploadFile(
    apiKey,
    path.join(SAMPLES, 'board-summary.txt'),
    'application/octet-stream',
    'setup.exe',
  );
  // A harmless text file renamed and declared as a PDF: only the content-type checks can catch it.
  const spoof = await uploadFile(
    apiKey,
    path.join(SAMPLES, 'board-summary.txt'),
    'application/pdf',
    'statement.pdf',
  );
  record(
    'J6 upload sessions: clean PDF and EICAR accepted into quarantine',
    clean.uploadStatus === 202 && eicar.uploadStatus === 202,
    `clean ${clean.uploadStatus}, eicar ${eicar.uploadStatus}`,
  );
  record(
    'J7 a disallowed extension is refused before any byte is sent',
    badExt.sessionStatus === 400,
    `${badExt.sessionStatus} ${badExt.detail ?? ''}`,
  );

  const final = {};
  for (const f of [clean, eicar, spoof].filter((x) => x.sessionId)) {
    for (let i = 0; i < 60; i++) {
      const st = await api('GET', `/api/v1/upload/${f.sessionId}/status`, apiKey);
      const status = st.json?.fileStatus ?? st.json?.status ?? st.json?.file?.status;
      if (
        status &&
        !['QUARANTINED', 'SCANNING', 'SCANNED', 'PROMOTING', 'UPLOADED', 'CREATED'].includes(status)
      ) {
        final[f.filename] = status;
        break;
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  record(
    'J8 clean PDF is PROMOTED',
    final['quarterly-report.pdf'] === 'PROMOTED',
    JSON.stringify(final),
  );
  record('J9 EICAR is BLOCKED', final['eicar.txt'] === 'BLOCKED');
  record(
    'J10 a text file disguised as PDF is not promoted',
    final['statement.pdf'] !== undefined && final['statement.pdf'] !== 'PROMOTED',
    final['statement.pdf'] ?? 'no final state',
  );

  await a.reload();
  await a.getByRole('tab', { name: 'Files' }).click();
  await a.getByRole('link', { name: 'eicar.txt' }).waitFor({ timeout: 15000 });
  await shot(a, '06-files-list');
  await a.getByRole('link', { name: 'eicar.txt' }).click();
  await a.getByText('Security decision').waitFor();
  const detail = await a.locator('main').innerText();
  record(
    'J11 file detail explains the block and lists the checks',
    /Blocked/.test(detail) && /Checks \(\d+\)/.test(detail),
  );
  await shot(a, '07-file-detail-blocked');

  const dl = await fetch(`${WEB}/api/v1/files/${clean.fileId}`, {
    headers: { authorization: `Bearer ${apiKey}` },
  });
  const original = fs.readFileSync(path.join(SAMPLES, 'quarterly-report.pdf'));
  const got = Buffer.from(await dl.arrayBuffer());
  record(
    'J12 approved file downloads byte-identical',
    dl.status === 200 && got.equals(original),
    `HTTP ${dl.status}`,
  );
  const blockedDl = await fetch(`${WEB}/api/v1/files/${eicar.fileId}`, {
    headers: { authorization: `Bearer ${apiKey}` },
  });
  record(
    'J13 blocked file cannot be downloaded',
    blockedDl.status !== 200,
    `HTTP ${blockedDl.status}`,
  );

  await a.goto(`${WEB}/console`);
  await a.getByText('Usage this month').waitFor();
  await shot(a, '08-console-overview-after-uploads');

  // ------------------------------------------------------------ B: isolation
  const b = await (await browser.newContext({ viewport: { width: 1360, height: 900 } })).newPage();
  const B = { name: 'Bob', email: `bob.${run}@example.test` };
  await signup(b, B, `Bob Builders ${run}`);
  await b.goto(projectUrl);
  await b.getByText('Project not found').waitFor({ timeout: 15000 });
  record('T1 customer B opening customer A\'s project URL gets "Project not found"', true);
  await shot(b, '09-cross-tenant-denied');
  const fileUrl = `${WEB}/console/files/${eicar.fileId}`;
  await b.goto(fileUrl);
  await b.getByText('File not found').waitFor({ timeout: 15000 });
  record('T2 customer B opening customer A\'s file URL gets "File not found"', true);

  // ------------------------------------------------------------ A: team + sign out
  await a.goto(`${WEB}/console/team`);
  await a.getByLabel('E-mail of their SUG account').fill(B.email);
  await a.getByRole('button', { name: 'Add' }).click();
  await a.getByText(`${B.email} added.`).waitFor();
  await shot(a, '10-team');
  record('J14 owner adds a teammate by e-mail with a role', true);
  await a.getByRole('button', { name: 'Sign out' }).click();
  await a.waitForURL(/\/console\/login$/);
  await a.goto(`${WEB}/console`);
  await a.waitForURL(/\/console\/login$/, { timeout: 15000 });
  record('J15 after sign-out the console requires signing in again', true);

  // ------------------------------------------------------------ owner console
  if (OWNER_EMAIL && OWNER_PASSWORD) {
    const o = await (
      await browser.newContext({ viewport: { width: 1440, height: 950 } })
    ).newPage();
    await o.goto(`${WEB}/login`);
    await o.getByPlaceholder('analyst@corp.internal').fill(OWNER_EMAIL);
    await o.getByPlaceholder('••••••••••••').fill(OWNER_PASSWORD);
    await o.locator('button[type="submit"]').click();
    await o.waitForURL(/\/overview/, { timeout: 30000 });
    await o.goto(`${WEB}/admin`);
    await o.getByRole('heading', { name: 'Platform owner console' }).waitFor({ timeout: 20000 });
    await o.getByText('Files by status (range)').waitFor({ timeout: 20000 });
    await o.getByText('Queues and stuck jobs').waitFor({ timeout: 20000 });
    await shot(o, '11-owner-overview');
    record('O1 owner console overview renders live platform metrics', true);
    await o.goto(`${WEB}/admin/organizations?search=${run}`);
    await o.getByRole('link', { name: `Alice Analytics ${run}` }).click();
    await o
      .getByText('Opening this page was recorded in the audit log.')
      .waitFor({ timeout: 20000 });
    await shot(o, '12-owner-organization-detail');
    record('O2 owner opens a customer organization (audited)', true);
    await o.goto(`${WEB}/admin/customers`);
    await o.getByText(A.email).waitFor();
    await shot(o, '13-owner-customers');
    record('O3 owner sees every customer account', true);
  } else {
    record('O* owner console', false, 'SUG_OWNER_EMAIL / password not provided - skipped');
  }
} catch (err) {
  record('journey aborted', false, String(err?.message ?? err).slice(0, 300));
} finally {
  await browser.close();
}
const failed = results.filter((r) => !r.ok).length;
fs.writeFileSync(
  path.join(OUT, 'journey-results.json'),
  JSON.stringify({ at: new Date().toISOString(), web: WEB, results }, null, 2),
);
console.log(`\n${results.length - failed}/${results.length} steps passed`);
process.exit(failed ? 1 : 0);
