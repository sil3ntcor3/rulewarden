import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, type Page } from '@playwright/test';
import { assertRunnerHost } from './host.js';
import { login, saveCreds, type Creds } from './session.js';
import { freshTotp } from './totp.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

export function webLogRecords(): Record<string, unknown>[] {
  const out = execFileSync('docker', ['compose', 'logs', '--no-color', 'web'], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
  const records: Record<string, unknown>[] = [];
  for (const line of out.split('\n')) {
    const i = line.indexOf('{');
    if (i < 0) continue;
    try {
      records.push(JSON.parse(line.slice(i)) as Record<string, unknown>);
    } catch {
      // not a JSON log line
    }
  }
  return records;
}

export function logValue(records: Record<string, unknown>[], key: string): string {
  for (const r of [...records].reverse()) {
    if (typeof r[key] === 'string' && r[key] !== '') return r[key] as string;
  }
  throw new Error(`no "${key}" in the web log`);
}

export function randomPassword(n = 20): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const bytes = randomBytes(n);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('');
}

/**
 * Fresh install: the setup page (token and certificate fingerprint from the web log), the first
 * admin, TOTP enrolment, sign out and sign in with a code. Saves the credentials for later specs.
 */
export async function installAdmin(page: Page): Promise<Creds> {
  assertRunnerHost();
  const records = webLogRecords();
  const token = logValue(records, 'setup_token');
  const fingerprint = logValue(records, 'sha256');

  await page.goto('/setup');
  await expect(page.locator('.notice.warn code')).toHaveText(fingerprint);

  const creds: Creds = {
    username: 'alice',
    password: randomPassword(20),
    totpSecret: '',
  };
  await page.getByLabel('Setup token').fill(token);
  await page.getByLabel('Admin username').fill(creds.username);
  await page.getByLabel('Password', { exact: true }).fill(creds.password);
  await page.getByLabel('Repeat password').fill(creds.password);
  await page.getByRole('button', { name: 'Create admin account' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible();

  // Enrol TOTP from the manual secret; the page may ask for the password first.
  await page.goto('/account/2fa/enroll');
  const reauth = page.getByRole('button', { name: 'Continue' });
  if (await reauth.isVisible()) {
    await page.getByLabel('Password', { exact: true }).fill(creds.password);
    await reauth.click();
  }
  const secretText = await page.locator('p', { hasText: 'Enter this secret manually' }).locator('code').innerText();
  creds.totpSecret = secretText.replace(/\s+/g, '');
  expect(creds.totpSecret).toMatch(/^[A-Z2-7]+$/);

  const code = await freshTotp(creds.totpSecret);
  await page.getByLabel('Code from the app').fill(code);
  creds.lastCode = code;
  saveCreds(creds);
  await page.getByRole('button', { name: 'Turn on two-factor authentication' }).click();
  await expect(page.getByRole('heading', { name: 'Two-factor authentication is on' })).toBeVisible();
  await page.getByRole('link', { name: 'I saved them, continue' }).click();

  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in to rulewarden' })).toBeVisible();

  // The enrolment code was used in this step; login() waits for the next one.
  await login(page, creds);
  return creds;
}
