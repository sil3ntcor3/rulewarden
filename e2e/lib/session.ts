import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, type Page } from '@playwright/test';
import { freshTotp } from './totp.js';

export interface Creds {
  username: string;
  password: string;
  totpSecret: string;
  lastCode?: string;
}

const here = dirname(fileURLToPath(import.meta.url));
export const authFile = resolve(here, '..', '.auth', 'alice.json');

export function saveCreds(creds: Creds, file = authFile): void {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(creds, null, 2), { mode: 0o600 });
}

export function loadCreds(file = authFile): Creds {
  return JSON.parse(readFileSync(file, 'utf8')) as Creds;
}

/**
 * Signs in with password and TOTP. A code replayed within its 30 s step is rejected, so
 * the code comes from freshTotp (which waits for the next step if needed) and the used
 * code is written back to the credentials file for later specs.
 */
export async function login(page: Page, creds: Creds, file = authFile): Promise<void> {
  await page.goto('/login');
  await page.getByLabel('Username').fill(creds.username);
  await page.getByLabel('Password').fill(creds.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Two-factor authentication' })).toBeVisible();
  const code = await freshTotp(creds.totpSecret, creds.lastCode);
  await page.getByLabel('6-digit code from your authenticator app').fill(code);
  creds.lastCode = code;
  saveCreds(creds, file);
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible();
}
