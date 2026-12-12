import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Page } from '@playwright/test';
import { gotoSettled } from './draft.js';

/** State u1-install leaves for u2-verify (the specs run as separate Playwright invocations). */
export interface UpgradeState {
  versionId: number;
  applyEvents: number;
}

export const upgradeFile = resolve(dirname(fileURLToPath(import.meta.url)), '..', '.auth', 'upgrade.json');

/** The rule the upgrade specs apply in RW-INPUT, and the live line it renders to. */
export const upgradeRule = { src: '192.0.2.10/32', target: 'ACCEPT' } as const;
export const upgradeRuleLine = '-A RW-INPUT -s 192.0.2.10/32 -j ACCEPT';

export function saveUpgradeState(state: UpgradeState, file = upgradeFile): void {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(state, null, 2), { mode: 0o600 });
}

export function loadUpgradeState(file = upgradeFile): UpgradeState {
  return JSON.parse(readFileSync(file, 'utf8')) as UpgradeState;
}

/** Number of event rows on /audit for a text search. Counts here stay far below the 100-row page. */
export async function auditRowCount(page: Page, q: string): Promise<number> {
  await gotoSettled(page, `/audit?q=${encodeURIComponent(q)}`);
  // The empty table has a single "No events." row whose cell spans all columns.
  return page.locator('tbody tr').filter({ hasNot: page.locator('td[colspan]') }).count();
}
