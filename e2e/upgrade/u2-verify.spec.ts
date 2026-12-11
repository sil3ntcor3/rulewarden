import { expect, test } from '@playwright/test';
import { gotoSettled, liveChainOrEmpty } from '../lib/draft.js';
import { assertRunnerHost } from '../lib/host.js';
import { loadCreds, login } from '../lib/session.js';
import { auditRowCount, loadUpgradeState, upgradeRuleLine } from '../lib/upgrade.js';

// Run after the upgrade and after each restore. RW_EXPECT_RESTORED is the number of
// persist.restored events the audit log must hold: '0' after the upgrade or a same-host
// restore, '1' after a restore onto a rebuilt host.
// Assumes the default 30 s drift interval plus a margin; a changed setting needs a longer wait.
const driftScanWaitMs = 35_000; // the default scan interval is 30 s (internal/web driftInterval)

test('the confirmed state survived', async ({ page }) => {
  assertRunnerHost();
  test.setTimeout(180_000);
  const expected = process.env.RW_EXPECT_RESTORED;
  if (expected !== '0' && expected !== '1') throw new Error('RW_EXPECT_RESTORED must be 0 or 1');
  const state = loadUpgradeState();

  // The timer for the first drift scan starts when the web service starts, which was before
  // this spec; waiting one default interval plus a margin means a scan has run since then.
  const scanned = new Promise((resolve) => setTimeout(resolve, driftScanWaitMs));
  await login(page, loadCreds());

  await gotoSettled(page, `/history/${state.versionId}`);
  await expect(page.getByRole('heading', { name: `Version v${state.versionId}` })).toBeVisible();
  await expect(page.locator('.diff').getByText(/192\.0\.2\.10\/32/)).toBeVisible();

  expect(liveChainOrEmpty('RW-INPUT')).toContain(upgradeRuleLine);

  await gotoSettled(page, '/audit');
  await expect(page.getByText(/Chain verified/)).toBeVisible();
  // A non-zero count keeps the comparison from passing vacuously (0 == 0).
  const applyEvents = await auditRowCount(page, 'apply.');
  expect(applyEvents, 'audit search for apply. found nothing').toBeGreaterThan(0);
  expect(applyEvents).toBe(state.applyEvents);
  expect(await auditRowCount(page, 'persist.restored')).toBe(Number(expected));

  // /drift recomputes the live ruleset against the last confirmed version on every request;
  // the banner (open drift events) only appears once a timed scan has recorded drift.
  await scanned;
  await gotoSettled(page, '/drift');
  await expect(page.getByText(/match v\d+\./)).toBeVisible();
  await expect(page.getByText(/differ from the last confirmed version/)).toHaveCount(0);
  await gotoSettled(page, '/');
  await expect(page.getByText(/differ from the last confirmed version/)).toHaveCount(0);
});
