import { expect, test } from '@playwright/test';
import { addRule, applyDraft, confirmApply, ensureRwInput } from '../lib/draft.js';
import { installAdmin } from '../lib/install.js';
import { auditRowCount, saveUpgradeState, upgradeRule } from '../lib/upgrade.js';

// Runs on the published edge images, before the upgrade.
test('install and apply one confirmed rule', async ({ page }) => {
  await installAdmin(page);
  await ensureRwInput(page);
  await addRule(page, 'RW-INPUT', upgradeRule);
  await applyDraft(page, { comment: 'upgrade test rule', timer: 60 });
  const versionId = await confirmApply(page);
  const applyEvents = await auditRowCount(page, 'apply.');
  expect(applyEvents, 'audit search for apply. found nothing').toBeGreaterThan(0);
  saveUpgradeState({ versionId, applyEvents });
});
