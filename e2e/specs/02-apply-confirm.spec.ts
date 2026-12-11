import { expect, test } from '@playwright/test';
import { addRule, applyDraft, confirmApply, discardDraftIfAny, ensureRwInput } from '../lib/draft.js';
import { liveChain } from '../lib/host.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(async ({ page }) => {
  await discardDraftIfAny(page);
});

test('apply and confirm a rule', async ({ page }) => {
  await login(page, loadCreds());

  await ensureRwInput(page);
  await addRule(page, 'RW-INPUT', { src: '198.51.100.7/32', target: 'ACCEPT' });

  await page.goto('/draft');
  const diff = page.getByRole('group', { name: 'filter RW-INPUT diff' });
  await expect(diff).toContainText('198.51.100.7/32');

  await applyDraft(page, { comment: 'e2e apply and confirm', timer: 60 });
  const versionId = await confirmApply(page);

  await expect
    .poll(() => liveChain('filter', 'RW-INPUT'))
    .toContain('-A RW-INPUT -s 198.51.100.7/32 -j ACCEPT');

  await page.goto(`/history/${versionId}`);
  await expect(page.getByRole('heading', { name: `Version v${versionId}` })).toBeVisible();
  await expect(page.getByText(/apply\s*·\s*confirmed ✓\s*·\s*alice/)).toBeVisible();
  await expect(page.locator('.diff').getByText(/198\.51\.100\.7\/32/)).toBeVisible();

  await page.goto('/audit');
  for (const type of ['apply.requested', 'apply.applied', 'apply.confirmed']) {
    await expect(
      page.getByRole('row').filter({ hasText: type }).filter({ hasText: 'alice' }).first(),
    ).toBeVisible();
  }
});
