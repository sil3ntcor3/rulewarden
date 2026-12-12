import { expect, test } from '@playwright/test';
import { addRule, applyDraft, confirmApply, cleanupAfterEach, ensureRwInput, gotoSettled, liveChainOrEmpty } from '../lib/draft.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(cleanupAfterEach);

test('apply and confirm a rule', async ({ page }) => {
  await login(page, loadCreds());

  await ensureRwInput(page);
  await addRule(page, 'RW-INPUT', { src: '198.51.100.7/32', target: 'ACCEPT' });

  await gotoSettled(page, '/draft');
  const diff = page.getByRole('group', { name: 'filter RW-INPUT diff' });
  await expect(diff).toContainText('198.51.100.7/32');

  await applyDraft(page, { comment: 'e2e apply and confirm', timer: 60 });
  const versionId = await confirmApply(page);

  await expect
    .poll(() => liveChainOrEmpty('RW-INPUT'))
    .toContain('-A RW-INPUT -s 198.51.100.7/32 -j ACCEPT');

  await gotoSettled(page, `/history/${versionId}`);
  await expect(page.getByRole('heading', { name: `Version v${versionId}` })).toBeVisible();
  await expect(page.getByText(/apply\s*·\s*confirmed ✓\s*·\s*alice/)).toBeVisible();
  await expect(page.locator('.diff').getByText(/198\.51\.100\.7\/32/)).toBeVisible();

  await gotoSettled(page, '/audit');
  for (const type of ['apply.requested', 'apply.applied', 'apply.confirmed']) {
    await expect(
      page.getByRole('row').filter({ hasText: type }).filter({ hasText: 'alice' }).first(),
    ).toBeVisible();
  }
});
