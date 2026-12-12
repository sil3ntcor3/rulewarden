import { expect, test } from '@playwright/test';
import { checkA11y } from '../lib/a11y.js';
import { addRule, applyDraft, cleanupAfterEach, ensureRwInput, gotoSettled, liveChainOrEmpty } from '../lib/draft.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(cleanupAfterEach);

test('unconfirmed apply rolls back after 15 s', async ({ page }) => {
  await login(page, loadCreds());

  await ensureRwInput(page);
  await addRule(page, 'RW-INPUT', { src: '198.51.100.8/32', target: 'ACCEPT' });

  const comment = 'e2e unconfirmed apply';
  await applyDraft(page, { comment, timer: 15 });
  await checkA11y(page, 'pending apply');

  // Do not confirm. The page polls every 2 s and shows the notice once the executor rolls back.
  await expect(page.getByText(/The change was rolled back/)).toBeVisible({ timeout: 45_000 });

  await expect
    .poll(() => liveChainOrEmpty('RW-INPUT'))
    .not.toContain('198.51.100.8');

  await gotoSettled(page, '/history');
  await expect(page.getByRole('row').filter({ hasText: comment })).toContainText('rolled back ↩');
});
