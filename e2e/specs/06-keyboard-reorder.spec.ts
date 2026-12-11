import { expect, test } from '@playwright/test';
import {
  addRule,
  applyDraft,
  confirmApply,
  cleanupAfterEach,
  discardDraftIfAny,
  ensureRwInput,
  gotoSettled,
  removeRwInputViaUi,
  revertToBootstrap,
  rwInputLeftover,
  submitAndLoad,
} from '../lib/draft.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(cleanupAfterEach);

test('reorder with the keyboard only', async ({ page }) => {
  await login(page, loadCreds());
  try {
    // A move shows as "↕ moved" only against rules that are already live, so apply two rules
    // first (cleaned up in finally), then reorder them in a new draft.
    await ensureRwInput(page);
    await addRule(page, 'RW-INPUT', { src: '203.0.113.1/32', target: 'ACCEPT' });
    await addRule(page, 'RW-INPUT', { src: '203.0.113.2/32', target: 'ACCEPT' });
    await applyDraft(page, { comment: 'e2e two rules for reorder', timer: 60 });
    await confirmApply(page);

    await gotoSettled(page, '/ruleset/filter/RW-INPUT');
    const rows = page.getByRole('row');
    const second = rows.filter({ hasText: '203.0.113.2/32' });
    await expect(second).toBeVisible();

    // Keyboard only: focus the row's details summary, open it with Enter, Tab to Move up.
    await second.locator('summary').focus();
    await page.keyboard.press('Enter');
    await page.keyboard.press('Tab');
    await expect(second.getByRole('link', { name: 'Edit' })).toBeFocused();
    await page.keyboard.press('Tab');
    const moveUp = second.getByRole('button', { name: 'Move up' });
    await expect(moveUp).toBeFocused();
    // Move up is a plain form: Enter POSTs to .../rules/<n>/move, the server answers 303 and the
    // browser loads the chain page again. Wait for both before reading the table, or the read
    // runs on the document being replaced.
    await submitAndLoad(page, async () => {
      const [moved] = await Promise.all([
        page.waitForResponse(
          (r) => r.request().method() === 'POST' && /\/ruleset\/filter\/RW-INPUT\/rules\/\d+\/move$/.test(r.url()),
        ),
        page.keyboard.press('Enter'),
      ]);
      expect(moved.status(), 'Move up POST should redirect back to the chain').toBe(303);
    });
    await expect(page.getByText(/Rule moved from position \d+ to \d+ in your draft/)).toBeVisible();

    // Fresh locators on the reloaded page; web-first assertions retry until the order shows.
    const ours = page.locator('#rules-table tbody tr').filter({ hasText: /203\.0\.113\.[12]\/32/ });
    await expect(ours).toHaveCount(2);
    await expect(ours.nth(0)).toContainText('203.0.113.2/32');
    await expect(ours.nth(1)).toContainText('203.0.113.1/32');

    await gotoSettled(page, '/draft');
    const diff = page.getByRole('group', { name: 'filter RW-INPUT diff' });
    await expect(diff).toContainText(/↕\s*moved/);
    await expect(diff).toContainText(/203\.0\.113\.2\/32[\s\S]*203\.0\.113\.1\/32/);
  } finally {
    // Each cleanup step is isolated so the original failure is the one reported.
    const steps: Array<() => Promise<void>> = [
      () => discardDraftIfAny(page),
      async () => {
        if (rwInputLeftover()) await revertToBootstrap(page);
      },
      async () => {
        if (rwInputLeftover()) await removeRwInputViaUi(page);
      },
    ];
    if (page.isClosed()) {
      console.error('page already closed (test timed out): skipping UI cleanup; the ruleset compare will flag any leftover');
      steps.length = 0;
    }
    for (const step of steps) {
      try {
        // Let a navigation the failed test left behind settle; the helpers' gotoSettled also
        // handles one that has not committed yet.
        await page.waitForLoadState('load').catch(() => undefined);
        await step();
      } catch (err) {
        console.error('cleanup step failed:', err);
      }
    }
  }
});
