import { expect, test } from '@playwright/test';
import {
  addRule,
  applyDraft,
  confirmApply,
  cleanupAfterEach,
  discardDraftIfAny,
  ensureRwInput,
  removeRwInputViaUi,
  revertToBootstrap,
  rwInputLeftover,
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

    await page.goto('/ruleset/filter/RW-INPUT');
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
    await page.keyboard.press('Enter');

    const order = async (): Promise<number[]> => {
      const texts = await page.locator('#rules-table tbody tr').allInnerTexts();
      return ['203.0.113.2/32', '203.0.113.1/32'].map((ip) => texts.findIndex((t) => t.includes(ip)));
    };
    await expect.poll(async () => {
      const [a, b] = await order();
      return a >= 0 && b >= 0 && a < b;
    }).toBe(true);

    await page.goto('/draft');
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
        await step();
      } catch (err) {
        console.error('cleanup step failed:', err);
      }
    }
  }
});
