import { expect, test } from '@playwright/test';
import { checkA11y } from '../lib/a11y.js';
import { cleanupAfterEach, discardDraftIfAny, ensureRwInput, gotoSettled } from '../lib/draft.js';
import { loadCreds, login } from '../lib/session.js';

// Read-only: this spec opens screens and scans them; it never applies anything. The rule
// editor needs a draft, which is discarded at the end (and again by cleanupAfterEach).
test.afterEach(cleanupAfterEach);

test('axe finds no violations on the key screens in both themes', async ({ page }) => {
  // Logged out: the login screen, before any session exists in this fresh context.
  await gotoSettled(page, '/login');
  await expect(page.getByRole('heading', { name: 'Sign in to rulewarden' })).toBeVisible();
  await checkA11y(page, 'login');

  await login(page, loadCreds());
  try {
    // The /ruleset index redirects to the first filter chain: it is scanned where it lands.
    const screens: Array<[string, string, string]> = [
      ['dashboard', '/', 'Dashboard'],
      ['ruleset index', '/ruleset', 'filter / INPUT'],
      ['ruleset browser', '/ruleset/filter/INPUT', 'filter / INPUT'],
      ['history', '/history', 'History'],
      ['drift', '/drift', 'Drift'],
      ['coexistence', '/coexistence', 'Coexistence'],
      ['audit', '/audit', 'Audit log'],
      ['settings', '/admin/settings', 'Settings'],
    ];
    for (const [name, path, heading] of screens) {
      await gotoSettled(page, path);
      await expect(page.getByRole('heading', { name: heading, level: 1 })).toBeVisible();
      await checkA11y(page, name);
    }

    // Rule editor: a new rule in RW-INPUT, then discard the draft.
    await ensureRwInput(page);
    await gotoSettled(page, '/ruleset/filter/RW-INPUT/rules/new');
    await expect(page.getByRole('button', { name: 'Save to draft' })).toBeVisible();
    await checkA11y(page, 'rule editor');
  } finally {
    await discardDraftIfAny(page).catch(() => undefined);
  }
});
