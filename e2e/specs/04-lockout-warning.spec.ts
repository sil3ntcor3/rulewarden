import { expect, test } from '@playwright/test';
import { checkA11y } from '../lib/a11y.js';
import { addRule, discardDraftIfAny, ensureRwInput } from '../lib/draft.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(async ({ page }) => {
  await discardDraftIfAny(page);
});

// This spec never applies: dropping 22/tcp on the CI runner would cut off its SSH.
test('dropping SSH needs the typed phrase', async ({ page }) => {
  await login(page, loadCreds());

  await ensureRwInput(page);
  await addRule(page, 'RW-INPUT', { proto: 'tcp', dport: '22', target: 'DROP' });

  await page.goto('/draft');
  await expect(page.getByRole('heading', { name: 'Lockout analysis' })).toBeVisible();
  await expect(page.getByText(/This change may lock you out/)).toBeVisible();

  const apply = page.getByRole('button', { name: 'Apply with rollback timer' });
  const phraseField = page.getByLabel(/^Type .* to continue$/);
  const phrase = (await page.locator('label[for="phrase"] code').innerText()).trim();
  expect(phrase).not.toBe('');

  // With an empty or wrong phrase the button stays disabled, so the form cannot be submitted.
  await expect(apply).toBeDisabled();
  await phraseField.fill('not the phrase');
  await expect(apply).toBeDisabled();
  await expect(page).toHaveURL(/\/draft$/);

  // The exact phrase enables it. Clear it again: this spec never applies.
  await phraseField.fill(phrase);
  await expect(apply).toBeEnabled();
  await phraseField.fill('');
  await expect(apply).toBeDisabled();

  await checkA11y(page, 'draft review with lockout panel');
});
