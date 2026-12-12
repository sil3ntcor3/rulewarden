import { expect, test } from '@playwright/test';
import { installAdmin } from '../lib/install.js';

test('fresh install with setup token and TOTP', async ({ page }) => {
  await installAdmin(page);
  await expect(page.getByRole('link', { name: 'alice', exact: true })).toBeVisible();
});
