import { expect, test } from '@playwright/test';
import {
  discardDraftIfAny,
  removeRwInputViaUi,
  revertToBootstrap,
  rwInputLeftover,
} from '../lib/draft.js';
import { liveChain } from '../lib/host.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(async ({ page }) => {
  await discardDraftIfAny(page);
});

test('revert to the bootstrap version', async ({ page }) => {
  await login(page, loadCreds());

  // Spec 02 left its rule in place.
  expect(liveChain('filter', 'RW-INPUT')).toContain('198.51.100.7');

  await revertToBootstrap(page);

  // The final ruleset must equal the baseline taken before any spec ran, so the revert must
  // also have removed the chain and hook that spec 02 created. If it did not, remove them
  // through the UI here.
  if (rwInputLeftover()) {
    await removeRwInputViaUi(page);
  }
  expect(rwInputLeftover()).toBe(false);
  expect(liveChain('filter', 'INPUT')).not.toContain('198.51.100.7');
});
