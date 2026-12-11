import { expect, test } from '@playwright/test';
import {
  cleanupAfterEach,
  liveChainOrEmpty,
  removeRwInputViaUi,
  revertToBootstrap,
  rwInputLeftover,
} from '../lib/draft.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(cleanupAfterEach);

test('revert to the bootstrap version', async ({ page }) => {
  await login(page, loadCreds());
  expect(liveChainOrEmpty('RW-INPUT'), 'u1 did not leave its 192.0.2.10 rule in RW-INPUT').toContain('192.0.2.10');

  await revertToBootstrap(page);

  // The ruleset must equal the baseline from before the specs; remove any leftover through the UI.
  const leftover = rwInputLeftover();
  expect.soft(leftover, 'revert to bootstrap left RW-INPUT or its hook behind').toBe(false);
  if (leftover) {
    await removeRwInputViaUi(page);
  }
  expect(rwInputLeftover()).toBe(false);
  expect(liveChainOrEmpty('RW-INPUT')).not.toContain('192.0.2.10');
});
