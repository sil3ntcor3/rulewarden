import { expect, test } from '@playwright/test';
import {
  liveChainOrEmpty,
  cleanupAfterEach,
  removeRwInputViaUi,
  revertToBootstrap,
  rwInputLeftover,
} from '../lib/draft.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(cleanupAfterEach);

test('revert to the bootstrap version', async ({ page }) => {
  await login(page, loadCreds());

  // Spec 02 left its rule in place.
  expect(
    liveChainOrEmpty('RW-INPUT'),
    'spec 02 did not leave its 198.51.100.7 rule in RW-INPUT; 05 depends on it',
  ).toContain('198.51.100.7');

  await revertToBootstrap(page);

  // The final ruleset must equal the baseline taken before any spec ran, so the revert must
  // also have removed the chain and hook that spec 02 created. A leftover is a revert
  // regression: report it, but still remove them through the UI so the baseline compare and
  // the later specs see a clean ruleset.
  const leftover = rwInputLeftover();
  expect.soft(leftover, 'revert to bootstrap left RW-INPUT or its hook behind').toBe(false);
  if (leftover) {
    await removeRwInputViaUi(page);
  }
  expect(rwInputLeftover()).toBe(false);
  expect(liveChainOrEmpty('RW-INPUT')).not.toContain('198.51.100.7');
});
