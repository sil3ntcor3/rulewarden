import { expect, test } from '@playwright/test';
import { compose } from '../lib/compose.js';
import { addRule, applyDraft, cleanupAfterEach, rollbackIfPending } from '../lib/draft.js';
import { loadCreds, login } from '../lib/session.js';

test.afterEach(cleanupAfterEach);

test('backup refuses while an apply is pending', async ({ page }) => {
  await login(page, loadCreds());
  await addRule(page, 'RW-INPUT', { src: '192.0.2.11/32', target: 'ACCEPT' });
  await applyDraft(page, { comment: 'upgrade pending apply', timer: 120 });

  const res = compose(['exec', '-T', 'web', 'rulewarden', 'backup']);
  expect(res.status).toBe(1);
  expect(res.stdout.length).toBe(0);
  expect(res.stderr).toMatch(/in progress/);

  await rollbackIfPending(page);
});
