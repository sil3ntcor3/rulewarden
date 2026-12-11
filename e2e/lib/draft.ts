import { expect, type Page, type TestInfo } from '@playwright/test';
import { assertRunnerHost, liveChain } from './host.js';

export interface RuleSpec {
  /** "all" or a protocol name from the Protocol list. */
  proto?: string;
  src?: string;
  dport?: string;
  target: string;
  jumpTo?: string;
  /** 1 = top; omitted = bottom. */
  position?: number;
}

/** Discards the signed-in user's draft if there is one. Safe to call when there is none. */
export async function discardDraftIfAny(page: Page): Promise<void> {
  await page.goto('/draft');
  const discard = page.getByRole('button', { name: 'Discard draft' }).first();
  if (await discard.isVisible()) {
    page.once('dialog', (d) => void d.accept());
    await discard.click();
    await expect(page.getByText(/Your draft is empty/)).toBeVisible();
  }
}

/** Saves one rule to the draft through the rule editor. */
export async function addRule(page: Page, chain: string, rule: RuleSpec, table = 'filter'): Promise<void> {
  await page.goto(`/ruleset/${table}/${chain}/rules/new`);
  await page.getByLabel('Protocol').selectOption({ label: rule.proto ?? 'all' });
  if (rule.src) await page.getByLabel('Source', { exact: true }).fill(rule.src);
  if (rule.dport) await page.getByLabel('Destination port(s)').fill(rule.dport);
  await page.getByLabel('Target', { exact: true }).selectOption(rule.target);
  if (rule.jumpTo) await page.getByLabel('Jump to chain').selectOption(rule.jumpTo);
  if (rule.position) await page.getByLabel('Position (1 = top, empty = bottom)').fill(String(rule.position));
  await page.getByRole('button', { name: 'Save to draft' }).click();
  await expect(page.getByText(/Saved to your draft/)).toBeVisible();
}

/**
 * Makes sure the draft (or the live ruleset) has the RW-INPUT chain and the INPUT hook that
 * jumps to it, creating whichever is missing in the draft.
 */
export async function ensureRwInput(page: Page): Promise<void> {
  const resp = await page.goto('/ruleset/filter/RW-INPUT');
  if (resp?.status() === 404) {
    await page.goto('/ruleset/filter/INPUT');
    await page.getByLabel('New chain').fill('RW-INPUT');
    await page.getByRole('button', { name: 'Create in draft' }).click();
    await expect(page.getByRole('heading', { name: 'filter / RW-INPUT' })).toBeVisible();
  }
  await page.goto('/ruleset/filter/INPUT');
  if ((await page.getByRole('link', { name: '→ RW-INPUT' }).count()) === 0) {
    await addRule(page, 'INPUT', { target: 'JUMP', jumpTo: 'RW-INPUT', position: 1 });
  }
}

/** Rolls back an apply that is still pending, so a failed test cannot block the next spec. */
export async function rollbackIfPending(page: Page): Promise<void> {
  await page.goto('/apply');
  const rollback = page.getByRole('button', { name: 'Roll back now' });
  if (await rollback.isVisible()) {
    await rollback.click();
    await expect(page.getByText(/The change was rolled back/)).toBeVisible({ timeout: 45_000 });
  }
}

/** Shared afterEach for every spec: roll back a pending apply, then discard the draft. */
export async function cleanupAfterEach({ page }: { page: Page }, _info?: TestInfo): Promise<void> {
  try {
    await rollbackIfPending(page);
  } finally {
    await discardDraftIfAny(page);
  }
}

/** Applies the current draft with a rollback timer and waits for the pending page. */
export async function applyDraft(page: Page, opts: { comment: string; timer: number }): Promise<void> {
  await page.goto('/draft');
  await page.getByLabel('Comment').fill(opts.comment);
  await page.getByLabel('Roll back automatically after (seconds)').fill(String(opts.timer));
  const apply = page.getByRole('button', { name: 'Apply with rollback timer' });
  try {
    await expect(apply).toBeEnabled({ timeout: 15_000 });
  } catch {
    // Name the reason in the failure instead of timing out on a disabled button.
    const alerts = [...(await page.getByRole('alert').allInnerTexts()), ...(await page.getByRole('status').allInnerTexts())];
    const main = (await page.locator('main').innerText()).slice(0, 4000);
    throw new Error(`Apply is disabled on /draft.\nAlerts and status banners:\n${alerts.join('\n---\n')}\nPage text:\n${main}`);
  }
  await apply.click();
  await expect(page).toHaveURL(/\/apply$/);
  await expect(page.getByRole('button', { name: 'Confirm: keep the change' })).toBeVisible();
}

/** Confirms the pending apply and returns the new version's id. */
export async function confirmApply(page: Page): Promise<number> {
  await page.getByRole('button', { name: 'Confirm: keep the change' }).click();
  const note = page.getByText(/Confirmed\. The change is now live and recorded as version v\d+/);
  await expect(note).toBeVisible();
  const m = /version v(\d+)/.exec(await note.innerText());
  if (!m) throw new Error('no version id in the confirmation note');
  return Number(m[1]);
}

/** Opens the bootstrap version in History and applies its revert draft (timer 60, confirmed). */
export async function revertToBootstrap(page: Page): Promise<void> {
  await page.goto('/history');
  await page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: 'bootstrap', exact: true }) })
    .getByRole('link', { name: /^v\d+$/ })
    .first()
    .click();
  await page.getByLabel('Replace my current draft if I have one').check();
  await page.getByRole('button', { name: 'Prepare revert draft' }).click();
  await expect(page.getByText(/This draft restores/)).toBeVisible();
  await applyDraft(page, { comment: 'e2e revert to first version', timer: 60 });
  await confirmApply(page);
}

export function chainExists(chain: string): boolean {
  assertRunnerHost();
  try {
    liveChain('filter', chain);
    return true;
  } catch {
    return false;
  }
}

/** Live `-S` text of a chain, or '' when the chain does not exist. */
export function liveChainOrEmpty(chain: string, table = 'filter'): string {
  return chainExists(chain) ? liveChain(table, chain) : '';
}

/** True while the live ruleset still has RW-INPUT or the INPUT hook to it. */
export function rwInputLeftover(): boolean {
  return chainExists('RW-INPUT') || liveChain('filter', 'INPUT').includes('-j RW-INPUT');
}

/** Removes the INPUT hook and the RW-INPUT chain through the UI (draft, apply, confirm). */
export async function removeRwInputViaUi(page: Page): Promise<void> {
  await page.goto('/ruleset/filter/INPUT');
  const hook = page.getByRole('row').filter({ has: page.getByRole('link', { name: '→ RW-INPUT' }) });
  if ((await hook.count()) > 0) {
    await hook.first().locator('summary').click();
    page.once('dialog', (d) => void d.accept());
    await hook.first().getByRole('button', { name: 'Delete' }).click();
    await expect(page.getByText(/will be deleted when you apply/)).toBeVisible();
  }
  if (chainExists('RW-INPUT')) {
    await page.goto('/ruleset/filter/RW-INPUT');
    page.once('dialog', (d) => void d.accept());
    await page.getByRole('button', { name: 'Delete chain' }).click();
    await expect(page.getByText(/will be deleted when you apply/)).toBeVisible();
  }
  await applyDraft(page, { comment: 'e2e remove RW-INPUT', timer: 60 });
  await confirmApply(page);
}
