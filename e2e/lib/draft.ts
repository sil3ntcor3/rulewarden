import { expect, type Page, type Response, type TestInfo } from '@playwright/test';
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

/**
 * page.goto that tolerates a navigation already in flight, such as a form submission a failed
 * test left behind or an earlier goto that was itself interrupted.
 *
 * waitForLoadState('load') only covers a document that has committed: with a navigation still
 * pending it resolves at once on the old document. goto then fails with "is interrupted by
 * another navigation" when the pending one commits, and Chromium still commits the interrupted
 * goto later, which interrupts the next goto in turn. So after that error the other document has
 * committed: wait for its load and navigate again, at most three attempts. Once goto succeeds no
 * older navigation can commit over it.
 */
export async function gotoSettled(page: Page, url: string): Promise<Response | null> {
  for (let attempt = 1; ; attempt++) {
    await page.waitForLoadState('load').catch(() => undefined);
    try {
      return await page.goto(url);
    } catch (err) {
      if (attempt >= 3 || !/is interrupted by another navigation/.test(String(err))) throw err;
    }
  }
}

/**
 * Runs `submit` (a click or key press that submits a form or follows a link) and resolves once
 * the page it navigates to has fired its load event. Neither click nor keyboard.press waits for
 * that page, so without this the next step can read or navigate the old document while it is
 * being replaced. The current document's load is awaited first, so the load event awaited here
 * is the next document's and not a late one of the current page.
 */
export async function submitAndLoad(page: Page, submit: () => Promise<unknown>): Promise<void> {
  await page.waitForLoadState('load');
  const loaded = page.waitForEvent('load');
  try {
    await submit();
  } catch (err) {
    loaded.catch(() => undefined);
    throw err;
  }
  await loaded;
}

/** Accepts the next confirm() dialog; never throws if something else handled it first. */
function acceptNextDialog(page: Page): void {
  page.once('dialog', (d) => void d.accept().catch(() => undefined));
}

/** Discards the signed-in user's draft if there is one. Safe to call when there is none. */
export async function discardDraftIfAny(page: Page): Promise<void> {
  await gotoSettled(page, '/draft');
  const discard = page.getByRole('button', { name: 'Discard draft' }).first();
  if (await discard.isVisible()) {
    acceptNextDialog(page);
    await submitAndLoad(page, () => discard.click());
    await expect(page.getByText(/Your draft is empty/)).toBeVisible();
  }
}

/** Saves one rule to the draft through the rule editor. */
export async function addRule(page: Page, chain: string, rule: RuleSpec, table = 'filter'): Promise<void> {
  await gotoSettled(page, `/ruleset/${table}/${chain}/rules/new`);
  await page.getByLabel('Protocol').selectOption({ label: rule.proto ?? 'all' });
  if (rule.src) await page.getByLabel('Source', { exact: true }).fill(rule.src);
  if (rule.dport) await page.getByLabel('Destination port(s)').fill(rule.dport);
  await page.getByLabel('Target', { exact: true }).selectOption(rule.target);
  if (rule.jumpTo) await page.getByLabel('Jump to chain').selectOption(rule.jumpTo);
  if (rule.position) await page.getByLabel('Position (1 = top, empty = bottom)').fill(String(rule.position));
  await submitAndLoad(page, () => page.getByRole('button', { name: 'Save to draft' }).click());
  await expect(page.getByText(/Saved to your draft/)).toBeVisible();
}

/**
 * Makes sure the draft (or the live ruleset) has the RW-INPUT chain and the INPUT hook that
 * jumps to it, creating whichever is missing in the draft.
 */
export async function ensureRwInput(page: Page): Promise<void> {
  const resp = await gotoSettled(page, '/ruleset/filter/RW-INPUT');
  if (resp?.status() === 404) {
    await gotoSettled(page, '/ruleset/filter/INPUT');
    await page.getByLabel('New chain').fill('RW-INPUT');
    await submitAndLoad(page, () => page.getByRole('button', { name: 'Create in draft' }).click());
    await expect(page.getByRole('heading', { name: 'filter / RW-INPUT' })).toBeVisible();
  }
  await gotoSettled(page, '/ruleset/filter/INPUT');
  if ((await page.getByRole('link', { name: '→ RW-INPUT' }).count()) === 0) {
    await addRule(page, 'INPUT', { target: 'JUMP', jumpTo: 'RW-INPUT', position: 1 });
  }
}

/** Rolls back an apply that is still pending, so a failed test cannot block the next spec. */
export async function rollbackIfPending(page: Page): Promise<void> {
  await gotoSettled(page, '/apply');
  const rollback = page.getByRole('button', { name: 'Roll back now' });
  if (await rollback.isVisible()) {
    await submitAndLoad(page, () => rollback.click());
    await expect(page.getByText(/The change was rolled back/)).toBeVisible({ timeout: 45_000 });
  }
}

/**
 * Shared afterEach for every spec: roll back a pending apply, then discard the draft. Both steps
 * run even if the first fails; the first failure is rethrown so it is not masked by the second.
 */
export async function cleanupAfterEach({ page }: { page: Page }, _info?: TestInfo): Promise<void> {
  if (page.isClosed()) {
    console.error('page already closed (test timed out): skipping afterEach UI cleanup; the ruleset compare will flag any leftover');
    return;
  }
  let first: unknown;
  for (const step of [rollbackIfPending, discardDraftIfAny]) {
    try {
      await step(page);
    } catch (err) {
      first ??= err;
      console.error(`afterEach cleanup step ${step.name} failed:`, err);
    }
  }
  if (first !== undefined) throw first;
}

/** Applies the current draft with a rollback timer and waits for the pending page. */
export async function applyDraft(page: Page, opts: { comment: string; timer: number }): Promise<void> {
  await gotoSettled(page, '/draft');
  await page.getByLabel('Comment').fill(opts.comment);
  await page.getByLabel('Roll back automatically after (seconds)').fill(String(opts.timer));
  const apply = page.getByRole('button', { name: 'Apply with rollback timer' });
  try {
    await expect(apply).toBeEnabled({ timeout: 15_000 });
  } catch (err) {
    // Name the reason in the failure instead of timing out on a disabled button.
    const reason = err instanceof Error ? err.message : String(err);
    const alerts = [...(await page.getByRole('alert').allInnerTexts()), ...(await page.getByRole('status').allInnerTexts())];
    const main = (await page.locator('main').innerText()).slice(0, 4000);
    throw new Error(
      `Apply is disabled on /draft.\nWait error: ${reason}\nAlerts and status banners:\n${alerts.join('\n---\n')}\nPage text:\n${main}`,
    );
  }
  await submitAndLoad(page, () => apply.click());
  await expect(page).toHaveURL(/\/apply$/);
  await expect(page.getByRole('button', { name: 'Confirm: keep the change' })).toBeVisible();
}

/** Confirms the pending apply and returns the new version's id. */
export async function confirmApply(page: Page): Promise<number> {
  await submitAndLoad(page, () => page.getByRole('button', { name: 'Confirm: keep the change' }).click());
  const note = page.getByText(/Confirmed\. The change is now live and recorded as version v\d+/);
  await expect(note).toBeVisible();
  const m = /version v(\d+)/.exec(await note.innerText());
  if (!m) throw new Error('no version id in the confirmation note');
  return Number(m[1]);
}

/** Opens the bootstrap version in History and applies its revert draft (timer 60, confirmed). */
export async function revertToBootstrap(page: Page): Promise<void> {
  await gotoSettled(page, '/history');
  const bootstrap = page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: 'bootstrap', exact: true }) })
    .getByRole('link', { name: /^v\d+$/ })
    .first();
  await submitAndLoad(page, () => bootstrap.click());
  await page.getByLabel('Replace my current draft if I have one').check();
  await submitAndLoad(page, () => page.getByRole('button', { name: 'Prepare revert draft' }).click());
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
  await gotoSettled(page, '/ruleset/filter/INPUT');
  const hook = page.getByRole('row').filter({ has: page.getByRole('link', { name: '→ RW-INPUT' }) });
  if ((await hook.count()) > 0) {
    await hook.first().locator('summary').click();
    acceptNextDialog(page);
    await submitAndLoad(page, () => hook.first().getByRole('button', { name: 'Delete' }).click());
    await expect(page.getByText(/will be deleted when you apply/)).toBeVisible();
  }
  if (chainExists('RW-INPUT')) {
    await gotoSettled(page, '/ruleset/filter/RW-INPUT');
    acceptNextDialog(page);
    await submitAndLoad(page, () => page.getByRole('button', { name: 'Delete chain' }).click());
    await expect(page.getByText(/will be deleted when you apply/)).toBeVisible();
  }
  await applyDraft(page, { comment: 'e2e remove RW-INPUT', timer: 60 });
  await confirmApply(page);
}
