import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

/** Runs axe on the current screen in light and dark themes and fails on any violation.
 * The page is left in the dark theme afterwards. */
export async function checkA11y(page: Page, screen: string): Promise<void> {
  const problems: string[] = [];
  for (const theme of ['light', 'dark']) {
    await page.evaluate((t) => localStorage.setItem('rw-theme', t), theme);
    await page.reload();
    const { violations } = await new AxeBuilder({ page }).withTags(TAGS).analyze();
    for (const v of violations) {
      for (const n of v.nodes) {
        problems.push(`[${screen}/${theme}] ${v.id} (${v.impact ?? 'n/a'}): ${n.target.join(' ')}`);
      }
    }
  }
  if (problems.length > 0) {
    throw new Error(`accessibility violations:\n${problems.join('\n')}`);
  }
}
