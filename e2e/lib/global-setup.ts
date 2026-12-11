import { assertRunnerHost } from './host.ts';

/**
 * Playwright global setup. It runs once, before any spec and before any browser starts, so
 * the whole suite refuses to run off a disposable GitHub-hosted runner, whatever specs are
 * selected and whatever is left in e2e/.auth.
 */
export default function globalSetup(): void {
  assertRunnerHost();
}
