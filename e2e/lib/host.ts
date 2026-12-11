import { execFileSync } from 'node:child_process';

/**
 * What the environment must hold before the suite may touch the host firewall. CI and
 * RW_E2E_HOST_OK are set by the e2e job; GitHub sets GITHUB_ACTIONS and RUNNER_ENVIRONMENT on
 * every job, and RUNNER_ENVIRONMENT is github-hosted only on a runner GitHub provides.
 */
const required = {
  CI: 'true',
  RW_E2E_HOST_OK: '1',
  GITHUB_ACTIONS: 'true',
  RUNNER_ENVIRONMENT: 'github-hosted',
} as const;

/**
 * The e2e suite changes the host firewall. It runs only on a disposable GitHub-hosted runner
 * that opted in explicitly. Never run it on a developer machine or a self-hosted runner.
 */
export function assertRunnerHost(): void {
  const wrong = Object.entries(required)
    .filter(([k, v]) => process.env[k] !== v)
    .map(([k, v]) => `${k}=${v}`);
  if (wrong.length > 0) {
    throw new Error(
      'refusing to touch the host firewall: this is not a disposable GitHub-hosted runner ' +
        `(needs ${wrong.join(', ')})`,
    );
  }
}

type Run = (file: string, args: string[], options: { encoding: 'utf8' }) => string;

/** Live `iptables -t <table> -S <chain>` output. Fixed argv, no shell. */
export function liveChain(table: string, chain: string, run: Run = execFileSync as Run): string {
  assertRunnerHost();
  return run('sudo', ['iptables', '-t', table, '-S', chain], { encoding: 'utf8' });
}
