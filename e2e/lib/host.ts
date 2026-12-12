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

export type Run = (file: string, args: string[], options: { encoding: 'utf8' }) => string;

/**
 * True when err is iptables saying the chain does not exist. Both backends print
 * "No chain/target/match by that name." for `-S` on a missing chain; execFileSync puts it in
 * the error's stderr and message.
 */
export function isNoChainError(err: unknown): boolean {
  const e = err as { stderr?: unknown; message?: unknown } | null;
  const text = `${String(e?.stderr ?? '')}\n${String(e?.message ?? '')}`;
  return /No chain\/target\/match by that name/.test(text);
}

/** Live `iptables -t <table> -S <chain>` output. Fixed argv, no shell. */
export function liveChain(table: string, chain: string, run: Run = execFileSync as Run): string {
  assertRunnerHost();
  return run('sudo', ['iptables', '-t', table, '-S', chain], { encoding: 'utf8' });
}

/**
 * True when the live filter table has the chain. Only iptables' "no such chain" answer means
 * false; any other failure (sudo, a missing binary, a lock timeout) is rethrown, so a broken
 * check can't pass as a missing chain.
 */
export function chainExists(chain: string, run?: Run): boolean {
  assertRunnerHost();
  try {
    liveChain('filter', chain, run);
    return true;
  } catch (err) {
    if (isNoChainError(err)) return false;
    throw err;
  }
}
