import { execFileSync } from 'node:child_process';

/**
 * The e2e suite changes the host firewall. It runs only on a disposable CI runner that
 * opted in explicitly. Never run it on a developer machine.
 */
export function assertRunnerHost(): void {
  if (process.env.CI !== 'true' || process.env.RW_E2E_HOST_OK !== '1') {
    throw new Error(
      'refusing to touch the host firewall: this is not a disposable CI runner ' +
        '(needs CI=true and RW_E2E_HOST_OK=1)',
    );
  }
}

type Run = (file: string, args: string[], options: { encoding: 'utf8' }) => string;

/** Live `iptables -t <table> -S <chain>` output. Fixed argv, no shell. */
export function liveChain(table: string, chain: string, run: Run = execFileSync as Run): string {
  assertRunnerHost();
  return run('sudo', ['iptables', '-t', table, '-S', chain], { encoding: 'utf8' });
}
