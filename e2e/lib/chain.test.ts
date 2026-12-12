import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { chainExists, isNoChainError } from './host.ts';

const runner = {
  CI: 'true',
  RW_E2E_HOST_OK: '1',
  GITHUB_ACTIONS: 'true',
  RUNNER_ENVIRONMENT: 'github-hosted',
} as const;
const keys = Object.keys(runner) as (keyof typeof runner)[];
const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
afterEach(() => {
  for (const k of keys) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});
function onRunner() {
  for (const k of keys) process.env[k] = runner[k];
}

/** An execFileSync failure as Node builds it: stderr on the error and in its message. */
function execError(stderr: string): Error {
  const err = new Error(`Command failed: sudo iptables -t filter -S RW-INPUT\n${stderr}`) as Error & {
    stderr: string;
    status: number;
  };
  err.stderr = stderr;
  err.status = 1;
  return err;
}

const throwing = (err: unknown) => (() => {
  throw err;
}) as never;

test('a missing chain is a no-chain error, other failures are not', () => {
  assert.equal(isNoChainError(execError('iptables: No chain/target/match by that name.\n')), true);
  assert.equal(isNoChainError(execError('sudo: a password is required\n')), false);
  assert.equal(isNoChainError(execError('Another app is currently holding the xtables lock.\n')), false);
  assert.equal(isNoChainError(new Error('spawnSync sudo ENOENT')), false);
  assert.equal(isNoChainError(undefined), false);
});

test('chainExists is true when iptables lists the chain', () => {
  onRunner();
  assert.equal(chainExists('RW-INPUT', (() => '-N RW-INPUT\n') as never), true);
});

test('chainExists is false only for "no chain"', () => {
  onRunner();
  assert.equal(chainExists('RW-INPUT', throwing(execError('iptables: No chain/target/match by that name.\n'))), false);
});

test('chainExists rethrows any other failure', () => {
  onRunner();
  assert.throws(() => chainExists('RW-INPUT', throwing(execError('sudo: a password is required\n'))), /password is required/);
  assert.throws(() => chainExists('RW-INPUT', throwing(new Error('spawnSync sudo ENOENT'))), /ENOENT/);
});

test('chainExists refuses off the runner without spawning', () => {
  for (const k of keys) delete process.env[k];
  let calls = 0;
  assert.throws(() => chainExists('RW-INPUT', (() => { calls++; return ''; }) as never), /refusing to touch the host firewall/);
  assert.equal(calls, 0);
});
