import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { assertRunnerHost, liveChain } from './host.ts';
import globalSetup from './global-setup.ts';

// Every variable the guard requires, with the value a GitHub-hosted e2e job has.
const runner = {
  CI: 'true',
  RW_E2E_HOST_OK: '1',
  GITHUB_ACTIONS: 'true',
  RUNNER_ENVIRONMENT: 'github-hosted',
} as const;
type Key = keyof typeof runner;
const keys = Object.keys(runner) as Key[];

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

function stub() {
  const calls: unknown[][] = [];
  const run = ((...args: unknown[]) => {
    calls.push(args);
    return '-P INPUT ACCEPT\n';
  }) as never;
  return { calls, run };
}

for (const k of keys) {
  test(`refuses when ${k} is unset, without spawning`, () => {
    onRunner();
    delete process.env[k];
    const s = stub();
    assert.throws(() => liveChain('filter', 'INPUT', s.run), new RegExp(`runner.*${k}`, 's'));
    assert.equal(s.calls.length, 0);
    assert.throws(() => assertRunnerHost(), new RegExp(k));
    assert.throws(() => globalSetup(), new RegExp(k));
  });
}

for (const [k, wrong] of [
  ['CI', '1'],
  ['RW_E2E_HOST_OK', 'true'],
  ['GITHUB_ACTIONS', 'false'],
  ['RUNNER_ENVIRONMENT', 'self-hosted'],
] as const) {
  test(`refuses when ${k}=${wrong}`, () => {
    onRunner();
    process.env[k] = wrong;
    assert.throws(() => assertRunnerHost(), new RegExp(k));
    assert.throws(() => globalSetup(), new RegExp(k));
  });
}

test('refuses with every variable unset, naming all of them', () => {
  for (const k of keys) delete process.env[k];
  assert.throws(() => globalSetup(), (err: Error) => keys.every((k) => err.message.includes(k)));
});

test('global setup passes on a GitHub-hosted runner that opted in', () => {
  onRunner();
  assert.doesNotThrow(() => globalSetup());
});

test('runs sudo iptables with a fixed argv on a runner', () => {
  onRunner();
  const s = stub();
  assert.equal(liveChain('filter', 'INPUT', s.run), '-P INPUT ACCEPT\n');
  assert.deepEqual(s.calls[0].slice(0, 2), ['sudo', ['iptables', '-t', 'filter', '-S', 'INPUT']]);
});
