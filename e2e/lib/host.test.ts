import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { assertRunnerHost, liveChain } from './host.ts';

const saved = { CI: process.env.CI, OK: process.env.RW_E2E_HOST_OK };
afterEach(() => {
  for (const [k, v] of [['CI', saved.CI], ['RW_E2E_HOST_OK', saved.OK]] as const) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

function stub() {
  const calls: unknown[][] = [];
  const run = ((...args: unknown[]) => {
    calls.push(args);
    return '-P INPUT ACCEPT\n';
  }) as never;
  return { calls, run };
}

test('refuses when CI is unset, without spawning', () => {
  delete process.env.CI;
  process.env.RW_E2E_HOST_OK = '1';
  const s = stub();
  assert.throws(() => liveChain('filter', 'INPUT', s.run), /runner/i);
  assert.equal(s.calls.length, 0);
});

test('refuses when CI=true but RW_E2E_HOST_OK is unset, without spawning', () => {
  process.env.CI = 'true';
  delete process.env.RW_E2E_HOST_OK;
  const s = stub();
  assert.throws(() => liveChain('filter', 'INPUT', s.run), /runner/i);
  assert.equal(s.calls.length, 0);
  assert.throws(() => assertRunnerHost());
});

test('runs sudo iptables with a fixed argv on a runner', () => {
  process.env.CI = 'true';
  process.env.RW_E2E_HOST_OK = '1';
  const s = stub();
  assert.equal(liveChain('filter', 'INPUT', s.run), '-P INPUT ACCEPT\n');
  assert.deepEqual(s.calls[0].slice(0, 2), ['sudo', ['iptables', '-t', 'filter', '-S', 'INPUT']]);
});
