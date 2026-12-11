import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compose } from './compose.ts';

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

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

function stub() {
  const calls: unknown[][] = [];
  const run = ((...args: unknown[]) => {
    calls.push(args);
    return { status: 0, stdout: Buffer.from('ok'), stderr: '' };
  }) as never;
  return { calls, run };
}

test('refuses off a runner without spawning', () => {
  for (const k of keys) delete process.env[k];
  const s = stub();
  assert.throws(() => compose(['ps'], s.run), /refusing to touch the host firewall/);
  assert.equal(s.calls.length, 0);
});

test('runs docker compose with a fixed argv in the repo root on a runner', () => {
  for (const k of keys) process.env[k] = runner[k];
  const s = stub();
  const res = compose(['ps'], s.run);
  assert.deepEqual(s.calls, [['docker', ['compose', 'ps'], { cwd: repoRoot }]]);
  assert.equal(res.status, 0);
  assert.equal(res.stdout.toString(), 'ok');
});
