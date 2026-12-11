import { test } from 'node:test';
import assert from 'node:assert/strict';
import { totp, freshTotp } from './totp.ts';

// RFC 6238 Appendix B, SHA-1, secret "12345678901234567890".
const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('RFC 6238 vectors, 8 digits', () => {
  assert.equal(totp(SECRET, 59_000, 8), '94287082');
  assert.equal(totp(SECRET, 1_111_111_109_000, 8), '07081804');
  assert.equal(totp(SECRET, 1_234_567_890_000, 8), '89005924');
});

test('6 digits by default', () => {
  assert.equal(totp(SECRET, 59_000), '287082');
});

test('freshTotp returns the current code when it was not used before', async () => {
  const now = () => 59_000;
  assert.equal(await freshTotp(SECRET, undefined, { now }), '287082');
  assert.equal(await freshTotp(SECRET, '000000', { now }), '287082');
});

test('freshTotp waits for the next step when the code was already used', async () => {
  let t = 59_000;
  const slept: number[] = [];
  const clock = {
    now: () => t,
    sleep: async (ms: number) => {
      slept.push(ms);
      t += ms;
    },
  };
  const code = await freshTotp(SECRET, '287082', clock);
  assert.notEqual(code, '287082');
  assert.equal(code, totp(SECRET, 60_000));
  assert.deepEqual(slept.length > 0, true);
});
