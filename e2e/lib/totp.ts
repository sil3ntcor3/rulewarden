import { createHmac } from 'node:crypto';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP_MS = 30_000;

function base32Decode(s: string): Buffer {
  const clean = s.replace(/=+$/, '').replace(/\s+/g, '').toUpperCase();
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`invalid base32 character: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** RFC 6238 TOTP: HMAC-SHA-1, 30 s step. */
export function totp(secretBase32: string, atMs: number = Date.now(), digits = 6): string {
  const counter = BigInt(Math.floor(atMs / STEP_MS));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter);
  const mac = createHmac('sha1', base32Decode(secretBase32)).update(msg).digest();
  const off = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export interface Clock {
  now: () => number;
  sleep: (ms: number) => Promise<void>;
}

const realClock: Clock = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
};

/**
 * Returns a code that differs from `lastUsed`, waiting for the next 30 s step when the
 * current code was already used (the server rejects a replayed code).
 */
export async function freshTotp(
  secretBase32: string,
  lastUsed?: string,
  clock: Partial<Clock> = {},
): Promise<string> {
  const { now, sleep } = { ...realClock, ...clock };
  for (;;) {
    const t = now();
    const code = totp(secretBase32, t);
    if (code !== lastUsed) return code;
    await sleep(STEP_MS - (t % STEP_MS) + 50);
  }
}
