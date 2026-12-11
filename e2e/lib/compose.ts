import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
// '.ts' (not '.js') so that `node --test` can load this file; Playwright accepts both.
import { assertRunnerHost } from './host.ts';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

export interface ComposeResult {
  status: number | null;
  stdout: Buffer;
  stderr: string;
}

export type SpawnLike = (file: string, args: string[], options: { cwd: string }) => ComposeResult;

const defaultRun: SpawnLike = (file, args, options) => {
  const r = spawnSync(file, args, { cwd: options.cwd });
  return { status: r.status, stdout: r.stdout ?? Buffer.alloc(0), stderr: (r.stderr ?? Buffer.alloc(0)).toString('utf8') };
};

/**
 * Runs `docker compose <args>` in the repository root and returns the exit status and output
 * without throwing on a non-zero exit. Fixed argv, no shell. Refuses off a disposable runner.
 */
export function compose(args: string[], run: SpawnLike = defaultRun): ComposeResult {
  assertRunnerHost();
  return run('docker', ['compose', ...args], { cwd: repoRoot });
}
