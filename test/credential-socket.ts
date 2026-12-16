import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { nativeConfig } from '../dist/native.js';
import { Redactor } from '../dist/redaction.js';

const execute = promisify(execFile);
const root = resolve(import.meta.dirname, '..');
const binary = join(root, 'vendor/kubectl-linux-amd64');
const sunPathLimit = 107;
// Unique per run so concurrent test processes never share or delete each other's directories.
const scratch = mkdtempSync(join(tmpdir(), 'archon-task-00000000-0000-0000-0000-000000000000-'));

const open: Array<() => Promise<void>> = [];

const acquire = async (directory: string): Promise<{ socketPath: string; close: () => Promise<void> }> => {
  mkdirSync(directory, { mode: 0o700 });
  const config = join(directory, 'kubeconfig');
  writeFileSync(config, JSON.stringify({
    apiVersion: 'v1', kind: 'Config', 'current-context': 'synthetic',
    clusters: [{ name: 'synthetic', cluster: { server: 'https://cluster.invalid', 'certificate-authority-data': Buffer.from('synthetic-ca').toString('base64') } }],
    users: [{ name: 'synthetic', user: { exec: { apiVersion: 'client.authentication.k8s.io/v1', command: process.execPath, args: [join(root, 'test/credential-helper.ts')], interactiveMode: 'Never', provideClusterInfo: true,
      env: [{ name: 'SYNTHETIC_HELPER_COUNTER', value: join(directory, 'helper-count') }] } } }],
    contexts: [{ name: 'synthetic', context: { cluster: 'synthetic', user: 'synthetic' } }],
  }), { mode: 0o600 });
  const loaded = await nativeConfig(binary, config, undefined, directory, true, new Redactor(), AbortSignal.timeout(30_000), false);
  const [shim, socketPath] = ((loaded.config as any).users[0].user.exec as { args: string[] }).args.slice(-2) as [string, string];
  assert(shim.endsWith('exec-shim.js'));
  let closing: Promise<void> | undefined;
  const close = (): Promise<void> => closing ??= loaded.close();
  open.push(close);
  return { socketPath, close };
};

// The helper server lives in this process, so the shim must not block the event loop.
const roundTrip = async (socketPath: string): Promise<void> => {
  const info = { apiVersion: 'client.authentication.k8s.io/v1', kind: 'ExecCredential', spec: { cluster: { server: 'https://cluster.invalid' }, interactive: false } };
  const { stdout } = await execute(process.execPath, [join(root, 'dist/exec-shim.js'), socketPath], { env: { ...process.env, KUBERNETES_EXEC_INFO: JSON.stringify(info) } });
  assert.equal(JSON.parse(stdout).status.token, 'synthetic-helper-first&+/=');
};

test('credential-socket stays under the AF_UNIX limit with a long TMPDIR', async () => {
  try {
    const long = join(scratch, `kubernetes-axi-${randomUUID()}`);
    assert(Buffer.byteLength(join(long, 'exec.sock')) > sunPathLimit, 'Fixture must exceed the AF_UNIX path limit');
    const relocated = await acquire(long);
    const neighbour = await acquire(join(scratch, `kubernetes-axi-${randomUUID()}`)); // a concurrent helper must not read as a leak
    assert(Buffer.byteLength(relocated.socketPath) < sunPathLimit - 7, `Socket path stays well under the AF_UNIX limit: ${relocated.socketPath}`);
    assert.equal(statSync(dirname(relocated.socketPath)).mode & 0o777, 0o700);
    assert.equal(statSync(relocated.socketPath).mode & 0o777, 0o600);
    await roundTrip(relocated.socketPath);
    const relocatedDirectory = dirname(relocated.socketPath);
    await relocated.close();
    assert(!existsSync(relocatedDirectory), 'Relocated socket directory must not leak');
    assert(existsSync(neighbour.socketPath), 'Closing one helper must leave a concurrent helper untouched');
    const neighbourDirectory = dirname(neighbour.socketPath);
    await neighbour.close();
    assert(!existsSync(neighbourDirectory));

    const compact = join(mkdtempSync('/tmp/kt-'), 'call');
    const kept = await acquire(compact);
    assert.equal(kept.socketPath, join(compact, 'exec.sock'), 'Short paths stay beside the call scratch directory');
    await roundTrip(kept.socketPath);
    await kept.close();
    rmSync(dirname(compact), { recursive: true, force: true });
  } finally {
    await Promise.allSettled(open.map(close => close()));
    rmSync(scratch, { recursive: true, force: true });
  }
});
