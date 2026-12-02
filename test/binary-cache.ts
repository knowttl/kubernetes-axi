import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const directory = mkdtempSync(join(tmpdir(), 'kubernetes-axi-binary-cache-'));
const bytes = Buffer.from('synthetic pinned kubectl');
const sha256 = createHash('sha256').update(bytes).digest('hex');
const cache = join(directory, 'cache');
const cached = join(cache, 'kubernetes-axi', 'kubectl', sha256);
const vendor = join(directory, 'vendor', 'kubectl-synthetic');
mkdirSync(join(directory, 'scripts'));
copyFileSync(join(root, 'scripts/check-binaries.ts'), join(directory, 'scripts/check-binaries.ts'));
writeFileSync(join(directory, 'kubectl-pins.json'), JSON.stringify({
  binaries: { synthetic: { file: 'kubectl-synthetic', url: 'http://127.0.0.1:9/unreachable', sha256 } },
}));
const seed = (content: Buffer): void => { mkdirSync(join(cached, '..'), { recursive: true }); writeFileSync(cached, content, { mode: 0o755 }); };
const build = (): { status: number | null; stderr: string } => {
  const result = spawnSync(process.execPath, [join(directory, 'scripts/check-binaries.ts')], {
    encoding: 'utf8', env: { ...process.env, XDG_CACHE_HOME: cache }, timeout: 20_000,
  });
  return { status: result.status, stderr: result.stderr };
};
try {
  const miss = build();
  assert.notEqual(miss.status, 0, 'an empty cache must fall back to the download');
  assert(!existsSync(vendor));

  seed(bytes);
  const hit = build();
  assert.equal(hit.status, 0, hit.stderr);
  assert.deepEqual(readFileSync(vendor), bytes);
  assert.equal(statSync(vendor).mode & 0o111, 0o111);

  rmSync(vendor);
  seed(Buffer.concat([bytes, Buffer.from('x')]));
  const tampered = build();
  assert.notEqual(tampered.status, 0, 'a cached file with a different digest must be rejected');
  assert.match(tampered.stderr, /Cached pinned binary digest mismatch: kubectl-synthetic/);
  assert(!existsSync(vendor));

  seed(bytes);
  assert.equal(build().status, 0);
  writeFileSync(vendor, Buffer.concat([bytes, Buffer.from('x')]));
  const damaged = build();
  assert.notEqual(damaged.status, 0, 'a vendored file with a different digest must be rejected');
  assert.match(damaged.stderr, /Pinned binary digest mismatch: kubectl-synthetic/);
  console.log('Pinned binary cache passed: miss falls back to download, hit installs offline, tampered cache and vendor files are rejected');
} finally {
  rmSync(directory, { recursive: true, force: true });
}
