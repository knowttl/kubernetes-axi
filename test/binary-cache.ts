import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const directory = mkdtempSync(join(tmpdir(), 'kubernetes-axi-binary-cache-'));
const bytes = Buffer.from('synthetic pinned kubectl');
const sha256 = createHash('sha256').update(bytes).digest('hex');
const cache = join(directory, 'cache');
const cached = join(cache, 'kubernetes-axi', 'kubectl', sha256);
const vendor = join(directory, 'vendor', 'kubectl-synthetic');
let served = bytes;
let requests = 0;
const server = createServer((_request, response) => { requests++; response.end(served); });
await new Promise<void>(done => server.listen(0, '127.0.0.1', done));
const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/kubectl`;
mkdirSync(join(directory, 'scripts'));
copyFileSync(join(root, 'scripts/check-binaries.ts'), join(directory, 'scripts/check-binaries.ts'));
writeFileSync(join(directory, 'kubectl-pins.json'), JSON.stringify({ binaries: { synthetic: { file: 'kubectl-synthetic', url, sha256 } } }));
const seed = (content: Buffer): void => { mkdirSync(join(cached, '..'), { recursive: true }); writeFileSync(cached, content, { mode: 0o755 }); };
const build = (): Promise<{ status: number; stderr: string }> => new Promise(done => {
  execFile(process.execPath, [join(directory, 'scripts/check-binaries.ts')], {
    encoding: 'utf8', env: { ...process.env, XDG_CACHE_HOME: cache }, timeout: 20_000,
  }, (error, _stdout, stderr) => done({ status: error ? (typeof error.code === 'number' ? error.code : 1) : 0, stderr }));
});
const tampered = Buffer.concat([bytes, Buffer.from('x')]);
try {
  served = tampered;
  const forged = await build();
  assert.notEqual(forged.status, 0, 'a download with a different digest must be rejected');
  assert.match(forged.stderr, /Pinned binary digest mismatch: kubectl-synthetic/);
  assert.equal(requests, 1, 'an empty cache must reach the download');
  assert(!existsSync(vendor));
  assert(!existsSync(cached));

  served = bytes;
  const miss = await build();
  assert.equal(miss.status, 0, miss.stderr);
  assert.equal(requests, 2, 'an empty cache must download once');
  assert.deepEqual(readFileSync(vendor), bytes);
  assert.deepEqual(readFileSync(cached), bytes);

  rmSync(vendor);
  const hit = await build();
  assert.equal(hit.status, 0, hit.stderr);
  assert.equal(requests, 2, 'a cache hit must not download');
  assert.deepEqual(readFileSync(vendor), bytes);
  assert.equal(statSync(vendor).mode & 0o111, 0o111);

  rmSync(cached);
  const preseeded = await build();
  assert.equal(preseeded.status, 0, preseeded.stderr);
  assert.equal(requests, 2, 'a verified vendored binary must not download');
  assert(existsSync(cached), 'a verified vendored binary must populate an empty cache');
  assert.deepEqual(readFileSync(cached), bytes);

  rmSync(vendor);
  seed(tampered);
  const badCache = await build();
  assert.notEqual(badCache.status, 0, 'a cached file with a different digest must be rejected');
  assert.match(badCache.stderr, /Cached pinned binary digest mismatch: kubectl-synthetic/);
  assert.equal(requests, 2, 'a tampered cache must not fall back to the download');
  assert(!existsSync(vendor));

  seed(bytes);
  writeFileSync(vendor, tampered);
  const badVendor = await build();
  assert.notEqual(badVendor.status, 0, 'a vendored file with a different digest must be rejected');
  assert.match(badVendor.stderr, /Pinned binary digest mismatch: kubectl-synthetic/);
  console.log('Pinned binary cache passed: miss downloads once and fills the cache, hit and vendored binaries install offline, tampered downloads, cache and vendor files are rejected');
} finally {
  server.close();
  rmSync(directory, { recursive: true, force: true });
}
