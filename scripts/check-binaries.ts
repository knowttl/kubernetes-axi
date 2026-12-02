import { readFileSync, chmodSync, mkdirSync, writeFileSync, renameSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { join } from 'node:path';

const root = new URL('../', import.meta.url);
const pins = JSON.parse(readFileSync(new URL('kubectl-pins.json', root), 'utf8')) as {
  binaries: Record<string, { file: string; url: string; sha256: string }>;
};
const cacheDirectory = join(process.env.XDG_CACHE_HOME || join(homedir(), '.cache'), 'kubernetes-axi', 'kubectl');
const digestOf = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');
const readIfPresent = (path: string | URL): Buffer | undefined => {
  try { return readFileSync(path); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    return undefined;
  }
};
const store = (target: string, bytes: Buffer): void => {
  mkdirSync(cacheDirectory, { recursive: true });
  writeFileSync(`${target}.${process.pid}.partial`, bytes, { mode: 0o755 });
  renameSync(`${target}.${process.pid}.partial`, target);
};
for (const pin of Object.values(pins.binaries)) {
  const path = new URL(`vendor/${pin.file}`, root);
  const cached = join(cacheDirectory, pin.sha256);
  let bytes = readIfPresent(path);
  const missing = bytes === undefined;
  if (bytes !== undefined && digestOf(bytes) !== pin.sha256) throw new Error(`Pinned binary digest mismatch: ${pin.file}`);
  const cachedBytes = readIfPresent(cached);
  if (cachedBytes !== undefined && digestOf(cachedBytes) !== pin.sha256) throw new Error(`Cached pinned binary digest mismatch: ${pin.file}; remove ${cached} and retry`);
  bytes ??= cachedBytes;
  if (bytes === undefined) {
    const response = await fetch(pin.url, { signal: AbortSignal.timeout(120_000) });
    if (!response.ok) throw new Error(`Pinned binary download failed: ${pin.file} (HTTP ${response.status})`);
    bytes = Buffer.from(await response.arrayBuffer());
    if (digestOf(bytes) !== pin.sha256) throw new Error(`Pinned binary digest mismatch: ${pin.file}`);
  }
  if (cachedBytes === undefined) store(cached, bytes);
  if (missing) {
    mkdirSync(new URL('vendor/', root), { recursive: true });
    writeFileSync(path, bytes, { mode: 0o755 });
  }
  if (process.platform !== 'win32') chmodSync(path, 0o755);
}
