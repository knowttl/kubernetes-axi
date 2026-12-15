import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const [prefix, archive, ...flags] = process.argv.slice(2);
if (!prefix || !archive) throw new Error('usage: node scripts/install-package.ts <prefix> <archive> [npm flags]');

// Reuse the locked runtime graph so npm needs only cached tarballs, not registry metadata.
const lock = JSON.parse(readFileSync(join(import.meta.dirname, '../package-lock.json'), 'utf8')) as {
  lockfileVersion: number;
  packages: { '': { name: string; version: string; dependencies: Record<string, string>; bin: Record<string, string> } }
    & Record<string, { dev?: boolean }>;
};
const { '': { name, version, dependencies, bin }, ...entries } = lock.packages;
const resolved = `file:${resolve(archive)}`;
const consumer = { name: 'package-consumer', version: '0.0.0', private: true, dependencies: { [name]: resolved } };
const packages = {
  '': consumer,
  ...Object.fromEntries(Object.entries(entries).filter(([, entry]) => !entry.dev)),
  [`node_modules/${name}`]: { version, resolved, dependencies, bin },
};

mkdirSync(prefix, { recursive: true });
writeFileSync(join(prefix, 'package.json'), JSON.stringify(consumer));
writeFileSync(join(prefix, 'package-lock.json'), JSON.stringify({
  name: consumer.name, version: consumer.version, lockfileVersion: lock.lockfileVersion, requires: true, packages,
}));
execFileSync('npm', ['ci', '--offline', '--no-audit', '--no-fund', ...flags], { cwd: prefix, stdio: 'inherit' });
