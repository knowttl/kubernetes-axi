import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, posix, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const tests = readdirSync(join(root, 'test'), { recursive: true, encoding: 'utf8' })
  .filter(file => /\.(ts|py)$/.test(file)).map(file => `test/${file.replaceAll('\\', '/')}`);
const reached = new Set(['test/suite-complete.ts', ...process.argv.slice(2)]);
for (const path of reached) {
  const source = readFileSync(join(root, path), 'utf8');
  if (path.endsWith('.py')) {
    for (const match of source.matchAll(/^(?:import|from) (\w+)/gm)) {
      const target = `test/${match[1]}.py`;
      if (tests.includes(target)) reached.add(target);
    }
  } else if (path.startsWith('test/')) {
    // Helpers run as subprocesses as well as through static and dynamic imports.
    for (const match of source.matchAll(/['"]([\w./-]+\.ts)['"]/g)) {
      const file = match[1]!;
      const target = file.startsWith('test/') ? file : posix.join(posix.dirname(path), file);
      if (tests.includes(target)) reached.add(target);
    }
  }
}

const orphans = tests.filter(path => path !== 'test/b12.ts' && !reached.has(path)); // B1.2 requires an opt-in hosted checkout.
assert.deepEqual(orphans, [], `test files no job runs: ${orphans.join(', ')}`);

const nodeModifier = /\b(?:test|it|describe|suite|t)\s*\.\s*(?:skip|only|todo)\s*\(|[{,]\s*['"]?(?:skip|only|todo)['"]?\s*:\s*(?!\s*false\b)/;
const pythonModifier = /@(?:unittest\.)?(?:skip(?:If|Unless)?|expectedFailure)\b|\b(?:skipTest|SkipTest)\s*\(/;
const modified = tests.filter(path => (path.endsWith('.py') ? pythonModifier : nodeModifier).test(readFileSync(join(root, path), 'utf8')));
assert.deepEqual(modified, [], `skipped or focused tests in: ${modified.join(', ')}`);
console.log('suite-complete: ok');
