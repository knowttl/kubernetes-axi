import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

test('rejectsNodeContextModifiers', () => {
  const root = mkdtempSync(join(tmpdir(), 'suite-complete-'));
  try {
    mkdirSync(join(root, 'test'));
    symlinkSync(join(import.meta.dirname, '../node_modules'), join(root, 'node_modules'), 'dir');
    copyFileSync(join(import.meta.dirname, 'suite-complete.ts'), join(root, 'test/suite-complete.ts'));
    const check = (source: string) => {
      writeFileSync(join(root, 'test/example.ts'), "import { test } from 'node:test';\n" + source);
      return spawnSync(process.execPath, ['test/suite-complete.ts', 'test/example.ts'], { cwd: root, encoding: 'utf8' });
    };
    for (const source of [
      "test('example', context => { context.skip('not ready'); })",
      "test('example', ctx => { ctx['todo']('later'); })",
      "const scenario = test; scenario.only('example', () => {})",
    ]) {
      const result = check(source);
      assert.equal(result.status, 1, source);
      assert.match(result.stderr, /skipped or focused tests in: test\/example\.ts/);
    }
    const clean = check("test('context.skip() in a title', () => {})");
    assert.equal(clean.status, 0, clean.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
