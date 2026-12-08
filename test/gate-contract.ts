import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';

const root = resolve(import.meta.dirname, '..');

test('readme merge gate line names the check command and independent review', () => {
  const line = readFileSync(resolve(root, 'README.md'), 'utf8').split('\n').find(candidate => candidate.includes('merge gate'));
  assert.ok(line, 'README.md has no merge gate line');
  assert.match(line, /npm run check/);
  assert.match(line, /independent review/);
});

test('check script installs dependencies offline before linting and testing', () => {
  const scripts = (JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8')) as { scripts: Record<string, string> }).scripts;
  assert.equal(scripts.precheck, 'npm ci --offline');
  assert.equal(scripts.check, 'npm run lint && npm test');
});
