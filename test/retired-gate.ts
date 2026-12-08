import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { test } from 'node:test';

const root = resolve(import.meta.dirname, '..');
const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i;

function markdownUnder(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return path === join(root, 'docs', 'design') ? [] : markdownUnder(path);
    return entry.name.endsWith('.md') && !/^CHANGELOG/i.test(entry.name) ? [path] : [];
  });
}

const files = [
  ...['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md'].map(name => join(root, name)).filter(existsSync),
  ...(existsSync(join(root, 'docs')) ? markdownUnder(join(root, 'docs')) : []),
];
const offenders = files.flatMap(file => readFileSync(file, 'utf8').split('\n')
  .flatMap((line, index) => gateName.test(line) ? [`${relative(root, file)}:${index + 1}`] : []));
if (existsSync(join(root, '.no-mistakes.yaml'))) offenders.push('.no-mistakes.yaml');

assert.deepEqual(offenders, [], `retired gate still described or configured at: ${offenders.join(', ')}`);
console.log('retired-gate: ok');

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

test('readme documents the precheck install step that check runs first', () => {
  const readme = readFileSync(resolve(root, 'README.md'), 'utf8');
  assert.match(readme, /precheck/);
  assert.match(readme, /npm ci --offline/);
});

test('guard does not pin readme gate wording to a literal phrase', () => {
  const source = readFileSync(import.meta.filename, 'utf8');
  assert.doesNotMatch(source, /includes\(['"]merge gate/);
});
