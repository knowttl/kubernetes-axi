import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { test } from 'node:test';

const root = resolve(import.meta.dirname, '..');
const gateName = /(?<![\w/-])no-mistakes(?![\w-])/i;

function markdownUnder(directory: string, repoRoot: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return path === join(repoRoot, 'docs', 'design') ? [] : markdownUnder(path, repoRoot);
    return /\.(md|markdown)$/i.test(entry.name) && !/^CHANGELOG(\.[^.]+)?$/i.test(entry.name) ? [path] : [];
  });
}

function findOffenders(repoRoot: string): string[] {
  const files = [
    ...['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md'].map(name => join(repoRoot, name)).filter(existsSync),
    ...(existsSync(join(repoRoot, 'docs')) ? markdownUnder(join(repoRoot, 'docs'), repoRoot) : []),
  ];
  const offenders = files.flatMap(file => readFileSync(file, 'utf8').split('\n')
    .flatMap((line, index) => gateName.test(line) ? [`${relative(repoRoot, file)}:${index + 1}`] : []));
  if (existsSync(join(repoRoot, '.no-mistakes.yaml'))) offenders.push('.no-mistakes.yaml');
  return offenders.sort();
}

const offenders = findOffenders(root);

assert.deepEqual(offenders, [], `retired gate still described or configured at: ${offenders.join(', ')}`);
console.log('retired-gate: ok');

test('check script installs dependencies offline before linting and testing', () => {
  const scripts = (JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8')) as { scripts: Record<string, string> }).scripts;
  assert.equal(scripts.precheck, 'npm ci --offline');
  assert.equal(scripts.check, 'npm run lint && npm test');
});

test('readme documents the offline install step that check runs first', () => {
  const readme = readFileSync(resolve(root, 'README.md'), 'utf8');
  assert.match(readme, /npm ci --offline/);
});

test('guard does not pin readme gate wording to a literal phrase', () => {
  const source = readFileSync(import.meta.filename, 'utf8');
  assert.doesNotMatch(source, /includes\(['"]merge gate/);
});

test('guard does not require the literal word precheck in the readme', () => {
  const source = readFileSync(import.meta.filename, 'utf8');
  assert.doesNotMatch(source, /match\(readme, \/precheck\//);
});

test('guard catches dotted gate names, all markdown extensions, and non-changelog files while keeping exclusions', () => {
  const fixtureRoot = mkdtempSync(join(tmpdir(), 'kubernetes-axi-retired-gate-'));
  const writeFixture = (relPath: string, content: string): void => {
    const target = join(fixtureRoot, relPath);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content, 'utf8');
  };
  try {
    writeFixture('README.md', [
      'Remove .no-mistakes.yaml from the repo.',
      'Allowed references: https://example.com/no-mistakes my-no-mistakes no-mistakes-v2',
    ].join('\n'));
    writeFixture('docs/UPPER.MD', 'Do not reintroduce no-mistakes.\n');
    writeFixture('docs/guide.markdown', 'Legacy .no-mistakes.yaml settings.\n');
    writeFixture('docs/UPPER.MARKDOWN', 'Still mentions NO-MISTAKES.\n');
    writeFixture('docs/CHANGELOG-notes.md', 'Mentions no-mistakes in notes.\n');
    writeFixture('docs/CHANGELOG.old.md', 'Mentions .no-mistakes.yaml in old changelog.\n');
    writeFixture('docs/CHANGELOG.md', 'Historical no-mistakes entry.\n');
    writeFixture('docs/changelog.MARKDOWN', 'Historical .no-mistakes.yaml entry.\n');
    writeFixture('docs/design/old.md', 'Archived no-mistakes design.\n');
    writeFixture('docs/design/nested/old.markdown', 'Archived .no-mistakes.yaml design.\n');
    writeFixture('docs/notes.txt', 'Plain text no-mistakes note.\n');
    writeFixture('.no-mistakes.yaml', 'enabled: true\n');

    assert.deepEqual(findOffenders(fixtureRoot), [
      '.no-mistakes.yaml',
      'README.md:1',
      'docs/CHANGELOG-notes.md:1',
      'docs/CHANGELOG.old.md:1',
      'docs/UPPER.MARKDOWN:1',
      'docs/UPPER.MD:1',
      'docs/guide.markdown:1',
    ]);
  } finally {
    rmSync(fixtureRoot, { recursive: true, force: true });
  }
});
