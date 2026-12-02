import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const script = join(root, 'scripts/test-selective.ts');

interface Plan {
  mode: 'empty' | 'docs-only' | 'selective' | 'full';
  reason: string;
  base: string;
  changedFiles: string[];
  jobs: string[];
  runBuild: boolean;
  runLint: boolean;
  useNetns: boolean;
}

const planFor = (files: string[], extraArgs: string[] = []): Plan => {
  const stdout = execFileSync(process.execPath, [script, '--plan', '--files', files.join(','), ...extraArgs], {
    cwd: root,
    encoding: 'utf8',
    timeout: 20_000,
  });
  return JSON.parse(stdout) as Plan;
};

const empty = planFor([]);
assert.equal(empty.mode, 'empty');
assert.deepEqual(empty.jobs, []);
assert.equal(empty.runLint, false);
assert.equal(empty.useNetns, false);

for (const docFile of ['README.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'evidence/local-check-speed.md', 'docs/notes.md']) {
  const plan = planFor([docFile]);
  assert.equal(plan.mode, 'docs-only', docFile);
  assert.deepEqual(plan.jobs, [], docFile);
  assert.equal(plan.runBuild, false, docFile);
  assert.equal(plan.runLint, false, docFile);
  assert.equal(plan.useNetns, false, docFile);
}

const docsOutput = execFileSync(process.execPath, [script, '--files', 'README.md'], {
  cwd: root,
  encoding: 'utf8',
  timeout: 20_000,
});
assert.match(docsOutput, /docs-only diff/);
assert.match(docsOutput, /skipping lint, tests and netns isolation/);

for (const generatedDoc of ['docs/hooks.md', 'skills/kubernetes-axi/SKILL.md']) {
  const plan = planFor([generatedDoc]);
  assert.equal(plan.mode, 'selective', generatedDoc);
  assert.deepEqual(plan.jobs, ['generate-metadata', 'package-contract'], generatedDoc);
  assert.equal(plan.useNetns, false, generatedDoc);
}

const fallbackCases = [
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'tsconfig.tools.json',
  '.no-mistakes.yaml',
  'kubectl-pins.json',
  'axi-credential.schema.json',
  'command-metadata.json',
  'effect-policy.json',
  'upstream-modules.sum',
  'bin/kubernetes-axi.js',
  'scripts/run-tests.ts',
  'scripts/test-selective.ts',
  'scripts/netns.ts',
  'scripts/netns.Dockerfile',
  'scripts/check-binaries.ts',
  'scripts/check-network.ts',
  'src/cli.ts',
  'src/runner.ts',
  'src/grammar.ts',
  'src/credentials.ts',
  'src/errors.ts',
  'src/redaction.ts',
  'src/private-files.ts',
  'src/native.ts',
  'src/route-policy.ts',
  'src/metadata-pin.ts',
  'src/transport.ts',
  'test/b3.ts',
  'test/b4.ts',
  'test/b12.ts',
  'test/remote.ts',
  'test/port-forward.ts',
  'test/private-delivery.ts',
  'test/local-program.ts',
  'test/credential-helper.ts',
  'test/private-write.ts',
  'test/fake_api.py',
  'test/fixtures/verifier-child.ts',
  'evidence/fixture-hashes.json',
  'evidence/fixtures/P-001.json',
  'evidence/docs/credential-standard-v2.txt',
  'unknown-new-file.ts',
];

for (const file of fallbackCases) {
  const plan = planFor([file]);
  assert.equal(plan.mode, 'full', file);
  assert.equal(plan.runBuild, true, file);
  assert.equal(plan.runLint, true, file);
  assert.equal(plan.useNetns, true, file);
  assert(plan.jobs.includes('b2') && plan.jobs.includes('transport') && plan.jobs.includes('verify-b11'), file);
  assert(!plan.jobs.includes('selective-tests'), file);
}

for (const transitiveCore of ['src/identity-binding.ts', 'src/byte-process.ts']) {
  const plan = planFor([transitiveCore]);
  assert.equal(plan.mode, 'full', transitiveCore);
  assert.match(plan.reason, /src\/runner\.ts/, transitiveCore);
}

const workspaceTar = planFor(['src/workspace-tar.ts']);
assert.equal(workspaceTar.mode, 'selective');
assert.deepEqual(workspaceTar.jobs, ['b2', 'transport']);
assert.equal(workspaceTar.runBuild, true);
assert.equal(workspaceTar.runLint, true);
assert.equal(workspaceTar.useNetns, true);

const execShim = planFor(['src/exec-shim.ts']);
assert.equal(execShim.mode, 'selective');
assert.deepEqual(execShim.jobs, ['b2']);
assert.equal(execShim.runBuild, true);
assert.equal(execShim.useNetns, true);

const verifyB5 = planFor(['scripts/verify-b5.ts']);
assert.equal(verifyB5.mode, 'selective');
assert.deepEqual(verifyB5.jobs, ['verification-report']);
assert.equal(verifyB5.runBuild, false);
assert.equal(verifyB5.runLint, true);
assert.equal(verifyB5.useNetns, true);

const mixedDocAndLeaf = planFor(['README.md', 'scripts/verify-b5.ts']);
assert.equal(mixedDocAndLeaf.mode, 'selective');
assert.deepEqual(mixedDocAndLeaf.jobs, ['verification-report']);
assert.equal(mixedDocAndLeaf.useNetns, true);

const generateProtobuf = planFor(['scripts/generate-protobuf.ts']);
assert.equal(generateProtobuf.mode, 'selective');
assert.deepEqual(generateProtobuf.jobs, ['generate-protobuf']);
assert.equal(generateProtobuf.runBuild, false);
assert.equal(generateProtobuf.runLint, true);
assert.equal(generateProtobuf.useNetns, false);

const binaryCache = planFor(['test/binary-cache.ts']);
assert.equal(binaryCache.mode, 'selective');
assert.deepEqual(binaryCache.jobs, ['binary-cache']);
assert.equal(binaryCache.useNetns, false);

const privateFilesTest = planFor(['test/private-files.ts']);
assert.equal(privateFilesTest.mode, 'selective');
assert.deepEqual(privateFilesTest.jobs, ['private-files']);
assert.equal(privateFilesTest.runBuild, true);
assert.equal(privateFilesTest.useNetns, false);

const selectiveTestFile = planFor(['test/selective-tests.ts']);
assert.equal(selectiveTestFile.mode, 'selective');
assert.deepEqual(selectiveTestFile.jobs, ['selective-tests']);
assert.equal(selectiveTestFile.runBuild, false);
assert.equal(selectiveTestFile.useNetns, false);

const tempRepo = mkdtempSync(join(tmpdir(), 'kubernetes-axi-selective-'));
const git = (...args: string[]): void => {
  execFileSync('git', args, { cwd: tempRepo, stdio: 'ignore' });
};
try {
  git('init', '-b', 'main');
  git('config', 'user.email', 'test@example.invalid');
  git('config', 'user.name', 'Test User');
  mkdirSync(join(tempRepo, 'scripts'), { recursive: true });
  mkdirSync(join(tempRepo, 'docs'), { recursive: true });
  writeFileSync(join(tempRepo, 'README.md'), 'initial\n');
  writeFileSync(join(tempRepo, 'scripts/verify-b5.ts'), 'export {};\n');
  writeFileSync(join(tempRepo, 'tsconfig.tools.json'), '{"compilerOptions":{"noEmit":true}}\n');
  git('add', '.');
  git('commit', '-m', 'base');
  git('branch', 'base-ref');

  const planRepo = (baseRef = 'base-ref'): Plan => JSON.parse(
    execFileSync(process.execPath, [script, '--plan', '--repo', tempRepo, '--base', baseRef], {
      cwd: root,
      encoding: 'utf8',
      timeout: 20_000,
    }),
  ) as Plan;

  assert.equal(planRepo().mode, 'empty');

  writeFileSync(join(tempRepo, 'README.md'), 'updated\n');
  assert.equal(planRepo().mode, 'docs-only');
  git('checkout', '--', 'README.md');

  git('mv', 'tsconfig.tools.json', 'docs/tools.md');
  git('commit', '-m', 'rename shared config to docs path');
  const renamePlan = planRepo();
  assert.equal(renamePlan.mode, 'full');
  assert(renamePlan.changedFiles.includes('tsconfig.tools.json'));
  assert(renamePlan.changedFiles.includes('docs/tools.md'));
  git('reset', '--hard', 'base-ref');

  writeFileSync(join(tempRepo, 'scripts/verify-b5.ts'), 'export const changed = 1;\n');
  const leafGitPlan = planRepo();
  assert.equal(leafGitPlan.mode, 'selective');
  assert.deepEqual(leafGitPlan.jobs, ['verification-report']);

  writeFileSync(join(tempRepo, 'package-lock.json'), '{}\n');
  assert.equal(planRepo().mode, 'full');

  assert.equal(planRepo('refs/heads/does-not-exist').mode, 'full');
  console.log('Selective test planner passed: docs-only, leaf selection, transitive imports, full-suite fallbacks, renames and git diff detection verified');
} finally {
  rmSync(tempRepo, { recursive: true, force: true });
}
