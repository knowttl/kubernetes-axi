import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, posix, resolve } from 'node:path';
import ts from 'typescript';

const defaultRoot = resolve(import.meta.dirname, '..');

type Mode = 'empty' | 'docs-only' | 'selective' | 'full';

interface Plan {
  mode: Mode;
  reason: string;
  base: string;
  changedFiles: string[];
  jobs: string[];
  runBuild: boolean;
  runLint: boolean;
  useNetns: boolean;
}

const fullSuiteFallbackExact = new Set([
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'tsconfig.tools.json',
  '.node-version',
  '.python-version',
  '.no-mistakes.yaml',
  '.gitattributes',
  '.gitignore',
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
  'evidence/fixture-hashes.json',
]);

const fullSuiteFallbackPrefixes = [
  'evidence/fixtures/',
  'evidence/docs/',
  'test/fixtures/',
];

const fileJobs: Record<string, string[]> = {
  'src/workspace-tar.ts': ['b2', 'transport'],
  'src/hosted-session.ts': ['b2', 'transport'],
  'src/protobuf.ts': ['b2', 'transport'],
  'src/protobuf-schema.ts': ['generate-protobuf', 'b2', 'transport'],
  'src/remote-session.ts': ['b2', 'transport'],
  'src/exec-shim.ts': ['b2'],
  'scripts/verify-b5.ts': ['verification-report'],
  'scripts/generate-metadata.ts': ['generate-metadata', 'package-contract'],
  'scripts/generate-protobuf.ts': ['generate-protobuf'],
  'scripts/verify.py': ['verify-b11'],
  'skills/kubernetes-axi/SKILL.md': ['generate-metadata', 'package-contract'],
  'docs/hooks.md': ['generate-metadata', 'package-contract'],
  'LICENSE': ['package-contract'],
  'THIRD_PARTY_NOTICES.md': ['package-contract'],
  'third-party/kubectl-LICENSE.txt': ['package-contract'],
  'test/binary-cache.ts': ['binary-cache'],
  'test/private-files.ts': ['private-files'],
  'test/verification-report.ts': ['verification-report'],
  'test/package-contract.ts': ['package-contract'],
  'test/transport.ts': ['transport'],
  'test/transport-tls.ts': ['transport'],
  'test/b11.py': ['verify-b11'],
  'test/b2.ts': ['b2'],
  'test/selective-tests.ts': ['selective-tests'],
};

const suiteJobOrder = [
  'b2',
  'transport',
  'generate-metadata',
  'verify-b11',
  'package-contract',
  'generate-protobuf',
  'binary-cache',
  'private-files',
  'verification-report',
];

const jobOrder = [
  ...suiteJobOrder,
  'selective-tests',
];

const buildJobs = new Set(['b2', 'transport', 'verify-b11', 'package-contract', 'private-files']);
const netnsJobs = new Set(['b2', 'transport', 'verify-b11', 'verification-report']);

const isFallbackFile = (file: string): boolean =>
  fullSuiteFallbackExact.has(file) || fullSuiteFallbackPrefixes.some(prefix => file.startsWith(prefix));

const isDocsOnlyFile = (file: string): boolean => {
  if (file === 'docs/hooks.md') return false;
  if (file === 'README.md' || file === 'CONTRIBUTING.md' || file === 'CHANGELOG.md') return true;
  if (/^evidence\/[^/]+\.md$/.test(file)) return true;
  if (/^docs\/.+\.md$/.test(file)) return true;
  return false;
};

const walkTsFiles = (repoRoot: string, directory: string, collected: string[]): void => {
  const full = join(repoRoot, directory);
  if (!existsSync(full)) return;
  for (const entry of readdirSync(full)) {
    const relative = posix.join(directory, entry);
    const stats = statSync(join(repoRoot, relative));
    if (stats.isDirectory()) walkTsFiles(repoRoot, relative, collected);
    else if (entry.endsWith('.ts')) collected.push(relative);
  }
};

const resolveImportTarget = (fromFile: string, specifier: string, knownFiles: Set<string>): string | undefined => {
  if (!specifier.startsWith('.')) return undefined;
  const joined = posix.normalize(posix.join(dirname(fromFile), specifier));
  const candidates = [joined];
  if (joined.startsWith('dist/') && joined.endsWith('.js')) {
    candidates.push(`src/${joined.slice('dist/'.length, -'.js'.length)}.ts`);
  }
  if (joined.endsWith('.js')) {
    candidates.push(`${joined.slice(0, -'.js'.length)}.ts`);
  }
  return candidates.find(candidate => knownFiles.has(candidate));
};

const buildReverseImportGraph = (repoRoot: string): Map<string, Set<string>> => {
  const files: string[] = [];
  for (const directory of ['src', 'test', 'scripts']) walkTsFiles(repoRoot, directory, files);
  const known = new Set(files);
  const reverse = new Map<string, Set<string>>();
  for (const file of files) {
    const content = readFileSync(join(repoRoot, file), 'utf8');
    const info = ts.preProcessFile(content, true, true);
    for (const imported of info.importedFiles) {
      const target = resolveImportTarget(file, imported.fileName, known);
      if (!target) continue;
      let dependents = reverse.get(target);
      if (!dependents) {
        dependents = new Set();
        reverse.set(target, dependents);
      }
      dependents.add(file);
    }
  }
  return reverse;
};

const gitChangedFiles = (repoRoot: string, base: string): { files?: string[]; error?: string } => {
  const mergeBase = spawnSync('git', ['merge-base', base, 'HEAD'], { cwd: repoRoot, encoding: 'utf8' });
  if (mergeBase.status !== 0) {
    return { error: `cannot resolve merge-base against ${base}` };
  }
  const commit = mergeBase.stdout.trim();
  const diff = spawnSync('git', ['diff', '--no-renames', '--name-only', commit], { cwd: repoRoot, encoding: 'utf8' });
  if (diff.status !== 0) {
    return { error: `git diff failed against ${base}` };
  }
  const untracked = spawnSync('git', ['ls-files', '--others', '--exclude-standard'], { cwd: repoRoot, encoding: 'utf8' });
  if (untracked.status !== 0) {
    return { error: 'git ls-files failed for untracked files' };
  }
  const combined = new Set<string>();
  for (const line of [...diff.stdout.split('\n'), ...untracked.stdout.split('\n')]) {
    const normalized = line.trim().replaceAll('\\', '/');
    if (normalized) combined.add(normalized);
  }
  return { files: [...combined].sort() };
};

const computePlan = (repoRoot: string, base: string, changedFiles: string[]): Plan => {
  if (changedFiles.length === 0) {
    return {
      mode: 'empty',
      reason: `no changes against ${base}`,
      base,
      changedFiles,
      jobs: [],
      runBuild: false,
      runLint: false,
      useNetns: false,
    };
  }
  if (changedFiles.every(isDocsOnlyFile)) {
    return {
      mode: 'docs-only',
      reason: `docs-only diff (${changedFiles.join(', ')})`,
      base,
      changedFiles,
      jobs: [],
      runBuild: false,
      runLint: false,
      useNetns: false,
    };
  }
  const directFallbacks = changedFiles.filter(isFallbackFile);
  if (directFallbacks.length > 0) {
    return {
      mode: 'full',
      reason: `shared/core fallback matched: ${directFallbacks.join(', ')}`,
      base,
      changedFiles,
      jobs: [...suiteJobOrder],
      runBuild: true,
      runLint: true,
      useNetns: true,
    };
  }
  const reverseImports = buildReverseImportGraph(repoRoot);
  const affected = new Set<string>();
  const queue: string[] = [];
  for (const file of changedFiles) {
    if (isDocsOnlyFile(file)) continue;
    affected.add(file);
    queue.push(file);
  }
  while (queue.length > 0) {
    const current = queue.shift()!;
    for (const dependent of reverseImports.get(current) ?? []) {
      if (isFallbackFile(dependent)) {
        return {
          mode: 'full',
          reason: `transitive import reaches shared/core file: ${dependent}`,
          base,
          changedFiles,
          jobs: [...suiteJobOrder],
          runBuild: true,
          runLint: true,
          useNetns: true,
        };
      }
      if (!affected.has(dependent)) {
        affected.add(dependent);
        queue.push(dependent);
      }
    }
  }
  const selected = new Set<string>();
  for (const file of affected) {
    const mapped = fileJobs[file];
    if (!mapped) {
      return {
        mode: 'full',
        reason: `unmapped file: ${file}`,
        base,
        changedFiles,
        jobs: [...suiteJobOrder],
        runBuild: true,
        runLint: true,
        useNetns: true,
      };
    }
    for (const job of mapped) selected.add(job);
  }
  const ordered = jobOrder.filter(job => selected.has(job));
  const runBuild = ordered.some(job => buildJobs.has(job)) || changedFiles.some(file => file.startsWith('src/'));
  const useNetns = ordered.some(job => netnsJobs.has(job));
  return {
    mode: 'selective',
    reason: `affected jobs for ${changedFiles.join(', ')}`,
    base,
    changedFiles,
    jobs: ordered,
    runBuild,
    runLint: true,
    useNetns,
  };
};

const runStep = (command: string, args: string[], cwd: string): number => {
  const result = spawnSync(command, args, { cwd, stdio: 'inherit' });
  if (result.error) {
    console.error(`selective: ${command} failed: ${result.error.message}`);
    return 1;
  }
  return result.status ?? 1;
};

const cliArgs = process.argv.slice(2);
const flagValue = (name: string): string | undefined => {
  const index = cliArgs.indexOf(name);
  return index >= 0 ? cliArgs[index + 1] : undefined;
};

const repoRoot = flagValue('--repo') ? resolve(flagValue('--repo')!) : defaultRoot;
const base = flagValue('--base') ?? 'origin/main';
const planOnly = cliArgs.includes('--plan');
const filesFlagIndex = cliArgs.indexOf('--files');

let plan: Plan;
if (filesFlagIndex >= 0) {
  const raw = cliArgs[filesFlagIndex + 1] ?? '';
  const files = raw.split(',').map(entry => entry.trim().replaceAll('\\', '/')).filter(Boolean).sort();
  plan = computePlan(repoRoot, base, files);
} else {
  const changed = gitChangedFiles(repoRoot, base);
  if (changed.error) {
    plan = {
      mode: 'full',
      reason: changed.error,
      base,
      changedFiles: [],
      jobs: [...suiteJobOrder],
      runBuild: true,
      runLint: true,
      useNetns: true,
    };
  } else {
    plan = computePlan(repoRoot, base, changed.files ?? []);
  }
}

if (planOnly) {
  console.log(JSON.stringify(plan, null, 2));
  process.exit(0);
}

const started = performance.now();
if (plan.mode === 'empty' || plan.mode === 'docs-only') {
  console.log(`selective: ${plan.reason}; skipping lint, tests and netns isolation`);
  process.exit(0);
}

console.log(`selective: mode=${plan.mode} (${plan.reason})`);
console.log(`selective: jobs=${plan.jobs.join(',')}`);
if (!plan.useNetns) {
  console.log('selective: skipping netns isolation (selected jobs do not require a network namespace)');
} else {
  console.log('selective: running selected jobs under scripts/netns.ts');
}

const needsBuildForLint = plan.runLint && !existsSync(join(repoRoot, 'dist/transport.js'));
const shouldBuild = plan.runBuild || needsBuildForLint;
if (shouldBuild) {
  const buildStatus = runStep('npm', ['run', 'build', '--offline'], repoRoot);
  if (buildStatus !== 0) process.exit(buildStatus);
}
if (plan.runLint) {
  const lintStatus = runStep('npm', ['run', 'lint', '--offline'], repoRoot);
  if (lintStatus !== 0) process.exit(lintStatus);
}

const runSelectiveTests = plan.jobs.includes('selective-tests')
  || plan.changedFiles.includes('scripts/test-selective.ts')
  || plan.changedFiles.includes('test/selective-tests.ts');
const suiteJobs = plan.jobs.filter(job => job !== 'selective-tests');

let testStatus = 0;
if (plan.mode === 'full' || suiteJobs.length > 0) {
  const runnerArgs = ['scripts/run-tests.ts', '--skip-build'];
  if (plan.mode === 'selective') {
    runnerArgs.push('--only', suiteJobs.join(','));
  }
  testStatus = plan.useNetns
    ? runStep('node', ['scripts/netns.ts', 'node', ...runnerArgs], repoRoot)
    : runStep('node', runnerArgs, repoRoot);
}
if (testStatus === 0 && runSelectiveTests) {
  testStatus = runStep('node', ['test/selective-tests.ts'], repoRoot);
}
console.log(`selective: finished in ${((performance.now() - started) / 1000).toFixed(1)}s (exit ${testStatus})`);
process.exit(testStatus);
