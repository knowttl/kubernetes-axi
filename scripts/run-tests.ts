import { spawn, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const b2Shards = 4;
const concurrency = 4;

interface Job { group: string; name: string; command: string; args: string[]; environment?: NodeJS.ProcessEnv; isolated?: boolean }
interface Outcome { job: Job; status: number; output: string; seconds: number }

const args = process.argv.slice(2);
const onlyIndex = args.indexOf('--only');
const requestedGroups = onlyIndex >= 0 ? new Set((args[onlyIndex + 1] ?? '').split(',').filter(Boolean)) : undefined;
const skipBuild = args.includes('--skip-build');

if (!skipBuild) {
  const build = spawnSync('npm', ['run', 'build', '--offline'], { cwd: root, stdio: 'inherit' });
  if (build.status !== 0) process.exit(build.status ?? 1);
}

const scratch = mkdtempSync(join(tmpdir(), 'kubernetes-axi-tests-'));
const notCopied = new Set(['node_modules', '.git', 'vendor']);
const checkout = (name: string): string => {
  const target = join(scratch, name.replace(/[^a-z0-9]+/gi, '-'));
  mkdirSync(target, { recursive: true });
  for (const entry of readdirSync(root).filter(entry => !notCopied.has(entry))) cpSync(join(root, entry), join(target, entry), { recursive: true });
  const copyVendor = (flags: string): number | null => spawnSync('cp', [flags, join(root, 'vendor'), join(target, 'vendor')], { stdio: 'ignore' }).status;
  if (copyVendor('-al') !== 0) {
    rmSync(join(target, 'vendor'), { recursive: true, force: true });
    if (copyVendor('-a') !== 0) process.exit(1);
  }
  symlinkSync(join(root, 'node_modules'), join(target, 'node_modules'), 'dir');
  return target;
};

const offline = { GOPROXY: 'off' };
const allJobs: Job[] = [
  ...Array.from({ length: b2Shards }, (_, index): Job => ({ group: 'b2', name: `b2 shard ${index + 1}/${b2Shards}`, command: 'node', args: ['test/b2.ts', '--shard', `${index}/${b2Shards}`], isolated: true })),
  { group: 'transport', name: 'transport', command: 'node', args: ['test/transport.ts'] },
  { group: 'generate-metadata', name: 'generate-metadata', command: 'node', args: ['scripts/generate-metadata.ts', '--check'], environment: offline },
  { group: 'verify-b11', name: 'verify B1.1', command: 'python3', args: ['scripts/verify.py', 'task', 'B1.1', '--mode', 'offline', '--pack', 'evidence'], isolated: true },
  { group: 'package-contract', name: 'package-contract', command: 'node', args: ['test/package-contract.ts'], isolated: true },
  { group: 'generate-protobuf', name: 'generate-protobuf', command: 'node', args: ['scripts/generate-protobuf.ts', '--check'], environment: offline },
  { group: 'binary-cache', name: 'binary-cache', command: 'node', args: ['test/binary-cache.ts'] },
  { group: 'private-files', name: 'private-files', command: 'node', args: ['test/private-files.ts'] },
  { group: 'verification-report', name: 'verification-report', command: 'node', args: ['test/verification-report.ts'] },
  { group: 'selective-tests', name: 'selective-tests', command: 'node', args: ['test/selective-tests.ts'] },
];
const validGroups = new Set(allJobs.map(job => job.group));
if (requestedGroups) {
  if (requestedGroups.size === 0) {
    console.error('--only requires at least one job group');
    process.exit(1);
  }
  for (const group of requestedGroups) {
    if (!validGroups.has(group)) {
      console.error(`unknown job group: ${group}`);
      process.exit(1);
    }
  }
}
const jobs = requestedGroups ? allJobs.filter(job => requestedGroups.has(job.group)) : allJobs;

const run = (job: Job): Promise<Outcome> => new Promise(done => {
  const started = performance.now();
  const chunks: Buffer[] = [];
  const child = spawn(job.command, job.args, {
    cwd: job.isolated ? checkout(job.name) : root, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, ...job.environment },
  });
  child.stdout.on('data', chunk => chunks.push(chunk));
  child.stderr.on('data', chunk => chunks.push(chunk));
  const finish = (status: number): void => done({ job, status, output: Buffer.concat(chunks).toString('utf8'), seconds: (performance.now() - started) / 1000 });
  child.on('error', error => { chunks.push(Buffer.from(`${error.message}\n`)); finish(1); });
  child.on('close', code => finish(code ?? 1));
});

const outcomes: Outcome[] = [];
const queue = [...jobs];
await Promise.all(Array.from({ length: concurrency }, async () => {
  for (let job = queue.shift(); job; job = queue.shift()) {
    const outcome = await run(job);
    outcomes.push(outcome);
    console.log(`== ${job.name}: exit ${outcome.status} in ${outcome.seconds.toFixed(1)}s`);
    process.stdout.write(outcome.output.endsWith('\n') || outcome.output === '' ? outcome.output : `${outcome.output}\n`);
  }
}));

rmSync(scratch, { recursive: true, force: true });
const failed = jobs.map(job => outcomes.find(outcome => outcome.job === job)!).filter(outcome => outcome.status !== 0);
for (const outcome of failed) console.error(`failed: ${outcome.job.name} (exit ${outcome.status})`);
process.exitCode = failed[0]?.status ?? 0;
