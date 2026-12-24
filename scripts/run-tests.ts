import { spawn, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pinnedPythonPath } from './python.ts';

const root = resolve(import.meta.dirname, '..');
const b2Shards = 4;
const concurrency = 4;
const jobTimeoutMs = 600_000;

interface Job { name: string; command: string; args: string[]; environment?: NodeJS.ProcessEnv; isolated?: boolean }
interface Outcome { job: Job; status: number; output: string; seconds: number }

const build = spawnSync('npm', ['run', 'build', '--offline'], { cwd: root, stdio: 'inherit' });
if (build.status !== 0) process.exit(build.status ?? 1);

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
const jobs: Job[] = [
  ...Array.from({ length: b2Shards }, (_, index): Job => ({ name: `b2 shard ${index + 1}/${b2Shards}`, command: 'node', args: ['test/b2.ts', '--shard', `${index}/${b2Shards}`], isolated: true })),
  { name: 'transport', command: 'node', args: ['test/transport.ts'] },
  { name: 'generate-metadata', command: 'node', args: ['scripts/generate-metadata.ts', '--check'], environment: offline },
  { name: 'verify B1.1', command: 'python3', args: ['scripts/verify.py', 'task', 'B1.1', '--mode', 'offline', '--pack', 'evidence'], environment: { PATH: pinnedPythonPath() ?? process.env.PATH }, isolated: true },
  { name: 'package-contract', command: 'node', args: ['test/package-contract.ts'], isolated: true },
  { name: 'generate-protobuf', command: 'node', args: ['scripts/generate-protobuf.ts', '--check'], environment: offline },
  { name: 'binary-cache', command: 'node', args: ['test/binary-cache.ts'] },
  { name: 'credential-socket', command: 'node', args: ['test/credential-socket.ts'] },
  { name: 'private-files', command: 'node', args: ['test/private-files.ts'] },
  { name: 'verification-report', command: 'node', args: ['test/verification-report.ts'] },
  { name: 'retired-gate', command: 'node', args: ['test/retired-gate.ts'] },
  { name: 'access-contract', command: 'node', args: ['test/access-contract.ts'] },
  { name: 'confirm-outcomes', command: 'node', args: ['test/confirm-outcomes.ts'] },
  { name: 'redaction', command: 'node', args: ['test/redaction.ts'] },
  { name: 'hosted-parity', command: 'node', args: ['test/hosted-parity.ts'] },
  { name: 'suite-complete regression', command: 'node', args: ['test/suite-complete.test.ts'] },
];

const run = (job: Job): Promise<Outcome> => new Promise(done => {
  const started = performance.now();
  const chunks: Buffer[] = [];
  const child = spawn(job.command, job.args, {
    cwd: job.isolated ? checkout(job.name) : root, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, ...job.environment }, detached: true,
  });
  // Kill the whole job group, including descendants that may hold the output pipes open.
  const deadline = setTimeout(() => {
    chunks.push(Buffer.from(`\n${job.name} timed out after ${jobTimeoutMs / 1000}s\n`));
    if (child.pid) {
      try { process.kill(-child.pid, 'SIGKILL'); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error; }
    }
    finish(124);
  }, jobTimeoutMs);
  child.stdout.on('data', chunk => chunks.push(chunk));
  child.stderr.on('data', chunk => chunks.push(chunk));
  const finish = (status: number): void => {
    clearTimeout(deadline);
    done({ job, status, output: Buffer.concat(chunks).toString('utf8'), seconds: (performance.now() - started) / 1000 });
  };
  child.on('error', error => { chunks.push(Buffer.from(`${error.message}\n`)); finish(1); });
  child.on('close', code => finish(code ?? 1));
});

const suite = await run({ name: 'suite-complete', command: 'node', args: ['test/suite-complete.ts', ...jobs.map(job => job.args[0]!)] });
process.stdout.write(suite.output);
if (suite.status !== 0) {
  rmSync(scratch, { recursive: true, force: true });
  process.exit(suite.status);
}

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
