import { spawn, spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const b2Shards = 4;
const concurrency = 4;

interface Job { name: string; command: string; args: string[]; environment?: NodeJS.ProcessEnv }
interface Outcome { job: Job; status: number; output: string; seconds: number }

const build = spawnSync('npm', ['run', 'build', '--offline'], { cwd: root, stdio: 'inherit' });
if (build.status !== 0) process.exit(build.status ?? 1);

const offline = { GOPROXY: 'off' };
const jobs: Job[] = [
  ...Array.from({ length: b2Shards }, (_, index): Job => ({ name: `b2 shard ${index + 1}/${b2Shards}`, command: 'node', args: ['test/b2.ts', '--shard', `${index}/${b2Shards}`] })),
  { name: 'transport', command: 'node', args: ['test/transport.ts'] },
  { name: 'generate-metadata', command: 'node', args: ['scripts/generate-metadata.ts', '--check'], environment: offline },
  { name: 'verify B1.1', command: 'python3', args: ['scripts/verify.py', 'task', 'B1.1', '--mode', 'offline', '--pack', 'evidence'] },
  { name: 'package-contract', command: 'node', args: ['test/package-contract.ts'] },
  { name: 'generate-protobuf', command: 'node', args: ['scripts/generate-protobuf.ts', '--check'], environment: offline },
  { name: 'binary-cache', command: 'node', args: ['test/binary-cache.ts'] },
  { name: 'private-files', command: 'node', args: ['test/private-files.ts'] },
  { name: 'verification-report', command: 'node', args: ['test/verification-report.ts'] },
];

const run = (job: Job): Promise<Outcome> => new Promise(done => {
  const started = performance.now();
  const chunks: Buffer[] = [];
  const child = spawn(job.command, job.args, {
    cwd: root, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, npm_config_ignore_scripts: 'true', ...job.environment },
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

const failed = jobs.map(job => outcomes.find(outcome => outcome.job === job)!).filter(outcome => outcome.status !== 0);
for (const outcome of failed) console.error(`failed: ${outcome.job.name} (exit ${outcome.status})`);
process.exitCode = failed[0]?.status ?? 0;
