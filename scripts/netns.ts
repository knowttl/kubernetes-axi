import assert from 'node:assert/strict';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const command = process.argv.slice(2);
assert(command.length > 0, 'usage: node scripts/netns.ts <command> [arguments...]');

const failureReason = (binary: string, result: SpawnSyncReturns<string>): string | undefined => {
  if (result.status === 0) return undefined;
  return result.error?.message ?? (result.stderr?.trim().split('\n').at(-1) || `${binary} exited with status ${result.status}`);
};
const failure = (binary: string, args: string[], input?: Buffer): string | undefined =>
  failureReason(binary, spawnSync(binary, args, { input, encoding: 'utf8', stdio: ['pipe', 'pipe', input ? 'inherit' : 'pipe'] }));
const finish = (tier: string, result: SpawnSyncReturns<Buffer>): undefined => {
  if (result.error) console.error(`netns: ${tier}: ${result.error.message}`);
  process.exitCode = result.status ?? 1;
};
const loopbackOnly = (): boolean => readFileSync('/proc/net/dev', 'utf8').trim().split('\n').slice(2)
  .map(line => line.split(':')[0]!.trim()).join() === 'lo';

const dockerCreate = (image: string, npmCache: string): SpawnSyncReturns<string> => {
  const go = spawnSync('go', ['env', '-json', 'GOROOT', 'GOMODCACHE', 'GOCACHE'], { encoding: 'utf8' });
  const goEnvironment = go.status === 0 ? JSON.parse(go.stdout) as Record<'GOROOT' | 'GOMODCACHE' | 'GOCACHE', string> : undefined;
  const paths = [root, process.cwd(), npmCache, ...Object.values(goEnvironment ?? {})];
  const mounts = new Set(paths.filter(path => isAbsolute(path) && existsSync(path)));
  const environment = {
    HOME: '/tmp', npm_config_cache: npmCache,
    PATH: `${goEnvironment ? goEnvironment.GOROOT + '/bin:' : ''}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
    ...(goEnvironment && mounts.has(goEnvironment.GOMODCACHE) ? { GOMODCACHE: goEnvironment.GOMODCACHE } : {}),
    ...(goEnvironment && mounts.has(goEnvironment.GOCACHE) ? { GOCACHE: goEnvironment.GOCACHE } : {}),
    ...(process.env.npm_config_offline ? { npm_config_offline: process.env.npm_config_offline } : {}),
  };
  return spawnSync('docker', ['create', '--rm', '--init', '--pull', 'never', '--network', 'none',
    '--user', `${process.getuid!()}:${process.getgid!()}`, '--workdir', process.cwd(),
    ...[...mounts].flatMap(path => ['--volume', `${path}:${path}`]),
    ...Object.entries(environment).flatMap(([name, value]) => ['--env', `${name}=${value}`]),
    image, ...command], { encoding: 'utf8' });
};

const isolate = (): string | undefined => {
  if (process.platform !== 'linux') return `${process.platform} has no Linux network namespaces`;
  if (loopbackOnly()) {
    const links = spawnSync('ip', ['-json', 'link', 'show', 'lo'], { encoding: 'utf8' });
    const inspect = failureReason('ip link show lo', links);
    if (inspect) return `cannot inspect loopback (${inspect})`;
    const [loopback] = JSON.parse(links.stdout) as [{ flags: string[] }];
    if (!loopback.flags.includes('UP')) {
      const setup = failure('ip', ['link', 'set', 'lo', 'up']);
      if (setup) return `cannot bring up loopback (${setup})`;
    }
    return finish('loopback-only namespace', spawnSync(command[0]!, command.slice(1), { stdio: 'inherit' }));
  }
  const unshareArgs = ['--user', '--map-root-user', '--net', '--', 'sh', '-c'];
  const unshare = failure('unshare', [...unshareArgs, 'ip link set lo up']);
  if (!unshare) {
    console.error('netns: running under unshare --user --map-root-user --net');
    return finish('unshare', spawnSync('unshare', [...unshareArgs, 'ip link set lo up && exec "$@"', 'netns', ...command], { stdio: 'inherit' }));
  }
  const dockerfile = readFileSync(join(root, 'scripts/netns.Dockerfile'));
  const image = `kubernetes-axi-netns:${createHash('sha256').update(dockerfile).digest('hex').slice(0, 12)}`;
  const build = (): string | undefined => {
    const reason = failure('docker', ['build', '--tag', image, '-'], dockerfile);
    return reason && `image ${image} is missing and docker build failed (${reason}); the build installs packages from live mirrors, so rerun it with working network and DNS: docker build --tag ${image} - < scripts/netns.Dockerfile`;
  };
  const docker = failure('docker', ['info', '--format', '{{.ServerVersion}}']) ?? (failure('docker', ['image', 'inspect', image]) ? build() : undefined);
  if (docker) return `unshare unavailable (${unshare}); docker unavailable (${docker})`;
  const cache = spawnSync('npm', ['config', 'get', 'cache'], { encoding: 'utf8' });
  const cacheError = failureReason('npm config get cache', cache);
  if (cacheError) return `unshare unavailable (${unshare}); docker unavailable (cannot resolve npm cache: ${cacheError})`;
  const container = dockerCreate(image, cache.stdout.trim());
  const create = failureReason('docker create', container);
  if (create) return `unshare unavailable (${unshare}); docker unavailable (${create})`;
  if (container.stderr) process.stderr.write(container.stderr);
  console.error(`netns: running under docker --network none (${image})`);
  return finish('docker', spawnSync('docker', ['start', '--attach', container.stdout.trim()], { stdio: 'inherit' }));
};

const unavailable = isolate();
if (unavailable && process.env.KUBERNETES_AXI_TEST_REQUIRE_NETNS === '1') {
  console.error(`netns: unavailable: ${unavailable}`);
  process.exitCode = 2;
} else if (unavailable) console.error(`netns: skipped ${command.join(' ')}: no loopback-only network namespace (${unavailable})`);
