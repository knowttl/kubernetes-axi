import assert from 'node:assert/strict';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, chmodSync, symlinkSync, readdirSync, existsSync, copyFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { isDeepStrictEqual, promisify } from 'node:util';
import { decode } from '@toon-format/toon';
import { mutationFixture, checkMutations, effects as mutationEffects } from './b3.ts';
import { remoteFixture, checkRemote, executionToken } from './remote.ts';
import { checkB4Host } from './b4.ts';
import { candidateFiles, hostedPackage, packageFiles } from './package-files.ts';
import type { Socket } from 'node:net';
import { once } from 'node:events';

const execute = promisify(execFile);
const root = resolve(import.meta.dirname, '..');
const pack = process.argv.includes('--pack') ? resolve(process.argv[process.argv.indexOf('--pack') + 1]!) : join(root, 'evidence');
// Running the whole harness in an empty network namespace denies outbound calls
// for Node, npm and every real kubectl child, including any attempted DNS lookup.
assert.equal(process.platform, 'linux', 'B2 native test evidence currently requires Linux network namespaces; other hosts remain pending');
assert.equal(readFileSync('/proc/net/route', 'utf8').trim().split('\n').length, 1, 'Run through node scripts/netns.ts with only loopback enabled');
const directory = mkdtempSync(join(tmpdir(), 'kubernetes-axi-b2-'));
const hashes = JSON.parse(readFileSync(join(root, 'evidence/fixture-hashes.json'), 'utf8')) as Record<string, string>;
for (const [file, hash] of Object.entries(hashes)) assert.equal(createHash('sha256').update(readFileSync(join(pack, file))).digest('hex'), hash, file);
interface Envelope { status: number; headers: Record<string, string>; body: any }
const fixtures = Object.fromEntries(Object.keys(hashes).map(file => [file.split('/').at(-1)!.replace('.json', ''), JSON.parse(readFileSync(join(pack, file), 'utf8')) as Envelope]));
const fixture = (id: string): Envelope => structuredClone(fixtures[id]!);
const openssl = (...args: string[]): void => { execFileSync('openssl', args, { cwd: directory, stdio: 'ignore' }); };
openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '1', '-subj', '/CN=synthetic-ca');
openssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'server.key', '-out', 'server.csr', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1');
openssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'server.crt', '-days', '1', '-copy_extensions', 'copy');
chmodSync(join(directory, 'ca.crt'), 0o644);

const apiGroup = (name: string, version: string) => ({ name, versions: [{ groupVersion: `${name}/${version}`, version }], preferredVersion: { groupVersion: `${name}/${version}`, version } });
const resource = (name: string, kind: string, namespaced: boolean, shortNames: string[] = []) => ({ name, singularName: kind.toLowerCase(), kind, namespaced, shortNames, verbs: ['get', 'list'] });
const discovery = (groupVersion: string, resources: object[]) => ({ kind: 'APIResourceList', apiVersion: 'v1', groupVersion, resources });
const core = discovery('v1', [resource('pods', 'Pod', true, ['po']), resource('namespaces', 'Namespace', false, ['ns']), resource('nodes', 'Node', false, ['no']), resource('events', 'Event', true, ['ev'])]);
const groups = fixture('P-003').body;
groups.groups.push(apiGroup('metrics.k8s.io', 'v1beta1'), apiGroup('synthetic.example', 'v1'));
groups.groups.at(-1).versions.push({ groupVersion: 'synthetic.example/v1beta1', version: 'v1beta1' });
groups.groups.push(apiGroup('networking.k8s.io', 'v1'));
const requests: string[] = [];
const identities: string[] = [];
const impersonations: string[] = [];
const helperTokens = ['synthetic-helper-first&+/=', 'synthetic-helper-renewed&+/='];
let variant = '';
let cancelRequest: (() => void) | undefined;
let override: { path: string; envelope: Envelope | 'malformed' | 'timeout' | 'oversize' } | undefined;
const nativePrefix = '/k8s/clusters/c1';
const rootDecoy = { apiVersion: 'v1', kind: 'ConfigMap', metadata: { name: 'prefixed', namespace: 'synthetic-b3', uid: 'root-decoy', resourceVersion: '1' }, data: { value: 'root-decoy' } };
const rolledOut = {
  apiVersion: 'apps/v1', kind: 'Deployment', metadata: { name: 'selected', namespace: 'kube-system', generation: 1, resourceVersion: '1' },
  spec: { replicas: 1 }, status: { observedGeneration: 1, replicas: 1, updatedReplicas: 1, availableReplicas: 1 },
};
const server = createServer({ key: readFileSync(join(directory, 'server.key')), cert: readFileSync(join(directory, 'server.crt')) }, (request, response) => {
  requests.push(request.url!);
  if (request.url!.startsWith(nativePrefix + '/')) request.url = request.url!.slice(nativePrefix.length);
  const url = new URL(request.url!, 'https://127.0.0.1');
  const path = url.pathname;
  if (variant === 'cancel') { cancelRequest?.(); return; }
  const send = (envelope: Envelope): void => {
    response.writeHead(envelope.status, { 'Content-Type': 'application/json', ...envelope.headers });
    response.end(typeof envelope.body === 'string' ? envelope.body : JSON.stringify(envelope.body));
  };
  const json = (body: any): void => send({ status: 200, headers: { 'Content-Type': 'application/json' }, body });
  const page = (id: string): void => {
    const envelope = fixture(id);
    if (url.searchParams.has('continue')) envelope.body = { ...envelope.body, metadata: { resourceVersion: envelope.body.metadata.resourceVersion }, items: [] };
    send(envelope);
  };
  identities.push(request.headers.authorization ?? '');
  if (remoteFixture(request, response)) return;
  const impersonated = ['impersonate-user', 'impersonate-group', 'impersonate-uid'].flatMap(name => (request.headersDistinct[name] ?? []).map(value => `${name}=${value}`));
  impersonations.push(...impersonated);
  const forbidden = (message: string): void => send({ status: 403, headers: {}, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Forbidden', message, code: 403 } });
  if (request.headers['impersonate-user'] === 'denied-user' && path === '/api/v1/namespaces/kube-system/pods') return forbidden('users "denied-user" is forbidden: User "synthetic-identity" cannot impersonate resource "users" in API group "" at the cluster scope');
  if (path === '/healthz' || path === '/livez/ping') { response.writeHead(200, { 'Content-Type': 'text/plain' }); response.end('ok'); return; }
  if (path === '/openapi/v2') return json({ swagger: '2.0', info: { title: 'Synthetic', version: 'v1' } });
  if (path === '/metrics') return forbidden('forbidden: User "synthetic-identity" cannot get path "/metrics"');
  if (path === '/apis/apps/v1/namespaces/kube-system/deployments/selected/scale') return json({ kind: 'Scale', apiVersion: 'autoscaling/v1', metadata: { name: 'selected', namespace: 'kube-system' }, spec: { replicas: 1 }, status: { replicas: 1 } });
  if (path === '/api/v1/namespaces/kube-system/pods/resource-008/status') return json({ apiVersion: 'v1', kind: 'Pod', metadata: { name: 'resource-008', namespace: 'kube-system' }, status: { phase: 'Running' } });
  if (!['synthetic-selected-token', executionToken, ...helperTokens].some(token => request.headers.authorization === `Bearer ${token}`)) return send({ status: 401, headers: {}, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Unauthorized', message: 'Unauthorized', code: 401 } });
  if (variant === 'native-prefix' && !requests.at(-1)!.startsWith(nativePrefix + '/') && path.startsWith('/api/v1/namespaces/synthetic-b3/configmaps')) {
    if (request.method !== 'GET') rootDecoy.data.value = 'wrong-cluster-write';
    return json(rootDecoy);
  }
  if (override?.path === path) {
    if (override.envelope === 'timeout') return; // Server remains open until the client's real deadline cancels it.
    if (override.envelope === 'malformed') { response.writeHead(200, { 'Content-Type': 'application/json' }); response.end('{broken'); return; }
    if (override.envelope === 'oversize') { response.writeHead(200); response.end('x'.repeat(5 * 1024 * 1024)); return; }
    return send(override.envelope);
  }
  if (variant === 'rollout-snapshot') {
    if (path === '/apis/apps/v1/namespaces/kube-system/deployments/selected') return json(rolledOut);
    if (path === '/apis/apps/v1/namespaces/kube-system/deployments') return json({ apiVersion: 'apps/v1', kind: 'DeploymentList', metadata: { resourceVersion: '1' }, items: [rolledOut] });
  }
  if (mutationFixture(request, response, variant === 'native-prefix' && request.method === 'PATCH')) return;
  if (path === '/version') return send(fixture('P-001'));
  if (path === '/api') return send(fixture('P-002'));
  if (path === '/apis') return json(groups);
  if (path === '/api/v1') return json(core);
  if (path === '/apis/apps/v1') return json(discovery('apps/v1', [resource('deployments', 'Deployment', true, ['deploy'])]));
  if (path === '/apis/metrics.k8s.io/v1beta1') return json(discovery('metrics.k8s.io/v1beta1', [resource('nodes', 'NodeMetrics', false), resource('pods', 'PodMetrics', true)]));
  if (path === '/apis/synthetic.example/v1') return json(discovery('synthetic.example/v1', []));
  if (path === '/apis/synthetic.example/v1beta1') return json(discovery('synthetic.example/v1beta1', [resource('widgets', 'Widget', true, ['wd'])]));
  if (path.split('/').length === 4 && path.startsWith('/apis/')) return json(discovery(path.slice(6), []));
  if (path === '/api/v1/namespaces') return page(variant === 'namespace-filter' ? 'P-011' : 'P-004');
  if (path === '/api/v1/namespaces/kube-system') return json({ apiVersion: 'v1', kind: 'Namespace', metadata: { name: 'kube-system' }, status: { phase: 'Active' } });
  if (path === '/api/v1/nodes') {
    if (variant === 'metrics') return json({ kind: 'NodeList', apiVersion: 'v1', metadata: {}, items: [{ metadata: { name: 'synthetic-node' }, status: { allocatable: { cpu: '1', memory: '1Gi' }, capacity: { cpu: '1', memory: '1Gi' } } }] });
    return page('P-005');
  }
  if (path === '/api/v1/namespaces/kube-system/events') return send(fixture('P-007'));
  if (path === '/apis/apps/v1/namespaces/default/deployments') return send(fixture('P-008'));
  if (path === '/api/v1/namespaces/kube-system/pods/resource-008/log') return send(fixture('P-010'));
  if (path === '/api/v1/namespaces/kube-system/pods/axi-design-nonexistent-probe') return send(fixture('P-012'));
  if (path === '/api/v1/namespaces/kube-system/pods/resource-008') return json({ apiVersion: 'v1', kind: 'Pod', ...fixture('P-006').body.items[0] });
  if (path === '/api/v1/namespaces/kube-system/pods') return page('P-006');
  if (path === '/apis/metrics.k8s.io/v1beta1/nodes') return send(fixture('metrics-node-success'));
  if (path === '/apis/metrics.k8s.io/v1beta1/namespaces/synthetic-space/pods') return send(fixture('metrics-pod-success'));
  if (path === '/apis/synthetic.example/v1beta1/namespaces/kube-system/widgets') return json({ kind: 'WidgetList', apiVersion: 'synthetic.example/v1beta1', metadata: {}, items: [{ metadata: { name: 'synthetic-widget', namespace: 'kube-system' } }] });
  if (path === '/api/v1/namespaces/decoy/pods') return json({ kind: 'PodList', apiVersion: 'v1', metadata: {}, items: [{ metadata: { name: 'decoy-pod', namespace: 'decoy' }, status: { phase: 'Pending' } }] });
  if (path === '/openapi/v3') return json({ paths: { 'api/v1': { serverRelativeURL: '/openapi/v3/api/v1?hash=synthetic' } } });
  if (path === '/openapi/v3/api/v1') return json({ openapi: '3.0.0', info: { title: 'Synthetic schema', version: 'v1' }, paths: {
    '/api/v1/namespaces/{namespace}/pods': { get: { 'x-kubernetes-group-version-kind': { group: '', version: 'v1', kind: 'Pod' }, responses: { '200': { description: 'A pod list' } } } },
    '/api/v1/namespaces/{namespace}/configmaps/{name}': { patch: { 'x-kubernetes-group-version-kind': { group: '', version: 'v1', kind: 'ConfigMap' }, parameters: [{ name: 'fieldValidation', in: 'query', schema: { type: 'string' } }], responses: { '200': { description: 'The changed config map' } } } },
  }, components: { schemas: {
    'io.k8s.api.core.v1.Pod': { type: 'object', description: 'Synthetic pod schema', 'x-kubernetes-group-version-kind': [{ group: '', version: 'v1', kind: 'Pod' }], properties: { metadata: { type: 'object', description: 'Object identity' }, spec: { type: 'object', description: 'Pod specification' } } },
  } } });
  send({ status: 404, headers: { 'Content-Type': 'application/json' }, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'NotFound', message: 'NotFound', code: 404 } });
});
const upgrades = new Map<Socket, { port: number | undefined; owner: string }>();
server.on('upgrade', (request, stream) => {
  const socket = stream as Socket;
  upgrades.set(socket, { port: socket.remotePort, owner: new URL(request.url!, 'https://local').searchParams.getAll('command')[0] === 'hold' ? 'session-hold' : 'session-or-one-shot' });
});
server.requestTimeout = 15_000;
await new Promise<void>(done => server.listen(0, '127.0.0.1', done));
const address = server.address();
assert(address && typeof address !== 'string');
const config = join(directory, 'config.json');
writeFileSync(config, JSON.stringify({ version: 1, defaultProfile: 'selected', profiles: { selected: {
  origin: `https://127.0.0.1:${address.port}`, auth: 'token', namespace: 'kube-system', certificateAuthority: readFileSync(join(directory, 'ca.crt'), 'utf8'), token: { env: 'SYNTHETIC_TOKEN' },
} } }), { mode: 0o600 });
const prefix = join(directory, 'installed');
const npm = 'npm';
const packed = JSON.parse(execFileSync(npm, ['pack', '--offline', '--json', '--pack-destination', directory], { cwd: root, encoding: 'utf8' }));
const hooks = ['.claude/settings.json', '.codex/hooks.json', '.config/opencode/plugins/session.ts'];
for (const path of hooks) { mkdirSync(join(directory, path, '..'), { recursive: true }); writeFileSync(join(directory, path), 'synthetic-user-owned-hook\n'); }
execFileSync('node', [join(root, 'scripts/install-package.ts'), prefix, join(directory, packed[0].filename)], { stdio: 'pipe',
  env: { ...process.env, HOME: directory, USERPROFILE: directory, APPDATA: directory, XDG_CONFIG_HOME: join(directory, '.config'), npm_config_cache: process.env.npm_config_cache ?? join(homedir(), '.npm') } });
const installed = join(prefix, 'node_modules/@knowttl/kubernetes-axi');
const cli = join(installed, 'bin/kubernetes-axi.js');
const programs = join(directory, 'programs'); mkdirSync(programs);
const program = join(programs, 'kubectl-synthetic');
copyFileSync(join(root, 'test/local-program.ts'), program); chmodSync(program, 0o700);
const programMarker = join(directory, 'local-program-marker');
const temporary = join(directory, 'invocations');
mkdirSync(temporary, { mode: 0o700 });
const environment: NodeJS.ProcessEnv = {
  ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('KUBERNETES_') && key !== 'KUBECONFIG')),
  HOME: directory, USERPROFILE: directory, APPDATA: directory, XDG_CONFIG_HOME: join(directory, '.config'),
  TMPDIR: temporary, TMP: temporary, TEMP: temporary,
  KUBERNETES_AXI_CONFIG: config, SYNTHETIC_TOKEN: 'synthetic-selected-token', KUBECONFIG: join(directory, 'poison-kubeconfig'),
  KUBERNETES_AXI_READ_ONLY: 'true',
};
const cases: { case: string; outcome: string }[] = [];
const artiumArgument = process.argv.indexOf('--artium');
const selectedArtium = artiumArgument >= 0 ? resolve(process.argv[artiumArgument + 1]!) : undefined;
const taskArgument = process.argv.indexOf('--task');
const run = async (args: string[], executable = cli, cwd?: string): Promise<{ code: number; stdout: string; stderr: string }> => {
  try { const result = await execute('node', [executable, ...args], { cwd, env: environment, timeout: 20_000, maxBuffer: 8 * 1024 * 1024 }); return { code: 0, ...result }; }
  catch (error) { const result = error as { code: number; stdout: string; stderr: string }; return { code: result.code, stdout: result.stdout, stderr: result.stderr }; }
};
const shardArgument = process.argv.indexOf('--shard');
const [shardIndex, shardCount] = shardArgument >= 0 ? process.argv[shardArgument + 1]!.split('/').map(Number) as [number, number] : [0, 1];
assert(Number.isInteger(shardIndex) && Number.isInteger(shardCount) && shardCount > 0 && shardIndex >= 0 && shardIndex < shardCount, '--shard expects <index>/<count>');
let ordinal = 0;
const check = async (id: string, test: () => Promise<void>): Promise<void> => {
  if (ordinal++ % shardCount !== shardIndex) return;
  const filter = process.argv.indexOf('--case');
  if (filter >= 0 && !new RegExp(process.argv[filter + 1]!).test(id)) return;
  requests.length = 0; override = undefined; variant = '';
  try { await test(); cases.push({ case: id, outcome: 'pass' }); }
  catch (error) { cases.push({ case: id, outcome: 'failure' }); console.error(id, error); process.exitCode = 1; }
};
const compact = async (...args: string[]): Promise<any> => {
  const result = await run(args); assert.equal(result.code, 0, result.stdout); assert.equal(result.stderr, ''); return decode(result.stdout);
};
const nativeFile = join(directory, 'native.json');
const decoyFile = join(directory, 'decoy.json');
const nativeSettings = {
  apiVersion: 'v1', kind: 'Config',
  clusters: [{ name: 'local', cluster: { server: `https://127.0.0.1:${address.port}`, 'certificate-authority-data': readFileSync(join(directory, 'ca.crt')).toString('base64') } }],
  users: [{ name: 'local', user: { token: 'synthetic-selected-token' } as Record<string, unknown> }],
  contexts: [{ name: 'local', context: { cluster: 'local', user: 'local', namespace: 'kube-system' } }, { name: 'other', context: { cluster: 'local', user: 'local', namespace: 'decoy' } }],
  'current-context': 'local',
};
writeFileSync(nativeFile, JSON.stringify(nativeSettings), { mode: 0o600 });
writeFileSync(decoyFile, JSON.stringify({ ...nativeSettings, 'current-context': 'other' }), { mode: 0o600 });
const local = async (test: () => Promise<void>): Promise<void> => {
  const selected = environment.KUBERNETES_AXI_CONFIG;
  delete environment.KUBERNETES_AXI_CONFIG;
  try { await test(); } finally { environment.KUBERNETES_AXI_CONFIG = selected; }
};
try {
  if (!process.argv.includes('--b3-only')) {
  await check('CC-008/014-cancellation-cleanup', async () => {
    variant = 'cancel';
    const arrived = new Promise<void>(done => { cancelRequest = done; });
    let child: ReturnType<typeof execFile>;
    const finished = new Promise<void>(done => {
      child = execFile(process.execPath, [cli, 'get', 'pods'], { env: environment, timeout: 20_000 }, () => done());
    });
    await arrived;
    child!.kill('SIGTERM');
    await finished;
    assert.deepEqual(readdirSync(temporary), []);
    cancelRequest = undefined;
  });
  await check('CC-005-private-inputs', async () => {
    const link = join(directory, 'redirected-config'); symlinkSync(config, link);
    for (const path of [link, config]) {
      if (path === config) chmodSync(config, 0o666);
      try { const result = await run(['--config', path, 'get', 'pods']); assert.equal((decode(result.stdout) as any).error.code, 'CONFIG_INSECURE'); assert.equal(requests.length, 0); }
      finally { chmodSync(config, 0o600); }
    }
  });
  await check('CC-002-partial-environment', async () => {
    environment.KUBERNETES_AXI_ORIGIN = nativeSettings.clusters[0]!.cluster.server;
    try { const result = await run(['get', 'pods']); assert.equal((decode(result.stdout) as any).error.code, 'CONFIG_INVALID'); assert.equal(requests.length, 0); }
    finally { delete environment.KUBERNETES_AXI_ORIGIN; }
  });
  await check('CC-001-profile-isolation', async () => {
    environment.KUBERNETES_AXI_ORIGIN = 'https://poison.invalid';
    try { assert.equal((await compact('--profile', 'selected', 'get', 'pods')).source, 'file:selected'); }
    finally { delete environment.KUBERNETES_AXI_ORIGIN; }
  });
  await check('CC-001-file-selection-precedence', async () => {
    const original = readFileSync(config);
    const settings = JSON.parse(original.toString());
    settings.profiles.decoy = { ...settings.profiles.selected, namespace: 'decoy' };
    try {
      writeFileSync(config, JSON.stringify(settings));
      environment.KUBERNETES_AXI_PROFILE = 'decoy';
      assert.equal((await compact('get', 'pods')).pods[0].name, 'decoy-pod');
      assert.equal((await compact('--profile', 'selected', 'get', 'pods')).pods[0].name, 'resource-008');
      delete environment.KUBERNETES_AXI_PROFILE;
      assert.equal((await compact('get', 'pods')).source, 'file:selected');
      delete settings.defaultProfile; writeFileSync(config, JSON.stringify(settings));
      const ambiguous = await run(['get', 'pods']); assert.equal((decode(ambiguous.stdout) as any).error.code, 'PROFILE_AMBIGUOUS');
      const missing = await run(['--profile', 'missing', 'get', 'pods']); assert.equal((decode(missing.stdout) as any).error.code, 'PROFILE_NOT_FOUND');
      settings.profiles = {}; writeFileSync(config, JSON.stringify(settings));
      const empty = await run(['get', 'pods']); assert.equal((decode(empty.stdout) as any).error.code, 'PROFILE_REQUIRED');
    } finally { delete environment.KUBERNETES_AXI_PROFILE; writeFileSync(config, original); }
  });
  await check('standard-diagnostics', async () => {
    assert.equal((await compact('auth', 'status')).secretSource.env, 'SYNTHETIC_TOKEN');
    assert.deepEqual((await compact('profile', 'list')).profiles, [{ name: 'selected', default: true }]);
    assert.equal((await compact('config', 'path')).path, config);
    assert.equal(requests.length, 0);
  });
  await check('live-D1-continuation', async () => {
    const first = await compact('get', 'pods');
    assert.equal(first.complete, false);
    const next = await compact('get', 'pods', '--continue', first.continue);
    assert.deepEqual(next.pods, []);
    assert.equal(next.complete, true);
    assert(requests.some(path => new URL(path, 'https://local').searchParams.get('continue') === first.continue));
  });
  await check('live-D1-expired-continuation', async () => {
    override = { path: '/api/v1/namespaces/kube-system/pods', envelope: { status: 410, headers: {}, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Expired', message: 'The continuation expired', code: 410 } } };
    const result = await run(['get', 'pods', '--continue=expired']);
    assert.equal((decode(result.stdout) as any).error.code, 'RESOURCE_EXPIRED');
  });
  for (const [args, path, status, reason, code] of [
    [['logs', 'missing'], '/api/v1/namespaces/kube-system/pods/missing', 404, 'NotFound', 'RESOURCE_NOT_FOUND'],
    [['logs', 'resource-008', '-c', 'missing'], '/api/v1/namespaces/kube-system/pods/resource-008/log', 400, 'BadRequest', 'BAD_REQUEST'],
    [['logs', 'resource-008', '--previous'], '/api/v1/namespaces/kube-system/pods/resource-008/log', 400, 'BadRequest', 'BAD_REQUEST'],
    [['get', 'pods', '-l', 'bad selector!!'], '/api/v1/namespaces/kube-system/pods', 400, 'BadRequest', 'BAD_REQUEST'],
    [['explain', 'missing'], '', 404, 'NotFound', 'RESOURCE_NOT_FOUND'],
  ] as const) await check(`live-D2-${args.join(' ')}`, async () => {
    if (path) override = { path, envelope: { status, headers: {}, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason, message: `${reason}: synthetic read failure`, code: status } } };
    const result = await run([...args]);
    const upstream = await run(['native', '--', ...args]);
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.equal((decode(result.stdout) as any).error.code, code, result.stdout + result.stderr + upstream.stderr);
    if (path && !args.some(arg => arg === '-c')) assert.equal((decode(result.stdout) as any).error.upstreamStatus, status);
  });
  await check('live-D2-invalid-container-namespace-prefix', async () => {
    const result = await run(['-n', 'kube-system', 'logs', 'resource-008', '-c', 'missing']);
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.equal((decode(result.stdout) as any).error.code, 'BAD_REQUEST', result.stdout);
    assert.equal(result.stderr, '');
    assert(!requests.some(path => path.includes('/log')));
  });
  await check('live-D2-invalid-container-native-context-prefix', async () => local(async () => {
    const result = await run(['--native-config', nativeFile, '--context', 'local', 'logs', 'resource-008', '-c', 'missing']);
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.equal((decode(result.stdout) as any).error.code, 'BAD_REQUEST', result.stdout);
    assert.equal(result.stderr, '');
    assert(!requests.some(path => path.includes('/log')));
  }));
  await check('live-D3-missing-exec-pod', async () => {
    environment.KUBERNETES_AXI_READ_ONLY = 'false';
    try {
      const result = await run(['prepare', '--', 'exec', 'missing', '--', 'true']);
      assert.equal((decode(result.stdout) as any).error.code, 'RESOURCE_NOT_FOUND');
    } finally { environment.KUBERNETES_AXI_READ_ONLY = 'true'; }
  });
  for (const [status, code] of [[400, 'BAD_REQUEST'], [404, 'RESOURCE_NOT_FOUND']] as const) await check(`live-D2-plain-text-${status}`, async () => {
    override = { path: '/api/v1/namespaces/kube-system/pods', envelope: { status, headers: { 'Content-Type': 'text/plain' }, body: 'synthetic API rejection' } };
    const result = await run(['get', 'pods']);
    const failure = (decode(result.stdout) as any).error;
    assert.equal(failure.code, code, result.stdout);
    assert.equal(failure.upstreamStatus, status);
  });
  for (const command of ['preview', 'confirm']) await check(`live-D3-missing-request-${command}`, async () => {
    environment.KUBERNETES_AXI_READ_ONLY = 'false';
    try {
      const result = await run([command, '11111111-1111-4111-8111-111111111111', ...(command === 'confirm' ? ['--digest', '0'.repeat(64)] : [])]);
      assert.equal((decode(result.stdout) as any).error.code, 'REQUEST_NOT_FOUND');
    } finally { environment.KUBERNETES_AXI_READ_ONLY = 'true'; }
  });
  for (const args of [['doctor'], ['auth', 'status']]) await check(`live-D4-native-${args.join(' ')}`, async () => local(async () => {
    const result = await compact('--native-config', nativeFile, ...args);
    assert.match(result.source, /^native:/);
    assert.equal(result.auth, 'token');
    assert.equal(result.connectivity, 'not checked');
    assert.equal(requests.length, 0);
  }));
  await check('live-D4-native-config-path', async () => local(async () => {
    assert.deepEqual((await compact('--native-config', nativeFile, 'config', 'path')).paths, [nativeFile]);
    assert.equal(requests.length, 0);
  }));
  await check('live-D4-native-profile-list-hint', async () => local(async () => {
    const result = await run(['--native-config', nativeFile, 'profile', 'list']);
    assert.match((decode(result.stdout) as any).error.message, /Omit --native-config/);
    assert.deepEqual((await compact('--config', config, 'profile', 'list')).profiles, [{ name: 'selected', default: true }]);
    assert.equal(requests.length, 0);
  }));
  await check('live-D4-native-invalid-configuration', async () => local(async () => {
    const original = readFileSync(nativeFile);
    try {
      writeFileSync(nativeFile, JSON.stringify({ ...nativeSettings, 'current-context': 'missing' }));
      const result = await run(['--native-config', nativeFile, 'doctor']);
      assert.equal((decode(result.stdout) as any).error.code, 'CONFIG_INVALID');
      assert.equal(requests.length, 0);
    } finally { writeFileSync(nativeFile, original); }
  }));
  await check('live-D5-rollout-status-explicit-snapshot', async () => {
    variant = 'rollout-snapshot';
    assert.match((await compact('rollout', 'status', 'deployment/selected', '--watch=false')).text, /successfully rolled out/);
    const beforeRefusal = requests.length;
    const result = await run(['rollout', 'status', 'deployment/selected']);
    assert.equal((decode(result.stdout) as any).error.code, 'USAGE');
    assert.equal(requests.length, beforeRefusal);
  });
  for (const resource of ['pod/selected', 'pods,events', 'all']) await check(`live-D6-resource-form-${resource}`, async () => {
    const result = await run(['get', resource]);
    assert.equal(result.code, 2);
    assert.match((decode(result.stdout) as any).error.message, /one resource type/);
    assert.equal(requests.length, 0);
  });
  await check('live-D9-version-with-selection', async () => local(async () => {
    const result = await run(['--native-config', nativeFile, '--version']);
    assert.equal(result.code, 0, result.stdout);
    assert.equal(result.stdout.trim(), JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version);
    assert.equal(requests.length, 0);
  }));
  await check('live-D9-unknown-global-flag', async () => {
    const result = await run(['-o', 'json', 'get', 'pods']);
    assert.equal(result.code, 2);
    assert.match((decode(result.stdout) as any).error.message, /Unknown flag -o for kubernetes-axi/);
  });
  await check('live-D10-readable-secret-file', async () => {
    const original = readFileSync(config);
    const settings = JSON.parse(original.toString());
    const tokenFile = join(directory, 'readable-token');
    writeFileSync(tokenFile, 'synthetic-selected-token', { mode: 0o644 });
    settings.profiles.selected.token = { file: tokenFile };
    try {
      writeFileSync(config, JSON.stringify(settings));
      const result = await run(['doctor']);
      assert.match((decode(result.stdout) as any).error.message, /inaccessible to group and others/);
      assert.equal(requests.length, 0);
    } finally { writeFileSync(config, original); }
  });
  await check('live-D12-explicit-missing-config', async () => {
    const result = await run(['--config', join(directory, 'missing-config'), 'doctor']);
    assert.equal((decode(result.stdout) as any).error.code, 'CONFIG_NOT_FOUND');
    assert.equal(requests.length, 0);
  });
  for (const [args, code] of [
    [['create', '-f', join(directory, 'missing-manifest.yaml')], 'INPUT_NOT_FOUND'],
    [['delete', 'pod'], 'USAGE'],
    [['scale', 'deployment', 'missing', '--replicas=1'], 'RESOURCE_NOT_FOUND'],
  ] as const) await check(`live-D12-preparation-${code}`, async () => {
    environment.KUBERNETES_AXI_READ_ONLY = 'false';
    try {
      const result = await run(['prepare', '--', ...args]);
      assert.equal((decode(result.stdout) as any).error.code, code, result.stdout + result.stderr);
    } finally { environment.KUBERNETES_AXI_READ_ONLY = 'true'; }
  });
  await check('CC-009-native-selection', async () => local(async () => {
    const saved = environment.KUBECONFIG;
    environment.KUBECONFIG = `${decoyFile}:${nativeFile}`;
    const original = readFileSync(nativeFile);
    try {
      const result = await run(['--native-config', 'ambient', 'native', '--', '--context=local', 'get', 'pods', '-o', 'json']);
      assert.equal(result.code, 0, result.stdout + result.stderr);
      const output = JSON.parse(result.stdout);
      assert.equal(output.items[0].metadata.name, 'resource-008');
      assert.equal((await compact('--native-config', 'ambient', 'get', 'pods')).pods[0].name, 'decoy-pod');
      assert.deepEqual(readFileSync(nativeFile), original);
      const relative = structuredClone(nativeSettings) as any;
      delete relative.clusters[0].cluster['certificate-authority-data'];
      relative.clusters[0].cluster['certificate-authority'] = 'ca.crt';
      writeFileSync(nativeFile, JSON.stringify(relative));
      assert.equal((await compact('--native-config', nativeFile, 'get', 'pods')).pods[0].name, 'resource-008');
      assert.deepEqual(readdirSync(temporary), []);
    } finally { environment.KUBECONFIG = saved; writeFileSync(nativeFile, original); }
  }));
  await check('CC-009-native-impersonation-refused', async () => local(async () => {
    const original = readFileSync(nativeFile);
    try {
      for (const [field, value] of [['as', 'administrator'], ['as-uid', 'synthetic-uid'], ['as-groups', ['system:masters']], ['as-user-extra', { scope: ['synthetic'] }]] as const) {
        const settings = structuredClone(nativeSettings);
        settings.users[0]!.user[field] = value;
        writeFileSync(nativeFile, JSON.stringify(settings));
        for (const args of [['get', 'pods'], ['native', '--', 'get', 'pods']]) {
          const result = await run(['--native-config', nativeFile, ...args]);
          assert.equal(result.code, 2, result.stdout + result.stderr);
          assert.deepEqual((decode(result.stdout) as any).error, { code: 'USAGE', message: 'Native kubeconfig impersonation is unavailable under the isolated bounded-read policy (impersonation).' });
          assert.equal(requests.length, 0);
          assert.deepEqual(readdirSync(temporary), []);
        }
      }
    } finally { writeFileSync(nativeFile, original); }
  }));
  await check('CC-009-native-source-edit', async () => local(async () => {
    const original = readFileSync(nativeFile);
    const decoy = readFileSync(decoyFile);
    environment.KUBERNETES_AXI_READ_ONLY = 'false';
    try {
      const result = await run(['--native-config', nativeFile, 'native', '--', 'config', 'use-context', 'other']);
      assert.equal(result.code, 0, result.stdout + result.stderr);
      const current = await run(['--native-config', nativeFile, 'native', '--', 'config', 'current-context']);
      assert.equal(current.stdout, 'other\n'); assert.deepEqual(readFileSync(decoyFile), decoy); assert.equal(requests.length, 0);
      const beforeFailure = readFileSync(nativeFile);
      const failure = await run(['--native-config', nativeFile, 'native', '--', 'config', 'use-context', 'missing']);
      assert.notEqual(failure.code, 0); assert.deepEqual(readFileSync(nativeFile), beforeFailure);
    } finally { writeFileSync(nativeFile, original); environment.KUBERNETES_AXI_READ_ONLY = 'true'; }
  }));
  await check('R10-helper-mutations-refused-before-acquisition', async () => local(async () => {
    const original = readFileSync(nativeFile);
    const counter = join(directory, 'mutation-helper-count');
    const helper = structuredClone(nativeSettings);
    helper.users[0]!.user = { exec: { apiVersion: 'client.authentication.k8s.io/v1', command: process.execPath, args: [join(root, 'test/credential-helper.ts')], interactiveMode: 'Never', provideClusterInfo: true,
      env: [{ name: 'SYNTHETIC_HELPER_COUNTER', value: counter }] } };
    writeFileSync(nativeFile, JSON.stringify(helper));
    writeFileSync(counter, '0');
    environment.KUBERNETES_AXI_READ_ONLY = 'false';
    try {
      for (const trust of [[], ['--trust-exec']]) {
        for (const args of [
          ['prepare', '--', 'patch', 'configmap', 'selected', '-n', 'synthetic-b3', '--type=merge', '-p', '{"data":{"value":"after"}}'],
          ['server-dry-run', '--', 'create', 'configmap', 'helper-created', '--from-literal=value=after'],
          ['confirm', '00000000-0000-0000-0000-000000000000', '--digest', '0'.repeat(64)],
        ]) {
          const result = await run(['--native-config', nativeFile, ...trust, ...args]);
          assert.equal(result.code, 1, result.stdout + result.stderr);
          const failure = (decode(result.stdout) as any).error;
          assert.equal(failure.code, 'AUTH_HELPER_MUTATION_UNAVAILABLE');
          assert.match(failure.message, /ExecCredential.*principal binding/);
          assert.equal(requests.length, 0);
          assert.equal(readFileSync(counter, 'utf8'), '0');
        }
      }
      const identity = await compact('--native-config', nativeFile, '--trust-exec', 'auth', 'whoami');
      assert.equal(identity.reviews[0].status.userInfo.username, 'synthetic-identity');
      const access = await compact('--native-config', nativeFile, '--trust-exec', 'auth', 'can-i', 'get', 'pods');
      assert.equal(access.reviews[0].status.allowed, true);
    } finally { writeFileSync(nativeFile, original); environment.KUBERNETES_AXI_READ_ONLY = 'true'; }
  }));
  await check('helper-native-passthrough-write', async () => local(async () => {
    const original = readFileSync(nativeFile);
    const counter = join(directory, 'passthrough-helper-count');
    const helper = structuredClone(nativeSettings);
    helper.users[0]!.user = { exec: { apiVersion: 'client.authentication.k8s.io/v1', command: process.execPath, args: [join(root, 'test/credential-helper.ts')], interactiveMode: 'Never', provideClusterInfo: true,
      env: [{ name: 'SYNTHETIC_HELPER_COUNTER', value: counter }] } };
    writeFileSync(nativeFile, JSON.stringify(helper));
    writeFileSync(counter, '0');
    delete environment.KUBERNETES_AXI_READ_ONLY;
    const before = identities.length;
    const beforeMutations = mutationEffects.length;
    try {
      const manifest = join(directory, 'helper-direct.json');
      const body = { apiVersion: 'v1', kind: 'ConfigMap', metadata: { name: 'helper-direct', namespace: 'synthetic-b3' }, data: { value: 'after' } };
      const path = '/api/v1/namespaces/synthetic-b3/configmaps';
      writeFileSync(manifest, JSON.stringify(body));
      const result = await run(['--native-config', nativeFile, '--trust-exec', 'native', '--', 'create', `--raw=${path}`, '-f', manifest]);
      assert.equal(result.code, 0, result.stdout + result.stderr);
      const writes = mutationEffects.slice(beforeMutations);
      assert.deepEqual(writes.map(({ method, path, body }) => ({ method, path, body })), [{ method: 'POST', path, body }]);
      assert(helperTokens.some(token => writes[0]!.authorization === `Bearer ${token}`));
      assert(identities.slice(before).every(identity => helperTokens.some(token => identity === `Bearer ${token}`)));
      assert.notEqual(readFileSync(counter, 'utf8'), '0');
    } finally { writeFileSync(nativeFile, original); environment.KUBERNETES_AXI_READ_ONLY = 'true'; }
  }));
  await check('CC-012-helper-renewal-redaction', async () => local(async () => {
    const original = readFileSync(nativeFile);
    const counter = join(directory, 'helper-count');
    const helper = structuredClone(nativeSettings);
    helper.users[0]!.user = { exec: { apiVersion: 'client.authentication.k8s.io/v1', command: process.execPath, args: [join(root, 'test/credential-helper.ts')], interactiveMode: 'Never', provideClusterInfo: true,
      env: [{ name: 'SYNTHETIC_HELPER_COUNTER', value: counter }] } };
    writeFileSync(nativeFile, JSON.stringify(helper));
    identities.length = 0;
    override = { path: '/api/v1/namespaces/kube-system/pods', envelope: { status: 200, headers: {}, body: { kind: 'PodList', apiVersion: 'v1', metadata: { continue: helperTokens.flatMap(token => [token, encodeURIComponent(token), Buffer.from(token).toString('base64')]).join('|') }, items: [] } } };
    try {
      const untrusted = await run(['--native-config', nativeFile, 'get', 'pods']);
      assert.equal((decode(untrusted.stdout) as any).error.code, 'AUTH_HELPER_UNTRUSTED'); assert.equal(requests.length, 0);
      const result = await run(['--native-config', nativeFile, '--trust-exec', 'get', 'pods']);
      assert.equal(result.code, 0, result.stdout + result.stderr);
      assert.equal((decode(result.stdout) as any).continue, Array(6).fill('[REDACTED]').join('|'));
      assert(identities.includes(`Bearer ${helperTokens[0]}`)); assert(identities.includes(`Bearer ${helperTokens[1]}`));
      assert(Number(readFileSync(counter, 'utf8')) >= 2);
      writeFileSync(counter, '0');
      override = { path: '/api/v1/namespaces/kube-system/pods/resource-008/log', envelope: { status: 200, headers: { 'Content-Type': 'text/plain' }, body: helperTokens.flatMap(token => [token, encodeURIComponent(token), Buffer.from(token).toString('base64')]).join('|') } };
      const native = await run(['--native-config', nativeFile, '--trust-exec', 'native', '--', 'logs', 'resource-008']);
      assert.equal(native.code, 0, native.stdout + native.stderr);
      assert.equal(native.stdout, Array(6).fill('[REDACTED]').join('|'));
      writeFileSync(counter, '0');
      override = { path: '/api/v1/namespaces/kube-system/pods', envelope: { status: 200, headers: {}, body: { kind: 'PodList', apiVersion: 'v1', metadata: {}, items: helperTokens.map(token => ({ metadata: { name: 'synthetic-pod', namespace: 'kube-system', annotations: { synthetic: token } } })) } } };
      const nativeJson = await run(['--native-config', nativeFile, '--trust-exec', 'native', '--', 'get', 'pods', '-o', 'json']);
      assert.equal(nativeJson.code, 0, nativeJson.stdout + nativeJson.stderr);
      assert.deepEqual(JSON.parse(nativeJson.stdout).items.map((item: any) => item.metadata.annotations.synthetic), ['[REDACTED]', '[REDACTED]']);
      environment.SYNTHETIC_HELPER_FAILURE = 'true';
      const failure = await run(['--native-config', nativeFile, '--trust-exec', 'native', '--', 'get', 'pods']);
      assert.notEqual(failure.code, 0); assert(!`${failure.stdout}${failure.stderr}`.includes(helperTokens[0]!));
      assert.deepEqual(readdirSync(temporary), []);
    } finally { delete environment.SYNTHETIC_HELPER_FAILURE; writeFileSync(nativeFile, original); }
  }));
  const lists = [
    ['AC-004', 'P-004', 'namespaces', undefined, 'phase'],
    ['AC-005', 'P-005', 'nodes', undefined, 'ready'],
    ['AC-006', 'P-006', 'pods', 'kube-system', 'phase'],
    ['AC-007', 'P-007', 'events', 'kube-system', undefined],
    ['AC-008', 'P-008', 'deployments', 'default', 'desired'],
  ] as const;
  for (const [id, retained, type, namespace, field] of lists) await check(id, async () => {
    const args = ['get', type, ...(namespace ? ['-n', namespace] : [])];
    const expected = fixture(retained).body;
    const output = await compact(...args);
    assert.deepEqual(output[type].map((item: any) => item.name), expected.items.map((item: any) => item.metadata.name));
    assert.equal(output.continue, expected.metadata.continue ?? '');
    assert.equal(output.complete, !expected.metadata.continue);
    if (field === 'phase') assert.equal(output[type][0].phase, expected.items[0].status.phase);
    if (field === 'ready') assert.equal(output[type][0].ready, expected.items[0].status.conditions.find((condition: any) => condition.type === 'Ready').status);
    if (field === 'desired') assert.equal(output[type][0].desired, expected.items[0].spec.replicas);
    const native = await run(['native', '--', ...args, '-o', 'json']);
    assert.equal(native.code, 0, native.stderr);
    assert.deepEqual(JSON.parse(native.stdout).items.map((item: any) => item.metadata.name), expected.items.map((item: any) => item.metadata.name));
  });
  await check('AC-011-PRESENT', async () => {
    const output = await compact('get', 'pod', 'resource-008');
    assert.deepEqual(output.pods, [{ name: 'resource-008', namespace: 'kube-system', phase: 'Running' }]);
    const native = await run(['native', '--', 'get', 'pod', 'resource-008', '-o', 'json']);
    assert.equal(native.code, 0, native.stderr); assert.equal(JSON.parse(native.stdout).metadata.name, 'resource-008');
  });
  for (const [id, args, path, envelope, code, nativeMeaning] of [
    ['AC-011', ['get', 'pods', 'axi-design-nonexistent-probe'], '/api/v1/namespaces/kube-system/pods/axi-design-nonexistent-probe', fixture('P-012'), 'RESOURCE_NOT_FOUND', /Error from server \(NotFound\): pods "axi-design-nonexistent-probe" not found/],
    ['AC-009', ['top', 'node'], '/apis/metrics.k8s.io/v1beta1/nodes', fixture('P-009'), 'API_UNAVAILABLE', /Error from server \(NotFound\):[^\n]*get nodes\.metrics\.k8s\.io/],
    ['denied', ['get', 'pods'], '/api/v1/namespaces/kube-system/pods', { status: 403, headers: {}, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Forbidden', message: 'Forbidden', code: 403 } }, 'ACCESS_DENIED', /Error from server \(Forbidden\):/],
    ['expiry', ['get', 'pods'], '/api/v1/namespaces/kube-system/pods', { status: 410, headers: {}, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Expired', message: 'Expired', code: 410 } }, 'RESOURCE_EXPIRED', /Error from server \(Expired\):/],
    ['credential-expiry', ['get', 'pods'], '/api/v1/namespaces/kube-system/pods', { status: 401, headers: {}, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Unauthorized', message: 'Unauthorized', code: 401 } }, 'AUTH_REQUIRED', /You must be logged in to the server/],
    ['schema-unavailable', ['explain', 'pods'], '/openapi/v3/api/v1', { status: 404, headers: {}, body: { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'NotFound', message: 'NotFound', code: 404 } }, 'SCHEMA_UNAVAILABLE', /failed to fetch openapi schema for api\/v1/],
    ['malformed', ['get', 'pods'], '/api/v1/namespaces/kube-system/pods', 'malformed', 'UPSTREAM_INVALID', /invalid character|unexpected end of JSON/],
    ['timeout', ['get', 'pods'], '/api/v1/namespaces/kube-system/pods', 'timeout', 'UPSTREAM_TIMEOUT', /deadline exceeded|timed out|Timeout/],
  ] as const) await check(id, async () => {
    override = { path, envelope: envelope as Envelope | 'malformed' | 'timeout' | 'oversize' };
    const result = await run([...args]); assert.equal(result.code, 1, result.stdout); assert.equal((decode(result.stdout) as any).error.code, code);
    const native = await run(['native', '--', ...args]); assert.equal(native.code, 1, native.stdout + native.stderr); assert.match(native.stdout + native.stderr, nativeMeaning);
  });
  await check('RBAC-impersonation-passes-to-the-api-server', async () => {
    const identity = ['--as=synthetic-reader', '--as-group=synthetic-team', '--as-group=synthetic-auditors', '--as-uid=synthetic-uid'];
    const sent = ['impersonate-group=synthetic-auditors', 'impersonate-group=synthetic-team', 'impersonate-uid=synthetic-uid', 'impersonate-user=synthetic-reader'];
    const impersonated = { user: 'synthetic-reader', groups: ['synthetic-team', 'synthetic-auditors'], uid: 'synthetic-uid' };
    const arrived = async (args: string[]): Promise<{ code: number; stdout: string; stderr: string }> => {
      impersonations.length = 0;
      const result = await run(args);
      assert.equal(result.code, 0, `${args.join(' ')}: ${result.stdout}${result.stderr}`);
      assert.deepEqual([...new Set(impersonations)].sort(), sent, args.join(' '));
      return result;
    };
    assert.match((await arrived(['native', '--', 'get', 'pods', '-o', 'name', ...identity])).stdout, /pod\/resource-008/);
    const described = decode((await arrived(['describe', 'pod', 'resource-008', ...identity])).stdout) as any;
    assert.deepEqual(described.impersonated, impersonated);
    for (const review of [['auth', 'can-i', 'get', 'pods'], ['auth', 'whoami']]) {
      const compactReview = decode((await arrived([...review, ...identity])).stdout) as any;
      assert.deepEqual(compactReview.impersonated, impersonated, review.join(' '));
      assert.ok(compactReview.reviews.length > 0, review.join(' '));
      assert.match((await arrived(['native', '--', ...review, ...identity])).stdout, review[1] === 'whoami' ? /synthetic-identity/ : /^yes/m);
    }
    const denied = await run(['native', '--', 'get', 'pods', '--as=denied-user']);
    assert.equal(denied.code, 1, denied.stdout + denied.stderr);
    assert.match(denied.stdout + denied.stderr, /cannot impersonate resource "users"/);
    for (const [args, message] of [
      [['native', '--', 'get', 'pods', '--as='], /^Supply nonempty values for --as, --as-group and --as-uid\.$/],
      [['auth', 'can-i', 'get', 'pods', '--as=synthetic-reader', '--as-group='], /^Supply nonempty values/],
      [['auth', 'whoami', '--as-uid='], /^Supply nonempty values/],
      [['auth', 'can-i', 'get', 'pods', '--as-group=synthetic-team'], /^--as-group and --as-uid require --as\.$/],
      [['native', '--', 'auth', 'whoami', '--as-uid=synthetic-uid'], /^--as-group and --as-uid require --as\.$/],
      [['describe', 'pod', 'resource-008', '--as-group=synthetic-team'], /^--as-group and --as-uid require --as\.$/],
    ] as const) {
      const before = requests.length;
      const refused = await run([...args]);
      assert.equal(refused.code, 2, `${args.join(' ')}: ${refused.stdout}`);
      assert.match((decode(refused.stdout) as any).error.message, message, args.join(' '));
      assert.equal(requests.length, before, args.join(' '));
    }
    const compactGet = await run(['get', 'pods', '--as=synthetic-reader']);
    assert.equal(compactGet.code, 2, compactGet.stdout);
    assert.match((decode(compactGet.stdout) as any).error.message, /--as requires native -- get/);
    environment.KUBERNETES_AXI_READ_ONLY = 'false';
    try {
      const policy = (flag: string): RegExp => new RegExp(`--${flag} is unavailable under the isolated bounded-read policy \\(impersonation\\)`);
      for (const [args, message] of [
        [['prepare', '--', 'delete', 'pod', 'resource-008', '--as=synthetic-reader'], policy('as')],
        [['server-dry-run', '--', 'delete', 'pod', 'resource-008', '--as=synthetic-reader'], policy('as')],
        [['server-dry-run', '--', 'delete', 'pod', 'resource-008', '--as=synthetic-reader', '--as-group=synthetic-team'], policy('as')],
        [['server-dry-run', '--', 'delete', 'pod', 'resource-008', '--as-group=synthetic-team'], /^--as-group and --as-uid require --as\.$/],
        [['server-dry-run', '--', 'delete', 'pod', 'resource-008', '--as-uid=synthetic-uid'], /^--as-group and --as-uid require --as\.$/],
        [['confirm', '00000000-0000-0000-0000-000000000000', '--digest', '0'.repeat(64), '--as=synthetic-reader'], /^Use confirm <request-key> --digest <preview-digest>/],
      ] as const) {
        const before = requests.length;
        const refused = await run([...args]);
        assert.equal(refused.code, 2, `${args.join(' ')}: ${refused.stdout}`);
        assert.match((decode(refused.stdout) as any).error.message, message, args.join(' '));
        assert.equal(requests.length, before, args.join(' '));
      }
    } finally { environment.KUBERNETES_AXI_READ_ONLY = 'true'; }
  });
  await check('RBAC-subresource-reads', async () => {
    const scale = await run(['native', '--', 'get', 'deployment', 'selected', '--subresource=scale', '-o', 'json']);
    assert.equal(scale.code, 0, scale.stdout + scale.stderr);
    assert.equal(JSON.parse(scale.stdout).kind, 'Scale');
    assert.ok(requests.some(request => request.startsWith('/apis/apps/v1/namespaces/kube-system/deployments/selected/scale?')), requests.join(' '));
    const status = await run(['native', '--', 'get', 'pod', 'resource-008', '--subresource=status', '-o', 'json']);
    assert.equal(status.code, 0, status.stdout + status.stderr);
    assert.equal(JSON.parse(status.stdout).status.phase, 'Running');
    for (const args of [
      ['get', 'pod', 'resource-008', '--subresource=proxy'], ['get', 'pod', 'resource-008', '--subresource=exec'], ['get', 'pod', 'resource-008', '--subresource=attach'],
      ['get', 'pod', 'resource-008', '--subresource=portforward'], ['get', 'node', 'synthetic-node', '--subresource=proxy'], ['get', 'pod', 'resource-008', '--subresource=log'],
      ['get', 'serviceaccount', 'default', '--subresource=token'], ['get', 'serviceaccount', 'default', '--subresource=TOKEN'], ['get', 'pod', 'resource-008', '--subresource=Status'],
      ['get', 'pod', 'resource-008', '--subresource=status/exec'], ['auth', 'can-i', 'get', 'pods', '--subresource=exec'],
    ]) {
      const before = requests.length;
      const refused = await run(['native', '--', ...args]);
      assert.equal(refused.code, 2, `${args.join(' ')}: ${refused.stdout}`);
      assert.match((decode(refused.stdout) as any).error.message, /--subresource is unavailable under the isolated bounded-read policy \(rawTransport\)/, args.join(' '));
      assert.equal(requests.length, before, args.join(' '));
    }
  });
  await check('RBAC-raw-get-routes', async () => {
    for (const [route, expected] of [['/healthz', /^ok/], ['/livez/ping', /^ok/], ['/openapi/v2', /"swagger":"2.0"/], ['/api/v1/namespaces/kube-system/pods/resource-008/status', /"phase":"Running"/],
      ['/apis/synthetic.example/v1beta1/namespaces/kube-system/widgets', /synthetic-widget/], ['/api/v1/namespaces/kube-system/pods?watch=false&watch=0', /resource-008/]] as const) {
      const read = await run(['native', '--', 'get', `--raw=${route}`]);
      assert.equal(read.code, 0, `${route}: ${read.stdout}${read.stderr}`);
      assert.match(read.stdout, expected);
    }
    const forbidden = await run(['native', '--', 'get', '--raw=/metrics']);
    assert.equal(forbidden.code, 1, forbidden.stdout + forbidden.stderr);
    assert.match(forbidden.stdout + forbidden.stderr, /cannot get path \\?"\/metrics\\?"|Forbidden/);
    const unclassified = 'EFFECT_UNCLASSIFIED';
    for (const [route, code] of [
      ['/api/v1/namespaces/kube-system/secrets/selected/extra', 'CREDENTIAL_OUTPUT_REFUSED'],
      ['/api/v1/namespaces/kube-system/serviceaccounts/default/token', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/pods/resource-008/exec?command=id', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/pods/resource-008/proxy/metrics', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/pods/resource-008/log?follow=true', 'READ_ONLY'],
      ['/api/v1/watch/namespaces/kube-system/pods', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/pods/resource-008/sub/exec', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/serviceaccounts/default/sub/token', 'READ_ONLY'],
      ['/api/v1/nodes/synthetic-node/proxy/configz', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/pods?watch=0&watch=1', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/pods?WATCH=1', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/pods?watch', 'READ_ONLY'],
      ['/api/v1/namespaces/kube-system/pods/resource-008/log?follow=false&Follow=true', 'READ_ONLY'],
      ['/SECRETS', unclassified], ['/API/v1/secrets', unclassified], ['/api/V1/secrets', unclassified], ['/api/v1/SECRETS', unclassified],
      ['/api/v1/namespaces/kube-system/pods/resource-008/EXEC', unclassified], ['/WATCH/', unclassified], ['/api/v1/WATCH/pods', unclassified],
      ['/prefix/api/v1/namespaces/kube-system/pods', unclassified], ['/prefix/apis/apps/v1/deployments', unclassified], ['/apis/Apps/v1/deployments', unclassified],
      ['/api/v1/namespaces/kube-system/pods;watch=1', unclassified], ['/api/v1/namespaces/kube-system/pods/resource-008;/exec', unclassified],
      ['/logs', unclassified], ['/logs/', unclassified], ['/debug/pprof', unclassified], ['/debug/pprof/profile', unclassified], ['/openapi', unclassified],
      ['/api/v1/pods/', unclassified], ['/apis/apps/v1/namespaces/kube-system/deployments/selected/Scale', unclassified],
      ['/apis/apps/', unclassified], ['/api/v1/namespaces/kube-system/pods ', unclassified], ['/api/v1/namespaces/kube-system/pods\t', unclassified],
      ['/api/v1/namespaces/kube-system/pods\n', unclassified], ['/api/v1/namespaces/kube-system/se\x01crets', unclassified], ['/api/v1/namespaces/kube-system/pods?watch=1 ', unclassified],
    ] as const) {
      const before = requests.length;
      const refused = await run(['native', '--', 'get', `--raw=${route}`]);
      assert.equal(refused.code, 1, `${route}: ${refused.stdout}`);
      assert.equal((decode(refused.stdout) as any).error.code, code, `${route}: ${refused.stdout}`);
      assert.equal(requests.length, before, route);
    }
  });
  await check('help-access-synthetic-commands', async () => {
    for (const [args, access] of [
      [['prepare', '--help'], 'write'], [['preview', '--help'], 'read'], [['confirm', '--help'], 'write'], [['server-dry-run', '--help'], 'write'],
      [['auth', 'status', '--help'], 'read'], [['profile', 'list', '--help'], 'read'], [['config', 'path', '--help'], 'read'], [['doctor', '--help'], 'read'],
    ] as const) assert.equal((await compact(...args)).access, access, args.join(' '));
  });
  await check('effect-access-field', async () => {
    const metadata = JSON.parse(readFileSync(join(root, 'command-metadata.json'), 'utf8')) as { commands: { path: string; effect: string; access: string }[] };
    const reads = new Set(['read', 'localRead', 'authorization', 'local']);
    for (const command of metadata.commands) assert.equal(command.access, reads.has(command.effect) ? 'read' : 'write', command.path);
    assert.equal(metadata.commands.find(command => command.path === 'create token')!.access, 'write');
    assert.equal(metadata.commands.find(command => command.path === 'config view')!.access, 'write');
    const help = await compact('get', '--help');
    assert.equal(help.access, 'read');
  });
  await check('byte-limit', async () => {
    const path = '/api/v1/namespaces/kube-system/pods';
    override = { path, envelope: 'oversize' };
    const result = await run(['get', 'pods']);
    assert.equal(result.code, 1, result.stdout);
    assert.equal((decode(result.stdout) as any).error.code, 'OUTPUT_LIMIT');
    const native = await run(['native', '--', 'get', `--raw=${path}`]);
    assert.equal(native.code, 1, native.stdout + native.stderr);
    const failure = (decode(native.stdout) as any).error;
    assert.equal(failure.code, 'OUTPUT_LIMIT');
    assert.equal(failure.cause, 'byte_limit');
    assert.equal(native.stderr, '');
  });
  for (const type of ['node', 'pod']) for (const stage of ['discovery', 'resource']) await check(`R1-native-prefix-metrics-${type}-${stage}`, async () => local(async () => {
    const settings = structuredClone(nativeSettings);
    settings.clusters[0]!.cluster.server += nativePrefix;
    writeFileSync(nativeFile, JSON.stringify(settings));
    const metricsPath = '/apis/metrics.k8s.io/v1beta1';
    const path = stage === 'discovery' ? metricsPath : `${metricsPath}${type === 'pod' ? '/namespaces/synthetic-space/pods' : '/nodes'}`;
    override = { path, envelope: fixture('P-009') };
    try {
      const result = await run(['--native-config', nativeFile, 'top', type, '-n', 'synthetic-space']);
      assert.equal(result.code, 1, result.stdout);
      assert.equal(result.stderr, '');
      const failure = (decode(result.stdout) as any).error;
      assert.equal(failure.code, 'API_UNAVAILABLE');
      assert.equal(failure.upstreamStatus, 404);
      assert(requests.some(route => new URL(route, 'https://127.0.0.1').pathname === nativePrefix + path), JSON.stringify(requests));
      assert(requests.every(route => route.startsWith(nativePrefix + '/')), JSON.stringify(requests));
    } finally { writeFileSync(nativeFile, JSON.stringify(nativeSettings)); }
  }));
  for (const name of ['forbidden', 'gone', 'timeout', 'unauthorized', 'expired', 'invalid-json']) await check(`failure-reason:${name}`, async () => {
    override = { path: `/api/v1/namespaces/kube-system/pods/${name}`, envelope: { status: 404, headers: {}, body: {
      kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'NotFound', message: `pods "${name}" not found`, details: { name, kind: 'pods' }, code: 404,
    } } };
    const result = await run(['get', 'pods', name]);
    const failure = (decode(result.stdout) as any).error;
    assert.equal(result.code, 1); assert.equal(failure.code, 'RESOURCE_NOT_FOUND'); assert.equal(failure.upstreamStatus, 404);
    const native = await run(['native', '--', 'get', 'pods', name]);
    assert.equal(native.code, 1); assert.equal(native.stdout, ''); assert.match(native.stderr, /Error from server \(NotFound\):/);
    assert(native.stderr.includes(`"${name}"`));
  });
  for (const [status, reason, code] of [[401, 'Unauthorized', 'AUTH_REQUIRED'], [403, 'Forbidden', 'ACCESS_DENIED'], [410, 'Gone', 'RESOURCE_EXPIRED'], [504, 'Timeout', 'UPSTREAM_TIMEOUT']] as const) await check(`schema-reason:${reason}`, async () => {
    override = { path: '/openapi/v3/api/v1', envelope: { status, headers: {}, body: {
      kind: 'Status', apiVersion: 'v1', status: 'Failure', reason, message: `${reason}: openapi schema NotFound timeout`, code: status,
    } } };
    const result = await run(['explain', 'pods']);
    assert.equal(result.code, 1); assert.equal((decode(result.stdout) as any).error.code, code);
  });
  for (const [type, namespace, expected] of [
    ['node', undefined, { name: 'synthetic-node', cpu: '125m', memory: '64Mi' }],
    ['pod', 'synthetic-space', { name: 'synthetic-pod', namespace: 'synthetic-space', cpu: '50m', memory: '48Mi' }],
  ] as const) await check(`AC-009-${type}`, async () => {
    variant = 'metrics';
    const args = ['top', type, ...(namespace ? ['-n', namespace] : [])];
    assert.deepEqual((await compact(...args)).metrics, [expected]);
    const native = await run(['native', '--', ...args]); assert.equal(native.code, 0, native.stderr);
    assert.match(native.stdout, new RegExp(`${expected.name}\\s+${expected.cpu}`)); assert(native.stdout.includes(expected.memory));
  });
  await check('AC-010', async () => {
    assert.equal((await compact('-n', 'kube-system', 'logs', 'resource-008')).logs, fixture('P-010').body);
    const native = await run(['native', '--', 'logs', 'resource-008']); assert.equal(native.code, 0, native.stderr); assert.equal(native.stdout, fixture('P-010').body);
  });
  await check('AC-002-003-026', async () => {
    const discovery = await compact('api-versions'); assert.deepEqual(discovery.versions, fixture('P-002').body.versions); assert(discovery.groups.some((group: any) => group.name === 'apps' && group.preferredVersion === 'apps/v1'));
    assert.deepEqual(discovery.groups.find((group: any) => group.name === 'autoscaling').versions, ['autoscaling/v2', 'autoscaling/v1']);
    assert.deepEqual(discovery.groups.find((group: any) => group.name === 'synthetic.example').versions, ['synthetic.example/v1', 'synthetic.example/v1beta1']);
    const resources = await compact('api-resources'); assert.deepEqual(resources.resources.find((item: any) => item.name === 'widgets'), { name: 'widgets', aliases: ['wd'], namespaced: true, kind: 'Widget', verbs: ['get', 'list'], apiVersion: 'synthetic.example/v1beta1' });
    assert.equal(resources.complete, true);
    assert.equal((await compact('get', 'wd')).widgets[0].name, 'synthetic-widget');
    const native = await run(['native', '--', 'get', 'wd', '-o', 'json']); assert.equal(native.code, 0, native.stderr); assert.equal(JSON.parse(native.stdout).items[0].metadata.name, 'synthetic-widget');
  });
  await check('AC-025', async () => {
    const output = await compact('explain', 'pods', '--api-version=v1', '--output=plaintext'); assert.match(output.text, /Synthetic pod schema/);
    const native = await run(['native', '--', 'explain', 'pods', '--api-version=v1', '--output=plaintext']); assert.equal(native.code, 0, native.stderr); assert.match(native.stdout, /Synthetic pod schema/);
  });
  await check('namespace-decoys', async () => {
    const selected = await compact('get', 'pods', '-n', 'kube-system'); const decoy = await compact('get', 'pods', '-n', 'decoy'); assert.equal(selected.pods[0].name, 'resource-008'); assert.equal(decoy.pods[0].name, 'decoy-pod');
    override = { path: '/api/v1/namespaces/kube-system/pods', envelope: { status: 200, headers: {}, body: { kind: 'PodList', apiVersion: 'v1', metadata: {}, items: [{ metadata: { name: 'decoy-pod', namespace: 'decoy' } }] } } };
    const result = await run(['get', 'pods']); assert.equal((decode(result.stdout) as any).error.code, 'UPSTREAM_INVALID');
  });
  await check('AC-011-filtered-page', async () => { variant = 'namespace-filter'; const output = await compact('get', 'namespaces', '-l', 'name=resource-016'); assert.equal(output.namespaces[0].name, 'resource-016'); assert.equal(output.continue, 'opaque-page-021'); assert(requests.some(path => path.includes('labelSelector=name%3Dresource-016'))); });
  await check('AC-HOME-001', async () => { const home = await compact(); assert.equal(home.source, 'file:selected'); assert.equal(home.context, 'selected'); assert.equal(home.namespace, 'kube-system'); assert.equal(home.kubectlVersion, 'v1.32.2'); assert.equal(home.pods[0].name, 'resource-008'); assert.equal(home.complete, false); });
  await check('home-missing-auth', async () => {
    const saved = environment.SYNTHETIC_TOKEN; environment.SYNTHETIC_TOKEN = '';
    try { const result = await run([]); assert.equal((decode(result.stdout) as any).error.code, 'AUTH_REQUIRED'); assert.equal(requests.length, 0); }
    finally { environment.SYNTHETIC_TOKEN = saved!; }
  });
  for (const args of [
    ['native', '--', 'get', 'secrets', '-o', 'json'],
    ['get', 'pods', '--namespce=other'], ['native', '--', 'get', 'pods', '--profile=cpu'], ['native', '--', 'get', 'pods', '--server=https://example.invalid'],
    ['native', '--', 'exec', 'resource-008', '--', 'sh'], ['native', '--', 'get', 'pods', '--watch'], ['get', 'pods', '--chunk-size=0'],
    ['native', '--', 'scale', 'deployment/demo', '--replicas=2'], ['native', '--', 'create', 'token', 'demo'],
    ['native', '--', 'rollout', 'status', 'deployment/demo'], ['native', '--', 'rollout', 'status', 'deployment/demo', '--watch=true'],
    ['native', '--', 'get', 'pods', '--watch-only'], ['native', '--', 'get', 'pods', '--output-watch-events'], ['logs', 'resource-008', '--follow'],
  ]) await check(`pre-effect:${args.join(' ')}`, async () => { const result = await run(args); assert.notEqual(result.code, 0); assert.equal(requests.length, 0); });
  await check('streaming-disabled', async () => {
    const result = await run(['native', '--', 'get', 'pods', '--watch=false', '--watch-only=false', '--output-watch-events=false', '-o', 'json']);
    assert.equal(result.code, 0, result.stderr); assert.equal(JSON.parse(result.stdout).items[0].metadata.name, 'resource-008');
    const saved = environment.SYNTHETIC_TOKEN; environment.SYNTHETIC_TOKEN = '';
    try {
      const bounded = await run(['native', '--', 'rollout', 'status', 'deployment/demo', '--watch=false']);
      assert.equal((decode(bounded.stdout) as any).error.code, 'AUTH_REQUIRED');
      const streaming = await run(['native', '--', 'rollout', 'status', 'deployment/demo']);
      assert.equal((decode(streaming.stdout) as any).error.code, 'USAGE');
    } finally { environment.SYNTHETIC_TOKEN = saved!; }
  });
  await check('generated-help-offline', async () => {
    const help = await compact('native', '--', 'get', '-Ah'); assert(help.flags.some((flag: any) => flag.name === '--namespace' && flag.short === '-n' && flag.type === 'string')); assert.equal(requests.length, 0);
  });
  for (const args of [['get', 'pods'], ['describe', 'pod', 'resource-008'], ['logs', 'resource-008']] as const) await check(`issue-37-json-projection:${args.join(' ')}`, async () => {
    const expected = await compact(...args);
    const result = await run(['--json', ...args]);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), expected);
    assert.equal(result.stderr, '');
  });
  await check('issue-8-json-legacy-parity', async () => {
    const legacy = await run(['get', 'pods', '-o', 'json']);
    const result = await run(['get', 'pods', '--json']);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), JSON.parse(legacy.stdout));
  });
  for (const args of [['--help'], ['help', 'get'], ['help', 'top', 'pod']] as const) await check(`issue-37-json-help:${args.join(' ')}`, async () => local(async () => {
    const expected = await compact(...args);
    const result = await run(['--json', ...args]);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), expected);
    assert.equal(requests.length, 0);
  }));
  for (const args of [['--json', '--version'], ['--version', '--json']] as const) await check(`issue-37-json-version:${args.join(' ')}`, async () => local(async () => {
    const result = await run([...args]);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.equal(result.stdout.trim(), JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version);
    assert.equal(requests.length, 0);
  }));
  for (const [args, code, status] of [
    [['nonsense'], 'USAGE', 2],
    [['get', 'pods', '--bad-flag'], 'USAGE', 2],
    [['prepare', '--', 'exec', 'selected', '-it', '--', 'true'], 'LOCAL_TERMINAL_REQUIRED', 1],
    [['--json', 'get', 'pods'], 'USAGE', 2],
  ] as const) await check(`issue-37-json-error:${args.join(' ')}`, async () => {
    const result = await run(['--json', ...args]);
    assert.equal(result.code, status, result.stdout + result.stderr);
    assert.equal(JSON.parse(result.stdout).error.code, code);
    assert.equal(result.stderr, '');
    assert.equal(requests.length, 0);
  });
  await check('issue-37-json-missing-auth', async () => local(async () => {
    const result = await run(['--json', 'get', 'pods']);
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.equal(JSON.parse(result.stdout).error.code, 'AUTH_REQUIRED');
    assert.equal(requests.length, 0);
  }));
  await check('issue-37-json-upstream-error', async () => {
    const args = ['get', 'pods', 'axi-design-nonexistent-probe'];
    const expected = await run(args);
    assert.equal(expected.code, 1, expected.stdout + expected.stderr);
    const result = await run(['--json', ...args]);
    assert.equal(result.code, 1, result.stdout + result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), decode(expected.stdout));
    assert.equal(JSON.parse(result.stdout).error.upstreamStatus, 404);
  });
  await check('issue-37-json-redaction', async () => {
    override = { path: '/api/v1/namespaces/kube-system/pods', envelope: { status: 200, headers: {}, body: {
      apiVersion: 'v1', kind: 'PodList', metadata: { resourceVersion: environment.SYNTHETIC_TOKEN }, items: [],
    } } };
    const result = await run(['--json', 'get', 'pods']);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.equal(JSON.parse(result.stdout).resourceVersion, '[REDACTED]');
    assert.equal(result.stdout.includes(environment.SYNTHETIC_TOKEN!), false);
  });
  await check('issue-9-json-native-describe', async () => {
    const expected = await run(['native', '--', 'describe', 'pod', 'resource-008']);
    assert.equal(expected.code, 0, expected.stdout + expected.stderr);
    const result = await run(['--json', 'native', '--', 'describe', 'pod', 'resource-008']);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.equal(result.stdout, expected.stdout);
    assert.equal(result.stderr, expected.stderr);
  });
  await check('issue-37-json-after-native-separator', async () => {
    const result = await run(['native', '--', 'get', 'pods', '--json']);
    assert.equal(result.code, 2, result.stdout + result.stderr);
    const error = (decode(result.stdout) as { error: { code: string; message: string } }).error;
    assert.equal(error.code, 'USAGE');
    assert.match(error.message, /^Unknown flag --json for get\./);
    assert.doesNotMatch(error.message, /Valid flags:.*--json/);
    assert.equal(requests.length, 0);
  });
  for (const command of ['doctor', 'auth status']) await check(`issue-37-json-local-diagnostic:${command}`, async () => {
    const result = await run(['--json', ...command.split(' ')]);
    assert.equal(result.code, 0, result.stdout + result.stderr);
    assert.equal(JSON.parse(result.stdout).connectivity, 'not checked');
    assert.equal(requests.length, 0);
  });
  for (const [args, command] of [
    [['help', 'get'], 'get'],
    [['help', 'top', 'pod'], 'top pod'],
    [['help', 'top', 'node'], 'top node'],
    [['help', 'prepare'], 'prepare'],
    [['help', 'preview'], 'preview'],
    [['help', 'confirm'], 'confirm'],
    [['help', 'server-dry-run'], 'server-dry-run'],
    [['help', 'native', '--', 'get'], 'get'],
    [['native', '--', 'help', 'get'], 'get'],
    [['native', '--', 'help', 'top', 'pod'], 'top pod'],
  ] as const) await check(`issue-6-help-target:${args.join(' ')}`, async () => local(async () => {
    const output = await compact(...args);
    assert.equal(output.command, command);
    assert.notEqual(output.usage, 'help [command]');
    assert.equal(requests.length, 0);
  }));
  for (const prefix of [[], ['native', '--']]) for (const namespace of [
    ['-n', 'kube-system'], ['--namespace', 'kube-system'], ['--namespace=kube-system'], ['-nkube-system'], ['-n', 'help'],
  ]) for (const [target, command] of [[['get'], 'get'], [['top', 'pod'], 'top pod'], [['top', 'node'], 'top node']] as const) {
    const args = [...prefix, ...namespace, 'help', ...target];
    await check(`issue-6-help-inherited-flags:${args.join(' ')}`, async () => local(async () => {
      const output = await compact(...args);
      assert.equal(output.command, command);
      assert.notEqual(output.usage, 'help [command]');
      assert.equal(requests.length, 0);
    }));
  }
  for (const prefix of [[], ['native', '--']]) await check(`issue-6-help-namespace-value:${prefix.join(' ')}`, async () => {
    const path = '/api/v1/namespaces/help/pods';
    override = { path, envelope: { status: 200, headers: {}, body: { apiVersion: 'v1', kind: 'PodList', metadata: {}, items: [] } } };
    const result = await run([...prefix, '-n', 'help', 'get', 'pods', '-o', 'json']);
    assert.equal(result.code, 0, result.stdout);
    assert(requests.some(request => request.split('?')[0] === path));
  });
  for (const args of [
    ['get', 'pods', 'resource-008', '-l', 'app=nonexistent'],
    ['get', 'pod', 'resource-008', '--selector=app=nonexistent'],
    ['get', 'pods', 'resource-008', '--field-selector', 'metadata.name=other'],
    ['top', 'node', 'synthetic-node', '-l', 'app=nonexistent'],
    ['top', 'pod', 'synthetic-pod', '-n', 'synthetic-space', '--selector=app=nonexistent'],
  ]) await check(`issue-11-named-selector:${args.join(' ')}`, async () => {
    const result = await run(args);
    assert.equal(result.code, 2, result.stdout);
    assert.equal((decode(result.stdout) as any).error.code, 'USAGE');
    assert.equal(requests.length, 0);
  });
  await check('issue-11-list-field-selector', async () => {
    const output = await compact('get', 'pods', '--field-selector', 'metadata.name=resource-008');
    assert.equal(output.pods[0].name, 'resource-008');
    assert(requests.some(path => path.includes('fieldSelector=metadata.name%3Dresource-008')));
  });
  for (const [type, namespace, file, path] of [
    ['node', undefined, 'metrics-node-success', '/apis/metrics.k8s.io/v1beta1/nodes/synthetic-node'],
    ['pod', 'synthetic-space', 'metrics-pod-success', '/apis/metrics.k8s.io/v1beta1/namespaces/synthetic-space/pods/synthetic-pod'],
  ] as const) await check(`issue-11-named-top-without-selector:${type}`, async () => {
    const list = fixture(file).body;
    const body = { ...list.items[0], apiVersion: list.apiVersion, kind: list.kind.replace(/List$/, '') };
    override = { path, envelope: { status: 200, headers: {}, body } };
    const output = await compact('top', type, body.metadata.name, ...(namespace ? ['-n', namespace] : []));
    assert.equal(output.metrics[0].name, body.metadata.name);
  });
  for (const [type, namespace, name] of [
    ['node', undefined, 'synthetic-node'],
    ['pod', 'synthetic-space', 'synthetic-pod'],
  ] as const) await check(`issue-11-list-top-selector:${type}`, async () => {
    const output = await compact('top', type, '-l', 'app=selected', ...(namespace ? ['-n', namespace] : []));
    assert.equal(output.metrics[0].name, name);
    assert(requests.some(path => path.includes('labelSelector=app%3Dselected')));
  });
  await check('diff-staged-limit', async () => {
    const result = await run(['native', '--', 'diff', '-f', 'unopened.yaml']);
    assert.equal((decode(result.stdout) as any).error.code, 'NOT_YET_SUPPORTED_STAGED'); assert.equal(requests.length, 0);
  });
  await check('ordered-repeat-flags', async () => {
    const native = await run(['--profile', 'selected', 'native', '--', 'get', 'pods', '-n', 'decoy', '-n', 'kube-system', '-o', 'json']); assert.equal(native.code, 0, native.stderr); assert.equal(JSON.parse(native.stdout).items[0].metadata.namespace, 'kube-system');
  });
  await check('stale-metadata', async () => {
    const path = join(installed, 'command-metadata.json'); const saved = readFileSync(path);
    try { writeFileSync(path, Buffer.concat([saved, Buffer.from(' ')])); const result = await run(['get', 'pods']); assert.equal((decode(result.stdout) as any).error.code, 'METADATA_STALE'); assert.equal(requests.length, 0); }
    finally { writeFileSync(path, saved); }
  });
  }
  for (const [args, code] of [
    [['prepare', '--', 'exec', 'selected', '-i', '--', 'sh'], 1],
    [['prepare', '--', 'exec', 'selected', '-t', '--', 'sh'], 1],
    [['prepare', '--', 'attach', 'selected', '-it'], 1],
    [['prepare', '--', 'attach', 'selected', '-i'], 1],
    [['prepare', '--', 'debug', 'selected', '--image=synthetic:debug'], 1],
    [['prepare', '--', 'debug', 'selected', '--image=synthetic:debug', '--attach=false', '-it'], 1],
    [['port-forward', 'selected', '8080'], 1],
    [['prepare', '--', 'port-forward', 'selected', '8080'], 1],
    [['native', '--', 'get', 'pods', '--watch'], 2],
    [['native', '--', 'get', 'pods', '--watch-only'], 2],
    [['native', '--', 'get', 'pods', '--output-watch-events'], 2],
    [['native', '--', 'logs', 'selected', '--follow'], 2],
    [['logs', 'selected', '--follow'], 2],
  ] as const) for (const mode of ['pipe', 'PTY']) await check(`B5.1-refusal:${mode} ${args.join(' ')}`, async () => {
    const files = readdirSync(directory);
    const command = [process.execPath, cli, ...args].map(arg => `'${arg.replaceAll("'", "'\\''")}'`).join(' ');
    const binary = mode === 'PTY' ? 'script' : process.execPath;
    const argv = mode === 'PTY' ? ['--quiet', '--return', '--command', `stty rows 24 cols 80 && exec ${command}`, '/dev/null'] : [cli, ...args];
    await assert.rejects(execute(binary, argv, { env: { ...environment, KUBERNETES_AXI_READ_ONLY: 'false' }, timeout: 20000 }), (error: unknown) => {
      const result = error as { code: number; stdout: string; stderr: string };
      assert.equal(result.code, code, result.stdout + result.stderr);
      assert.match(result.stdout, /refused before effects/);
      assert(!result.stdout.includes(environment.SYNTHETIC_TOKEN!));
      assert(!result.stderr.includes(environment.SYNTHETIC_TOKEN!));
      return true;
    });
    assert.equal(requests.length, 0);
    assert.deepEqual(readdirSync(directory), files);
    assert.deepEqual(readdirSync(temporary), []);
    assert(!existsSync(programMarker));
  });
  await check('B5.1-native:client version and completion work without credentials', async () => {
    const token = environment.SYNTHETIC_TOKEN;
    environment.SYNTHETIC_TOKEN = '';
    try {
      const version = await run(['native', '--', 'version', '--client=true', '-o', 'json']);
      assert.equal(version.code, 0, version.stdout + version.stderr);
      assert.equal(JSON.parse(version.stdout).clientVersion.gitVersion, 'v1.32.2');
      const completion = await run(['native', '--', 'completion', 'bash']);
      assert.equal(completion.code, 0, completion.stdout + completion.stderr);
      const source = join(directory, 'completion.bash'); writeFileSync(source, completion.stdout);
      const registration = execFileSync('bash', ['-c', 'source "$1"; complete -p kubectl', 'completion', source], { encoding: 'utf8', env: environment });
      assert.match(registration, /-F __start_kubectl kubectl/);
      assert.equal(requests.length, 0);
    } finally { environment.SYNTHETIC_TOKEN = token; }
  });
  await check('B5.2-package:installation and help preserve user-owned session hooks', async () => {
    assert.equal((await run(['--help'])).code, 0);
    for (const path of hooks) assert.equal(readFileSync(join(directory, path), 'utf8'), 'synthetic-user-owned-hook\n');
  });
  await check('B5.1-native:plugin discovery never executes the discovered program', async () => {
    const saved = { PATH: environment.PATH, SYNTHETIC_PROGRAM_MARKER: environment.SYNTHETIC_PROGRAM_MARKER };
    environment.PATH = programs + ':' + dirname(process.execPath); environment.SYNTHETIC_PROGRAM_MARKER = programMarker;
    try {
      const result = await run(['native', '--', 'plugin', 'list']);
      assert.equal(result.code, 0, result.stdout + result.stderr);
      assert(result.stdout.includes(program), result.stdout);
      assert.equal(existsSync(programMarker), false);
      assert.equal(requests.length, 0);
    } finally { Object.assign(environment, saved); }
  });
  for (const args of [
    ['native', '--', 'edit', 'configmap', 'selected'], ['prepare', '--', 'edit', 'configmap', 'selected'],
    ['native', '--', 'synthetic'], ['native', '--', 'kustomize', '.', '--enable-helm', '--helm-command', program], ['native', '--', 'diff', '-f', 'unopened.yaml'],
  ]) await check(`B5.1-native:local program refused before effects ${args.join(' ')}`, async () => {
    const saved = { PATH: environment.PATH, KUBE_EDITOR: environment.KUBE_EDITOR, KUBECTL_EXTERNAL_DIFF: environment.KUBECTL_EXTERNAL_DIFF,
      SYNTHETIC_PROGRAM_MARKER: environment.SYNTHETIC_PROGRAM_MARKER, KUBERNETES_AXI_READ_ONLY: environment.KUBERNETES_AXI_READ_ONLY };
    Object.assign(environment, { PATH: programs + ':' + environment.PATH, KUBE_EDITOR: program, KUBECTL_EXTERNAL_DIFF: program,
      SYNTHETIC_PROGRAM_MARKER: programMarker, KUBERNETES_AXI_READ_ONLY: 'false' });
    try {
      const result = await run(args); assert.notEqual(result.code, 0); assert.equal(requests.length, 0);
      assert.equal(existsSync(programMarker), false);
    } finally { Object.assign(environment, saved); }
  });
  await checkRemote({ server, run, check, environment, directory, requests, cli });
  await checkMutations({ run, check, environment, directory, requests, cli });
  await check('issue-16-native-mutation-context-confirmation', async () => local(async () => {
    environment.KUBERNETES_AXI_READ_ONLY = 'false';
    const settings = structuredClone(nativeSettings);
    settings.contexts[1]!.context.namespace = 'synthetic-b3';
    writeFileSync(nativeFile, JSON.stringify(settings));
    const selected = ['--native-config', nativeFile];
    const target = '/api/v1/namespaces/synthetic-b3/configmaps/context-selected';
    const decoy = '/api/v1/namespaces/synthetic-b3/configmaps/context-decoy';
    try {
      for (const name of ['context-selected', 'context-decoy']) {
        const prepared = await compact(...selected, 'prepare', '--', 'create', 'configmap', name, '-n', 'synthetic-b3', '--from-literal=value=before');
        const preview = await compact(...selected, 'preview', prepared.request);
        assert.equal((await compact(...selected, 'confirm', prepared.request, '--digest', preview.digest)).state, 'complete');
      }
      const before = await run([...selected, 'native', '--', 'get', `--raw=${decoy}`]);
      assert.equal(before.code, 0, before.stdout + before.stderr);
      const prepared = await compact(...selected, 'prepare', '--', 'patch', 'configmap', 'context-selected', '--context=other', '--type=merge', '-p', '{"data":{"value":"context-selected"}}');
      const preview = await compact(...selected, 'preview', prepared.request);
      const start = requests.length;
      const wrong = await run([...selected, 'confirm', prepared.request, '--digest', preview.digest]);
      assert.equal((decode(wrong.stdout) as { error: { code: string } }).error.code, 'PREVIEW_MISMATCH');
      assert.equal(requests.length, start, 'Wrong context must fail before API contact');
      const confirmed = await compact(...selected, 'confirm', prepared.request, '--digest', preview.digest, '--context', 'other');
      assert.equal(confirmed.state, 'complete');
      assert.match(preview.help[0], /--context 'other'/);
      const read = await run([...selected, 'native', '--', 'get', `--raw=${target}`]);
      assert.equal(read.code, 0, read.stdout + read.stderr);
      assert.equal((JSON.parse(read.stdout) as { data: { value: string } }).data.value, 'context-selected');
      const after = await run([...selected, 'native', '--', 'get', `--raw=${decoy}`]);
      assert.equal(after.code, 0, after.stdout + after.stderr);
      assert.deepEqual(JSON.parse(after.stdout), JSON.parse(before.stdout));
    } finally {
      writeFileSync(nativeFile, JSON.stringify(nativeSettings)); environment.KUBERNETES_AXI_READ_ONLY = 'true';
    }
  }));
  for (const operation of ['exec', 'attach'] as const) await check(`issue-22-native-${operation}-context-confirmation`, async () => local(async () => {
    environment.KUBERNETES_AXI_READ_ONLY = 'false';
    const settings = structuredClone(nativeSettings);
    settings.contexts[0]!.context.namespace = 'synthetic-remote';
    writeFileSync(nativeFile, JSON.stringify(settings));
    const selected = ['--native-config', nativeFile];
    try {
      const prepared = await compact(...selected, 'prepare', '--', operation, 'selected', '--context=local', '-c', 'selected-container', ...(operation === 'exec' ? ['--', 'true'] : ['--quiet']));
      const preview = await compact(...selected, 'preview', prepared.request);
      const result = await run([...selected, 'confirm', prepared.request, '--digest', preview.digest]);
      assert.equal(result.code, 0, result.stdout + result.stderr);
      assert.deepEqual(JSON.parse(result.stdout), operation === 'exec' ? ['true'] : []);
      assert.equal(result.stderr, 'diagnostic\n');
    } finally {
      writeFileSync(nativeFile, JSON.stringify(nativeSettings)); environment.KUBERNETES_AXI_READ_ONLY = 'true';
    }
  }));
  if (selectedArtium) await checkB4Host({ artium: selectedArtium, directory, cli, environment, server, check, run });
  await check('R6-native-prefix-all-operation-paths', async () => local(async () => {
    variant = 'native-prefix'; environment.KUBERNETES_AXI_READ_ONLY = 'false';
    const settings = structuredClone(nativeSettings);
    settings.clusters[0]!.cluster.server += nativePrefix;
    settings.contexts[0]!.context.namespace = 'synthetic-b3';
    writeFileSync(nativeFile, JSON.stringify(settings));
    const before = structuredClone(rootDecoy);
    const native = async (args: string[]): Promise<any> => {
      const result = await run(['--native-config', nativeFile, ...args]);
      assert.equal(result.code, 0, result.stdout + result.stderr); return decode(result.stdout);
    };
    try {
      const saved = await native(['prepare', '--', 'create', 'configmap', 'prefixed', '-n', 'synthetic-b3', '--from-literal=value=selected']);
      const preview = await native(['preview', saved.request]);
      const committed = await native(['confirm', saved.request, '--digest', preview.digest]);
      assert.equal(committed.state, 'complete');
      for (const raw of [['--raw=/api/v1/namespaces/synthetic-b3/configmaps/prefixed'], ['--raw', '/api/v1/namespaces/synthetic-b3/configmaps/prefixed']]) {
        const read = await run(['--native-config', nativeFile, 'native', '--', '--context=local', 'get', ...raw]);
        assert.equal(read.code, 0, read.stdout + read.stderr);
        assert.equal((JSON.parse(read.stdout) as { data: { value: string } }).data.value, 'selected');
      }
      await native(['server-dry-run', '--', 'patch', 'configmap', 'prefixed', '-n', 'synthetic-b3', '--type=merge', '-p', '{"data":{"value":"dry-run"}}']);
      assert.equal((await native(['auth', 'whoami'])).reviews[0].status.userInfo.username, 'synthetic-identity');
      assert.equal((await native(['auth', 'can-i', 'get', 'configmaps', '-n', 'synthetic-b3'])).reviews[0].status.allowed, true);
      const patch = await native(['prepare', '--', 'patch', 'configmap', 'prefixed', '-n', 'synthetic-b3', '--type=merge', '-p', '{"data":{"value":"reconciled"}}']);
      const patchPreview = await native(['preview', patch.request]);
      const args = ['--native-config', nativeFile, 'confirm', patch.request, '--digest', patchPreview.digest];
      const uncertain = await run(args);
      assert.equal(uncertain.code, 1, uncertain.stdout + uncertain.stderr);
      assert.equal((decode(uncertain.stdout) as any).results[0].observed[0].name, 'prefixed');
      const start = requests.length;
      const reconciled = await run(args);
      assert.equal(reconciled.code, 1, reconciled.stdout + reconciled.stderr);
      assert.equal((decode(reconciled.stdout) as any).results.at(-1).outcome, 'reconciled_without_retry');
      assert.deepEqual(requests.slice(start), [nativePrefix + '/api/v1/namespaces/synthetic-b3/configmaps/prefixed']);
      assert(requests.every(path => path.startsWith(nativePrefix + '/')), JSON.stringify(requests));
      assert.deepEqual(rootDecoy, before);
    } finally {
      writeFileSync(nativeFile, JSON.stringify(nativeSettings)); environment.KUBERNETES_AXI_READ_ONLY = 'true';
    }
  }));
} catch (error) {
  process.exitCode = 1;
  throw error;
} finally {
  await Promise.all([...upgrades].map(async ([socket, metadata]) => {
    if (!socket.readableEnded && !socket.destroyed) {
      const signal = AbortSignal.timeout(10000);
      await Promise.race([once(socket, 'end', { signal }), once(socket, 'close', { signal })]);
    }
    assert(socket.readableEnded || socket.destroyed, `A ${metadata.owner} peer remained open after completion.`);
    socket.destroy();
  }));
  server.closeAllConnections(); await new Promise<void>(done => server.close(() => done()));
  const artiumRevision = selectedArtium ? execFileSync('git', ['-C', selectedArtium, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim() : undefined;
  const packageSha256 = createHash('sha256').update(readFileSync(join(directory, packed[0].filename))).digest('hex');
  const artiumDirty = selectedArtium ? Boolean(execFileSync('git', ['-C', selectedArtium, 'status', '--porcelain', '--untracked-files=normal'], { encoding: 'utf8' }).trim()) : false;
  // Artium must host exactly this candidate's files, and its own inventory check must accept them.
  const candidate = selectedArtium ? await candidateFiles(join(directory, packed[0].filename), join(directory, 'candidate')) : undefined;
  if (candidate && !isDeepStrictEqual(await packageFiles(installed), candidate)) { console.error('The standalone installation must be this exact package'); process.exitCode = 1; }
  const packageMatchesCandidate = selectedArtium ? isDeepStrictEqual(await packageFiles(hostedPackage(selectedArtium)), candidate)
    && spawnSync(process.execPath, ['scripts/kubernetes-inventory.ts'], { cwd: selectedArtium, stdio: 'ignore', timeout: 60_000 }).status === 0 : undefined;
  const fixturePending = Boolean(selectedArtium && (artiumDirty || !packageMatchesCandidate));
  const hostedCases = cases.filter(result => /^B4\.[123]-host:/.test(result.case));
  const hostedOutcome = hostedCases.length === 0 ? 'skipped' : hostedCases.some(result => result.outcome !== 'pass') ? 'failure' : 'executed';
  if (!process.exitCode && selectedArtium && hostedOutcome === 'skipped') process.exitCode = 2;
  if (!process.exitCode && fixturePending) process.exitCode = 2;
  console.log(JSON.stringify({ tasks: taskArgument >= 0 ? [process.argv[taskArgument + 1]] : ['B2.1', 'B2.2', 'B2.3', 'B2.4', 'B3.1', 'B3.2', 'B3.3', 'B3.4'], outcome: process.exitCode === 2 ? 'pending' : process.exitCode ? 'failure' : 'pass', nativeOS: process.platform,
    artium: selectedArtium ? { outcome: hostedOutcome, cases: hostedCases,
      ...(hostedOutcome === 'skipped' ? { reason: 'No hosted cases were selected or completed.' } : {}), revision: artiumRevision,
      sourceArchiveSha256: createHash('sha256').update(execFileSync('git', ['-C', selectedArtium, 'archive', artiumRevision!], { maxBuffer: Infinity })).digest('hex'),
      workingTreeDirty: artiumDirty, packageMatchesCandidate } : { outcome: 'skipped', reason: 'Real Artium journeys are opt-in; supply --artium <frozen-checkout>.' },
    packageSha256,
    kubectlPins: JSON.parse(readFileSync(join(installed, 'kubectl-pins.json'), 'utf8')),
    publicPaths: ['installed compact CLI', 'installed native kubectl route', ...(selectedArtium ? ['authenticated Artium workspace/session/tunnel APIs and loopback client'] : [])], network: 'isolated Linux network namespace; loopback only', fixtureHashes: hashes, cases,
    nativeWriteObserver: process.env.KUBERNETES_AXI_TEST_WRITE_OBSERVER_SHA256 ?? 'not supplied',
    pending: [...(fixturePending ? ['A clean Artium checkout hosting exactly this candidate package, with an inventory that Artium accepts, is required.'] : []), ...(selectedArtium ? [] : ['Artium journeys require the separate opt-in verifier']), ...(process.env.KUBERNETES_AXI_TEST_WRITE_OBSERVER ? [] : ['B3.4 native write observation requires a pinned strace binary']), 'native Windows commissioning', 'live commissioning'] }, null, 2));
  rmSync(directory, { recursive: true, force: true });
}
