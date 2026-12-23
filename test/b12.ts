import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter, once } from 'node:events';
import { chmod, mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createServer, get, request } from 'node:https';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { mock } from 'node:test';
import type { TLSSocket } from 'node:tls';
import { pathToFileURL } from 'node:url';
import { decode } from '@toon-format/toon';
import { deliverCredential } from './private-delivery.ts';

const [artiumArg, packArg, tarball, installed] = process.argv.slice(2);
assert(artiumArg && packArg && tarball && installed, 'Expected Artium checkout, evidence pack, package tarball and standalone installation');
const artium = resolve(artiumArg);
const pack = resolve(packArg);
const host = (path: string) => import(pathToFileURL(join(artium, path)).href);
const root = await mkdtemp(join(tmpdir(), 'kubernetes-axi-hosted-'));
const calls = join(root, 'calls');
const selected = 'synthetic-selected-token+/=';
const competing = 'synthetic-developer-token+/=';
const cases: { task: string; case: string; operation: string; variant: string; outcome: string }[] = [];
const requests: { path: string; identity: string }[] = [];
const auditLines: string[] = [];
const events = new EventEmitter();
let block = false;

// These are Artium's real server, store, runner and credential adapter modules.
const [{ createApp }, { Runner }, { Audit }, { openStore, createCredentialStore },
  { EnvironmentKeyProvider }, { EmbeddedSecretSource }, { SharedIdentityResolver },
  { createKubernetesAdapter }, { seedToolUser }, { createTestCertificates }, { issueLoginTokens, issueRecentAuthTicket }] = await Promise.all([
  host('dist/src/server/app.js'), host('dist/src/server/runner/runner.js'),
  host('dist/src/server/audit/audit.js'), host('dist/src/server/store/db.js'),
  host('dist/src/server/store/key-provider.js'), host('dist/src/server/store/secret-source.js'),
  host('dist/src/server/policy/identity-resolver.js'), host('dist/src/server/adapters/kubernetes.js'),
  host('dist/test/fixtures/tokens.js'), host('dist/test/fake-service/certificates.js'), host('dist/src/server/auth/tokens.js'),
]);
const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') });
const db = openStore(join(root, 'data', 'artium.db'), provider);
db.exec('CREATE TEMP TABLE credential_mutations (operation TEXT NOT NULL)');
for (const { name } of db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%credential%'").all() as { name: string }[]) {
  for (const operation of ['INSERT', 'UPDATE', 'DELETE']) db.exec(`CREATE TEMP TRIGGER observe_${name}_${operation} AFTER ${operation} ON main.${name} BEGIN INSERT INTO credential_mutations VALUES ('${operation}'); END`);
}
const storeMutations = () => db.prepare('SELECT operation FROM credential_mutations').all();
const fixture = async (name: string) => JSON.parse(await readFile(join(pack, 'fixtures', name), 'utf8')).body;
const version = await fixture('P-001.json');
const pods = await fixture('P-006.json');
const namespace = pods.items[0].metadata.namespace as string;
const podPath = `/api/v1/namespaces/${namespace}/pods`;
const secretPath = `/api/v1/namespaces/${namespace}/secrets`;
const accountPath = `/api/v1/namespaces/${namespace}/serviceaccounts/selected`;
const issued = 'synthetic-issued-private-host+/=';
let issuance: 'valid' | 'expired' | 'hold' = 'valid';
const discovery: Record<string, object> = {
  '/api': { kind: 'APIVersions', apiVersion: 'v1', versions: ['v1'], serverAddressByClientCIDRs: [] },
  '/apis': { kind: 'APIGroupList', apiVersion: 'v1', groups: [] },
  '/api/v1': { kind: 'APIResourceList', apiVersion: 'v1', groupVersion: 'v1', resources: [
    { name: 'pods', singularName: 'pod', namespaced: true, kind: 'Pod', verbs: ['get', 'list'] },
  ] },
};
createTestCertificates(root, ['localhost']);
for (const args of [
  ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'client.key', '-out', 'client.csr', '-subj', '/CN=synthetic-client'],
  ['x509', '-req', '-in', 'client.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'client.crt', '-days', '1'],
]) execFileSync('openssl', args, { cwd: root, stdio: 'pipe', timeout: 10_000 });
const ca = await readFile(join(root, 'ca.crt'), 'utf8');
const privateKey = await readFile(join(root, 'client.key'), 'utf8');
const api = createServer({ key: await readFile(join(root, 'server.key')), cert: await readFile(join(root, 'server.crt')),
  ca, requestCert: true, rejectUnauthorized: false }, (request, response) => {
  const path = new URL(request.url!, 'https://localhost').pathname;
  const socket = request.socket as TLSSocket;
  const identity = socket.authorized && socket.getPeerCertificate().subject?.CN === 'synthetic-client'
    ? 'certificate' : (request.headers.authorization ?? '').replace(/^Bearer /, '');
  requests.push({ path, identity });
  if (identity !== selected && identity !== 'certificate' && !(identity === issued && request.method === 'GET' && path === podPath)) { response.writeHead(401).end(); return; }
  if (path === accountPath && request.method === 'GET') {
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ apiVersion: 'v1', kind: 'ServiceAccount', metadata: { name: 'selected', namespace, uid: 'synthetic-account', resourceVersion: '1' } })); return;
  }
  if (path === accountPath + '/token' && request.method === 'POST') {
    if (issuance === 'hold') { events.emit('token-held'); return; }
    response.writeHead(201, { 'content-type': 'application/json' }).end(JSON.stringify({ apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', status: { token: issued, expirationTimestamp: new Date(Date.now() + (issuance === 'expired' ? -1000 : 600_000)).toISOString() } })); return;
  }
  if (block && path === podPath) { events.emit('held'); return; }
  if (request.method !== 'GET') {
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ kind: 'Status', apiVersion: 'v1', status: 'Success' }));
    return;
  }
  const body = path === '/version' ? version : path === podPath ? pods
    : path === secretPath ? { kind: 'SecretList', apiVersion: 'v1', metadata: {}, items: [] } : discovery[path];
  response.writeHead(body ? 200 : 404, { 'content-type': 'application/json' }).end(JSON.stringify(body ?? {}));
});
api.listen(0, '127.0.0.1');
await once(api, 'listening');
const address = api.address();
assert(address && typeof address !== 'string');
const origin = `https://localhost:${address.port}`;
const store = createCredentialStore(db, provider);
const runner = await Runner.create(calls);
const adapter = await createKubernetesAdapter(new EmbeddedSecretSource(store),
  join(artium, 'tools/node_modules/@knowttl/kubernetes-axi/bin/kubernetes-axi.js'), join(root, 'requests'));
const app = createApp({ db, runner, credentialStore: store,
  audit: new Audit(db, Date.now, (line: string) => {
    auditLines.push(line);
    if (JSON.parse(line).event === 'run-terminal') events.emit('terminal');
  }), resolver: new SharedIdentityResolver(store, db), environment: {},
  adapters: [adapter] });

async function check(caseId: string, operation: string, variant: string, action: () => Promise<void>) {
  await action();
  cases.push({ task: 'B1.2', case: caseId, operation, variant, outcome: 'pass' });
}

async function packageFiles(directory: string) {
  const entries = await readdir(directory, { recursive: true, withFileTypes: true });
  return Object.fromEntries(await Promise.all(entries.filter(entry => !entry.isDirectory()).map(async entry => {
    const path = join(entry.parentPath, entry.name);
    return [relative(directory, path), createHash('sha256').update(await readFile(path)).digest('hex')] as const;
  })));
}

async function privateFile(path: string, content: string) {
  await writeFile(path, content, { mode: 0o600 });
}

try {
  // Artium must host this exact installed candidate, and its generated inventory must describe it.
  const unpacked = join(root, 'unpacked');
  await mkdir(unpacked);
  execFileSync('tar', ['-xzf', tarball, '-C', unpacked]);
  const candidate = await packageFiles(join(unpacked, 'package'));
  assert.deepEqual(await packageFiles(installed), candidate, 'The standalone installation must be this exact package');
  assert.deepEqual(await packageFiles(join(artium, 'tools/node_modules/@knowttl/kubernetes-axi')), candidate, 'Artium must host this exact package');
  execFileSync(process.execPath, ['scripts/kubernetes-inventory.ts'], { cwd: artium });
  await seedToolUser(db);
  db.exec("DELETE FROM role_tools; INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'kubernetes-axi'); UPDATE tools SET enabled = 1 WHERE name = 'kubernetes-axi'");
  store.replaceCredential('kubernetes-axi', { origin, auth: 'token', namespace,
    certificateAuthority: ca, token: selected }, 0, 'synthetic-development-user', Date.now());
  assert.deepEqual(storeMutations(), [{ operation: 'INSERT' }], 'Real encrypted credential insertion must be observed');
  db.exec('SAVEPOINT observer_probe; UPDATE credentials SET ciphertext=ciphertext; DELETE FROM credentials');
  assert.deepEqual(storeMutations(), [{ operation: 'INSERT' }, { operation: 'UPDATE' }, { operation: 'DELETE' }], 'Transient encrypted updates and removals must be observed');
  db.exec('ROLLBACK TO observer_probe; RELEASE observer_probe');
  // Periodic health probes share the runner; custody assertions concern only each explicit call.
  mock.timers.enable({ apis: ['setInterval'] });
  const url = await app.listen({ host: '127.0.0.1', port: 0 });
  const developer = join(root, 'developer');
  await mkdir(join(developer, '.kube'), { recursive: true, mode: 0o700 });
  const kubeconfig = JSON.stringify({ apiVersion: 'v1', kind: 'Config', clusters: [{ name: 'developer', cluster: {
    server: origin, 'certificate-authority-data': Buffer.from(ca).toString('base64'),
  } }], users: [{ name: 'developer', user: { token: competing } }], contexts: [{ name: 'developer',
    context: { cluster: 'developer', user: 'developer', namespace } }], 'current-context': 'developer' });
  const poison = join(developer, '.kube/config');
  await privateFile(poison, kubeconfig);
  await privateFile(join(developer, 'config.json'), JSON.stringify({ version: 1, profiles: { developer: {
    origin, auth: 'token', certificateAuthority: ca, token: { env: 'DEVELOPER_TOKEN' },
  } }, defaultProfile: 'developer' }));
  // Poison the actual server environment as well as the remote client's home.
  process.env.HOME = developer;
  process.env.KUBECONFIG = poison;
  process.env.KUBERNETES_AXI_CONFIG = join(developer, 'config.json');
  process.env.KUBERNETES_AXI_TOKEN = competing;
  process.env.DEVELOPER_TOKEN = competing;
  const environment = { PATH: process.env.PATH!, HOME: developer, XDG_CONFIG_HOME: join(root, 'client'),
    KUBECONFIG: poison, KUBERNETES_AXI_CONFIG: join(developer, 'config.json'), DEVELOPER_TOKEN: competing,
    ARTIUM_AXI_URL: url, ARTIUM_AXI_TEST_HTTP: '1' };
  const client = join(artium, 'dist/cli/artium-axi.mjs');
  async function cli(args: string[]) {
    const child = spawn(process.execPath, [client, ...args], { env: environment, stdio: ['pipe', 'pipe', 'pipe'] });
    const out: Buffer[] = [], err: Buffer[] = [];
    child.stdout.on('data', (bytes: Buffer) => out.push(bytes));
    child.stderr.on('data', (bytes: Buffer) => err.push(bytes));
    child.stdin.end(args[0] === 'login' ? 'CANARY-local-password' : undefined);
    const [code] = await once(child, 'close');
    const stdout = Buffer.concat(out).toString(), stderr = Buffer.concat(err).toString();
    assert(!stdout.includes(selected) && !stderr.includes(selected), 'Public streams must not contain the injected token');
    assert(!stdout.includes(competing) && !stderr.includes(competing), 'Public streams must not contain the developer token');
    return { code, stdout, stderr };
  }
  assert.equal((await cli(['login', '--username', 'synthetic-user', '--password-stdin'])).code, 0);
  const upstream = (token: string, path: string) => new Promise<number | undefined>((resolveStatus, reject) => {
    get(origin + path, { ca, headers: { authorization: `Bearer ${token}` } }, response => {
      response.resume(); response.on('end', () => resolveStatus(response.statusCode));
    }).on('error', reject);
  });
  await check('CC-008', 'OP-006', 'fake rejects competing developer identity', async () => {
    assert.equal(await upstream(competing, podPath), 401);
    assert.equal(await upstream(selected, secretPath), 200, 'Injected upstream identity deliberately has broader access');
  });
  for (const replay of [
    { caseId: 'AC-001', operation: 'OP-001', args: ['version'], expected: { gitVersion: version.gitVersion } },
    { caseId: 'AC-006', operation: 'OP-006', args: ['get', 'pods', '--namespace', namespace], expected: {
      pods: pods.items.map((pod: { metadata: { name: string; namespace: string }; status: { phase: string } }) => ({
        name: pod.metadata.name, namespace: pod.metadata.namespace, phase: pod.status.phase,
      })), continue: pods.metadata.continue, resourceVersion: pods.metadata.resourceVersion,
      remainingItemCount: pods.metadata.remainingItemCount,
    } },
  ]) {
    await check(replay.caseId, replay.operation, 'retained response through real Artium CLI', async () => {
      requests.length = 0;
      const result = await cli(['kubernetes-axi', ...replay.args]);
      assert.equal(result.code, 0, result.stdout + result.stderr);
      const output = decode(result.stdout) as Record<string, unknown>;
      for (const [key, value] of Object.entries(replay.expected)) assert.deepEqual(output[key], value);
      assert.equal(output.source, 'file:artium');
      assert(requests.length > 0);
      assert(requests.every(request => request.identity === selected));
      assert.deepEqual(await readdir(calls), []);
    });
  }
  await check('AC-RBAC-001', 'OP-006', 'ungranted caller denied by host before forwarding', async () => {
    db.exec('DELETE FROM role_tools');
    requests.length = 0;
    const result = await cli(['kubernetes-axi', 'get', 'pods', '--namespace', namespace]);
    assert.notEqual(result.code, 0);
    assert.match(result.stdout, /TOOL_NOT_GRANTED/);
    assert.deepEqual(requests, []);
    assert.deepEqual(db.prepare("SELECT outcome FROM audit WHERE event = 'denial' ORDER BY id DESC LIMIT 1").get(), { outcome: 'TOOL_NOT_GRANTED' });
    db.exec("INSERT INTO role_tools (role_id, tool) VALUES ('synthetic-role', 'kubernetes-axi')");
  });
  await check('AC-RBAC-001', 'OP-024', 'broad synthetic upstream identity accepts writes independently of host grants', async () => {
    const status = await new Promise<number | undefined>((resolveStatus, reject) => {
      const call = request(origin + '/apis/apps/v1/namespaces/synthetic/deployments/selected/scale', {
        ca, method: 'PATCH', headers: { authorization: `Bearer ${selected}`, 'content-type': 'application/merge-patch+json' },
      }, response => { response.resume(); response.on('end', () => resolveStatus(response.statusCode)); });
      call.on('error', reject); call.end('{"spec":{"replicas":2}}');
    });
    assert.equal(status, 200);
  });
  // Enable tool writes through Artium's public administrator API, not by changing the adapter.
  db.exec("INSERT INTO users (id, username, display_name, password_hash, administrator, must_change) VALUES ('synthetic-administrator', 'synthetic-administrator', 'Synthetic Administrator', 'CANARY-unused-hash', 1, 0)");
  const administrator = issueLoginTokens(db, 'synthetic-administrator');
  const administer = async (method: string, path: string, body?: object) => {
    const response = await fetch(url + path, { method, body: body ? JSON.stringify(body) : null, headers: {
      authorization: `Bearer ${administrator.accessToken}`, 'x-artium-reauth-ticket': issueRecentAuthTicket(db, administrator.accessToken).ticket,
      ...(body ? { 'content-type': 'application/json' } : {}) } });
    assert.equal(response.status, 200, await response.clone().text());
    return await response.json() as { revision: number; writeAccess: { enabled: boolean }; rawApi: { mode: string } };
  };
  const tool = await administer('GET', '/v1/admin/tools/kubernetes-axi');
  const writable = await administer('PATCH', '/v1/admin/tools/kubernetes-axi/write-access', { enabled: true, expectedRevision: tool.revision });
  const enabled = await administer('PATCH', '/v1/admin/tools/kubernetes-axi/raw-api', { mode: 'read-writes', expectedRevision: writable.revision });
  assert.equal(enabled.writeAccess.enabled, true);
  assert.equal(enabled.rawApi.mode, 'read-writes');
  for (const [code, ...args] of [
    ['RAW_API_DENIED', 'native', '--', 'scale', 'deployment/selected', '--replicas=2'],
    ['FLAG_BLOCKED', 'native', '--', 'exec', 'selected', '--', 'synthetic-command'],
    ['INVALID_INPUT', 'native', '--', 'create', 'token', 'selected'],
  ]) await check('AC-RBAC-001', 'OP-024', `host policy denies ${args.join(' ')} with administrator writes and Raw API read-writes enabled`, async () => {
    requests.length = 0;
    const result = await cli(['kubernetes-axi', ...args]);
    assert.notEqual(result.code, 0);
    assert.match(result.stdout, new RegExp(`code: "${code}"`));
    assert.doesNotMatch(result.stdout, /Unknown command/);
    assert.deepEqual(requests, []);
    assert.deepEqual(await readdir(calls), []);
  });
  if (process.env.KUBERNETES_AXI_TEST_WRITE_OBSERVER) await check('CC-013', 'OP-030', 'native private channel with real encrypted-store and native-write observation', async () => {
    const nativeRoot = join(root, 'native-channel');
    await mkdir(nativeRoot, { mode: 0o700 });
    const config = join(nativeRoot, 'config.json');
    await privateFile(config, JSON.stringify({ version: 1, defaultProfile: 'issuer', profiles: { issuer: { origin, auth: 'token', namespace, certificateAuthority: ca, token: { env: 'ISSUER_TOKEN' } } } }));
    const nativeEnvironment = { ...environment, HOME: nativeRoot, XDG_CONFIG_HOME: nativeRoot, TMPDIR: nativeRoot,
      KUBERNETES_AXI_CONFIG: config, ISSUER_TOKEN: selected, KUBERNETES_AXI_READ_ONLY: 'false', KUBERNETES_AXI_ACQUIRE_CREDENTIAL: 'true' };
    const executable = join(installed, 'bin/kubernetes-axi.js');
    const native = async (args: string[], env = nativeEnvironment) => {
      const child = spawn(process.execPath, [executable, ...args], { env, stdio: ['ignore', 'pipe', 'pipe'] });
      const chunks: Buffer[] = [];
      child.stdout.on('data', (bytes: Buffer) => chunks.push(bytes));
      child.stderr.resume();
      const [code] = await once(child, 'close');
      const output = Buffer.concat(chunks).toString();
      assert(!output.includes(issued));
      return { code, output };
    };
    const confirmation = async () => {
      const prepared = await native(['prepare', '--', 'create', 'token', 'selected', '--duration=10m']);
      assert.equal(prepared.code, 0, prepared.output);
      const { request } = decode(prepared.output) as { request: string };
      const preview = await native(['preview', request]); assert.equal(preview.code, 0, preview.output);
      return ['confirm', request, '--digest', (decode(preview.output) as { digest: string }).digest];
    };
    const before = storeMutations();
    const args = await confirmation();
    requests.length = 0;
    const other = await native(args, { ...nativeEnvironment, ISSUER_TOKEN: competing });
    assert.match(other.output, /PREVIEW_MISMATCH/); assert.deepEqual(requests, []);
    const delivered = await deliverCredential(executable, nativeEnvironment, args, issued);
    assert.equal(delivered.code, 0, delivered.stdout); assert.equal(delivered.credential, issued + '\n');
    assert.equal(await upstream(delivered.credential.trim(), podPath), 200);
    assert.equal((await deliverCredential(executable, nativeEnvironment, args, issued)).credential, '', 'No caller can retrieve a delivered token');
    const expiredArgs = await confirmation(); issuance = 'expired';
    const expired = await deliverCredential(executable, nativeEnvironment, expiredArgs, issued);
    assert.notEqual(expired.code, 0); assert.equal(expired.credential, '');
    issuance = 'valid'; const cancelledArgs = await confirmation(); issuance = 'hold';
    const cancelled = await deliverCredential(executable, nativeEnvironment, cancelledArgs, issued, stop => { events.once('token-held', stop); });
    assert.notEqual(cancelled.code, 0); assert.equal(cancelled.credential, ''); issuance = 'valid';
    assert.deepEqual(storeMutations(), before, 'No issued credential may enter or transiently leave any real encrypted credential table');
    for (const entry of await readdir(root, { recursive: true, withFileTypes: true })) {
      if (!entry.isFile()) continue;
      const bytes = await readFile(join(entry.parentPath, entry.name));
      for (const value of [issued, encodeURIComponent(issued), Buffer.from(issued).toString('base64')]) assert(!bytes.includes(Buffer.from(value)), 'Issued credential found in retained storage');
    }
    assert(!auditLines.join('').includes(issued));
  });
  for (const flag of ['config', 'profile', 'native-config', 'trust-exec', 'kubeconfig', 'server', 'context', 'user', 'token', 'as', 'as-group', 'as-uid',
    'certificate-authority', 'client-certificate', 'client-key', 'insecure-skip-tls-verify']) {
    for (const override of [[`--${flag}`, 'synthetic-override'], [`--${flag}=synthetic-override`]]) {
      await check('CC-010', 'OP-006', override.join(' '), async () => {
        requests.length = 0;
        const result = await cli(['kubernetes-axi', 'get', 'pods', ...override]);
        assert.notEqual(result.code, 0);
        // Artium refuses --user while parsing the package grammar rather than through its unsafe-override list.
        assert.match(result.stdout, flag === 'user' ? /code: "INVALID_INPUT"/ : /code: "FLAG_BLOCKED"/);
        assert.deepEqual(requests, []);
        assert.deepEqual(await readdir(calls), [], `${override.join(' ')} must leave no private call directory`);
      });
    }
  }
  for (const auth of ['token', 'certificate']) {
    if (auth === 'certificate') store.replaceCredential('kubernetes-axi', { origin, auth, namespace,
      certificateAuthority: ca, clientCertificate: await readFile(join(root, 'client.crt'), 'utf8'),
      privateKey }, store.findCredential('kubernetes-axi').revision, 'synthetic-development-user', Date.now());
    await check('CC-014', 'OP-006', `${auth} cancellation removes private profile, keys and kubeconfig`, async () => {
    block = true;
    const signal = AbortSignal.timeout(20_000);
    const reached = once(events, 'held', { signal });
    const finished = once(events, 'terminal', { signal });
    const child = spawn(process.execPath, [client, 'kubernetes-axi', 'get', 'pods', '--namespace', namespace], {
      env: environment, stdio: ['ignore', 'pipe', 'pipe'],
    });
    const output: Buffer[] = [];
    child.stdout.on('data', (bytes: Buffer) => output.push(bytes));
    child.stderr.on('data', (bytes: Buffer) => output.push(bytes));
    const closed = once(child, 'close', { signal });
    try {
      await reached;
      const files = await readdir(calls, { recursive: true });
      assert(files.some(file => file.endsWith('kubernetes-axi/config.json')), 'Host profile must exist during the call');
      assert(files.some(file => /tmp\/kubernetes-axi-[^/]+\/config.json$/.test(file)), 'Native kubeconfig must be beneath call TMPDIR');
      if (auth === 'certificate') {
        const native = files.find(file => /tmp\/kubernetes-axi-[^/]+\/config.json$/.test(file))!;
        const config = JSON.parse(await readFile(join(calls, native), 'utf8'));
        assert.equal(Buffer.from(config.users[0].user['client-key-data'], 'base64').toString(), privateKey);
      }
      child.kill('SIGTERM');
      await closed;
      await finished;
      const streams = Buffer.concat(output).toString();
      for (const secret of [selected, competing, privateKey, Buffer.from(privateKey).toString('base64')]) {
        assert(!streams.includes(secret), 'Cancellation must not expose credentials in public streams');
      }
      assert.deepEqual(db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal' ORDER BY id DESC LIMIT 1").get(), { outcome: 'CANCELLED' });
      assert.deepEqual(await readdir(calls), [], 'Cancellation must remove all host profiles, keys, caches and native kubeconfigs');
    } finally { child.kill('SIGKILL'); block = false; }
    });
  }
  assert.equal(await readFile(poison, 'utf8'), kubeconfig, 'Developer kubeconfig remains untouched');
  const journal = auditLines.join('');
  assert(!journal.includes(selected) && !journal.includes(competing));
  assert(!journal.includes(privateKey) && !journal.includes(Buffer.from(privateKey).toString('base64')));
  console.log(JSON.stringify({ outcome: 'pass', cases, publicPath: 'real Artium CLI -> local server -> installed package -> pinned kubectl -> TLS fake',
    credentialCustody: process.env.KUBERNETES_AXI_TEST_WRITE_OBSERVER ? { nativeWriteObserverSha256: process.env.KUBERNETES_AXI_TEST_WRITE_OBSERVER_SHA256, storeObserver: 'SQLite triggers on real encrypted credential tables', delivery: 'explicit native private pipe; hosted native acquisition remains denied' } : { outcome: 'pending', prerequisite: 'pinned native write observer' },
    policyScope: 'Host admission denies native scale, execution and token issuance to a caller without role write or Raw API grants before forwarding, after an administrator enables tool writes and Raw API read-writes through the public API, independently of broader synthetic upstream permissions', packageSha256: createHash('sha256').update(await readFile(tarball)).digest('hex') }));
} finally {
  await app.close();
  mock.timers.reset();
  api.closeAllConnections();
  await new Promise<void>(resolveClose => api.close(() => resolveClose()));
  db.close();
  await chmod(root, 0o700);
  await rm(root, { recursive: true, force: true });
}
