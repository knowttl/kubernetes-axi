import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import type { Server } from 'node:https';
import type { IncomingMessage } from 'node:http';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createConnection } from 'node:net';
import { setImmediate } from 'node:timers/promises';
import type { Duplex } from 'node:stream';
import { portForwardBoundary } from './port-forward.ts';
import { copyFixtureVariant, portForwardFixture } from './remote.ts';
import { hostedPackage } from './package-files.ts';

function observeSocketStop(socket: Duplex): { shutdown: () => void; wait: () => Promise<void> } {
  let shuttingDown = false;
  // Observe failures immediately, but report them to the lifecycle that owns cleanup.
  const stopped = once(socket, 'close', { signal: AbortSignal.timeout(15000) }).then(
    () => ({ ok: true as const }),
    (error: unknown) => ({ ok: false as const, error, shuttingDown }),
  );
  return {
    shutdown: () => { shuttingDown = true; },
    wait: async () => {
      const result = await stopped;
      if (result.ok) return;
      const code = (result.error as NodeJS.ErrnoException)?.code;
      if (result.shuttingDown && (code === 'EPIPE' || code === 'ECONNRESET')) {
        console.error(`Expected socket disconnect during lifecycle shutdown: ${code}`);
        return;
      }
      throw result.error;
    },
  };
}

export async function checkB4Host(context: {
  artium: string; directory: string; cli: string; environment: NodeJS.ProcessEnv; server: Server;
  check: (name: string, action: () => Promise<void>) => Promise<void>;
  run: (args: string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
}): Promise<void> {
  const { artium, directory, environment, server, check, run } = context;
  const host = (path: string): Promise<any> => import(pathToFileURL(join(artium, path)).href);
  const [{ createApp }, { Runner }, { Audit }, { openStore, createCredentialStore }, { EnvironmentKeyProvider },
    { EmbeddedSecretSource }, { SharedIdentityResolver }, { createKubernetesAdapter }, { seedToolUser }] = await Promise.all([
    host('dist/src/server/app.js'), host('dist/src/server/runner/runner.js'), host('dist/src/server/audit/audit.js'),
    host('dist/src/server/store/db.js'), host('dist/src/server/store/key-provider.js'), host('dist/src/server/store/secret-source.js'),
    host('dist/src/server/policy/identity-resolver.js'), host('dist/src/server/adapters/kubernetes.js'), host('dist/test/fixtures/tokens.js'),
  ]);
  const temporary = join(directory, 'host-sessions');
  await mkdir(temporary, { mode: 0o700 });
  const previous = process.env.TMPDIR;
  process.env.TMPDIR = temporary;
  const provider = new EnvironmentKeyProvider({ ARTIUM_AXI_MASTER_KEY: Buffer.alloc(32, 7).toString('base64') });
  const db = openStore(join(directory, 'host-data', 'artium.db'), provider);
  // Artium keeps each byte session's private files beneath its data directory, not the process TMPDIR.
  const sessions = join(directory, 'host-data', 'tool-logs', 'kubernetes-axi', 'byte-sessions');
  await seedToolUser(db);
  const user = 'synthetic-development-user';
  db.exec(`INSERT INTO users (id, username, display_name, password_hash, must_change)
    SELECT 'synthetic-other', 'synthetic-other', 'Other', password_hash, 0 FROM users WHERE id='${user}';
    INSERT INTO user_roles (user_id, role_id) VALUES ('synthetic-other', 'synthetic-role');
    INSERT INTO users (id, username, display_name, password_hash, administrator, must_change)
    SELECT 'synthetic-administrator', 'synthetic-administrator', 'Administrator', password_hash, 1, 0 FROM users WHERE id='${user}'`);
  const store = createCredentialStore(db, provider);
  const { profiles } = JSON.parse(await readFile(environment.KUBERNETES_AXI_CONFIG!, 'utf8'));
  store.replaceCredential('kubernetes-axi', { ...profiles.selected, token: environment.SYNTHETIC_TOKEN }, 0, user, Date.now());
  // Artium's production adapter hosts its installed package, which b2 requires to be this exact candidate.
  const adapter = await createKubernetesAdapter(new EmbeddedSecretSource(store),
    join(hostedPackage(artium), 'bin/kubernetes-axi.js'), join(directory, 'host-requests'));
  const app = createApp({ db, audit: new Audit(db), runner: await Runner.create(join(directory, 'host-calls')),
    resolver: new SharedIdentityResolver(store, db), adapters: [adapter], credentialStore: store, environment: {} });
  const url = await app.listen({ host: '127.0.0.1', port: 0 });
  const login = async (username: string): Promise<Record<string, string>> => {
    const result = await fetch(url + '/v1/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, password: 'CANARY-local-password' }) });
    assert.equal(result.status, 200, await result.clone().text());
    const { accessToken } = await result.json() as { accessToken: string };
    return { authorization: `Bearer ${accessToken}`, 'content-type': 'application/json' };
  };
  const headers = await login('synthetic-user');
  const other = await login('synthetic-other');
  const administrator = await login('synthetic-administrator');
  const prefix = '/v1/tools/kubernetes-axi/sessions';
  const call = async (path: string, method = 'GET', body?: unknown, selected = headers): Promise<Response> => {
    const { 'content-type': _contentType, ...withoutBody } = selected;
    return fetch(url + path, { method, headers: body === undefined ? withoutBody : selected,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(15000) });
  };
  // Tool settings change only through Artium's public administrator API, inside one recent reauthentication window.
  const reauth = await call('/v1/auth/reauth', 'POST', { password: 'CANARY-local-password' }, administrator);
  assert.equal(reauth.status, 200, await reauth.clone().text());
  const { ticket } = await reauth.json() as { ticket: string };
  const administer = async (method: string, path: string, body?: unknown): Promise<{ revision: number }> => {
    const response = await call(path, method, body, { ...administrator, 'x-artium-reauth-ticket': ticket });
    assert.equal(response.status, 200, await response.clone().text());
    return await response.json() as { revision: number };
  };
  const tool = '/v1/admin/tools/kubernetes-axi';
  const configure = async (path: string, body: object): Promise<void> => {
    const { revision } = await administer('GET', tool);
    await administer(path.startsWith('/user-grants') ? 'PUT' : 'PATCH', tool + path, { ...body, expectedRevision: revision });
  };
  await configure('', { enabled: true });
  await configure('/write-access', { enabled: true });
  const grant = async (person: string, operations: string[]): Promise<void> => {
    await configure('/user-grants', { policy: 'sessions', userId: person, operations });
  };
  const grants = async (operations: string[]): Promise<void> => {
    for (const person of [user, 'synthetic-other']) await grant(person, operations);
  };
  const replaceCredential = async (): Promise<void> => {
    const [{ revision: expectedToolRevision }, { revision: expectedRevision }] = [await administer('GET', tool), await administer('GET', tool + '/credential')];
    await administer('PATCH', tool + '/credential', { value: { ...profiles.selected, token: environment.SYNTHETIC_TOKEN }, expectedRevision, expectedToolRevision });
    assert.notEqual(store.findCredential('kubernetes-axi').revision, expectedRevision);
  };
  const revoke = async (): Promise<void> => { await grant(user, []); };
  const start = async (command: string, input = Buffer.alloc(0), limits: { lifetimeSeconds?: number; outputBytes?: number } = {}): Promise<{ id: string; preview: { digest: string } }> => {
    const response = await call(prefix, 'POST', { kind: 'exec', argv: ['prepare', '--', 'exec', 'selected', '-n', 'synthetic-remote', '-i', '--', command], stdinBase64: input.toString('base64'), limits });
    assert.equal(response.status, 200, await response.clone().text());
    return await response.json() as { id: string; preview: { digest: string } };
  };
  const clean = async (): Promise<void> => {
    for (const root of await readdir(temporary)) assert.deepEqual(await readdir(join(temporary, root)), [], root);
    for (const session of await readdir(sessions)) assert.deepEqual(await readdir(join(sessions, session)), [], session);
  };
  const uploadTree = async (files: { path: string; bytes: Buffer }[]): Promise<string> => {
    const response = await call('/v1/tools/kubernetes-axi/workspaces', 'POST', { files: files.map(file => ({ path: file.path,
      bytes: file.bytes.length, sha256: createHash('sha256').update(file.bytes).digest('hex') })) });
    assert.equal(response.status, 200, await response.clone().text());
    const workspace = await response.json() as { id: string };
    for (const file of files) {
      const result = await fetch(`${url}/v1/tools/kubernetes-axi/workspaces/${workspace.id}/files/${file.path}`, { method: 'PUT',
        headers: { authorization: headers.authorization!, 'content-type': 'application/octet-stream' }, body: new Uint8Array(file.bytes) });
      assert.equal(result.status, 200, await result.text());
    }
    return workspace.id;
  };
  let boundary: Awaited<ReturnType<typeof portForwardBoundary>> | undefined;
  const forward = async (limits: { lifetimeSeconds?: number } = {}, startup?: (socket: Duplex) => void): Promise<{ id: string; upstream: Duplex; stopped: ReturnType<typeof observeSocketStop> }> => {
    boundary ??= await portForwardBoundary(directory);
    let upstream: Duplex | undefined;
    const sockets: { socket: Duplex; stopped: ReturnType<typeof observeSocketStop> }[] = [];
    const stopped = {
      shutdown: () => { for (const peer of sockets) peer.stopped.shutdown(); },
      wait: async () => { await Promise.all(sockets.map(peer => peer.stopped.wait())); },
    };
    portForwardFixture((incoming, socket, head) => {
      sockets.push({ socket, stopped: observeSocketStop(socket) });
      if (incoming.method === 'POST') upstream = socket;
      startup?.(socket);
      boundary!.upgrade(incoming, socket, head);
    });
    let session: { id: string; preview: { digest: string } } | undefined;
    try {
      const response = await call(prefix, 'POST', { kind: 'port-forward', argv: ['prepare', '--', 'port-forward', 'selected', '0:8080', '0:9090', '-n', 'synthetic-remote'], limits });
      assert.equal(response.status, 200, await response.clone().text());
      session = await response.json() as { id: string; preview: { digest: string } };
      assert.equal((await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest })).status, 200);
      const readiness = await call(`${prefix}/${session.id}?wait=ready`);
      assert.equal(readiness.status, 200, await readiness.clone().text());
      const ready = await readiness.json() as { state: string; tunnelReady: boolean };
      assert.equal(ready.state, 'running'); assert.equal(ready.tunnelReady, true);
      assert(upstream);
      return { ...session, upstream, stopped };
    } catch (error) {
      stopped.shutdown();
      try {
        if (session) assert.equal((await call(`${prefix}/${session.id}`, 'DELETE')).status, 204);
      } finally {
        for (const peer of sockets) peer.socket.destroy();
        await stopped.wait();
      }
      throw error;
    }
  };
  try {
    await check('B4.2-host:ungranted exec is denied before dispatch', async () => {
      const response = await call(prefix, 'POST', { kind: 'exec', argv: ['prepare', '--', 'exec', 'selected', '--', 'true'] });
      assert.equal(response.status, 403);
      assert.equal((await response.json() as { error: { code: string } }).error.code, 'TOOL_NOT_GRANTED');
    });
    await grants(['exec']);
    await check('B4.2-host:owned binary output and independent EOF survive the real API', async () => {
      const input = Buffer.from([0, 255, 254, 128, 10, 13, 0]);
      const workspace = await uploadTree([{ path: 'stdin.bin', bytes: input }]);
      const created = await call(prefix, 'POST', { kind: 'exec', argv: ['prepare', '--', 'exec', 'selected', '-n', 'synthetic-remote', '-i', '--', 'echo-bytes'],
        inputArtifact: { workspace, path: 'stdin.bin' } });
      assert.equal(created.status, 200, await created.clone().text());
      const session = await created.json() as { id: string; preview: { digest: string } };
      for (const [path, method] of [[`/${session.id}`, 'GET'], [`/${session.id}/output`, 'GET'], [`/${session.id}`, 'DELETE']]) {
        assert.equal((await call(prefix + path, method, undefined, other)).status, 404);
      }
      assert.equal((await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: '0'.repeat(64) })).status, 400);
      assert.equal((await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest })).status, 200);
      const done = await call(`${prefix}/${session.id}?wait=true`);
      assert.equal(done.status, 200, await done.clone().text());
      const status = await done.json() as { state: string; stdoutEOF: boolean; stderrEOF: boolean; exitCode: number };
      assert.equal(status.state, 'exited'); assert.equal(status.exitCode, 0);
      assert.equal(status.stdoutEOF, true); assert.equal(status.stderrEOF, true);
      const output = await (await call(`${prefix}/${session.id}/output`)).json() as { chunks: { channel: string; sequence: number; offset: number; length: number; base64: string }[]; truncated: boolean; outputBytes: Record<string, number> };
      // Artium reports a gap as truncated retention, with every chunk placed at its channel byte offset.
      assert.equal(output.truncated, false);
      assert.deepEqual(output.outputBytes, { stdout: input.length, stderr: 3 });
      for (const channel of ['stdout', 'stderr']) {
        let next = 0;
        for (const chunk of output.chunks.filter(chunk => chunk.channel === channel)) { assert.equal(chunk.offset, next); next += chunk.length; }
      }
      assert.deepEqual(Buffer.concat(output.chunks.filter(chunk => chunk.channel === 'stdout').map(chunk => Buffer.from(chunk.base64, 'base64'))), input);
      assert.deepEqual(Buffer.concat(output.chunks.filter(chunk => chunk.channel === 'stderr').map(chunk => Buffer.from(chunk.base64, 'base64'))), Buffer.from([255, 0, 128]));
      assert.equal((await call(`/v1/tools/kubernetes-axi/workspaces/${workspace}`, 'DELETE')).status, 204);
      await clean();
    });
    await check('B4.2-host:nonzero remote exit remains distinct from channel EOF', async () => {
      await grants(['exec']);
      const session = await start('fail');
      await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest });
      const response = await call(`${prefix}/${session.id}?wait=true`);
      const result = await response.json() as { state: string; exitCode: number; stdoutEOF: boolean; stderrEOF: boolean };
      assert.equal(result.state, 'failed'); assert.equal(result.exitCode, 17);
      assert.equal(result.stdoutEOF, true); assert.equal(result.stderrEOF, true);
      await clean();
    });
    await check('B4.2-host:non-interactive attach retains separate channels and EOF', async () => {
      await grants(['attach']);
      const response = await call(prefix, 'POST', { kind: 'attach', argv: ['prepare', '--', 'attach', 'selected', '-n', 'synthetic-remote', '--quiet'] });
      assert.equal(response.status, 200, await response.clone().text());
      const session = await response.json() as { id: string; preview: { digest: string } };
      await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest });
      const status = await (await call(`${prefix}/${session.id}?wait=true`)).json() as { exitCode: number; stdoutEOF: boolean; stderrEOF: boolean };
      assert.equal(status.exitCode, 0); assert.equal(status.stdoutEOF, true); assert.equal(status.stderrEOF, true);
      const output = await (await call(`${prefix}/${session.id}/output`)).json() as { chunks: { channel: string; base64: string }[] };
      assert.equal(Buffer.concat(output.chunks.filter(chunk => chunk.channel === 'stdout').map(chunk => Buffer.from(chunk.base64, 'base64'))).toString(), '[]');
      assert.equal(Buffer.concat(output.chunks.filter(chunk => chunk.channel === 'stderr').map(chunk => Buffer.from(chunk.base64, 'base64'))).toString(), 'diagnostic\n');
      await clean();
    });
    await check('B4.2-host:cancellation terminates the child and removes its private files', async () => {
      await grants(['exec']);
      const session = await start('hold');
      const connected = once(server, 'upgrade', { signal: AbortSignal.timeout(10000) });
      await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest });
      const [, peer] = await connected as [IncomingMessage, Duplex];
      const signal = AbortSignal.timeout(10000);
      const stopped = Promise.race([once(peer, 'end', { signal }), once(peer, 'close', { signal })]);
      // Artium answers cancellation with 204 after the child has exited and forgets the session.
      assert.equal((await call(`${prefix}/${session.id}`, 'DELETE')).status, 204);
      await stopped;
      assert.deepEqual(db.prepare("SELECT outcome FROM audit WHERE event = 'run-terminal' ORDER BY id DESC LIMIT 1").get(), { outcome: 'interrupted' });
      assert.equal((await call(`${prefix}/${session.id}`)).status, 404);
      assert.equal((await call(`${prefix}/${session.id}`, 'DELETE')).status, 404);
      await clean();
    });
    for (const reason of ['operation revocation', 'credential revision change'] as const) await check(`B4.2-host:${reason} denies retained output and cancels execution`, async () => {
      await grants(['exec']);
      const session = await start('hold');
      try {
        const connected = once(server, 'upgrade', { signal: AbortSignal.timeout(10000) });
        await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest });
        const [, peer] = await connected as [IncomingMessage, Duplex];
        const signal = AbortSignal.timeout(10000);
        const stopped = Promise.race([once(peer, 'end', { signal }), once(peer, 'close', { signal })]);
        assert.equal((await call(`${prefix}/${session.id}/output`)).status, 200);
        if (reason === 'operation revocation') await revoke();
        else await replaceCredential();
        // Artium reconciles live sessions before it answers the administrator, so the session is already cancelled and forgotten.
        await stopped;
        assert.equal((await call(`${prefix}/${session.id}/output`)).status, 404);
        assert.equal((await call(`${prefix}/${session.id}`)).status, 404);
        await clean();
      } finally { await call(`${prefix}/${session.id}`, 'DELETE'); }
    });
    await check('B4.2-host:expiry terminates the child and withholds its incomplete channels', async () => {
      await grants(['exec']);
      const session = await start('hold', Buffer.alloc(0), { lifetimeSeconds: 3 });
      const connected = once(server, 'upgrade', { signal: AbortSignal.timeout(10000) });
      assert.equal((await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest })).status, 200);
      const [, peer] = await connected as [IncomingMessage, Duplex];
      const signal = AbortSignal.timeout(15000);
      const stopped = Promise.race([once(peer, 'end', { signal }), once(peer, 'close', { signal })]);
      // Artium never reports an expired session, so its unfinished channels cannot be presented as complete.
      const response = await call(`${prefix}/${session.id}?wait=true`);
      assert.equal(response.status, 401, await response.clone().text());
      assert.equal((await response.json() as { error: { code: string } }).error.code, 'TOKEN_EXPIRED');
      await stopped;
      assert.equal((await call(`${prefix}/${session.id}/output`)).status, 404);
      assert.equal((await call(`${prefix}/${session.id}`)).status, 404);
      await clean();
    });
    await check('B4.2-host:bounded retained output exposes its gap and byte counts', async () => {
      await grants(['exec']);
      const session = await start('echo-bytes', Buffer.alloc(1024, 173), { outputBytes: 32 });
      await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest });
      await call(`${prefix}/${session.id}?wait=true`);
      const result = await (await call(`${prefix}/${session.id}/output`)).json() as { truncated: boolean; outputBytes: Record<string, number>; chunks: { channel: string; offset: number; length: number; base64: string }[] };
      assert.equal(result.truncated, true);
      assert.deepEqual(result.outputBytes, { stdout: 1024, stderr: 3 });
      assert.equal(result.chunks.reduce((sum, chunk) => sum + Buffer.from(chunk.base64, 'base64').length, 0), 32);
      // The retained window starts after the dropped bytes, so its first offset exposes the gap.
      assert(result.chunks[0]!.offset > 0, JSON.stringify(result.chunks));
      await clean();
    });
    for (const [kind, argv, expected] of [
      ['logs', ['logs', 'selected', '-n', 'synthetic-remote', '-c', 'selected-container', '--follow'], 'synthetic followed log line'],
      ['watch', ['get', 'pods', '-n', 'synthetic-remote', '--watch-only', '-o', 'json'], 'selected'],
    ] as const) await check(`B4.2-host:${kind} streams output until cancellation`, async () => {
      await grants([kind]);
      const created = await call(prefix, 'POST', { kind, argv });
      assert.equal(created.status, 200, await created.clone().text());
      const session = await created.json() as { id: string };
      const response = await call(`${prefix}/${session.id}/output?wait=true`);
      assert.equal(response.status, 200, await response.clone().text());
      const output = await response.json() as { chunks: { channel: string; base64: string }[]; stdoutEOF: boolean };
      assert.match(Buffer.concat(output.chunks.filter(chunk => chunk.channel === 'stdout').map(chunk => Buffer.from(chunk.base64, 'base64'))).toString('utf8'), new RegExp(expected), JSON.stringify(output));
      assert.equal(output.stdoutEOF, false);
      assert.equal((await call(`${prefix}/${session.id}`, 'DELETE')).status, 204);
      await clean();
    });
    await grants(['cp']);
    await check('B4.1-host:workspace upload container copy and artifact return preserve binary bytes', async () => {
      const binary = Buffer.from([0, 255, 254, 128, 10, 13, 0]);
      const manifest = Buffer.from('{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"synthetic"}}');
      const files = [{ path: 'nested/binary.bin', bytes: binary }, { path: 'manifests/config.json', bytes: manifest }];
      const workspace = await uploadTree(files);
      const copy = async (argv: string[], selectedWorkspace?: string): Promise<string> => {
        const created = await call(prefix, 'POST', { kind: 'cp', argv: ['prepare', '--', 'cp', ...argv], ...(selectedWorkspace ? { workspace: selectedWorkspace } : {}) });
        assert.equal(created.status, 200, await created.clone().text());
        const session = await created.json() as { id: string; preview: { digest: string } };
        assert.equal((await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest })).status, 200);
        const finished = await call(`${prefix}/${session.id}?wait=true`);
        assert.equal(finished.status, 200, await finished.clone().text());
        const value = await finished.json() as { exitCode: number; state: string };
        assert.equal(value.state, 'exited', JSON.stringify(value));
        assert.equal(value.exitCode, 0);
        return session.id;
      };
      try {
        await copy(['workspace:nested/binary.bin', 'synthetic-remote/selected:/files/binary.bin'], workspace);
        assert.deepEqual(await readFile(join(directory, 'container', 'files', 'binary.bin')), binary);
        const download = await copy(['synthetic-remote/selected:/files/binary.bin', 'artifact:download.bin']);
        const artifact = await call(`${prefix}/${download}/artifacts/download.bin`);
        assert.equal(artifact.status, 200, await artifact.clone().text());
        assert.deepEqual(Buffer.from(await artifact.arrayBuffer()), binary);
        assert.equal(artifact.headers.get('x-artium-content-sha256'), createHash('sha256').update(binary).digest('hex'));
        assert.equal((await call(`${prefix}/${download}/artifacts/download.bin`, 'GET', undefined, other)).status, 404);
        assert.equal((await call(`${prefix}/${download}`, 'DELETE')).status, 204);
        assert.equal((await call(`${prefix}/${download}/artifacts/download.bin`)).status, 404);
      } finally { assert.equal((await call(`/v1/tools/kubernetes-axi/workspaces/${workspace}`, 'DELETE')).status, 204); }
    });
    for (const [variant, fileArgs] of [
      ['stdin', ['-f', '-']],
      ['recursive', ['--filename=workspace:manifests', '--recursive']],
      ['kustomize', ['-k', 'workspace:kustomize']],
    ] as const) await check(`B4.1-host:${variant} manifests are frozen and confirmed from the caller workspace`, async () => {
      await grants(['apply']);
      const name = `b4-${variant}`;
      const bytes = Buffer.from(JSON.stringify({ apiVersion: 'v1', kind: 'ConfigMap', metadata: { name, namespace: 'synthetic-b3' }, data: { value: variant } }));
      const workspace = await uploadTree([
        { path: 'manifests/nested/config.json', bytes }, { path: 'kustomize/config.json', bytes },
        { path: 'kustomize/kustomization.yaml', bytes: Buffer.from('resources:\n- config.json\n') },
      ]);
      let mutations = 0;
      const observe = (request: IncomingMessage): void => { if (!['GET', 'HEAD'].includes(request.method!)) mutations++; };
      server.on('request', observe);
      try {
        const response = await call(prefix, 'POST', { kind: 'apply', argv: ['prepare', '--', 'apply', '-n', 'synthetic-b3', '--validate=false', ...fileArgs], workspace,
          ...(variant === 'stdin' ? { stdinBase64: bytes.toString('base64') } : {}) });
        assert.equal(response.status, 200, await response.clone().text());
        const session = await response.json() as { id: string; preview: { digest: string } };
        assert(session.preview, JSON.stringify(session));
        assert.equal(mutations, 0);
        assert.equal((await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest })).status, 200);
        const finished = await (await call(`${prefix}/${session.id}?wait=true`)).json() as { state: string; result?: unknown };
        assert.equal(finished.state, 'exited', JSON.stringify(finished));
        assert.equal(mutations, 1);
        const selected = await run(['native', '--', 'get', 'configmap', name, '-n', 'synthetic-b3', '-o', 'json']);
        assert.equal(selected.code, 0, selected.stdout + selected.stderr);
        assert.equal(JSON.parse(selected.stdout).data.value, variant);
      } finally {
        server.off('request', observe);
        assert.equal((await call(`/v1/tools/kubernetes-axi/workspaces/${workspace}`, 'DELETE')).status, 204);
      }
    });
    for (const [variant, expected] of [['traversal', 'PATH_REFUSED'], ['link', 'PATH_REFUSED'], ['oversize', 'TRANSFER_LIMIT'], ['credential', 'CREDENTIAL_OUTPUT_REFUSED']] as const) {
      await check(`B4.1-host:${variant} container archives fail before artifact materialization`, async () => {
        await grants(['cp']);
        await writeFile(join(directory, 'container', 'files', 'binary.bin'), variant === 'credential' ? Buffer.from(environment.SYNTHETIC_TOKEN!) : Buffer.from([0, 255, 128]));
        copyFixtureVariant(variant === 'credential' ? 'safe' : variant);
        try {
          const created = await call(prefix, 'POST', { kind: 'cp', argv: ['prepare', '--', 'cp', 'synthetic-remote/selected:/files/binary.bin', 'artifact:download.bin'] });
          assert.equal(created.status, 200, await created.clone().text());
          const session = await created.json() as { id: string; preview: { digest: string } };
          await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest });
          const status = await (await call(`${prefix}/${session.id}?wait=true`)).json() as { state: string; code: string; artifacts?: unknown };
          assert.equal(status.state, 'failed'); assert.equal(status.code, expected);
          assert.equal(status.artifacts, undefined);
          // Artium refuses artifacts from a session that did not exit cleanly as not found.
          assert.equal((await call(`${prefix}/${session.id}/artifacts/download.bin`)).status, 404);
          await clean();
        } finally { copyFixtureVariant('safe'); }
      });
    }
    for (const file of [
      { path: '../escape.bin', bytes: 1, sha256: '0'.repeat(64) },
      { path: 'link', bytes: 0, sha256: '0'.repeat(64), link: '/outside' },
      { path: 'huge.bin', bytes: 100 * 1024 * 1024 + 1, sha256: '0'.repeat(64) },
    ]) await check(`B4.1-host:unsafe workspace declaration ${file.path} is refused before upload`, async () => {
      assert.equal((await call('/v1/tools/kubernetes-axi/workspaces', 'POST', { files: [file] })).status, 400);
    });
    await grants(['port-forward']);
    for (const code of ['EPIPE', 'ECONNRESET']) await check(`B4.3-host:${code} during startup remains observable after setup cleanup`, async () => {
      const failure = Object.assign(new Error('synthetic startup disconnect'), { code });
      await assert.rejects(forward({}, socket => { socket.destroy(failure); }), error => error === failure);
      await clean();
    });
    await check('B4.3-host:two ports concurrent streams and half-close drain through authenticated loopback', async () => {
      const session = await forward();
      const { openKubernetesTunnel } = await host('dist/src/cli/kubernetes-tunnel.js');
      const controller = new AbortController();
      const token = headers.authorization!.slice('Bearer '.length);
      const tunnel = await openKubernetesTunnel({ serverUrl: url, session: session.id, ports: [8080, 9090], accessToken: token, signal: controller.signal });
      const exchange = async (local: number, remote: number, payload: Buffer): Promise<void> => {
        const connection = createConnection({ host: '127.0.0.1', port: local, allowHalfOpen: true });
        const chunks: Buffer[] = [];
        connection.on('data', bytes => chunks.push(bytes));
        const complete = once(connection, 'end', { signal: AbortSignal.timeout(15000) });
        connection.end(payload);
        await complete;
        connection.destroy();
        assert.deepEqual(Buffer.concat(chunks), Buffer.concat([Buffer.from(`${remote}:`), payload, Buffer.from(':drained')]));
      };
      try {
        await assert.rejects(openKubernetesTunnel({ serverUrl: url, session: session.id, ports: [8080], accessToken: other.authorization!.slice('Bearer '.length), signal: controller.signal }));
        await assert.rejects(openKubernetesTunnel({ serverUrl: url, session: session.id, ports: [7777], accessToken: token, signal: controller.signal }));
        await Promise.all([
          exchange(tunnel.ports[0].local, 8080, Buffer.from([0, 255, 128, 1])),
          exchange(tunnel.ports[1].local, 9090, Buffer.from('selected-second-port')),
          exchange(tunnel.ports[0].local, 8080, Buffer.alloc(256 * 1024, 173)),
        ]);
        session.stopped.shutdown();
        const cancelled = await call(`${prefix}/${session.id}`, 'DELETE');
        assert.equal(cancelled.status, 204);
        await tunnel.closed;
        await session.stopped.wait();
        await assert.rejects(new Promise<void>((resolve, reject) => {
          const socket = createConnection({ host: '127.0.0.1', port: tunnel.ports[0].local });
          socket.once('error', reject); socket.once('connect', () => { socket.destroy(); resolve(); });
        }));
      } finally {
        session.stopped.shutdown();
        controller.abort(); await tunnel.close();
        await call(`${prefix}/${session.id}`, 'DELETE');
        await session.stopped.wait();
      }
    });
    await check('B4.3-host:client write failure preserves an independent connection and remains observable', async () => {
      const session = await forward();
      const { openKubernetesTunnel } = await host('dist/src/cli/kubernetes-tunnel.js');
      const controller = new AbortController();
      const tunnel = await openKubernetesTunnel({ serverUrl: url, session: session.id, ports: [8080, 9090],
        accessToken: headers.authorization!.slice('Bearer '.length), signal: controller.signal });
      const broken = createConnection({ host: '127.0.0.1', port: tunnel.ports[0].local });
      const stopped = observeSocketStop(broken);
      let healthy: Duplex | undefined;
      const failure = Object.assign(new Error('synthetic client write failure'), { code: 'EPIPE' });
      try {
        await once(broken, 'data', { signal: AbortSignal.timeout(15000) });
        broken.destroy(failure);
        await setImmediate();
        healthy = createConnection({ host: '127.0.0.1', port: tunnel.ports[1].local, allowHalfOpen: true });
        const chunks: Buffer[] = [];
        healthy.on('data', bytes => chunks.push(bytes));
        const complete = once(healthy, 'end', { signal: AbortSignal.timeout(15000) });
        const payload = Buffer.from([0, 255, 128, 1]);
        healthy.end(payload);
        await complete;
        assert.deepEqual(Buffer.concat(chunks), Buffer.concat([Buffer.from('9090:'), payload, Buffer.from(':drained')]));
        await assert.rejects(stopped.wait, error => error === failure);
      } finally {
        session.stopped.shutdown();
        broken.destroy(); healthy?.destroy(); controller.abort();
        await tunnel.close();
        assert.equal((await call(`${prefix}/${session.id}`, 'DELETE')).status, 204);
        await assert.rejects(stopped.wait, error => error === failure);
        await session.stopped.wait();
        await clean();
      }
    });
    await check('B4.3-host:upstream socket failure is observed before the lifecycle awaits cleanup', async () => {
      const session = await forward();
      const failure = Object.assign(new Error('synthetic upstream write failure'), { code: 'EPIPE' });
      try {
        session.upstream.destroy(failure);
        // Cross an event-loop turn before the owner awaits the retained failure.
        await setImmediate();
        await assert.rejects(session.stopped.wait, error => error === failure);
      } finally {
        assert.equal((await call(`${prefix}/${session.id}`, 'DELETE')).status, 204);
        await assert.rejects(session.stopped.wait, error => error === failure);
        await clean();
      }
    });
    for (const code of ['EPIPE', 'ECONNRESET']) await check(`B4.3-host:${code} during requested shutdown follows connection cleanup`, async () => {
      const session = await forward();
      try {
        session.stopped.shutdown();
        session.upstream.destroy(Object.assign(new Error('synthetic shutdown disconnect'), { code }));
        await setImmediate();
        await session.stopped.wait();
      } finally {
        assert.equal((await call(`${prefix}/${session.id}`, 'DELETE')).status, 204);
        await session.stopped.wait();
        await clean();
      }
    });
    for (const reason of ['revocation', 'credential revision change', 'expiry'] as const) await check(`B4.3-host:${reason} removes loopback listeners and denies reconnection`, async () => {
      await grants(['port-forward']);
      const session = await forward(reason === 'expiry' ? { lifetimeSeconds: 3 } : {});
      // Wait from before expiry so Artium answers this request when the lifetime ends.
      const expired = reason === 'expiry' ? call(`${prefix}/${session.id}?wait=true`) : undefined;
      try {
        const { openKubernetesTunnel } = await host('dist/src/cli/kubernetes-tunnel.js');
        const controller = new AbortController();
        const options = { serverUrl: url, session: session.id, ports: [8080, 9090], accessToken: headers.authorization!.slice('Bearer '.length), signal: controller.signal };
        const tunnel = await openKubernetesTunnel(options);
        const clients: Duplex[] = [];
        const disconnected: ReturnType<typeof observeSocketStop>[] = [];
        try {
          for (const port of tunnel.ports) {
            const socket = createConnection({ host: '127.0.0.1', port: port.local });
            clients.push(socket);
            const signal = AbortSignal.timeout(15000);
            disconnected.push(observeSocketStop(socket));
            const [bytes] = await once(socket, 'data', { signal }) as [Buffer];
            assert(bytes.length > 0);
          }
          if (reason !== 'expiry') assert.equal((await call(`${prefix}/${session.id}`)).status, 200);
          session.stopped.shutdown();
          for (const stopped of disconnected) stopped.shutdown();
          if (reason === 'revocation') await revoke();
          else if (reason === 'credential revision change') await replaceCredential();
          else {
            const response = await expired!;
            assert.equal(response.status, 401, await response.clone().text());
            assert.equal((await response.json() as { error: { code: string } }).error.code, 'TOKEN_EXPIRED');
          }
          // Artium cancels and forgets the session before it answers, so neither its output nor its status remains readable.
          assert.equal((await call(`${prefix}/${session.id}/output`)).status, 404);
          assert.equal((await call(`${prefix}/${session.id}`)).status, 404);
          await tunnel.closed;
          await session.stopped.wait();
          await Promise.all(disconnected.map(stopped => stopped.wait()));
          await assert.rejects(openKubernetesTunnel(options));
          for (const port of tunnel.ports) await assert.rejects(new Promise<void>((resolve, reject) => {
            const socket = createConnection({ host: '127.0.0.1', port: port.local });
            socket.once('error', reject); socket.once('connect', () => { socket.destroy(); resolve(); });
          }));
          await clean();
        } finally {
          for (const stopped of disconnected) stopped.shutdown();
          for (const socket of clients) socket.destroy();
          controller.abort();
          await tunnel.close();
          await Promise.all(disconnected.map(stopped => stopped.wait()));
        }
      } finally { session.stopped.shutdown(); await expired?.catch(() => undefined); await call(`${prefix}/${session.id}`, 'DELETE'); await session.stopped.wait(); }
    });
    await check('B4.3-host:ungranted raw and nested proxy effects are denied before forwarding', async () => {
      let upstream = 0;
      const observe = (): void => { upstream++; };
      server.on('request', observe);
      try {
        // The hosted package grammar refuses raw bodies and nested proxy paths, and Artium's Raw API gate refuses the rest for a caller without a Raw API grant.
        for (const [code, ...argv] of [
          ['RAW_API_DENIED', 'get', '--raw=/api/v1/namespaces/synthetic-b3/configmaps/selected'],
          ['INVALID_INPUT', 'create', '--raw=/api/v1/namespaces/synthetic-b3/configmaps', '-f', '-'],
          ['INVALID_INPUT', 'replace', '--raw=/api/v1/namespaces/synthetic-b3/configmaps/selected', '-f', '-'],
          ['RAW_API_DENIED', 'patch', 'configmap', 'selected', '-n', 'synthetic-b3', '--type=merge', '-p', '{"data":{"value":"denied"}}'],
          ['RAW_API_DENIED', 'delete', '--raw=/api/v1/namespaces/synthetic-b3/configmaps/selected'],
          ['INVALID_INPUT', 'get', '--raw=/api/v1/namespaces/synthetic-remote/pods/selected/proxy/exec'],
        ]) {
          const response = await call('/v1/tools/kubernetes-axi/run', 'POST', { args: ['native', '--', ...argv] });
          assert.equal(response.status, code === 'RAW_API_DENIED' ? 403 : 400, await response.clone().text());
          assert.equal((await response.json() as { error: { code: string } }).error.code, code);
        }
        assert.equal(upstream, 0);
      } finally { server.off('request', observe); }
    });
    await check('B4.2-host:shutdown removes the process and session state before restart', async () => {
      await grants(['exec']);
      const session = await start('hold');
      const connected = once(server, 'upgrade', { signal: AbortSignal.timeout(10000) });
      await call(`${prefix}/${session.id}/confirm`, 'POST', { digest: session.preview.digest });
      await connected;
      await app.close();
      assert.deepEqual(await readdir(temporary), []);
      await assert.rejects(readdir(sessions), { code: 'ENOENT' });
      const restarted = createApp({ db, audit: new Audit(db), runner: await Runner.create(join(directory, 'restarted-calls')),
        resolver: new SharedIdentityResolver(store, db), adapters: [adapter], credentialStore: store, environment: {} });
      try {
        const restartedUrl = await restarted.listen({ host: '127.0.0.1', port: 0 });
        const response = await fetch(`${restartedUrl}${prefix}/${session.id}`, { headers: { authorization: headers.authorization! }, signal: AbortSignal.timeout(10000) });
        assert.equal(response.status, 404);
      } finally { await restarted.close(); }
      assert.deepEqual(await readdir(temporary), []);
      await assert.rejects(readdir(sessions), { code: 'ENOENT' });
    });
  } finally {
    portForwardFixture(undefined);
    await boundary?.close();
    await app.close(); db.close();
    if (previous === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = previous;
  }
}
