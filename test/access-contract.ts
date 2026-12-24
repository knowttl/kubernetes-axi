import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, beforeEach, test } from 'node:test';
import { promisify } from 'node:util';
import { decode } from '@toon-format/toon';
import { profileShowsSecrets, validateEnvironment } from '../dist/credentials.js';
import { guidance, hostedGuidance } from '../dist/metadata-pin.js';
import { Failure } from '../dist/errors.js';
import { metadata, parse, refuseReadOnly, requireWrites, SecretRefusal } from '../dist/grammar.js';
import { classifyRoute } from '../dist/route-policy.js';

const execute = promisify(execFile);
const root = new URL('../', import.meta.url);
const switches = ['READ_ONLY', 'HOSTED', 'SHOW_SECRETS', 'ACQUIRE_CREDENTIAL', 'COLLECTION_DELETE', 'PROFILE', 'CONFIG'];
beforeEach(() => { for (const name of switches) delete process.env[`KUBERNETES_AXI_${name}`]; });
const directory = mkdtempSync(join(tmpdir(), 'kubernetes-axi-access-'));
after(() => rmSync(directory, { recursive: true, force: true }));

const refusal = (args: string[], session = false): Failure | undefined => {
  try { parse(args, session); return undefined; } catch (error) { assert(error instanceof Failure); return error; }
};
const guarded = [['prepare', '--', 'patch', 'configmap', 'selected', '--type=merge', '-p', '{}'], ['server-dry-run', '--', 'create', 'namespace', 'n']];
const nativeWrite = ['native', '--', 'delete', 'configmap', 'selected'];

test('with no setting, guarded and native writes are allowed', () => {
  for (const args of [...guarded, nativeWrite, ['prepare', '--', 'create', 'token', 'reader'], ['prepare', '--', 'delete', 'configmaps', '--all']]) assert.equal(refusal(args), undefined, args.join(' '));
});

test('KUBERNETES_AXI_READ_ONLY=true refuses every write and false allows them', () => {
  for (const value of ['true', '1', 'TRUE']) {
    process.env.KUBERNETES_AXI_READ_ONLY = value;
    for (const args of [...guarded, nativeWrite]) assert.equal(refusal(args)?.code, 'READ_ONLY', `${value} ${args.join(' ')}`);
    assert.equal(refusal(guarded[0]!)?.message, 'Writes are disabled because KUBERNETES_AXI_READ_ONLY is set to true.');
  }
  for (const value of ['false', '0']) {
    process.env.KUBERNETES_AXI_READ_ONLY = value;
    for (const args of [...guarded, nativeWrite]) assert.equal(refusal(args), undefined);
  }
});

test('a hosted run without settings refuses exactly what it refused before', () => {
  process.env.KUBERNETES_AXI_HOSTED = '1';
  for (const args of guarded) assert.deepEqual([refusal(args)?.code, refusal(args)?.message], ['READ_ONLY', 'Writes require KUBERNETES_AXI_READ_ONLY=false and explicit confirmation.']);
  assert.equal(refusal(nativeWrite), undefined, 'native writes needed an explicit true before and still do');
  process.env.KUBERNETES_AXI_READ_ONLY = 'false';
  assert.deepEqual([refusal(['prepare', '--', 'create', 'token', 'reader'])?.code, refusal(['prepare', '--', 'create', 'token', 'reader'])?.message], ['CAPABILITY_UNAVAILABLE', 'Token issuance requires KUBERNETES_AXI_ACQUIRE_CREDENTIAL=true and a private delivery pipe on confirmation.']);
  for (const args of [['native', '--', 'get', 'secrets'], ['native', '--', 'get', '--raw=/api/v1/namespaces/n/secrets']]) {
    const failure = refusal(args);
    assert.equal(failure?.code, 'CREDENTIAL_OUTPUT_REFUSED');
    assert.doesNotMatch(failure!.message, /showSecrets/, 'hosted refusals keep their previous text');
  }
  assert.equal(refusal(['native', '--', 'get', 'secrets'], true)?.message, 'Use compact get secrets for metadata; public native Secret output is unavailable.');
  process.env.KUBERNETES_AXI_SHOW_SECRETS = 'true';
  assert.equal(refusal(['native', '--', 'get', 'secrets']), undefined, 'an explicit true is accepted in a hosted run');
  assert.equal(refusal(['native', '--', 'get', 'secrets'], true), undefined);
  process.env.KUBERNETES_AXI_SHOW_SECRETS = 'false';
  assert.equal(refusal(['native', '--', 'get', 'secrets'])?.code, 'CREDENTIAL_OUTPUT_REFUSED');
});

test('Secret routes and resource names are recognised in every spelling, or refused as unclassified', () => {
  process.env.KUBERNETES_AXI_SHOW_SECRETS = '0';
  for (const route of ['/api/v1/namespaces/n/secrets.json', '/api/v1/namespaces/n/secrets.', '/api/v1/namespaces/n/secrets,', '/api/v1/namespaces/n/Secrets', '/api/v1/namespaces/n/secrets/',
    '/api/v1/namespaces/n/%73ecrets', '/api/v1/namespaces/n/./secrets', '/api/v1//secrets', '/api/v1/namespaces/n/secrets ', '/api/v1/namespaces/n/secrets%2F', '/API/v1/secrets']) {
    assert.match(refusal(['native', '--', 'get', `--raw=${route}`])?.code ?? 'sent', /^(?:CREDENTIAL_OUTPUT_REFUSED|EFFECT_UNCLASSIFIED)$/, route);
  }
  for (const route of ['/api/v1/secrets', '/api/v1/namespaces/n/secrets/s', '/api/v1/namespaces/n/secrets?watch=false', '/api/v1/namespaces/n/secrets/s.with.dots']) {
    assert.equal(refusal(['native', '--', 'get', `--raw=${route}`])?.code, 'CREDENTIAL_OUTPUT_REFUSED', route);
  }
  for (const resource of ['Secret', 'SECRETS', 'secrets.', 'secrets.v1', 'secret/s', 'configmaps,secret', 'Secret.v1.']) {
    assert.equal(refusal(['native', '--', 'get', resource])?.code, 'CREDENTIAL_OUTPUT_REFUSED', resource);
  }
});

test('token issuance is allowed when unset and an explicit false refuses it', () => {
  process.env.KUBERNETES_AXI_ACQUIRE_CREDENTIAL = 'false';
  assert.deepEqual([refusal(['prepare', '--', 'create', 'token', 'reader'])?.code, refusal(['prepare', '--', 'create', 'token', 'reader'])?.message],
    ['CAPABILITY_UNAVAILABLE', 'Token issuance is disabled because KUBERNETES_AXI_ACQUIRE_CREDENTIAL is false. Unset it or set it to true.']);
  process.env.KUBERNETES_AXI_ACQUIRE_CREDENTIAL = 'true';
  assert.equal(refusal(['prepare', '--', 'create', 'token', 'reader']), undefined);
});

test('Secret reads are refused with the setting hint when off and reach RBAC when on', () => {
  const reads = [['native', '--', 'get', 'secrets', '-o', 'yaml'], ['native', '--', 'describe', 'secret', 'selected'], ['native', '--', 'get', '--raw=/api/v1/namespaces/n/secrets/selected'],
    ['native', '--', 'apply', 'view-last-applied', 'secret/selected'], ['native', '--', 'get', 'configmaps,secrets'], ['native', '--', 'create', '--raw=/api/v1/namespaces/n/secrets', '-f', '/tmp/s.json']];
  for (const args of reads) {
    const failure = refusal(args);
    assert(failure instanceof SecretRefusal, args.join(' '));
    assert.match(failure.message, /showSecrets: true on the profile or KUBERNETES_AXI_SHOW_SECRETS=1/);
  }
  process.env.KUBERNETES_AXI_SHOW_SECRETS = '0';
  assert(!(refusal(reads[0]!) instanceof SecretRefusal), 'an explicit off is final and skips the profile');
  process.env.KUBERNETES_AXI_SHOW_SECRETS = '1';
  for (const args of reads) assert.equal(refusal(args), undefined, args.join(' '));
  delete process.env.KUBERNETES_AXI_SHOW_SECRETS;
  for (const args of reads) assert.equal((() => { try { parse(args, false, { showSecrets: true }); return undefined; } catch (error) { return error; } })(), undefined);
});

test('the profile setting is read from the selected file profile only', async () => {
  const config = join(directory, 'config.json');
  const profile = { origin: 'https://127.0.0.1:6443', auth: 'token', certificateAuthority: 'synthetic', token: { env: 'SYNTHETIC_TOKEN' } };
  writeFileSync(config, JSON.stringify({ version: 1, defaultProfile: 'open', profiles: { open: { ...profile, showSecrets: true }, closed: profile } }), { mode: 0o600 });
  assert.equal(await profileShowsSecrets(config), true);
  assert.equal(await profileShowsSecrets(config, 'closed'), false);
  assert.equal(await profileShowsSecrets(join(directory, 'missing.json')), false);
  process.env.KUBERNETES_AXI_ORIGIN = 'https://127.0.0.1:6443';
  try { assert.equal(await profileShowsSecrets(config), false, 'an environment profile has no showSecrets field'); }
  finally { delete process.env.KUBERNETES_AXI_ORIGIN; }
  writeFileSync(config, JSON.stringify({ version: 1, profiles: { open: { ...profile, showSecrets: 'yes' } } }), { mode: 0o600 });
  assert.equal(await profileShowsSecrets(config), false, 'an invalid profile never shows Secrets');
});

test('switch values are validated', () => {
  for (const name of ['READ_ONLY', 'SHOW_SECRETS', 'HOSTED', 'COLLECTION_DELETE', 'ACQUIRE_CREDENTIAL']) {
    process.env[`KUBERNETES_AXI_${name}`] = 'yes';
    assert.throws(() => validateEnvironment(), { code: 'CONFIG_INVALID' });
    process.env[`KUBERNETES_AXI_${name}`] = 'TRUE';
    validateEnvironment();
    process.env[`KUBERNETES_AXI_${name}`] = '';
    validateEnvironment();
    delete process.env[`KUBERNETES_AXI_${name}`];
  }
  process.env.KUBERNETES_AXI_READ_ONLY = '';
  try { assert.doesNotThrow(() => requireWrites()); assert.doesNotThrow(() => refuseReadOnly()); }
  finally { delete process.env.KUBERNETES_AXI_READ_ONLY; }
});

test('every command and raw method has a read or write label, and unknown effects are writes', () => {
  const policy = JSON.parse(readFileSync(new URL('effect-policy.json', root), 'utf8')) as { effectAccess: Record<string, string> };
  for (const command of metadata.commands) {
    assert(['read', 'write'].includes(command.access ?? ''), `${command.path} has no access label`);
    assert.equal(command.access, policy.effectAccess[command.effect], command.path);
    if (!['read', 'localRead', 'authorization', 'local'].includes(command.effect)) assert.equal(command.access, 'write', command.path);
  }
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) assert.equal(classifyRoute(method, '/api/v1/namespaces/n/configmaps/c').effect, 'clusterWrite');
  for (const method of ['GET', 'HEAD']) assert.equal(classifyRoute(method, '/api/v1/namespaces/n/configmaps/c').effect, 'read');
});

test('raw write routes outside resource shapes get the write message', () => {
  for (const path of ['/apis/apps', '/unknown']) assert.throws(() => classifyRoute('POST', path), { message: 'Raw writes require a versioned Kubernetes resource API route.' });
  assert.throws(() => classifyRoute('GET', '/unknown'), { message: 'Use a canonical /api/v<n> or /apis/<group>/<version> route, or a known API server path such as /version.' });
});

test('the CLI defers a Secret refusal to the file profile and the hosted transport marks the run hosted', async () => {
  const config = join(directory, 'cli.json');
  const profile = { origin: 'https://127.0.0.1:1', auth: 'token', certificateAuthority: 'synthetic', token: { env: 'SYNTHETIC_TOKEN' } };
  writeFileSync(config, JSON.stringify({ version: 1, profiles: { open: { ...profile, showSecrets: true }, closed: profile } }), { mode: 0o600 });
  const cli = new URL('dist/cli.js', root).pathname;
  const run = async (args: string[], extra: NodeJS.ProcessEnv = {}, host = false): Promise<{ error: { code: string; message: string } }> => {
    const script = `import { main } from ${JSON.stringify(cli)}; await main(${JSON.stringify(args)}${host ? ", { transport: { socketPath: '/nonexistent/socket' } }" : ''});`;
    const env = { PATH: process.env.PATH, HOME: directory, TMPDIR: directory, SYNTHETIC_TOKEN: 'synthetic-token', ...extra };
    const result = await execute(process.execPath, ['--input-type=module', '-e', script], { env }).catch((error: { stdout: string }) => error);
    return decode(result.stdout) as { error: { code: string; message: string } };
  };
  assert.equal((await run(['--config', config, '--profile', 'closed', 'native', '--', 'get', 'secrets'])).error.code, 'CREDENTIAL_OUTPUT_REFUSED');
  // The open profile passes the grammar and fails later, at the unreachable cluster.
  assert.notEqual((await run(['--config', config, '--profile', 'open', 'native', '--', 'get', 'secrets'])).error.code, 'CREDENTIAL_OUTPUT_REFUSED');
  assert.equal((await run(['--config', config, '--profile', 'open', 'native', '--', 'get', 'secrets'], { KUBERNETES_AXI_SHOW_SECRETS: 'false' })).error.code, 'CREDENTIAL_OUTPUT_REFUSED');
  assert.equal((await run(['--config', config, '--profile', 'closed', 'prepare', '--', 'create', 'namespace', 'n'], {}, true)).error.code, 'READ_ONLY');
  const help = async (extra: NodeJS.ProcessEnv): Promise<string> => (decode((await execute(process.execPath, ['--input-type=module', '-e', `import { main } from ${JSON.stringify(cli)}; await main(['--help']);`], { env: { PATH: process.env.PATH, HOME: directory, ...extra } })).stdout) as { description: string }).description;
  assert.equal(await help({ KUBERNETES_AXI_HOSTED: '1' }), hostedGuidance);
  assert.doesNotMatch(hostedGuidance, /With no setting both kinds of write are allowed/);
  assert.equal(await help({}), guidance);
  assert.equal((await run(['--help'], { KUBERNETES_AXI_READ_ONLY: 'yes' })).error.code, 'CONFIG_INVALID');
  assert.deepEqual((await run(['--config', config, '--profile', 'closed', 'native', '--', 'get', 'secrets'], {}, true)).error,
    { code: 'CREDENTIAL_OUTPUT_REFUSED', message: 'Use compact get secrets for metadata; public native Secret output is unavailable.' });
  assert.notEqual((await run(['--config', config, '--profile', 'open', 'native', '--', 'get', 'secrets'], {}, true)).error.code, 'CREDENTIAL_OUTPUT_REFUSED', 'a hosted profile setting is accepted');
});

test('a hosted run prints the earlier write refusals, also with an explicit setting', () => {
  process.env.KUBERNETES_AXI_HOSTED = '1';
  for (const value of ['true', '1', '']) {
    process.env.KUBERNETES_AXI_READ_ONLY = value;
    assert.deepEqual([refusal(guarded[0]!)?.code, refusal(guarded[0]!)?.message], ['READ_ONLY', 'Writes require KUBERNETES_AXI_READ_ONLY=false and explicit confirmation.'], value);
  }
  process.env.KUBERNETES_AXI_READ_ONLY = 'false';
  process.env.KUBERNETES_AXI_ACQUIRE_CREDENTIAL = 'false';
  assert.equal(refusal(['prepare', '--', 'create', 'token', 'reader'])?.message, 'Token issuance requires KUBERNETES_AXI_ACQUIRE_CREDENTIAL=true and a private delivery pipe on confirmation.');
  assert.throws(() => classifyRoute('GET', '/unknown'), { message: 'The raw route has no reviewed effect classification.' });
  assert.throws(() => classifyRoute('POST', '/unknown'), { message: 'Raw writes require a versioned Kubernetes resource API route.' });
});

test('an explicit off on collection deletion refuses every native collection delete before sending', () => {
  const file = (name: string, text: string): string => { writeFileSync(join(directory, name), text); return join(directory, name); };
  const single = file('single.yaml', '# one object\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: one\n');
  const singleJson = file('single.json', '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"one"}}');
  const singleYaml = file('single-crlf.yaml', '---  # start\r\napiVersion: v1\r\nkind: "RoleBinding" # one\r\nmetadata: { name: one }\r\nsubjects:\r\n- kind: List\r\n  items: none\r\ndata:\r\n  text: |\r\n    ---\r\n    items:\r\n');
  const several = [file('two.yaml', 'kind: ConfigMap\nmetadata:\n  name: one\n---\nkind: ConfigMap\nmetadata:\n  name: two\n'), file('list.yaml', 'apiVersion: v1\nkind: List\nitems: []\n'),
    file('list.json', '{"kind":"ConfigMapList","items":[]}'), file('stream.json', '{"kind":"ConfigMap"}\n{"kind":"ConfigMap"}'), file('array.json', '[]'), directory, join(directory, 'missing.yaml'),
    ...[
      '# comment\n{"kind":"ConfigMapList","items":[]}', '---\n{"kind":"List","items":[]}', '--- {"kind":"List","items":[]}', '---\n[{"kind":"ConfigMap"}]', '"kind": "ConfigMapList"\n"items":\n  - kind: ConfigMap\n',
      'kind: ConfigMapList # comment\n"items":\n  - kind: ConfigMap\n', "'kind': ConfigMap\n", '  kind: List\n  items:\n    - kind: ConfigMap\n', 'kind: ConfigMap\n"it\\x65ms":\n  - kind: ConfigMap\n', 'kind: ConfigMap\n? items\n: - kind: ConfigMap\n',
      'kind: ConfigMap\n<<: *list\n', 'kind: ConfigMap\nitems : []\n', 'kind: !!str List\n', 'kind: "Li\\x73t"\n', 'kind:\n  List\n', 'kind: ConfigMap\nkind: List\n', 'metadata:\n  name: one\n', 'kind: ConfigMap # a\ritems: []\n', 'kind: ConfigMap # a\u2028items: []\n',
      'kind: ConfigMap\n...\nkind: ConfigMap\n', 'kind: ConfigMap\n---\nkind: ConfigMap\n', '- kind: ConfigMap\n', '%YAML 1.1\n---\nkind: ConfigMap\n', '',
    ].map((text, index) => file(`doubt-${index}.yaml`, text))];
  const deletes = (route: string): string[] => ['native', '--', 'delete', `--raw=${route}`];
  const collections = [
    ['delete', 'configmaps', '--all'], ['delete', 'configmaps', '-l', 'app=x'], ['delete', 'configmaps', '--selector=app=x'], ['delete', 'configmaps', '--field-selector=metadata.name=x'],
    ['delete', 'configmap', 'one', 'two'], ['delete', 'configmap', 'one,two'], ['delete', 'configmap/one', 'configmap/two'], ['delete', 'configmap/one,configmap/two'], ['delete', 'configmaps,secrets', 'one'],
    ['delete', 'configmaps'], ['delete', 'pods', '--all', '-A'], ['delete', '-f', single, '-f', singleJson], ['delete', '-f', `${single},${singleJson}`],
    ...several.map(path => ['delete', '-f', path]), ['delete', '-f', single, '-l', 'app=x'],
  ].map(args => ['native', '--', ...args]);
  const routes = ['/api/v1/namespaces/n/configmaps', '/api/v1/namespaces/n/configmaps?labelSelector=app%3Dx', '/api/v1/configmaps', '/apis/apps/v1/namespaces/n/deployments', '/api/v1/namespaces'];
  // Each route trick reaches the configmaps collection once the server normalizes it. Both forms are refused.
  const tricks = ['/api/v1/namespaces/n/ConfigMaps', '/API/v1/namespaces/n/configmaps', '/api/v1/namespaces/n/%63onfigmaps', '/api/v1/namespaces/n/configmaps/one/%2e%2e', '/api/v1/namespaces/n/configmaps/one/..',
    '/api/v1/namespaces/n/configmaps/./', '/api/v1/namespaces/n//configmaps', '/api/v1/namespaces/n/configmaps/', '/api/v1/namespaces/n/configmaps?', '/api/v1/namespaces/n/configmaps#one', '/api/v1/namespaces/n/configmaps/one%2F..'];
  const named = [['native', '--', 'delete', 'configmap', 'one'], ['native', '--', 'delete', 'configmap/one'], ['native', '--', 'delete', '-f', single], ['native', '--', 'delete', '-f', singleJson], ['native', '--', 'delete', '-f', singleYaml],
    deletes('/api/v1/namespaces/n/configmaps/one'), deletes('/api/v1/namespaces/n'), ['native', '--', 'delete', 'configmaps', 'one', '--all=false']];
  for (const hostedRun of [false, true]) {
    process.env.KUBERNETES_AXI_HOSTED = hostedRun ? '1' : '';
    for (const args of [...collections, ...routes.map(deletes), ...named]) assert.equal(refusal(args), undefined, `unset allows ${args.join(' ')}`);
  }
  process.env.KUBERNETES_AXI_HOSTED = '1';
  process.env.KUBERNETES_AXI_COLLECTION_DELETE = 'false';
  for (const args of [...collections, ...routes.map(deletes), ...named]) assert.equal(refusal(args), undefined, `0.1 limited only guarded deletes: ${args.join(' ')}`);
  process.env.KUBERNETES_AXI_HOSTED = '';
  for (const value of ['false', '0']) {
    process.env.KUBERNETES_AXI_COLLECTION_DELETE = value;
    const message = 'Bulk deletion is disabled because KUBERNETES_AXI_COLLECTION_DELETE is false. Unset it or set it to true.';
    for (const args of [...collections, ...routes.map(deletes)]) assert.deepEqual([refusal(args)?.code, refusal(args)?.message], ['CAPABILITY_UNAVAILABLE', message], args.join(' '));
    for (const route of tricks) {
      assert.match(refusal(deletes(route))?.code ?? 'sent', /^(?:EFFECT_UNCLASSIFIED|CAPABILITY_UNAVAILABLE)$/, route);
      assert.equal(refusal(deletes(routes[0]!))?.code, 'CAPABILITY_UNAVAILABLE', `${route} normalized`);
    }
    for (const args of named) assert.equal(refusal(args), undefined, args.join(' '));
    assert(refusal(['native', '--', 'delete', '-k', directory]), 'kustomize stays refused');
  }
  process.env.KUBERNETES_AXI_COLLECTION_DELETE = 'true';
  for (const args of collections) assert.equal(refusal(args), undefined, args.join(' '));
});
