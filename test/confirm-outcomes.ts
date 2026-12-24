import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request as httpRequest, type ClientRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import type { RequestOptions } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { parse } from '../dist/grammar.js';
import { mutationSession } from '../dist/mutations.js';
import { Redactor } from '../dist/redaction.js';
import { ClusterTransport } from '../dist/transport.js';

// A loopback fake API server and a transport seam drive confirmation without kubectl or a cluster.
const ownToken = 'synthetic-own-token-0123456789';
const directory = mkdtempSync(join(tmpdir(), 'kubernetes-axi-confirm-'));
const configFile = join(directory, 'config.json');
const kubeconfig = join(directory, 'kubeconfig.json');
writeFileSync(configFile, JSON.stringify({ version: 1, profiles: {} }), { mode: 0o600 });
writeFileSync(kubeconfig, JSON.stringify({ clusters: [{ cluster: { server: 'https://cluster.invalid', 'certificate-authority-data': '' } }], users: [{ user: { token: ownToken } }] }));
const target = (name: string): string => `/api/v1/namespaces/synthetic/configmaps/${name}`;
let reply: (request: IncomingMessage, response: ServerResponse) => void = () => {};
const writes: string[] = [];
const server = createServer((request, response) => {
  if (request.url === '/version') { response.writeHead(200, { 'content-type': 'application/json' }).end('{"major":"1","minor":"32"}'); return; }
  if (request.method === 'GET') {
    const name = request.url!.split('/').at(-1)!;
    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ kind: 'ConfigMap', apiVersion: 'v1', metadata: { name, namespace: 'synthetic', uid: `uid-${name}`, resourceVersion: '2' } }));
    return;
  }
  writes.push(`${request.method} ${request.url}`);
  request.resume();
  reply(request, response);
});
await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
const port = (server.address() as { port: number }).port;
after(() => { server.close(); rmSync(directory, { recursive: true, force: true }); });

class LoopbackTransport extends ClusterTransport {
  refuseWrites = false;
  override request(url: string | URL, options: RequestOptions, callback?: (response: IncomingMessage) => void): ClientRequest {
    if (this.refuseWrites && options.method !== 'GET') throw new Error('synthetic failure before the request is handed over');
    const { pathname, search } = new URL(url);
    return httpRequest({ host: '127.0.0.1', port, path: pathname + search, method: options.method, headers: options.headers }, callback);
  }
}

const mac = (key: string, value: unknown): string => createHmac('sha256', key).update(JSON.stringify(value)).digest('hex');
async function confirm(names: string[], transport = new LoopbackTransport(), operation = 'OP-014', options: { body?: unknown; show?: boolean; path?: string } = {}): Promise<{ report: any; journal: any; exitCode: unknown; redactor: Redactor }> {
  const key = randomUUID();
  const signingKey = 'synthetic-signing-key';
  const requests = join(directory, 'requests', key);
  mkdirSync(requests, { recursive: true, mode: 0o700 });
  const changes = names.map(name => ({ operation, method: operation === 'OP-016' ? 'DELETE' : 'PATCH', path: options.path ?? target(name), target: target(name), contentType: 'application/merge-patch+json', body: options.body ?? { data: { value: 'after' } }, wire: JSON.stringify(options.body ?? { data: { value: 'after' } }), inputBase64: '' }));
  const plan = { version: 1, key, binding: mac(signingKey, 'synthetic-binding'), command: 'patch', namespace: 'synthetic', awaitDeletion: false, snapshots: [], changes, display: {} };
  const digest = mac(signingKey, plan);
  writeFileSync(join(requests, 'key'), signingKey, { mode: 0o600 });
  writeFileSync(join(requests, 'request.json'), JSON.stringify({ plan, digest, state: 'prepared', results: [] }), { mode: 0o600 });
  writeFileSync(join(requests, 'claim'), '', { mode: 0o600 });
  const redactor = new Redactor();
  redactor.register(ownToken);
  redactor.show = options.show ?? false;
  const session = await mutationSession(kubeconfig, parse(['--config', configFile, 'confirm', key, '--digest', digest]), 'synthetic', redactor, new AbortController().signal, () => {}, 'synthetic-binding', transport);
  const report = redactor.value(await session.finish());
  await session.close();
  const exitCode = process.exitCode;
  process.exitCode = 0;
  return { report, journal: JSON.parse(readFileSync(join(requests, 'request.json'), 'utf8')), exitCode, redactor };
}

test('confirmation runs with no read-only setting and refuses in a hosted run as before', async () => {
  delete process.env.KUBERNETES_AXI_READ_ONLY;
  reply = (_request, response) => response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ kind: 'ConfigMap', apiVersion: 'v1', metadata: { name: 'one', uid: 'uid-one', resourceVersion: '3' } }));
  assert.equal((await confirm(['one'])).report.results[0].outcome, 'committed');
  process.env.KUBERNETES_AXI_HOSTED = '1';
  try { await assert.rejects(confirm(['one']), { code: 'READ_ONLY', message: 'Writes require KUBERNETES_AXI_READ_ONLY=false and explicit confirmation.' }); }
  finally { delete process.env.KUBERNETES_AXI_HOSTED; }
  process.env.KUBERNETES_AXI_READ_ONLY = 'true';
  try { await assert.rejects(confirm(['one']), { code: 'READ_ONLY' }); }
  finally { delete process.env.KUBERNETES_AXI_READ_ONLY; }
});

test('a definite 403 to the first change is refused with nothing changed and the redacted reason', async () => {
  reply = (_request, response) => response.writeHead(403, { 'content-type': 'application/json' }).end(JSON.stringify({ kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Forbidden', code: 403, message: `configmaps "one" is forbidden for ${ownToken}` }));
  const { report, journal, exitCode } = await confirm(['one']);
  assert.deepEqual(report.results, [{ operation: 'OP-014', method: 'PATCH', path: target('one'), outcome: 'refused', upstreamStatus: 403, changed: false, reason: 'configmaps "one" is forbidden for [REDACTED]' }]);
  assert.equal(report.state, 'failed');
  assert.equal(journal.results[0].outcome, 'refused');
  assert.equal(exitCode, 1);
});

test('only a Status answer from the API server is claimed as refused, not plain text or a proxy page', async () => {
  for (const [type, body] of [['text/plain', '\nsynthetic proxy denied the request\n'], ['text/html', '<!DOCTYPE html><p>denied</p>']]) {
    reply = (_request, response) => response.writeHead(403, { 'content-type': type }).end(body);
    const result = (await confirm(['one'])).report.results[0];
    assert.match(result.outcome, /^failed/);
    assert.equal(result.changed, undefined);
    assert.equal(result.reason, undefined);
  }
});

test('a hosted run with only some write settings fails closed for the missing ones', async () => {
  process.env.KUBERNETES_AXI_HOSTED = '1';
  process.env.KUBERNETES_AXI_READ_ONLY = 'false';
  try { await assert.rejects(confirm(['one'], undefined, 'OP-016'), { code: 'CAPABILITY_UNAVAILABLE', message: 'Bulk deletion also requires KUBERNETES_AXI_COLLECTION_DELETE=true.' }); }
  finally { delete process.env.KUBERNETES_AXI_HOSTED; delete process.env.KUBERNETES_AXI_READ_ONLY; }
});

test('a long refusal reason is cut after redaction, so the own credential never shows in part', async () => {
  reply = (_request, response) => response.writeHead(403, { 'content-type': 'application/json' }).end(JSON.stringify({ kind: 'Status', status: 'Failure', code: 403, message: `${'x'.repeat(295)}${ownToken} trailing` }));
  const reason: string = (await confirm(['one'])).report.results[0].reason;
  assert.equal(reason, 'x'.repeat(295));
  assert(!reason.includes(ownToken.slice(0, 6)));
});

test('a refusal after an earlier change is a failure, never refused', async () => {
  let count = 0;
  reply = (_request, response) => {
    if (count++ === 0) response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ kind: 'ConfigMap', apiVersion: 'v1', metadata: { name: 'one', uid: 'uid-one', resourceVersion: '3' } }));
    else response.writeHead(403, { 'content-type': 'application/json' }).end('{"kind":"Status","message":"forbidden"}');
  };
  const results = (await confirm(['one', 'two'])).report.results;
  assert.deepEqual(results.map((result: { outcome: string }) => result.outcome), ['committed', 'failed']);
  assert.equal(results[1].changed, undefined);
});

test('a lost answer is uncertain, never refused or not sent', async () => {
  reply = (_request, response) => response.destroy();
  const result = (await confirm(['one'])).report.results[0];
  assert.match(result.outcome, /^uncertain/);
  assert.equal(result.changed, undefined);
});

test('a failure before the request is handed over is journaled as not sent', async () => {
  writes.length = 0;
  const transport = new LoopbackTransport();
  transport.refuseWrites = true;
  const { report, journal, exitCode } = await confirm(['one'], transport);
  assert.deepEqual(report.results, [{ operation: 'OP-014', method: 'PATCH', path: target('one'), outcome: 'not_sent', changed: false, reason: 'The request failed before it was sent.' }]);
  assert.equal(journal.results[0].outcome, 'not_sent');
  assert.equal(journal.state, 'failed');
  assert.equal(exitCode, 1);
  assert.deepEqual(writes, []);
});

test('a 5xx answer to a write has an unknown outcome', async () => {
  reply = (_request, response) => response.writeHead(503, { 'content-type': 'application/json' }).end('{"kind":"Status","message":"busy"}');
  const result = (await confirm(['one'])).report.results[0];
  assert.match(result.outcome, /^uncertain/);
  assert.equal(result.changed, undefined);
});

test('a hosted run without the secrets switch leaves the new refusal reason out', async () => {
  reply = (_request, response) => response.writeHead(403, { 'content-type': 'application/json' }).end('{"kind":"Status","status":"Failure","code":403,"message":"synthetic vendor reason"}');
  process.env.KUBERNETES_AXI_HOSTED = '1';
  process.env.KUBERNETES_AXI_READ_ONLY = 'false';
  try {
    const hidden = (await confirm(['one'])).report.results[0];
    assert.equal(hidden.outcome, 'refused');
    assert.equal(hidden.reason, undefined);
    assert.equal((await confirm(['one'], undefined, 'OP-014', { show: true })).report.results[0].reason, 'synthetic vendor reason');
  } finally { delete process.env.KUBERNETES_AXI_HOSTED; delete process.env.KUBERNETES_AXI_READ_ONLY; }
});

test('Secret values the caller sends are hidden in the refusal, also inside a longer word and with the switch on', async () => {
  const encoded = Buffer.from('caller-secret-value').toString('base64');
  const body = { kind: 'Secret', apiVersion: 'v1', metadata: { name: 'one' }, data: { password: encoded }, stringData: { note: 'caller-string', longer: 'caller-string-longer' } };
  reply = (_request, response) => response.writeHead(403, { 'content-type': 'application/json' }).end(JSON.stringify({ kind: 'Status', status: 'Failure', code: 403, message: `denied ${encoded} caller-string-longer caller-string ${encoded}x x${encoded}` }));
  const reason: string = (await confirm(['one'], undefined, 'OP-014', { body, show: true })).report.results[0].reason;
  assert.equal(reason, 'denied [REDACTED] [REDACTED] [REDACTED] [REDACTED]x x[REDACTED]');
});

const forbidden = (message: string) => (_request: IncomingMessage, response: ServerResponse): void => { response.writeHead(403, { 'content-type': 'application/json' }).end(JSON.stringify({ kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Forbidden', code: 403, message })); };

test('only a Status failure with the HTTP code is the cluster refusing', async () => {
  for (const body of [{ kind: 'Status', status: 'Success', code: 403, message: 'x' }, { kind: 'Status', status: 'Failure', code: 401, message: 'x' }, { kind: 'Status', message: 'x' }, { kind: 'ConfigMap', status: 'Failure', code: 403 }]) {
    reply = (_request, response) => response.writeHead(403, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    const result = (await confirm(['one'])).report.results[0];
    assert.match(result.outcome, /^failed/, JSON.stringify(body));
    assert.equal(result.changed, undefined);
  }
  reply = forbidden('x');
  assert.equal((await confirm(['one'])).report.results[0].outcome, 'refused');
});

test('every form of a caller Secret value is hidden in the refusal and never raises the notice', async () => {
  const value = 'caller/secret value+é';
  const encoded = Buffer.from(value).toString('base64');
  const bytes = Buffer.from(value);
  const forms = [value, `prefix${value}suffix`, encodeURIComponent(value), encodeURIComponent(value).toLowerCase(), JSON.stringify(value).slice(1, -1).replaceAll('/', '\\/'), encoded, `x${encoded}x`, bytes.toString('base64url'),
    ...[1, 2].flatMap(offset => { const shifted = Buffer.concat([Buffer.alloc(offset, 'z'), bytes]); return [shifted.toString('base64'), shifted.toString('base64url')]; })];
  const secretPath = '/api/v1/namespaces/synthetic/secrets/one';
  const bodies: [unknown, string][] = [
    [{ kind: 'Secret', data: { key: encoded } }, target('one')],
    [{ data: { key: encoded } }, secretPath],
    [{ stringData: { key: value } }, secretPath],
    [[{ op: 'add', path: '/data', value: { key: encoded } }], secretPath],
    [[{ op: 'replace', path: '/stringData', value: { key: value } }], secretPath],
    [[{ op: 'add', path: '/binaryData', value: { key: encoded } }], secretPath],
    [[{ op: 'add', path: '/data/key', value: encoded }], secretPath],
    [{ kind: 'Secret', metadata: { annotations: { 'kubectl.kubernetes.io/last-applied-configuration': JSON.stringify({ kind: 'Secret', stringData: { key: value } }) } } }, secretPath],
  ];
  for (const [body, path] of bodies) for (const show of [false, true]) {
    reply = forbidden(`denied password: ${forms.join(' ; ')} end`);
    const { report, redactor } = await confirm(['one'], undefined, 'OP-014', { body, show, path });
    const reason: string = report.results[0].reason;
    // Base64 characters that also carry bits of a neighbouring byte stay, every other character of a form is hidden.
    for (const form of forms) assert(!reason.includes(form.slice(2, -2)), `${JSON.stringify(body)} ${form} ${reason}`);
    assert.match(reason, /^denied password: \[REDACTED\] ; prefix\[REDACTED\]suffix ; .* end$/);
    assert.equal(redactor.vendorHidden, false, JSON.stringify(body));
  }
});

test('a caller value shorter than four characters is hidden only as a whole word', async () => {
  reply = forbidden('denied abc in abcdef and abc.');
  const reason: string = (await confirm(['one'], undefined, 'OP-014', { body: { stringData: { key: 'abc' } }, show: true, path: '/api/v1/namespaces/synthetic/secrets/one' })).report.results[0].reason;
  assert.equal(reason, 'denied [REDACTED] in abcdef and [REDACTED].');
});
