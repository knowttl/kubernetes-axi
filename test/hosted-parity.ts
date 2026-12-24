import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';
import { validateEnvironment } from '../dist/credentials.js';
import { Failure } from '../dist/errors.js';
import { commandHelp, metadata, parse } from '../dist/grammar.js';
import { hostedGuidance } from '../dist/metadata-pin.js';
import { Redactor } from '../dist/redaction.js';
import { classifyRoute } from '../dist/route-policy.js';
// The rules as published to npm.
import { Redactor as Redactor017 } from './fixtures/released/redaction-0.1.7.mjs';
import { Redactor as Redactor020 } from './fixtures/released/redaction-0.2.0.mjs';

const marker = '[REDACTED]';
const own = 'synthetic-own/token+0123456789';
beforeEach(() => {
  for (const name of ['READ_ONLY', 'SHOW_SECRETS', 'ACQUIRE_CREDENTIAL', 'COLLECTION_DELETE']) delete process.env[`KUBERNETES_AXI_${name}`];
  process.env.KUBERNETES_AXI_HOSTED = '1';
});

const refusal = (args: string[]): string => {
  try { parse(args); validateEnvironment(); return 'allowed'; } catch (error) { assert(error instanceof Failure); return `${error.code}: ${error.message}`; }
};
const native = (...args: string[]): string[] => ['native', '--', ...args];
const raw = (route: string): string[] => native('get', `--raw=${route}`);

test('a hosted run refuses impersonation and subresource reads as 0.1 did', () => {
  for (const [flag, value] of [['as', 'admin'], ['as', ''], ['as-group', 'system:masters'], ['as-uid', '1']]) {
    for (const command of [native('get', 'pods'), ['auth', 'can-i', 'get', 'pods'], native('patch', 'configmap', 'c', '-p', '{}')]) {
      assert.equal(refusal([...command, `--${flag}=${value}`]), `USAGE: --${flag} is unavailable under the isolated bounded-read policy (impersonation).`);
    }
  }
  for (const value of ['status', 'scale', 'resize']) assert.equal(refusal(native('get', 'pod', 'p', `--subresource=${value}`)), 'USAGE: --subresource is unavailable under the isolated bounded-read policy (rawTransport).');
});

test('a hosted run reads only the raw routes of 0.1', () => {
  for (const route of ['/healthz', '/livez/ping', '/metrics', '/openapi/v2', '/openapi/v3', '/apis/apps', '/api/v1/namespaces/n/pods/p/ephemeralcontainers', '/apis/apps/v1/namespaces/n/deployments/d/other',
    '/apis/rbac.authorization.k8s.io/v1/clusterroles/system:admin']) assert.match(refusal(raw(route)), /^EFFECT_UNCLASSIFIED/, route);
  for (const route of ['/version', '/api', '/apis', '/api/v1', '/api/v1/namespaces/n/pods', '/api/v1/namespaces/n/pods/p/log', '/apis/apps/v1/namespaces/n/deployments/d/scale', '/api/v1/pods?labelSelector=app in (a, b)']) assert.equal(refusal(raw(route)), 'allowed', route);
  for (const route of ['/api/v1/pods?watch=false&watch=true', '/api/v1/pods?Watch=1', '/api/v1/namespaces/n/pods/p/proxy', '/api/v1/watch/pods']) assert.notEqual(refusal(raw(route)), 'allowed', route);
  assert.equal(refusal(native('replace', '--raw=/apis/rbac.authorization.k8s.io/v1/clusterroles/a;b', '-f', '/tmp/x.json')), 'allowed');
  assert.match(refusal(native('create', '--raw=/api/v1/namespaces/n/secrets;x', '-f', '/tmp/x.json')), /^EFFECT_UNCLASSIFIED/);
  assert.match(refusal(native('create', '--raw=/api/v1/namespaces/n/secrets', '-f', '/tmp/x.json')), /^CREDENTIAL_OUTPUT_REFUSED/);
  assert.throws(() => classifyRoute('GET', '/openapi/v3'), { code: 'EFFECT_UNCLASSIFIED' });
});

test('an empty read-only setting never allows a hosted native write', () => {
  process.env.KUBERNETES_AXI_READ_ONLY = '';
  assert.equal(refusal(native('patch', 'configmap', 'c', '-p', '{}')), 'CONFIG_INVALID: KUBERNETES_AXI_READ_ONLY must be true, false, 1 or 0.');
  process.env.KUBERNETES_AXI_READ_ONLY = 'false';
  assert.equal(refusal(native('patch', 'configmap', 'c', '-p', '{}')), 'allowed');
});

test('hosted help offers nothing a hosted run refuses', () => {
  assert.doesNotMatch(hostedGuidance, /Impersonation|--subresource|canonical raw GET/);
  for (const command of metadata.commands) assert(!('access' in commandHelp(command)), command.path);
});

type Rules = new () => { show?: boolean; register(...secrets: string[]): void; text(value: string, hide?: boolean): string; value(data: unknown, hide?: boolean): unknown };
const hide = (Rules: Rules, secrets: string[], data: unknown, options: { hosted?: boolean; show?: boolean } = {}): string => {
  process.env.KUBERNETES_AXI_HOSTED = options.hosted === false ? '0' : '1';
  const redactor = new Rules();
  redactor.show = options.show ?? false;
  redactor.register(...secrets);
  return typeof data === 'string' ? redactor.text(data) : JSON.stringify(redactor.value(data));
};
const base64 = (value: string): string => Buffer.from(value).toString('base64url');

test('a JWT, key or field that holds the own credential is hidden as a whole, in every run', () => {
  const jwt = `${base64('{"alg":"none"}')}.${base64(`{"key":"${own}","sub":"visible"}`)}.c2ln`;
  for (const hosted of [true, false]) {
    assert.equal(hide(Redactor, [own], `a ${jwt} b`, { hosted }), `a ${marker} b`);
    assert.equal(hide(Redactor, [own], `a eyJa.eyJb.c -----BEGIN PRIVATE KEY-----\n${own}\n-----END PRIVATE KEY----- b`, { hosted }), `a ${marker} ${marker} b`);
    assert.equal(hide(Redactor, [own, 'BEGIN'], 'a -----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY----- b', { hosted }), `a ${marker} b`);
    assert.equal(hide(Redactor, ['abc-def', 'def-ghi'], 'x abc-def-ghi y', { hosted }), `x ${marker} y`);
    assert.equal(hide(Redactor, ['line one\nline two'], 'password: a line one\nline two z\nname: kept', { hosted }), `password: ${marker}\nname: kept`);
  }
});

test('a hosted run hides what 0.1 hid by name and what 0.2 hid as a block', () => {
  for (const value of [true, false, null, 0, 'x', '', ['x'], { a: 'x' }]) assert.deepEqual(JSON.parse(hide(Redactor, [], { Token: value, name: 'kept' })), { Token: marker, name: 'kept' });
  assert.equal(hide(Redactor, [], 'token: true\npassword: null\nname: kept'), `token: ${marker}\npassword: ${marker}\nname: kept`);
  assert.equal(hide(Redactor, [], 'token:\n\nother: next\nname: kept'), `token:\n\n${marker}\nname: kept`);
  assert.equal(hide(Redactor, [], 'client-key-data: |\n  one\n  two\nname: kept'), `client-key-data: ${marker}\nname: kept`);
  assert.equal(hide(Redactor, [], 'password:x\nname: kept'), `password:${marker}\nname: kept`, 'no space is added, as in 0.1');
  assert.equal(hide(Redactor, [], 'password:x\nname: kept', { hosted: false }), `password: ${marker}\nname: kept`);
  assert.equal(hide(Redactor, [], { token: true }, { show: true }), '{"token":true}', 'an explicit showSecrets keeps the 0.2 rules');
  assert.equal(hide(Redactor, [own], `token: true\npassword: x\napiKey: ${own}`, { show: true }), `token: true\npassword: x\napiKey: ${marker}`, 'an explicit showSecrets hides no more than 0.2.0');
});

// Seeded texts of short unique words, so a part one version hides and the other prints is seen.
let seed = 0;
const random = (): number => {
  seed = (seed + 0x6D2B79F5) | 0;
  let mixed = Math.imul(seed ^ seed >>> 15, 1 | seed);
  mixed = mixed + Math.imul(mixed ^ mixed >>> 7, 61 | mixed) ^ mixed;
  return ((mixed ^ mixed >>> 14) >>> 0) / 2 ** 32;
};
const pick = <T>(items: readonly T[]): T => items[Math.floor(random() * items.length)]!;
const make = (...makers: (() => string)[]): string => pick(makers)();
let words = 0;
let secrets: string[] = [];
const word = (): string => `q${(words++).toString(36).padStart(3, '0')}z`;
const names = ['token', 'password', 'clientSecret', 'privateKey', 'client-key-data', 'authorization', 'Token', 'PASSWORD', 'db_password', 'apiToken', '.dockerconfigjson', 'data', 'name'];
const secretForm = (): string => {
  const secret = pick(secrets);
  return pick([secret, secret, JSON.stringify(secret).slice(1, -1), encodeURIComponent(secret), encodeURIComponent(secret).toLowerCase(), base64(secret), base64(`ab${secret}c`), secret.slice(1), secret + secret.slice(-2)]);
};
const mixed = (): string => Array.from({ length: 1 + Math.floor(random() * 3) }, () => make(word, word, secretForm, () => word() + secretForm() + word())).join(pick(['', ' ', '-', '.', ',']));
const token = (): string => `eyJ${make(word, secretForm, () => base64(`{"k":"${pick(secrets)}"}`))}.${make(word, () => `eyJ${word()}`, secretForm, () => base64(`{"token":"${pick(secrets)}"}`))}.${make(word, () => '--', () => `${word()}-`, secretForm)}${make(() => '', () => `.${word()}`)}`;
const key = (): string => `-----BEGIN ${pick(['', 'RSA ', 'OPENSSH '])}PRIVATE KEY-----\n${mixed()}\n${mixed()}\n${random() < 0.85 ? '-----END PRIVATE KEY-----' : ''}`;
const fieldValue = (): string => make(mixed, mixed, token, key, () => `"${mixed()}"`, () => 'true', () => 'null', () => String(Math.floor(random() * 1e5)), () => '',
  () => `https://${word()}:${mixed()}@h/${word()}?sig=${mixed()}&x=${word()}#${mixed()}`, () => `Bearer ${mixed()}`, () => `Basic ${base64(`u:${mixed()}`)}`, () => `|\n  ${mixed()}\n  ${mixed()}`,
  () => `\n  - ${mixed()}\n  ${pick(names)}: ${word()}`, () => `\n\n${pick(names)}: ${word()}`, () => `${word()}\\"${word()}`, () => `${word()}\\\n${word()}`, () => `AccountKey=${mixed()};x=${word()}`);
const secretObject = (): Record<string, unknown> => ({ kind: 'Secret', metadata: { managedFields: [{ manager: word() }], annotations: { 'kubectl.kubernetes.io/last-applied-configuration': JSON.stringify({ stringData: { [pick(names)]: mixed() } }) } },
  data: { [pick(names)]: base64(mixed()), [pick(names)]: pick([true, null, 1, mixed()]) } });
const line = (): string => pick(['', '', '  ', '- ', '\t']) + make(() => `${pick(names)}:${pick(['', ' ', '\t'])}${fieldValue()}`, () => `"${pick(names)}"${pick([':', ': '])}"${mixed()}\\"${mixed()}"`, fieldValue, () => JSON.stringify(secretObject()));
const text = (): string => Array.from({ length: 1 + Math.floor(random() * 5) }, line).join(pick(['\n', '\n', '\r\n', '\n\n', ' ', '']));
const newSecret = (): string => {
  const plain = `S${word()}${word()}`;
  return pick([plain, plain, `${plain}\n${word()}`, `${plain}"/+&=${word()}`, `-----BEGIN PRIVATE KEY-----\n${plain}\n-----END PRIVATE KEY-----\n`, `${secrets.at(-1)?.slice(-6) ?? ''}${plain}`, `é${plain}`, plain.slice(0, 4), 'token', 'eyJ', 'BEGIN', '.', '-', 'sig']);
};

const visible = (printed: string): Map<string, number> => {
  const found = new Map<string, number>();
  for (const [run] of printed.replaceAll(marker, ' ').matchAll(/[A-Za-z0-9]{4,}/g)) for (let at = 0; at + 4 <= run.length; at++) found.set(run.slice(at, at + 4), (found.get(run.slice(at, at + 4)) ?? 0) + 1);
  return found;
};
const nothingNew = (before: string, after: string, context: unknown): void => {
  const known = visible(before);
  for (const [part, count] of visible(after)) assert(count <= (known.get(part) ?? 0), `${part} became visible: ${JSON.stringify({ context, before, after })}`);
};

test('a seeded sample prints nothing that 0.1.7 or 0.2.0 hid', () => {
  seed = 20;
  let hidden = 0;
  let same = 0;
  for (let round = 0; round < 3000; round++) {
    words = 0;
    secrets = [];
    for (let count = 1 + Math.floor(random() * 3); count > 0; count--) secrets.push(newSecret());
    const data = random() < 0.7 ? text() : { items: [secretObject(), { [pick(names)]: fieldValue(), list: [mixed(), { [pick(names)]: pick([true, null, 7]) }], text: text() }] };
    const context = { round, secrets, data };
    const hosted = hide(Redactor, secrets, data);
    const before = hide(Redactor017, secrets, data);
    nothingNew(before, hosted, context);
    nothingNew(hide(Redactor020, secrets, data), hosted, context);
    nothingNew(hide(Redactor020, secrets, data, { hosted: false }), hide(Redactor, secrets, data, { hosted: false }), context);
    nothingNew(hide(Redactor020, secrets, data, { show: true }), hide(Redactor, secrets, data, { show: true }), context);
    if (hosted.includes(marker)) hidden++;
    if (hosted === before) same++;
  }
  assert(hidden > 2000 && same > 1000, `${hidden} hid a value, ${same} print exactly what 0.1.7 printed`);
});

test('hosted hiding stays linear in the text length', () => {
  const size = 1 << 19;
  const secret = 'synthetic-own-token-1234567890';
  for (const unit of ['\n', 'token:\n', 'token\n', 'token: a\n', '- token: a\n', '"token":"', '"token"   ', 'sig=', '-eyJ', 'eyJa.', 'eyJa.-.', '-----BEGIN PRIVATE KEY-----', `${secret} `]) {
    const started = process.cpuUsage().user;
    hide(Redactor, [secret, 'aaaaaaaa'], unit.repeat(size / unit.length));
    const seconds = (process.cpuUsage().user - started) / 1e6;
    assert(seconds < 5, `${JSON.stringify(unit)} took ${seconds} s of processor time`);
  }
});
