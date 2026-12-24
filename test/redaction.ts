import assert from 'node:assert/strict';
import { test } from 'node:test';
import { clip, Redactor, secretsNotice, withNotice } from '../dist/redaction.js';

const own = 'synthetic-own-token-1234567890';

test('every value type of a credential-named field becomes the marker and raises the notice', () => {
  for (const value of ['vendor-value', 42, { nested: 'vendor-value' }, ['vendor-value'], 0]) {
    const redactor = new Redactor();
    assert.deepEqual(redactor.value({ password: value, name: 'kept' }), { password: '[REDACTED]', name: 'kept' }, JSON.stringify(value));
    assert.equal(redactor.vendorHidden, true, JSON.stringify(value));
  }
  for (const value of ['', '[REDACTED]']) {
    const redactor = new Redactor();
    assert.deepEqual(redactor.value({ token: value }), { token: '[REDACTED]' });
    assert.equal(redactor.vendorHidden, false, `empty or marker values raise no notice: ${JSON.stringify(value)}`);
  }
});

test('text without a schema hides credential fields and storage keys, and counts only real vendor values', () => {
  const redactor = new Redactor();
  assert.equal(redactor.text('{"token": "[REDACTED]"}\ntoken: [REDACTED]\n'), '{"token": "[REDACTED]"}\ntoken: [REDACTED]\n');
  assert.equal(redactor.vendorHidden, false);
  assert.equal(redactor.text('password: vendor-value\n{"clientSecret":"x"}\nhttps://h/?sig=abc&x=1'), 'password: [REDACTED]\n{"clientSecret":"[REDACTED]"}\nhttps://h/?[REDACTED]&x=1');
  assert.equal(redactor.vendorHidden, true);
});

test('the own credential is hidden in every encoded form with or without the switch and raises no notice', () => {
  for (const show of [false, true]) {
    const redactor = new Redactor();
    redactor.show = show;
    redactor.register(own);
    const bytes = Buffer.from(own);
    const forms = [own, encodeURIComponent(own), JSON.stringify(own).slice(1, -1), bytes.toString('base64'), bytes.toString('base64url')];
    for (const offset of [1, 2]) {
      const shifted = Buffer.concat([Buffer.alloc(offset, 'x'), bytes]);
      forms.push(shifted.toString('base64'), shifted.toString('base64url'));
    }
    for (const form of forms) {
      const printed = redactor.text(`value ${form} end`);
      assert(!printed.includes(own) && !printed.includes(bytes.toString('base64').slice(4, 24)), `${show} ${form}`);
    }
    assert.deepEqual(redactor.value({ token: own, note: `Bearer ${own}` }), { token: '[REDACTED]', note: 'Bearer [REDACTED]' });
    assert.equal(redactor.vendorHidden, false, 'hiding only the own credential raises no notice');
  }
});

test('encoded forms need at least eight characters', () => {
  const short = new Redactor();
  short.register('abcdefg');
  assert.equal(short.text(Buffer.from('xabcdefg').toString('base64')), Buffer.from('xabcdefg').toString('base64'));
  const long = new Redactor();
  long.register('abcdefgh');
  assert.equal(long.text(`${Buffer.from('xabcdefgh').toString('base64')}`).includes('[REDACTED]'), true);
});

test('with the switch on, vendor fields show, previews and journals still hide, and keys and JWTs stay hidden', () => {
  const redactor = new Redactor();
  redactor.show = true;
  redactor.register(own);
  const body = { password: 'vendor-value', data: { token: 'dmVuZG9y' }, own };
  assert.deepEqual(redactor.value(body), { password: 'vendor-value', data: { token: 'dmVuZG9y' }, own: '[REDACTED]' });
  assert.equal(redactor.text('password: vendor-value'), 'password: vendor-value');
  assert.equal(redactor.text('password: vendor-value', true), 'password: [REDACTED]');
  assert.deepEqual(redactor.value(body, true), { password: '[REDACTED]', data: { token: '[REDACTED]' }, own: '[REDACTED]' });
  const key = '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----';
  assert.equal(redactor.text(`a ${key} b eyJhbGciOi.eyJzdWIi.c2lnbmF0dXJl c`), 'a [REDACTED] b [REDACTED] c');
  assert.equal(redactor.vendorHidden, false, 'nothing the switch would show was hidden');
});

test('the notice names the settings that show Secrets', () => {
  assert.match(secretsNotice, /showSecrets: true/);
  assert.match(secretsNotice, /KUBERNETES_AXI_SHOW_SECRETS=1/);
});

test('the notice starts its own line after native stderr', () => {
  for (const stderr of ['', 'warning\n', 'partial line']) assert.equal(withNotice(stderr), `${stderr}${stderr === 'partial line' ? '\n' : ''}kubernetes-axi: ${secretsNotice}\n`);
});

// The previous patterns, kept to prove the linear forms hide at least as much.
const previous = (value: string): string => value.replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g, '[REDACTED]')
  .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[REDACTED]');

test('linear private key and JWT redaction hides at least what the previous patterns hid', () => {
  const pieces = ['eyJ', 'a', 'b9', '.', '-', '_', ' ', '\n', '-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----', 'x.y', 'eyJx.y.z'];
  let seed = 7;
  const random = (): number => { seed = (seed * 1103515245 + 12345) % 2 ** 31; return seed / 2 ** 31; };
  const redactor = new Redactor();
  redactor.show = true;
  for (let round = 0; round < 5000; round++) {
    const input = Array.from({ length: 1 + Math.floor(random() * 14) }, () => pieces[Math.floor(random() * pieces.length)]).join('');
    const current = redactor.text(input);
    const before = previous(input);
    // Every character the previous form kept visible must stay visible or be hidden now, never the reverse.
    assert.equal(current.replaceAll('[REDACTED]', '').length <= before.replaceAll('[REDACTED]', '').length, true, JSON.stringify(input));
    if (before.includes('[REDACTED]')) assert(current.includes('[REDACTED]'), JSON.stringify(input));
  }
});

test('redaction stays linear on adversarial input and with many registered secrets', () => {
  const redactor = new Redactor();
  const inputs = ['-eyJ'.repeat(50_000), '-----BEGIN PRIVATE KEY-----'.repeat(20_000), `eyJ${'a'.repeat(400_000)}`];
  for (const input of inputs) {
    const started = performance.now();
    redactor.text(input);
    assert(performance.now() - started < 1500, `${input.slice(0, 12)} took ${performance.now() - started} ms`);
  }
  const many = new Redactor();
  for (let index = 0; index < 2000; index++) many.register(`synthetic-registered-secret-${index}`);
  const text = 'ordinary output line\n'.repeat(5000) + 'synthetic-registered-secret-1999';
  const started = performance.now();
  for (let round = 0; round < 5; round++) assert(many.text(text).endsWith('[REDACTED]'));
  assert(performance.now() - started < 5000, `many secrets took ${performance.now() - started} ms`);
});

test('the marker text from the cluster raises no notice and the internal marker never reaches output', () => {
  const redactor = new Redactor();
  redactor.register(own);
  const printed = redactor.text(`password: [REDACTED]\n{"token":"${own}"}\n${own}`);
  assert.equal(printed, 'password: [REDACTED]\n{"token":"[REDACTED]"}\n[REDACTED]');
  assert.doesNotMatch(printed, /\u0000/);
  assert.equal(redactor.vendorHidden, false);
  assert.doesNotMatch(JSON.stringify(redactor.value({ a: [own, { b: own }] })), /\\u0000/);
  assert.equal(redactor.text(`password: Bearer ${own}`), 'password: [REDACTED]');
  assert.equal(redactor.vendorHidden, false, 'a field holding only the own credential raises no notice');
  redactor.text('password: [REDACTED]vendor');
  assert.equal(redactor.vendorHidden, true, 'vendor text beside the marker text is a vendor secret');
});

test('clipping never splits a marker', () => {
  assert.equal(clip('abcdef', 10), 'abcdef');
  assert.equal(clip('abc[REDACTED]def', 6), 'abc');
  assert.equal(clip('abc[REDACTED]def', 13), 'abc[REDACTED]');
  assert.equal(clip('abc[REDACTED]def', 14), 'abc[REDACTED]d');
});

test('a byte stream stops on every encoded form of the own credential, also split over two chunks', () => {
  const bytes = Buffer.from(own);
  const forms = [own, encodeURIComponent(own), bytes.toString('base64'), bytes.toString('base64url'), Buffer.concat([Buffer.from('x'), bytes]).toString('base64').slice(2, -2)];
  for (const form of forms) for (const split of [1, Math.floor(form.length / 2), form.length - 1]) {
    const redactor = new Redactor();
    redactor.register(own);
    const stream = redactor.byteStream();
    // A shorter registered form inside the first chunk may already stop it.
    assert.throws(() => { stream.push(Buffer.from(`safe ${form.slice(0, split)}`)); stream.push(Buffer.from(`${form.slice(split)} tail`)); }, /protected binary output/, `${form} split at ${split}`);
  }
});

test('a secret registered later replaces the cached order', () => {
  const redactor = new Redactor();
  redactor.register('first-secret-value');
  assert.equal(redactor.text('second-secret-value'), 'second-secret-value');
  redactor.register('second-secret-value');
  assert.equal(redactor.text('second-secret-value'), '[REDACTED]');
});

test('percent escapes of the own credential match in lower, upper and mixed case, also right after a percent sign', () => {
  const secret = 'synthetic/own+token=value';
  const redactor = new Redactor();
  redactor.register(secret);
  const upper = encodeURIComponent(secret);
  const lower = upper.replace(/%([0-9A-F]{2})/g, (_, hex: string) => `%${hex.toLowerCase()}`);
  const mixed = upper.replace('%2F', '%2f');
  for (const form of [upper, lower, mixed]) for (const before of ['', '%', '%2', '%2f', '%%', '100%a']) {
    assert.equal(redactor.text(`${before}${form}!`), `${before}[REDACTED]!`, `${before}${form}`);
  }
  const symbols = 'synthetic??>>key~~';
  redactor.register(symbols);
  const encoded = encodeURIComponent(Buffer.from(symbols).toString('base64'));
  assert.match(encoded, /%2[BF]/);
  assert.equal(redactor.text(encoded.replace(/%([0-9A-F]{2})/g, (_, hex: string) => `%${hex.toLowerCase()}`)), '[REDACTED]');
  const stream = redactor.byteStream();
  assert.throws(() => { stream.push(Buffer.from(`x${lower.slice(0, 9)}`)); stream.push(Buffer.from(`${lower.slice(9)}y`)); }, /protected binary output/);
});

test('a boolean or null under a credential name is never a secret, in values and in text', () => {
  const redactor = new Redactor();
  assert.deepEqual(redactor.value({ token: true, password: null, privateKey: false }), { token: true, password: null, privateKey: false });
  assert.equal(redactor.text('token: true\npassword: null\n'), 'token: true\npassword: null\n');
  assert.equal(redactor.vendorHidden, false);
});

test('the own credential is hidden with an escaped slash and in its RFC 3986 percent form', () => {
  const secret = "synthetic/own!token(value)*'";
  const redactor = new Redactor();
  redactor.register(secret);
  assert.equal(redactor.text(secret.replaceAll('/', '\\/')), '[REDACTED]');
  assert.equal(redactor.text(encodeURIComponent(secret).replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16)}`)), '[REDACTED]');
});

// A plain reference: every form of a key, matched at every position with hex digits of percent escapes in any case, hidden as merged runs.
function referenceForms(key: string): string[] {
  const json = JSON.stringify(key).slice(1, -1);
  const goJson = json.replace(/[<>&\u2028\u2029]/g, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
  const uri = encodeURIComponent(key);
  const forms = [key, json, goJson, key.replaceAll('/', '\\/'), json.replaceAll('/', '\\/'), goJson.replaceAll('/', '\\/'), uri,
    uri.replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16).toUpperCase()}`), new URLSearchParams({ v: key }).toString().slice(2), Buffer.from(key).toString('base64')];
  const bytes = Buffer.from(key);
  if (bytes.length >= 8) for (const offset of [0, 1, 2]) {
    // Characters that also carry bits of a neighbouring byte are dropped at both ends.
    const encoded = Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64');
    const core = encoded.slice(Math.ceil(offset * 4 / 3), Math.floor((offset + bytes.length) * 4 / 3));
    forms.push(core, core.replaceAll('+', '-').replaceAll('/', '_'), encodeURIComponent(core), core.replaceAll('/', '\\/'));
  }
  return forms.flatMap(form => [form, JSON.stringify(form).slice(1, -1)]);
}

function reference(text: string, keys: string[]): string {
  const covered = new Array<boolean>(text.length).fill(false);
  for (const form of keys.flatMap(referenceForms)) {
    const loose = new Set<number>();
    for (const { index } of form.matchAll(/%[0-9a-f]{2}/gi)) loose.add(index + 1).add(index + 2);
    for (let at = 0; at + form.length <= text.length; at++) {
      let same = true;
      for (let index = 0; same && index < form.length; index++) same = text[at + index] === form[index] || loose.has(index) && text[at + index]!.toLowerCase() === form[index]!.toLowerCase();
      if (same) covered.fill(true, at, at + form.length);
    }
  }
  return [...text.split('').entries()].map(([at, character]) => covered[at] ? (at > 0 && covered[at - 1] ? '' : '[REDACTED]') : character).join('');
}

test('own forms match a plain reference, with JSON and slash escapes together and overlapping secrets hidden together, in text and in the byte stream', () => {
  const pieces = ['a', 'Z', '7', 'f', '"', '\\', '\n', '\t', '\u0001', '\u001f', '/', '<', '>', '&', '\u2028', 'é', '日', '😀', ' ', '+', '=', '!', "'", '(', '*', '~', '%', '?', '#', '-', '_'];
  let seed = 34;
  const random = (limit: number): number => { seed = (seed * 1103515245 + 12345) % 2 ** 31; return Math.floor(seed / 2 ** 31 * limit); };
  const word = (length: number): string[] => Array.from({ length }, () => pieces[random(pieces.length)]!);
  const anyCase = (text: string): string => text.replace(/%[0-9A-F]{2}/gi, escape => [...escape].map(character => random(2) ? character.toLowerCase() : character.toUpperCase()).join(''));
  const encodings: ((text: string) => string)[] = [
    text => text, text => JSON.stringify(text).slice(1, -1).replaceAll('/', '\\/'),
    text => JSON.stringify(text).slice(1, -1).replace(/[<>&\u2028\u2029]/g, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`).replaceAll('/', '\\/'),
    text => anyCase(encodeURIComponent(text)), text => anyCase(encodeURIComponent(text).replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16)}`)),
  ];
  const shifted = (text: string, url: boolean): string => {
    const encoded = Buffer.concat([Buffer.from(word(random(3)).join('')).subarray(0, random(3)), Buffer.from(text), Buffer.from('xy').subarray(0, random(3))]);
    return url ? encoded.toString('base64url') : random(2) ? encoded.toString('base64').replaceAll('/', '\\/') : anyCase(encodeURIComponent(encoded.toString('base64')));
  };
  for (let round = 0; round < 500; round++) {
    const first = word(4 + random(10));
    const cut = 1 + random(first.length - 1);
    const extra = word(1 + random(6));
    const keys = [first.join(''), [...first.slice(cut), ...extra].join('')];
    const encode = encodings[random(encodings.length)]!;
    const filler = (): string => word(random(4)).join('');
    const segment = round % 3 === 0 ? shifted(keys[random(2)]!, random(2) === 1) : encode([...first, ...extra].join(''));
    const text = `${filler()}${segment}${filler()} ${encode(keys[1]!)}${filler()}`;
    const redactor = new Redactor();
    redactor.show = true;
    redactor.register(...keys);
    const expected = reference(text, keys);
    assert.equal(redactor.text(text), expected, JSON.stringify({ keys, text }));
    assert.notEqual(expected, text, JSON.stringify({ keys, text }));
    const bytes = Buffer.from(text);
    const split = random(bytes.length);
    const stream = redactor.byteStream();
    assert.throws(() => { stream.push(bytes.subarray(0, split)); stream.push(bytes.subarray(split)); stream.end(); }, /protected binary output/, JSON.stringify({ keys, text, split }));
  }
});

test('overlapping own secrets leave no part visible', () => {
  const redactor = new Redactor();
  redactor.register('synthetic-first-part', 'first-part-and-more');
  assert.equal(redactor.text('a synthetic-first-part-and-more b'), 'a [REDACTED] b');
  redactor.register('a"b/c<d>');
  assert.equal(redactor.text('x a\\"b\\/c<d> y a\\"b\\/c\\u003cd\\u003e z'), 'x [REDACTED] y [REDACTED] z');
  const stream = redactor.byteStream();
  assert.throws(() => { stream.push(Buffer.from('x a\\"b\\/')); stream.push(Buffer.from('c<d> y')); }, /protected binary output/);
});

test('a credential-named YAML block scalar is hidden as a whole, and a field without value keeps the next line', () => {
  const redactor = new Redactor();
  assert.equal(redactor.text('password: |\n  line-one\n  line-two\n\nname: kept\n'), 'password: [REDACTED]\n\nname: kept\n');
  assert.equal(redactor.text('- token: >-\r\n    folded\r\n  other: kept'), '- token: [REDACTED]\r\n  other: kept');
  assert.equal(redactor.text('token:\n  nested: value\nname: kept'), 'token: [REDACTED]\nname: kept');
  assert.equal(redactor.vendorHidden, true);
  const quiet = new Redactor();
  assert.equal(quiet.text('token:\nname: kept\npassword: |\nnext: kept'), 'token:\nname: kept\npassword: |\nnext: kept');
  assert.equal(quiet.vendorHidden, false);
});

test('an empty value, a placeholder or only a hidden JWT or private key raises no notice', () => {
  const jwt = 'eyJhbGciOi.eyJzdWIi.c2lnbmF0dXJl';
  const key = '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----';
  for (const text of ['password: ""', "token: ''", 'password: "[REDACTED]"', "token: '[REDACTED]'", 'password: ***', `token: ${jwt}`, `token: "${jwt}"`, `{"privateKey":"${JSON.stringify(key).slice(1, -1)}"}`, '{"token":""}', 'password: |\n  [REDACTED]']) {
    const redactor = new Redactor();
    redactor.text(text);
    assert.equal(redactor.vendorHidden, false, text);
  }
  for (const value of [jwt, key, '', '[REDACTED]', '***']) {
    const redactor = new Redactor();
    assert.deepEqual(redactor.value({ token: value }), { token: '[REDACTED]' });
    assert.equal(redactor.vendorHidden, false, value);
  }
});

test('one megabyte of hostile text per pattern is redacted in under a second', () => {
  const size = 1 << 20;
  const fill = (unit: string): string => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const redactor = new Redactor();
  redactor.register('aaaaaaaa', 'synthetic/own+token=value', 'synthetic-own-token-1234567890');
  for (const input of [fill('\n'), fill('token:\n'), fill('token:\n '), `password: |\n${fill('  x\n')}`, fill('- token: a\n'), `"token":"${fill('a')}`, fill('"token":"\\'), fill('"token"   '),
    fill('sig='), `sig=${fill('a')}`, fill('AccountKey='), fill('-eyJ'), fill('eyJa.'), `eyJ${fill('a')}`, fill('-----BEGIN PRIVATE KEY-----'), fill('a'), fill('%2F'), fill('synthetic%2')]) {
    const started = performance.now();
    redactor.text(input);
    assert(performance.now() - started < 1000, `${JSON.stringify(input.slice(0, 12))} took ${performance.now() - started} ms`);
  }
});
