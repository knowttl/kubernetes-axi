import { randomUUID } from 'node:crypto';
import { hosted } from './hosted-run.js';

const MARKER = '[REDACTED]';
// The own credential is first replaced by a per-process value that no cluster output can contain, so the notice never counts it.
const ownMark = `\u0000${randomUUID()}\u0000`;
const CREDENTIAL_FIELD = 'token|password|clientSecret|privateKey|client-key-data|authorization';
const credentialKey = new RegExp(`^(?:${CREDENTIAL_FIELD})$`, 'i');
const jsonField = new RegExp(`("(?:${CREDENTIAL_FIELD})"\\s*:\\s*)"((?:\\\\.|[^"\\\\])*)"`, 'gi');
// One line, so a field's value never reaches into the next line unless that line is indented under it.
const yamlField = new RegExp(`^([ \\t]*(?:-[ \\t]+)?)((?:${CREDENTIAL_FIELD})[ \\t]*:[ \\t]*)(.*?)(\\r?)$`, 'gmi');
const blockStart = /^(?:[|>][-+0-9]*)?[ \t]*(?:#.*)?$/;
const placeholder = /^(?:\[REDACTED\]|<redacted>|redacted|\*+)$/i;
const storageKey = /(?:AccountKey=|sig=)([^&\s]+)/gi;
// Base64 forms of short values match ordinary text too often to be useful.
const MIN_ENCODED = 8;
export const secretsNotice = 'Secrets the cluster returned are hidden as [REDACTED]. Set showSecrets: true on the profile or KUBERNETES_AXI_SHOW_SECRETS=1 to show them.';

/** Native stderr followed by the notice on its own line. */
export const withNotice = (stderr: string): string => `${stderr}${stderr === '' || stderr.endsWith('\n') ? '' : '\n'}kubernetes-axi: ${secretsNotice}\n`;

function encodedForms(secret: string, minimum: number): string[] {
  if (Buffer.byteLength(secret) < minimum) return [];
  const bytes = Buffer.from(secret);
  return [0, 1, 2].flatMap(offset => {
    const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64')
      .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6));
    return [core, core.replaceAll('+', '-').replaceAll('/', '_'), encodeURIComponent(core), core.replaceAll('/', '\\/')];
  });
}

// A form whose percent escapes match with their hex digits in any case and every other character exactly.
// The search looks for the longest part without such digits, so the text itself is never rewritten to match.
interface Form { text: string; anyCase: Set<number>; anchor: string; offset: number }
const compiled = new Map<string, Form>();

function compileForm(text: string): Form {
  const known = compiled.get(text);
  if (known) return known;
  const anyCase = new Set<number>();
  for (const { index } of text.matchAll(/%[0-9a-f]{2}/gi)) for (const at of [index + 1, index + 2]) if (/[a-f]/i.test(text[at] ?? '')) anyCase.add(at);
  let offset = 0;
  let length = 0;
  for (let start = 0, at = 0; at <= text.length; at++) {
    if (at < text.length && !anyCase.has(at)) continue;
    if (at - start > length) { offset = start; length = at - start; }
    start = at + 1;
  }
  const form = { text, anyCase, anchor: text.slice(offset, offset + length), offset };
  compiled.set(text, form);
  return form;
}

function formAt(text: string, at: number, form: Form): boolean {
  if (at < 0 || at + form.text.length > text.length) return false;
  for (let index = 0; index < form.text.length; index++) {
    const found = text[at + index] ?? '';
    const wanted = form.text[index] ?? '';
    if (found !== wanted && !(form.anyCase.has(index) && found.toLowerCase() === wanted.toLowerCase())) return false;
  }
  return true;
}

/** Every start of the form, overlapping ones included, so two forms that share text are hidden together. */
function* occurrences(text: string, item: string): Generator<number> {
  if (!item.includes('%')) {
    for (let at = text.indexOf(item); at !== -1; at = text.indexOf(item, at + 1)) yield at;
    return;
  }
  const form = compileForm(item);
  for (let at = text.indexOf(form.anchor, form.offset); at !== -1; at = text.indexOf(form.anchor, at + 1)) {
    if (formAt(text, at - form.offset, form)) yield at - form.offset;
  }
}

/** Cuts text to at most limit characters without splitting a marker. */
export function clip(text: string, limit: number): string {
  if (text.length <= limit) return text;
  const start = text.lastIndexOf(MARKER, limit);
  return text.slice(0, start >= 0 && start + MARKER.length > limit ? start : limit);
}

/** A part of a text to hide. An empty one marks an empty value. */
interface Range { start: number; end: number; pad?: string }
interface Field extends Range { value: string }
type Finder = (text: string) => Range[];

/** Each BEGIN is matched once against the next END, so unclosed blocks cannot make the scan quadratic. */
function privateKeys(text: string): Range[] {
  const begin = /-----BEGIN [^-]*PRIVATE KEY-----/g;
  const close = /-----END [^-]*PRIVATE KEY-----/g;
  const found: Range[] = [];
  for (let match = begin.exec(text); match !== null; match = begin.exec(text)) {
    close.lastIndex = begin.lastIndex;
    // No END after this BEGIN means none after any later BEGIN either.
    if (!close.test(text)) break;
    found.push({ start: match.index, end: close.lastIndex });
    begin.lastIndex = close.lastIndex;
  }
  return found;
}

const jwt = /\beyJ[\w-]+(\.[\w-]+\.([\w-]+))?/g;
/** JWTs, matched as one run per candidate so a long dot-free run is scanned once. */
function jwts(text: string): Range[] {
  return [...text.matchAll(jwt)].filter(match => match[1] !== undefined).map(({ 0: run, index }) => ({ start: index, end: index + run.length }));
}

/** What /\beyJ[\w-]+\.[\w-]+\.[\w-]+\b/g of 0.1 found, in one pass: a JWT ends at a word character, and one that cannot may start again at its second part. */
function earlierJwts(text: string): Range[] {
  const pattern = new RegExp(jwt);
  const found: Range[] = [];
  for (let match = pattern.exec(text); match !== null; match = pattern.exec(text)) {
    const [run, rest, last] = match;
    if (rest === undefined || last === undefined) continue;
    let end = match.index + run.length;
    const first = end - last.length;
    while (end > first && text[end - 1] === '-') end--;
    if (end > first) found.push({ start: match.index, end });
    pattern.lastIndex = end > first ? end : match.index + run.length - rest.length;
  }
  return found;
}

function jsonFields(text: string): Field[] {
  return [...text.matchAll(jsonField)].map(({ 1: field = '', 2: value = '', index }) => ({ start: index + field.length + 1, end: index + field.length + 1 + value.length, value }));
}

/** A credential-named YAML field hides its value and every line indented under it, such as a block scalar. */
function yamlFields(text: string): Field[] {
  const found: Field[] = [];
  yamlField.lastIndex = 0;
  for (let field = yamlField.exec(text); field !== null; field = yamlField.exec(text)) {
    const [line, lead = '', key = '', secret = '', ending = ''] = field;
    // A boolean or null is never a secret.
    if (/^(?:true|false|null|~)\s*$/i.test(secret)) continue;
    const start = field.index + lead.length + key.length;
    const lineEnd = field.index + line.length;
    let end = start + secret.length;
    let value = secret;
    if (blockStart.test(secret)) {
      let content = lineEnd;
      for (let next = lineEnd; text[next] === '\n'; ) {
        const stop = text.indexOf('\n', next + 1) < 0 ? text.length : text.indexOf('\n', next + 1);
        const inner = text.slice(next + 1, stop);
        if (inner.trim() !== '' && /^[ \t]*/.exec(inner)![0].length <= lead.length) break;
        if (inner.trim() !== '') content = stop;
        next = stop;
      }
      if (content === lineEnd) continue;
      value = text.slice(lineEnd + 1, content);
      end = ending && text[content - 1] === ending ? content - 1 : content;
    }
    found.push({ start, end, value, pad: /\s$/.test(key) ? '' : ' ' });
    yamlField.lastIndex = Math.max(end, lineEnd);
  }
  return found;
}

// 0.1 allowed any white space before the field, also earlier lines, which finds the same values as its own line does and is quadratic.
const earlierYamlField = new RegExp(`^([^\\S\\r\\n\\u2028\\u2029]*(?:${CREDENTIAL_FIELD})\\s*:\\s*)(.+)$`, 'gmi');
function earlierYamlFields(text: string): Range[] {
  return [...text.matchAll(earlierYamlField)].map(({ 0: line, 1: field = '', index }) => ({ start: index + field.length, end: index + line.length }));
}

function storageKeys(text: string): Field[] {
  return [...text.matchAll(storageKey)].map(({ 0: match, 1: value = '', index }) => ({ start: index, end: index + match.length, value }));
}

/** A text in which earlier finds are already replaced, and where each of its parts stood in the original. */
class Replaced {
  private constructor(readonly text: string, private readonly parts: { at: number; start: number; end: number; marker: boolean }[]) {}

  static of(text: string): Replaced { return new Replaced(text, [{ at: 0, start: 0, end: text.length, marker: false }]); }

  private place(at: number, close: boolean): number {
    let low = 0;
    for (let high = this.parts.length - 1; low < high; ) {
      const middle = (low + high + 1) >> 1;
      if (close ? this.parts[middle]!.at < at : this.parts[middle]!.at <= at) low = middle; else high = middle - 1;
    }
    const part = this.parts[low]!;
    return part.marker ? close ? part.end : part.start : part.start + at - part.at;
  }

  original({ start, end }: Range): Range {
    const from = this.place(start, false);
    return { start: from, end: start === end ? from : this.place(end, true) };
  }

  /** The ranges are in order and do not overlap. */
  replace(ranges: Range[], marker: string): Replaced {
    if (!ranges.length) return this;
    const parts: { at: number; start: number; end: number; marker: boolean }[] = [];
    let text = '';
    let index = 0;
    const keep = (from: number, to: number): void => {
      while (index < this.parts.length) {
        const part = this.parts[index]!;
        const partEnd = this.parts[index + 1]?.at ?? this.text.length;
        const start = Math.max(from, part.at);
        const end = Math.min(to, partEnd);
        if (start < end) {
          parts.push({ at: text.length, marker: part.marker, start: part.marker ? part.start : part.start + start - part.at, end: part.marker ? part.end : part.start + end - part.at });
          text += this.text.slice(start, end);
        }
        if (partEnd > to) break;
        index++;
      }
    };
    let from = 0;
    for (const range of ranges) {
      keep(from, range.start);
      parts.push({ at: text.length, marker: true, ...this.original(range) });
      text += marker;
      from = range.end;
    }
    keep(from, this.text.length);
    return new Replaced(text, parts);
  }
}

/** Overlapping ranges become one, so each hidden part is replaced once. Ranges that only touch stay apart. */
function merged(ranges: Range[]): Range[] {
  const result: Range[] = [];
  for (const range of [...ranges].sort((a, b) => a.start - b.start || b.end - a.end)) {
    const last = result.at(-1);
    if (last && (range.start < last.end || range.start === last.start || range.start === range.end && range.start === last.end)) {
      last.end = Math.max(last.end, range.end);
      if (range.pad && range.start === last.start) last.pad = range.pad;
    }
    else result.push({ ...range });
  }
  return result;
}

export class Redactor {
  private readonly forms = new Set<string>();
  // The forms 0.1 registered, in its order. New forms never enter this list.
  private readonly earlierForms = new Set<string>();
  /** Shows credential-named fields and storage keys the cluster returned. The tool's own credentials stay hidden. */
  show = false;
  /** Set once a value the cluster returned was hidden only because show is off. */
  vendorHidden = false;

  /** Base64 forms of values shorter than minEncoded bytes are not registered. */
  constructor(private readonly minEncoded = MIN_ENCODED) {}

  /** A copy with the switch on that hides the same secrets and every one registered on it later. */
  extended(minEncoded: number): Redactor {
    const copy = new Redactor(minEncoded);
    for (const form of this.forms) copy.forms.add(form);
    for (const form of this.earlierForms) copy.earlierForms.add(form);
    copy.show = true;
    return copy;
  }

  register(...secrets: (string | undefined)[]): void {
    for (const secret of secrets) if (secret) {
      const json = JSON.stringify(secret).slice(1, -1);
      const goJson = json.replace(/[<>&\u2028\u2029]/g, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
      const formEncoded = new URLSearchParams({ value: secret }).toString().slice('value='.length);
      let uri: string[] = [];
      // RFC 3986 also escapes the characters encodeURIComponent leaves alone.
      try { const encoded = encodeURIComponent(secret); uri = [encoded, encoded.replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16).toUpperCase()}`)]; } catch { /* A lone surrogate has no URI form. */ }
      for (const form of [secret, json, goJson, ...uri.slice(0, 1), formEncoded, Buffer.from(secret).toString('base64')]) {
        for (const value of [form, JSON.stringify(form).slice(1, -1)]) this.earlierForms.add(value);
      }
      // JSON encoders may escape the slash as well as quotes, backslashes and control characters.
      for (const form of [secret, json, goJson, ...[secret, json, goJson].map(text => text.replaceAll('/', '\\/')), ...uri, formEncoded, Buffer.from(secret).toString('base64'), ...encodedForms(secret, this.minEncoded)]) {
        for (const value of [form, JSON.stringify(form).slice(1, -1)]) this.forms.add(value);
      }
    }
  }

  /** A hosted run without the switch hides everything 0.1 hid as well. */
  private get earlier(): boolean { return hosted() && !this.show; }

  /** Finds every form on the original text first, so overlapping forms leave no part visible. */
  private own(value: string): Range[] {
    let reach: Int32Array | undefined;
    for (const form of this.forms) for (const at of occurrences(value, form)) {
      reach ??= new Int32Array(value.length);
      reach[at] = Math.max(reach[at]!, at + form.length);
    }
    const found: Range[] = [];
    if (reach) for (let at = 0; at < value.length; at++) {
      const stop = reach[at]!;
      if (stop === 0) continue;
      const last = found.at(-1);
      if (last && at <= last.end) last.end = Math.max(last.end, stop);
      else found.push({ start: at, end: stop });
    }
    return found;
  }

  private hidden(value: string, track: boolean): void {
    // An empty value, a placeholder, a value that was only an always-hidden key or JWT, and the own credential raise no notice.
    const bare = value.trim().replace(/^(["'])(.*)\1$/s, '$2').trim();
    if (track && bare !== '' && !placeholder.test(bare) && !value.includes(ownMark)) this.vendorHidden = true;
  }

  /** The places 0.1 hid: each registered form, longest first, and then each pattern, in the text the one before left. */
  private earlierRanges(text: string): Range[] {
    const forms = [...this.earlierForms].sort((a, b) => b.length - a.length).map((form): Finder => seen => {
      const found: Range[] = [];
      for (let at = seen.indexOf(form); at !== -1; at = seen.indexOf(form, at + form.length)) found.push({ start: at, end: at + form.length });
      return found;
    });
    const found: Range[] = [];
    let seen = Replaced.of(text);
    for (const find of [...forms, privateKeys, earlierJwts, jsonFields, earlierYamlFields, storageKeys]) {
      const ranges = find(seen.text);
      for (const range of ranges) found.push(seen.original(range));
      seen = seen.replace(ranges, MARKER);
    }
    return found;
  }

  /** Every place to hide in the original text. No find can take away text that another one needs. */
  private ranges(text: string, hide: boolean): Range[] {
    const always: Finder[] = [privateKeys, jwts];
    const fields = !this.show || hide ? [jsonFields, yamlFields, storageKeys] : [];
    const own = this.own(text);
    const found = [...own];
    let seen = Replaced.of(text).replace(own, ownMark);
    // Each rule reads what the one before left, so a value goes on behind the own credential, line breaks included.
    for (const find of always) {
      const ranges = find(seen.text);
      for (const range of ranges) found.push(seen.original(range));
      seen = seen.replace(ranges, MARKER);
    }
    for (const find of fields) {
      const ranges = find(seen.text);
      for (const range of ranges) { this.hidden(range.value, !hide); found.push(seen.original(range)); }
      seen = seen.replace(ranges, MARKER);
    }
    // Each rule also reads the original text.
    for (const find of always) for (const range of find(text)) found.push(range);
    if (this.earlier) for (const range of [...earlierJwts(text), ...earlierYamlFields(text), ...this.earlierRanges(text)]) found.push(range);
    const known = merged(found);
    for (const find of fields) {
      let index = 0;
      for (const range of find(text)) {
        while (index < known.length && known[index]!.end < range.end) index++;
        const cover = known[index];
        if (!cover || cover.start > range.start) this.hidden(range.value, !hide);
        found.push(range);
      }
    }
    return merged(found);
  }

  /** Previews and journals pass hide, which keeps every rule on and never raises the notice. */
  text(value: string, hide = false): string {
    let result = '';
    let from = 0;
    for (const { start, end, pad = '' } of this.ranges(value, hide)) {
      result += `${value.slice(from, start)}${this.earlier ? '' : pad}${MARKER}`;
      from = end;
    }
    return result + value.slice(from);
  }

  value(data: unknown, hide = false): unknown {
    if (typeof data === 'string') return this.text(data, hide);
    if (Array.isArray(data)) return data.map(value => this.value(value, hide));
    if (data !== null && typeof data === 'object') return Object.fromEntries(Object.entries(data).map(([key, value]) => {
      if ((!this.show || hide) && credentialKey.test(key) && (this.earlier || value !== null && typeof value !== 'boolean')) {
        if (!hide && value !== undefined) this.hidden(this.withoutKeys(typeof value === 'string' ? value : JSON.stringify(value)), true);
        return [this.text(key, hide), MARKER];
      }
      return [this.text(key, hide), this.value(value, hide)];
    }));
    return data;
  }

  /** The text with the own credential, private keys and JWTs replaced, which never raise the notice. */
  private withoutKeys(value: string): string {
    let seen = Replaced.of(value).replace(this.own(value), ownMark);
    for (const find of [privateKeys, jwts]) seen = seen.replace(find(seen.text), MARKER);
    return seen.text;
  }

  byteStream(): { push: (bytes: Buffer) => Buffer; end: () => Buffer } {
    // Percent forms compare with A to F folded on both sides, so an escape in any case still stops the stream.
    const fold = (bytes: Buffer, folding: boolean): Buffer => folding ? bytes.map(byte => byte >= 0x41 && byte <= 0x46 ? byte + 0x20 : byte) as Buffer : bytes;
    const patterns = [...this.forms].map(form => {
      const folding = form.includes('%');
      const bytes = fold(Buffer.from(form), folding);
      const fallback = new Uint32Array(bytes.length);
      for (let index = 1, matched = 0; index < bytes.length; index++) {
        while (matched && bytes[index] !== bytes[matched]) matched = fallback[matched - 1]!;
        if (bytes[index] === bytes[matched]) matched++;
        fallback[index] = matched;
      }
      return { bytes, fallback, matched: 0, folding };
    });
    let pending = Buffer.alloc(0);
    return {
      push: bytes => {
        pending = Buffer.concat([pending, bytes]);
        for (const pattern of patterns) for (const byte of fold(bytes, pattern.folding)) {
          while (pattern.matched && byte !== pattern.bytes[pattern.matched]) pattern.matched = pattern.fallback[pattern.matched - 1]!;
          if (byte === pattern.bytes[pattern.matched]) pattern.matched++;
          if (pattern.matched === pattern.bytes.length) throw new Error('protected binary output');
        }
        // Only suffixes that can still complete a protected pattern remain buffered.
        const hold = Math.max(0, ...patterns.map(pattern => pattern.matched));
        const count = pending.length - hold;
        const safe = Buffer.from(pending.subarray(0, count));
        pending = Buffer.from(pending.subarray(count));
        return safe;
      },
      end: () => { const safe = pending; pending = Buffer.alloc(0); return safe; },
    };
  }
}
