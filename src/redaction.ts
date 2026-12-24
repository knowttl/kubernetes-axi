import { randomUUID } from 'node:crypto';

const MARKER = '[REDACTED]';
// The own credential is first replaced by a per-process value that no cluster output can contain, so the notice never counts it.
const ownMark = `\u0000${randomUUID()}\u0000`;
const CREDENTIAL_FIELD = 'token|password|clientSecret|privateKey|client-key-data|authorization';
const credentialKey = new RegExp(`^(?:${CREDENTIAL_FIELD})$`, 'i');
const jsonField = new RegExp(`("(?:${CREDENTIAL_FIELD})"\\s*:\\s*)"((?:\\\\.|[^"\\\\])*)"`, 'gi');
const yamlField = new RegExp(`^(\\s*(?:${CREDENTIAL_FIELD})\\s*:\\s*)(.+)$`, 'gmi');
const storageKey = /(?:AccountKey=|sig=)([^&\s]+)/gi;
// Base64 forms of short values match ordinary text too often to be useful.
const MIN_ENCODED = 8;
export const secretsNotice = 'Secrets the cluster returned are hidden as [REDACTED]. Set showSecrets: true on the profile or KUBERNETES_AXI_SHOW_SECRETS=1 to show them.';

function encodedForms(secret: string): string[] {
  if (Buffer.byteLength(secret) < MIN_ENCODED) return [];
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

function replaceForm(text: string, item: string, replacement: string): string {
  if (!item.includes('%')) return text.includes(item) ? text.split(item).join(replacement) : text;
  const form = compileForm(item);
  let result = '';
  let from = 0;
  for (let at = text.indexOf(form.anchor, form.offset); at !== -1; at = text.indexOf(form.anchor, at + 1)) {
    const start = at - form.offset;
    if (start < from || !formAt(text, start, form)) continue;
    result += text.slice(from, start) + replacement;
    from = start + item.length;
  }
  return result + text.slice(from);
}

/** Cuts text to at most limit characters without splitting a marker. */
export function clip(text: string, limit: number): string {
  if (text.length <= limit) return text;
  const start = text.lastIndexOf(MARKER, limit);
  return text.slice(0, start >= 0 && start + MARKER.length > limit ? start : limit);
}

/** Each BEGIN is matched once against the next END, so unclosed blocks cannot make the scan quadratic. */
function privateKeys(text: string): string {
  const begin = /-----BEGIN [^-]*PRIVATE KEY-----/g;
  const close = /-----END [^-]*PRIVATE KEY-----/g;
  let result = '';
  let end = 0;
  for (let match = begin.exec(text); match !== null; match = begin.exec(text)) {
    close.lastIndex = begin.lastIndex;
    // No END after this BEGIN means none after any later BEGIN either.
    if (!close.test(text)) break;
    result += text.slice(end, match.index) + MARKER;
    end = begin.lastIndex = close.lastIndex;
  }
  return result + text.slice(end);
}

/** JWTs, matched as one run per candidate so a long dot-free run is scanned once. */
function jwts(text: string): string {
  return text.replace(/\beyJ[\w-]+(\.[\w-]+\.[\w-]+)?/g, (run, rest?: string) => rest === undefined ? run : MARKER);
}

export class Redactor {
  private readonly forms = new Set<string>();
  private ordered: string[] | undefined;
  /** Shows credential-named fields and storage keys the cluster returned. The tool's own credentials stay hidden. */
  show = false;
  /** Set once a value the cluster returned was hidden only because show is off. */
  vendorHidden = false;

  register(...secrets: (string | undefined)[]): void {
    for (const secret of secrets) if (secret) {
      const json = JSON.stringify(secret).slice(1, -1);
      const goJson = json.replace(/[<>&\u2028\u2029]/g, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
      const formEncoded = new URLSearchParams({ value: secret }).toString().slice('value='.length);
      let uri: string[] = [];
      // RFC 3986 also escapes the characters encodeURIComponent leaves alone.
      try { const encoded = encodeURIComponent(secret); uri = [encoded, encoded.replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16).toUpperCase()}`)]; } catch { /* A lone surrogate has no URI form. */ }
      for (const form of [secret, json, goJson, secret.replaceAll('/', '\\/'), ...uri, formEncoded, Buffer.from(secret).toString('base64'), ...encodedForms(secret)]) {
        for (const value of [form, JSON.stringify(form).slice(1, -1)]) if (!this.forms.has(value)) {
          this.forms.add(value);
          this.ordered = undefined;
        }
      }
    }
  }

  private own(value: string): string {
    this.ordered ??= [...this.forms].sort((a, b) => b.length - a.length);
    for (const form of this.ordered) value = replaceForm(value, form, ownMark);
    return value;
  }

  private hidden(value: string, track: boolean): void {
    // The marker text itself, a value that was only an always-hidden key or JWT, and the own credential raise no notice.
    if (track && value.trim() !== '' && value.trim() !== MARKER && !value.includes(ownMark)) this.vendorHidden = true;
  }

  /** Previews and journals pass hide, which keeps every rule on and never raises the notice. */
  text(value: string, hide = false): string {
    value = jwts(privateKeys(this.own(value)));
    if (!this.show || hide) {
      value = value.replace(jsonField, (_match, field: string, secret: string) => { this.hidden(secret, !hide); return `${field}"${MARKER}"`; })
        .replace(yamlField, (match, field: string, secret: string) => {
          // A boolean or null is never a secret.
          if (/^(?:true|false|null|~)\s*$/i.test(secret)) return match;
          this.hidden(secret, !hide);
          return `${field}${MARKER}`;
        })
        .replace(storageKey, (_match, secret: string) => { this.hidden(secret, !hide); return MARKER; });
    }
    return value.replaceAll(ownMark, MARKER);
  }

  value(data: unknown, hide = false): unknown {
    if (typeof data === 'string') return this.text(data, hide);
    if (Array.isArray(data)) return data.map(value => this.value(value, hide));
    if (data !== null && typeof data === 'object') return Object.fromEntries(Object.entries(data).map(([key, value]) => {
      if ((!this.show || hide) && credentialKey.test(key) && value !== null && typeof value !== 'boolean') {
        if (!hide && value !== null && value !== undefined && this.own(JSON.stringify(value)) === JSON.stringify(value)) this.hidden(typeof value === 'string' ? value : JSON.stringify(value), true);
        return [this.text(key, hide), MARKER];
      }
      return [this.text(key, hide), this.value(value, hide)];
    }));
    return data;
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
