import { randomUUID } from 'node:crypto';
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
export const withNotice = (stderr) => `${stderr}${stderr === '' || stderr.endsWith('\n') ? '' : '\n'}kubernetes-axi: ${secretsNotice}\n`;
function encodedForms(secret, minimum) {
    if (Buffer.byteLength(secret) < minimum)
        return [];
    const bytes = Buffer.from(secret);
    return [0, 1, 2].flatMap(offset => {
        const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64')
            .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6));
        return [core, core.replaceAll('+', '-').replaceAll('/', '_'), encodeURIComponent(core), core.replaceAll('/', '\\/')];
    });
}
const compiled = new Map();
function compileForm(text) {
    const known = compiled.get(text);
    if (known)
        return known;
    const anyCase = new Set();
    for (const { index } of text.matchAll(/%[0-9a-f]{2}/gi))
        for (const at of [index + 1, index + 2])
            if (/[a-f]/i.test(text[at] ?? ''))
                anyCase.add(at);
    let offset = 0;
    let length = 0;
    for (let start = 0, at = 0; at <= text.length; at++) {
        if (at < text.length && !anyCase.has(at))
            continue;
        if (at - start > length) {
            offset = start;
            length = at - start;
        }
        start = at + 1;
    }
    const form = { text, anyCase, anchor: text.slice(offset, offset + length), offset };
    compiled.set(text, form);
    return form;
}
function formAt(text, at, form) {
    if (at < 0 || at + form.text.length > text.length)
        return false;
    for (let index = 0; index < form.text.length; index++) {
        const found = text[at + index] ?? '';
        const wanted = form.text[index] ?? '';
        if (found !== wanted && !(form.anyCase.has(index) && found.toLowerCase() === wanted.toLowerCase()))
            return false;
    }
    return true;
}
/** Every start of the form, overlapping ones included, so two forms that share text are hidden together. */
function* occurrences(text, item) {
    if (!item.includes('%')) {
        for (let at = text.indexOf(item); at !== -1; at = text.indexOf(item, at + 1))
            yield at;
        return;
    }
    const form = compileForm(item);
    for (let at = text.indexOf(form.anchor, form.offset); at !== -1; at = text.indexOf(form.anchor, at + 1)) {
        if (formAt(text, at - form.offset, form))
            yield at - form.offset;
    }
}
/** Cuts text to at most limit characters without splitting a marker. */
export function clip(text, limit) {
    if (text.length <= limit)
        return text;
    const start = text.lastIndexOf(MARKER, limit);
    return text.slice(0, start >= 0 && start + MARKER.length > limit ? start : limit);
}
/** Each BEGIN is matched once against the next END, so unclosed blocks cannot make the scan quadratic. */
function privateKeys(text) {
    const begin = /-----BEGIN [^-]*PRIVATE KEY-----/g;
    const close = /-----END [^-]*PRIVATE KEY-----/g;
    let result = '';
    let end = 0;
    for (let match = begin.exec(text); match !== null; match = begin.exec(text)) {
        close.lastIndex = begin.lastIndex;
        // No END after this BEGIN means none after any later BEGIN either.
        if (!close.test(text))
            break;
        result += text.slice(end, match.index) + MARKER;
        end = begin.lastIndex = close.lastIndex;
    }
    return result + text.slice(end);
}
/** JWTs, matched as one run per candidate so a long dot-free run is scanned once. */
function jwts(text) {
    return text.replace(/\beyJ[\w-]+(\.[\w-]+\.[\w-]+)?/g, (run, rest) => rest === undefined ? run : MARKER);
}
export class Redactor {
    minEncoded;
    forms = new Set();
    /** Shows credential-named fields and storage keys the cluster returned. The tool's own credentials stay hidden. */
    show = false;
    /** Set once a value the cluster returned was hidden only because show is off. */
    vendorHidden = false;
    /** Base64 forms of values shorter than minEncoded bytes are not registered. */
    constructor(minEncoded = MIN_ENCODED) {
        this.minEncoded = minEncoded;
    }
    /** A copy with the switch on that hides the same secrets and every one registered on it later. */
    extended(minEncoded) {
        const copy = new Redactor(minEncoded);
        for (const form of this.forms)
            copy.forms.add(form);
        copy.show = true;
        return copy;
    }
    register(...secrets) {
        for (const secret of secrets)
            if (secret) {
                const json = JSON.stringify(secret).slice(1, -1);
                const goJson = json.replace(/[<>&\u2028\u2029]/g, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
                const formEncoded = new URLSearchParams({ value: secret }).toString().slice('value='.length);
                let uri = [];
                // RFC 3986 also escapes the characters encodeURIComponent leaves alone.
                try {
                    const encoded = encodeURIComponent(secret);
                    uri = [encoded, encoded.replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16).toUpperCase()}`)];
                }
                catch { /* A lone surrogate has no URI form. */ }
                // JSON encoders may escape the slash as well as quotes, backslashes and control characters.
                for (const form of [secret, json, goJson, ...[secret, json, goJson].map(text => text.replaceAll('/', '\\/')), ...uri, formEncoded, Buffer.from(secret).toString('base64'), ...encodedForms(secret, this.minEncoded)]) {
                    for (const value of [form, JSON.stringify(form).slice(1, -1)])
                        this.forms.add(value);
                }
            }
    }
    /** Finds every form on the original text first, so overlapping forms leave no part visible. */
    own(value) {
        let reach;
        for (const form of this.forms)
            for (const at of occurrences(value, form)) {
                reach ??= new Int32Array(value.length);
                reach[at] = Math.max(reach[at], at + form.length);
            }
        if (!reach)
            return value;
        let result = '';
        let from = 0;
        let start = -1;
        let end = 0;
        for (let at = 0; at < value.length; at++) {
            const stop = reach[at];
            if (stop === 0)
                continue;
            if (start >= 0 && at <= end) {
                end = Math.max(end, stop);
                continue;
            }
            if (start >= 0) {
                result += value.slice(from, start) + ownMark;
                from = end;
            }
            start = at;
            end = stop;
        }
        if (start >= 0) {
            result += value.slice(from, start) + ownMark;
            from = end;
        }
        return result + value.slice(from);
    }
    hidden(value, track) {
        // An empty value, a placeholder, a value that was only an always-hidden key or JWT, and the own credential raise no notice.
        const bare = value.trim().replace(/^(["'])(.*)\1$/s, '$2').trim();
        if (track && bare !== '' && !placeholder.test(bare) && !value.includes(ownMark))
            this.vendorHidden = true;
    }
    /** A credential-named YAML field hides its value and every line indented under it, such as a block scalar. */
    yaml(value, hide) {
        let result = '';
        let from = 0;
        yamlField.lastIndex = 0;
        for (let field = yamlField.exec(value); field !== null; field = yamlField.exec(value)) {
            const [line, lead = '', key = '', secret = '', ending = ''] = field;
            // A boolean or null is never a secret.
            if (/^(?:true|false|null|~)\s*$/i.test(secret))
                continue;
            const block = blockStart.test(secret);
            let end = field.index + line.length;
            if (block) {
                let content = end;
                for (let next = end; value[next] === '\n';) {
                    const stop = value.indexOf('\n', next + 1) < 0 ? value.length : value.indexOf('\n', next + 1);
                    const text = value.slice(next + 1, stop);
                    if (text.trim() !== '' && /^[ \t]*/.exec(text)[0].length <= lead.length)
                        break;
                    if (text.trim() !== '')
                        content = stop;
                    next = stop;
                }
                if (content === end)
                    continue;
                this.hidden(value.slice(end + 1, content), !hide);
                end = content;
            }
            else
                this.hidden(secret, !hide);
            result += `${value.slice(from, field.index)}${lead}${key}${/\s$/.test(key) ? '' : ' '}${MARKER}${ending}`;
            from = yamlField.lastIndex = end;
        }
        return result + value.slice(from);
    }
    /** Previews and journals pass hide, which keeps every rule on and never raises the notice. */
    text(value, hide = false) {
        value = jwts(privateKeys(this.own(value)));
        if (!this.show || hide) {
            value = this.yaml(value.replace(jsonField, (_match, field, secret) => { this.hidden(secret, !hide); return `${field}"${MARKER}"`; }), hide)
                .replace(storageKey, (_match, secret) => { this.hidden(secret, !hide); return MARKER; });
        }
        return value.replaceAll(ownMark, MARKER);
    }
    value(data, hide = false) {
        if (typeof data === 'string')
            return this.text(data, hide);
        if (Array.isArray(data))
            return data.map(value => this.value(value, hide));
        if (data !== null && typeof data === 'object')
            return Object.fromEntries(Object.entries(data).map(([key, value]) => {
                if ((!this.show || hide) && credentialKey.test(key) && value !== null && typeof value !== 'boolean') {
                    if (!hide && value !== undefined)
                        this.hidden(jwts(privateKeys(this.own(typeof value === 'string' ? value : JSON.stringify(value)))), true);
                    return [this.text(key, hide), MARKER];
                }
                return [this.text(key, hide), this.value(value, hide)];
            }));
        return data;
    }
    byteStream() {
        // Percent forms compare with A to F folded on both sides, so an escape in any case still stops the stream.
        const fold = (bytes, folding) => folding ? bytes.map(byte => byte >= 0x41 && byte <= 0x46 ? byte + 0x20 : byte) : bytes;
        const patterns = [...this.forms].map(form => {
            const folding = form.includes('%');
            const bytes = fold(Buffer.from(form), folding);
            const fallback = new Uint32Array(bytes.length);
            for (let index = 1, matched = 0; index < bytes.length; index++) {
                while (matched && bytes[index] !== bytes[matched])
                    matched = fallback[matched - 1];
                if (bytes[index] === bytes[matched])
                    matched++;
                fallback[index] = matched;
            }
            return { bytes, fallback, matched: 0, folding };
        });
        let pending = Buffer.alloc(0);
        return {
            push: bytes => {
                pending = Buffer.concat([pending, bytes]);
                for (const pattern of patterns)
                    for (const byte of fold(bytes, pattern.folding)) {
                        while (pattern.matched && byte !== pattern.bytes[pattern.matched])
                            pattern.matched = pattern.fallback[pattern.matched - 1];
                        if (byte === pattern.bytes[pattern.matched])
                            pattern.matched++;
                        if (pattern.matched === pattern.bytes.length)
                            throw new Error('protected binary output');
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
