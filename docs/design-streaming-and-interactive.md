# Design: streaming redaction (#34) and interactive exec/attach (#35)

Status: proposal for an owner decision.
Nothing here is implemented or enabled.

## Who is exposed today

The #34 gap is reachable only through hosted byte sessions that `src/hosted-session.ts` runs over direct TLS for an Artium host.
Their output passes through `byteProcess()` in [src/runner.ts](../src/runner.ts).
That covers `logs` and `get` (with or without follow and watch), `prepare` output for cluster writes, confirmed `exec`, `attach` and `cp` upload, and port-forward stderr.
Port-forward stdout is parsed privately (`controlStdout`) and `cp` download stdout is captured privately as the artifact, so neither is released as text.
The README says hosted byte sessions are verified only against a frozen local Artium fixture.

Two other paths cannot reach it.
- The standalone CLI buffers complete output and passes it through `Redactor.text()` ([src/cli.ts](../src/cli.ts)).
  It refuses streams before any effect.
  Standalone watch and follow get `USAGE` (exit 2).
  Interactive exec, attach and debug, and standalone port-forward, get `LOCAL_TERMINAL_REQUIRED` (exit 1).
- With a host transport configured, every hosted byte session is refused with `HOST_TRANSPORT_UNAVAILABLE` ([src/transport.ts](../src/transport.ts)).

## What the two redactors do

Both live in [src/redaction.ts](../src/redaction.ts).

`text()` takes a complete string and returns a redacted string.
It never throws.
Each registered secret has six base forms (raw, JSON, Go JSON, URI, form-encoded, base64) plus a JSON-escaped copy of each.
Many copies coincide, so one secret yields at most 8 distinct strings (measured).
It also redacts:
- private-key blocks from `-----BEGIN ... PRIVATE KEY-----` to the next `-----END ... PRIVATE KEY-----`, inline or with a different label, and leaves an unclosed block unchanged
- JWTs
- JSON credential fields with string values, where `\s*` lets the value start on a later line
- line credential fields, which end at LF, CR, CRLF, U+2028 or U+2029
- `sig=` and `AccountKey=` values
Field keys and URL markers are matched case-insensitively.

`byteStream()` serves hosted sessions through [src/byte-process.ts](../src/byte-process.ts).
It matches only the registered forms, holds only bytes that could still complete one, and works across chunk and line boundaries.
On a full match it ends the session with `CREDENTIAL_OUTPUT_REFUSED`.
At end of stream it releases whatever it holds, even if that is part of a secret.
It takes a snapshot of the forms when it is created.
One worker reuses one `Redactor`, and `confirm` registers secrets after `prepare` has already streamed ([src/mutations.ts](../src/mutations.ts)).
Each of those registrations happens before the stream that needs it starts.

A probe against the current code observed the following:

| Input | `byteStream()` | `text()` |
| --- | --- | --- |
| Registered secret split across chunks, raw or base64 | Refused | Redacted |
| Registered multi-line secret split at a newline | Refused | Redacted |
| Unregistered JWT, `token:` line, JSON `password` field, private-key block, `sig=` URL | Released | Redacted |
| Stream ending partway through a registered secret | Prefix released | Not applicable |
| Base64 of larger data containing the secret at another offset | Released | Released |

So hosted text output is weaker than bounded output for unregistered credentials.
That is the reason to keep #34 open.

## Decision 1: channel kind for hosted exec and attach

The existing contracts treat hosted exec and attach as binary.
`AC-BYTES-001` in `test/remote.ts` requires them to carry arbitrary non-UTF-8 bytes unchanged.
`issue-27-split-credential:*` requires a split registered secret to refuse the session.
The README states the same refusal.

**Recommended: binary by default, opt-in text mode.**
Every session declares its channel kind up front, and the kind is part of the confirmed digest.
`cp` is rewritten to `exec -- tar`, so the kind cannot be guessed from the command name.
- Binary (default for exec, attach, cp and port-forward stderr): today's fail-closed matching, plus one new refusal.
  A held tail at end of stream that the Decision 2 rule would not release now refuses the session.
  This can refuse healthy output that happens to end in 8 or more bytes, or half or more, of the start of a registered form.
  That case has no known legitimate source, because it means the output stopped partway through the credential's own text.
- Text (default for logs and watch, opt-in for exec and attach): the canonical redactor below.
Cost: two modes to test, callers must opt in to get redacted exec output, and the new end-of-stream refusal.
Nothing else that exists breaks.

**Alternative: make exec and attach text by default.**
Cost: it breaks `AC-BYTES-001`, the `issue-27` cases and the README contract.
Binary exec output, such as `tar` or image bytes, would be corrupted by UTF-8 decoding.

## Decision 2: the canonical text-channel redactor

One incremental state machine serves text channels.
`text()` stays a separate function: it takes a string, returns a string and never throws.
Both are tested against the same independent expected results, not against each other.

Rules for a text channel:
- A full registered-form match is replaced with `[REDACTED]`, not refused.
  Forms are matched on bytes, so they span line terminators.
  This changes today's hosted `logs --follow` and `get --watch`, which end the session on a match and would now continue.
- **Active redaction.** Once a line credential value, a JSON string value or a private-key block has started, the channel emits `[REDACTED]` once.
  It then discards bytes without buffering them until the closing delimiter: the line terminator, the unescaped closing `"`, or an `-----END ... PRIVATE KEY-----` line.
  No size cap applies while discarding, so a long value can never leak its tail.
- **JSON keys.** After a JSON credential key and its `:`, whitespace and line terminators keep the key pending.
  If the first other byte is `"`, a JSON string value starts.
  Any other byte, such as `null`, a number or `{`, ends the pending state and passes unchanged.
- **Unclosed values.** A JSON string value or private-key block still open at end of stream ends the session with `CREDENTIAL_OUTPUT_REFUSED` after the discarded part.
  The caller is told that output was withheld instead of losing it silently.
  A line value ends at the next terminator or at end of stream, which is normal.
- **Prompts.** A line field key such as `Password:` with no value yet is held for at most 250 ms.
  After that the key is released as typed, and the rest of that line is redacted as the value.
  A terminator right after the key ends the line with an empty value and nothing is redacted.
  A registered-form match takes precedence over field rules wherever the two overlap.
- **Private keys.** Only `BEGIN ... PRIVATE KEY` starts a block, not certificates.
  Unlike today's pattern, the block ends at the next `END ... PRIVATE KEY` line whatever its label, and an unclosed block is withheld and refused as above.
- **Decision hold cap.** Only bytes held to decide whether a match is starting count toward a 64 KiB cap.
  Reaching it replaces those held bytes with `[REDACTED]` and the stream continues.
  A healthy long line with nothing pending is never held.
- **End of stream.** A held tail is released only when it is shorter than 8 bytes and shorter than half of the shortest form it could start.
  Any longer tail is replaced with `[REDACTED]` on text channels and refuses the session on binary channels.
  So healthy output ending in something like `c3l` is not refused.
- **Late registration.** `register()` throws while a channel is open on that `Redactor`.
  Registering between streams, as `confirm` does after `prepare`, keeps working.

**Alternative: keep refusing on text channels too.**
Add JWTs, fields, private keys and signed URLs as refusal triggers.
This is simpler and adds no latency, but any log line with an unrelated JWT or `token:` field ends the session.

## Decision 3: encodings in scope

**Recommended:** add unpadded base64url, and base64 at the two shifted alignments, to both `text()` and the text channel.
Shifted matching uses only the interior four-character groups, for secrets of at least 12 bytes.
The 1 or 2 secret bytes at each edge share their groups with neighbouring bytes and stay unmatched.
Cost: about three more strings per secret, and the risks below stay accepted.

**Alternative:** keep today's 8 strings.
Cost: base64 inside larger encoded data and base64url stay unprotected.

Accepted risks:
- the end-of-stream rule releases at most 3 bytes of an 8-byte secret and at most 7 bytes of a longer one
- shifted base64 of secrets under 12 bytes, the unmatched edge bytes, and padded or shifted base64url
- a registered secret longer than 64 KiB, which exceeds the decision hold cap and is replaced by `[REDACTED]` in parts rather than as one match
- ANSI escapes inside a secret, double-escaped JSON fields, `\/` and `\uXXXX` escapes, and other case or character transforms
Known over-redaction kept as is: `sig=` and `AccountKey=` values run to `&` or whitespace, so they can swallow a closing `"}` in JSON.

## Decision 4: #35 is not needed

Recommended: mark #35 as not needed.
Agents do not drive interactive terminals.
Bounded exec through prepare and confirm, and hosted exec sessions with input supplied up front at start, already cover running a command and reading its result.

Retiring the issue means updating every place that names #35:
- the guidance text in `scripts/generate-metadata.ts`, which regenerates `src/metadata-pin.ts`, `skills/kubernetes-axi/SKILL.md` and `docs/hooks.md` (checked by `npm run check:metadata`)
- `README.md`
- the pending note in `scripts/verify-b5.ts`

**Alternative: a hosted-only interactive session, after #34.**
It would need several things that do not exist today:
- live stdin and terminal-resize messages (sessions accept input only at start)
- a text channel from Decision 2
- the binding of terminal settings into the digest
- a check on whether the loopback capability in `src/remote-session.ts` must be registered with the redactor
Host-transport sessions would stay refused.

## Test plan

1. **Independent expected results.** Build a fixed corpus of inputs paired with hand-written expected outputs.
   It covers every in-scope encoding and rule, every line terminator, and multi-line secrets and JSON fields.
   Run it through `text()` and through the channel, with every two-way and three-way chunk split, empty chunks and splits inside UTF-8 characters.
2. **False positives and availability.** Each case must produce output and must not be refused:
   - healthy output ending in a short form prefix
   - an unclosed `BEGIN CERTIFICATE` block
   - a `Password: ` prompt without a newline, which must appear within 300 ms
   - `{"token": null, "msg": "pod ready"}`, which must pass unchanged
   - a benign single line over 64 KiB
   - interleaved stdout and stderr
   - exactly 64 KiB held
3. **One case per hard rule:**
   - a stream ending in 8 bytes of a 40-byte registered token is redacted on text and refused on binary, and one ending in 7 bytes is released
   - binary `exec` output ending in the first 20 bytes of a 30-byte token is refused
   - `token: ` or `{"token": "` followed by 70 KiB and then a canary never releases the canary
   - an unclosed JSON string value and an unclosed private-key block refuse at end of stream
   - `prepare` then `confirm` on one worker registers between streams and succeeds, and `register()` during an open channel throws
4. **Hosted journeys** against the fake TLS API with synthetic canaries split across TLS writes.
   Cover `logs` and `get` with and without follow and watch, `prepare` output, `exec` and `attach` in both channel kinds, `cp` in both directions and port-forward stderr.
   Keep `AC-BYTES-001` and `issue-27-split-credential:*` passing.
   Check that canaries are absent from session output, previews and outcome journals here, and from audit lines in the hosted Artium journey.
5. **Mutation proof.** Each rule must fail at least one corpus case when it is removed.

## Decisions for the owner

| Decision | Recommendation | What approving it changes |
| --- | --- | --- |
| 1. Channel kind for hosted exec and attach | Binary by default with today's fail-closed matching plus an end-of-stream refusal, opt-in text mode | Adds a declared, digest-bound channel kind. Existing tests and the README stay valid. Binary output ending partway into a registered form is now refused. |
| 2. Text-channel redactor | Redact, with the active-redaction, JSON key, prompt, private-key, hold cap, end-of-stream and registration rules above | Hosted logs and watch gain bounded-output protections without stalls. A registered-secret match no longer ends logs or watch sessions. Unclosed values are refused. |
| 3. Encodings in scope | Today's 8 strings plus unpadded base64url and interior shifted base64 for secrets of 12 bytes or more, in both redactors | The listed accepted risks are recorded rather than implied as covered. |
| 4. #35 | Mark as not needed | Guidance and docs that name #35 are updated. No code path is enabled. |
