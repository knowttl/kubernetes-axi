# kubernetes-axi

Agent-facing Kubernetes CLI that runs a pinned kubectl with an isolated identity.
Reads and writes are allowed with no setting, and the API server's RBAC decides what the selected identity can do.
The `native --` passthrough sends writes as freely as reads, and guarded writes go through prepare, preview and confirm.
`KUBERNETES_AXI_READ_ONLY=true` refuses every write.

[Why](#why-this-exists) | [Quickstart](#quickstart) | [Use with your agent](#use-with-your-agent) | [Commands](#commands) | [Safety](#safety) | [Configuration](#configuration) | [Output](#output-and-exit-codes) | [Limitations](#limitations) | [Development](#development) | [Security](#security) | [License](#license)

## Why this exists

Raw kubectl output is unbounded, mixes credentials from the developer's kubeconfig into every call and can change a cluster in one step.
kubernetes-axi returns bounded, token-efficient TOON with provenance fields (`complete`, `truncated`, `continue`) so an agent knows when a result is partial.
Each call runs the pinned kubectl v1.32.2 with a private kubeconfig built from a selected profile, never from ambient developer settings.
See [Commands](#commands) for native passthrough and guarded write usage.

## Quickstart

Requires Node 24.14.0 and npm 11.9.0, as pinned in [package.json](package.json).

```text
npm install --global @knowttl/kubernetes-axi
kubernetes-axi --version
kubernetes-axi --help
```

Without a usable credential configuration, cluster commands fail with a structured error such as:

```text
error:
  code: AUTH_REQUIRED
  message: Supply a complete environment profile or select a configured profile.
```

First authenticated read, using a configured profile:

```text
kubernetes-axi version --profile <name>
kubernetes-axi get pods --profile <name> --namespace <namespace>
```

Running `kubernetes-axi` with no arguments shows the selected source, isolated context, namespace, compatible binary and a bounded live pod summary.

## Use with your agent

- Optional session hooks for Claude Code, Codex and OpenCode are described in [docs/hooks.md](docs/hooks.md).
  A hook is installed only after explicit opt-in; package installation, CLI reads and tests never install one.
- An installable skill is an alternative when hooks are unavailable: `npx skills add knowttl/kubernetes-axi --skill kubernetes-axi`.
  Its source is [skills/kubernetes-axi/SKILL.md](skills/kubernetes-axi/SKILL.md).

## Commands

`kubernetes-axi --help` lists the compact read surface.
Use `kubernetes-axi help <command>` for command-specific help without credentials or cluster requests, including `help top pod` and `help prepare`.
Native targets also support `kubernetes-axi native -- help <command>`; inherited flags may precede `help`, as in `kubernetes-axi -n kube-system help get`.
A bare `--version` prints the package version without loading the command graph.
Version probes with selection flags, such as `--native-config <path> --version`, also print the package version without loading credentials or contacting the cluster.

```text
kubernetes-axi version
kubernetes-axi get <resource> [name]
kubernetes-axi api-versions
kubernetes-axi api-resources
kubernetes-axi logs <pod> -n <namespace>
kubernetes-axi top node
kubernetes-axi top pod -n <namespace>
kubernetes-axi describe <resource> <name>
kubernetes-axi explain <resource>
kubernetes-axi native -- <kubectl arguments>
```

Global flags: `--config <absolute-path>`, `--profile <name>`, `--namespace <name>` (`-n`), `--json`, `--help`.
Inspection commands that need no cluster request: `auth status`, `profile list`, `config path` and `doctor`.
`doctor` and `auth status` validate local credential configuration and file permissions; `connectivity: not checked` means they do not test server reachability or authentication acceptance.
With `--native-config`, `doctor` and `auth status` inspect the selected native context, and `config path` lists the native source paths.
Profiles belong to standard configuration; omit `--native-config` when running `profile list`.

Reads:

- Compact reads discover resource names, aliases, scope and kinds dynamically, including custom resources.
  Compact `get` accepts one resource type and a separate optional name; use `native -- get` for `TYPE/NAME`, comma lists or `all`.
- Selectors require compact lists without a resource name: `get <resource>` accepts `-l` / `--selector` and `--field-selector`, while `top node` and `top pod` accept `-l` / `--selector`.
  Combining a name with a selector returns `USAGE` (exit 2) before any API request; omit the name to filter a list, or omit the selector for a named read.
- Pods report name, namespace and phase, nodes report readiness, deployments report desired and available replicas, and `top` aggregates CPU and memory.
- See [Output and exit codes](#output-and-exit-codes) for compact JSON and native output formats.
- Pass `get <resource> --continue '<token>'` to fetch the next bounded page, keeping the original namespace and selectors.
  Each page remains limited to 100 objects; an expired token requires a fresh list.
- `describe`, `explain`, `rollout history` and `rollout status <resource> --watch=false` wrap upstream text with provenance and `complete: false`.
  Rollout status requires explicit `--watch=false` in both compact and native modes because the upstream default watches.
- `logs` preserves text and defaults to 100 trailing lines and 65,536 bytes.
- `native -- <kubectl arguments>` returns upstream presentation and preserves ordered and repeated flags.
  Its stdout, stderr and exit status are kept after redaction, with the same time and byte bounds.
- `--profile` before `native --` selects an AXI identity; upstream `--profile` after the delimiter is refused as profiling output.

Native passthrough writes:

```text
kubernetes-axi --profile <name> native -- patch deployment <name> --type=merge -p '{"spec":{"replicas":3}}'
kubernetes-axi --profile <name> native -- delete pod <name> -n <namespace>
kubernetes-axi --profile <name> native -- create --raw=/api/v1/namespaces/<namespace>/configmaps -f <file>
```

- `native --` sends cluster writes, including `--raw` writes, directly without preparation, preview, confirmation or a journal.
  The selected identity's Kubernetes permissions apply without an AXI write allowlist.
- Write inputs such as `-f`, `--patch-file`, `--from-file`, `--force` and `--server-side` are accepted for these writes.
  Pass local paths to `-f` or `--filename`.
  Passthrough writes refuse HTTP(S) manifest URLs and stdin input.
  Ordinary write commands support default output or `--output=name`, and accept `--dry-run`.
  Passthrough writes refuse `--list=true` and verbosity levels of 6 or higher with `--v` or `--vmodule`.
- Use an absolute, versioned Kubernetes resource route for raw writes.
  Separate query parameters with `&` and use valid percent escapes in the query.
  Omit `--output` and `--dry-run` with raw writes.
  For raw POST, PUT and bodyless DELETE, set `dryRun=All` in the route query for server validation.
  When raw DELETE sends a DeleteOptions body, the body controls dry-run behavior.
  Set `"dryRun": ["All"]` in that body for server validation.
  For raw collection deletion, put `labelSelector` or `fieldSelector` in the route query to limit the targets.
  Named DELETEs ignore those query selectors.
  Pass deletion options such as `gracePeriodSeconds` and `propagationPolicy` in the DeleteOptions body.
- The [read-only setting](#configuration) refuses passthrough writes.
- Hosted byte sessions keep the guarded workflow for mutations.

Guarded cluster writes and operations:

```text
kubernetes-axi --profile <name> prepare -- <mutation>
kubernetes-axi --profile <name> preview <request-key>
kubernetes-axi --profile <name> confirm <request-key> --digest <preview-digest>
kubernetes-axi --profile <name> server-dry-run -- <mutation>
```

- Supported mutations: create, replace, client and server apply, merge, strategic and JSON patch, delete, rollout changes, scale, autoscale, node cordon, uncordon, taint and drain, certificate approval and denial, labels, annotations, `set`, `run`, `expose` and disruption budgets.
- Resource names must be explicit; generated names cannot be bound to a stable preview.
- Non-interactive `exec` and `attach` and `debug --attach=false` use the same workflow.
- Guarded writes are allowed with no setting, and `KUBERNETES_AXI_READ_ONLY=true` refuses them.
- Authorization and identity reviews use their own non-persistent POST APIs and work in read-only mode.

Generated grammar:

- [command-metadata.json](command-metadata.json) is extracted from the pinned `k8s.io/kubectl@v0.32.2` command tree, with inherited flags, aliases, pflag types and an effect classification.
- [effect-policy.json](effect-policy.json) classifies every exact command path and flag name.
  Its `effectAccess` folds the ten command effect classes into `read` or `write`, and each command in `command-metadata.json` and its `--help` carries the result as `access`.
  Local configuration writes, execution, connections, transfers and credential output count as writes.
- Run `kubernetes-axi native -- <command> --help` for generated upstream flags.
- Regenerate with `npm run generate:metadata`, which needs Go and the pinned public module dependencies.
  `npm run check:metadata` verifies freshness offline.

## Safety

- Reads are bounded: one page of at most 100 objects, no automatic continuation, a 15-second budget per read, at most 64 child invocations, a 5-second request timeout, a 10-second child limit and 4 MiB of retained output.
- `prepare` runs the pinned kubectl through a guarded channel, captures the exact operation sequence, freezes UIDs and resourceVersions, and never forwards mutations.
  The child gets a temporary loopback capability, not the upstream credentials.
- `preview` reads only the saved snapshot and makes no API request.
  Its digest covers the cluster and identity binding, namespace, selected objects and the exact bytes to be forwarded.
  Managed identity binding hashes the resolved credentials, original cluster origin, CA trust, authentication type and default profile namespace; SecretRef file paths and environment variable names do not affect it.
  This binding change invalidates managed requests prepared by earlier versions; prepare and preview those requests again before confirming.
  Native preparations remain compatible.
  Secret payloads, last-applied configuration and configured credential values are redacted from the public preview, also when `showSecrets` is on.
  The private saved request under `requests/<request-key>` beside the config file retains the original payloads, including Secret data, so protect that directory.
- `confirm` needs the exact digest and original identity, rechecks every target, uses UID and resourceVersion preconditions and claims the request atomically.
  A repeated confirmation never replays a mutation.
- Conflicts and transport failures return a failure with the method, route, upstream status where available and a reconciliation read of the target.
  A definite 401 or 403 to the first change, answered with the API server's own `Status` object with status `Failure` and the same code, is reported as `refused` with `changed: false` and its redacted message.
  A plain-text reply, a proxy page or any other body is not claimed as a refusal and stays a failure to check.
  A refusal after an earlier change, or a lost reply, stays a failure or `uncertain`.
  A 5xx reply to a change is `uncertain`, because the change may have been applied.
  A hosted run leaves the refusal reason out unless Secret data is shown, since earlier releases never printed it.
  Secret `data`, `binaryData` and `stringData` values the caller sends are hidden in that refusal in every form the selected credential is hidden in, also inside a longer word, whatever the switch says.
  They come from Secret bodies, merge and JSON patches to Secret routes and the last-applied annotation, and the decoded text of `data` is hidden too.
  A value shorter than four characters is hidden only as a whole word, and a caller's value never raises the Secret notice.
  A change that fails before its request is handed to the network is journaled and reported as `not_sent` with `changed: false`.
  Partial operations stay failures and keep results for completed requests; prepare a fresh request for the rest.
- Guarded bulk deletion needs at most 100 frozen objects and the API's `deletecollection` permission.
  `KUBERNETES_AXI_COLLECTION_DELETE=false` refuses it, and also refuses every native delete that does not name exactly one object, such as `--all`, selectors, several names, comma lists, several files, a file with more than one object or a raw collection route.
  A file counts as one object when it is a JSON object or one plain YAML document with unquoted top-level keys, one `kind` and no `items`. Other YAML layouts are refused.
- `server-dry-run` is an explicit `dryRun=All` API operation that never issues a confirmation.
- Token issuance (`create token`) needs a duration of at most one hour and a private inherited pipe passed as `--credential-fd <fd>` to `confirm`.
  `KUBERNETES_AXI_ACQUIRE_CREDENTIAL=false` refuses it.
  The token is delivered once and never stored.
- Exec/attach request timeouts are fixed: omit `--request-timeout` or use exactly `5s` for standalone execution and `0` for hosted sessions, whose separate session deadline remains enforced.
  Conflicting overrides fail before preparation makes API requests.
- Credential overrides, server overrides, TLS bypass and generic proxy listeners are refused.
  Unknown flags are rejected before any effect.
- `--as`, `--as-group` and `--as-uid` are sent to the API server, whose `impersonate` RBAC decides.
  This covers native reads, native passthrough writes, compact `logs`, `describe`, `explain` and `rollout` reads, and `auth can-i` and `auth whoami` in both modes.
  Repeated `--as-group` values reach the API server as separate groups.
  Compact output names the impersonated identity as `impersonated`.
  Empty values, and `--as-group` or `--as-uid` without `--as`, are refused before any request.
  Compact `get` and `top` refuse them, and preparation, server dry run and confirmation refuse them because a frozen request does not yet bind an impersonated identity.
- `--subresource` on read commands such as `get` accepts only `status`, `scale` and `resize`, in exact lower case.
  Every other value is refused.
- In 0.1.x, execution of editors, plugins and external render/diff helpers is refused before effects, including when writes are enabled.
  Run those tools outside the CLI, then submit their manifest or patch through preparation, preview and confirmation.
  An opt-in two-stage local execution design is tracked in [issue 30](https://github.com/knowttl/kubernetes-axi/issues/30).
- Raw routes are classified by API subresource position, including nested proxy routes, legacy proxy/watch routes and query-based watches.
  Namespace and object names such as `token`, `proxy`, `portforward`, `exec`, `attach` and `watch` do not by themselves require special capabilities; ordinary reads and mutations keep their usual policy.
  Raw execution, token issuance and proxy connections cannot bypass their explicit capability boundaries.
- A raw GET is a read only in a canonical shape, and then the API server's RBAC decides.
  Canonical shapes are `/api/v<n>/...` and `/apis/<group>/<version>/...`, including custom resources of any group, with lower-case resource and subresource segments.
  Object names may use upper case and the unescaped path characters `-._~!$&'()*+,=:@`, because a name never decides the effect.
  API group discovery `/apis/<group>` is a read.
  The known non-resource reads are `/api`, `/apis`, `/version`, `/openapi/v2`, `/openapi/v3/...`, `/healthz/...`, `/livez/...`, `/readyz/...`, `/metrics` and `/metrics/slis`.
  Every segment after the object name is checked for `proxy`, `portforward`, `exec`, `attach` and `token`, and every value of every `watch` or `follow` query parameter counts, in any letter case.
  Other routes are refused, such as `/logs`, `/debug/pprof`, a prefix before `/api`, upper-case resource or subresource segments, a trailing slash, white space or control characters, and `;` in the path.
  Raw writes use the same resource shapes.
- The selected credential is always redacted from output, including literal, escaped, URI, form, base64 and base64url forms at every byte alignment, with percent escapes matched in any letter case.
- Secret data stays hidden by default.
  Native `get`, `describe` and `apply view-last-applied` of Secrets and raw Secret resource routes are refused before any request, and the refusal names the setting that allows them.
  Credential-named fields and storage keys in other output become `[REDACTED]`, including a YAML block scalar under such a field, and the output says once that they were hidden and which setting shows them.
  Set `showSecrets: true` on the profile or `KUBERNETES_AXI_SHOW_SECRETS=1` to read them, and the API server's RBAC then decides.
  Private key blocks and JWTs stay hidden with the setting on.
  Compact `get secrets` returns metadata only.
- Runtime digest checks refuse stale generated metadata before credential resolution or API calls.

### Bounded execution and the 0.1.x capability boundary

Non-interactive `exec` and `attach` use the prepare, preview and confirm workflow.
Preparation freezes the named pod, container and exact command argument sequence without opening a stream.
Confirmation checks the selected identity, cluster and pod snapshot before invoking pinned kubectl.
The private gateway supports WebSocket GET and kubectl's SPDY fallback, preserves separate stdout/stderr, and returns the remote exit code.
`KUBERNETES_AXI_READ_ONLY=true` refuses both operations.

In 0.1.x, managed interactive `exec`, `attach` and debugging are refused before effects, even in a real terminal.
Standalone watches, followed logs and port forwarding are also refused before effects.
Credentials come only from existing config/profile and secure credential references.
Tool-managed sessions never read credential secrets from terminal prompts.
Interactive `exec` and `attach` are not planned.
Canonical streaming redaction is tracked in [issue #34](https://github.com/knowttl/kubernetes-axi/issues/34).
Existing hosted bounded/noninteractive byte sessions, watches, followed logs and forwarding retain their established behavior.

`prepare -- debug --attach=false` still prepares named create or ephemeral-container patches through the mutation policy, while `native -- debug --attach=false` sends them directly.
Helper-backed guarded mutations and execution remain refused.
Native Windows support remains pending.

Native `completion`, `options`, `plugin list` and `version --client=true` run offline without credentials.
`plugin list` discovers programs on PATH without executing them.

```sh
kubernetes-axi --profile <name> prepare -- exec <pod> -n <namespace> -c <container> -- printf '%s\n' 'hello'
kubernetes-axi --profile <name> preview <request-key>
kubernetes-axi --profile <name> confirm <request-key> --digest <preview-digest>
kubernetes-axi native -- completion bash
```

See [Output and exit codes](#output-and-exit-codes) for confirmation replay behavior.

### Native identity

```text
kubernetes-axi --native-config /absolute/kubeconfig get pods
kubernetes-axi --native-config ambient native -- --context=<context> get pods -o json
kubernetes-axi --native-config /absolute/kubeconfig --trust-exec get pods
```

- `ambient` uses native KUBECONFIG precedence, or `~/.kube/config` when unset.
  Native selection is refused when a standard profile is selected.
- The adapter resolves the context in memory and runs with an isolated temporary kubeconfig; ordinary reads leave native files unchanged.
- Native server URL path prefixes are preserved for compact reads and native raw reads.
  With a server ending in `/k8s/clusters/c1`, pass `native -- get --raw=/api/v1/pods`; the CLI adds the configured prefix.
- For a prepared mutation or execution using an explicit native context, confirm with `--context <original-context>` after the request key and digest.
  The preview's confirmation hint includes the selected context; choosing another context cannot retarget the prepared request.
- Credential helpers need explicit `--trust-exec`.
  Helper identities can read and run native passthrough writes but cannot use `prepare`, `confirm` or `server-dry-run`; they fail with `AUTH_HELPER_MUTATION_UNAVAILABLE`.
  Use a static token or client certificate for guarded mutations.
  Tracked in [issue #19](https://github.com/knowttl/kubernetes-axi/issues/19).
- Native configuration edits need a single explicit source path selected with `--native-config /absolute/kubeconfig`; `ambient` is refused for native `config` operations.
  These edits run directly through `native -- config <command>`, without prepare, preview or confirm, and make no cluster API requests.
  They are allowed when `KUBERNETES_AXI_READ_ONLY` is unset, `false` or `0`; explicit `true` or `1` blocks them.
  The source file is updated only after the command succeeds.
  Generic `config set`, credential argv writes and raw credential inspection are refused.

### Hosted runs

A host such as Artium decides who may use the tool, so a hosted run keeps the access and hiding rules of 0.1 where this version is wider on its own.

A host that imports the parser from `dist/grammar.js` into its own process must set `KUBERNETES_AXI_HOSTED=1` around that call as well, or the parser applies the rules of a run on its own.

- Impersonation flags and `--subresource` are refused.
- Raw GET routes are `/version`, `/api`, `/apis`, a group version, a resource, a named object and its `log`, `status` or `scale` subresource.
  Health, metrics, schema and other subresource routes are refused.
- An empty `KUBERNETES_AXI_READ_ONLY` is refused as invalid instead of counting as unset.
- `KUBERNETES_AXI_COLLECTION_DELETE` limits only guarded deletes.
- While Secret data is hidden, the rules of 0.1 run as well and everything either version hid stays hidden, such as a boolean under a credential-named field.
- `apply view-last-applied` of a Secret is refused, as in every run that hides Secret data.

### Hosted sessions

Used with an Artium host that has the Kubernetes session integration (a frozen local fixture is the only verified integration).

- Caller-owned file trees can be uploaded; host file arguments use `workspace:<relative-path>` and copy downloads use `artifact:<relative-path>`.
  Copy needs `tar` in the container.
- The session API at `/v1/tools/kubernetes-axi/sessions` provides start, status, output and cancel, with bounded stdin, followed logs and pod watches.
  Every operation checks the caller, login family, current operation grant and credential revision.
- Hosted byte output releases safe bytes without waiting for more output or stream closure.
  Only trailing bytes that could complete a registered credential form remain buffered until further output resolves the match or the stream ends.
  A completed match, including one split across chunks, stops the session with `CREDENTIAL_OUTPUT_REFUSED` before that credential is emitted.
- Port-forward sessions freeze a named pod and up to eight numeric remote ports.
  Continued client input after a remote-initiated half-close is not supported; see [issue 26](https://github.com/knowttl/kubernetes-axi/issues/26).

```text
artium-axi kubernetes-axi tunnel <session-id> --port 8080 --port 9090
```

## Configuration

Profiles follow [axi-credential.schema.json](axi-credential.schema.json) and take tokens and private keys only as SecretRefs, never in argv or inline.
There is no persistent login or token store.
Each invocation creates a private kubeconfig and discovery cache below `TMPDIR` and removes them afterwards.
A profile may set `"showSecrets": true` to read Secret data the cluster returns, and RBAC then decides.
It is a profile field or `KUBERNETES_AXI_SHOW_SECRETS`, never a command line flag.

```json
{
  "version": 1,
  "defaultProfile": "selected",
  "profiles": {
    "selected": {
      "origin": "https://127.0.0.1:6443",
      "auth": "token",
      "namespace": "default",
      "certificateAuthority": "<trusted PEM CA certificate>",
      "token": { "env": "SELECTED_TOKEN" }
    }
  }
}
```

Config file location, in order:

- `--config <absolute-path>` or `KUBERNETES_AXI_CONFIG`.
- Linux: an absolute `XDG_CONFIG_HOME` plus `kubernetes-axi/config.json`, else `~/.config/kubernetes-axi/config.json`.
- Windows: `APPDATA` plus `kubernetes-axi/config.json`.

Linux config files must belong to the current uid and not be writable by group or other.
Secret files must have no group or other permissions (0600 or 0400).

Environment variables:

| Variable | Purpose |
| --- | --- |
| `KUBERNETES_AXI_PROFILE` | Select a file profile, same as `--profile`. |
| `KUBERNETES_AXI_ORIGIN`, `KUBERNETES_AXI_AUTH`, `KUBERNETES_AXI_CERTIFICATE_AUTHORITY`, `KUBERNETES_AXI_TOKEN` | Token environment profile. |
| `KUBERNETES_AXI_CLIENT_CERTIFICATE`, `KUBERNETES_AXI_PRIVATE_KEY` | Certificate profile, used instead of the token. |
| `KUBERNETES_AXI_NAMESPACE` | Optional default namespace. |
| `KUBERNETES_AXI_READ_ONLY` | `true` or `1` refuses every write, native and guarded. `false`, `0`, empty or unset allows them. Values are case-insensitive and other values are rejected. See [Native identity](#native-identity) for local configuration edits. |
| `KUBERNETES_AXI_COLLECTION_DELETE` | Unset, empty, `true` or `1` allows bulk deletion. `false` or `0` refuses guarded bulk deletion and every native delete that does not name exactly one object, before any request. |
| `KUBERNETES_AXI_ACQUIRE_CREDENTIAL` | Unset, empty, `true` or `1` allows token issuance. `false` or `0` refuses it. |
| `KUBERNETES_AXI_SHOW_SECRETS` | `true` or `1` shows Secret data and credential-named fields the cluster returns, and RBAC decides. `false` or `0` hides them even when the profile sets `showSecrets`. Unset uses the profile's `showSecrets`, which defaults to `false`. |
| `KUBERNETES_AXI_HOSTED` | Set by a host such as Artium. With it, an unset `KUBERNETES_AXI_READ_ONLY` refuses guarded writes, an unset `KUBERNETES_AXI_COLLECTION_DELETE` or `KUBERNETES_AXI_ACQUIRE_CREDENTIAL` refuses its operation, refusals keep their earlier text and no Secret notice is printed. It also keeps the access and hiding rules of 0.1, see [Hosted runs](#hosted-runs). Hosted sessions and the host transport set it implicitly. |

A partial environment profile fails rather than borrowing fields from the file.
With no environment fields or selection, the file's `defaultProfile` is used, or its sole profile.
A file profile that omits its token or private key reference reads `KUBERNETES_AXI_TOKEN` or `KUBERNETES_AXI_PRIVATE_KEY`.
Insecure or redirected paths fail before credentials are read.

### Host transport

Embedding hosts can import `main` from `@knowttl/kubernetes-axi/dist/cli.js` and call `await main(args, { transport: { socketPath: '/absolute/private/relay.sock' } })`.
The lower-level `readCluster` export accepts the same transport setting as its fifth argument.
There is no environment variable, profile field or CLI flag for this host-owned setting.
Without it, connections retain their existing behavior.

The host must own and protect the Unix socket and enforce upstream HTTPS trust and certificate pins.
The socket accepts ordinary HTTP requests with origin-form paths and the original cluster `Host` header, including its port.
Static bearer tokens are sent through that socket.
The host must scope its upstream trust to that original endpoint.
kubectl reads and native passthrough writes use a temporary capability-protected loopback HTTP bridge to the socket; workflow HTTPS requests use it directly.
The bridge forwards only GET for reads, and also POST, PUT, PATCH and DELETE for native passthrough writes.
The bridge refuses redirects for both reads and writes so kubectl cannot leave the relay.
Relay addresses do not enter the preparation and confirmation binding described in [Safety](#safety).

Hosts that preconfigure their relay for the selected managed client-certificate identity can pass `transport: { socketPath, endpoint: 'https://cluster.example:6443', capabilities: { clientCertificate: true } }`.
The host already owns the certificate and private key and must install them in its relay's endpoint-scoped TLS options before invoking kubernetes-axi.
No certificate or private key is sent back to the host or over the relay socket.
Native kubeconfig client-certificate identities remain refused because the host has not selected them.
For a preconfigured TLS name, add `capabilities: { serverName: true }` and `serverName: 'api.cluster.example'`; both capabilities can be declared together.
A native `tls-server-name` override must equal the declared `serverName`.
Capabilities require `endpoint` to match the original HTTPS cluster origin, including its port; they never grant trust to another endpoint.
The host must declare only the capabilities it has configured for the selected identity, retain exact certificate pins, and verify the upstream chain, validity and hostname on the data connection.
Without the corresponding capability, certificate identities and TLS server-name overrides retain the existing `HOST_TRANSPORT_UNAVAILABLE` refusal.
Credential helpers remain refused regardless of capabilities.
Hosted byte sessions and upgrade operations (`exec`, `attach`, `port-forward`) also fail explicitly because this relay contract cannot carry them.
Hosts enabling transport when launching the IPC session worker must pass the setting in the message's `transport` field; the worker refuses it before starting a session.
These refusals never fall back to a direct cluster connection.

## Output and exit codes

- Output is TOON by default; `--json` serializes the same approved fields, including structured help and errors.
  Compact JSON preserves the bounded summary rather than the upstream object; text reads such as `logs` and `describe` retain their envelopes.
  Supply the bare flag once, before a native or workflow `--` separator.
  Arguments after that separator belong to kubectl or the remote command, including a literal `--json`.
  Package-version probes (`--version`, `-v`, `-V`) remain plain version text with `--json`.
  Failures carry `error.code` and `error.message` and keep the upstream status where available.
- Distinct codes cover missing resources, denied access, expired continuation, authentication, unavailable APIs, malformed bodies, timeouts and byte limits.
  Read arguments rejected by the API use `BAD_REQUEST`, including invalid containers, unavailable previous logs and malformed selectors.
  Missing execution pods and scale targets use `RESOURCE_NOT_FOUND`.
  Missing saved preview or confirmation requests use `REQUEST_NOT_FOUND`; permission failures reading them use `REQUEST_UNREADABLE`.
  An explicitly selected missing standard config file uses `CONFIG_NOT_FOUND`; a missing default config without a complete environment profile uses `AUTH_REQUIRED`.
- Check `complete`, `truncated` and `continue` before treating a list as complete.
  An oversized server page is truncated with `complete: false`, and a bounded log snapshot never claims completeness.
  A nonempty `continue` also means the list is incomplete even when `truncated` is false; `truncated` describes local output clipping.
- Repeated confirmation returns `replayed: true` without repeating the operation.
  Execution replays include the stored `exitCode` and preserve that process exit status; remote stdout and stderr are not retained for replay.
- Empty event lists are successful.
- Usage errors exit 2; other failures exit 1.
  Native commands and confirmed execution preserve the upstream process exit status.
- The verification entry points exit 0 on pass, 1 on failure and 2 when a prerequisite is pending.

| Invocation | Presentation |
| --- | --- |
| `get pods` | Compact TOON summary with provenance and page state. |
| `get pods --json` or `get pods -o json` | JSON encoding of the same compact summary. |
| `describe pod <name>` | TOON envelope with provenance, upstream `text`, `complete: false` and an execution/byte bound. |
| `--json describe pod <name>` | JSON encoding of that text envelope. |
| `native -- describe pod <name>` | Explicit native text output and native stderr. |
| `native -- get pods -o json` | Explicit upstream JSON, with the upstream resource shape. |

The explicit `native --` route and confirmed exec/attach return upstream output and exit status even when the outer CLI receives `--json`.
Credential redaction remains in place for every presentation.
Compact Event, ConfigMap, Secret and custom-resource rows retain identity metadata (`name`, optional `namespace`, and `kind`).
Use explicit native reads for richer resource output.
Native Secret output needs `showSecrets`, as described in [Safety](#safety).
Text envelopes retain conservative `complete: false`; the bound describes the request and byte limits rather than full coverage of related resources.
Public previews retain zero and null field values alongside the frozen mutation payload so zero-valued intent remains visible.

`auth status` and `doctor` inspect local configuration, credential references and protected-file permissions.
Their `connectivity: not checked` result makes no claim that the server accepted the identity.
Use an ordinary bounded read to verify server access.
Preparation failures expose classified missing-file, missing-target and missing-name errors; unclassified upstream failures use the structured `UPSTREAM_FAILED` diagnostic.
Native diagnostics preserve repeated discovery output and the upstream exit status after credential redaction.
Endpoint and identity information can remain in explicitly requested native output.
Existing refusal codes and exit statuses remain compatible: watch/follow requests use usage refusals, while standalone port forwarding uses the historical `LOCAL_TERMINAL_REQUIRED` capability refusal even in a real terminal.
Interactive execution and local program execution remain refused before effects.
In the guarded workflow, explicit multiple-name deletion and selector-based collection deletion require confirmation of the frozen targets, and `KUBERNETES_AXI_COLLECTION_DELETE=false` refuses them.

## Limitations

- Native Windows execution, ACL conformance and helper channels are pending; Linux is the verified platform.
- Live cluster commissioning and complete command coverage are pending.
- For local editor, plugin and external helper restrictions, see [Safety](#safety).
- Standalone mode has no direct file transfer or generic proxy listener; execution and streaming restrictions are described in the [0.1.x capability boundary](#bounded-execution-and-the-01x-capability-boundary).
- Hosted transfers, byte sessions and port forwarding are verified only against a frozen local Artium fixture, not a released Artium.
- Terminal-bound helpers and legacy auth-provider plugins fail explicitly.
- Supported server minors are listed in [kubectl-pins.json](kubectl-pins.json).
- The `release` verification entry point is pending.

## Development

Node and npm are pinned in [package.json](package.json), with exact dependencies in package-lock.json.
Verification also uses Python 3.12.16 and OpenSSL 3.0.13, plus `ip` and `prlimit`.

```text
npm ci
npm run check
python3 scripts/verify.py task B1.1 --mode offline --pack evidence
python3 scripts/verify.py task B5.1 --mode offline --pack evidence
python3 scripts/verify.py task B5.2 --mode offline --pack evidence
```

`npm run check` first runs the `precheck` script, which restores dependencies with `npm ci --offline`, then lint and the full test suite.

The verifier uses Python 3; use `python3` on Linux hosts without a `python` alias.
B5.1 verifies the reduced 0.1.x boundary: interactive and standalone-streaming requests refuse before effects, while bounded execution and offline native client/config commands remain available.
B5.2 runs cumulative package journeys, strict types and generated-contract checks.
Artium hosted proof is optional for the 0.1.x package gate.
Add `--artium <frozen-checkout>` to either B5 command to opt in to hosted verification.
Hosted journeys use the host tools in an existing loopback-only namespace or one created by `unshare`.
Both commands then include the B4.1 workspace, B4.2 execution and B4.3 tunnel cases and inherit their hosted results.
When hosted verification is requested, the verifier reports pending (exit 2) if no hosted cases are selected or completed.
Hosted failures or a missing hosted report produce failure (exit 1).
B5.2 additionally uses `pnpm` to run the selected frozen Artium aggregate.
For B5.2 with `--artium`, private hygiene runs when `ARTIUM_AXI_HYGIENE_DENY_LIST_FILE` supplies the owner's external deny list; otherwise it reports pending.
Container acceptance requires separate owner evidence and remains pending in the verifier.

- For offline builds, place the official kubectl binaries named in [kubectl-pins.json](kubectl-pins.json) in `vendor/` before installing; the build checks their SHA256 digests and otherwise downloads only from the pinned official URL.
  A verified download or verified `vendor/` binary is also cached as `kubernetes-axi/kubectl/<sha256>` below `$XDG_CACHE_HOME` or `~/.cache`.
  Later builds in fresh worktrees reuse that cache without network access, check the digest on every use and refuse a cached file whose digest differs.
- `npm run test:selective` runs the full `npm run check`, because the whole suite is short enough that selecting tests gains little and a hand-kept map of which tests cover which files goes stale.
- `npm test` runs the independent test files and four shards of the native harness concurrently through `scripts/run-tests.ts`.
  Jobs that run `npm pack`, and with it the `prepare` build, work in their own temporary copy of the checkout, so concurrent builds never rewrite `dist/` that another job reads or packs.
  Run the harness alone with `node test/b2.ts --shard <index>/<count>` to execute one deterministic slice of its cases.
- `npm test` and the Linux verifier use `scripts/netns.ts` to run the checks and their descendants in a loopback-only network namespace.
  The helper reuses a namespace that contains only loopback and brings the interface up if needed.
  Otherwise it tries `unshare` to create a user and network namespace with loopback up.
  If `unshare` is unavailable, as on Ubuntu 24.04 hosts that restrict unprivileged user namespaces, the helper uses Docker with `--network none`.
  When the image is absent, Docker builds it before starting the checks using [scripts/netns.Dockerfile](scripts/netns.Dockerfile), which uses the Linux x64 Node distribution and Ubuntu 24.04 packages for Python and OpenSSL.
  The Docker tier requires access to a rootful daemon, for example through the `docker` group, because the container uses the host UID and GID to write to the checkout and caches.
  Keep the Docker `--pack` path under the mounted checkout or working directory.
  If the image is absent and cannot be built because the host has no working network or DNS, the helper prints the exact `docker build` command to run once with network access.
  Populate the host npm cache reported by `npm config get cache` before running offline checks.
  The container mounts that cache and the Go directories reported by `go env` when those paths exist on the host.
  Before isolation starts, the `pretest` script makes the Python pinned in [.python-version](.python-version) available through [scripts/python.ts](scripts/python.ts).
  It accepts a `python3` on `PATH` with that exact version, otherwise it uses the version installed by mise or installs it with `mise install`, always with attestation checks on.
  Without mise, install that exact version yourself and put its `python3` first on `PATH`.
  The Docker tier still runs the Python packaged in its image.
  The `pretest` script then downloads any Go modules missing from the module cache, so the first `npm test` needs Go and a reachable `GOPROXY`.
  It uses the version pinned in [scripts/generate-metadata.ts](scripts/generate-metadata.ts), verifies modules against [upstream-modules.sum](upstream-modules.sum) and needs no network when they are cached.
  A failed preparation stops the check before any test runs.
  The tests themselves stay offline with `GOPROXY=off`.
  The Go checks need a self-contained `GOROOT`, such as the official go.dev tarball, because some distribution packages link sources and headers outside that directory.
  If the host Go build cache directory does not exist, Go uses its container-local default.
  When the helper reports isolation unavailable, `npm test` prints `netns: skipped` with the reason and exits 0.
  Set `KUBERNETES_AXI_TEST_REQUIRE_NETNS=1` for exit 2 with `netns: unavailable`, as the maintainer merge gate does when it runs `npm run check` alongside an independent review before merge.
  The Linux verifier requires isolation and reports that diagnostic as pending (exit 2).
  Kubernetes command journeys fake only the external Kubernetes API, through a verified TLS loopback server with synthetic identities.
  Verifier-report regression tests substitute child verifier reports to check completed, omitted, failed and missing hosted results.
- The package-contract check packs and installs the package offline in a temporary directory, checks the published file contract and admission module exports, and runs the installed bin with `--help` and `--version`.
- Run `python3 scripts/verify.py task B1.2 --mode offline --pack evidence --artium <frozen-checkout>` for the hosted B1.2 journey using the same host setup as the hosted B5 checks.
  Without `--artium` the verifier reports why it skipped the hosted journey.
- B3.4 also needs a verified `strace` in `KUBERNETES_AXI_TEST_WRITE_OBSERVER` with its digest in `KUBERNETES_AXI_TEST_WRITE_OBSERVER_SHA256`; without it the task reports pending and exits 2.
- Retained fixture provenance is in [evidence/README.md](evidence/README.md).
- Release Please opens release PRs on `main`; merging one publishes to npm with provenance through the `release-please.yml` workflow.
  The workflow publishes a release only after its `verify` job runs `npm run test:selective` on the exact release commit and passes.
  That job sets up the pinned Node, Python and Go toolchains, allows unprivileged user namespaces so network isolation is required rather than skipped, and has read-only repository access and no publishing identity.
  If `verify` fails, nothing is published, although the GitHub release and tag already exist.
  Re-run the failed jobs when the failure came from the runner rather than the code.
  Otherwise fix the cause on `main` and merge the next release PR, because re-running verifies the same release commit again.

See [CONTRIBUTING.md](CONTRIBUTING.md) for test-quality rules.

## Security

No `SECURITY.md` exists yet; a reporting policy is pending.

## License

kubernetes-axi is released under the MIT license; see [LICENSE](LICENSE).
The bundled kubectl license is in [third-party/kubectl-LICENSE.txt](third-party/kubectl-LICENSE.txt), and notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
